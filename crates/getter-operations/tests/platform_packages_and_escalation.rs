use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use getter_operations::handle_json_rpc_at;
use getter_operations::platform_packages::chocolatey::{
    check_chocolatey_candidates, list_installed_chocolatey, parse_chocolatey_odata_feed,
};
use getter_operations::platform_packages::homebrew::{
    build_homebrew_command, check_homebrew_candidates, list_installed_homebrew,
    parse_homebrew_cask_json, parse_homebrew_formula_json, resolve_homebrew_prefixes,
    scan_homebrew_prefix,
};
use getter_operations::platform_packages::macos_apps::{
    list_installed_macos_apps, scan_macos_applications_dir,
};
use getter_operations::platform_packages::msys2::{
    build_msys2_command, list_installed_msys2, parse_pacman_desc,
};
use getter_operations::platform_packages::scoop::{check_scoop_candidates, list_installed_scoop};
use getter_operations::platform_packages::windows_apps::{
    list_installed_windows_apps, normalize_registry_entries, scan_appx_manifests,
    WindowsRegistryAppEntry,
};
use getter_operations::platform_packages::winget::{
    build_winget_command, check_winget_candidates, list_installed_winget, read_winget_sqlite_db,
};
use getter_operations::platform_packages::PackageManagerKind;
use getter_operations::privilege_escalation::{
    build_elevated_command, encode_windows_parameters, is_permission_denied_output,
    quote_windows_arg, run_with_escalation_using, CommandExecutor, CommandSpec, ElevatorProbe,
    EscalationError, PrivilegeMethod, ProcessOutput, TargetPlatform,
};
use rusqlite::Connection;
use serde_json::{json, Value};

// ============================================================================
// Privilege escalation tests
// ============================================================================

struct FakeProbe {
    platform: TargetPlatform,
    flatpak: bool,
    askpass: bool,
    binaries: BTreeMap<String, PathBuf>,
}

impl FakeProbe {
    fn new(platform: TargetPlatform, bins: &[(&str, &str)]) -> Self {
        let mut binaries = BTreeMap::new();
        for (k, v) in bins {
            binaries.insert((*k).to_owned(), PathBuf::from(v));
        }
        Self {
            platform,
            flatpak: false,
            askpass: false,
            binaries,
        }
    }
}

impl ElevatorProbe for FakeProbe {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }
    fn inside_flatpak(&self) -> bool {
        self.flatpak
    }
    fn has_sudo_askpass(&self) -> bool {
        self.askpass
    }
    fn find_binary(&self, name: &str) -> Option<PathBuf> {
        self.binaries.get(name).cloned()
    }
}

struct FakeExecutor {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    uac_calls: Mutex<Vec<(String, Vec<String>)>>,
    direct_results: Mutex<Vec<Result<ProcessOutput, std::io::Error>>>,
    uac_result: Mutex<Option<Result<ProcessOutput, EscalationError>>>,
}

impl FakeExecutor {
    fn with_direct(results: Vec<Result<ProcessOutput, std::io::Error>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            uac_calls: Mutex::new(Vec::new()),
            direct_results: Mutex::new(results),
            uac_result: Mutex::new(None),
        }
    }
}

impl CommandExecutor for FakeExecutor {
    fn run_direct(&self, spec: &CommandSpec) -> Result<ProcessOutput, std::io::Error> {
        self.calls
            .lock()
            .unwrap()
            .push((spec.program.clone(), spec.args.clone()));
        let mut queue = self.direct_results.lock().unwrap();
        if queue.is_empty() {
            Ok(ProcessOutput {
                status: 0,
                stdout: b"ok".to_vec(),
                stderr: Vec::new(),
            })
        } else {
            queue.remove(0)
        }
    }

    fn run_windows_uac(&self, spec: &CommandSpec) -> Result<ProcessOutput, EscalationError> {
        self.uac_calls
            .lock()
            .unwrap()
            .push((spec.program.clone(), spec.args.clone()));
        self.uac_result.lock().unwrap().take().unwrap_or_else(|| {
            Ok(ProcessOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        })
    }
}

#[test]
fn escalation_runs_rootless_first_and_never_elevates_on_success() {
    let probe = FakeProbe::new(
        TargetPlatform::Linux,
        &[("pkexec", "/usr/bin/pkexec"), ("sudo", "/usr/bin/sudo")],
    );
    let exec = FakeExecutor::with_direct(vec![Ok(ProcessOutput {
        status: 0,
        stdout: b"installed".to_vec(),
        stderr: Vec::new(),
    })]);
    let spec = CommandSpec::new("brew", ["install", "ripgrep"]);
    let out = run_with_escalation_using(&spec, &probe, &exec).unwrap();
    assert!(!out.escalated);
    assert_eq!(out.method, PrivilegeMethod::Direct);
    assert_eq!(out.status, 0);
    assert_eq!(exec.calls.lock().unwrap().len(), 1);
}

#[test]
fn escalation_does_not_elevate_on_non_permission_failure() {
    let probe = FakeProbe::new(TargetPlatform::Linux, &[("pkexec", "/usr/bin/pkexec")]);
    let exec = FakeExecutor::with_direct(vec![Ok(ProcessOutput {
        status: 1,
        stdout: Vec::new(),
        stderr: b"Error: No available formula with the name 'nonexistent'".to_vec(),
    })]);
    let spec = CommandSpec::new("brew", ["install", "nonexistent"]);
    let out = run_with_escalation_using(&spec, &probe, &exec).unwrap();
    assert!(!out.escalated);
    assert_eq!(out.status, 1);
    assert_eq!(exec.calls.lock().unwrap().len(), 1);
}

#[test]
fn escalation_falls_back_to_pkexec_doas_sudo_in_priority_order_with_structured_argv() {
    let tricky_arg = "pkg; rm -rf / $(whoami) \"quoted\"";
    let spec = CommandSpec::new("apt-get", ["install", "-y", tricky_arg]);

    // 1. Linux prefers pkexec when present
    let probe_pkexec = FakeProbe::new(
        TargetPlatform::Linux,
        &[
            ("pkexec", "/usr/bin/pkexec"),
            ("doas", "/usr/bin/doas"),
            ("sudo", "/usr/bin/sudo"),
        ],
    );
    let exec = FakeExecutor::with_direct(vec![
        Ok(ProcessOutput {
            status: 100,
            stdout: Vec::new(),
            stderr: b"E: Could not open lock file /var/lib/dpkg/lock-frontend - Permission denied"
                .to_vec(),
        }),
        Ok(ProcessOutput {
            status: 0,
            stdout: b"done".to_vec(),
            stderr: Vec::new(),
        }),
    ]);
    let out = run_with_escalation_using(&spec, &probe_pkexec, &exec).unwrap();
    assert!(out.escalated);
    assert_eq!(out.method, PrivilegeMethod::PolkitPkexec);
    let calls = exec.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].0, "/usr/bin/pkexec");
    assert_eq!(calls[1].1, vec!["apt-get", "install", "-y", tricky_arg]);

    // 2. Falls back to doas when pkexec absent
    let probe_doas = FakeProbe::new(
        TargetPlatform::FreeBsd,
        &[
            ("doas", "/usr/local/bin/doas"),
            ("sudo", "/usr/local/bin/sudo"),
        ],
    );
    let exec2 = FakeExecutor::with_direct(vec![
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "EACCES",
        )),
        Ok(ProcessOutput {
            status: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
    ]);
    let out2 = run_with_escalation_using(&spec, &probe_doas, &exec2).unwrap();
    assert!(out2.escalated);
    assert_eq!(out2.method, PrivilegeMethod::Doas);
    let calls2 = exec2.calls.lock().unwrap();
    assert_eq!(calls2[1].0, "/usr/local/bin/doas");
    assert_eq!(
        calls2[1].1,
        vec!["--", "apt-get", "install", "-y", tricky_arg]
    );

    // 3. macOS uses sudo -A -- when SUDO_ASKPASS is set
    let mut probe_mac = FakeProbe::new(TargetPlatform::MacOs, &[("sudo", "/usr/bin/sudo")]);
    probe_mac.askpass = true;
    let wrapped = build_elevated_command(
        PrivilegeMethod::Sudo,
        Path::new("/usr/bin/sudo"),
        &spec,
        probe_mac.has_sudo_askpass(),
    )
    .unwrap();
    assert_eq!(wrapped.program, "/usr/bin/sudo");
    assert_eq!(
        wrapped.args,
        vec!["-A", "--", "apt-get", "install", "-y", tricky_arg]
    );
}

#[test]
fn escalation_handles_windows_uac_flatpak_and_user_cancel() {
    // Windows UAC fallback
    let probe_win = FakeProbe::new(TargetPlatform::Windows, &[]);
    let exec_win = FakeExecutor::with_direct(vec![Ok(ProcessOutput {
        status: 5,
        stdout: Vec::new(),
        stderr: b"Access is denied. The requested operation requires elevation.".to_vec(),
    })]);
    let spec = build_winget_command("Microsoft.PowerToys", true);
    let out = run_with_escalation_using(&spec, &probe_win, &exec_win).unwrap();
    assert!(out.escalated);
    assert_eq!(out.method, PrivilegeMethod::WindowsUac);
    assert_eq!(exec_win.uac_calls.lock().unwrap().len(), 1);

    // Polkit user cancel (exit 126)
    let probe_linux = FakeProbe::new(TargetPlatform::Linux, &[("pkexec", "/usr/bin/pkexec")]);
    let exec_cancel = FakeExecutor::with_direct(vec![
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        )),
        Ok(ProcessOutput {
            status: 126,
            stdout: Vec::new(),
            stderr: b"Error executing command as another user: Request dismissed".to_vec(),
        }),
    ]);
    let err = run_with_escalation_using(&spec, &probe_linux, &exec_cancel).unwrap_err();
    assert!(matches!(err, EscalationError::UserCancelled));

    // Windows argv quoting
    assert_eq!(quote_windows_arg("simple"), "simple");
    assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
    assert_eq!(quote_windows_arg(r#"a"b\c\"#), r#""a\"b\c\\""#);
    assert_eq!(
        encode_windows_parameters(&["install".into(), "My App".into()]),
        "install \"My App\""
    );
    assert!(is_permission_denied_output(1, b"Permission denied", b""));
    assert!(!is_permission_denied_output(0, b"Permission denied", b""));
}

// ============================================================================
// Windows Apps (Registry + AppxManifest.xml) tests
// ============================================================================

#[test]
fn windows_apps_normalizes_registry_and_scans_appx_manifests() {
    let entries = vec![
        WindowsRegistryAppEntry {
            registry_key: "{7-Zip}".into(),
            hive: "HKLM".into(),
            display_name: "7-Zip 24.09 (x64)".into(),
            display_version: Some("24.09".into()),
            publisher: Some("Igor Pavlov".into()),
            install_location: Some(r"C:\Program Files\7-Zip".into()),
            url_info_about: Some("https://www.7-zip.org/".into()),
            system_component: false,
            release_type: None,
            parent_key_name: None,
        },
        WindowsRegistryAppEntry {
            registry_key: "KB5044284".into(),
            hive: "HKLM".into(),
            display_name: "Security Update for Windows (KB5044284)".into(),
            display_version: Some("1.0".into()),
            publisher: Some("Microsoft".into()),
            install_location: None,
            url_info_about: None,
            system_component: false,
            release_type: Some("Security Update".into()),
            parent_key_name: None,
        },
        WindowsRegistryAppEntry {
            registry_key: "SysComp".into(),
            hive: "HKLM".into(),
            display_name: "Hidden System Component".into(),
            display_version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            url_info_about: None,
            system_component: true,
            release_type: None,
            parent_key_name: None,
        },
    ];
    let normalized = normalize_registry_entries(&entries);
    assert_eq!(normalized.len(), 1);
    assert_eq!(normalized[0].id, "{7-Zip}");
    assert_eq!(normalized[0].version, "24.09");
    assert_eq!(
        normalized[0].metadata.get("publisher").map(String::as_str),
        Some("Igor Pavlov")
    );

    let temp = tempfile::tempdir().unwrap();
    let pkg_dir = temp
        .path()
        .join("Microsoft.WindowsTerminal_1.21.3231.0_x64");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("AppxManifest.xml"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Microsoft.WindowsTerminal"
            Publisher="CN=Microsoft Corporation"
            Version="1.21.3231.0"
            ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>Windows Terminal</DisplayName>
    <PublisherDisplayName>Microsoft Corporation</PublisherDisplayName>
  </Properties>
</Package>"#,
    )
    .unwrap();
    fs::write(
        temp.path().join("registry_entries.json"),
        serde_json::to_string(&entries).unwrap(),
    )
    .unwrap();

    let appx = scan_appx_manifests(temp.path()).unwrap();
    assert_eq!(appx.len(), 1);
    assert_eq!(appx[0].id, "Microsoft.WindowsTerminal");
    assert_eq!(appx[0].name, "Windows Terminal");
    assert_eq!(appx[0].version, "1.21.3231.0");
    assert_eq!(appx[0].architecture.as_deref(), Some("x64"));

    let combined = list_installed_windows_apps(Some(temp.path())).unwrap();
    assert_eq!(combined.len(), 2);
}

// ============================================================================
// WinGet SQLite DB tests
// ============================================================================

#[test]
fn winget_reads_official_normalized_sqlite_schema_and_checks_candidates() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("installed.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE ids (rowid INTEGER PRIMARY KEY, id TEXT NOT NULL);
         CREATE TABLE names (rowid INTEGER PRIMARY KEY, name TEXT NOT NULL);
         CREATE TABLE versions (rowid INTEGER PRIMARY KEY, version TEXT NOT NULL);
         CREATE TABLE manifest (id INTEGER NOT NULL, name INTEGER NOT NULL, version INTEGER NOT NULL);
         INSERT INTO ids VALUES (1, 'Git.Git'), (2, 'Mozilla.Firefox');
         INSERT INTO names VALUES (1, 'Git'), (2, 'Mozilla Firefox');
         INSERT INTO versions VALUES (1, '2.47.1'), (2, '133.0.3');
         INSERT INTO manifest VALUES (1, 1, 1), (2, 2, 2);",
    )
    .unwrap();
    drop(conn);

    let pkgs = read_winget_sqlite_db(&db_path).unwrap();
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs[0].id, "Git.Git");
    assert_eq!(pkgs[0].version, "2.47.1");
    assert_eq!(pkgs[1].id, "Mozilla.Firefox");
    assert_eq!(pkgs[1].version, "133.0.3");

    let listed = list_installed_winget(Some(temp.path())).unwrap();
    assert_eq!(listed.len(), 2);

    let candidates = check_winget_candidates("git.git", Some(temp.path())).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].version, "2.47.1");
}

// ============================================================================
// Scoop direct JSON tests
// ============================================================================

#[test]
fn scoop_reads_installed_manifests_and_bucket_catalogs() {
    let temp = tempfile::tempdir().unwrap();
    let app_cur = temp.path().join("apps").join("ripgrep").join("current");
    fs::create_dir_all(&app_cur).unwrap();
    fs::write(
        app_cur.join("manifest.json"),
        r#"{
          "version": "14.1.0",
          "description": "Fast regex search tool",
          "homepage": "https://github.com/BurntSushi/ripgrep"
        }"#,
    )
    .unwrap();
    fs::write(
        app_cur.join("install.json"),
        r#"{ "bucket": "main", "architecture": "64bit" }"#,
    )
    .unwrap();

    let bucket_dir = temp.path().join("buckets").join("main").join("bucket");
    fs::create_dir_all(&bucket_dir).unwrap();
    fs::write(
        bucket_dir.join("ripgrep.json"),
        r#"{
          "version": "14.1.1",
          "description": "Fast regex search tool",
          "homepage": "https://github.com/BurntSushi/ripgrep",
          "architecture": {
            "64bit": {
              "url": "https://example.invalid/ripgrep-14.1.1-x86_64.zip",
              "hash": "abcdef1234567890"
            }
          }
        }"#,
    )
    .unwrap();

    let installed = list_installed_scoop(Some(temp.path())).unwrap();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].id, "ripgrep");
    assert_eq!(installed[0].version, "14.1.0");
    assert_eq!(installed[0].architecture.as_deref(), Some("64bit"));
    assert_eq!(
        installed[0].metadata.get("bucket").map(String::as_str),
        Some("main")
    );

    let candidates = check_scoop_candidates("main/ripgrep", Some(temp.path())).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].version, "14.1.1");
    assert_eq!(
        candidates[0].download_url.as_deref(),
        Some("https://example.invalid/ripgrep-14.1.1-x86_64.zip")
    );
    assert_eq!(candidates[0].sha256.as_deref(), Some("abcdef1234567890"));
}

// ============================================================================
// Chocolatey .nuspec + OData v2 API tests
// ============================================================================

#[test]
fn chocolatey_parses_nuspec_xml_and_odata_feed() {
    let temp = tempfile::tempdir().unwrap();
    let pkg_dir = temp.path().join("lib").join("git.install");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("git.install.nuspec"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>git.install</id>
    <version>2.47.0</version>
    <title>Git (Install)</title>
    <authors>Johannes Schindelin, Junio C Hamano</authors>
    <projectUrl>https://git-scm.com/</projectUrl>
    <description>Git for Windows</description>
  </metadata>
</package>"#,
    )
    .unwrap();

    let installed = list_installed_chocolatey(Some(temp.path())).unwrap();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].id, "git.install");
    assert_eq!(installed[0].name, "Git (Install)");
    assert_eq!(installed[0].version, "2.47.0");
    assert_eq!(
        installed[0].homepage.as_deref(),
        Some("https://git-scm.com/")
    );

    let odata_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata"
      xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices">
  <entry>
    <title>git.install</title>
    <content type="application/zip" src="https://community.chocolatey.org/api/v2/package/git.install/2.47.0" />
    <m:properties>
      <d:Id>git.install</d:Id>
      <d:Version>2.47.0</d:Version>
      <d:IsLatestVersion m:type="Edm.Boolean">false</d:IsLatestVersion>
    </m:properties>
  </entry>
  <entry>
    <title>git.install</title>
    <content type="application/zip" src="https://community.chocolatey.org/api/v2/package/git.install/2.47.1" />
    <m:properties>
      <d:Id>git.install</d:Id>
      <d:Title>Git (Install)</d:Title>
      <d:Version>2.47.1</d:Version>
      <d:IsLatestVersion m:type="Edm.Boolean">true</d:IsLatestVersion>
      <d:PackageHash>HASH2471==</d:PackageHash>
      <d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm>
      <d:ProjectUrl>https://git-scm.com/</d:ProjectUrl>
    </m:properties>
  </entry>
</feed>"#;

    let candidates = parse_chocolatey_odata_feed(odata_xml).unwrap();
    assert_eq!(candidates.len(), 2);
    // Latest version is sorted first!
    assert_eq!(candidates[0].version, "2.47.1");
    assert_eq!(
        candidates[0].download_url.as_deref(),
        Some("https://community.chocolatey.org/api/v2/package/git.install/2.47.1")
    );
    assert_eq!(candidates[0].sha256.as_deref(), Some("HASH2471=="));

    // Also test live HTTP path against a local loopback server
    let server_url = spawn_one_shot_http_server(odata_xml, "application/atom+xml");
    let fetched = check_chocolatey_candidates("git.install", Some(&server_url)).unwrap();
    assert_eq!(fetched[0].version, "2.47.1");
}

// ============================================================================
// MSYS2 pacman local DB desc tests
// ============================================================================

#[test]
fn msys2_parses_pacman_local_desc_database() {
    let temp = tempfile::tempdir().unwrap();
    let local_dir = temp
        .path()
        .join("var")
        .join("lib")
        .join("pacman")
        .join("local");
    let gcc_dir = local_dir.join("mingw-w64-x86_64-gcc-14.2.0-1");
    fs::create_dir_all(&gcc_dir).unwrap();
    let desc = "%NAME%\nmingw-w64-x86_64-gcc\n\n%VERSION%\n14.2.0-1\n\n%DESC%\nGNU Compiler Collection (mingw-w64)\n\n%URL%\nhttps://gcc.gnu.org/\n\n%ARCH%\nany\n\n%DEPENDS%\nmingw-w64-x86_64-binutils\nmingw-w64-x86_64-crt\n";
    fs::write(gcc_dir.join("desc"), desc).unwrap();

    let parsed = parse_pacman_desc(desc, Some(&gcc_dir)).unwrap();
    assert_eq!(parsed.id, "mingw-w64-x86_64-gcc");
    assert_eq!(parsed.version, "14.2.0-1");
    assert_eq!(parsed.homepage.as_deref(), Some("https://gcc.gnu.org/"));
    assert_eq!(parsed.architecture.as_deref(), Some("any"));
    assert!(parsed.metadata["depends"].contains("binutils"));

    let listed = list_installed_msys2(Some(temp.path())).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].provider, PackageManagerKind::Msys2);
    assert_eq!(listed[0].version, "14.2.0-1");

    let cmd = build_msys2_command("mingw-w64-x86_64-gcc", false);
    assert_eq!(cmd.program, "pacman");
    assert_eq!(cmd.args, vec!["-S", "--noconfirm", "mingw-w64-x86_64-gcc"]);
}

// ============================================================================
// macOS Apps (XML + binary Info.plist) tests
// ============================================================================

#[test]
fn macos_apps_parses_xml_and_binary_info_plists_including_nested_bundles() {
    let temp = tempfile::tempdir().unwrap();

    // 1. XML Info.plist
    let safari_contents = temp.path().join("Visual Studio Code.app").join("Contents");
    fs::create_dir_all(&safari_contents).unwrap();
    fs::write(
        safari_contents.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.microsoft.VSCode</string>
  <key>CFBundleDisplayName</key>
  <string>Visual Studio Code</string>
  <key>CFBundleShortVersionString</key>
  <string>1.96.2</string>
  <key>CFBundleVersion</key>
  <string>1.96.2</string>
  <key>LSMinimumSystemVersion</key>
  <string>10.15</string>
</dict>
</plist>"#,
    )
    .unwrap();

    // 2. Binary Info.plist inside a nested Utilities/ folder
    let nested_contents = temp
        .path()
        .join("Utilities")
        .join("iTerm.app")
        .join("Contents");
    fs::create_dir_all(&nested_contents).unwrap();
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.googlecode.iterm2".into()),
    );
    dict.insert("CFBundleName".into(), plist::Value::String("iTerm2".into()));
    dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("3.5.10".into()),
    );
    plist::Value::Dictionary(dict)
        .to_file_binary(nested_contents.join("Info.plist"))
        .unwrap();

    let apps = scan_macos_applications_dir(temp.path(), 2).unwrap();
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].id, "com.googlecode.iterm2");
    assert_eq!(apps[0].version, "3.5.10");
    assert_eq!(apps[1].id, "com.microsoft.VSCode");
    assert_eq!(apps[1].name, "Visual Studio Code");
    assert_eq!(apps[1].version, "1.96.2");

    let listed = list_installed_macos_apps(Some(temp.path())).unwrap();
    assert_eq!(listed.len(), 2);
}

// ============================================================================
// Homebrew (macOS Cellar/Caskroom + Linuxbrew Cellar + JSON API) tests
// ============================================================================

#[test]
fn homebrew_scans_macos_cellar_caskroom_and_linuxbrew_prefix_and_parses_api() {
    // Default prefix list includes both macOS and Linuxbrew prefixes
    let default_prefixes = resolve_homebrew_prefixes(None);
    assert!(default_prefixes.contains(&PathBuf::from("/opt/homebrew")));
    assert!(default_prefixes.contains(&PathBuf::from("/usr/local")));
    assert!(default_prefixes.contains(&PathBuf::from("/home/linuxbrew/.linuxbrew")));

    // Simulate a Linuxbrew prefix (Cellar only, no Caskroom)
    let linuxbrew = tempfile::tempdir().unwrap();
    let rg_ver = linuxbrew
        .path()
        .join("Cellar")
        .join("ripgrep")
        .join("14.1.1");
    fs::create_dir_all(&rg_ver).unwrap();
    fs::write(
        rg_ver.join("INSTALL_RECEIPT.json"),
        r#"{
          "homebrew_version": "4.4.12",
          "installed_on_request": true,
          "arch": "x86_64",
          "source": {
            "tap": "homebrew/core",
            "versions": { "stable": "14.1.1" }
          }
        }"#,
    )
    .unwrap();

    let linux_pkgs = scan_homebrew_prefix(linuxbrew.path()).unwrap();
    assert_eq!(linux_pkgs.len(), 1);
    assert_eq!(linux_pkgs[0].id, "ripgrep");
    assert_eq!(linux_pkgs[0].version, "14.1.1");
    assert_eq!(linux_pkgs[0].architecture.as_deref(), Some("x86_64"));
    assert_eq!(
        linux_pkgs[0].metadata.get("tap").map(String::as_str),
        Some("homebrew/core")
    );

    // Simulate a macOS Homebrew prefix with both Cellar and Caskroom
    let macbrew = tempfile::tempdir().unwrap();
    let jq_ver = macbrew.path().join("Cellar").join("jq").join("1.7.1");
    fs::create_dir_all(&jq_ver).unwrap();
    let cask_ver = macbrew
        .path()
        .join("Caskroom")
        .join("visual-studio-code")
        .join("1.96.2");
    fs::create_dir_all(&cask_ver).unwrap();
    fs::create_dir_all(
        macbrew
            .path()
            .join("Caskroom")
            .join("visual-studio-code")
            .join(".metadata")
            .join("1.96.2"),
    )
    .unwrap();

    let mac_pkgs = list_installed_homebrew(Some(macbrew.path())).unwrap();
    assert_eq!(mac_pkgs.len(), 2);
    assert_eq!(mac_pkgs[0].id, "cask:visual-studio-code");
    assert_eq!(mac_pkgs[0].version, "1.96.2");
    assert_eq!(mac_pkgs[1].id, "jq");
    assert_eq!(mac_pkgs[1].version, "1.7.1");

    // Formula & Cask JSON API parsing + live loopback server check
    let formula_json = r#"{
      "name": "ripgrep",
      "tap": "homebrew/core",
      "desc": "Search tool like grep and The Silver Searcher",
      "homepage": "https://github.com/BurntSushi/ripgrep",
      "versions": { "stable": "14.1.1" },
      "revision": 0,
      "urls": {
        "stable": {
          "url": "https://github.com/BurntSushi/ripgrep/archive/14.1.1.tar.gz",
          "checksum": "deadbeef"
        }
      }
    }"#;
    let formula = parse_homebrew_formula_json(formula_json).unwrap();
    assert_eq!(formula.id, "ripgrep");
    assert_eq!(formula.version, "14.1.1");
    assert_eq!(formula.sha256.as_deref(), Some("deadbeef"));

    let cask_json = r#"{
      "token": "visual-studio-code",
      "name": ["Microsoft Visual Studio Code", "VS Code"],
      "desc": "Open-source code editor",
      "homepage": "https://code.visualstudio.com/",
      "url": "https://update.code.visualstudio.com/1.96.2/darwin-arm64/stable",
      "version": "1.96.2",
      "sha256": "cafebabe"
    }"#;
    let cask = parse_homebrew_cask_json(cask_json).unwrap();
    assert_eq!(cask.id, "cask:visual-studio-code");
    assert_eq!(cask.name, "Microsoft Visual Studio Code");
    assert_eq!(cask.version, "1.96.2");

    let server_url = spawn_one_shot_http_server(formula_json, "application/json");
    let fetched = check_homebrew_candidates("ripgrep", None, Some(&server_url)).unwrap();
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].version, "14.1.1");

    let brew_cmd = build_homebrew_command("cask:visual-studio-code", false, true);
    assert_eq!(brew_cmd.program, "brew");
    assert_eq!(
        brew_cmd.args,
        vec!["upgrade", "--cask", "visual-studio-code"]
    );
}

// ============================================================================
// JSON-RPC dispatch tests
// ============================================================================

#[test]
fn platform_packages_json_rpc_lists_and_checks_providers() {
    let temp = tempfile::tempdir().unwrap();
    let scoop_root = temp.path().join("scoop");
    let cur = scoop_root.join("apps").join("fd").join("current");
    fs::create_dir_all(&cur).unwrap();
    fs::write(cur.join("manifest.json"), r#"{ "version": "10.2.0" }"#).unwrap();

    let resp_raw = handle_json_rpc_at(
        temp.path(),
        &json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "platform.packages.list",
            "params": {
                "provider": "scoop",
                "root": scoop_root.to_string_lossy(),
            }
        })
        .to_string(),
    );
    let resp: Value = serde_json::from_str(&resp_raw).unwrap();
    assert_eq!(resp["id"], 42);
    assert_eq!(resp["result"]["provider"], "scoop");
    assert_eq!(resp["result"]["packages"][0]["id"], "fd");
    assert_eq!(resp["result"]["packages"][0]["version"], "10.2.0");
}

fn spawn_one_shot_http_server(body: &str, content_type: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = body.to_owned();
    let content_type = content_type.to_owned();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0_u8; 4096];
            let _ = stream.read(&mut req_buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}
