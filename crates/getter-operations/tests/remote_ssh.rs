//! Tests for SSH remote update checks.

use getter_operations::remote_ssh::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn target(os: RemoteOs, arch: RemoteArch) -> Target {
    Target { os, arch }
}

#[test]
fn uname_matrix_maps_os_and_arch_aliases() {
    let cases = [
        ("Linux\nx86_64\n", RemoteOs::Linux, RemoteArch::X86_64),
        ("Linux\naarch64\n", RemoteOs::Linux, RemoteArch::Aarch64),
        ("Darwin\narm64\n", RemoteOs::Macos, RemoteArch::Aarch64),
        ("Darwin\nx86_64\n", RemoteOs::Macos, RemoteArch::X86_64),
        ("FreeBSD\namd64\n", RemoteOs::Freebsd, RemoteArch::X86_64),
        ("FreeBSD\narm64\n", RemoteOs::Freebsd, RemoteArch::Aarch64),
        (
            "MINGW64_NT-10.0-22631\nx86_64\n",
            RemoteOs::Windows,
            RemoteArch::X86_64,
        ),
        (
            "MSYS_NT-10.0\nx86_64\n",
            RemoteOs::Windows,
            RemoteArch::X86_64,
        ),
    ];
    for (stdout, os, arch) in cases {
        assert_eq!(
            parse_uname_output(stdout),
            Some(target(os, arch)),
            "{stdout:?}"
        );
    }
    assert_eq!(
        parse_uname_output("'uname' is not recognized as an internal or external command\n"),
        None
    );
    assert_eq!(parse_uname_output("Linux\ni686\n"), None);
    assert_eq!(parse_uname_output("SunOS\nsun4v\n"), None);
}

#[test]
fn windows_probe_handles_cmd_and_powershell_output() {
    assert_eq!(
        parse_windows_probe_output("Windows_NT\r\nAMD64\r\n%PROCESSOR_ARCHITEW6432%\r\n"),
        Some(target(RemoteOs::Windows, RemoteArch::X86_64))
    );
    assert_eq!(
        parse_windows_probe_output("Windows_NT\r\nARM64\r\n"),
        Some(target(RemoteOs::Windows, RemoteArch::Aarch64))
    );
    // 32-bit shell on 64-bit Windows reports the real architecture in W6432.
    assert_eq!(
        parse_windows_probe_output("Windows_NT\nX86\nAMD64\n"),
        Some(target(RemoteOs::Windows, RemoteArch::X86_64))
    );
    // PowerShell output.
    assert_eq!(
        parse_windows_probe_output("Windows_NT\nAMD64\n\n"),
        Some(target(RemoteOs::Windows, RemoteArch::X86_64))
    );
    // Unexpanded PowerShell variables are not a Windows cmd probe result.
    assert_eq!(
        parse_windows_probe_output("$env:OS\n$env:PROCESSOR_ARCHITECTURE\n"),
        None
    );
}

#[test]
fn cache_paths_follow_directories_conventions() {
    let env = |home: &str, xdg: Option<&str>, local: Option<&str>| CacheEnv {
        home: Some(home.to_owned()),
        xdg_cache_home: xdg.map(str::to_owned),
        local_app_data: local.map(str::to_owned),
    };
    assert_eq!(
        platform_cache_base(RemoteOs::Linux, &env("/home/ann", None, None)).unwrap(),
        "/home/ann/.cache"
    );
    assert_eq!(
        platform_cache_base(
            RemoteOs::Linux,
            &env("/home/ann", Some("/var/cache/ann"), None)
        )
        .unwrap(),
        "/var/cache/ann"
    );
    // Relative XDG_CACHE_HOME is ignored, as the XDG spec requires.
    assert_eq!(
        platform_cache_base(RemoteOs::Linux, &env("/home/ann", Some("relative"), None)).unwrap(),
        "/home/ann/.cache"
    );
    assert_eq!(
        platform_cache_base(RemoteOs::Freebsd, &env("/home/bob", None, None)).unwrap(),
        "/home/bob/.cache"
    );
    assert_eq!(
        platform_cache_base(RemoteOs::Freebsd, &env("/home/bob", Some("/tmp/xdg"), None)).unwrap(),
        "/tmp/xdg"
    );
    assert_eq!(
        platform_cache_base(RemoteOs::Macos, &env("/Users/cat", Some("/tmp/xdg"), None)).unwrap(),
        "/Users/cat/Library/Caches"
    );
    assert_eq!(
        platform_cache_base(
            RemoteOs::Windows,
            &env(
                "C:\\Users\\dan",
                None,
                Some("C:\\Users\\dan\\AppData\\Local")
            )
        )
        .unwrap(),
        "C:\\Users\\dan\\AppData\\Local"
    );
    assert!(platform_cache_base(RemoteOs::Windows, &env("C:\\Users\\dan", None, None)).is_err());
}

#[test]
fn local_cache_dir_comes_from_directories_crate() {
    let expected = directories::BaseDirs::new()
        .unwrap()
        .cache_dir()
        .join("upa")
        .join("getter");
    assert_eq!(local_upa_cache_dir().unwrap(), expected);
    assert!(expected.ends_with("upa/getter"));
}

fn elf(machine: u16, osabi: u8) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[7] = osabi;
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b
}

fn macho(cpu: u32) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    b[4..8].copy_from_slice(&cpu.to_le_bytes());
    b
}

fn pe(machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; 0x80];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x40;
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
    b
}

#[test]
fn binary_headers_identify_target() {
    assert_eq!(
        inspect_binary_target(&elf(62, 0)),
        Some(target(RemoteOs::Linux, RemoteArch::X86_64))
    );
    assert_eq!(
        inspect_binary_target(&elf(183, 0)),
        Some(target(RemoteOs::Linux, RemoteArch::Aarch64))
    );
    assert_eq!(
        inspect_binary_target(&elf(62, 9)),
        Some(target(RemoteOs::Freebsd, RemoteArch::X86_64))
    );
    assert_eq!(
        inspect_binary_target(&macho(0x0100_000c)),
        Some(target(RemoteOs::Macos, RemoteArch::Aarch64))
    );
    assert_eq!(
        inspect_binary_target(&macho(0x0100_0007)),
        Some(target(RemoteOs::Macos, RemoteArch::X86_64))
    );
    assert_eq!(
        inspect_binary_target(&pe(0x8664)),
        Some(target(RemoteOs::Windows, RemoteArch::X86_64))
    );
    assert_eq!(
        inspect_binary_target(&pe(0xaa64)),
        Some(target(RemoteOs::Windows, RemoteArch::Aarch64))
    );
    assert_eq!(inspect_binary_target(b"#!/bin/sh\n"), None);
}

#[test]
fn cross_os_and_cross_arch_never_reuse_local_binary() {
    let linux_x64 = target(RemoteOs::Linux, RemoteArch::X86_64);
    let linux_arm = target(RemoteOs::Linux, RemoteArch::Aarch64);
    let mac_arm = target(RemoteOs::Macos, RemoteArch::Aarch64);
    let win_x64 = target(RemoteOs::Windows, RemoteArch::X86_64);
    let win_arm = target(RemoteOs::Windows, RemoteArch::Aarch64);
    let fbsd_x64 = target(RemoteOs::Freebsd, RemoteArch::X86_64);

    assert!(can_reuse_local_binary(Some(linux_x64), linux_x64));
    // macOS arm64 -> Linux x86_64
    assert!(!can_reuse_local_binary(Some(mac_arm), linux_x64));
    // Linux x86_64 -> Windows arm64
    assert!(!can_reuse_local_binary(Some(linux_x64), win_arm));
    // Windows x86_64 -> FreeBSD amd64
    assert!(!can_reuse_local_binary(Some(win_x64), fbsd_x64));
    // Same OS, different arch
    assert!(!can_reuse_local_binary(Some(linux_x64), linux_arm));
    // Same arch, different OS
    assert!(!can_reuse_local_binary(Some(linux_x64), fbsd_x64));
    assert!(!can_reuse_local_binary(None, linux_x64));

    assert_eq!(win_arm.binary_name(), "getter.exe");
    assert_eq!(win_arm.asset_name(), "getter-windows-aarch64.exe");
    assert_eq!(fbsd_x64.asset_name(), "getter-freebsd-x86_64");
    assert_eq!(mac_arm.label(), "macos-aarch64");
}

struct MapFetcher(BTreeMap<String, Vec<u8>>);

impl ReleaseFetcher for MapFetcher {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, RemoteError> {
        self.0
            .get(url)
            .cloned()
            .ok_or_else(|| RemoteError::new("binary_unavailable", format!("404 {url}")))
    }
}

#[test]
fn binary_selection_prefers_local_only_for_same_target_and_verifies_downloads() {
    let tmp = tempfile::tempdir().unwrap();
    let local_exe = tmp.path().join("getter");
    let local = local_target().unwrap();
    let local_bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    // The test harness is a native binary for the local target.
    assert_eq!(inspect_binary_target(&local_bytes), Some(local));
    std::fs::write(&local_exe, &local_bytes).unwrap();

    let other_os = if local.os == RemoteOs::Windows {
        RemoteOs::Linux
    } else {
        RemoteOs::Windows
    };
    let foreign = target(other_os, local.arch);
    let foreign_bytes = if other_os == RemoteOs::Windows {
        pe(0x8664)
    } else {
        elf(62, 0)
    };
    let foreign_bytes = if local.arch == RemoteArch::Aarch64 {
        if other_os == RemoteOs::Windows {
            pe(0xaa64)
        } else {
            elf(183, 0)
        }
    } else {
        foreign_bytes
    };

    let base = "https://example.invalid/releases";
    let mut map = BTreeMap::new();
    map.insert(
        format!("{base}/v{GETTER_VERSION}/SHA256SUMS"),
        format!("{}  {}\n", sha256_hex(&foreign_bytes), foreign.asset_name()).into_bytes(),
    );
    map.insert(
        format!("{base}/v{GETTER_VERSION}/{}", foreign.asset_name()),
        foreign_bytes.clone(),
    );
    let fetcher = MapFetcher(map);
    let cache = tmp.path().join("cache");

    // Same target: local executable is reused even if a release exists.
    let same = resolve_binary(
        local,
        Some(local),
        Some(&local_exe),
        None,
        &cache,
        GETTER_VERSION,
        base,
        &fetcher,
    )
    .unwrap();
    assert_eq!(same.source, BinarySource::LocalExecutable);

    // Cross-OS: the local executable must not be used; download and verify instead.
    let cross = resolve_binary(
        foreign,
        Some(local),
        Some(&local_exe),
        None,
        &cache,
        GETTER_VERSION,
        base,
        &fetcher,
    )
    .unwrap();
    assert_eq!(cross.source, BinarySource::ReleaseDownload);
    assert_eq!(cross.bytes, foreign_bytes);

    // Second time it comes from the local download cache.
    let cached = resolve_binary(
        foreign,
        Some(local),
        Some(&local_exe),
        None,
        &cache,
        GETTER_VERSION,
        base,
        &fetcher,
    )
    .unwrap();
    assert_eq!(cached.source, BinarySource::LocalDownloadCache);

    // Corrupt checksum is rejected.
    let cache2 = tmp.path().join("cache2");
    let mut bad = BTreeMap::new();
    bad.insert(
        format!("{base}/v{GETTER_VERSION}/SHA256SUMS"),
        format!("{}  {}\n", "0".repeat(64), foreign.asset_name()).into_bytes(),
    );
    bad.insert(
        format!("{base}/v{GETTER_VERSION}/{}", foreign.asset_name()),
        foreign_bytes.clone(),
    );
    let err = resolve_binary(
        foreign,
        Some(local),
        Some(&local_exe),
        None,
        &cache2,
        GETTER_VERSION,
        base,
        &MapFetcher(bad),
    )
    .unwrap_err();
    assert_eq!(err.code, "checksum_mismatch");

    // No release available: structured error.
    let err = resolve_binary(
        foreign,
        Some(local),
        Some(&local_exe),
        None,
        &cache2,
        GETTER_VERSION,
        base,
        &MapFetcher(BTreeMap::new()),
    )
    .unwrap_err();
    assert_eq!(err.code, "binary_unavailable");

    // A binary directory with the wrong architecture is rejected.
    let dir = tmp.path().join("bins");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(foreign.asset_name()), &local_bytes).unwrap();
    let err = resolve_binary(
        foreign,
        Some(local),
        None,
        Some(&dir),
        &cache2,
        GETTER_VERSION,
        base,
        &MapFetcher(BTreeMap::new()),
    )
    .unwrap_err();
    assert_eq!(err.code, "binary_mismatch");
}

#[test]
fn remote_quoting_prevents_shell_injection() {
    let payload = "a'; touch /tmp/pwned; echo '";
    let posix = quote_remote_word(RemoteShell::Posix, payload).unwrap();
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!("printf %s {posix}"))
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), payload);
    let _ = posix;

    let ps = quote_remote_word(RemoteShell::Powershell, "x'; calc; '").unwrap();
    assert_eq!(ps, "'x''; calc; '''");

    // PowerShell literal strings keep shell metacharacters inert.
    assert_eq!(
        quote_remote_word(RemoteShell::PowershellViaCmd, "a & calc").unwrap(),
        "'a & calc'"
    );
    assert!(quote_remote_word(RemoteShell::Posix, "line\nbreak").is_err());

    let platform = RemotePlatform {
        target: target(RemoteOs::Linux, RemoteArch::X86_64),
        shell: RemoteShell::Posix,
    };
    let cmd = build_remote_getter_command(
        platform,
        "/home/a b/.cache/upa/getter/0.1.0/linux-x86_64/getter",
        "/home/a b/.cache/upa/getter/data",
        &["app".into(), "check".into(), "$(id)".into()],
    )
    .unwrap();
    assert_eq!(
        cmd,
        "'/home/a b/.cache/upa/getter/0.1.0/linux-x86_64/getter' '--data-dir' '/home/a b/.cache/upa/getter/data' '--json' 'app' 'check' '$(id)'"
    );

    let win = RemotePlatform {
        target: target(RemoteOs::Windows, RemoteArch::Aarch64),
        shell: RemoteShell::Powershell,
    };
    let cmd = build_remote_getter_command(
        win,
        "C:\\Users\\a\\AppData\\Local\\upa\\getter\\0.1.0\\windows-aarch64\\getter.exe",
        "C:\\Users\\a\\AppData\\Local\\upa\\getter\\data",
        &[],
    )
    .unwrap();
    assert!(cmd.starts_with("& 'C:\\Users\\a\\AppData\\Local"));
    assert!(cmd.ends_with("'--json' 'app' 'list'"));
}

#[test]
fn ssh_client_arguments_never_forward_or_listen() {
    let transport = SshTransport::new(
        SshTarget {
            host: "example.org".into(),
            port: Some(2222),
            user: Some("ann".into()),
        },
        None,
        None,
    )
    .unwrap();
    let args = transport.client_args();
    assert!(args
        .windows(2)
        .any(|w| w[0] == "-o" && w[1] == "ClearAllForwardings=yes"));
    assert!(args
        .windows(2)
        .any(|w| w[0] == "-o" && w[1] == "BatchMode=yes"));
    for forbidden in ["-L", "-R", "-D", "-w"] {
        assert!(!args.iter().any(|a| a == forbidden));
    }
    assert!(args.windows(2).any(|w| w[0] == "-p" && w[1] == "2222"));

    for host in ["-oProxyCommand=x", "a b", "user@host", ""] {
        assert!(SshTransport::new(
            SshTarget {
                host: host.into(),
                port: None,
                user: None,
            },
            None,
            None,
        )
        .is_err());
    }

    let argv = split_command_line("et 'a b'@host --").unwrap();
    assert_eq!(argv, vec!["et", "a b@host", "--"]);
    let custom =
        CustomCommandTransport::new(vec!["tailscale".into(), "ssh".into(), "ann@host".into()])
            .unwrap();
    assert_eq!(
        custom.argv_for("uname -s"),
        vec!["tailscale", "ssh", "ann@host", "uname -s"]
    );
    let placeholder = CustomCommandTransport::new(vec![
        "mosh".into(),
        "host".into(),
        "--".into(),
        "{command}".into(),
    ])
    .unwrap();
    assert_eq!(placeholder.argv_for("uname -s")[3], "uname -s");
    assert!(split_command_line("   ").is_err());
    assert!(CustomCommandTransport::new(vec!["-bad".into()]).is_err());
}

#[test]
fn hash_output_parsing() {
    let h = "a".repeat(64);
    assert_eq!(
        parse_hash_output(&format!("{h}  /x/getter\n")),
        Some(h.clone())
    );
    assert_eq!(parse_hash_output(&format!("{h}\n")), Some(h.clone()));
    let spaced: String = h.chars().flat_map(|c| [c, ' ']).collect();
    let certutil = format!(
        "SHA256 hash of file:\n{spaced}\nCertUtil: -hashfile command completed successfully.\n"
    );
    assert_eq!(parse_hash_output(&certutil), Some(h.clone()));
    assert_eq!(
        parse_hash_output("sha256sum: /x: No such file or directory"),
        None
    );
    assert_eq!(
        checksum_for_asset(
            &format!("{h} *getter-linux-x86_64\n"),
            "getter-linux-x86_64"
        ),
        Some(h)
    );
}

/// Mock transport that emulates a remote host with a POSIX or Windows shell.
struct MockRemote {
    platform: RemotePlatform,
    home: String,
    xdg: Option<String>,
    local_app_data: Option<String>,
    files: RefCell<BTreeMap<String, Vec<u8>>>,
    commands: RefCell<Vec<String>>,
    getter_stdout: String,
    fail_connect: Option<RemoteError>,
}

fn norm(path: &str) -> String {
    path.replace('\\', "/")
}

impl MockRemote {
    fn new(platform: RemotePlatform, getter_stdout: String) -> Self {
        Self {
            platform,
            home: "/home/remote".into(),
            xdg: None,
            local_app_data: Some("C:\\Users\\remote\\AppData\\Local".into()),
            files: RefCell::new(BTreeMap::new()),
            commands: RefCell::new(Vec::new()),
            getter_stdout,
            fail_connect: None,
        }
    }

    fn ok(stdout: String) -> ExecOutput {
        ExecOutput {
            status: Some(0),
            stdout: stdout.into_bytes(),
            stderr: String::new(),
        }
    }

    fn fail() -> ExecOutput {
        ExecOutput {
            status: Some(1),
            stdout: Vec::new(),
            stderr: "not found".into(),
        }
    }
}

fn unquote_last_path(command: &str) -> String {
    // Extract quoted paths from our generated commands.
    let mut paths = Vec::new();
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            let mut j = i + 1;
            let mut s = String::new();
            while j < chars.len() && chars[j] != c {
                s.push(chars[j]);
                j += 1;
            }
            paths.push(s);
            i = j + 1;
        } else {
            i += 1;
        }
    }
    paths.last().cloned().unwrap_or_default()
}

impl RemoteTransport for MockRemote {
    fn exec(&self, command: &str, stdin: Option<&[u8]>) -> Result<ExecOutput, RemoteError> {
        if let Some(err) = &self.fail_connect {
            return Err(err.clone());
        }
        let decoded;
        let command = if let Some(encoded) =
            command.strip_prefix("powershell -NoProfile -NonInteractive -EncodedCommand ")
        {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .unwrap();
            let units: Vec<u16> = bytes
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            decoded = String::from_utf16(&units).unwrap();
            decoded.as_str()
        } else {
            command
        };
        self.commands.borrow_mut().push(command.to_owned());
        if command.starts_with("cat > ")
            || command.starts_with("$in = [Console]::OpenStandardInput()")
        {
            let path = norm(&unquote_last_path(command));
            self.files
                .borrow_mut()
                .insert(path, stdin.unwrap_or(&[]).to_vec());
            return Ok(Self::ok(String::new()));
        }
        let shell = self.platform.shell;
        if command == "uname -s && uname -m" {
            if shell != RemoteShell::Posix {
                return Ok(Self::fail());
            }
            let (os, arch) = match self.platform.target.os {
                RemoteOs::Linux => ("Linux", "x86_64"),
                RemoteOs::Macos => ("Darwin", "arm64"),
                RemoteOs::Freebsd => ("FreeBSD", "amd64"),
                RemoteOs::Windows => ("MINGW64_NT-10.0", "x86_64"),
            };
            let arch = if self.platform.target.arch == RemoteArch::Aarch64 {
                if self.platform.target.os == RemoteOs::Macos {
                    "arm64"
                } else {
                    "aarch64"
                }
            } else {
                arch
            };
            return Ok(Self::ok(format!("{os}\n{arch}\n")));
        }
        if command.starts_with("echo %OS%") {
            if shell != RemoteShell::PowershellViaCmd {
                return Ok(Self::ok("$env:OS\n".into()));
            }
            let arch = if self.platform.target.arch == RemoteArch::Aarch64 {
                "ARM64"
            } else {
                "AMD64"
            };
            return Ok(Self::ok(format!(
                "Windows_NT\r\n{arch}\r\n%PROCESSOR_ARCHITEW6432%\r\n"
            )));
        }
        if command.contains("$env:OS") {
            if shell != RemoteShell::Powershell {
                return Ok(Self::fail());
            }
            let arch = if self.platform.target.arch == RemoteArch::Aarch64 {
                "ARM64"
            } else {
                "AMD64"
            };
            return Ok(Self::ok(format!("Windows_NT\n{arch}\n")));
        }
        if command.starts_with("printf '%s\\n' \"$HOME\"") {
            let xdg = self.xdg.clone().unwrap_or_default();
            return Ok(Self::ok(format!("{}\n{xdg}\n", self.home)));
        }
        if command == "echo %LOCALAPPDATA%" || command.contains("$env:LOCALAPPDATA") {
            return Ok(Self::ok(format!(
                "{}\n",
                self.local_app_data.clone().unwrap_or_default()
            )));
        }
        if command.starts_with("mkdir")
            || command.starts_with("if not exist")
            || command.starts_with("New-Item")
        {
            return Ok(Self::ok(String::new()));
        }
        if command.starts_with("chmod 700")
            || command.starts_with("mv -f")
            || command.starts_with("move /Y")
            || command.starts_with("Move-Item")
        {
            let mut files = self.files.borrow_mut();
            let parts: Vec<String> = {
                let mut v = Vec::new();
                let chars: Vec<char> = command.chars().collect();
                let mut i = 0;
                while i < chars.len() {
                    let c = chars[i];
                    if c == '\'' || c == '"' {
                        let mut j = i + 1;
                        let mut s = String::new();
                        while j < chars.len() && chars[j] != c {
                            s.push(chars[j]);
                            j += 1;
                        }
                        v.push(norm(&s));
                        i = j + 1;
                    } else {
                        i += 1;
                    }
                }
                v
            };
            if parts.len() >= 2 {
                let dest = parts.last().cloned().unwrap();
                if let Some(bytes) = files.remove(&parts[0]) {
                    files.insert(dest, bytes);
                }
            }
            return Ok(Self::ok(String::new()));
        }
        if command.starts_with("rm -f")
            || command.starts_with("del ")
            || command.starts_with("Remove-Item")
        {
            self.files
                .borrow_mut()
                .remove(&norm(&unquote_last_path(command)));
            return Ok(Self::ok(String::new()));
        }
        if command.contains("sha256")
            || command.contains("shasum")
            || command.contains("certutil")
            || command.contains("Get-FileHash")
        {
            let path = norm(&unquote_last_path(command));
            return match self.files.borrow().get(&path) {
                Some(bytes) => Ok(Self::ok(format!("{}  {path}\n", sha256_hex(bytes)))),
                None => Ok(Self::fail()),
            };
        }
        if command.contains("'--json'") || command.contains("\"--json\"") {
            if command.contains("'init'") || command.contains("\"init\"") {
                return Ok(Self::ok("{\"ok\":true}\n".into()));
            }
            return Ok(Self::ok(self.getter_stdout.clone()));
        }
        Ok(Self::fail())
    }
}

fn getter_cli_binary() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "getter-cli.exe"
    } else {
        "getter-cli"
    };
    let mut dir = std::env::current_exe().ok()?;
    while dir.pop() {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn real_getter_json(args: &[&str]) -> Option<String> {
    let bin = getter_cli_binary()?;
    let tmp = tempfile::tempdir().ok()?;
    let _ = Command::new(&bin)
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("init")
        .output()
        .ok()?;
    let out = Command::new(&bin)
        .arg("--data-dir")
        .arg(tmp.path())
        .arg("--json")
        .args(args)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn local_named_getter(dir: &Path) -> PathBuf {
    let path = dir.join("getter");
    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    path
}

#[test]
fn mock_transport_stages_and_parses_real_getter_json() {
    let Some(stdout) = real_getter_json(&["app", "list"]) else {
        eprintln!("getter-cli not built; run cargo test --workspace");
        return;
    };
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["command"], "app list");

    let tmp = tempfile::tempdir().unwrap();
    let local_bin = local_named_getter(tmp.path());
    let mock = MockRemote::new(
        RemotePlatform {
            target: local_target().unwrap(),
            shell: RemoteShell::Posix,
        },
        stdout.clone(),
    );
    let request = RemoteCheckRequest {
        local_binary: Some(local_bin),
        ..Default::default()
    };
    let result = run_remote_check_with_transport(
        &mock,
        &request,
        &tmp.path().join("cache"),
        &MapFetcher(BTreeMap::new()),
    )
    .unwrap();
    assert_eq!(result.output["command"], "app list");
    assert_eq!(result.output["data"]["apps"], serde_json::json!([]));
    assert!(!result.reused_staged);
    let expected_prefix = format!("/home/remote/.cache/upa/getter/{GETTER_VERSION}/linux-");
    assert!(
        result.staged_path.starts_with(&expected_prefix),
        "{}",
        result.staged_path
    );
    if local_target().unwrap().os == RemoteOs::Linux {
        assert_eq!(result.binary_source, BinarySource::LocalExecutable);
    }

    // Second run reuses the staged binary after SHA-256 verification.
    let again = run_remote_check_with_transport(
        &mock,
        &request,
        &tmp.path().join("cache"),
        &MapFetcher(BTreeMap::new()),
    )
    .unwrap();
    assert!(again.reused_staged);

    // Ephemeral removes the staged binary.
    let ephemeral = RemoteCheckRequest {
        ephemeral: true,
        ..request.clone()
    };
    let done = run_remote_check_with_transport(
        &mock,
        &ephemeral,
        &tmp.path().join("cache"),
        &MapFetcher(BTreeMap::new()),
    )
    .unwrap();
    assert!(!mock.files.borrow().contains_key(&done.staged_path));
}

#[test]
fn mock_windows_powershell_and_cmd_use_localappdata_and_exe_suffix() {
    let tmp = tempfile::tempdir().unwrap();
    for shell in [RemoteShell::PowershellViaCmd, RemoteShell::Powershell] {
        let mock = MockRemote::new(
            RemotePlatform {
                target: target(RemoteOs::Windows, RemoteArch::Aarch64),
                shell,
            },
            "{\"ok\":true,\"command\":\"app list\",\"data\":{\"apps\":[]}}\n".into(),
        );
        let bins = tmp.path().join(format!("bins-{shell:?}"));
        std::fs::create_dir_all(&bins).unwrap();
        std::fs::write(bins.join("getter-windows-aarch64.exe"), pe(0xaa64)).unwrap();
        let request = RemoteCheckRequest {
            binary_dir: Some(bins),
            ..Default::default()
        };
        let result = run_remote_check_with_transport(
            &mock,
            &request,
            &tmp.path().join(format!("cache-{shell:?}")),
            &MapFetcher(BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(
            result.staged_path,
            format!(
                "C:\\Users\\remote\\AppData\\Local\\upa\\getter\\{GETTER_VERSION}\\windows-aarch64\\getter.exe"
            )
        );
        assert_eq!(result.binary_source, BinarySource::LocalBinaryDir);
        assert_eq!(result.output["ok"], true);
    }
}

#[test]
fn mock_macos_and_freebsd_cache_roots_and_xdg_override() {
    let tmp = tempfile::tempdir().unwrap();
    let mac = MockRemote::new(
        RemotePlatform {
            target: target(RemoteOs::Macos, RemoteArch::Aarch64),
            shell: RemoteShell::Posix,
        },
        "{\"ok\":true}\n".into(),
    );
    let platform = detect_remote_platform(&mac).unwrap();
    assert_eq!(
        platform.target,
        target(RemoteOs::Macos, RemoteArch::Aarch64)
    );
    assert_eq!(
        resolve_remote_cache_root(&mac, platform, None).unwrap(),
        "/home/remote/Library/Caches/upa/getter"
    );

    let mut fbsd = MockRemote::new(
        RemotePlatform {
            target: target(RemoteOs::Freebsd, RemoteArch::X86_64),
            shell: RemoteShell::Posix,
        },
        "{\"ok\":true}\n".into(),
    );
    let platform = detect_remote_platform(&fbsd).unwrap();
    assert_eq!(
        resolve_remote_cache_root(&fbsd, platform, None).unwrap(),
        "/home/remote/.cache/upa/getter"
    );
    fbsd.xdg = Some("/var/xdg-cache".into());
    assert_eq!(
        resolve_remote_cache_root(&fbsd, platform, None).unwrap(),
        "/var/xdg-cache/upa/getter"
    );
    assert_eq!(
        resolve_remote_cache_root(&fbsd, platform, Some("/custom/upa/getter/")).unwrap(),
        "/custom/upa/getter"
    );
    let _ = tmp;
}

#[test]
fn transport_errors_are_structured() {
    let mut mock = MockRemote::new(
        RemotePlatform {
            target: target(RemoteOs::Linux, RemoteArch::X86_64),
            shell: RemoteShell::Posix,
        },
        String::new(),
    );
    mock.fail_connect = Some(RemoteError::new(
        "host_key_failed",
        "SSH host key verification failed",
    ));
    let err = detect_remote_platform(&mock).unwrap_err();
    assert_eq!(err.code, "host_key_failed");
}

#[test]
fn saved_hosts_round_trip_without_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let saved = upsert_remote_host(
        tmp.path(),
        RemoteHost {
            id: String::new(),
            label: String::new(),
            host: "build.example.org".into(),
            port: Some(2200),
            user: Some("ci".into()),
            credential_id: Some("cred_1".into()),
            remote_cache_dir: None,
            remote_data_dir: None,
            shell_command: None,
        },
    )
    .unwrap();
    assert_eq!(saved.id, "host_1");
    assert_eq!(saved.label, "build.example.org");
    let list = list_remote_hosts(tmp.path()).unwrap();
    assert_eq!(list, vec![saved]);
    let text = std::fs::read_to_string(tmp.path().join("etc/remote_hosts.json")).unwrap();
    assert!(!text.contains("PRIVATE KEY"));
    assert!(delete_remote_host(tmp.path(), "host_1").unwrap());
    assert!(list_remote_hosts(tmp.path()).unwrap().is_empty());

    let resp = handle_json_rpc_at(
        tmp.path(),
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"remote.hosts.upsert\",\"params\":{\"host\":\"h.example\"}}",
    );
    let value: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(value["result"]["host"]["host"], "h.example");
}

/// Local stand-in for a custom remote shell command (like `et host --`): runs
/// the last argument with the local POSIX shell, forwarding stdin.
fn fake_remote_shell_program(dir: &Path) -> PathBuf {
    let path = dir.join("fake-remote-shell");
    std::fs::write(
        &path,
        "#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[test]
fn custom_shell_command_stages_over_stdin_and_runs_all_operations() {
    if !cfg!(unix) || local_target() != Some(target(RemoteOs::Linux, RemoteArch::X86_64)) {
        return;
    }
    let Some(bin) = getter_cli_binary() else {
        panic!("getter-cli not built; run cargo test --workspace");
    };
    let tmp = tempfile::tempdir().unwrap();
    let program = fake_remote_shell_program(tmp.path());
    let remote_cache = tmp
        .path()
        .join("remote-home")
        .join(".cache")
        .join("upa")
        .join("getter");
    let local_bin = tmp.path().join("getter");
    std::fs::copy(&bin, &local_bin).unwrap();

    let operations: Vec<Vec<String>> = vec![
        vec!["app".into(), "list".into()],
        vec!["deps".into(), "app-misc/example".into()],
        vec!["depclean".into()],
        vec!["app".into(), "download".into(), "app-misc/example".into()],
        vec!["app".into(), "install".into(), "app-misc/example".into()],
    ];
    for args in operations {
        let transport = CustomCommandTransport::new(vec![program.display().to_string()]).unwrap();
        let request = RemoteCheckRequest {
            args: args.clone(),
            remote_cache_dir: Some(remote_cache.display().to_string()),
            local_binary: Some(local_bin.clone()),
            shell_command: Some(vec![program.display().to_string()]),
            ..Default::default()
        };
        let result = run_remote_check_with_transport(
            &transport,
            &request,
            &tmp.path().join("local-cache"),
            &MapFetcher(BTreeMap::new()),
        )
        .unwrap_or_else(|e| panic!("{args:?}: {e:?}"));
        assert_eq!(
            result.binary_source,
            BinarySource::LocalExecutable,
            "{args:?}"
        );
        assert!(
            result.output.get("ok").is_some(),
            "{args:?}: {}",
            result.output
        );
        assert!(result.output.get("command").is_some(), "{args:?}");
        let staged = remote_cache
            .join(GETTER_VERSION)
            .join("linux-x86_64")
            .join("getter");
        assert!(staged.is_file(), "staged binary missing for {args:?}");
        let bytes = std::fs::read(&staged).unwrap();
        assert_eq!(
            sha256_hex(&bytes),
            sha256_hex(&std::fs::read(&local_bin).unwrap())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }
}

#[test]
fn custom_shell_command_injection_in_getter_args_is_quoted() {
    if !cfg!(unix) {
        return;
    }
    let marker = std::env::temp_dir().join(format!("getter-remote-inject-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let payload = format!("x'; touch '{}'; echo '", marker.display());
    let platform = RemotePlatform {
        target: target(RemoteOs::Linux, RemoteArch::X86_64),
        shell: RemoteShell::Posix,
    };
    let cmd = build_remote_getter_command(platform, "/bin/echo", "/tmp/data", &[payload]).unwrap();
    let out = Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
    assert!(!marker.exists(), "injection executed");
    assert!(String::from_utf8_lossy(&out.stdout).contains("touch"));
}
