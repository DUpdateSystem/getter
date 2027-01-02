use flate2::write::GzEncoder;
use flate2::Compression;
use getter_operations::handle_json_rpc_at;
use getter_operations::platform_packages::homebrew::{
    homebrew_installation_at, parse_brew_info_json, rank_search_ids, scan_homebrew_prefix,
};
use getter_operations::platform_packages::native::parse_brew_outdated_json;
use getter_operations::privilege::{wrap_with_escalator, CommandSpec, PrivilegeEscalator};
use getter_operations::system_pkg::{
    apk, appman, apt, emerge, flatpak, freebsd_pkg, freebsd_ports, homebrew, nix, pacman, rpm,
    snap, validate_package_name, xbps, InstallScope, SystemPackageManager,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;

fn make_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (path, content) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, *content).unwrap();
        }
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).unwrap();
    gz.finish().unwrap()
}

fn build_rpm_header_blob(
    name: &str,
    epoch: Option<u32>,
    version: &str,
    release: &str,
    arch: &str,
    summary: &str,
    size: u32,
) -> Vec<u8> {
    let mut entries: Vec<(u32, u32, Vec<u8>, u32)> = Vec::new();
    let push_str = |entries: &mut Vec<(u32, u32, Vec<u8>, u32)>, tag: u32, s: &str| {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        entries.push((tag, rpm::RPM_STRING_TYPE, bytes, 1));
    };
    push_str(&mut entries, rpm::RPMTAG_NAME, name);
    push_str(&mut entries, rpm::RPMTAG_VERSION, version);
    push_str(&mut entries, rpm::RPMTAG_RELEASE, release);
    if let Some(ep) = epoch {
        entries.push((
            rpm::RPMTAG_EPOCH,
            rpm::RPM_INT32_TYPE,
            ep.to_be_bytes().to_vec(),
            1,
        ));
    }
    push_str(&mut entries, rpm::RPMTAG_SUMMARY, summary);
    entries.push((
        rpm::RPMTAG_SIZE,
        rpm::RPM_INT32_TYPE,
        size.to_be_bytes().to_vec(),
        1,
    ));
    push_str(&mut entries, rpm::RPMTAG_ARCH, arch);

    let mut store = Vec::new();
    let mut index = Vec::new();
    for (tag, ty, data, count) in entries {
        if ty == rpm::RPM_INT32_TYPE {
            while store.len() % 4 != 0 {
                store.push(0);
            }
        }
        let offset = store.len() as u32;
        store.extend_from_slice(&data);
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&ty.to_be_bytes());
        index.extend_from_slice(&offset.to_be_bytes());
        index.extend_from_slice(&count.to_be_bytes());
    }

    let nindex = (index.len() / 16) as u32;
    let hsize = store.len() as u32;
    let mut blob = Vec::new();
    blob.extend_from_slice(&nindex.to_be_bytes());
    blob.extend_from_slice(&hsize.to_be_bytes());
    blob.extend_from_slice(&index);
    blob.extend_from_slice(&store);
    blob
}

#[test]
fn apt_dpkg_direct_db_parses_status_and_packages_lists() {
    let dir = tempfile::tempdir().unwrap();
    let status_path = dir.path().join("status");
    fs::write(
        &status_path,
        r#"Package: ripgrep
Status: install ok installed
Priority: optional
Section: utils
Installed-Size: 4500
Architecture: amd64
Version: 14.1.0-1
Description: Recursively searches directories for a regex pattern
 ripgrep is a line-oriented search tool.

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0.0-1
"#,
    )
    .unwrap();

    let lists_dir = dir.path().join("lists");
    fs::create_dir_all(&lists_dir).unwrap();
    fs::write(
        lists_dir.join("deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages"),
        r#"Package: ripgrep
Version: 14.1.1-1
Architecture: amd64
"#,
    )
    .unwrap();

    let pkgs = apt::read_apt_packages(&status_path, &lists_dir).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "ripgrep");
    assert_eq!(pkgs[0].version, "14.1.0-1");
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("14.1.1-1"));
    assert!(pkgs[0].update_available);
    assert_eq!(pkgs[0].installed_size, Some(4500 * 1024));
    assert_eq!(pkgs[0].architecture.as_deref(), Some("amd64"));
}

#[test]
fn apk_direct_db_parses_installed_and_apkindex_tar_gz() {
    let dir = tempfile::tempdir().unwrap();
    let installed = dir.path().join("installed");
    fs::write(
        &installed,
        "P:busybox\nV:1.36.1-r15\nA:x86_64\nT:Size optimized toolbox\nI:950272\no:busybox\n\nP:curl\nV:8.5.0-r0\nA:x86_64\nT:URL retrieval utility\n",
    )
    .unwrap();

    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let apkindex = b"P:busybox\nV:1.36.1-r15\n\nP:curl\nV:8.7.1-r0\n\n";
    fs::write(
        cache_dir.join("APKINDEX.abc123.tar.gz"),
        make_tar_gz(&[("APKINDEX", apkindex)]),
    )
    .unwrap();

    let pkgs = apk::read_apk_packages(&installed, &cache_dir).unwrap();
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs[0].name, "busybox");
    assert!(!pkgs[0].update_available);
    assert_eq!(pkgs[1].name, "curl");
    assert_eq!(pkgs[1].candidate_version.as_deref(), Some("8.7.1-r0"));
    assert!(pkgs[1].update_available);
}

#[test]
fn rpm_direct_sqlite_parses_binary_header_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rpmdb.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)",
        [],
    )
    .unwrap();
    let blob1 = build_rpm_header_blob(
        "vim-enhanced",
        Some(2),
        "9.1.158",
        "1.fc40",
        "x86_64",
        "A version of the VIM editor",
        4_200_000,
    );
    let blob_gpg = build_rpm_header_blob("gpg-pubkey", None, "1234", "abcd", "noarch", "GPG", 0);
    conn.execute("INSERT INTO Packages (hnum, blob) VALUES (1, ?1)", [&blob1])
        .unwrap();
    conn.execute(
        "INSERT INTO Packages (hnum, blob) VALUES (2, ?1)",
        [&blob_gpg],
    )
    .unwrap();
    drop(conn);

    let pkgs = rpm::parse_rpmdb_sqlite(&db_path).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "vim-enhanced");
    assert_eq!(pkgs[0].version, "2:9.1.158-1.fc40");
    assert_eq!(pkgs[0].architecture.as_deref(), Some("x86_64"));
    assert_eq!(
        pkgs[0].description.as_deref(),
        Some("A version of the VIM editor")
    );
    assert_eq!(pkgs[0].installed_size, Some(4_200_000));
}

#[test]
fn emerge_direct_vdb_and_repo_ebuilds_skip_live_9999() {
    let dir = tempfile::tempdir().unwrap();
    let vdb = dir.path().join("pkg");
    let pkg_dir = vdb.join("sys-apps/ripgrep-14.1.0");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("PF"), "ripgrep-14.1.0\n").unwrap();
    fs::write(pkg_dir.join("SLOT"), "0\n").unwrap();
    fs::write(pkg_dir.join("REPOSITORY"), "gentoo\n").unwrap();
    fs::write(
        pkg_dir.join("DESCRIPTION"),
        "Fast line-oriented search tool\n",
    )
    .unwrap();
    fs::write(pkg_dir.join("SIZE"), "5120000\n").unwrap();

    let repos = dir.path().join("repos");
    let ebuild_dir = repos.join("gentoo/sys-apps/ripgrep");
    fs::create_dir_all(&ebuild_dir).unwrap();
    fs::write(ebuild_dir.join("ripgrep-14.1.0.ebuild"), "").unwrap();
    fs::write(ebuild_dir.join("ripgrep-14.1.1-r1.ebuild"), "").unwrap();
    fs::write(ebuild_dir.join("ripgrep-9999.ebuild"), "").unwrap();

    let pkgs = emerge::read_emerge_packages(&vdb, &repos).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "sys-apps/ripgrep");
    assert_eq!(pkgs[0].version, "14.1.0");
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("14.1.1-r1"));
    assert!(pkgs[0].update_available);
    assert_eq!(pkgs[0].repository.as_deref(), Some("gentoo"));
}

#[test]
fn pacman_local_sync_db_and_aur_rpc_v5_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("local");
    let sync = dir.path().join("sync");
    fs::create_dir_all(local.join("ripgrep-14.1.0-1")).unwrap();
    fs::create_dir_all(local.join("yay-bin-12.3.5-1")).unwrap();
    fs::create_dir_all(&sync).unwrap();

    fs::write(
        local.join("ripgrep-14.1.0-1/desc"),
        "%NAME%\nripgrep\n\n%VERSION%\n14.1.0-1\n\n%DESC%\nSearch tool\n\n%ARCH%\nx86_64\n\n%SIZE%\n5000000\n",
    )
    .unwrap();
    fs::write(
        local.join("yay-bin-12.3.5-1/desc"),
        "%NAME%\nyay-bin\n\n%VERSION%\n12.3.5-1\n\n%DESC%\nYet another yogurt\n\n%ARCH%\nx86_64\n",
    )
    .unwrap();

    let sync_db = make_tar_gz(&[(
        "ripgrep-14.1.1-1/desc",
        b"%NAME%\nripgrep\n\n%VERSION%\n14.1.1-1\n",
    )]);
    fs::write(sync.join("extra.db"), sync_db).unwrap();

    let pkgs = pacman::read_pacman_packages(&local, &sync).unwrap();
    assert_eq!(pkgs.len(), 2);
    let rg = pkgs.iter().find(|p| p.name == "ripgrep").unwrap();
    assert_eq!(rg.candidate_version.as_deref(), Some("14.1.1-1"));
    assert_eq!(rg.repository.as_deref(), Some("extra"));
    assert!(rg.update_available);

    let mut foreign = pacman::list_foreign_aur_packages(&local, &sync).unwrap();
    assert_eq!(foreign.len(), 1);
    assert_eq!(foreign[0].name, "yay-bin");
    assert_eq!(foreign[0].manager, SystemPackageManager::Aur);

    let aur_url =
        pacman::build_aur_rpc_v5_url(pacman::DEFAULT_AUR_RPC_V5_URL, &["yay-bin", "paru"]);
    assert_eq!(
        aur_url,
        "https://aur.archlinux.org/rpc/v5/info?arg[]=yay-bin&arg[]=paru"
    );
    let aur_json = r#"{"version":5,"type":"multiinfo","resultcount":1,"results":[{"Name":"yay-bin","Version":"12.4.2-1","Description":"Yet another yogurt"}]}"#;
    let aur_info = pacman::parse_aur_rpc_v5_response(aur_json).unwrap();
    pacman::enrich_aur_packages(&mut foreign, &aur_info);
    assert_eq!(foreign[0].candidate_version.as_deref(), Some("12.4.2-1"));
    assert!(foreign[0].update_available);
}

#[test]
fn xbps_plist_direct_db_and_repodata() {
    let dir = tempfile::tempdir().unwrap();
    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>ripgrep</key>
  <dict>
    <key>architecture</key><string>x86_64</string>
    <key>installed_size</key><integer>4800000</integer>
    <key>pkgver</key><string>ripgrep-14.1.0_1</string>
    <key>short_desc</key><string>Fast search tool</string>
    <key>state</key><string>installed</string>
  </dict>
</dict>
</plist>"#;
    fs::write(dir.path().join("pkgdb-0.38.plist"), plist_xml).unwrap();

    let repo_dir = dir
        .path()
        .join("https___repo-default.voidlinux.org_current");
    fs::create_dir_all(&repo_dir).unwrap();
    let repo_index = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ripgrep</key>
  <dict><key>pkgver</key><string>ripgrep-14.1.1_1</string></dict>
</dict></plist>"#;
    fs::write(
        repo_dir.join("x86_64-repodata"),
        make_tar_gz(&[("index.plist", repo_index.as_bytes())]),
    )
    .unwrap();

    let pkgs = xbps::read_xbps_packages(dir.path()).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "ripgrep");
    assert_eq!(pkgs[0].version, "14.1.0_1");
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("14.1.1_1"));
    assert!(pkgs[0].update_available);
}

#[test]
fn flatpak_ini_and_flathub_appstream_json() {
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("org.mozilla.firefox/current/active");
    fs::create_dir_all(&active).unwrap();
    fs::write(
        active.join("metadata"),
        "[Application]\nname=org.mozilla.firefox\nruntime=org.freedesktop.Platform/x86_64/23.08\nversion=130.0\n",
    )
    .unwrap();
    fs::write(active.join("origin"), "flathub\n").unwrap();

    let mut pkgs = flatpak::parse_flatpak_app_dir(dir.path(), InstallScope::User).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "org.mozilla.firefox");
    assert_eq!(pkgs[0].version, "130.0");
    assert_eq!(pkgs[0].install_scope, InstallScope::User);

    let flathub_json =
        r#"{"id":"org.mozilla.firefox","releases":[{"version":"131.0.2","timestamp":1728000000}]}"#;
    let latest = flatpak::parse_flathub_appstream_latest_version(flathub_json)
        .unwrap()
        .unwrap();
    flatpak::apply_flathub_candidate(&mut pkgs[0], &latest);
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("131.0.2"));
    assert!(pkgs[0].update_available);
}

#[test]
fn snap_state_json_parser() {
    let json = r#"{
      "data": {
        "snaps": {
          "firefox": {
            "active": true,
            "channel": "latest/stable",
            "current": "4848",
            "sequence": [
              { "revision": "4848", "version": "130.0.1-1" }
            ]
          },
          "inactive-snap": {
            "active": false,
            "current": "10",
            "sequence": [{ "revision": "10", "version": "1.0" }]
          }
        }
      }
    }"#;
    let pkgs = snap::parse_snapd_state_json(json).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "firefox");
    assert_eq!(pkgs[0].version, "130.0.1-1");
    assert_eq!(pkgs[0].repository.as_deref(), Some("latest/stable"));
}

#[test]
fn nix_cross_platform_manifest_v3_and_v2_and_platforms() {
    // Verify Nix is cross-platform (linux + macos)
    assert_eq!(SystemPackageManager::Nix.platforms(), &["linux", "macos"]);

    let dir = tempfile::tempdir().unwrap();
    let user_manifest = dir.path().join("user_manifest.json");
    fs::write(
        &user_manifest,
        r#"{
          "version": 3,
          "elements": {
            "ripgrep": {
              "active": true,
              "attrPath": "legacyPackages.aarch64-darwin.ripgrep",
              "originalUrl": "flake:nixpkgs",
              "storePaths": ["/nix/store/0123456789abcdef-ripgrep-14.1.0"]
            }
          }
        }"#,
    )
    .unwrap();

    let default_manifest = dir.path().join("default_manifest.json");
    fs::write(
        &default_manifest,
        r#"{
          "version": 2,
          "elements": [
            {
              "active": true,
              "attrPath": "legacyPackages.x86_64-linux.fd",
              "storePaths": ["/nix/store/fedcba9876543210-fd-10.2.0"]
            }
          ]
        }"#,
    )
    .unwrap();

    let pkgs = nix::read_nix_packages(&[
        (user_manifest, InstallScope::User),
        (default_manifest, InstallScope::System),
    ])
    .unwrap();
    assert_eq!(pkgs.len(), 2);
    let rg = pkgs.iter().find(|p| p.name == "ripgrep").unwrap();
    assert_eq!(rg.version, "14.1.0");
    assert_eq!(rg.install_scope, InstallScope::User);
    let fd = pkgs.iter().find(|p| p.name == "fd").unwrap();
    assert_eq!(fd.version, "10.2.0");
    assert_eq!(fd.install_scope, InstallScope::System);

    // Ensure default_nix_manifest_paths includes all 3 Linux/macOS standard paths
    let default_paths: Vec<String> = nix::default_nix_manifest_paths()
        .into_iter()
        .map(|(p, _)| p.to_string_lossy().into_owned())
        .collect();
    assert!(default_paths
        .iter()
        .any(|p| p.ends_with("/nix/var/nix/profiles/default/manifest.json")));
    if std::env::var_os("HOME").is_some() {
        assert!(default_paths
            .iter()
            .any(|p| p.ends_with(".nix-profile/manifest.json")));
        assert!(default_paths
            .iter()
            .any(|p| p.ends_with(".local/state/nix/profiles/profile/manifest.json")));
    }
}

#[test]
fn appman_direct_directory_and_portable_linux_apps_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let app_dir = dir.path().join("firefox");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(app_dir.join(".version"), "130.0.1\n").unwrap();
    fs::write(
        app_dir.join("AM-updater"),
        "#!/bin/sh\nversion=$(curl -Ls https://api.github.com/repos/mozilla/firefox/releases/latest)\n",
    )
    .unwrap();

    let catalog = appman::parse_portable_linux_apps_list(
        "◆ firefox : Fast, Private & Safe Web Browser\n◆ obsidian : Powerful knowledge base\n",
    );
    assert_eq!(catalog.len(), 2);

    let mut cands = BTreeMap::new();
    cands.insert("firefox".to_owned(), "131.0.0".to_owned());

    let pkgs =
        appman::parse_appman_install_dir(dir.path(), InstallScope::User, &catalog, &cands).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "firefox");
    assert_eq!(pkgs[0].version, "130.0.1");
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("131.0.0"));
    assert!(pkgs[0].update_available);
    assert_eq!(
        pkgs[0].description.as_deref(),
        Some("Fast, Private & Safe Web Browser")
    );
    assert_eq!(pkgs[0].install_scope, InstallScope::User);
}

#[test]
fn freebsd_pkg_local_sqlite_and_packagesite_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("local.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute(
        "CREATE TABLE packages (name TEXT, origin TEXT, version TEXT, comment TEXT, arch TEXT, flatsize INTEGER)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO packages VALUES ('ripgrep', 'textproc/ripgrep', '14.1.0_1', 'Line-oriented search tool', 'FreeBSD:14:amd64', 5242880)",
        [],
    )
    .unwrap();
    drop(conn);

    let yaml = r#"{"name":"ripgrep","origin":"textproc/ripgrep","version":"14.1.1"}
{"name":"tmux","origin":"sysutils/tmux","version":"3.4"}"#;
    let archive = make_tar_gz(&[("packagesite.yaml", yaml.as_bytes())]);
    let cands = freebsd_pkg::parse_freebsd_packagesite_archive(&archive).unwrap();

    let pkgs = freebsd_pkg::read_freebsd_pkg_with_candidates(&db_path, &cands).unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "ripgrep");
    assert_eq!(pkgs[0].origin.as_deref(), Some("textproc/ripgrep"));
    assert_eq!(pkgs[0].version, "14.1.0_1");
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("14.1.1"));
    assert!(pkgs[0].update_available);
    assert_eq!(pkgs[0].architecture.as_deref(), Some("FreeBSD:14:amd64"));
}

#[test]
fn freebsd_ports_index_and_makefile_matched_against_local_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("local.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute(
        "CREATE TABLE packages (name TEXT, origin TEXT, version TEXT, comment TEXT, arch TEXT, flatsize INTEGER)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO packages VALUES ('vim', 'editors/vim', '9.1.0100', 'Improved vi', 'FreeBSD:14:amd64', 30000000)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO packages VALUES ('tmux', 'sysutils/tmux', '3.3a_1', 'Terminal multiplexer', 'FreeBSD:14:amd64', 1000000)",
        [],
    )
    .unwrap();
    drop(conn);

    let ports_dir = dir.path().join("ports");
    fs::create_dir_all(ports_dir.join("editors/vim")).unwrap();
    fs::write(
        ports_dir.join("INDEX-14"),
        "tmux-3.4_1|/usr/ports/sysutils/tmux|/usr/local|Terminal multiplexer|||||||\n",
    )
    .unwrap();
    fs::write(
        ports_dir.join("editors/vim/Makefile"),
        "PORTNAME=\tvim\nDISTVERSION=\t9.1.0500\nPORTREVISION=\t2\nPORTEPOCH=\t1\n",
    )
    .unwrap();

    let pkgs = freebsd_ports::read_freebsd_ports_packages(&db_path, &ports_dir).unwrap();
    assert_eq!(pkgs.len(), 2);
    let tmux = pkgs.iter().find(|p| p.name == "tmux").unwrap();
    assert_eq!(tmux.candidate_version.as_deref(), Some("3.4_1"));
    assert!(tmux.update_available);
    let vim = pkgs.iter().find(|p| p.name == "vim").unwrap();
    assert_eq!(vim.candidate_version.as_deref(), Some("9.1.0500_2,1"));
    assert!(vim.update_available);
}

#[cfg(unix)]
#[test]
fn homebrew_reads_linked_kegs_and_casks_and_applies_brew_outdated() {
    let dir = tempfile::tempdir().unwrap();
    let prefix = dir.path();
    fs::create_dir_all(prefix.join("bin")).unwrap();
    fs::write(prefix.join("bin/brew"), "").unwrap();
    assert!(
        homebrew_installation_at(prefix).is_none(),
        "a lone bin/brew is not a Homebrew prefix"
    );

    // 1.10_1 is linked; the older keg sorts after it by name and must not win.
    for (keg, stable) in [
        ("jq/1.9", "1.9"),
        ("jq/1.10_1", "1.10"),
        ("git/2.46.0", "2.46.0"),
    ] {
        let keg = prefix.join("Cellar").join(keg);
        fs::create_dir_all(&keg).unwrap();
        fs::write(
            keg.join("INSTALL_RECEIPT.json"),
            json!({ "source": { "tap": "homebrew/core", "versions": { "stable": stable } } })
                .to_string(),
        )
        .unwrap();
    }
    fs::create_dir_all(prefix.join("opt")).unwrap();
    std::os::unix::fs::symlink("../Cellar/jq/1.10_1", prefix.join("opt/jq")).unwrap();
    for cask in ["git/1.0", "firefox/132.0"] {
        fs::create_dir_all(prefix.join("Caskroom").join(cask)).unwrap();
    }

    let found = homebrew_installation_at(prefix).unwrap();
    assert_eq!(found.brew, prefix.join("bin/brew"));
    assert_eq!(homebrew::homebrew_db_paths(&found).len(), 2);

    let mut pkgs: Vec<_> = scan_homebrew_prefix(prefix)
        .unwrap()
        .into_iter()
        .map(homebrew::installed_record)
        .collect();
    let outdated = parse_brew_outdated_json(
        r#"{"formulae":[
          {"name":"user/tap/jq","installed_versions":["1.10_1"],"current_version":"1.11","pinned":false},
          {"name":"git","installed_versions":["2.46.0"],"current_version":"2.47.1","pinned":true}
        ],"casks":[
          {"name":"firefox","installed_versions":["132.0"],"current_version":"133.0"}
        ]}"#,
    );
    homebrew::apply_outdated(&mut pkgs, &outdated);

    let summary: Vec<_> = pkgs
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                p.version.as_str(),
                p.candidate_version.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("cask:firefox", "132.0", Some("133.0")),
            ("cask:git", "1.0", None),
            ("git", "2.46.0", None), // pinned
            ("jq", "1.10_1", Some("1.11")),
        ]
    );
    assert!(pkgs
        .iter()
        .all(|p| p.update_available == p.candidate_version.is_some()));
}

#[test]
fn homebrew_search_ranks_names_and_reads_versions_from_brew_info() {
    let ids = ["ripgrep-all", "ugrep", "user/tap/rip", "cask:rip"]
        .map(str::to_owned)
        .to_vec();
    assert_eq!(
        rank_search_ids(ids, "RIP", 3),
        vec!["user/tap/rip", "cask:rip", "ripgrep-all"]
    );

    let mut info = parse_brew_info_json(
        r#"{"formulae":[
          {"name":"wget","full_name":"wget","tap":"homebrew/core","desc":"Internet file retriever",
           "versions":{"stable":"1.25.0"},"revision":3,"linked_keg":"1.25.0_2",
           "installed":[{"version":"1.25.0_2"}]},
          {"name":"rip","full_name":"user/tap/rip","tap":"user/tap","desc":null,
           "versions":{"stable":"1.0"},"revision":0,"linked_keg":null,"installed":[]}
        ],"casks":[
          {"token":"app","full_token":"user/tap/app","tap":"user/tap","name":["App"],
           "desc":"Example app","version":"2.0","installed":"2.0"}
        ]}"#,
    );
    let mut take = |id: &str| homebrew::search_record(info.remove(id).unwrap());

    let wget = take("wget");
    assert!(wget.installed);
    assert_eq!(wget.version, "1.25.0_2");
    assert_eq!(wget.candidate_version.as_deref(), Some("1.25.0_3"));
    assert_eq!(wget.description.as_deref(), Some("Internet file retriever"));

    let rip = take("user/tap/rip");
    assert!(!rip.installed);
    assert_eq!(rip.version, "1.0");

    let app = take("cask:user/tap/app");
    assert!(app.installed);
    assert_eq!(app.candidate_version, None);
}

#[test]
fn homebrew_is_exposed_through_syspkg_rpc() {
    let dir = tempfile::tempdir().unwrap();
    let call = |method: &str, params: Value| -> Value {
        let req = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        serde_json::from_str(&handle_json_rpc_at(dir.path(), &req.to_string())).unwrap()
    };

    let managers = call("syspkg.managers", json!({}));
    let brew = managers["result"]["managers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["provider_id"] == "homebrew")
        .unwrap();
    assert_eq!(brew["platforms"], json!(["linux", "macos"]));
    assert_eq!(brew["rootless_install"], true);

    for (package, action, args) in [
        ("wget", "install", json!(["install", "wget"])),
        (
            "cask:firefox",
            "upgrade",
            json!(["upgrade", "--cask", "firefox"]),
        ),
    ] {
        let plan = call(
            "syspkg.plan_command",
            json!({ "manager": "homebrew", "package": package, "action": action }),
        );
        let command = &plan["result"]["command"];
        assert!(command["program"].as_str().unwrap().ends_with("brew"));
        assert_eq!(command["args"], args);
    }
    assert!(validate_package_name("cask:--force").is_err());
    assert!(validate_package_name("cask:").is_err());
}

#[test]
fn syspkg_rpc_and_structured_privilege_guardrails() {
    let dir = tempfile::tempdir().unwrap();
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "syspkg.plan_command",
        "params": { "manager": "apt", "package": "ripgrep", "action": "upgrade" }
    });
    let resp: Value =
        serde_json::from_str(&handle_json_rpc_at(dir.path(), &req.to_string())).unwrap();
    assert_eq!(resp["result"]["command"]["program"], "apt-get");
    assert_eq!(
        resp["result"]["command"]["args"],
        json!(["install", "--only-upgrade", "-y", "--", "ripgrep"])
    );

    // Reject flag/shell injection in package names
    assert!(validate_package_name("-rf").is_err());
    assert!(validate_package_name("foo;rm -rf /").is_err());
    assert_eq!(
        validate_package_name("sys-apps/ripgrep").unwrap(),
        "sys-apps/ripgrep"
    );

    let spec = CommandSpec::new("pkg", ["upgrade", "-y", "--", "ripgrep"]);
    let doas_spec = wrap_with_escalator(&spec, PrivilegeEscalator::Doas);
    assert_eq!(doas_spec.program, "doas");
    assert_eq!(
        doas_spec.args,
        vec!["--", "pkg", "upgrade", "-y", "--", "ripgrep"]
    );
    let spec = CommandSpec::new("pkg", ["upgrade", "-y", "--", "ripgrep"]);
    let doas_spec = wrap_with_escalator(&spec, PrivilegeEscalator::Doas);
    assert_eq!(doas_spec.program, "doas");
    assert_eq!(
        doas_spec.args,
        vec!["--", "pkg", "upgrade", "-y", "--", "ripgrep"]
    );
}
