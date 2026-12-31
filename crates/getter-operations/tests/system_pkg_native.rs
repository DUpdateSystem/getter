use getter_operations::handle_json_rpc_at;
use getter_operations::platform_packages::native as plat_native;
use getter_operations::system_pkg::{emerge, native, rpm, InstallScope, SystemPackageManager};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn emerge_pretend_parser_respects_portage_resolver_and_never_suggests_masked_9999() {
    let fixture = r#"
Calculating dependencies... done!
[ebuild     U  ] app-emulation/spice-0.16.1:0/0::gentoo [0.16.0-r1:0/0::gentoo] USE="sasl -smartcard" 1,234 KiB
[ebuild     U ~] dev-lang/rust-1.84.0:stable/1.84::gentoo [1.83.0:stable/1.83::gentoo]
[binary     U  ] sys-libs/glibc-2.40-r5:2.2::gentoo [2.39-r9:2.2::gentoo]
[ebuild  N     ] dev-libs/newdep-1.0.0::gentoo
[ebuild   R    ] app-misc/reinstall-1.0::gentoo
[ebuild     UD ] media-libs/downgrade-1.0 [2.0]
"#;
    let updates = native::parse_emerge_pretend_updates(fixture);
    assert_eq!(
        updates.get("app-emulation/spice").map(String::as_str),
        Some("0.16.1")
    );
    assert_eq!(
        updates.get("dev-lang/rust").map(String::as_str),
        Some("1.84.0")
    );
    assert_eq!(
        updates.get("sys-libs/glibc").map(String::as_str),
        Some("2.40-r5")
    );
    assert!(!updates.contains_key("dev-libs/newdep"));
    assert!(!updates.contains_key("app-misc/reinstall"));
    assert!(!updates.contains_key("media-libs/downgrade"));

    assert_eq!(
        native::parse_portageq_best_visible("app-emulation/spice-0.16.0-r1::gentoo\n"),
        Some(("app-emulation/spice".to_owned(), "0.16.0-r1".to_owned()))
    );
}

#[test]
fn emerge_repo_scanner_skips_9999_r1_live_ebuilds() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_dir = dir.path().join("gentoo/app-emulation/spice");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("spice-0.16.0-r1.ebuild"), "").unwrap();
    fs::write(pkg_dir.join("spice-9999-r1.ebuild"), "").unwrap();
    fs::write(pkg_dir.join("spice-9999.ebuild"), "").unwrap();
    let cands = emerge::scan_portage_repo_candidates(dir.path());
    assert_eq!(
        cands.get("app-emulation/spice").map(String::as_str),
        Some("0.16.0-r1")
    );
}

#[test]
fn native_update_parsers_cover_all_linux_and_freebsd_managers() {
    // APT
    let apt = native::parse_apt_upgradable(
        "Listing...\ncurl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]\n",
    );
    assert_eq!(
        apt.get("curl").map(String::as_str),
        Some("8.5.0-2ubuntu10.6")
    );

    // APK
    let apk = native::parse_apk_version_updates(
        "Installed:                                Available:\nbusybox-1.36.1-r25                      < 1.36.1-r29\n",
    );
    assert_eq!(
        apk,
        vec![("busybox-1.36.1-r25".to_owned(), "1.36.1-r29".to_owned())]
    );

    // DNF repoquery + check-update fallback
    let dnf_rq = native::parse_dnf_repoquery_upgrades("vim-enhanced\t2:9.1.700-1.fc41\tx86_64\n");
    assert_eq!(
        dnf_rq,
        vec![(
            "vim-enhanced".to_owned(),
            "2:9.1.700-1.fc41".to_owned(),
            Some("x86_64".to_owned())
        )]
    );
    let dnf_cu = native::parse_dnf_check_update("curl.x86_64  8.11.0-1.fc41  updates\n");
    assert_eq!(
        dnf_cu,
        vec![(
            "curl".to_owned(),
            "8.11.0-1.fc41".to_owned(),
            Some("x86_64".to_owned())
        )]
    );

    // Zypper XML
    let zypper = native::parse_zypper_xml_updates(
        r#"<stream><update-status><update-list><update name="curl" edition="8.11.0-1.1" arch="x86_64" kind="package"/></update-list></update-status></stream>"#,
    );
    assert_eq!(
        zypper,
        vec![(
            "curl".to_owned(),
            "8.11.0-1.1".to_owned(),
            Some("x86_64".to_owned())
        )]
    );

    // Pacman / AUR (skips [ignored])
    let pac = native::parse_pacman_qu(
        "linux 6.12.1.arch1-1 -> 6.12.4.arch1-1\nheld-pkg 1.0-1 -> 2.0-1 [ignored]\n",
    );
    assert_eq!(pac.get("linux").map(String::as_str), Some("6.12.4.arch1-1"));
    assert!(!pac.contains_key("held-pkg"));

    // XBPS
    let xbps = native::parse_xbps_dry_run_updates(
        "curl-8.11.0_1 update x86_64 https://repo-default.voidlinux.org/current 100 200\n",
    );
    assert_eq!(xbps, vec![("curl".to_owned(), "8.11.0_1".to_owned())]);

    // Flatpak
    let fp = native::parse_flatpak_updates("org.mozilla.firefox\t133.0\tstable\tuser\n");
    assert_eq!(
        fp,
        vec![(
            "org.mozilla.firefox".to_owned(),
            "133.0".to_owned(),
            Some(InstallScope::User)
        )]
    );

    // Snap
    let snap = native::parse_snap_refresh_list(
        "Name     Version  Rev  Size   Publisher  Notes\nfirefox  133.0    5437 280MB  mozilla**  -\n",
    );
    assert_eq!(snap.get("firefox").map(String::as_str), Some("133.0"));

    // Nix
    let nix = native::parse_nix_dry_run_updates("upgrading 'hello-2.12' to 'hello-2.12.1'\n");
    assert_eq!(nix, vec![("hello".to_owned(), "2.12.1".to_owned())]);

    // FreeBSD pkg / ports
    let fbsd = native::parse_freebsd_pkg_version(
        "curl-8.10.0                        <   needs updating (remote has 8.11.0)\nvim-9.1.0700                       <   needs updating (index has 9.1.0850)\n",
    );
    assert_eq!(
        fbsd,
        vec![
            ("curl-8.10.0".to_owned(), "8.11.0".to_owned()),
            ("vim-9.1.0700".to_owned(), "9.1.0850".to_owned()),
        ]
    );
}

#[test]
fn native_search_parsers_cover_all_managers() {
    assert_eq!(
        native::parse_apt_search("curl - command line tool\n")[0].name,
        "curl"
    );
    let apk = native::parse_apk_search("curl-8.11.0-r0 - URL retrieval utility\n");
    assert_eq!(
        (apk[0].name.as_str(), apk[0].version.as_str()),
        ("curl", "8.11.0-r0")
    );

    let dnf =
        native::parse_dnf_repoquery_search("curl\t8.11.0-1.fc41\tx86_64\tupdates\tA utility\n");
    assert_eq!(dnf[0].name, "curl");
    assert_eq!(dnf[0].repository.as_deref(), Some("updates"));

    let zyp = native::parse_zypper_xml_search(
        r#"<solvable status="not-installed" name="curl" kind="package" edition="8.11.0-1.1" summary="Transfer &amp; fetch"/>"#,
    );
    assert_eq!(zyp[0].description.as_deref(), Some("Transfer & fetch"));

    let eix = native::parse_eix_search("app-emulation/spice\tspice-0.16.0-r1\tSPICE server\n");
    assert_eq!(
        (eix[0].name.as_str(), eix[0].version.as_str()),
        ("app-emulation/spice", "0.16.0-r1")
    );

    let em = native::parse_emerge_search(
        "*  app-emulation/spice\n      Latest version available: 0.16.0-r1\n      Description: SPICE server\n",
    );
    assert_eq!(
        (em[0].name.as_str(), em[0].version.as_str()),
        ("app-emulation/spice", "0.16.0-r1")
    );

    let pac = native::parse_pacman_search("core/curl 8.11.0-1\n    command line tool\n");
    assert_eq!(
        (pac[0].name.as_str(), pac[0].repository.as_deref()),
        ("curl", Some("core"))
    );

    let aur = native::parse_aur_search_json(
        r#"{"results":[{"Name":"yay","Version":"12.4.2-1","Description":"Yet another yogurt"}]}"#,
    );
    assert_eq!(aur[0].name, "yay");

    let xbps = native::parse_xbps_search("[-] curl-8.11.0_1 Client that groks URLs\n");
    assert_eq!(
        (xbps[0].name.as_str(), xbps[0].version.as_str()),
        ("curl", "8.11.0_1")
    );

    let fp = native::parse_flatpak_search(
        "org.mozilla.firefox\t133.0\tstable\tflathub\tFirefox\tWeb browser\n",
    );
    assert_eq!(fp[0].name, "org.mozilla.firefox");

    let snap = native::parse_snap_find(
        "Name Version Publisher Notes Summary\nfirefox 133.0 mozilla - Web browser\n",
    );
    assert_eq!(snap[0].name, "firefox");

    let nix = native::parse_nix_search_json(
        r#"{"legacyPackages.x86_64-linux.hello":{"pname":"hello","version":"2.12.1","description":"GNU Hello"}}"#,
    );
    assert_eq!(nix[0].name, "hello");

    let am = native::parse_appman_search("◆ firefox : Fast web browser\n");
    assert_eq!(am[0].name, "firefox");

    let pkg = native::parse_freebsd_pkg_search("curl-8.11.0  Command line tool\n");
    assert_eq!(
        (pkg[0].name.as_str(), pkg[0].version.as_str()),
        ("curl", "8.11.0")
    );
}

#[test]
fn platform_package_native_outdated_parsers() {
    let brew = plat_native::parse_brew_outdated_json(
        r#"{"formulae":[{"name":"git","installed_versions":["2.46.0"],"current_version":"2.47.1"}],"casks":[{"name":"firefox","installed_versions":["132.0"],"current_version":"133.0"}]}"#,
    );
    assert_eq!(brew.len(), 2);
    assert!(!brew[0].is_cask);
    assert!(brew[1].is_cask);

    let winget = plat_native::parse_winget_upgrade_output(
        "Name        Id              Version  Available  Source\n------------------------------------------------------\nGit         Git.Git         2.46.0   2.47.1     winget\n1 upgrades available.\n",
    );
    assert_eq!(winget.len(), 1);
    assert_eq!(winget[0].id, "Git.Git");

    let choco = plat_native::parse_choco_outdated("git|2.46.0|2.47.1|false\npinned|1.0|2.0|true\n");
    assert_eq!(choco.len(), 1);
    assert_eq!(choco[0].name, "git");

    let scoop = plat_native::parse_scoop_status(
        "Name  Installed Version  Latest Version\n----  -----------------  --------------\nripgrep  14.0.0  14.1.1\n",
    );
    assert_eq!(scoop.len(), 1);
    assert_eq!(scoop[0].candidate_version, "14.1.1");
}

#[test]
fn rpm_reads_wal_db_in_readonly_dir_and_parses_rpm_qa_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let db_dir = dir.path().join("rpm");
    fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join("rpmdb.sqlite");

    // Build a valid RPM v4 header blob with an immutable region tag (negative offset) and LONGSIZE.
    let mut entries: Vec<(u32, u32, Vec<u8>, u32)> = Vec::new();
    for (tag, val) in [
        (rpm::RPMTAG_NAME, "curl"),
        (rpm::RPMTAG_VERSION, "8.11.0"),
        (rpm::RPMTAG_RELEASE, "1.fc41"),
        (rpm::RPMTAG_ARCH, "x86_64"),
        (rpm::RPMTAG_SUMMARY, "A utility for getting files"),
    ] {
        let mut bytes = val.as_bytes().to_vec();
        bytes.push(0);
        entries.push((tag, rpm::RPM_STRING_TYPE, bytes, 1));
    }
    entries.push((
        rpm::RPMTAG_LONGSIZE,
        rpm::RPM_INT64_TYPE,
        4096u64.to_be_bytes().to_vec(),
        1,
    ));

    let mut store = Vec::new();
    let mut index = Vec::new();
    // Add a synthetic region tag with negative offset (-16) that must be skipped, not abort parsing.
    index.extend_from_slice(&63u32.to_be_bytes());
    index.extend_from_slice(&7u32.to_be_bytes());
    index.extend_from_slice(&((-16i32) as u32).to_be_bytes());
    index.extend_from_slice(&16u32.to_be_bytes());
    for (tag, ty, data, count) in &entries {
        let offset = store.len() as u32;
        store.extend_from_slice(data);
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&ty.to_be_bytes());
        index.extend_from_slice(&offset.to_be_bytes());
        index.extend_from_slice(&count.to_be_bytes());
    }
    let mut blob = Vec::new();
    blob.extend_from_slice(&((entries.len() + 1) as u32).to_be_bytes());
    blob.extend_from_slice(&(store.len() as u32).to_be_bytes());
    blob.extend_from_slice(&index);
    blob.extend_from_slice(&store);

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute(
            "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO Packages (blob) VALUES (?1)", [&blob])
            .unwrap();
    }
    // Make directory read-only so normal read-only SQLite open cannot create -shm.
    fs::set_permissions(&db_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let parsed = rpm::parse_rpmdb_sqlite(&db_path);
    // Restore permissions before assertions so tempdir cleanup always succeeds.
    fs::set_permissions(&db_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let pkgs = parsed.expect("immutable=1 fallback must read WAL rpmdb.sqlite in read-only dir");
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "curl");
    assert_eq!(pkgs[0].version, "8.11.0-1.fc41");
    assert_eq!(pkgs[0].installed_size, Some(4096));

    // Also verify rpm -qa TSV fallback parser.
    let qa = rpm::parse_rpm_qa_output(
        "vim-enhanced\t2\t9.1.700\t1.fc41\tx86_64\t123456\tvim-9.1.700-1.fc41.src.rpm\tEnhanced vim\ngpg-pubkey\t0\t1234\t5678\t(none)\t0\t(none)\tkey\n",
    );
    assert_eq!(qa.len(), 1);
    assert_eq!(qa[0].name, "vim-enhanced");
    assert_eq!(qa[0].version, "2:9.1.700-1.fc41");
}

#[test]
fn rpc_supports_refresh_plan_and_search_validation() {
    let dir = tempfile::tempdir().unwrap();
    for mgr in SystemPackageManager::ALL {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "syspkg.plan_command",
            "params": { "manager": mgr.provider_id(), "action": "refresh" }
        })
        .to_string();
        let resp: Value = serde_json::from_str(&handle_json_rpc_at(dir.path(), &req)).unwrap();
        assert!(
            resp.get("result").is_some(),
            "refresh plan failed for {mgr:?}: {resp}"
        );
        assert_eq!(resp["result"]["action"], "refresh");
    }

    // Empty query returns empty packages list without error.
    let search_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "syspkg.search",
        "params": { "manager": "apt", "query": "   " }
    })
    .to_string();
    let resp: Value = serde_json::from_str(&handle_json_rpc_at(dir.path(), &search_req)).unwrap();
    assert_eq!(resp["result"]["packages"].as_array().unwrap().len(), 0);
}
