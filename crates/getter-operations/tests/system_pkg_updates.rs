use getter_operations::system_pkg::{
    apk, appman, snap, updates, validate_package_name, InstallScope, SystemPackageManager,
};
use rusqlite::Connection;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;

#[test]
fn canonical_manager_ids_round_trip_through_json() {
    for manager in SystemPackageManager::ALL {
        let value = serde_json::to_value(manager).unwrap();
        assert_eq!(value, json!(manager.provider_id()));
    }
}

#[test]
fn rpm_candidates_from_sqlite_and_xml_caches_match_architecture() {
    let dir = tempfile::tempdir().unwrap();
    let sqlite_dir = dir.path().join("fedora/repodata");
    fs::create_dir_all(&sqlite_dir).unwrap();
    let conn = Connection::open(sqlite_dir.join("abc-primary.sqlite")).unwrap();
    conn.execute_batch(
        "CREATE TABLE packages(name TEXT, arch TEXT, epoch TEXT, version TEXT, release TEXT);
         INSERT INTO packages VALUES('vim','x86_64','2','9.1','1.fc43');
         INSERT INTO packages VALUES('vim','aarch64','3','99','1.fc43');",
    )
    .unwrap();
    drop(conn);

    let db = dir.path().join("installed.sqlite");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TABLE packages(name TEXT, origin TEXT, version TEXT, comment TEXT, arch TEXT, flatsize INTEGER);
        INSERT INTO packages VALUES('vim','editors/vim','1:9.0-1','editor','FreeBSD:14:amd64',1);").unwrap();
    drop(conn);
    let mut pkgs =
        getter_operations::system_pkg::freebsd_pkg::parse_freebsd_local_sqlite(&db).unwrap();
    pkgs[0].manager = SystemPackageManager::Rpm;
    pkgs[0].architecture = Some("x86_64".into());

    let wanted = BTreeSet::from(["vim".to_owned()]);
    let candidates = updates::read_rpm_caches(&[dir.path().to_path_buf()], &wanted);
    updates::apply_rpm_candidates(&mut pkgs, &candidates);
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("2:9.1-1.fc43"));
    assert!(pkgs[0].update_available);

    let xml = br#"<?xml version="1.0"?><metadata><package type="rpm"><name>vim</name><arch>noarch</arch><version epoch="2" ver="9.2" rel="1"/></package></metadata>"#;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(xml).unwrap();
    let parsed = updates::parse_rpm_primary(&gz.finish().unwrap(), &wanted).unwrap();
    updates::apply_rpm_candidates(&mut pkgs, &parsed);
    assert_eq!(pkgs[0].candidate_version.as_deref(), Some("2:9.2-1"));
}

#[test]
fn appman_snap_and_nix_update_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("obsidian");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("version"), "https://github.com/obsidianmd/obsidian-releases/releases/download/v1.6.7/Obsidian-1.6.7.AppImage\n").unwrap();
    fs::write(app.join("AM-updater"), "SITE=\"obsidianmd/obsidian-releases\"\nversion=$(curl -Ls https://api.github.com/repos/obsidianmd/obsidian-releases/releases)\n").unwrap();
    let pkgs = appman::parse_appman_install_dir(
        dir.path(),
        InstallScope::System,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(pkgs[0].version, "1.6.7");
    let source = updates::parse_appman_source(pkgs[0].origin.as_deref().unwrap()).unwrap();
    assert_eq!(source.repo, "obsidianmd/obsidian-releases");
    assert_eq!(source.forge, "github");

    let snapdir = dir.path().join("snap/firefox/current/meta");
    fs::create_dir_all(&snapdir).unwrap();
    fs::write(
        snapdir.join("snap.yaml"),
        "name: firefox\nversion: '130.0'\nsummary: Browser\n",
    )
    .unwrap();
    let mut snaps = updates::read_mounted_snaps(&[dir.path().join("snap")]).unwrap();
    assert_eq!(snaps[0].version, "130.0");
    snaps[0].origin = Some("rev:10".into());
    snaps[0].repository = Some("latest/stable".into());
    updates::apply_snap_info(
        &mut snaps[0],
        &json!({"channel-map":[
            {"channel":{"architecture":"arm64","track":"latest","risk":"stable"},"revision":99,"version":"140"},
            {"channel":{"architecture":"amd64","track":"latest","risk":"stable"},"revision":11,"version":"131.0"}
        ]}),
        "amd64",
    );
    assert_eq!(snaps[0].candidate_version.as_deref(), Some("131.0"));
    assert!(snaps[0].update_available);
    assert_eq!(
        snap::parse_snapd_state_json(
            r#"{"data":{"snaps":{"a":{"tracking-channel":"beta","current":"1"}}}}"#
        )
        .unwrap()[0]
            .repository
            .as_deref(),
        Some("beta")
    );

    assert_eq!(
        updates::parse_nix_package_version(
            "{\n pname = \"ripgrep\";\n version = \"16.0.0\";\n}",
            "ripgrep"
        )
        .as_deref(),
        Some("16.0.0")
    );
    assert!(validate_package_name("ok").is_ok());
}

#[test]
fn freebsd_cached_remote_database_and_repository_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repos/FreeBSD");
    fs::create_dir_all(&repo).unwrap();
    let conn = Connection::open(repo.join("db")).unwrap();
    conn.execute_batch("CREATE TABLE packages(name TEXT, version TEXT); INSERT INTO packages VALUES('tmux','3.5');").unwrap();
    drop(conn);
    let candidates = updates::read_freebsd_cached_candidates(dir.path(), &[]);
    assert_eq!(candidates.get("tmux").map(String::as_str), Some("3.5"));

    let mut repos = BTreeMap::new();
    updates::parse_freebsd_repo_config("# comment\nFreeBSD: {\n url: \"pkg+https://pkg.FreeBSD.org/FreeBSD:14:amd64/quarterly\",\n enabled: yes\n}\n", &mut repos);
    updates::parse_freebsd_repo_config("FreeBSD: { enabled: no }", &mut repos);
    assert_eq!(
        repos["FreeBSD"],
        (
            Some("pkg+https://pkg.FreeBSD.org/FreeBSD:14:amd64/quarterly".into()),
            false
        )
    );
    assert_eq!(
        updates::freebsd_packagesite_filename(
            "packing_format = \"tzst\";\nmanifests_archive = \"packagesite\";\n"
        ),
        "packagesite.zst"
    );
}

fn tar_member(name: &str, data: &[u8], finish: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut bytes);
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, name, data).unwrap();
        if finish {
            tar.finish().unwrap();
        }
    }
    if !finish {
        // Builder::drop appends tar end markers; Alpine signature streams omit them.
        bytes.truncate(512 + data.len().div_ceil(512) * 512);
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&bytes).unwrap();
    gz.finish().unwrap()
}

#[test]
fn alpine_reads_concatenated_signature_and_index_streams() {
    let mut archive = tar_member(".SIGN.RSA.test", b"signature", false);
    archive.extend(tar_member("APKINDEX", b"P:curl\nV:8.8.0-r0\n\n", true));
    let parsed = apk::parse_apkindex_archive(&archive).unwrap();
    assert_eq!(parsed.get("curl").map(String::as_str), Some("8.8.0-r0"));
}
