use getter_storage::text_state::{
    format_utc_rfc3339, list_vdb_entries, load_vdb_entry, remove_vdb_entry, upsert_vdb_entry,
    vdb_record_path, TextStateLayout, VdbArtifact, VdbRecord, VDB_RECORD_FILE_NAME,
};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

const SAMPLE_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_SHA256: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn assert_no_tmp_files(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().is_dir() {
            assert_no_tmp_files(&entry.path());
        } else {
            assert!(
                !name.ends_with(".tmp"),
                "unexpected leftover temp file: {}",
                entry.path().display()
            );
        }
    }
}

#[test]
fn formats_utc_rfc3339_correctly() {
    assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    // 2000-02-29T00:00:00Z (divisible by 400 -> leap year)
    assert_eq!(
        format_utc_rfc3339(UNIX_EPOCH + Duration::from_secs(951_782_400)),
        "2000-02-29T00:00:00Z"
    );
    // 2024-02-29T23:59:59Z (leap year)
    assert_eq!(
        format_utc_rfc3339(UNIX_EPOCH + Duration::from_secs(1_709_251_199)),
        "2024-02-29T23:59:59Z"
    );
    // 2026-12-25T10:50:00Z
    assert_eq!(
        format_utc_rfc3339(UNIX_EPOCH + Duration::from_secs(1_798_195_800)),
        "2026-12-25T10:50:00Z"
    );
}

#[test]
fn round_trip_upsert_load_list_remove_multilevel_and_raw_versions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let layout = TextStateLayout::new(root);

    let r1 = VdbRecord::new(
        "android/com.example.foo",
        Some("official".into()),
        "v1.2.3-rc.1+build.9",
        "2026-12-25T10:50:00Z",
        vec![
            VdbArtifact::new("app release.apk", Some(SAMPLE_SHA256.to_ascii_uppercase())),
            VdbArtifact::new("extra.bin", None),
        ],
    );
    let r2 = VdbRecord::new(
        "github/owner/repo-with-hyphen",
        None,
        "nightly-2026-12-25-sha-deadbeef",
        "2026-12-25T10:51:00Z",
        vec![],
    );
    // Nested package IDs (prefix overlap: android/foo and android/foo/bar).
    let r3 = VdbRecord::new(
        "android/foo",
        Some("local".into()),
        " 1.0-alpha  ",
        "2026-12-25T10:52:00Z",
        vec![],
    );
    let r4 = VdbRecord::new(
        "android/foo/bar",
        Some("local".into()),
        "2.0-beta",
        "2026-12-25T10:53:00Z",
        vec![],
    );

    let p1 = upsert_vdb_entry(root, &r1).unwrap();
    assert_eq!(
        p1,
        layout
            .var_db_pkg
            .join("android/com.example.foo")
            .join(VDB_RECORD_FILE_NAME)
    );
    upsert_vdb_entry(root, &r2).unwrap();
    upsert_vdb_entry(root, &r3).unwrap();
    upsert_vdb_entry(root, &r4).unwrap();

    // Verify human-readable plain text and normalized sha256.
    let raw = fs::read_to_string(&p1).unwrap();
    assert!(raw.starts_with("# getter installed package record (vdb v1)\n"));
    assert!(raw.contains("package_id = android/com.example.foo\n"));
    assert!(raw.contains("repository_id = official\n"));
    assert!(raw.contains("version = v1.2.3-rc.1+build.9\n"));
    assert!(raw.contains("installed_at = 2026-12-25T10:50:00Z\n"));
    assert!(raw.contains(&format!("artifact = {SAMPLE_SHA256} app release.apk\n")));
    assert!(raw.contains("artifact_file = extra.bin\n"));

    let loaded1 = load_vdb_entry(root, "android/com.example.foo")
        .unwrap()
        .unwrap();
    assert_eq!(loaded1.package_id, "android/com.example.foo");
    assert_eq!(loaded1.repository_id.as_deref(), Some("official"));
    assert_eq!(loaded1.version, "v1.2.3-rc.1+build.9");
    assert_eq!(loaded1.installed_at, "2026-12-25T10:50:00Z");
    assert_eq!(
        loaded1.artifacts,
        vec![
            VdbArtifact::new("app release.apk", Some(SAMPLE_SHA256.to_owned())),
            VdbArtifact::new("extra.bin", None),
        ]
    );

    assert_eq!(
        load_vdb_entry(root, "github/owner/repo-with-hyphen")
            .unwrap()
            .unwrap(),
        r2
    );
    // Exact whitespace preserved in raw version string.
    assert_eq!(
        load_vdb_entry(root, "android/foo")
            .unwrap()
            .unwrap()
            .version,
        " 1.0-alpha  "
    );
    assert_eq!(
        load_vdb_entry(root, "android/foo/bar")
            .unwrap()
            .unwrap()
            .version,
        "2.0-beta"
    );
    assert!(load_vdb_entry(root, "android/missing").unwrap().is_none());

    // Sorted lexical listing.
    let listed = list_vdb_entries(root).unwrap();
    let ids: Vec<_> = listed.iter().map(|r| r.package_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "android/com.example.foo",
            "android/foo",
            "android/foo/bar",
            "github/owner/repo-with-hyphen",
        ]
    );

    // Atomic overwrite replaces previous entry with no stray temp files.
    let updated = VdbRecord::new(
        "android/com.example.foo",
        Some("community".into()),
        "v2.0.0-rc.2",
        "2026-12-25T11:00:00Z",
        vec![VdbArtifact::new(
            "app-v2.apk",
            Some(OTHER_SHA256.to_owned()),
        )],
    );
    upsert_vdb_entry(root, &updated).unwrap();
    assert_eq!(
        load_vdb_entry(root, "android/com.example.foo")
            .unwrap()
            .unwrap(),
        updated
    );
    assert_no_tmp_files(&layout.var_db_pkg);

    // Removing nested package keeps parent intact.
    assert!(remove_vdb_entry(root, "android/foo/bar").unwrap());
    assert!(!remove_vdb_entry(root, "android/foo/bar").unwrap());
    assert!(load_vdb_entry(root, "android/foo").unwrap().is_some());
    assert!(!layout.var_db_pkg.join("android/foo/bar").exists());

    // Removing remaining packages prunes empty subdirs but keeps var/db/pkg.
    assert!(remove_vdb_entry(root, "android/foo").unwrap());
    assert!(remove_vdb_entry(root, "android/com.example.foo").unwrap());
    assert!(remove_vdb_entry(root, "github/owner/repo-with-hyphen").unwrap());
    assert!(layout.var_db_pkg.exists());
    assert!(list_vdb_entries(root).unwrap().is_empty());
    assert!(!layout.var_db_pkg.join("android").exists());
    assert!(!layout.var_db_pkg.join("github").exists());
    assert_no_tmp_files(&layout.var_db_pkg);
}

#[test]
fn rejects_path_traversal_nul_and_invalid_fields() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let layout = TextStateLayout::new(root);

    let bad_ids = [
        "",
        "/",
        "/android/com.example",
        "android/com.example/",
        "android//com.example",
        ".",
        "..",
        "android/..",
        "android/../etc/passwd",
        "android/./com.example",
        "android\\com.example",
        "android/com.example\0evil",
        "android/com.example\nline2",
    ];

    for bad in bad_ids {
        assert!(
            vdb_record_path(&layout, bad).is_err(),
            "vdb_record_path should reject {bad:?}"
        );
        let rec = VdbRecord::new(bad, None, "1.0", "2026-12-25T10:50:00Z", vec![]);
        assert!(
            upsert_vdb_entry(root, &rec).is_err(),
            "upsert should reject {bad:?}"
        );
        assert!(
            load_vdb_entry(root, bad).is_err(),
            "load should reject {bad:?}"
        );
        assert!(
            remove_vdb_entry(root, bad).is_err(),
            "remove should reject {bad:?}"
        );
    }

    // Invalid version, sha256, and artifact file_name.
    let invalid_records = [
        VdbRecord::new("android/a", None, "", "2026-12-25T10:50:00Z", vec![]),
        VdbRecord::new(
            "android/a",
            None,
            "1.0\n2.0",
            "2026-12-25T10:50:00Z",
            vec![],
        ),
        VdbRecord::new("android/a", None, "1.0\0x", "2026-12-25T10:50:00Z", vec![]),
        VdbRecord::new(
            "android/a",
            Some("".into()),
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![],
        ),
        VdbRecord::new(
            "android/a",
            None,
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![VdbArtifact::new("../evil.apk", Some(SAMPLE_SHA256.into()))],
        ),
        VdbRecord::new(
            "android/a",
            None,
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![VdbArtifact::new("sub/app.apk", None)],
        ),
        VdbRecord::new(
            "android/a",
            None,
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![VdbArtifact::new("app.apk", Some("not-a-sha256".into()))],
        ),
    ];
    for rec in invalid_records {
        assert!(upsert_vdb_entry(root, &rec).is_err());
    }

    // Tampered package_id inside CURRENT must fail on load and list.
    let tampered_dir = layout.var_db_pkg.join("android/real");
    fs::create_dir_all(&tampered_dir).unwrap();
    fs::write(
        tampered_dir.join(VDB_RECORD_FILE_NAME),
        "package_id = android/other\nversion = 1.0\ninstalled_at = 2026-12-25T10:50:00Z\n",
    )
    .unwrap();
    assert!(load_vdb_entry(root, "android/real").is_err());
    assert!(list_vdb_entries(root).is_err());
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_in_vdb_and_lock_paths() {
    use std::os::unix::fs::symlink;

    // 1. Symlinked package directory.
    {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let layout = TextStateLayout::new(temp.path());
        fs::create_dir_all(layout.var_db_pkg.join("android")).unwrap();
        symlink(outside.path(), layout.var_db_pkg.join("android/linked")).unwrap();

        let rec = VdbRecord::new(
            "android/linked",
            None,
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![],
        );
        assert!(upsert_vdb_entry(temp.path(), &rec).is_err());
        assert!(load_vdb_entry(temp.path(), "android/linked").is_err());
        assert!(remove_vdb_entry(temp.path(), "android/linked").is_err());
        assert!(list_vdb_entries(temp.path()).is_err());
    }

    // 2. Symlinked CURRENT file.
    {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("outside.txt");
        fs::write(&target, "secret").unwrap();
        let layout = TextStateLayout::new(temp.path());
        let pkg_dir = layout.var_db_pkg.join("android/filelink");
        fs::create_dir_all(&pkg_dir).unwrap();
        symlink(&target, pkg_dir.join(VDB_RECORD_FILE_NAME)).unwrap();

        let rec = VdbRecord::new(
            "android/filelink",
            None,
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![],
        );
        assert!(upsert_vdb_entry(temp.path(), &rec).is_err());
        assert!(load_vdb_entry(temp.path(), "android/filelink").is_err());
        assert!(remove_vdb_entry(temp.path(), "android/filelink").is_err());
        assert!(list_vdb_entries(temp.path()).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "secret");
    }

    // 3. Symlinked var/db/pkg root.
    {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let var_db = temp.path().join("var/db");
        fs::create_dir_all(&var_db).unwrap();
        symlink(outside.path(), var_db.join("pkg")).unwrap();

        let rec = VdbRecord::new(
            "android/rootlink",
            None,
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![],
        );
        assert!(upsert_vdb_entry(temp.path(), &rec).is_err());
        assert!(load_vdb_entry(temp.path(), "android/rootlink").is_err());
        assert!(list_vdb_entries(temp.path()).is_err());
    }

    // 4. Symlinked config lock file.
    {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let lock_target = outside.path().join("lock");
        fs::write(&lock_target, "").unwrap();
        let layout = TextStateLayout::new(temp.path());
        fs::create_dir_all(layout.config_lock.parent().unwrap()).unwrap();
        symlink(&lock_target, &layout.config_lock).unwrap();

        let rec = VdbRecord::new(
            "android/locklink",
            None,
            "1.0",
            "2026-12-25T10:50:00Z",
            vec![],
        );
        assert!(upsert_vdb_entry(temp.path(), &rec).is_err());
        assert!(remove_vdb_entry(temp.path(), "android/locklink").is_err());
    }
}

#[test]
fn concurrent_upserts_under_config_lock_are_atomic_and_clean() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));

    let handles: Vec<_> = (0..threads)
        .map(|tid| {
            let root = root.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                for iter in 0..10 {
                    let shared = VdbRecord::new(
                        "android/com.example.shared",
                        Some("official".into()),
                        format!("v{tid}.{iter}-rc.{iter}"),
                        "2026-12-25T12:00:00Z",
                        vec![VdbArtifact::new("app.apk", Some(SAMPLE_SHA256.to_owned()))],
                    );
                    upsert_vdb_entry(&root, &shared).unwrap();
                    let loaded = load_vdb_entry(&root, "android/com.example.shared")
                        .unwrap()
                        .unwrap();
                    assert_eq!(loaded.package_id, "android/com.example.shared");
                    assert!(loaded.version.starts_with('v'));

                    let own = VdbRecord::new(
                        format!("github/org/pkg-{tid}"),
                        Some("official".into()),
                        format!("r{iter}"),
                        "2026-12-25T12:00:00Z",
                        vec![],
                    );
                    upsert_vdb_entry(&root, &own).unwrap();
                }
            })
        })
        .collect();

    for handle in handles {
        handle.join().unwrap();
    }

    let entries = list_vdb_entries(&root).unwrap();
    assert_eq!(entries.len(), threads + 1);
    assert_no_tmp_files(&TextStateLayout::new(&root).var_db_pkg);
}

#[test]
fn vdb_never_touches_package_mask_or_world_pin_version() {
    let temp = tempfile::tempdir().unwrap();
    let layout = TextStateLayout::new(temp.path());
    fs::create_dir_all(layout.etc_portage.as_path()).unwrap();
    fs::create_dir_all(layout.var_lib_portage.as_path()).unwrap();

    let world_contents = "# pin-version: 1.0\nandroid/com.example.pinned\n";
    let mask_contents = ">=android/com.example.pinned-9.0\n";
    fs::write(&layout.world, world_contents).unwrap();
    fs::write(&layout.package_mask, mask_contents).unwrap();

    let rec = VdbRecord::new(
        "android/com.example.pinned",
        Some("official".into()),
        "2.0",
        "2026-12-25T12:00:00Z",
        vec![],
    );
    upsert_vdb_entry(temp.path(), &rec).unwrap();
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), world_contents);
    assert_eq!(
        fs::read_to_string(&layout.package_mask).unwrap(),
        mask_contents
    );

    assert!(remove_vdb_entry(temp.path(), "android/com.example.pinned").unwrap());
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), world_contents);
    assert_eq!(
        fs::read_to_string(&layout.package_mask).unwrap(),
        mask_contents
    );
}
