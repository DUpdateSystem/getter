use getter_core::repository::RepositoryMetadata;
use getter_core::task::{
    DownloadTaskRequest, TaskExecutor, DOWNLOAD_REQUEST_FORMAT, DOWNLOAD_REQUEST_VERSION,
};
use getter_core::{PackageId, RepositoryId, RepositoryPriority, UpdateAction};
use getter_storage::text_state::{
    has_autogen_committed_stamp, migrate_autogen_transaction_commits,
    migrate_main_db_to_text_state, remove_autogen_committed_stamp, resolve_world_selection,
    text_state_report_path, text_state_stamp_path, write_autogen_committed_stamp, MigrationError,
    MigrationOptions, ReposConfDocument, SetDocument, TextStateLayout, WorldDocument,
    WorldSetsDocument, AUTOGEN_COMMITTED_STAMP_FILE, AUTOGEN_SET_NAME, DISABLED_SET_NAME,
    FAVORITE_TAG, TEXT_STATE_MIGRATION_ID,
};
use getter_storage::{MainDb, StoredPackageResolution, TrackedPackageUpsert};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn pkg(id: &str) -> PackageId {
    id.parse().unwrap()
}

fn repo(id: &str) -> RepositoryId {
    RepositoryId::new(id).unwrap()
}

fn seed_main_db(db: &MainDb, official_dir: &Path, local_dir: &Path, autogen_dir: &Path) {
    db.upsert_repository(
        &RepositoryMetadata {
            id: repo("official"),
            name: "Official Repo".into(),
            priority: RepositoryPriority::new(0),
            api_version: "1".into(),
        },
        Some(official_dir),
        Some("abc123"),
    )
    .unwrap();
    db.upsert_repository(
        &RepositoryMetadata {
            id: repo("local"),
            name: "Local Overlay".into(),
            priority: RepositoryPriority::new(100),
            api_version: "1".into(),
        },
        Some(local_dir),
        None,
    )
    .unwrap();
    db.apply_generated_repository_batch_with_marker(
        &RepositoryMetadata {
            id: repo("autogen"),
            name: "Autogen Repo".into(),
            priority: RepositoryPriority::new(-1),
            api_version: "1".into(),
        },
        autogen_dir,
        &[pkg("android/app/com.example.generated")],
        Some(".autogen-transaction-42-1000"),
    )
    .unwrap();

    // Enabled, favorite, pinned, repo-bound package.
    db.upsert_tracked_package(&TrackedPackageUpsert {
        package_id: pkg("android/app/org.fdroid.fdroid"),
        enabled: true,
        favorite: true,
        pin_version: Some("1.20.0".into()),
        invalid_version_regex: None,
        include_version_regex: None,
        repository_id: Some(repo("official")),
        package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
    })
    .unwrap();

    // Enabled, plain package with no repo binding.
    db.upsert_tracked_package(&TrackedPackageUpsert {
        package_id: pkg("android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall"),
        enabled: true,
        favorite: false,
        pin_version: None,
        invalid_version_regex: None,
        include_version_regex: None,
        repository_id: None,
        package_resolution: StoredPackageResolution::MissingPackageDefinition,
    })
    .unwrap();

    // Disabled, pinned, favorite package -> must go to sets/disabled and keep annotations.
    db.upsert_tracked_package(&TrackedPackageUpsert {
        package_id: pkg("android/com.example.disabled"),
        enabled: false,
        favorite: true,
        pin_version: Some("0.9.1".into()),
        invalid_version_regex: None,
        include_version_regex: None,
        repository_id: Some(repo("local")),
        package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
    })
    .unwrap();

    // Migration record (legacy-room-v17) must be copied to migrations/<id> and <id>.report.
    db.insert_migration_record(
        "legacy-room-v17",
        "legacy-room-bundle",
        r#"{"imported":3,"code":"migration.renamed_ignored_version_to_pin_version"}"#,
    )
    .unwrap();

    // Transient download task must NOT be migrated (T13).
    db.create_download_task(&DownloadTaskRequest {
        format: DOWNLOAD_REQUEST_FORMAT.to_owned(),
        version: DOWNLOAD_REQUEST_VERSION,
        package_id: pkg("android/app/org.fdroid.fdroid"),
        executor: TaskExecutor::Fake,
        actions: vec![UpdateAction::Download {
            url: "https://example.invalid/fdroid.apk".to_owned(),
            file_name: "fdroid.apk".to_owned(),
        }],
    })
    .unwrap();
}

#[test]
fn full_migration_round_trips_preserves_pins_sets_records_and_skips_tasks() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("main.db");
    let official_dir = tmp.path().join("repo/official");
    let local_dir = tmp.path().join("repo/local");
    let autogen_dir = tmp.path().join("repo/autogen");
    let tx_dir = autogen_dir.join(".autogen-transaction-42-1000");
    fs::create_dir_all(&official_dir).unwrap();
    fs::create_dir_all(&local_dir).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    let existing_download = tmp.path().join("downloads/fdroid.apk");
    fs::create_dir_all(existing_download.parent().unwrap()).unwrap();
    fs::write(&existing_download, b"apk-bytes").unwrap();

    let db = MainDb::open(&db_path).unwrap();
    seed_main_db(&db, &official_dir, &local_dir, &autogen_dir);

    let layout = TextStateLayout::new(tmp.path());
    let mut extras = BTreeMap::new();
    let mut official_attrs = BTreeMap::new();
    official_attrs.insert("sync-type".into(), "git".into());
    official_attrs.insert(
        "sync-uri".into(),
        "https://example.invalid/official.git".into(),
    );
    extras.insert("official".into(), official_attrs);

    let options = MigrationOptions {
        extra_repo_attributes: extras,
        ..MigrationOptions::default()
    };

    let outcome = migrate_main_db_to_text_state(&db, &layout, &options).unwrap();
    assert!(!outcome.skipped);
    assert!(text_state_stamp_path(&layout).is_file());
    assert!(text_state_report_path(&layout).is_file());
    assert_eq!(outcome.copied_migration_records, vec!["legacy-room-v17"]);
    assert_eq!(
        outcome.migrated_autogen_commits,
        vec![".autogen-transaction-42-1000"]
    );
    assert!(has_autogen_committed_stamp(&tx_dir));
    assert!(tx_dir.join(AUTOGEN_COMMITTED_STAMP_FILE).is_file());

    // 1. repos.conf parses cleanly; display names, api_version, revision are omitted.
    let repos_raw = fs::read_to_string(&layout.repos_conf).unwrap();
    assert!(!repos_raw.contains("Official Repo"));
    assert!(!repos_raw.contains("api_version"));
    assert!(!repos_raw.contains("abc123"));
    let repos_doc = ReposConfDocument::parse(&layout.repos_conf, &repos_raw).unwrap();
    assert_eq!(repos_doc.main_repo(), Some("official"));
    assert_eq!(repos_doc.autogen_target_alias(), "autogen");
    assert_eq!(
        repos_doc.section("local").unwrap().effective_priority(),
        RepositoryPriority::new(100)
    );
    assert!(!repos_doc.section("local").unwrap().auto_sync());
    assert!(!repos_doc.section("autogen").unwrap().auto_sync());
    assert_eq!(
        repos_doc.section("official").unwrap().sync_type(),
        Some("git")
    );

    // 2. world parses cleanly; pins and favorite tags preserved; NEVER written to package.mask.
    assert!(!layout.package_mask.exists());
    let world_doc = WorldDocument::load(&layout.world).unwrap();
    world_doc.validate_repositories(&repos_doc).unwrap();
    let fdroid_entry = world_doc
        .entries()
        .into_iter()
        .find(|e| e.atom.package_id == pkg("android/app/org.fdroid.fdroid"))
        .unwrap();
    assert!(fdroid_entry.is_favorite());
    assert!(fdroid_entry.tags().contains(&FAVORITE_TAG.to_owned()));
    assert_eq!(fdroid_entry.pin_version(), Some("1.20.0"));
    assert_eq!(fdroid_entry.atom.repository, Some(repo("official")));

    // 3. world_sets excludes @disabled and @autogen.
    let world_sets = WorldSetsDocument::load(&layout.world_sets).unwrap();
    assert!(!world_sets.contains(DISABLED_SET_NAME));
    assert!(!world_sets.contains(AUTOGEN_SET_NAME));
    assert!(world_sets.set_names().is_empty());

    // 4. sets/disabled preserves disabled package + annotations.
    let disabled_doc = SetDocument::load(layout.set_path(DISABLED_SET_NAME)).unwrap();
    disabled_doc.validate_repositories(&repos_doc).unwrap();
    assert_eq!(disabled_doc.atoms().len(), 1);
    let disabled_entry = disabled_doc.atoms()[0];
    assert_eq!(
        disabled_entry.atom.package_id,
        pkg("android/com.example.disabled")
    );
    assert!(disabled_entry.is_favorite());
    assert_eq!(disabled_entry.pin_version(), Some("0.9.1"));
    assert_eq!(disabled_entry.atom.repository, Some(repo("local")));

    // 5. sets/autogen contains GenerateLocalPackage atom and is excluded from @world selection.
    let autogen_doc = SetDocument::load(layout.set_path(AUTOGEN_SET_NAME)).unwrap();
    assert_eq!(autogen_doc.atoms().len(), 1);
    assert_eq!(
        autogen_doc.atoms()[0].atom.package_id,
        pkg("android/app/com.example.generated")
    );
    let sets_map = BTreeMap::from([
        (DISABLED_SET_NAME.to_owned(), disabled_doc.clone()),
        (AUTOGEN_SET_NAME.to_owned(), autogen_doc.clone()),
    ]);
    let selection = resolve_world_selection(&world_doc, &world_sets, &sets_map).unwrap();
    assert!(selection
        .atoms
        .iter()
        .any(|e| e.package_id == pkg("android/app/org.fdroid.fdroid")));
    assert!(!selection
        .atoms
        .iter()
        .any(|e| e.package_id == pkg("android/com.example.disabled")));
    // Generated package has enabled=1 so it is selected via world, while
    // @autogen and @disabled are NOT pulled in via world_sets.
    assert!(selection
        .atoms
        .iter()
        .any(|e| e.package_id == pkg("android/app/com.example.generated")));
    assert!(!selection.visited_sets.iter().any(|s| s == AUTOGEN_SET_NAME));
    assert!(!selection
        .visited_sets
        .iter()
        .any(|s| s == DISABLED_SET_NAME));

    // 6. migration_records copied to var/lib/getter/migrations/.
    let copied_stamp = layout.migrations_dir.join("legacy-room-v17");
    let copied_report = layout.migrations_dir.join("legacy-room-v17.report");
    assert!(copied_stamp.is_file());
    assert!(fs::read_to_string(&copied_stamp)
        .unwrap()
        .contains("source = legacy-room-bundle"));
    let rec_json: Value =
        serde_json::from_str(&fs::read_to_string(&copied_report).unwrap()).unwrap();
    assert_eq!(rec_json["imported"], 3);

    // 7. Report JSON records skipped tasks and T7 note; existing downloads untouched; SQL rows intact.
    let report_json: Value =
        serde_json::from_str(&fs::read_to_string(&outcome.report_path).unwrap()).unwrap();
    assert_eq!(report_json["migration_id"], TEXT_STATE_MIGRATION_ID);
    assert_eq!(report_json["skipped_tasks"]["download_tasks"], 1);
    assert!(report_json["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().is_some_and(|s| s.contains("package.mask"))));
    assert_eq!(fs::read(&existing_download).unwrap(), b"apk-bytes");
    assert_eq!(db.repositories().unwrap().len(), 3);
    assert_eq!(db.tracked_packages().unwrap().len(), 4);

    // 8. Idempotency: running a second time is a no-op even if files are edited afterwards.
    fs::write(
        &layout.world,
        "# hand edited\nandroid/app/org.fdroid.fdroid\n",
    )
    .unwrap();
    let second = migrate_main_db_to_text_state(&db, &layout, &options).unwrap();
    assert!(second.skipped);
    assert!(second.wrote_files.is_empty());
    assert!(fs::read_to_string(&layout.world)
        .unwrap()
        .contains("# hand edited"));
}

#[test]
fn refuses_to_overwrite_non_empty_destination_without_partial_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let db = MainDb::open_in_memory().unwrap();
    db.upsert_repository(
        &RepositoryMetadata {
            id: repo("official"),
            name: "Official".into(),
            priority: RepositoryPriority::new(0),
            api_version: "1".into(),
        },
        None,
        None,
    )
    .unwrap();
    db.upsert_tracked_package(&TrackedPackageUpsert {
        package_id: pkg("android/app/org.fdroid.fdroid"),
        enabled: true,
        favorite: false,
        pin_version: None,
        invalid_version_regex: None,
        include_version_regex: None,
        repository_id: None,
        package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
    })
    .unwrap();

    let layout = TextStateLayout::new(tmp.path());
    fs::create_dir_all(layout.world.parent().unwrap()).unwrap();
    fs::write(&layout.world, "android/app/manual.edit\n").unwrap();

    let err =
        migrate_main_db_to_text_state(&db, &layout, &MigrationOptions::default()).unwrap_err();
    assert!(matches!(err, MigrationError::DestinationNotEmpty { .. }));
    assert!(err.to_string().contains("world"));
    // Preflight caught conflict before writing repos.conf or completion stamp.
    assert!(!layout.repos_conf.exists());
    assert!(!text_state_stamp_path(&layout).exists());
    assert_eq!(
        fs::read_to_string(&layout.world).unwrap(),
        "android/app/manual.edit\n"
    );

    // Also refuse when repos.conf/ is a non-empty stacked directory.
    let tmp2 = tempfile::tempdir().unwrap();
    let layout2 = TextStateLayout::new(tmp2.path());
    fs::create_dir_all(&layout2.repos_conf).unwrap();
    fs::write(
        layout2.repos_conf.join("01-user.conf"),
        "[local]\npriority = 120\n",
    )
    .unwrap();
    let err2 =
        migrate_main_db_to_text_state(&db, &layout2, &MigrationOptions::default()).unwrap_err();
    assert!(matches!(err2, MigrationError::DestinationNotEmpty { .. }));
    assert!(err2.to_string().contains("01-user.conf"));
    assert!(!layout2.world.exists());
    assert!(!text_state_stamp_path(&layout2).exists());
}

#[test]
fn retry_reuses_exact_files_and_writes_only_missing_destinations() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = TextStateLayout::new(tmp.path());
    let db = MainDb::open_in_memory().unwrap();
    let migrate = || migrate_main_db_to_text_state(&db, &layout, &MigrationOptions::default());
    fs::create_dir_all(text_state_report_path(&layout)).unwrap();
    migrate().unwrap_err();
    fs::remove_dir(text_state_report_path(&layout)).unwrap();
    fs::remove_file(&layout.repos_conf).unwrap();
    let original = fs::read(&layout.world).unwrap();
    let mut edited = original.clone();
    edited[2] = b'X';
    fs::write(&layout.world, &edited).unwrap();
    assert!(
        matches!(migrate(), Err(MigrationError::DestinationNotEmpty { path }) if path == layout.world)
    );
    assert_eq!(fs::read(&layout.world).unwrap(), edited);
    assert!(!layout.repos_conf.exists());
    // An empty file can be an intentional edit, not a missing destination.
    fs::write(&layout.world, "").unwrap();
    assert!(
        matches!(migrate(), Err(MigrationError::DestinationNotEmpty { path }) if path == layout.world)
    );
    assert_eq!(fs::read(&layout.world).unwrap(), b"");
    assert!(!layout.repos_conf.exists());
    fs::write(&layout.world, &original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let other = tmp.path().join("other");
        fs::rename(&layout.world, &other).unwrap();
        symlink(&other, &layout.world).unwrap();
        assert!(
            matches!(migrate(), Err(MigrationError::DestinationNotEmpty { path }) if path == layout.world)
        );
        assert!(layout.world.is_symlink());
        assert!(!layout.repos_conf.exists());
        fs::remove_file(&layout.world).unwrap();
        fs::rename(other, &layout.world).unwrap();

        let other_sets = tmp.path().join("other-sets");
        fs::rename(&layout.sets_dir, &other_sets).unwrap();
        symlink(&other_sets, &layout.sets_dir).unwrap();
        assert!(migrate().is_err());
        assert!(!layout.repos_conf.exists());
        fs::remove_file(&layout.sets_dir).unwrap();
        fs::rename(other_sets, &layout.sets_dir).unwrap();
    }
    let outcome = migrate().unwrap();
    assert_eq!(outcome.wrote_files, vec![layout.repos_conf.clone()]);
    assert_eq!(fs::read(&layout.world).unwrap(), original);
    assert!(text_state_stamp_path(&layout).is_file());
}

#[test]
fn records_priority_conflict_in_report_and_comment() {
    let tmp = tempfile::tempdir().unwrap();
    let db = MainDb::open_in_memory().unwrap();
    db.upsert_repository(
        &RepositoryMetadata {
            id: repo("official"),
            name: "Official".into(),
            priority: RepositoryPriority::new(10),
            api_version: "1".into(),
        },
        None,
        None,
    )
    .unwrap();

    let layout = TextStateLayout::new(tmp.path());
    let mut explicit = BTreeMap::new();
    explicit.insert("official".into(), RepositoryPriority::new(42));
    explicit.insert("ghost".into(), RepositoryPriority::new(5));

    let options = MigrationOptions {
        explicit_repo_priorities: explicit,
        ..MigrationOptions::default()
    };

    let outcome = migrate_main_db_to_text_state(&db, &layout, &options).unwrap();
    assert_eq!(outcome.report.priority_conflicts.len(), 1);
    let conflict = &outcome.report.priority_conflicts[0];
    assert_eq!(conflict.alias, "official");
    assert_eq!(conflict.explicit_user, 42);
    assert_eq!(conflict.sql, 10);
    assert_eq!(conflict.chosen, 42);
    assert_eq!(conflict.source, "explicit_user");

    let repos_raw = fs::read_to_string(&layout.repos_conf).unwrap();
    assert!(repos_raw.contains("priority conflict explicit_user=42 sql=10"));
    let repos_doc = ReposConfDocument::parse(&layout.repos_conf, &repos_raw).unwrap();
    assert_eq!(
        repos_doc.section("official").unwrap().effective_priority(),
        RepositoryPriority::new(42)
    );

    let report_json: Value =
        serde_json::from_str(&fs::read_to_string(&outcome.report_path).unwrap()).unwrap();
    assert_eq!(report_json["priority_conflicts"][0]["explicit_user"], 42);
    assert_eq!(report_json["priority_conflicts"][0]["sql"], 10);
    assert!(report_json["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().is_some_and(|s| s.contains("ghost"))));
}

#[test]
fn autogen_committed_stamp_helpers_and_migration() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo/autogen");
    let committed_tx = repo_dir.join(".autogen-transaction-1-100");
    let uncommitted_tx = repo_dir.join(".autogen-transaction-2-200");
    fs::create_dir_all(&committed_tx).unwrap();
    fs::create_dir_all(&uncommitted_tx).unwrap();

    let db = MainDb::open_in_memory().unwrap();
    db.apply_generated_repository_batch_with_marker(
        &RepositoryMetadata {
            id: repo("autogen"),
            name: "Autogen".into(),
            priority: RepositoryPriority::new(-1),
            api_version: "1".into(),
        },
        &repo_dir,
        &[],
        Some(".autogen-transaction-1-100"),
    )
    .unwrap();

    let migrated = migrate_autogen_transaction_commits(&db, &repo_dir).unwrap();
    assert_eq!(migrated, vec![".autogen-transaction-1-100"]);
    assert!(has_autogen_committed_stamp(&committed_tx));
    assert!(!has_autogen_committed_stamp(&uncommitted_tx));

    // Re-running is idempotent.
    assert!(migrate_autogen_transaction_commits(&db, &repo_dir)
        .unwrap()
        .is_empty());

    // Direct write & remove helpers.
    write_autogen_committed_stamp(&uncommitted_tx, ".autogen-transaction-2-200").unwrap();
    assert!(has_autogen_committed_stamp(&uncommitted_tx));
    remove_autogen_committed_stamp(&uncommitted_tx).unwrap();
    assert!(!has_autogen_committed_stamp(&uncommitted_tx));
    remove_autogen_committed_stamp(&uncommitted_tx).unwrap();
}
