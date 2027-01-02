//! Slice 3 integration tests verifying authoritative Portage-style text state.

use getter_core::autogen::InstalledInventory;
use getter_core::repository::{RepositoryMetadata, REPO_API_VERSION_V1};
use getter_core::update::{check_updates_offline, UpdateCheckStatus, UpdateSelectionPolicy};
use getter_core::{RepositoryId, RepositoryPriority, UpdateArtifact, UpdateCandidate};
use getter_operations::autogen::recover_autogen_transactions;
use getter_operations::startup::{bootstrap_data_dir, startup, StartupError};
use getter_operations::text_state_store::{
    generated_repository_config, list_repositories, list_tracked_packages, upsert_repository,
    upsert_tracked_package, REPOS_CONF_DROP_IN_FILE,
};
use getter_storage::text_state::{
    text_state_report_path, text_state_stamp_path, write_autogen_committed_stamp, TextStateLayout,
};
use getter_storage::{MainDb, StoredPackageResolution, TrackedPackageUpsert};
use serde_json::json;
use std::fs;

#[test]
fn startup_migrates_legacy_main_db_and_metadata_once_then_ignores_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let repo_root = data_dir.join("repo");
    let official_dir = repo_root.join("official");
    let custom_dir = repo_root.join("custom");
    let autogen_dir = repo_root.join("autogen");
    fs::create_dir_all(official_dir.join("android/org.fdroid.fdroid")).unwrap();
    fs::write(
        official_dir.join("android/org.fdroid.fdroid/metadata.jsonc"),
        "{}",
    )
    .unwrap();
    fs::create_dir_all(&custom_dir).unwrap();
    fs::create_dir_all(&autogen_dir).unwrap();

    // Legacy repo/metadata.jsonc with explicit priorities and custom autogen target.
    fs::write(
        repo_root.join("metadata.jsonc"),
        r#"{
  "version": 1,
  "generated_repository": "custom",
  "priority": {
    "official": 50,
    "custom": -7
  }
}"#,
    )
    .unwrap();

    // Populated legacy main.db.
    let db = MainDb::open(data_dir.join("main.db")).unwrap();
    db.upsert_repository(
        &RepositoryMetadata {
            id: "official".parse().unwrap(),
            name: "Official".into(),
            priority: RepositoryPriority::new(0),
            api_version: REPO_API_VERSION_V1.into(),
        },
        Some(&official_dir),
        None,
    )
    .unwrap();
    db.upsert_repository(
        &RepositoryMetadata {
            id: "custom".parse().unwrap(),
            name: "Custom".into(),
            priority: RepositoryPriority::new(-3),
            api_version: REPO_API_VERSION_V1.into(),
        },
        Some(&custom_dir),
        None,
    )
    .unwrap();
    db.upsert_repository(
        &RepositoryMetadata {
            id: "autogen".parse().unwrap(),
            name: "Autogen".into(),
            priority: RepositoryPriority::new(-1),
            api_version: REPO_API_VERSION_V1.into(),
        },
        Some(&autogen_dir),
        None,
    )
    .unwrap();
    db.upsert_tracked_package(&TrackedPackageUpsert {
        package_id: "android/org.fdroid.fdroid".parse().unwrap(),
        enabled: true,
        favorite: true,
        pin_version: Some("1.2".into()),
            invalid_version_regex: None,
            include_version_regex: None,
        repository_id: Some("official".parse().unwrap()),
        package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
    })
    .unwrap();
    db.upsert_tracked_package(&TrackedPackageUpsert {
        package_id: "android/com.disabled".parse().unwrap(),
        enabled: false,
        favorite: false,
        pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
        repository_id: None,
        package_resolution: StoredPackageResolution::MissingPackageDefinition,
    })
    .unwrap();
    db.upsert_tracked_package(&TrackedPackageUpsert {
        package_id: "android/app/com.generated".parse().unwrap(),
        enabled: true,
        favorite: false,
        pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
        repository_id: Some("custom".parse().unwrap()),
        package_resolution: StoredPackageResolution::GenerateLocalPackage,
    })
    .unwrap();

    // Legacy committed autogen transaction row matching a directory on disk.
    let tx_id = ".autogen-transaction-legacy-1";
    let tx_dir = custom_dir.join(tx_id);
    let backup_dir = tx_dir.join("backups");
    let staged_dir = tx_dir.join("staged");
    fs::create_dir_all(&backup_dir).unwrap();
    fs::create_dir_all(&staged_dir).unwrap();
    fs::write(
        tx_dir.join("journal.json"),
        serde_json::to_vec(&json!({
            "transaction_id": tx_id,
            "phase": "db_committed",
            "package_ids": [],
            "entries": []
        }))
        .unwrap(),
    )
    .unwrap();
    db.apply_generated_repository_batch_with_marker(
        &RepositoryMetadata {
            id: "custom".parse().unwrap(),
            name: "Custom".into(),
            priority: RepositoryPriority::new(-3),
            api_version: REPO_API_VERSION_V1.into(),
        },
        &custom_dir,
        &[],
        Some(tx_id),
    )
    .unwrap();
    drop(db);

    let snapshot = startup(data_dir, InstalledInventory::new(vec![])).unwrap();
    let layout = TextStateLayout::new(data_dir);
    assert!(text_state_stamp_path(&layout).is_file());
    assert!(text_state_report_path(&layout).is_file());
    assert!(snapshot
        .bootstrap
        .diagnostics
        .iter()
        .any(|d| d.code == "storage.text_state_migrated"));

    // Verify repos.conf priorities (T15: explicit_user > sql) and autogen target.
    let repos = list_repositories(data_dir).unwrap();
    let official = repos.iter().find(|r| r.id.as_str() == "official").unwrap();
    let custom = repos.iter().find(|r| r.id.as_str() == "custom").unwrap();
    assert_eq!(official.priority.value(), 50);
    assert_eq!(custom.priority.value(), -7);
    let (target_alias, target_path, target_prio) = generated_repository_config(data_dir).unwrap();
    assert_eq!(target_alias.as_str(), "custom");
    assert_eq!(target_path, custom_dir);
    assert_eq!(target_prio.value(), -7);

    // Report records the priority conflicts.
    let report = fs::read_to_string(text_state_report_path(&layout)).unwrap();
    assert!(report.contains("official"));
    assert!(report.contains("custom"));

    // World / sets migrated cleanly, pin_version NOT in package.mask.
    let world_text = fs::read_to_string(&layout.world).unwrap();
    assert!(world_text.contains("# tags: favorite"));
    assert!(world_text.contains("# pin-version: 1.2"));
    assert!(world_text.contains("android/org.fdroid.fdroid::official"));
    assert!(!layout.package_mask.exists());
    let disabled_text = fs::read_to_string(layout.set_path("disabled")).unwrap();
    assert!(disabled_text.contains("android/com.disabled"));
    let autogen_text = fs::read_to_string(layout.set_path("autogen")).unwrap();
    assert!(autogen_text.contains("android/app/com.generated::custom"));

    // Legacy committed transaction directory was stamped and recovered cleanly.
    assert!(!tx_dir.exists());

    // Now mutate repo/metadata.jsonc drastically: after migration it MUST be ignored.
    fs::write(
        repo_root.join("metadata.jsonc"),
        r#"{
  "version": 1,
  "generated_repository": "official",
  "priority": {
    "official": 999,
    "custom": 123
  }
}"#,
    )
    .unwrap();

    let second = startup(data_dir, InstalledInventory::new(vec![])).unwrap();
    assert!(!second
        .bootstrap
        .diagnostics
        .iter()
        .any(|d| d.code == "storage.text_state_migrated"));

    let repos_after = list_repositories(data_dir).unwrap();
    let official_after = repos_after
        .iter()
        .find(|r| r.id.as_str() == "official")
        .unwrap();
    let custom_after = repos_after
        .iter()
        .find(|r| r.id.as_str() == "custom")
        .unwrap();
    assert_eq!(official_after.priority.value(), 50);
    assert_eq!(custom_after.priority.value(), -7);
    let (target_after, _, prio_after) = generated_repository_config(data_dir).unwrap();
    assert_eq!(target_after.as_str(), "custom");
    assert_eq!(prio_after.value(), -7);
}

#[test]
fn startup_refuses_to_overwrite_non_empty_user_text_state() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let layout = TextStateLayout::new(data_dir);
    fs::create_dir_all(&layout.etc_portage).unwrap();
    let user_repos_conf = "# hand-edited
[official]
priority = 42
";
    fs::write(&layout.repos_conf, user_repos_conf).unwrap();

    let err = bootstrap_data_dir(data_dir).unwrap_err();
    assert!(matches!(err, StartupError::Migration(_)), "{err:?}");
    assert_eq!(
        fs::read_to_string(&layout.repos_conf).unwrap(),
        user_repos_conf
    );
    assert!(!text_state_stamp_path(&layout).exists());
}

#[test]
fn stacked_repos_conf_mutations_target_single_file_without_flattening() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let layout = TextStateLayout::new(data_dir);
    let conf_dir = &layout.repos_conf;
    fs::create_dir_all(conf_dir).unwrap();

    let custom_dir = data_dir.join("repo/custom");
    fs::create_dir_all(&custom_dir).unwrap();
    fs::create_dir_all(data_dir.join("repo/official")).unwrap();

    let file10 = conf_dir.join("10-base.conf");
    let file20 = conf_dir.join("20-local.conf");
    let file10_initial = "# base config
[official]
priority = 0

# getter-autogen-target
[autogen]
priority = -1
auto-sync = no
";
    let file20_initial = "# keep-local-comment
[local]
priority = 100
auto-sync = no
";
    fs::write(&file10, file10_initial).unwrap();
    fs::write(&file20, file20_initial).unwrap();

    // Updating an existing section only rewrites its owning file.
    upsert_repository(
        data_dir,
        &"official".parse().unwrap(),
        None,
        Some(RepositoryPriority::new(25)),
        None,
        false,
    )
    .unwrap();
    assert!(conf_dir.is_dir());
    let file10_after_prio = fs::read_to_string(&file10).unwrap();
    assert!(file10_after_prio.contains("priority = 25"));
    assert_eq!(fs::read_to_string(&file20).unwrap(), file20_initial);

    // Adding a new section writes 99-getter.conf and leaves both drop-ins untouched.
    upsert_repository(
        data_dir,
        &"nightly".parse().unwrap(),
        Some(&data_dir.join("repo/nightly")),
        Some(RepositoryPriority::new(-2)),
        Some(false),
        false,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&file10).unwrap(), file10_after_prio);
    assert_eq!(fs::read_to_string(&file20).unwrap(), file20_initial);
    let drop_in = conf_dir.join(REPOS_CONF_DROP_IN_FILE);
    assert!(drop_in.is_file());
    assert!(fs::read_to_string(&drop_in).unwrap().contains("[nightly]"));

    // Overriding # getter-autogen-target writes into 99-getter.conf (later file wins)
    // without touching 10-base.conf or 20-local.conf.
    upsert_repository(
        data_dir,
        &"custom".parse().unwrap(),
        Some(&custom_dir),
        Some(RepositoryPriority::new(-5)),
        Some(false),
        true,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&file10).unwrap(), file10_after_prio);
    assert_eq!(fs::read_to_string(&file20).unwrap(), file20_initial);
    let (target_alias, target_path, target_prio) = generated_repository_config(data_dir).unwrap();
    assert_eq!(target_alias.as_str(), "custom");
    assert_eq!(target_path, custom_dir);
    assert_eq!(target_prio.value(), -5);

    // Moving target back to an earlier-file section ("official") still uses a drop-in
    // at/after the existing marker file rather than flattening the directory.
    let drop_in_before = fs::read_to_string(&drop_in).unwrap();
    assert!(drop_in_before.contains("# getter-autogen-target"));
    upsert_repository(
        data_dir,
        &"official".parse().unwrap(),
        None,
        None,
        None,
        true,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&file10).unwrap(), file10_after_prio);
    assert_eq!(fs::read_to_string(&file20).unwrap(), file20_initial);
    let (moved_target, _, moved_prio) = generated_repository_config(data_dir).unwrap();
    assert_eq!(moved_target.as_str(), "official");
    assert_eq!(moved_prio.value(), 25);
}

#[test]
fn autogen_crash_recovery_uses_committed_stamps_without_sql_rows() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let repo_path = data_dir.join("repo/autogen");
    let pkg_committed = repo_path.join("android/app/com.committed");
    let pkg_uncommitted = repo_path.join("android/app/com.uncommitted");
    fs::create_dir_all(&pkg_committed).unwrap();
    fs::create_dir_all(&pkg_uncommitted).unwrap();
    fs::write(pkg_committed.join("9999.lua"), "new-committed").unwrap();
    fs::write(pkg_uncommitted.join("9999.lua"), "new-uncommitted").unwrap();

    let db = MainDb::open(data_dir.join("main.db")).unwrap();

    // Transaction 1: COMMITTED stamp present, NO SQL row -> keep new bytes.
    let tx1_id = ".autogen-transaction-stamped-only";
    let tx1_dir = repo_path.join(tx1_id);
    let tx1_backup = tx1_dir.join("backups/0");
    let tx1_staged = tx1_dir.join("staged/0");
    fs::create_dir_all(&tx1_backup).unwrap();
    fs::create_dir_all(&tx1_staged).unwrap();
    fs::write(tx1_backup.join("9999.lua"), "old-committed").unwrap();
    fs::write(
        tx1_dir.join("journal.json"),
        serde_json::to_vec(&json!({
            "transaction_id": tx1_id,
            "phase": "db_committed",
            "package_ids": ["android/app/com.committed"],
            "entries": [{
                "package_id": "android/app/com.committed",
                "target": pkg_committed,
                "staged": tx1_staged,
                "backup": tx1_backup,
                "existed": true
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    write_autogen_committed_stamp(&tx1_dir, tx1_id).unwrap();

    // Transaction 2: NO COMMITTED stamp, even WITH a decoy SQL row -> roll back!
    let tx2_id = ".autogen-transaction-sql-only";
    let tx2_dir = repo_path.join(tx2_id);
    let tx2_backup = tx2_dir.join("backups/0");
    let tx2_staged = tx2_dir.join("staged/0");
    fs::create_dir_all(&tx2_backup).unwrap();
    fs::create_dir_all(&tx2_staged).unwrap();
    fs::write(tx2_backup.join("9999.lua"), "old-uncommitted").unwrap();
    fs::write(
        tx2_dir.join("journal.json"),
        serde_json::to_vec(&json!({
            "transaction_id": tx2_id,
            "phase": "swaps_done",
            "package_ids": ["android/app/com.uncommitted"],
            "entries": [{
                "package_id": "android/app/com.uncommitted",
                "target": pkg_uncommitted,
                "staged": tx2_staged,
                "backup": tx2_backup,
                "existed": true
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    db.apply_generated_repository_batch_with_marker(
        &RepositoryMetadata {
            id: RepositoryId::new("autogen").unwrap(),
            name: "Autogen".into(),
            priority: RepositoryPriority::new(-1),
            api_version: REPO_API_VERSION_V1.into(),
        },
        &repo_path,
        &[],
        Some(tx2_id),
    )
    .unwrap();

    recover_autogen_transactions(data_dir, &db).unwrap();

    assert_eq!(
        fs::read_to_string(pkg_committed.join("9999.lua")).unwrap(),
        "new-committed"
    );
    assert_eq!(
        fs::read_to_string(pkg_uncommitted.join("9999.lua")).unwrap(),
        "old-uncommitted"
    );
    assert!(!tx1_dir.exists());
    assert!(!tx2_dir.exists());
}

#[test]
fn pin_version_stays_in_world_not_package_mask_and_notifies_newer_upstream() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let package_id: getter_core::PackageId = "android/app/org.fdroid.fdroid".parse().unwrap();

    upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: package_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: Some("1.2".into()),
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::MissingPackageDefinition,
        },
    )
    .unwrap();

    let layout = TextStateLayout::new(data_dir);
    let world_text = fs::read_to_string(&layout.world).unwrap();
    assert!(world_text.contains("# pin-version: 1.2"));
    assert!(world_text.contains("android/app/org.fdroid.fdroid"));
    assert!(!layout.package_mask.exists());

    let tracked = list_tracked_packages(data_dir).unwrap();
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].pin_version.as_deref(), Some("1.2"));

    // T7 semantics: installed 1.0, pin 1.2, upstream 1.3 MUST notify 1.3.
    let check = check_updates_offline(
        package_id,
        Some("1.0".into()),
        vec![
            UpdateCandidate {
                version: "1.2".into(),
                version_code: None,
                changelog: None,
                channel: None,
                source: None,
                artifacts: vec![UpdateArtifact {
                    name: "app".into(),
                    file_name: Some("app-1.2.apk".into()),
                    url: "https://example.invalid/1.2.apk".into(),
                    content_type: None,
                    sha256: None,
                    checksum_url: None,
                    size: None,
                    manual_only: false,
                    source: None,
                }],
                install: None,
                depends: Vec::new(),
            },
            UpdateCandidate {
                version: "1.3".into(),
                version_code: None,
                changelog: None,
                channel: None,
                source: None,
                artifacts: vec![UpdateArtifact {
                    name: "app".into(),
                    file_name: Some("app-1.3.apk".into()),
                    url: "https://example.invalid/1.3.apk".into(),
                    content_type: None,
                    sha256: None,
                    checksum_url: None,
                    size: None,
                    manual_only: false,
                    source: None,
                }],
                install: None,
                depends: Vec::new(),
            },
        ],
        UpdateSelectionPolicy {
            pin_version: tracked[0].pin_version.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(check.status, UpdateCheckStatus::UpdateAvailable);
    assert_eq!(
        check
            .selected
            .as_ref()
            .map(|c| c.candidate.version.as_str()),
        Some("1.3")
    );
}
