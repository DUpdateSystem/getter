#![cfg(feature = "lua")]

//! A repository configured in repos.conf but never synced must not block
//! unrelated operations, and must not drop tracked packages.

use getter_core::autogen::{InstalledInventory, InstalledInventoryItem};
use getter_operations::autogen::{
    apply_installed_preview, build_installed_autogen_plan, AutogenAcceptance,
};
use getter_operations::startup::startup;
use getter_operations::sync::list_repo_packages;
use getter_storage::MainDb;
use std::fs;
use std::path::Path;

fn inventory() -> InstalledInventory {
    InstalledInventory::new(vec![InstalledInventoryItem::AndroidPackage {
        package_name: "com.example.app".into(),
        version_name: Some("1.0".into()),
        version_code: Some(1),
        label: Some("Example".into()),
    }])
}

fn configure_unsynced_official(data_dir: &Path) {
    getter_operations::startup::bootstrap_data_dir(data_dir).unwrap();
    let conf = data_dir.join("etc/portage/repos.conf");
    let mut text = fs::read_to_string(&conf).unwrap_or_default();
    text.push_str(
        "\n[upgradeall-official]\nsync-type = git\nsync-uri = https://example.invalid/rules.git\npackages-subdir = packages\npriority = 100\n",
    );
    fs::write(&conf, text).unwrap();
    assert!(!data_dir.join("repo/upgradeall-official").exists());
}

#[test]
fn unsynced_repository_does_not_block_autogen_or_startup() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    configure_unsynced_official(data_dir);
    let db = MainDb::open(data_dir.join("main.db")).unwrap();

    let plan = build_installed_autogen_plan(data_dir, &db, &inventory()).unwrap();
    assert_eq!(plan.candidates.len(), 1, "{plan:?}");

    let snapshot = startup(data_dir, inventory()).unwrap();
    assert!(snapshot.apps.is_empty());

    // The unsynced state is still reported, not hidden.
    let report = list_repo_packages(data_dir, Some("upgradeall-official")).unwrap();
    assert_eq!(report.repos.len(), 1);
    assert!(!report.repos[0].synced, "{:?}", report.repos[0]);
}

#[test]
fn unsynced_repository_keeps_tracked_packages_and_real_errors_surface() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    configure_unsynced_official(data_dir);
    let db = MainDb::open(data_dir.join("main.db")).unwrap();

    let plan = build_installed_autogen_plan(data_dir, &db, &inventory()).unwrap();
    let preview = getter_operations::autogen::installed_preview_json(data_dir, &plan).unwrap();
    apply_installed_preview(data_dir, &db, &preview, &AutogenAcceptance::AcceptAll).unwrap();
    let before = getter_operations::text_state_store::list_tracked_packages(data_dir).unwrap();
    assert_eq!(before.len(), 1, "{before:?}");

    let snapshot = startup(data_dir, inventory()).unwrap();
    assert_eq!(snapshot.apps.len(), 1, "{:?}", snapshot.apps);
    let after = getter_operations::text_state_store::list_tracked_packages(data_dir).unwrap();
    assert_eq!(after, before);

    // A real read failure (package root is a file) is still an error.
    let root = data_dir.join("repo/upgradeall-official");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("packages"), "not a directory").unwrap();
    assert!(build_installed_autogen_plan(data_dir, &db, &inventory()).is_err());
}
