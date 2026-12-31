use getter_operations::dependencies::{
    autoremove_execute, autoremove_plan, package_dependencies, DependencyStatus,
};
use getter_operations::startup::bootstrap_data_dir;
use getter_operations::sync::list_repo_packages;
use getter_storage::text_state::{
    atomic_write, upsert_vdb_entry, AnnotationBlock, Atom, TextStateLayout, VdbRecord,
    WorldDocument,
};
use std::path::Path;

const OFFICIAL: &str = "upgradeall-official";
const STRATA: &str = "generic/github/Niko1221/Strata";
const PI: &str = "generic/github/earendil-works/pi";
const NODEJS: &str = "generic/nodejs";

fn add_world(data_dir: &Path, pkg_id: &str) {
    let layout = TextStateLayout::new(data_dir);
    let mut doc = WorldDocument::load(&layout.world).unwrap();
    doc.push_entry(
        Atom::unversioned(pkg_id.parse().unwrap()),
        AnnotationBlock::default(),
    );
    atomic_write(&doc.path, &doc.to_text()).unwrap();
}

fn install_vdb(data_dir: &Path, pkg_id: &str, version: &str) {
    let rec = VdbRecord::with_now(pkg_id, Some(OFFICIAL.to_owned()), version, Vec::new());
    upsert_vdb_entry(data_dir, &rec).unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn sync_official(data_dir: &Path) {
    let root = data_dir.join("repo").join(OFFICIAL);
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/official_cross_platform"),
        &root.join("packages"),
    );
    let layout = TextStateLayout::new(data_dir);
    write(
        &layout.repos_conf,
        &format!(
            "[upgradeall-official]\nlocation = repo/upgradeall-official\nsync-type = git\nsync-uri = https://github.com/DUpdateSystem/UpgradeAll-rules.git\nsync-git-branch = lua-packages-v1\npackages-subdir = packages\n"
        ),
    );
}

#[test]
fn fresh_data_dir_has_no_builtin_catalog_and_lists_official_packages_after_sync() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    bootstrap_data_dir(data_dir).unwrap();
    assert!(list_repo_packages(data_dir, None)
        .unwrap()
        .packages
        .is_empty());
    assert!(
        getter_operations::text_state_store::list_repositories(data_dir)
            .unwrap()
            .is_empty()
    );

    sync_official(data_dir);
    bootstrap_data_dir(data_dir).unwrap();
    let packages = list_repo_packages(data_dir, None).unwrap().packages;
    for (id, name) in [(STRATA, "Strata"), (PI, "Pi"), (NODEJS, "Node.js")] {
        let entry = packages.iter().find(|p| p.id == id).unwrap();
        assert_eq!(entry.repo, OFFICIAL);
        assert_eq!(entry.display_name, name);
        assert_eq!(entry.package_type, "generic");
        assert_eq!(entry.platforms, vec!["linux", "macos", "windows"]);
    }
}

fn seed_legacy(data_dir: &Path) {
    use sha2::{Digest, Sha256};
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/official_cross_platform");
    let root = data_dir.join("repo/curated");
    copy_dir(&source, &root);
    let mut record = serde_json::Map::new();
    for id in [STRATA, PI, NODEJS] {
        for file in ["metadata.jsonc", "9999.lua"] {
            let relative = format!("{id}/{file}");
            let bytes = std::fs::read(root.join(&relative)).unwrap();
            let hash: String = Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            record.insert(relative, serde_json::Value::String(hash));
        }
    }
    write(
        &root.join(".getter-curated.json"),
        &serde_json::json!({ "files": record }).to_string(),
    );
    write(&data_dir.join("repo/.curated-registered"), "registered\n");
}

#[test]
fn upgrade_removes_legacy_catalog_and_preserves_tracking_and_local_edits() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    bootstrap_data_dir(data_dir).unwrap();
    seed_legacy(data_dir);
    sync_official(data_dir);
    let layout = TextStateLayout::new(data_dir);
    let official = std::fs::read_to_string(&layout.repos_conf).unwrap();
    write(
        &layout.repos_conf,
        &format!("{official}\n[curated]\nlocation = repo/curated\n"),
    );
    let tracked = format!("# pi tracking\n{PI}::curated\n");
    write(&layout.world, &tracked);
    write(
        &layout.set_path("disabled"),
        &format!("{STRATA}::curated\n"),
    );
    install_vdb(data_dir, PI, "v1.12.0");
    getter_storage::text_state::upsert_vdb_entry(
        data_dir,
        &VdbRecord::with_now(NODEJS, Some("curated".to_owned()), "22.19.0", Vec::new()),
    )
    .unwrap();

    let edited = data_dir.join("repo/curated/generic/nodejs/9999.lua");
    write(&edited, "-- local edit\n");
    bootstrap_data_dir(data_dir).unwrap();

    let repos = getter_operations::text_state_store::list_repositories(data_dir).unwrap();
    assert_eq!(
        repos.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec![OFFICIAL]
    );
    let packages = list_repo_packages(data_dir, None).unwrap().packages;
    assert_eq!(packages.len(), 3);
    assert!(packages.iter().all(|p| p.repo == OFFICIAL));
    assert_eq!(
        std::fs::read_to_string(&layout.world).unwrap(),
        format!("# pi tracking\n{PI}\n")
    );
    assert_eq!(
        std::fs::read_to_string(layout.set_path("disabled")).unwrap(),
        format!("{STRATA}\n")
    );
    let node = getter_storage::text_state::load_vdb_entry(data_dir, NODEJS)
        .unwrap()
        .unwrap();
    assert_eq!(node.repository_id.as_deref(), Some(OFFICIAL));
    assert!(autoremove_plan(data_dir)
        .unwrap()
        .unused_dependencies
        .is_empty());
    assert_eq!(std::fs::read_to_string(&edited).unwrap(), "-- local edit\n");
    assert!(!data_dir.join("repo/curated").join(PI).exists());
    assert!(!data_dir.join("repo/.curated-registered").exists());

    bootstrap_data_dir(data_dir).unwrap();
    assert_eq!(std::fs::read_to_string(&edited).unwrap(), "-- local edit\n");
}

#[test]
fn upgrade_removes_unmodified_legacy_catalog_but_keeps_user_repository() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    bootstrap_data_dir(data_dir).unwrap();
    seed_legacy(data_dir);
    let layout = TextStateLayout::new(data_dir);
    if layout.repos_conf.is_file() {
        std::fs::remove_file(&layout.repos_conf).unwrap();
    }
    std::fs::create_dir_all(&layout.repos_conf).unwrap();
    write(
        &layout.repos_conf.join("99-getter.conf"),
        "[curated]\nlocation = repo/curated\n",
    );
    bootstrap_data_dir(data_dir).unwrap();
    assert!(!data_dir.join("repo/curated").exists());
    assert!(
        getter_operations::text_state_store::list_repositories(data_dir)
            .unwrap()
            .is_empty()
    );

    let custom = "[curated]\nlocation = repo/custom\n";
    write(&layout.repos_conf.join("99-getter.conf"), custom);
    write(&data_dir.join("repo/custom/keep"), "custom");
    write(&data_dir.join("repo/.curated-registered"), "registered\n");
    bootstrap_data_dir(data_dir).unwrap();
    assert_eq!(
        std::fs::read_to_string(layout.repos_conf.join("99-getter.conf")).unwrap(),
        custom
    );
    assert!(data_dir.join("repo/custom/keep").is_file());
}

#[test]
fn pi_depends_on_nodejs_22_19_and_depclean_removes_unused_nodejs() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    bootstrap_data_dir(data_dir).unwrap();
    sync_official(data_dir);

    add_world(data_dir, PI);
    install_vdb(data_dir, PI, "v1.12.0");
    install_vdb(data_dir, NODEJS, "22.18.0");

    let deps = package_dependencies(data_dir, PI, None).unwrap();
    assert!(deps.is_world);
    let node = deps
        .dependencies
        .iter()
        .find(|d| d.package_id.as_deref() == Some(NODEJS))
        .expect("Pi declares Node.js");
    assert_eq!(node.constraint.as_deref(), Some(">=22.19.0"));
    assert!(!node.satisfied);
    assert_eq!(node.status, DependencyStatus::VersionMismatch);

    install_vdb(data_dir, NODEJS, "22.19.0");
    let deps = package_dependencies(data_dir, PI, None).unwrap();
    let node = deps
        .dependencies
        .iter()
        .find(|d| d.package_id.as_deref() == Some(NODEJS))
        .unwrap();
    assert!(node.satisfied);
    assert_eq!(
        deps.transitive_order,
        vec![NODEJS.to_owned(), PI.to_owned()]
    );

    // Node.js is required by Pi, so depclean keeps it.
    let plan = autoremove_plan(data_dir).unwrap();
    assert!(plan.unused_dependencies.is_empty());

    // Once Pi is no longer tracked or installed, Node.js becomes unused.
    let layout = TextStateLayout::new(data_dir);
    atomic_write(&layout.world, "").unwrap();
    getter_storage::text_state::remove_vdb_entry(data_dir, PI).unwrap();
    let plan = autoremove_plan(data_dir).unwrap();
    let unused: Vec<&str> = plan
        .unused_dependencies
        .iter()
        .map(|u| u.package_id.as_str())
        .collect();
    assert_eq!(unused, vec![NODEJS]);

    let removed = autoremove_execute(data_dir, None, false).unwrap();
    assert_eq!(removed.removed, vec![NODEJS.to_owned()]);
}
