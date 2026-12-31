use getter_operations::curated_catalog::CURATED_REPOSITORY_ID;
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
    let rec = VdbRecord::with_now(
        pkg_id,
        Some(CURATED_REPOSITORY_ID.to_owned()),
        version,
        Vec::new(),
    );
    upsert_vdb_entry(data_dir, &rec).unwrap();
}

#[test]
fn curated_catalog_lists_strata_pi_and_nodejs_with_cross_platform_tags() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    bootstrap_data_dir(data_dir).unwrap();

    let listed = list_repo_packages(data_dir, None).unwrap();
    let packages = listed.packages;
    let find = |id: &str| {
        packages
            .iter()
            .find(|p| p.id == id)
            .unwrap_or_else(|| panic!("{id} missing from repo.packages"))
    };
    for (id, name) in [(STRATA, "Strata"), (PI, "Pi"), (NODEJS, "Node.js")] {
        let entry = find(id);
        assert_eq!(entry.repo, CURATED_REPOSITORY_ID);
        assert_eq!(entry.display_name, name);
        assert_eq!(entry.package_type, "generic");
        assert_eq!(entry.platforms, vec!["linux", "macos", "windows"]);
    }
}

#[test]
fn pi_depends_on_nodejs_22_19_and_depclean_removes_unused_nodejs() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    bootstrap_data_dir(data_dir).unwrap();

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
