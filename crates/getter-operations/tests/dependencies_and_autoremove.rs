use getter_core::{RepositoryId, RepositoryPriority};
use getter_operations::dependencies::{
    autoremove_execute, autoremove_plan, package_dependencies, DependencyStatus,
};
use getter_operations::handle_json_rpc_at;
use getter_operations::text_state_store::upsert_repository;
use getter_storage::text_state::{
    atomic_write, load_vdb_entry, upsert_vdb_entry, AnnotationBlock, Atom, TextStateLayout,
    VdbRecord, WorldDocument,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn write_repo_package(
    repo_root: &Path,
    package_id: &str,
    display_name: &str,
    metadata_depends: &[&str],
    lua_script: Option<(&str, &str)>,
) {
    let parts: Vec<&str> = package_id.split('/').collect();
    let mut pkg_dir = repo_root.to_path_buf();
    for p in &parts {
        pkg_dir.push(p);
    }
    fs::create_dir_all(&pkg_dir).unwrap();

    let pkg_name = parts.last().unwrap();
    let meta = json!({
        "type": "android:app",
        "display_name": display_name,
        "depends": metadata_depends,
        "android": {
            "package_name": format!("org.example.{pkg_name}")
        }
    });
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        serde_json::to_string_pretty(&meta).unwrap(),
    )
    .unwrap();

    if let Some((script_name, body)) = lua_script {
        fs::write(pkg_dir.join(script_name), body).unwrap();
    }
}

fn setup_repo(data_dir: &Path) -> std::path::PathBuf {
    let repo_dir = data_dir.join("repo").join("main");
    fs::create_dir_all(repo_dir.join(".metadata")).unwrap();
    fs::write(
        repo_dir.join(".metadata").join("metadata.jsonc"),
        r#"{ "id": "main", "name": "Main", "api_version": "getter.repo.v1" }"#,
    )
    .unwrap();
    upsert_repository(
        data_dir,
        &RepositoryId::new("main").unwrap(),
        Some(&repo_dir),
        Some(RepositoryPriority::new(50)),
        None,
        false,
    )
    .unwrap();
    repo_dir
}

fn add_world(data_dir: &Path, pkg_id: &str) {
    let layout = TextStateLayout::new(data_dir);
    let mut doc = WorldDocument::load(&layout.world).unwrap();
    let atom = Atom::unversioned(pkg_id.parse().unwrap());
    doc.push_entry(atom, AnnotationBlock::default());
    atomic_write(&doc.path, &doc.to_text()).unwrap();
}

fn install_vdb(data_dir: &Path, pkg_id: &str, version: &str) {
    let rec = VdbRecord::with_now(pkg_id, Some("main".to_owned()), version, Vec::new());
    upsert_vdb_entry(data_dir, &rec).unwrap();
}

fn rpc(data_dir: &Path, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();
    let resp = handle_json_rpc_at(data_dir, &req);
    serde_json::from_str(&resp).unwrap()
}

#[test]
fn versioned_dependencies_satisfied_mismatch_and_upgrade_conflict() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let repo = setup_repo(data_dir);

    // Core runtime -> LSPosed framework -> Module
    write_repo_package(&repo, "android/zygisk", "Zygisk", &[], None);
    write_repo_package(
        &repo,
        "android/lsposed",
        "LSPosed",
        &[">=android/zygisk-1.0.0"],
        None,
    );
    write_repo_package(
        &repo,
        "android/lspmodule",
        "LSP Module",
        &[">=android/lsposed-1.9.2", "<android/lsposed-2.0.0"],
        None,
    );

    add_world(data_dir, "android/lspmodule");
    install_vdb(data_dir, "android/zygisk", "1.2.0");
    install_vdb(data_dir, "android/lsposed", "1.9.2");
    install_vdb(data_dir, "android/lspmodule", "3.0.0");

    // 1. All constraints satisfied and topological order puts zygisk -> lsposed -> lspmodule.
    let mod_deps = package_dependencies(data_dir, "android/lspmodule", None).unwrap();
    assert!(mod_deps.is_world);
    assert_eq!(mod_deps.dependencies.len(), 2);
    assert!(mod_deps.dependencies.iter().all(|d| d.satisfied));
    assert!(mod_deps.cycles.is_empty());
    assert!(mod_deps.conflicts.is_empty());
    assert_eq!(
        mod_deps.transitive_order,
        vec![
            "android/zygisk".to_owned(),
            "android/lsposed".to_owned(),
            "android/lspmodule".to_owned(),
        ]
    );

    // 2. Checking LSPosed candidate upgrade to 2.0.0 detects conflict with lspmodule (<2.0.0).
    let lsp_upgrade = package_dependencies(data_dir, "android/lsposed", Some("2.0.0")).unwrap();
    assert!(!lsp_upgrade.is_world);
    assert_eq!(lsp_upgrade.required_by.len(), 2);
    assert_eq!(lsp_upgrade.conflicts.len(), 1);
    assert_eq!(lsp_upgrade.conflicts[0].required_by, "android/lspmodule");
    assert_eq!(
        lsp_upgrade.conflicts[0].constraint.as_deref(),
        Some("<2.0.0")
    );

    // 3. Downgrading LSPosed to 1.8.6 causes version_mismatch on >=1.9.2.
    install_vdb(data_dir, "android/lsposed", "1.8.6");
    let mod_mismatch = package_dependencies(data_dir, "android/lspmodule", None).unwrap();
    let ge_edge = mod_mismatch
        .dependencies
        .iter()
        .find(|d| d.constraint.as_deref() == Some(">=1.9.2"))
        .unwrap();
    assert!(!ge_edge.satisfied);
    assert_eq!(ge_edge.status, DependencyStatus::VersionMismatch);
}

#[cfg(feature = "lua")]
#[test]
fn lua_depends_and_per_version_update_candidate_depends_are_parsed() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let repo = setup_repo(data_dir);

    write_repo_package(&repo, "android/framework", "Framework", &[], None);
    write_repo_package(&repo, "android/helper", "Helper", &[], None);
    write_repo_package(
        &repo,
        "android/plugin",
        "Plugin",
        &[],
        Some((
            "1.0.0.lua",
            r#"#!/bin/upa-lua v1
return {
    name = "Plugin",
    depends = { ">=android/framework-2.0.0" },
    updates = {
        {
            version = "1.0.0",
            dependencies = { ">=android/helper-1.5.0" }
        }
    }
}
"#,
        )),
    );

    add_world(data_dir, "android/plugin");
    install_vdb(data_dir, "android/plugin", "1.0.0");
    install_vdb(data_dir, "android/framework", "2.1.0");
    // helper is missing

    let deps = package_dependencies(data_dir, "android/plugin", None).unwrap();
    assert_eq!(deps.dependencies.len(), 2);
    let fw = deps
        .dependencies
        .iter()
        .find(|d| d.package_id.as_deref() == Some("android/framework"))
        .unwrap();
    assert!(fw.satisfied);
    let helper = deps
        .dependencies
        .iter()
        .find(|d| d.package_id.as_deref() == Some("android/helper"))
        .unwrap();
    assert!(!helper.satisfied);
    assert_eq!(helper.status, DependencyStatus::Missing);
}

#[test]
fn cycle_detection_and_contradictory_bounds_conflict() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let repo = setup_repo(data_dir);

    write_repo_package(&repo, "android/alpha", "Alpha", &["android/beta"], None);
    write_repo_package(&repo, "android/beta", "Beta", &["android/alpha"], None);
    write_repo_package(
        &repo,
        "android/broken",
        "Broken",
        &[">=android/alpha-2.0.0", "<android/alpha-1.0.0"],
        None,
    );

    install_vdb(data_dir, "android/alpha", "1.5.0");
    install_vdb(data_dir, "android/beta", "1.0.0");

    let alpha = package_dependencies(data_dir, "android/alpha", None).unwrap();
    assert_eq!(alpha.cycles.len(), 1);
    assert_eq!(
        alpha.cycles[0],
        vec![
            "android/alpha".to_owned(),
            "android/beta".to_owned(),
            "android/alpha".to_owned()
        ]
    );

    let broken = package_dependencies(data_dir, "android/broken", None).unwrap();
    assert!(!broken.conflicts.is_empty());
    assert!(broken
        .dependencies
        .iter()
        .all(|d| d.status == DependencyStatus::Conflict));
}

#[test]
fn autoremove_plan_execute_protection_and_keep_in_world_rpc() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let repo = setup_repo(data_dir);

    // world: app1 -> lib_used
    // unused chain: orphan_mid -> orphan_leaf
    write_repo_package(&repo, "android/libused", "Used Lib", &[], None);
    write_repo_package(&repo, "android/app1", "App One", &["android/libused"], None);
    write_repo_package(&repo, "android/orphanleaf", "Orphan Leaf", &[], None);
    write_repo_package(
        &repo,
        "android/orphanmid",
        "Orphan Mid",
        &["android/orphanleaf"],
        None,
    );

    add_world(data_dir, "android/app1");
    install_vdb(data_dir, "android/app1", "1.0.0");
    install_vdb(data_dir, "android/libused", "2.0.0");
    install_vdb(data_dir, "android/orphanmid", "1.1.0");
    install_vdb(data_dir, "android/orphanleaf", "0.9.0");

    // Plan should only list orphanmid (first!) and orphanleaf (second!), NOT app1 or libused.
    let plan = autoremove_plan(data_dir).unwrap();
    let unused_ids: Vec<&str> = plan
        .unused_dependencies
        .iter()
        .map(|u| u.package_id.as_str())
        .collect();
    assert_eq!(unused_ids, vec!["android/orphanmid", "android/orphanleaf"]);
    assert_eq!(plan.unused_dependencies[0].name, "Orphan Mid");

    // Trying to autoremove libused (still required by app1) or app1 (@world) must be refused.
    let refused = autoremove_execute(
        data_dir,
        Some(&["android/app1".to_owned(), "android/libused".to_owned()]),
        false,
    )
    .unwrap();
    assert!(refused.removed.is_empty());
    assert_eq!(refused.skipped.len(), 2);

    // Promoting orphanleaf to @world via world.add RPC keeps it out of autoremove_plan.
    let keep_resp = rpc(
        data_dir,
        "world.add",
        json!({ "atom": "android/orphanleaf" }),
    );
    assert!(
        keep_resp.get("error").is_none(),
        "world.add error: {keep_resp}"
    );
    assert_eq!(keep_resp["result"]["in_world"], Value::Bool(true));

    let plan_after_keep = rpc(data_dir, "package.autoremove_plan", json!({}));
    assert!(plan_after_keep.get("error").is_none());
    let remaining_unused = plan_after_keep["result"]["unused_dependencies"]
        .as_array()
        .unwrap();
    assert_eq!(remaining_unused.len(), 1);
    assert_eq!(remaining_unused[0]["package_id"], "android/orphanmid");

    // Execute autoremove via RPC removes orphanmid and deletes its VDB record.
    let exec_resp = rpc(data_dir, "package.autoremove", json!({}));
    assert!(
        exec_resp.get("error").is_none(),
        "autoremove error: {exec_resp}"
    );
    assert_eq!(exec_resp["result"]["removed"], json!(["android/orphanmid"]));
    assert!(load_vdb_entry(data_dir, "android/orphanmid")
        .unwrap()
        .is_none());
    assert!(load_vdb_entry(data_dir, "android/orphanleaf")
        .unwrap()
        .is_some());
}
