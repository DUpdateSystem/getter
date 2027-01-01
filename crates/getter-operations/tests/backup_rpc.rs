//! Integration tests for `backup.export` and `backup.restore` JSON-RPC,
//! portable `repos.conf` locations, user-owned local/generated repos,
//! up-front validation & atomic restore, ADR-0015 permission opt-in,
//! and URL credential redaction.

use getter_core::{RepositoryId, RepositoryPriority};
use getter_operations::handle_json_rpc_at;
use getter_operations::text_state_store::{
    generated_repository_config, list_repositories, list_tracked_packages, upsert_repository,
};
use getter_storage::text_state::ReposConfDocument;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn rpc(data_dir: &Path, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let raw = handle_json_rpc_at(data_dir, &req.to_string());
    serde_json::from_str(&raw).expect("valid JSON-RPC response")
}

#[test]
fn upsert_repository_stores_portable_relative_location_and_resolves_against_data_dir() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path();
    let autogen_dir = data_dir.join("repo/autogen");
    fs::create_dir_all(&autogen_dir).unwrap();

    let id: RepositoryId = "autogen".parse().unwrap();
    upsert_repository(
        data_dir,
        &id,
        Some(&autogen_dir),
        Some(RepositoryPriority::GENERATED_FALLBACK),
        Some(false),
        false,
    )
    .unwrap();

    let raw_conf = fs::read_to_string(data_dir.join("etc/portage/repos.conf")).unwrap();
    assert!(
        raw_conf.contains("location = repo/autogen"),
        "expected portable relative location, got:\n{raw_conf}"
    );
    assert!(
        !raw_conf.contains(&data_dir.to_string_lossy().to_string()),
        "repos.conf should not embed machine-specific absolute data_dir:\n{raw_conf}"
    );

    let repos = list_repositories(data_dir).unwrap();
    let autogen = repos.iter().find(|r| r.id.as_str() == "autogen").unwrap();
    assert_eq!(
        autogen.path.as_deref(),
        Some(autogen_dir.to_string_lossy().as_ref())
    );

    let (_, gen_path, _) = generated_repository_config(data_dir).unwrap();
    assert_eq!(gen_path, autogen_dir);
}

#[test]
fn backup_export_restore_preserves_autogen_and_local_recipes_and_normalizes_absolute_paths() {
    let src_tmp = TempDir::new().unwrap();
    let src = src_tmp.path();

    // Simulate a legacy data_dir that still has an absolute location in repos.conf.
    fs::create_dir_all(src.join("etc/portage/sets")).unwrap();
    fs::create_dir_all(src.join("etc/portage/env")).unwrap();
    fs::create_dir_all(src.join("var/lib/portage")).unwrap();
    fs::create_dir_all(src.join("repo/autogen/android/org.example.gen")).unwrap();
    fs::create_dir_all(src.join("repo/autogen/.autogen-transaction-1")).unwrap();
    fs::create_dir_all(src.join("repo/local/android/org.example.local")).unwrap();

    let legacy_repos_conf = format!(
        "[autogen]\nlocation = {}\npriority = -100\nauto-sync = no\n\n         [local]\nlocation = {}\npriority = 100\nauto-sync = no\n\n         [official]\nsync-type = git\nsync-uri = https://user:secretpass@example.invalid/rules.git\npriority = 50\n",
        src.join("repo/autogen").display(),
        src.join("repo/local").display(),
    );
    fs::write(src.join("etc/portage/repos.conf"), legacy_repos_conf).unwrap();
    fs::write(
        src.join("etc/portage/make.conf.lua"),
        "http_proxy = \"http://alice:hunter2@proxy.local:8080\"\n",
    )
    .unwrap();
    fs::write(
        src.join("var/lib/portage/world"),
        "android/org.example.gen::autogen\nandroid/org.example.local::local\n",
    )
    .unwrap();
    fs::write(
        src.join("etc/permissions"),
        "source:github\nallow_free_network\n",
    )
    .unwrap();
    fs::write(
        src.join("repo/autogen/android/org.example.gen/metadata.jsonc"),
        "{\"name\": \"Gen App\", \"permissions\": [\"allow_free_network\"]}\n",
    )
    .unwrap();
    fs::write(
        src.join("repo/autogen/android/org.example.gen/9999.lua"),
        "#!/bin/upa-lua v1\nreturn {}\n",
    )
    .unwrap();
    // Transient autogen journal must NOT be exported.
    fs::write(
        src.join("repo/autogen/.autogen-transaction-1/journal.json"),
        "{}\n",
    )
    .unwrap();
    fs::write(
        src.join("repo/local/android/org.example.local/metadata.jsonc"),
        "{\"name\": \"Local App\"}\n",
    )
    .unwrap();

    let exported = rpc(src, "backup.export", json!({}));
    assert!(
        exported.get("result").is_some(),
        "backup.export failed: {exported}"
    );
    let result = &exported["result"];
    let bundle = &result["bundle"];
    let warnings = result["warnings"].as_array().unwrap();

    // Verify URL credentials were stripped and warned.
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "backup.redacted_url_credentials"
                && w["path"] == "etc/portage/repos.conf"),
        "expected repos.conf credential redaction warning: {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "backup.redacted_url_credentials"
                && w["path"] == "etc/portage/make.conf.lua"),
        "expected make.conf.lua credential redaction warning: {warnings:?}"
    );

    let files = bundle["files"].as_array().unwrap();
    let paths: Vec<&str> = files.iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert!(paths.contains(&"repo/autogen/android/org.example.gen/metadata.jsonc"));
    assert!(paths.contains(&"repo/autogen/android/org.example.gen/9999.lua"));
    assert!(paths.contains(&"repo/local/android/org.example.local/metadata.jsonc"));
    assert!(!paths.iter().any(|p| p.contains(".autogen-transaction-")));

    let repos_entry = files
        .iter()
        .find(|f| f["path"] == "etc/portage/repos.conf")
        .unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(repos_entry.contains("location = repo/autogen"));
    assert!(repos_entry.contains("location = repo/local"));
    assert!(!repos_entry.contains("secretpass"));
    assert!(repos_entry.contains("https://example.invalid/rules.git"));

    let make_conf_entry = files
        .iter()
        .find(|f| f["path"] == "etc/portage/make.conf.lua")
        .unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(!make_conf_entry.contains("hunter2"));
    assert!(make_conf_entry.contains("http://proxy.local:8080"));

    // Restore into a completely different destination directory WITHOUT restore_permissions.
    let dst_tmp = TempDir::new().unwrap();
    let dst = dst_tmp.path();
    let restore_no_perms = rpc(
        dst,
        "backup.restore",
        json!({ "bundle": bundle, "restore_permissions": false }),
    );
    assert!(
        restore_no_perms.get("result").is_some(),
        "backup.restore failed: {restore_no_perms}"
    );
    assert_eq!(
        restore_no_perms["result"]["permissions_restored"],
        json!(false)
    );
    assert_eq!(
        restore_no_perms["result"]["skipped"],
        json!(["etc/permissions"])
    );
    // ADR-0015: nothing granted when restore_permissions is false.
    let dst_perms = rpc(dst, "permissions.list", json!({}));
    assert!(
        dst_perms.get("result").is_some(),
        "permissions.list failed: {dst_perms}"
    );
    let granted_before: Vec<&str> = dst_perms["result"]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["granted"].as_bool() == Some(true))
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(
        granted_before.is_empty(),
        "expected zero granted permissions when restore_permissions=false, got: {granted_before:?}"
    );

    // Verify generated & local packages resolve in the new data_dir!
    let tracked = list_tracked_packages(dst).unwrap();
    assert_eq!(tracked.len(), 2);
    for pkg in &tracked {
        assert_eq!(
            pkg.package_resolution.as_str(),
            "official_repository_package",
            "expected {} to resolve in restored repo, got {:?}",
            pkg.package_id,
            pkg.package_resolution
        );
    }

    // Now restore WITH explicit restore_permissions: true.
    let restore_with_perms = rpc(
        dst,
        "backup.restore",
        json!({ "bundle": bundle, "restore_permissions": true }),
    );
    assert!(
        restore_with_perms.get("result").is_some(),
        "backup.restore with permissions failed: {restore_with_perms}"
    );
    assert_eq!(
        restore_with_perms["result"]["permissions_restored"],
        json!(true)
    );
    let dst_perms_after = rpc(dst, "permissions.list", json!({}));
    let granted: Vec<&str> = dst_perms_after["result"]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["granted"].as_bool() == Some(true))
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(granted.contains(&"source:github"), "granted: {granted:?}");
    assert!(
        granted.contains(&"allow_free_network"),
        "granted: {granted:?}"
    );
}

#[test]
fn backup_restore_accepts_legacy_v1_and_normalizes_old_absolute_autogen_location() {
    let dst_tmp = TempDir::new().unwrap();
    let dst = dst_tmp.path();

    let v1_bundle = json!({
        "format": "upgradeall-getter-backup",
        "version": 1,
        "secrets_excluded": true,
        "files": [
            {
                "path": "etc/portage/repos.conf",
                "content": "[autogen]\nlocation = /data/user/0/net.xzos.upgradeall/files/getter/repo/autogen\npriority = -100\nauto-sync = no\n"
            },
            {
                "path": "var/lib/portage/world",
                "content": "android/org.example.app\n"
            }
        ]
    });

    let res = rpc(
        dst,
        "backup.restore",
        json!({ "bundle": v1_bundle, "restore_permissions": false }),
    );
    assert!(res.get("result").is_some(), "v1 restore failed: {res}");
    let doc = ReposConfDocument::load(dst.join("etc/portage/repos.conf")).unwrap();
    assert_eq!(
        doc.section("autogen").and_then(|s| s.location()),
        Some("repo/autogen")
    );
    assert!(res["result"]["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == "backup.normalized_repo_location"));
}

#[test]
fn backup_restore_rejects_midway_conflicts_atomically_without_partial_writes() {
    let dst_tmp = TempDir::new().unwrap();
    let dst = dst_tmp.path();

    // Pre-existing state: world has original content, and repos.conf is a directory!
    fs::create_dir_all(dst.join("var/lib/portage")).unwrap();
    fs::write(dst.join("var/lib/portage/world"), "android/org.keep.me\n").unwrap();
    fs::create_dir_all(dst.join("etc/portage/repos.conf")).unwrap();
    fs::write(
        dst.join("etc/portage/repos.conf/10-existing.conf"),
        "[existing]\npriority = 10\n",
    )
    .unwrap();

    let conflicting_bundle = json!({
        "format": "upgradeall-getter-backup",
        "version": 2,
        "secrets_excluded": true,
        "files": [
            {
                "path": "var/lib/portage/world",
                "content": "android/org.overwritten\n"
            },
            {
                "path": "etc/portage/repos.conf",
                "content": "[official]\npriority = 100\n"
            }
        ]
    });

    let res = rpc(
        dst,
        "backup.restore",
        json!({ "bundle": conflicting_bundle, "restore_permissions": false }),
    );
    assert!(
        res.get("error").is_some(),
        "expected conflict error, got: {res}"
    );
    assert_eq!(res["error"]["data"]["code"], json!("backup.conflict"));

    // Verify ZERO partial writes: world is completely untouched!
    let world_after = fs::read_to_string(dst.join("var/lib/portage/world")).unwrap();
    assert_eq!(world_after, "android/org.keep.me\n");
}

#[test]
fn restore_over_same_install_keeps_existing_url_credentials() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::create_dir_all(dir.join("etc/portage")).unwrap();
    fs::write(
        dir.join("etc/portage/repos.conf"),
        "[private]\nsync-type = git\nsync-uri = https://alice:secret@example.invalid/rules.git\npriority = 50\n\n[other]\nsync-uri = https://bob:pw@example.invalid/other.git\n",
    )
    .unwrap();
    let bundle = json!({
        "format": "upgradeall-getter-backup",
        "version": 2,
        "files": [
            {"path": "etc/portage/repos.conf", "content": "[private]\nsync-type = git\nsync-uri = https://example.invalid/rules.git\npriority = 50\n\n[other]\nsync-uri = https://example.invalid/changed.git\n"}
        ]
    });
    let res = rpc(dir, "backup.restore", json!({ "bundle": bundle }));
    assert!(res.get("result").is_some(), "restore failed: {res}");
    let text = fs::read_to_string(dir.join("etc/portage/repos.conf")).unwrap();
    assert!(
        text.contains("https://alice:secret@example.invalid/rules.git"),
        "{text}"
    );
    assert!(
        text.contains("https://example.invalid/changed.git"),
        "{text}"
    );
    assert!(!text.contains("bob:pw"), "{text}");
    assert!(res["result"]["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == "backup.preserved_url_credentials"));
}

#[test]
fn backup_restore_replace_mode_removes_extra_config_files_only_when_opted_in() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();

    // Pre-existing config files on disk.
    std::fs::create_dir_all(data.join("etc/portage/package.mask")).unwrap();
    std::fs::create_dir_all(data.join("var/lib/portage")).unwrap();
    std::fs::write(
        data.join("etc/portage/package.mask/extra.mask"),
        "android/old.app\n",
    )
    .unwrap();
    std::fs::write(data.join("var/lib/portage/world"), "android/old.app\n").unwrap();
    std::fs::write(data.join("etc/permissions"), "source:github\n").unwrap();

    let bundle = json!({
        "format": "upgradeall-getter-backup",
        "version": 2,
        "secrets_excluded": true,
        "files": [
            { "path": "var/lib/portage/world", "content": "android/new.app\n" }
        ]
    });

    // Default (merge) mode keeps extra.mask and etc/permissions.
    let merge_resp = rpc(
        data,
        "backup.restore",
        json!({ "bundle": bundle, "restore_permissions": false }),
    );
    assert!(
        merge_resp.get("error").is_none(),
        "merge failed: {merge_resp}"
    );
    assert_eq!(merge_resp["result"]["removed"], json!([]));
    assert!(data.join("etc/portage/package.mask/extra.mask").exists());
    assert!(data.join("etc/permissions").exists());

    // Explicit replace mode removes extra.mask, keeps etc/permissions when restore_permissions=false.
    let replace_resp = rpc(
        data,
        "backup.restore",
        json!({ "bundle": bundle, "restore_permissions": false, "replace": true }),
    );
    assert!(
        replace_resp.get("error").is_none(),
        "replace failed: {replace_resp}"
    );
    assert_eq!(
        replace_resp["result"]["removed"],
        json!(["etc/portage/package.mask/extra.mask"])
    );
    assert!(!data.join("etc/portage/package.mask/extra.mask").exists());
    assert!(data.join("etc/permissions").exists());

    // Replace mode with restore_permissions=true also removes unbundled etc/permissions.
    let replace_perms = rpc(
        data,
        "backup.restore",
        json!({ "bundle": bundle, "restore_permissions": true, "replace": true }),
    );
    assert!(
        replace_perms.get("error").is_none(),
        "replace perms failed: {replace_perms}"
    );
    assert_eq!(
        replace_perms["result"]["removed"],
        json!(["etc/permissions"])
    );
    assert!(!data.join("etc/permissions").exists());
}
