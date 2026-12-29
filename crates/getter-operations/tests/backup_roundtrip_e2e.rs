//! End-to-end integration tests for the JSON-RPC backup/restore workflow used
//! by UpgradeAll (`config.classify` -> `file.read` -> `file.write`).
//!
//! Exercises realistic Portage-style text state (world with tags/notes/pins,
//! sets & world_sets, repos.conf, make.conf.lua, package.*, package.env +
//! env/*.lua, permissions) plus security & edge cases (symlink exclusion,
//! path traversal rejection, restore ordering, and file-vs-dir conflict on
//! restore over existing data).

use getter_operations::handle_json_rpc_at;
use getter_storage::text_state::ReposConfDocument;
use serde_json::{json, Value};
use std::collections::BTreeMap;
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

/// Mirrors UpgradeAll `GetterBackupService.exportBundle`.
fn export_bundle(data_dir: &Path) -> Vec<(String, String)> {
    let cls = rpc(data_dir, "config.classify", json!({ "paths": null }));
    assert!(cls.get("result").is_some(), "config.classify failed: {cls}");
    let entries = cls["result"]["files"].as_array().expect("files array");
    let mut out = Vec::new();
    for entry in entries {
        if !entry["exists"].as_bool().unwrap_or(false) {
            continue;
        }
        if entry["is_directory"].as_bool().unwrap_or(false) {
            continue;
        }
        let path = entry["path"].as_str().unwrap().to_owned();
        if path == "usr/share/getter/make.globals.lua" {
            continue;
        }
        let reasons = entry["reasons"]
            .as_array()
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        if reasons
            .iter()
            .any(|r| r["message_i18n"].as_str().unwrap_or("").contains("symlink"))
        {
            continue;
        }
        let read = rpc(data_dir, "file.read", json!({ "path": path }));
        assert!(
            read.get("result").is_some(),
            "file.read({path}) failed: {read}"
        );
        if !read["result"]["exists"].as_bool().unwrap_or(false) {
            continue;
        }
        let bytes = read["result"]["bytes"].as_str().unwrap().to_owned();
        out.push((path, bytes));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn restore_order_rank(path: &str) -> u8 {
    if path == "etc/portage/package.env" {
        0
    } else if path.starts_with("etc/portage/sets/") {
        1
    } else if path.starts_with("etc/portage/env/") {
        3
    } else if path == "var/lib/portage/world_sets" {
        4
    } else {
        2
    }
}

/// Mirrors UpgradeAll `GetterBackupService.restoreBundle`.
fn restore_bundle(
    data_dir: &Path,
    files: &[(String, String)],
) -> (Vec<String>, BTreeMap<String, String>) {
    let mut ordered = files.to_vec();
    ordered.sort_by(|a, b| {
        restore_order_rank(&a.0)
            .cmp(&restore_order_rank(&b.0))
            .then_with(|| a.0.cmp(&b.0))
    });
    let mut restored = Vec::new();
    let mut failed = BTreeMap::new();
    for (path, content) in ordered {
        let cur = rpc(data_dir, "file.read", json!({ "path": path }));
        if let Some(err) = cur.get("error") {
            failed.insert(path, format!("file.read error: {err}"));
            continue;
        }
        if cur["result"]["readonly"].as_bool().unwrap_or(false) {
            failed.insert(path, "read-only file".to_owned());
            continue;
        }
        if cur["result"]["exists"].as_bool().unwrap_or(false)
            && cur["result"]["bytes"].as_str() == Some(content.as_str())
        {
            restored.push(path);
            continue;
        }
        let base_hash = cur["result"]["base_hash"].as_str().unwrap().to_owned();
        let wr = rpc(
            data_dir,
            "file.write",
            json!({
                "path": path,
                "bytes": content,
                "base_hash": base_hash,
            }),
        );
        if let Some(err) = wr.get("error") {
            failed.insert(path, format!("file.write error: {err}"));
        } else {
            restored.push(path);
        }
    }
    (restored, failed)
}

fn populate_realistic_state(root: &Path) {
    fs::create_dir_all(root.join("etc/portage/sets")).unwrap();
    fs::create_dir_all(root.join("etc/portage/env")).unwrap();
    fs::create_dir_all(root.join("var/lib/portage")).unwrap();

    fs::write(
        root.join("etc/portage/make.conf.lua"),
        "ALLOW_FREE_NETWORK = true\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/repos.conf"),
        "[DEFAULT]\nmain-repo = official\n\n[official]\nlocation = var/db/repos/official\nsync-type = git\nsync-uri = https://example.invalid/rules.git\npriority = 100\n",
    )
    .unwrap();
    fs::write(
        root.join("var/lib/portage/world"),
        "# tags: favorite, tools\n# note: primary browser\n# pin-version: 1.2.3\nandroid/org.example.app\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/sets/daily"),
        "# set-tags: favorite\n# set-note: daily apps\nandroid/org.example.daily\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/sets/disabled"),
        "android/org.example.disabled\n",
    )
    .unwrap();
    fs::write(root.join("var/lib/portage/world_sets"), "@daily\n").unwrap();

    fs::write(
        root.join("etc/portage/package.mask"),
        ">=android/org.example.app-2.0.0\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/package.unmask"),
        "=android/org.example.app-2.0.1\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/package.accept_keywords"),
        "android/org.example.app ~prerelease\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/package.use"),
        "android/org.example.app abi_arm64\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/package.license"),
        "android/org.example.app *\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/mirrors"),
        "github https://mirror.example.invalid/github\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/package.env"),
        "android/org.example.app fast\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/env/fast.lua"),
        "ALLOW_FREE_NETWORK = false\n",
    )
    .unwrap();

    let g1 = rpc(root, "permissions.grant", json!({ "id": "source:github" }));
    assert!(g1.get("result").is_some(), "permissions.grant failed: {g1}");
    let g2 = rpc(
        root,
        "permissions.grant",
        json!({ "id": "network:host:api.github.com" }),
    );
    assert!(g2.get("result").is_some(), "permissions.grant failed: {g2}");
}

#[test]
fn backup_roundtrip_restores_full_text_state_and_skips_symlinks() {
    let src_tmp = TempDir::new().unwrap();
    let src = src_tmp.path();
    populate_realistic_state(src);

    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hosts", src.join("etc/portage/evil_link.lua")).unwrap();

    let bundle = export_bundle(src);
    assert!(
        !bundle.iter().any(|(p, _)| p.contains("evil_link")),
        "symlink must never be exported"
    );
    assert!(
        !bundle
            .iter()
            .any(|(p, _)| p == "usr/share/getter/make.globals.lua"),
        "make.globals.lua must never be exported"
    );
    assert!(
        bundle.iter().any(|(p, _)| p == "var/lib/portage/world"),
        "world must be exported"
    );
    assert!(
        bundle.iter().any(|(p, _)| p == "etc/permissions"),
        "permissions must be exported"
    );
    assert!(
        bundle.iter().any(|(p, _)| p == "etc/portage/env/fast.lua"),
        "env/fast.lua must be exported"
    );

    let dst_tmp = TempDir::new().unwrap();
    let dst = dst_tmp.path();
    let (restored, failed) = restore_bundle(dst, &bundle);
    assert!(
        failed.is_empty(),
        "expected clean restore, got failures: {failed:?}"
    );
    assert_eq!(restored.len(), bundle.len());

    // Verify env/fast.lua was classified as env_config (not env_hook) because package.env was restored first.
    let env_cls = rpc(
        dst,
        "config.classify",
        json!({ "paths": ["etc/portage/env/fast.lua"] }),
    );
    assert_eq!(
        env_cls["result"]["files"][0]["kind"].as_str(),
        Some("env"),
        "env/fast.lua should be classified as env_config after restore: {env_cls}"
    );

    // Verify world.list, world.show, permissions.list, and repos.conf all match.
    let src_world = rpc(src, "world.list", json!({ "include_disabled": true }));
    let dst_world = rpc(dst, "world.list", json!({ "include_disabled": true }));
    assert_eq!(src_world["result"], dst_world["result"]);

    let src_show = rpc(
        src,
        "world.show",
        json!({ "atom": "android/org.example.app" }),
    );
    let dst_show = rpc(
        dst,
        "world.show",
        json!({ "atom": "android/org.example.app" }),
    );
    assert_eq!(src_show["result"], dst_show["result"]);
    assert_eq!(dst_show["result"]["pin_version"].as_str(), Some("1.2.3"));
    assert_eq!(dst_show["result"]["note"].as_str(), Some("primary browser"));

    let src_perms = rpc(src, "permissions.list", json!({}));
    let dst_perms = rpc(dst, "permissions.list", json!({}));
    assert_eq!(
        src_perms["result"]["granted"],
        dst_perms["result"]["granted"]
    );

    let src_repos = ReposConfDocument::load(src.join("etc/portage/repos.conf")).unwrap();
    let dst_repos = ReposConfDocument::load(dst.join("etc/portage/repos.conf")).unwrap();
    assert_eq!(
        fs::read_to_string(src.join("etc/portage/repos.conf")).unwrap(),
        fs::read_to_string(dst.join("etc/portage/repos.conf")).unwrap()
    );
    assert!(src_repos.section("official").is_some());
    assert!(dst_repos.section("official").is_some());
}

#[test]
fn backup_rpc_rejects_path_traversal_and_disallowed_roots() {
    let tmp = TempDir::new().unwrap();
    let dst = tmp.path();

    for bad in [
        "../etc/passwd",
        "etc/portage/../../evil",
        r"etc\portage\make.conf.lua",
        "/etc/passwd",
        "etc/portage/bad\0name",
        "usr/share/getter/make.globals.lua",
        "var/db/repos/autogen/pkg/package.lua",
    ] {
        let wr = rpc(
            dst,
            "file.write",
            json!({ "path": bad, "bytes": "x", "base_hash": "0" }),
        );
        assert!(
            wr.get("error").is_some(),
            "expected file.write({bad:?}) to be rejected, got {wr}"
        );
    }
}

#[test]
fn backup_restore_over_existing_reports_dir_conflict_without_blocking_other_files() {
    let src_tmp = TempDir::new().unwrap();
    populate_realistic_state(src_tmp.path());
    let bundle = export_bundle(src_tmp.path());

    let dst_tmp = TempDir::new().unwrap();
    let dst = dst_tmp.path();
    fs::create_dir_all(dst.join("etc/portage/repos.conf")).unwrap();
    fs::write(
        dst.join("etc/portage/repos.conf/old.conf"),
        "[old]\nlocation = var/db/repos/old\n",
    )
    .unwrap();
    fs::create_dir_all(dst.join("etc/portage/sets")).unwrap();
    fs::write(
        dst.join("etc/portage/sets/stale"),
        "android/org.stale.pkg\n",
    )
    .unwrap();

    let (restored, failed) = restore_bundle(dst, &bundle);
    assert!(
        failed.contains_key("etc/portage/repos.conf"),
        "expected repos.conf dir conflict to be reported, got {failed:?}"
    );
    assert_eq!(failed.len(), 1, "only repos.conf should fail: {failed:?}");
    assert_eq!(restored.len(), bundle.len() - 1);
    assert!(
        dst.join("etc/portage/sets/stale").is_file(),
        "merge-style restore keeps files not in the bundle"
    );
}
