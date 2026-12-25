//! Integration tests for Slice 3 of `docs/design/config-ui.md`:
//! `config.list_entries`, `atom.add`/`remove`, `sets.add`/`remove`,
//! `world_sets.add`/`remove`, `tags.set`, `notes.set`,
//! `hooks.list`/`set_enabled`, and `editor.complete`/`hover`/`diagnostics`
//! dispatched through `getter_operations::handle_json_rpc_at`.
//!
//! Pure Rust (no `lua`/`mlua` toolchain required).

use getter_operations::config_format::sha256_hex;
use getter_operations::config_ui_rpc::{
    CODE_CONFLICT, CODE_INVALID, CODE_SYMLINK_REJECTED, CONFIG_CONFLICT_RPC_CODE,
};
use getter_operations::handle_json_rpc_at;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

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

fn write_rel(data_dir: &Path, rel: &str, content: &str) -> String {
    let path = data_dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, content).unwrap();
    sha256_hex(content.as_bytes())
}

#[test]
fn config_list_entries_covers_portage_text_files_and_missing_file() {
    let temp = tempdir().unwrap();
    let d = temp.path();

    // Missing file returns empty simple snapshot with empty-bytes hash.
    let missing = rpc(d, "config.list_entries", json!({ "file": "package.mask" }));
    assert!(missing.get("error").is_none(), "{missing}");
    assert_eq!(missing["result"]["exists"], false);
    assert_eq!(missing["result"]["mode"], "simple");
    assert_eq!(missing["result"]["base_hash"], sha256_hex(b""));
    assert_eq!(missing["result"]["entries"], json!([]));

    write_rel(
        d,
        "etc/portage/package.mask",
        "# header
=android/android/app.one-1.0
>=android/android/app.two-2.0::official
",
    );
    let mask = rpc(d, "config.list_entries", json!({ "file": "package.mask" }));
    assert_eq!(mask["result"]["mode"], "simple");
    assert_eq!(mask["result"]["entries"].as_array().unwrap().len(), 2);
    assert_eq!(mask["result"]["entries"][0]["line"], 2);
    assert_eq!(mask["result"]["entries"][0]["version_op"], "=");
    assert_eq!(mask["result"]["entries"][1]["repository"], "official");

    write_rel(
        d,
        "etc/portage/package.unmask",
        "=android/android/app.one-1.0
",
    );
    assert_eq!(
        rpc(
            d,
            "config.list_entries",
            json!({ "file": "package.unmask" })
        )["result"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    write_rel(
        d,
        "etc/portage/package.accept_keywords",
        "android/android/app.one ~beta
",
    );
    let kw = rpc(
        d,
        "config.list_entries",
        json!({ "file": "package.accept_keywords" }),
    );
    assert_eq!(kw["result"]["entries"][0]["actions"], json!(["~beta"]));

    write_rel(
        d,
        "etc/portage/package.use",
        "android/android/app.one -test debug
",
    );
    let use_res = rpc(d, "config.list_entries", json!({ "file": "package.use" }));
    assert_eq!(
        use_res["result"]["entries"][0]["actions"],
        json!(["-test", "debug"])
    );

    write_rel(
        d,
        "etc/portage/package.license",
        "android/android/app.one *
",
    );
    assert_eq!(
        rpc(
            d,
            "config.list_entries",
            json!({ "file": "package.license" })
        )["result"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    write_rel(
        d,
        "etc/portage/package.env",
        "android/android/android/app.one fast
",
    );
    let env_res = rpc(d, "config.list_entries", json!({ "file": "package.env" }));
    assert_eq!(
        env_res["result"]["entries"][0]["env_names"],
        json!(["fast"])
    );

    write_rel(
        d,
        "etc/portage/mirrors",
        "github https://mirror.example.com/
",
    );
    let mirrors = rpc(d, "config.list_entries", json!({ "file": "mirrors" }));
    assert_eq!(mirrors["result"]["entries"][0]["group"], "github");

    write_rel(
        d,
        "etc/portage/repos.conf",
        "[official]
location = var/db/repositories/official
sync-hooks-only-on-change = yes
priority = 10
",
    );
    let repos = rpc(d, "config.list_entries", json!({ "file": "repos.conf" }));
    assert_eq!(repos["result"]["mode"], "advanced");
    assert_eq!(repos["result"]["entries"][0]["section"], "official");
    assert_eq!(repos["result"]["entries"][0]["priority"], 10);

    write_rel(
        d,
        "etc/permissions",
        "# perms
allow:free-network
",
    );
    let perms = rpc(d, "config.list_entries", json!({ "file": "permissions" }));
    assert_eq!(
        perms["result"]["entries"][0]["permission_id"],
        "allow:free-network"
    );

    write_rel(
        d,
        "var/lib/portage/world",
        "# tags: favorite, dev
# note: keep pinned
# pin-version: 1.2.3
android/app.one
",
    );
    let world = rpc(d, "config.list_entries", json!({ "file": "world" }));
    let entry = &world["result"]["entries"][0];
    assert_eq!(entry["line"], 4);
    assert_eq!(entry["tags"], json!(["favorite", "dev"]));
    assert_eq!(entry["favorite"], true);
    assert_eq!(entry["note"], "keep pinned");
    assert_eq!(entry["pin_version"], "1.2.3");

    write_rel(
        d,
        "var/lib/portage/world_sets",
        "@daily
",
    );
    let ws = rpc(d, "config.list_entries", json!({ "file": "world_sets" }));
    assert_eq!(ws["result"]["entries"][0]["set"], "daily");

    write_rel(
        d,
        "etc/portage/sets/daily",
        "# set-tags: work
# set-note: daily apps
@core
# tags: favorite
android/app.two
",
    );
    let set_res = rpc(d, "config.list_entries", json!({ "file": "sets/daily" }));
    assert_eq!(
        set_res["result"]["set_annotations"]["tags"],
        json!(["work"])
    );
    assert_eq!(set_res["result"]["entries"][0]["kind"], "set");
    assert_eq!(set_res["result"]["entries"][0]["set"], "core");
    assert_eq!(set_res["result"]["entries"][1]["kind"], "atom");
    assert_eq!(set_res["result"]["entries"][1]["favorite"], true);
}

#[test]
fn atom_sets_and_world_sets_edits_preserve_order_comments_and_lock() {
    let temp = tempdir().unwrap();
    let d = temp.path();

    write_rel(
        d,
        "etc/portage/repos.conf",
        "[official]
location = var/db/repositories/official
",
    );

    // Add to package.mask (creates file, preserves insertion order & duplicates).
    let r1 = rpc(
        d,
        "atom.add",
        json!({
            "file": "package.mask",
            "atom": "android/z.app",
            "base_hash": sha256_hex(b""),
        }),
    );
    assert!(r1.get("error").is_none(), "{r1}");
    let h1 = r1["result"]["base_hash"].as_str().unwrap().to_owned();

    // Unknown repo alias rejected when repos.conf defines repositories.
    let bad_repo = rpc(
        d,
        "atom.add",
        json!({
            "file": "package.mask",
            "atom": "android/x.app::nonexistent",
            "base_hash": h1,
        }),
    );
    assert_eq!(bad_repo["error"]["data"]["code"], CODE_INVALID);
    assert_eq!(
        bad_repo["error"]["data"]["diagnostics"][0]["message_i18n"],
        "atom.unknown_repo"
    );

    // Conflict on stale base_hash.
    let conflict = rpc(
        d,
        "atom.add",
        json!({
            "file": "package.mask",
            "atom": "android/a.app",
            "base_hash": sha256_hex(b"stale"),
        }),
    );
    assert_eq!(conflict["error"]["code"], CONFIG_CONFLICT_RPC_CODE);
    assert_eq!(conflict["error"]["data"]["code"], CODE_CONFLICT);

    let r2 = rpc(
        d,
        "atom.add",
        json!({
            "file": "package.mask",
            "atom": "android/a.app",
            "base_hash": h1,
        }),
    );
    let h2 = r2["result"]["base_hash"].as_str().unwrap().to_owned();

    let r3 = rpc(
        d,
        "atom.add",
        json!({
            "file": "package.mask",
            "atom": "android/z.app",
            "base_hash": h2,
        }),
    );
    let h3 = r3["result"]["base_hash"].as_str().unwrap().to_owned();
    assert_eq!(
        fs::read_to_string(d.join("etc/portage/package.mask")).unwrap(),
        "android/z.app
android/a.app
android/z.app
"
    );

    // Remove the FIRST duplicate (line 1), leaving line 3 intact.
    let rm = rpc(
        d,
        "atom.remove",
        json!({
            "file": "package.mask",
            "atom": "android/z.app",
            "line": 1,
            "base_hash": h3,
        }),
    );
    assert!(rm.get("error").is_none(), "{rm}");
    assert_eq!(
        fs::read_to_string(d.join("etc/portage/package.mask")).unwrap(),
        "android/a.app
android/z.app
"
    );

    // sets.add creates file with no header, sets.remove removes exact line & annotations.
    let s1 = rpc(
        d,
        "sets.add",
        json!({
            "set": "dev",
            "atom": "android/app.dev",
            "base_hash": sha256_hex(b""),
        }),
    );
    assert!(s1.get("error").is_none(), "{s1}");
    assert_eq!(
        fs::read_to_string(d.join("etc/portage/sets/dev")).unwrap(),
        "android/app.dev
"
    );

    // Remove annotated entry in set and ensure opaque comment survives.
    let h_set = write_rel(
        d,
        "etc/portage/sets/dev",
        "# opaque header

# tags: favorite
# note: remove me
# pin-version: 2.0
android/app.dev
android/app.keep
",
    );
    let s_rm = rpc(
        d,
        "sets.remove",
        json!({
            "set": "dev",
            "atom": "android/app.dev",
            "line": 6,
            "base_hash": h_set,
        }),
    );
    assert!(s_rm.get("error").is_none(), "{s_rm}");
    assert_eq!(
        fs::read_to_string(d.join("etc/portage/sets/dev")).unwrap(),
        "# opaque header

android/app.keep
"
    );

    // world_sets.add / idempotent add / remove.
    let ws1 = rpc(
        d,
        "world_sets.add",
        json!({ "set": "dev", "base_hash": sha256_hex(b"") }),
    );
    assert_eq!(ws1["result"]["changed"], true);
    let h_ws1 = ws1["result"]["base_hash"].as_str().unwrap().to_owned();
    let ws2 = rpc(
        d,
        "world_sets.add",
        json!({ "set": "dev", "base_hash": h_ws1 }),
    );
    assert_eq!(ws2["result"]["changed"], false);
    let ws_rm = rpc(
        d,
        "world_sets.remove",
        json!({ "set": "dev", "base_hash": h_ws1 }),
    );
    assert_eq!(ws_rm["result"]["changed"], true);
    assert_eq!(
        fs::read_to_string(d.join("var/lib/portage/world_sets")).unwrap(),
        ""
    );
}

#[test]
fn tags_and_notes_preserve_pin_version_and_never_touch_package_mask_t7() {
    let temp = tempdir().unwrap();
    let d = temp.path();

    let h0 = write_rel(
        d,
        "var/lib/portage/world",
        "# tags: old
# note: initial note
# pin-version: 1.2.3
android/app.pinned
",
    );

    // Reject invalid tag token without mutating file.
    let bad_tag = rpc(
        d,
        "tags.set",
        json!({
            "file": "world",
            "line": 4,
            "tags": ["valid", "bad_tag"],
            "base_hash": h0,
        }),
    );
    assert_eq!(bad_tag["error"]["data"]["code"], CODE_INVALID);
    assert_eq!(
        bad_tag["error"]["data"]["diagnostics"][0]["message_i18n"],
        "tag.invalid"
    );

    // Update tags (deduplicates) — preserves # note: and # pin-version: (T7).
    let t1 = rpc(
        d,
        "tags.set",
        json!({
            "file": "world",
            "line": 4,
            "tags": ["favorite", "work", "favorite"],
            "base_hash": h0,
        }),
    );
    assert!(t1.get("error").is_none(), "{t1}");
    assert_eq!(t1["result"]["tags"], json!(["favorite", "work"]));
    let h1 = t1["result"]["base_hash"].as_str().unwrap().to_owned();
    let content_after_tags = fs::read_to_string(d.join("var/lib/portage/world")).unwrap();
    assert!(content_after_tags.contains(
        "# tags: favorite, work
"
    ));
    assert!(content_after_tags.contains(
        "# note: initial note
"
    ));
    assert!(content_after_tags.contains(
        "# pin-version: 1.2.3
"
    ));
    assert!(!d.join("etc/portage/package.mask").exists());

    // Update multiline notes — preserves # tags: and # pin-version:.
    let n1 = rpc(
        d,
        "notes.set",
        json!({
            "file": "world",
            "line": 4,
            "text": "line one\nline two",
            "base_hash": h1,
        }),
    );
    assert!(n1.get("error").is_none(), "{n1}");
    let h2 = n1["result"]["base_hash"].as_str().unwrap().to_owned();
    let content_after_note = fs::read_to_string(d.join("var/lib/portage/world")).unwrap();
    assert!(content_after_note.contains(
        "# note: line one
# note: line two
"
    ));
    assert!(content_after_note.contains(
        "# pin-version: 1.2.3
"
    ));

    let line_after_n1 = n1["result"]["line"].as_u64().unwrap();
    assert_eq!(line_after_n1, 5);
    // Empty note clears # note: lines only.
    let n2 = rpc(
        d,
        "notes.set",
        json!({
            "file": "world",
            "line": line_after_n1,
            "text": "",
            "base_hash": h2,
        }),
    );
    assert!(n2.get("error").is_none(), "{n2}");
    let content_cleared = fs::read_to_string(d.join("var/lib/portage/world")).unwrap();
    assert!(!content_cleared.contains("# note:"));
    assert!(content_cleared.contains(
        "# tags: favorite, work
"
    ));
    assert!(content_cleared.contains(
        "# pin-version: 1.2.3
"
    ));
}

#[test]
fn hooks_list_and_set_enabled_follow_u1_dot_rename_and_comment_marker() {
    let temp = tempdir().unwrap();
    let d = temp.path();

    // Early config env file referenced by package.env must NOT appear in hooks.list.
    write_rel(
        d,
        "etc/portage/package.env",
        "android/android/app.one fast
",
    );
    write_rel(d, "etc/portage/env/fast.lua", "MAKEOPTS = \"-j8\"\n");
    // Atomic temp file must be ignored.
    write_rel(
        d,
        "etc/portage/postsync.d/.01.lua.123.0.tmp",
        "function postsync(ctx) end
",
    );

    let bashrc_src = concat!(
        "-- keep this comment
",
        "function pre_src_prepare(ctx)
",
        "  ctx:log(\"preparing\")
",
        "end
",
        "
",
        "function post_pkg_postinst(ctx)
",
        "  ctx:log(\"done\")
",
        "end
",
    );
    let h_bashrc = write_rel(d, "etc/portage/bashrc.lua", bashrc_src);
    write_rel(
        d,
        "etc/portage/env/android/app.custom.lua",
        "function pre_src_configure(ctx)
end
function pre_pkg_nofetch(ctx)
end
",
    );
    write_rel(
        d,
        "etc/portage/postsync.d/10-notify.lua",
        "function postsync(ctx)
  ctx:log(\"synced\")
end
",
    );
    write_rel(
        d,
        "etc/portage/repo.postsync.d/.20-disabled.lua",
        "function repo_postsync(ctx)
  ctx:log(\"repo\")
end
",
    );

    let list = rpc(d, "hooks.list", json!({}));
    assert!(list.get("error").is_none(), "{list}");
    assert_eq!(
        list["result"]["exposed_phases"].as_array().unwrap().len(),
        10
    );

    let files = list["result"]["files"].as_array().unwrap();
    assert!(!files
        .iter()
        .any(|f| f["path"] == "etc/portage/env/fast.lua"));
    assert!(files.iter().all(|f| f["mode"] == "advanced"));

    // Disabled dot-prefixed file IS listed with enabled = false.
    let disabled_repo_hook = files
        .iter()
        .find(|f| f["path"] == "etc/portage/repo.postsync.d/.20-disabled.lua")
        .unwrap();
    assert_eq!(disabled_repo_hook["enabled"], false);
    assert_eq!(disabled_repo_hook["hidden"], true);

    // Unexposed phase pre_src_configure is NOT listed in functions, surfaces as diagnostic error.
    let custom_env = files
        .iter()
        .find(|f| f["path"] == "etc/portage/env/android/app.custom.lua")
        .unwrap();
    assert_eq!(custom_env["valid"], false);
    let custom_fns = custom_env["functions"].as_array().unwrap();
    assert_eq!(custom_fns.len(), 1);
    assert_eq!(custom_fns[0]["name"], "pre_pkg_nofetch");
    assert_eq!(custom_fns[0]["may_abort"], false);

    // U1 single-function disable: inserts -- getter-hook: disabled, keeps body & comment.
    let fn_off = rpc(
        d,
        "hooks.set_enabled",
        json!({
            "file": "etc/portage/bashrc.lua",
            "function": "pre_src_prepare",
            "enabled": false,
            "base_hash": h_bashrc,
        }),
    );
    assert!(fn_off.get("error").is_none(), "{fn_off}");
    let h_after_off = fn_off["result"]["base_hash"].as_str().unwrap().to_owned();
    let src_off = fs::read_to_string(d.join("etc/portage/bashrc.lua")).unwrap();
    assert!(src_off.contains(
        "-- keep this comment
-- getter-hook: disabled
function pre_src_prepare(ctx)"
    ));
    assert!(src_off.contains("ctx:log(\"preparing\")"));

    // Disabling again is idempotent (no duplicate marker).
    let fn_off2 = rpc(
        d,
        "hooks.set_enabled",
        json!({
            "file": "etc/portage/bashrc.lua",
            "function": "pre_src_prepare",
            "enabled": false,
            "base_hash": h_after_off,
        }),
    );
    assert!(fn_off2.get("error").is_none(), "{fn_off2}");
    let h_after_off2 = fn_off2["result"]["base_hash"].as_str().unwrap().to_owned();
    let src_off2 = fs::read_to_string(d.join("etc/portage/bashrc.lua")).unwrap();
    assert_eq!(src_off2.matches("-- getter-hook: disabled").count(), 1);

    // Re-enabling single function removes ONLY the marker line.
    let fn_on = rpc(
        d,
        "hooks.set_enabled",
        json!({
            "file": "etc/portage/bashrc.lua",
            "function": "pre_src_prepare",
            "enabled": true,
            "base_hash": h_after_off2,
        }),
    );
    assert!(fn_on.get("error").is_none(), "{fn_on}");
    let h_after_on = fn_on["result"]["base_hash"].as_str().unwrap().to_owned();
    let src_on = fs::read_to_string(d.join("etc/portage/bashrc.lua")).unwrap();
    assert!(!src_on.contains("-- getter-hook: disabled"));
    assert!(src_on.contains(
        "-- keep this comment
function pre_src_prepare(ctx)"
    ));
    assert!(src_on.contains("ctx:log(\"preparing\")"));

    // U1 whole-file disable renames bashrc.lua -> .bashrc.lua atomically.
    let file_off = rpc(
        d,
        "hooks.set_enabled",
        json!({
            "file": "etc/portage/bashrc.lua",
            "function": null,
            "enabled": false,
            "base_hash": h_after_on,
        }),
    );
    assert!(file_off.get("error").is_none(), "{file_off}");
    assert_eq!(file_off["result"]["file"], "etc/portage/.bashrc.lua");
    assert!(!d.join("etc/portage/bashrc.lua").exists());
    assert!(d.join("etc/portage/.bashrc.lua").exists());

    // Whole-file re-enable renames .bashrc.lua -> bashrc.lua.
    let file_on = rpc(
        d,
        "hooks.set_enabled",
        json!({
            "file": "etc/portage/.bashrc.lua",
            "function": null,
            "enabled": true,
            "base_hash": h_after_on,
        }),
    );
    assert!(file_on.get("error").is_none(), "{file_on}");
    assert_eq!(file_on["result"]["file"], "etc/portage/bashrc.lua");
    assert!(d.join("etc/portage/bashrc.lua").exists());
    assert!(!d.join("etc/portage/.bashrc.lua").exists());

    // Cannot toggle package.env early config file via hooks.set_enabled.
    let env_err = rpc(
        d,
        "hooks.set_enabled",
        json!({
            "file": "etc/portage/env/fast.lua",
            "function": null,
            "enabled": false,
            "base_hash": sha256_hex(b"MAKEOPTS = \"-j8\"\n"),
        }),
    );
    assert!(env_err.get("error").is_some());
}

#[test]
fn editor_diagnostics_complete_and_hover() {
    let temp = tempdir().unwrap();
    let d = temp.path();

    // Seed a repo package and a set for completion.
    fs::create_dir_all(d.join("repo/official/android/app.demo")).unwrap();
    fs::write(
        d.join("repo/official/android/app.demo/1.0.lua"),
        "return {}\n",
    )
    .unwrap();
    fs::write(
        d.join("repo/official/android/app.demo/metadata.jsonc"),
        r#"{"type":"android:app","android":{"package_name":"app.demo"}}"#,
    )
    .unwrap();
    write_rel(
        d,
        "etc/portage/sets/daily",
        "android/app.demo
",
    );

    // 1. Unknown variable warns without blocking; file is NOT written.
    let d1 = rpc(
        d,
        "editor.diagnostics",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": "MY_CUSTOM = \"x\"\nFEATURES = { \"bogus_feat\" }\n",
        }),
    );
    assert!(d1.get("error").is_none(), "{d1}");
    assert_eq!(d1["result"]["valid"], true);
    assert!(!d.join("etc/portage/make.conf.lua").exists());
    let diags1 = d1["result"]["diagnostics"].as_array().unwrap();
    assert!(diags1
        .iter()
        .any(|x| x["message_i18n"] == "config.unknown_variable" && x["severity"] == "warning"));
    assert!(diags1
        .iter()
        .any(|x| x["message_i18n"] == "config.feature_unknown" && x["severity"] == "warning"));

    // 2. -unknown-features-warn suppresses config.feature_unknown.
    let d2 = rpc(
        d,
        "editor.diagnostics",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": "FEATURES = { \"-unknown-features-warn\", \"bogus_feat\" }\n",
        }),
    );
    let diags2 = d2["result"]["diagnostics"].as_array().unwrap();
    assert!(!diags2
        .iter()
        .any(|x| x["message_i18n"] == "config.feature_unknown"));

    // 3. Syntax error returns valid=false with error diagnostic.
    let d3 = rpc(
        d,
        "editor.diagnostics",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": "MAKEOPTS = \n",
        }),
    );
    assert_eq!(d3["result"]["valid"], false);
    assert_eq!(d3["result"]["diagnostics"][0]["severity"], "error");

    // 4. Completions across make.conf.lua, hooks, repos.conf, package.mask, world_sets.
    let c_vars = rpc(
        d,
        "editor.complete",
        json!({
            "path": "etc/portage/make.conf.lua",
            "line": 1,
            "column": 1,
            "bytes": "\n",
        }),
    );
    assert!(c_vars["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["label"] == "MAKEOPTS" && i["kind"] == "variable"));

    let c_feat = rpc(
        d,
        "editor.complete",
        json!({
            "path": "etc/portage/make.conf.lua",
            "line": 1,
            "column": 16,
            "bytes": "FEATURES = { \"\n",
        }),
    );
    assert!(c_feat["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["label"] == "unknown-features-warn" && i["kind"] == "enum"));

    let c_kw = rpc(
        d,
        "editor.complete",
        json!({
            "path": "etc/portage/make.conf.lua",
            "line": 1,
            "column": 23,
            "bytes": "ACCEPT_KEYWORDS = { \"\n",
        }),
    );
    assert!(c_kw["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["label"] == "~beta"));

    let c_hook = rpc(
        d,
        "editor.complete",
        json!({
            "path": "etc/portage/bashrc.lua",
            "line": 1,
            "column": 1,
            "bytes": "",
        }),
    );
    let hook_labels: Vec<&str> = c_hook["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["label"].as_str().unwrap())
        .collect();
    assert!(hook_labels.contains(&"pre_src_prepare"));
    assert!(hook_labels.contains(&"ctx:abort"));
    assert!(hook_labels.contains(&"ctx.host.http_get"));
    assert!(hook_labels.contains(&"eapply_user"));
    assert!(hook_labels.contains(&"getter_builtin"));
    assert!(!hook_labels.contains(&"pre_src_configure"));

    let c_mask = rpc(
        d,
        "editor.complete",
        json!({
            "path": "etc/portage/package.mask",
            "line": 1,
            "column": 1,
            "bytes": "",
        }),
    );
    assert!(c_mask["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["label"] == "android/app.demo" && i["kind"] == "atom"));

    let c_ws = rpc(
        d,
        "editor.complete",
        json!({
            "path": "var/lib/portage/world_sets",
            "line": 1,
            "column": 1,
            "bytes": "",
        }),
    );
    assert!(c_ws["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["label"] == "@daily"));

    // 5. Hover docs with invariants.
    let h_makeopts = rpc(
        d,
        "editor.hover",
        json!({
            "path": "etc/portage/make.conf.lua",
            "line": 1,
            "column": 3,
            "bytes": "MAKEOPTS = \"-j32\"\n",
        }),
    );
    assert_eq!(h_makeopts["result"]["title"], "MAKEOPTS");
    assert_eq!(h_makeopts["result"]["invariants"], json!(["U7"]));

    let h_nofetch = rpc(
        d,
        "editor.hover",
        json!({
            "path": "etc/portage/bashrc.lua",
            "line": 1,
            "column": 12,
            "bytes": "function pre_pkg_nofetch(ctx) end\n",
        }),
    );
    assert!(h_nofetch["result"]["invariants"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "may_abort:false"));

    let h_pin = rpc(
        d,
        "editor.hover",
        json!({
            "path": "var/lib/portage/world",
            "line": 1,
            "column": 3,
            "bytes": "# pin-version: 1.0\nandroid/app.demo\n",
        }),
    );
    assert_eq!(h_pin["result"]["invariants"], json!(["T7"]));

    let h_null = rpc(
        d,
        "editor.hover",
        json!({
            "path": "etc/portage/make.conf.lua",
            "line": 1,
            "column": 3,
            "bytes": "TOTALLY_UNKNOWN = 1\n",
        }),
    );
    assert!(h_null["result"].is_null());
}

#[test]
fn traversal_symlinks_and_unknown_methods_are_rejected() {
    let temp = tempdir().unwrap();
    let d = temp.path();

    for bad_method in [
        "config.unknown",
        "atom.unknown",
        "sets.unknown",
        "world_sets.unknown",
        "tags.unknown",
        "notes.unknown",
        "hooks.unknown",
        "editor.unknown",
        "file.unknown",
    ] {
        let resp = rpc(d, bad_method, json!({}));
        assert_eq!(
            resp["error"]["code"], -32601,
            "expected -32601 for {bad_method}: {resp}"
        );
    }

    assert!(rpc(
        d,
        "sets.add",
        json!({ "set": "../escape", "atom": "android/a.b", "base_hash": sha256_hex(b"") })
    )
    .get("error")
    .is_some());
    assert!(rpc(
        d,
        "sets.add",
        json!({ "set": ".hidden", "atom": "android/a.b", "base_hash": sha256_hex(b"") })
    )
    .get("error")
    .is_some());
    assert!(rpc(
        d,
        "config.list_entries",
        json!({ "file": "../../etc/passwd" })
    )
    .get("error")
    .is_some());

    #[cfg(unix)]
    {
        fs::create_dir_all(d.join("etc/portage")).unwrap();
        let outside = temp.path().join("outside.txt");
        fs::write(
            &outside,
            "android/app.escape
",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, d.join("etc/portage/package.mask")).unwrap();

        let resp = rpc(d, "config.list_entries", json!({ "file": "package.mask" }));
        assert_eq!(resp["error"]["data"]["code"], CODE_SYMLINK_REJECTED);
    }
}
