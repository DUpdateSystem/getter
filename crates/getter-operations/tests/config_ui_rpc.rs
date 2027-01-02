//! Integration tests for Slice 2 of `docs/design/config-ui.md`:
//! `config.schema`, `config.classify`, `config.set`, `file.read`, and `file.write`
//! dispatched through `getter_operations::handle_json_rpc_at`.
//!
//! Pure Rust (no `lua`/`mlua` toolchain required).

use getter_operations::config::KNOWN_VARIABLES;
use getter_operations::config_format::sha256_hex;
use getter_operations::config_rpc::CONFIG_ERROR_RPC_CODE;
use getter_operations::config_ui_rpc::{
    CODE_ADVANCED, CODE_CONFLICT, CODE_INVALID, CODE_INVALID_PATH, CODE_MISSING_PACKAGE_ENV,
    CODE_READONLY_FILE, CODE_SYMLINK_REJECTED, CONFIG_ADVANCED_RPC_CODE, CONFIG_CONFLICT_RPC_CODE,
    CONFIG_READONLY_RPC_CODE,
};
use getter_operations::handle_json_rpc_at;
use getter_operations::hooks::HookPhase;
use serde_json::{json, Value};
use std::collections::BTreeSet;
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

#[test]
fn config_schema_covers_all_vars_files_hooks_and_invariants() {
    let temp = tempdir().unwrap();
    let resp = rpc(temp.path(), "config.schema", json!({}));
    assert!(resp.get("error").is_none(), "unexpected error: {resp}");
    let schema = &resp["result"];
    assert_eq!(schema["version"], 1);

    // Every KNOWN_VARIABLE is described once with stable description_i18n.
    let vars = schema["variables"].as_array().unwrap();
    let var_names: BTreeSet<&str> = vars.iter().map(|v| v["name"].as_str().unwrap()).collect();
    for expected in KNOWN_VARIABLES {
        assert!(var_names.contains(expected), "missing var {expected}");
    }
    assert_eq!(var_names.len(), KNOWN_VARIABLES.len());
    for v in vars {
        let key = v["description_i18n"].as_str().unwrap();
        assert!(key.starts_with("config.") && key.ends_with(".description"));
    }

    // U7: MAKEOPTS slider max 16, never truncate.
    let makeopts = vars.iter().find(|v| v["name"] == "MAKEOPTS").unwrap();
    assert_eq!(makeopts["widget"], "slider");
    assert_eq!(makeopts["range"]["min"], 1);
    assert_eq!(makeopts["range"]["max"], 16);
    assert_eq!(makeopts["range"]["maps"], "-j{n}");
    assert_eq!(makeopts["preserve_out_of_range"], true);
    assert_eq!(makeopts["note_i18n"], "config.makeopts.no_truncate");

    // C5: ACCEPT_KEYWORDS channels.
    let kw = vars
        .iter()
        .find(|v| v["name"] == "ACCEPT_KEYWORDS")
        .unwrap();
    assert_eq!(kw["type"], "incremental_list");
    assert_eq!(kw["clear"], "-*");
    assert_eq!(kw["remove_prefix"], "-");
    assert_eq!(
        kw["item"]["values"],
        json!(["stable", "~beta", "~prerelease", "**"])
    );

    // C7: FEATURES userpriv locked + unknown-features-warn.
    let features = vars.iter().find(|v| v["name"] == "FEATURES").unwrap();
    assert_eq!(features["locked_on"], json!(["userpriv"]));
    assert_eq!(features["warn_unknown_flag"], "unknown-features-warn");

    // USE_ORDER is readonly.
    let ro = schema["readonly_variables"].as_array().unwrap();
    assert!(ro
        .iter()
        .any(|v| v["name"] == "USE_ORDER" && v["readonly"] == true));

    // Files include repos.conf (7 template attrs + sync-hooks-only-on-change noted),
    // package.*, mirrors, permissions, world, world_sets, sets.
    let files = schema["files"].as_array().unwrap();
    let file_ids: BTreeSet<&str> = files.iter().map(|f| f["id"].as_str().unwrap()).collect();
    for expected in [
        "repos.conf",
        "package.mask",
        "package.unmask",
        "package.accept_keywords",
        "package.use",
        "package.license",
        "package.env",
        "mirrors",
        "permissions",
        "world",
        "world_sets",
        "sets",
    ] {
        assert!(file_ids.contains(expected), "missing file {expected}");
    }
    let repos_conf = files.iter().find(|f| f["id"] == "repos.conf").unwrap();
    assert_eq!(
        repos_conf["template_attributes"].as_array().unwrap().len(),
        7
    );
    assert_eq!(
        repos_conf["advanced_attributes"],
        json!(["sync-hooks-only-on-change"])
    );

    // Hooks: all 10 exposed phases + unexposed candidate phases.
    let hooks = schema["hooks"].as_array().unwrap();
    let exposed: BTreeSet<&str> = hooks
        .iter()
        .filter(|h| h["status"] == "exposed")
        .map(|h| h["phase_func"].as_str().unwrap())
        .collect();
    assert_eq!(exposed.len(), 10);
    for phase in HookPhase::ALL {
        assert!(exposed.contains(phase.as_func_name()));
    }
    let nofetch = hooks
        .iter()
        .find(|h| h["phase_func"] == "pkg_nofetch")
        .unwrap();
    assert_eq!(nofetch["may_abort"], false);
    assert!(hooks
        .iter()
        .any(|h| h["status"] == "candidate" && h["phase_func"] == "src_compile"));
}

#[test]
fn config_classify_handles_templates_dirs_package_env_discovery_and_security() {
    let temp = tempdir().unwrap();
    let root = temp.path();

    fs::create_dir_all(root.join("etc/portage/make.conf")).unwrap();
    fs::create_dir_all(root.join("etc/portage/env")).unwrap();
    fs::create_dir_all(root.join("etc/portage/postsync.d")).unwrap();
    fs::create_dir_all(root.join("var/lib/portage")).unwrap();

    fs::write(
        root.join("etc/portage/make.conf.lua"),
        "-- comment never flips to advanced
DISTDIR =   \"/data/dist\"
FEATURES = { 'userpriv' }
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/make.conf/10-simple.lua"),
        "USE = \"foo\"
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/make.conf/.ignored-broken.lua"),
        "if true then end
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/make.conf/.make.conf.lua.123.0.tmp"),
        "local temp = 1
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/package.env"),
        "android/com.example.app beta-off
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/env/beta-off.lua"),
        "ACCEPT_KEYWORDS = { \"stable\", \"~prerelease\" }
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/env/late-hook.lua"),
        "function pre_pkg_setup(ctx) end
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/postsync.d/10-sync.lua"),
        "function postsync(ctx) end
",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/repos.conf"),
        "[official]\nlocation = /repo\npriority = 10\nsync-hooks-only-on-change = yes\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/permissions"),
        "# comment\nsource:github\nhook:postsync\n",
    )
    .unwrap();
    fs::write(
        root.join("var/lib/portage/world"),
        "android/com.example.app\n",
    )
    .unwrap();

    // Full discovery (paths: null).
    let resp = rpc(root, "config.classify", json!({ "paths": null }));
    assert!(resp.get("error").is_none(), "{resp}");
    let files = resp["result"]["files"].as_array().unwrap();
    let by_path = |p: &str| files.iter().find(|f| f["path"] == p).unwrap();

    assert_eq!(by_path("etc/portage/make.conf.lua")["mode"], "simple");
    assert_eq!(by_path("etc/portage/env/beta-off.lua")["kind"], "env");
    assert_eq!(by_path("etc/portage/env/beta-off.lua")["mode"], "simple");
    assert_eq!(by_path("etc/portage/env/late-hook.lua")["kind"], "env_hook");
    assert_eq!(by_path("etc/portage/env/late-hook.lua")["mode"], "advanced");
    assert_eq!(
        by_path("etc/portage/postsync.d/10-sync.lua")["mode"],
        "advanced"
    );
    assert_eq!(by_path("etc/portage/repos.conf")["mode"], "advanced");
    assert_eq!(by_path("etc/permissions")["kind"], "permissions");
    assert_eq!(by_path("etc/permissions")["mode"], "simple");
    assert_eq!(by_path("var/lib/portage/world")["mode"], "simple");
    // Atomic temp files are never discovered.
    assert!(files
        .iter()
        .all(|f| !f["path"].as_str().unwrap().ends_with(".tmp")));

    // make.conf/ directory mode ignores dot-prefixed files.
    assert_eq!(
        resp["result"]["directories"]["etc/portage/make.conf"]["mode"],
        "simple"
    );

    // Adding an advanced sibling flips make.conf/ directory mode to advanced.
    fs::write(
        root.join("etc/portage/make.conf/20-adv.lua"),
        "if true then
  USE = \"bar\"
end
",
    )
    .unwrap();
    let dir_resp = rpc(
        root,
        "config.classify",
        json!({ "paths": ["etc/portage/make.conf"] }),
    );
    assert!(dir_resp.get("error").is_none(), "{dir_resp}");
    let dir_entry = &dir_resp["result"]["files"][0];
    assert_eq!(dir_entry["is_directory"], true);
    assert_eq!(dir_entry["mode"], "advanced");
    assert_eq!(
        dir_resp["result"]["directories"]["etc/portage/make.conf"]["mode"],
        "advanced"
    );

    // Path traversal rejection.
    let bad = rpc(
        root,
        "config.classify",
        json!({ "paths": ["etc/portage/../../secret"] }),
    );
    assert_eq!(bad["error"]["data"]["code"], CODE_INVALID_PATH);
}

#[test]
fn file_read_and_write_enforce_hash_formatting_validation_readonly_and_containment() {
    let temp = tempdir().unwrap();
    let root = temp.path();

    // Missing file read returns empty bytes and empty SHA-256.
    let missing = rpc(
        root,
        "file.read",
        json!({ "path": "etc/portage/make.conf.lua" }),
    );
    assert!(missing.get("error").is_none(), "{missing}");
    assert_eq!(missing["result"]["exists"], false);
    assert_eq!(missing["result"]["bytes"], "");
    assert_eq!(missing["result"]["base_hash"], sha256_hex(b""));
    assert_eq!(missing["result"]["mode"], "simple");

    // Save formats with U8 rules (ForceDouble, 2-space indent, multiline trailing comma, LF).
    let messy = "-- keep header\r\nFEATURES = { 'userpriv',   'test' }\r\nDISTDIR='var/cache/distfiles'\r\nGENTOO_MIRRORS = {\r\n    'https://one.example.com/dist',\r\n    'https://two.example.com/dist'\r\n}\r\n";
    let written = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": messy,
            "base_hash": sha256_hex(b""),
        }),
    );
    assert!(written.get("error").is_none(), "{written}");
    let out_bytes = written["result"]["bytes"].as_str().unwrap();
    assert!(!out_bytes.contains('\r'));
    assert!(out_bytes.contains("-- keep header\n"));
    assert!(out_bytes.contains("FEATURES = { \"userpriv\", \"test\" }\n"));
    assert!(out_bytes.contains("DISTDIR = \"var/cache/distfiles\"\n"));
    assert!(out_bytes.contains("  \"https://two.example.com/dist\",\n}"));
    let new_hash = written["result"]["base_hash"].as_str().unwrap().to_owned();
    assert_eq!(new_hash, sha256_hex(out_bytes.as_bytes()));

    // Conflict on stale base_hash leaves disk untouched.
    let conflict = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": "USE = \"x\"\n",
            "base_hash": sha256_hex(b""),
        }),
    );
    assert_eq!(conflict["error"]["code"], CONFIG_CONFLICT_RPC_CODE);
    assert_eq!(conflict["error"]["data"]["code"], CODE_CONFLICT);
    assert_eq!(
        fs::read_to_string(root.join("etc/portage/make.conf.lua")).unwrap(),
        out_bytes
    );

    // Syntax error blocks save and leaves old file untouched.
    let bad_syntax = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": "FEATURES = {\n  broken\n",
            "base_hash": new_hash,
        }),
    );
    assert_eq!(bad_syntax["error"]["code"], CONFIG_ERROR_RPC_CODE);
    assert_eq!(bad_syntax["error"]["data"]["code"], CODE_INVALID);
    assert!(!bad_syntax["error"]["data"]["diagnostics"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        fs::read_to_string(root.join("etc/portage/make.conf.lua")).unwrap(),
        out_bytes
    );

    // Unknown variable warns without blocking Save; unknown FEATURES suppressed by -unknown-features-warn.
    let warn_write = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": "MY_CUSTOM = \"ok\"\nFEATURES = { \"-userpriv\", \"bogus\", \"-unknown-features-warn\" }\n",
            "base_hash": new_hash,
        }),
    );
    assert!(warn_write.get("error").is_none(), "{warn_write}");
    assert_eq!(warn_write["result"]["mode"], "advanced");
    let diags = warn_write["result"]["diagnostics"].as_array().unwrap();
    assert!(diags
        .iter()
        .any(|d| d["message_i18n"] == "config.unknown_variable"));
    assert!(diags
        .iter()
        .any(|d| d["message_i18n"] == "config.feature_userpriv_forced"));
    assert!(diags
        .iter()
        .all(|d| d["message_i18n"] != "config.feature_unknown"));

    // Read-only make.globals.lua can be read, never written.
    fs::create_dir_all(root.join("usr/share/getter")).unwrap();
    fs::write(
        root.join("usr/share/getter/make.globals.lua"),
        "ACCEPT_KEYWORDS = \"stable\"\n",
    )
    .unwrap();
    let globals_read = rpc(
        root,
        "file.read",
        json!({ "path": "usr/share/getter/make.globals.lua" }),
    );
    assert!(globals_read.get("error").is_none(), "{globals_read}");
    assert_eq!(globals_read["result"]["readonly"], true);
    let globals_hash = globals_read["result"]["base_hash"].as_str().unwrap();
    let globals_write = rpc(
        root,
        "file.write",
        json!({
            "path": "usr/share/getter/make.globals.lua",
            "bytes": "ACCEPT_KEYWORDS = \"**\"\n",
            "base_hash": globals_hash,
        }),
    );
    assert_eq!(globals_write["error"]["code"], CONFIG_READONLY_RPC_CODE);
    assert_eq!(globals_write["error"]["data"]["code"], CODE_READONLY_FILE);

    // Permissions round-trip and invalid id rejection.
    let perm_ok = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/permissions",
            "bytes": "# grants  \nsource:github  \n",
            "base_hash": sha256_hex(b""),
        }),
    );
    assert!(perm_ok.get("error").is_none(), "{perm_ok}");
    assert_eq!(perm_ok["result"]["bytes"], "# grants\nsource:github\n");
    let perm_bad = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/permissions",
            "bytes": "bad id with spaces\n",
            "base_hash": perm_ok["result"]["base_hash"],
        }),
    );
    assert_eq!(perm_bad["error"]["data"]["code"], CODE_INVALID);

    let exec_write = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/permissions",
            "bytes": "source:github\nexec:node-package-manager\n",
            "base_hash": perm_ok["result"]["base_hash"],
        }),
    );
    assert!(exec_write.get("error").is_some(), "{exec_write}");
    let stored = fs::read_to_string(root.join("etc/permissions")).unwrap();
    assert!(!stored.contains("exec:"), "{stored}");

    let cmd_write = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/permissions",
            "bytes": "source:github
command:0123456789abcdef0123456789abcdef
",
            "base_hash": perm_ok["result"]["base_hash"],
        }),
    );
    assert!(cmd_write.get("error").is_some(), "{cmd_write}");
    let stored = fs::read_to_string(root.join("etc/permissions")).unwrap();
    assert!(!stored.contains("command:"), "{stored}");

    // No leftover temp files.
    let leftovers: Vec<_> = fs::read_dir(root.join("etc/portage"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

    // Reject path traversal, absolute paths, backslashes, drive letters, NUL bytes, outside roots.
    for bad_path in [
        "../outside",
        "etc/portage/../../outside",
        "/etc/portage/make.conf.lua",
        "etc\\portage\\make.conf.lua",
        "C:/etc/portage/make.conf.lua",
        "etc/portage/make.conf.lua\0.bak",
        "var/cache/distfiles/a",
        "etc/portage/make.conf.lua/",
    ] {
        let r = rpc(
            root,
            "file.write",
            json!({
                "path": bad_path,
                "bytes": "",
                "base_hash": sha256_hex(b""),
            }),
        );
        assert_eq!(
            r["error"]["data"]["code"], CODE_INVALID_PATH,
            "expected invalid_path for {bad_path:?}, got {r}"
        );
    }
}

#[cfg(unix)]
#[test]
fn symlink_escapes_are_rejected_for_read_write_and_classify() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let root = temp.path();

    let secret = outside.path().join("secret.lua");
    fs::write(&secret, "USE = \"secret\"\n").unwrap();

    fs::create_dir_all(root.join("etc/portage")).unwrap();
    symlink(&secret, root.join("etc/portage/make.conf.lua")).unwrap();
    symlink(outside.path(), root.join("etc/portage/env")).unwrap();

    let read_file_sym = rpc(
        root,
        "file.read",
        json!({ "path": "etc/portage/make.conf.lua" }),
    );
    assert_eq!(
        read_file_sym["error"]["data"]["code"],
        CODE_SYMLINK_REJECTED
    );

    let write_file_sym = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/portage/make.conf.lua",
            "bytes": "USE = \"pwn\"\n",
            "base_hash": sha256_hex(b"USE = \"secret\"\n"),
        }),
    );
    assert_eq!(
        write_file_sym["error"]["data"]["code"],
        CODE_SYMLINK_REJECTED
    );

    let write_dir_sym = rpc(
        root,
        "file.write",
        json!({
            "path": "etc/portage/env/escape.lua",
            "bytes": "USE = \"pwn\"\n",
            "base_hash": sha256_hex(b""),
        }),
    );
    assert_eq!(
        write_dir_sym["error"]["data"]["code"],
        CODE_SYMLINK_REJECTED
    );

    // Discovery never follows symlinks and marks them advanced with symlink_rejected.
    let cls = rpc(root, "config.classify", json!({ "paths": null }));
    assert!(cls.get("error").is_none(), "{cls}");
    let files = cls["result"]["files"].as_array().unwrap();
    let sym_entry = files
        .iter()
        .find(|f| f["path"] == "etc/portage/make.conf.lua")
        .unwrap();
    assert_eq!(sym_entry["mode"], "advanced");
    assert!(sym_entry["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["message_i18n"] == CODE_SYMLINK_REJECTED));
    assert_eq!(fs::read_to_string(&secret).unwrap(), "USE = \"secret\"\n");
}

#[test]
fn config_set_edits_simple_files_losslessly_and_refuses_advanced() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("etc/portage/env")).unwrap();

    let initial =
        "-- header comment\nMAKEOPTS = \"-j32\"\nACCEPT_KEYWORDS = \"stable\" -- keep inline\n";
    fs::write(root.join("etc/portage/make.conf.lua"), initial).unwrap();
    let h0 = sha256_hex(initial.as_bytes());

    // Edit ACCEPT_KEYWORDS: comments, inline comment, and U7 MAKEOPTS = "-j32" stay untouched.
    let res1 = rpc(
        root,
        "config.set",
        json!({
            "name": "ACCEPT_KEYWORDS",
            "atom": null,
            "value": ["stable", "~beta"],
            "base_hash": h0,
        }),
    );
    assert!(res1.get("error").is_none(), "{res1}");
    let bytes1 = res1["result"]["bytes"].as_str().unwrap();
    assert!(bytes1.contains("-- header comment\n"), "{bytes1}");
    assert!(bytes1.contains("MAKEOPTS = \"-j32\"\n"), "{bytes1}");
    assert!(
        bytes1.contains("ACCEPT_KEYWORDS = { \"stable\", \"~beta\" } -- keep inline\n"),
        "{bytes1}"
    );
    let h1 = res1["result"]["base_hash"].as_str().unwrap().to_owned();

    // Explicitly setting MAKEOPTS to "-j32" keeps "-j32" (U7).
    let res2 = rpc(
        root,
        "config.set",
        json!({
            "name": "MAKEOPTS",
            "atom": null,
            "value": "-j32",
            "base_hash": h1,
        }),
    );
    assert!(res2.get("error").is_none(), "{res2}");
    assert!(res2["result"]["bytes"]
        .as_str()
        .unwrap()
        .contains("MAKEOPTS = \"-j32\""));
    let h2 = res2["result"]["base_hash"].as_str().unwrap().to_owned();

    // Removing an existing variable with value: null keeps other lines and comments.
    let res3 = rpc(
        root,
        "config.set",
        json!({
            "name": "ACCEPT_KEYWORDS",
            "atom": null,
            "value": null,
            "base_hash": h2,
        }),
    );
    assert!(res3.get("error").is_none(), "{res3}");
    let bytes3 = res3["result"]["bytes"].as_str().unwrap();
    assert!(!bytes3.contains("ACCEPT_KEYWORDS"), "{bytes3}");
    assert!(bytes3.contains("-- keep inline"), "{bytes3}");
    assert!(bytes3.contains("MAKEOPTS = \"-j32\""), "{bytes3}");
    let h3 = res3["result"]["base_hash"].as_str().unwrap().to_owned();

    // Invalid MAKEOPTS rejected without changing file.
    let bad_makeopts = rpc(
        root,
        "config.set",
        json!({
            "name": "MAKEOPTS",
            "atom": null,
            "value": "-j0",
            "base_hash": h3,
        }),
    );
    assert_eq!(bad_makeopts["error"]["data"]["code"], CODE_INVALID);
    assert_eq!(
        fs::read_to_string(root.join("etc/portage/make.conf.lua")).unwrap(),
        bytes3
    );

    // Readonly USE_ORDER rejected.
    let bad_order = rpc(
        root,
        "config.set",
        json!({
            "name": "USE_ORDER",
            "atom": null,
            "value": "conf",
            "base_hash": h3,
        }),
    );
    assert_eq!(bad_order["error"]["data"]["code"], CODE_INVALID);

    // Conflict on stale hash.
    let stale = rpc(
        root,
        "config.set",
        json!({
            "name": "USE",
            "atom": null,
            "value": ["a"],
            "base_hash": h0,
        }),
    );
    assert_eq!(stale["error"]["code"], CONFIG_CONFLICT_RPC_CODE);
    assert_eq!(stale["error"]["data"]["code"], CODE_CONFLICT);

    // Advanced file refused with config.advanced, body unchanged.
    let adv = "local base = \"/data\"\nDISTDIR = base .. \"/dist\"\n";
    fs::write(root.join("etc/portage/make.conf.lua"), adv).unwrap();
    let adv_res = rpc(
        root,
        "config.set",
        json!({
            "name": "DISTDIR",
            "atom": null,
            "value": "/new",
            "base_hash": sha256_hex(adv.as_bytes()),
        }),
    );
    assert_eq!(adv_res["error"]["code"], CONFIG_ADVANCED_RPC_CODE);
    assert_eq!(adv_res["error"]["data"]["code"], CODE_ADVANCED);
    assert_eq!(
        fs::read_to_string(root.join("etc/portage/make.conf.lua")).unwrap(),
        adv
    );

    // Per-package atom edit targets package.env file.
    fs::write(
        root.join("etc/portage/package.env"),
        "android/com.example.app beta-off\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/portage/env/beta-off.lua"),
        "-- per pkg\nACCEPT_KEYWORDS = \"stable\"\n",
    )
    .unwrap();
    let pkg_res = rpc(
        root,
        "config.set",
        json!({
            "name": "ACCEPT_KEYWORDS",
            "atom": "android/com.example.app",
            "value": ["~prerelease", "-~beta"],
            "base_hash": sha256_hex(b"-- per pkg\nACCEPT_KEYWORDS = \"stable\"\n"),
        }),
    );
    assert!(pkg_res.get("error").is_none(), "{pkg_res}");
    assert_eq!(pkg_res["result"]["path"], "etc/portage/env/beta-off.lua");
    assert!(pkg_res["result"]["bytes"]
        .as_str()
        .unwrap()
        .contains("-- per pkg\nACCEPT_KEYWORDS = { \"~prerelease\", \"-~beta\" }\n"));

    // Unmapped atom returns config.missing_package_env.
    let unmapped = rpc(
        root,
        "config.set",
        json!({
            "name": "ACCEPT_KEYWORDS",
            "atom": "android/com.other.app",
            "value": ["~beta"],
            "base_hash": sha256_hex(b""),
        }),
    );
    assert_eq!(unmapped["error"]["data"]["code"], CODE_MISSING_PACKAGE_ENV);
}
