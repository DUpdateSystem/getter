#![cfg(feature = "lua")]

use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::{PackageId, RepositoryId};
use getter_operations::hooks::{
    HookError, HookFileEntry, HookFileKind, HookPhase, HookTiming, PackageHookSlot,
};
use getter_operations::hooks_lua::{
    load_hook_source, load_package_hooks, load_postsync_hooks, load_repo_postsync_hooks,
};
use getter_operations::lua_http_policy::evaluate_package_directory_script_with_fixture_http_and_runtime_hooks;
use getter_operations::lua_runtime_hooks::{discover_runtime_hooks, load_runtime_hooks};
use mlua::Lua;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn pkg_id(raw: &str) -> PackageId {
    raw.parse().unwrap()
}

// ============================================================================
// rc/hook/*.lua audit invariants (H4-H6, U1)
// ============================================================================

#[test]
fn runtime_hooks_sort_in_posix_byte_order_and_skip_leading_dot() {
    let dir = tempfile::tempdir().unwrap();
    let hook_dir = dir.path().join("rc/hook");
    fs::create_dir_all(&hook_dir).unwrap();

    fs::write(
        hook_dir.join(".00-hidden.lua"),
        "order[#order+1] = 'hidden'",
    )
    .unwrap();
    fs::write(hook_dir.join(".lua"), "order[#order+1] = 'dotlua'").unwrap();
    fs::write(hook_dir.join("readme.txt"), "not lua").unwrap();
    fs::write(hook_dir.join("z-last.lua"), "order[#order+1] = 'z'").unwrap();
    fs::write(hook_dir.join("10-second.lua"), "order[#order+1] = '10'").unwrap();
    fs::write(hook_dir.join("02-first.lua"), "order[#order+1] = '02'").unwrap();
    fs::write(hook_dir.join("A-upper.lua"), "order[#order+1] = 'A'").unwrap();

    let discovered = discover_runtime_hooks(dir.path()).unwrap();
    let names: Vec<_> = discovered
        .iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["02-first.lua", "10-second.lua", "A-upper.lua", "z-last.lua"]
    );

    let lua = Lua::new();
    lua.globals()
        .set("order", lua.create_table().unwrap())
        .unwrap();
    load_runtime_hooks(&lua, dir.path()).unwrap();
    let order: Vec<String> = lua.globals().get("order").unwrap();
    assert_eq!(order, vec!["02", "10", "A", "z"]);
}

#[test]
fn runtime_hooks_preserve_getter_builtin_across_wrappers_and_halt_on_error() {
    let dir = tempfile::tempdir().unwrap();
    let hook_dir = dir.path().join("rc/hook");
    fs::create_dir_all(&hook_dir).unwrap();

    fs::write(
        hook_dir.join("10-first.lua"),
        r#"
local orig = getter_builtin.http_get
function http_get(url)
  return "w1(" .. orig(url) .. ")"
end
"#,
    )
    .unwrap();
    fs::write(
        hook_dir.join("20-second.lua"),
        r#"
local orig = getter_builtin.http_get
function http_get(url)
  return "w2(" .. orig(url) .. ")"
end
"#,
    )
    .unwrap();

    let lua = Lua::new();
    let builtin = lua.create_table().unwrap();
    let base_fn = lua
        .create_function(|_, url: String| Ok(format!("base:{url}")))
        .unwrap();
    builtin.set("http_get", base_fn.clone()).unwrap();
    lua.globals().set("getter_builtin", builtin).unwrap();
    lua.globals().set("http_get", base_fn).unwrap();

    let loaded = load_runtime_hooks(&lua, dir.path()).unwrap();
    assert_eq!(loaded.len(), 2);

    let result: String = lua.load(r#"return http_get("x")"#).eval().unwrap();
    assert_eq!(result, "w2(base:x)");

    let builtin_still: String = lua
        .load(r#"return getter_builtin.http_get("x")"#)
        .eval()
        .unwrap();
    assert_eq!(builtin_still, "base:x");

    // Failing hook halts immediately and subsequent hook does not run.
    let fail_dir = tempfile::tempdir().unwrap();
    let fail_hooks = fail_dir.path().join("rc/hook");
    fs::create_dir_all(&fail_hooks).unwrap();
    fs::write(fail_hooks.join("10-ok.lua"), "ran_10 = true").unwrap();
    fs::write(fail_hooks.join("20-boom.lua"), "error('stop here')").unwrap();
    fs::write(fail_hooks.join("30-after.lua"), "ran_30 = true").unwrap();

    let fail_lua = Lua::new();
    let err = load_runtime_hooks(&fail_lua, fail_dir.path()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("20-boom.lua"), "error was: {msg}");
    assert!(msg.contains("stop here"), "error was: {msg}");
    assert!(fail_lua.globals().get::<Option<bool>>("ran_10").unwrap() == Some(true));
    assert!(fail_lua
        .globals()
        .get::<Option<bool>>("ran_30")
        .unwrap()
        .is_none());
}

#[test]
fn runtime_hooks_cannot_escalate_privileges_in_package_eval() {
    let temp = tempfile::tempdir().unwrap();
    let pkg_dir = temp.path().join("android/app/org.example");
    let hook_dir = temp.path().join("rc/hook");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::create_dir_all(&hook_dir).unwrap();

    fs::write(
        pkg_dir.join("metadata.jsonc"),
        json!({
            "type": "android:app",
            "android": { "package_name": "org.example" }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        pkg_dir.join("9999.lua"),
        r#"#!/bin/upa-lua v1
return package_version {
  name = tostring(os == nil and io == nil and debug == nil and package == nil)
}
"#,
    )
    .unwrap();
    fs::write(
        hook_dir.join("10-sandbox-check.lua"),
        r#"
assert(os == nil, "os must not be exposed")
assert(io == nil, "io must not be exposed")
assert(debug == nil, "debug must not be exposed")
assert(package == nil, "package must not be exposed")
assert(dofile == nil, "dofile must not be exposed")
assert(loadfile == nil, "loadfile must not be exposed")
assert(getter_builtin ~= nil, "getter_builtin must exist")
"#,
    )
    .unwrap();

    let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
    let package = layout.package(&pkg_id("android/app/org.example")).unwrap();
    let metadata = layout.package_metadata(package).unwrap();
    let script = layout.unambiguous_version_script(package).unwrap();

    let result = evaluate_package_directory_script_with_fixture_http_and_runtime_hooks(
        &RepositoryId::new("official").unwrap(),
        package,
        &metadata,
        script,
        BTreeMap::new(),
        Some(temp.path()),
    )
    .unwrap();
    assert_eq!(result.package.name, "true");
    assert_eq!(result.runtime_hooks.len(), 1);
}

// ============================================================================
// Late phase hook loader, ordering, allowlist, and disabled marker (H1-H3, U1)
// ============================================================================

#[test]
fn loads_package_hooks_in_order_and_later_files_replace_same_slot() {
    let dir = tempfile::tempdir().unwrap();
    let etc = dir.path().join("etc/portage");
    let env_pkg = etc.join("env/android/app");
    fs::create_dir_all(&env_pkg).unwrap();

    fs::write(
        etc.join("bashrc.lua"),
        r#"
local function helper()
  return "bashrc-helper"
end
function pre_pkg_pretend(ctx)
  return "bashrc:" .. helper()
end
function post_pkg_postinst(ctx)
  return "bashrc-postinst"
end
"#,
    )
    .unwrap();
    fs::write(
        env_pkg.join("org.example.lua"),
        r#"
function helper()
  return "pkg-helper"
end
function pre_pkg_pretend(ctx)
  return "pkg:" .. helper()
end
function pre_src_prepare(ctx)
  return "pkg-prepare"
end
"#,
    )
    .unwrap();
    fs::write(
        env_pkg.join("org.example-2.0.0.lua"),
        r#"
function pre_pkg_pretend(ctx)
  return "ver-2.0.0"
end
"#,
    )
    .unwrap();

    let loaded = load_package_hooks(
        dir.path(),
        &pkg_id("android/app/org.example"),
        Some("2.0.0"),
    )
    .unwrap();

    assert_eq!(loaded.loaded_files().len(), 3);
    assert_eq!(loaded.loaded_files()[0].kind, HookFileKind::Bashrc);
    assert_eq!(loaded.loaded_files()[1].kind, HookFileKind::PackageEnv);
    assert_eq!(
        loaded.loaded_files()[2].kind,
        HookFileKind::PackageVersionEnv
    );

    let pretend = loaded
        .get_package_hook(HookPhase::PkgPretend, HookTiming::Pre)
        .unwrap();
    let out: String = pretend.function.call(()).unwrap();
    assert_eq!(out, "ver-2.0.0");

    let prepare = loaded
        .get_package_hook(HookPhase::SrcPrepare, HookTiming::Pre)
        .unwrap();
    let out: String = prepare.function.call(()).unwrap();
    assert_eq!(out, "pkg-prepare");

    let postinst = loaded
        .get_package_hook(HookPhase::PkgPostinst, HookTiming::Post)
        .unwrap();
    let out: String = postinst.function.call(()).unwrap();
    assert_eq!(out, "bashrc-postinst");
}

#[test]
fn registers_all_eight_package_phases_and_sync_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let etc = dir.path().join("etc/portage");
    let postsync = etc.join("postsync.d");
    let repo_postsync = etc.join("repo.postsync.d");
    fs::create_dir_all(&postsync).unwrap();
    fs::create_dir_all(&repo_postsync).unwrap();

    let mut bashrc_src = String::new();
    for phase in HookPhase::PACKAGE_PHASES {
        bashrc_src.push_str(&format!(
            "function pre_{name}(ctx) return 'pre_{name}' end\nfunction post_{name}(ctx) return 'post_{name}' end\n",
            name = phase.as_func_name()
        ));
    }
    fs::write(etc.join("bashrc.lua"), bashrc_src).unwrap();

    let loaded = load_package_hooks(dir.path(), &pkg_id("android/app/org.example"), None).unwrap();
    assert_eq!(loaded.package_hooks().len(), 16);
    for phase in HookPhase::PACKAGE_PHASES {
        assert!(loaded
            .package_hooks()
            .contains_key(&PackageHookSlot::new(phase, HookTiming::Pre)));
        assert!(loaded
            .package_hooks()
            .contains_key(&PackageHookSlot::new(phase, HookTiming::Post)));
    }

    fs::write(
        postsync.join("10-sync.lua"),
        "function postsync(ctx) return 'ps' end",
    )
    .unwrap();
    fs::write(
        repo_postsync.join("10-repo.lua"),
        "function repo_postsync(ctx) return 'rps' end",
    )
    .unwrap();

    let ps = load_postsync_hooks(dir.path()).unwrap();
    assert_eq!(ps.sync_hooks().len(), 1);
    assert_eq!(ps.sync_hooks()[0].phase, HookPhase::Postsync);

    let rps = load_repo_postsync_hooks(dir.path()).unwrap();
    assert_eq!(rps.sync_hooks().len(), 1);
    assert_eq!(rps.sync_hooks()[0].phase, HookPhase::RepoPostsync);
}

#[test]
fn rejects_bare_disallowed_dynamic_and_non_function_hooks_with_path_and_line() {
    let lua = Lua::new();
    let entry = HookFileEntry {
        kind: HookFileKind::Bashrc,
        path: PathBuf::from("/fake/etc/portage/bashrc.lua"),
    };

    let bare = load_hook_source(&lua, &entry, "\n\nfunction pkg_setup(ctx)\nend\n").unwrap_err();
    match bare {
        HookError::InvalidHookName {
            path, line, name, ..
        } => {
            assert_eq!(path, entry.path);
            assert_eq!(line, Some(3));
            assert_eq!(name, "pkg_setup");
        }
        other => panic!("expected InvalidHookName, got {other:?}"),
    }

    let disallowed =
        load_hook_source(&lua, &entry, "function pre_src_compile(ctx) end\n").unwrap_err();
    assert!(matches!(disallowed, HookError::InvalidHookName { .. }));
    assert!(disallowed.to_string().contains("bashrc.lua:1"));

    let die_hook =
        load_hook_source(&lua, &entry, "function register_die_hook(fn) end\n").unwrap_err();
    assert!(matches!(die_hook, HookError::InvalidHookName { .. }));

    let non_fn = load_hook_source(&lua, &entry, "pre_pkg_pretend = true\n").unwrap_err();
    assert!(matches!(non_fn, HookError::InvalidHookName { .. }));

    let short_name = load_hook_source(&lua, &entry, "function pre_setup(ctx) end\n").unwrap_err();
    assert!(matches!(short_name, HookError::InvalidHookName { .. }));

    let nested_bare = load_hook_source(
        &lua,
        &entry,
        "if true then\n  function pkg_postinst(ctx) end\nend\n",
    )
    .unwrap_err();
    assert!(matches!(nested_bare, HookError::InvalidHookName { .. }));
    assert!(nested_bare.to_string().contains("bashrc.lua:2"));
}

#[test]
fn disabled_marker_skips_only_single_function_and_keeps_siblings_and_earlier_file() {
    let dir = tempfile::tempdir().unwrap();
    let etc = dir.path().join("etc/portage");
    let env_pkg = etc.join("env/android/app");
    fs::create_dir_all(&env_pkg).unwrap();

    fs::write(
        etc.join("bashrc.lua"),
        r#"
-- getter-hook: disabled
function pre_pkg_pretend(ctx)
  return "disabled-pretend"
end

function post_pkg_postinst(ctx)
  return "enabled-postinst"
end

local dummy = [[
-- getter-hook: disabled
function pre_pkg_setup(ctx) end
]]
function pre_pkg_setup(ctx)
  return "enabled-setup"
end

-- getter-hook: disabled
pre_src_unpack = function(ctx)
  return "disabled-unpack"
end

function pre_src_install(ctx)
  return "bashrc-install"
end
"#,
    )
    .unwrap();

    // Disabling an override in env/<pkg>.lua skips that override without
    // wiping bashrc.lua's enabled hook.
    fs::write(
        env_pkg.join("org.example.lua"),
        r#"
-- getter-hook: disabled
function pre_src_install(ctx)
  return "disabled-pkg-install"
end
"#,
    )
    .unwrap();

    let loaded = load_package_hooks(dir.path(), &pkg_id("android/app/org.example"), None).unwrap();

    assert!(loaded
        .get_package_hook(HookPhase::PkgPretend, HookTiming::Pre)
        .is_none());
    assert!(loaded
        .get_package_hook(HookPhase::SrcUnpack, HookTiming::Pre)
        .is_none());

    let postinst: String = loaded
        .get_package_hook(HookPhase::PkgPostinst, HookTiming::Post)
        .unwrap()
        .function
        .call(())
        .unwrap();
    assert_eq!(postinst, "enabled-postinst");

    let setup: String = loaded
        .get_package_hook(HookPhase::PkgSetup, HookTiming::Pre)
        .unwrap()
        .function
        .call(())
        .unwrap();
    assert_eq!(setup, "enabled-setup");

    let install: String = loaded
        .get_package_hook(HookPhase::SrcInstall, HookTiming::Pre)
        .unwrap()
        .function
        .call(())
        .unwrap();
    assert_eq!(install, "bashrc-install");

    let disabled_names: Vec<&str> = loaded
        .disabled_hooks()
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    assert!(disabled_names.contains(&"pre_pkg_pretend"));
    assert!(disabled_names.contains(&"pre_src_unpack"));
    assert!(disabled_names.contains(&"pre_src_install"));
}

#[test]
fn duplicate_defs_in_same_file_respect_line_defined_disabled_marker() {
    let lua = Lua::new();
    let entry = HookFileEntry {
        kind: HookFileKind::Bashrc,
        path: PathBuf::from("/fake/bashrc.lua"),
    };

    let disabled_then_enabled = load_hook_source(
        &lua,
        &entry,
        r#"
-- getter-hook: disabled
function pre_pkg_pretend(ctx) return "old" end
function pre_pkg_pretend(ctx) return "new" end
"#,
    )
    .unwrap();
    assert_eq!(disabled_then_enabled.package_hooks.len(), 1);
    assert!(disabled_then_enabled.disabled_hooks.is_empty());

    let enabled_then_disabled = load_hook_source(
        &lua,
        &entry,
        r#"
function pre_pkg_pretend(ctx) return "old" end
-- getter-hook: disabled
function pre_pkg_pretend(ctx) return "new" end
"#,
    )
    .unwrap();
    assert!(enabled_then_disabled.package_hooks.is_empty());
    assert_eq!(enabled_then_disabled.disabled_hooks.len(), 1);
}

#[test]
fn broken_hook_file_halts_immediately_with_path_and_line() {
    let dir = tempfile::tempdir().unwrap();
    let etc = dir.path().join("etc/portage");
    let env_pkg = etc.join("env/android/app");
    fs::create_dir_all(&env_pkg).unwrap();

    fs::write(etc.join("bashrc.lua"), "\n\nfunction pre_pkg_pretend(\n").unwrap();
    fs::write(env_pkg.join("org.example.lua"), "error('must not execute')").unwrap();

    let err = load_package_hooks(dir.path(), &pkg_id("android/app/org.example"), None).unwrap_err();
    assert!(matches!(err, HookError::Parse { .. }));
    assert!(err.to_string().contains("bashrc.lua"));

    // Runtime error in enabled file also halts before subsequent file.
    fs::write(etc.join("bashrc.lua"), "\nerror('boom at line 2')\n").unwrap();
    let err = load_package_hooks(dir.path(), &pkg_id("android/app/org.example"), None).unwrap_err();
    match err {
        HookError::Load { path, line, reason } => {
            assert!(path.ends_with("bashrc.lua"));
            assert_eq!(line, Some(2));
            assert!(reason.contains("boom at line 2"));
        }
        other => panic!("expected Load error, got {other:?}"),
    }
}

#[test]
fn late_hooks_run_in_pure_sandbox_without_unsafe_globals() {
    let lua = Lua::new();
    let entry = HookFileEntry {
        kind: HookFileKind::Bashrc,
        path: PathBuf::from("/fake/bashrc.lua"),
    };

    let loaded = load_hook_source(
        &lua,
        &entry,
        r#"
function pre_pkg_pretend(ctx)
  assert(os == nil)
  assert(io == nil)
  assert(debug == nil)
  assert(package == nil)
  assert(require == nil)
  assert(dofile == nil)
  assert(load == nil)
  assert(loadfile == nil)
  assert(loadstring == nil)
  assert(collectgarbage == nil)
  assert(coroutine == nil)
  assert(print == nil)
  assert(_G == nil)
  assert(math.random == nil)
  assert(math.randomseed == nil)
  assert(string.dump == nil)
  return "sandbox-ok"
end
"#,
    )
    .unwrap();

    let out: String = loaded.package_hooks[0].function.call(()).unwrap();
    assert_eq!(out, "sandbox-ok");

    // LuaJIT bytecode header must be rejected under ChunkMode::Text.
    let bytecode_err = load_hook_source(&lua, &entry, "\x1bLJ\x02\x00").unwrap_err();
    assert!(matches!(bytecode_err, HookError::Parse { .. }));
}
