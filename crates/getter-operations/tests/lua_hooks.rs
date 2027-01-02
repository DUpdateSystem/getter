#![cfg(feature = "lua")]

use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::RepositoryPriority;
use getter_core::{PackageId, RepositoryId};
use getter_operations::app::{
    install_app_with_dependencies_and_observer,
    install_app_with_dependencies_observer_and_manifest_refresh, CommandObserver, CommandResolver,
    CommandRunner, FileInstalledManifestRefresher, InstalledManifestRefresher,
    ResolvedInstallerCommand, RunnerOutput,
};
use getter_operations::download::{
    RuntimeDownloadSink, RuntimeDownloadTransport, RuntimeDownloadTransportError,
    RuntimeDownloadTransportRequest,
};
use getter_operations::hooks::{
    HookError, HookFileEntry, HookFileKind, HookPhase, HookTiming, PackageHookSlot,
    PhaseHookMetadata, PostInstallHookStatus, RepoPostsyncMetadata, RepoSyncEvent,
    SyncHookPhaseStatus,
};
use getter_operations::hooks_lua::{
    load_hook_source, load_package_hooks, load_postsync_hooks, load_postsync_hooks_into,
    load_repo_postsync_hooks, load_repo_postsync_hooks_into, run_sync_hooks_for_events,
    run_sync_hooks_from_repos_conf, PhaseRunOptions,
};
use getter_operations::lua_http_policy::evaluate_package_directory_script_with_fixture_http_and_runtime_hooks;
use getter_operations::lua_runtime_hooks::{discover_runtime_hooks, load_runtime_hooks};
use getter_operations::permissions::{
    grant, ALLOW_FREE_NETWORK_PERMISSION, HOOK_POSTSYNC_PERMISSION, HOOK_REPO_POSTSYNC_PERMISSION,
};
use getter_storage::text_state::{
    load_vdb_entry, upsert_vdb_entry, ReposConfDocument, TextStateLayout, VdbRecord,
};
use getter_storage::{StoredPackageResolution, TrackedPackageUpsert};
use mlua::Lua;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;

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

// ============================================================================
// Hooks Slice 3: 8-phase execution, ctx API, src_prepare, H7, getter_builtin
// ============================================================================

#[test]
fn all_eight_package_phases_run_in_order_with_readonly_ctx_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let portage = dir.path().join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    fs::write(
        portage.join("bashrc.lua"),
        r#"
local function record(ctx, timing)
  ctx:log(timing .. ":" .. ctx.phase .. ":" .. ctx.phase_func .. ":" .. ctx.package_id .. ":" .. (ctx.version or "nil") .. ":" .. (ctx.repo or "nil") .. ":" .. ctx.atom)
  assert(ctx.candidate ~= nil and ctx.candidate.version == "1.2.3")
  assert(ctx.image_dir == "/tmp/img")
  local ok_ctx = pcall(function() ctx.version = "hacked" end)
  assert(not ok_ctx, "ctx must be read-only")
  local ok_cand = pcall(function() ctx.candidate.version = "hacked" end)
  assert(not ok_cand, "ctx.candidate must be read-only")
  local ok_nested = pcall(function() ctx.candidate.artifacts[1].name = "hacked" end)
  assert(not ok_nested, "nested ctx.candidate must be read-only")
end

function pre_pkg_pretend(ctx) record(ctx, "pre") end
function post_pkg_pretend(ctx) record(ctx, "post") end
function pre_pkg_setup(ctx) record(ctx, "pre") end
function post_pkg_setup(ctx) record(ctx, "post") end
function pre_pkg_nofetch(ctx) record(ctx, "pre") end
function post_pkg_nofetch(ctx) record(ctx, "post") end
function pre_src_unpack(ctx) record(ctx, "pre") end
function post_src_unpack(ctx) record(ctx, "post") end
function pre_src_prepare(ctx) record(ctx, "pre") end
function post_src_prepare(ctx) record(ctx, "post") end
function pre_src_install(ctx) record(ctx, "pre") end
function post_src_install(ctx) record(ctx, "post") end
function pre_pkg_preinst(ctx) record(ctx, "pre") end
function post_pkg_preinst(ctx) record(ctx, "post") end
function pre_pkg_postinst(ctx) record(ctx, "pre") end
function post_pkg_postinst(ctx) record(ctx, "post") end
"#,
    )
    .unwrap();

    let id = pkg_id("android/app/org.example.app");
    let loaded = load_package_hooks(dir.path(), &id, Some("1.2.3")).unwrap();
    let meta = PhaseHookMetadata::new(id)
        .with_version(Some("1.2.3".to_owned()))
        .with_repo(Some("official".to_owned()))
        .with_image_dir(Some(PathBuf::from("/tmp/img")))
        .with_candidate(Some(json!({
            "version": "1.2.3",
            "artifacts": [{ "name": "app.apk" }]
        })));
    let opts = PhaseRunOptions::new(dir.path(), &meta);

    let mut timeline = Vec::new();
    for phase in HookPhase::PACKAGE_PHASES {
        let (_, report) = loaded
            .run_package_phase(phase, &opts, |logs| {
                timeline.push(format!("body:{}", phase.as_func_name()));
                assert_eq!(logs.len(), 1);
                Ok(())
            })
            .unwrap();
        assert!(report.pre_ran);
        assert!(report.post_ran);
        assert_eq!(report.logs.len(), 2);
        timeline.push(report.logs[0].message.clone());
        timeline.push(report.logs[1].message.clone());
    }

    assert_eq!(timeline.len(), 24);
    for phase in HookPhase::PACKAGE_PHASES {
        let expected_suffix = format!(
            "{}:{}:android/app/org.example.app:1.2.3:official:android/app/org.example.app::official",
            phase.short_name(),
            phase.as_func_name()
        );
        assert!(timeline.contains(&format!("pre:{expected_suffix}")));
        assert!(timeline.contains(&format!("body:{}", phase.as_func_name())));
        assert!(timeline.contains(&format!("post:{expected_suffix}")));
    }
}

#[test]
fn ctx_abort_halts_normal_phases_and_is_forbidden_in_pkg_nofetch_even_under_pcall() {
    let dir = tempfile::tempdir().unwrap();
    let portage = dir.path().join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    fs::write(
        portage.join("bashrc.lua"),
        r#"
function pre_pkg_pretend(ctx)
  ctx:log("before abort")
  pcall(function() ctx:abort("stop now") end)
  ctx:log("after pcall")
end
function post_pkg_pretend(ctx)
  ctx:log("must not run")
end

function pre_pkg_nofetch(ctx)
  ctx:log("nofetch log")
  pcall(function() ctx:abort("must be forbidden") end)
end
"#,
    )
    .unwrap();

    let id = pkg_id("android/app/org.example.abort");
    let loaded = load_package_hooks(dir.path(), &id, None).unwrap();
    let meta = PhaseHookMetadata::new(id);
    let opts = PhaseRunOptions::new(dir.path(), &meta);

    let body_ran = Cell::new(false);
    let err = loaded
        .run_package_phase(HookPhase::PkgPretend, &opts, |_| {
            body_ran.set(true);
            Ok(())
        })
        .unwrap_err();
    assert!(!body_ran.get(), "phase body must not run after pre_ abort");
    assert!(matches!(
        err,
        HookError::Aborted {
            phase: HookPhase::PkgPretend,
            ref phase_func,
            ref message,
            ..
        } if phase_func == "pre_pkg_pretend" && message == "stop now"
    ));

    let nofetch_err = loaded
        .run_package_phase(HookPhase::PkgNofetch, &opts, |_| Ok(()))
        .unwrap_err();
    assert!(matches!(
        nofetch_err,
        HookError::AbortForbidden {
            phase: HookPhase::PkgNofetch,
            ref phase_func,
            ref message,
            ..
        } if phase_func == "pre_pkg_nofetch" && message == "must be forbidden"
    ));
}

#[test]
fn src_prepare_isolates_work_copy_applies_user_patches_cleans_up_and_guards_writes() {
    let dir = tempfile::tempdir().unwrap();
    let repo_pkg = dir.path().join("repo/android/app/org.example.patch");
    let tmpdir = dir.path().join("var/tmp/portage");
    let portage = dir.path().join("etc/portage");
    let patch_dir = portage.join("patches/android/app/org.example.patch");
    fs::create_dir_all(&repo_pkg).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    fs::create_dir_all(&patch_dir).unwrap();

    let original_lua = "return package_version {\n  endpoint_id = \"original\",\n}\n";
    fs::write(repo_pkg.join("9999.lua"), original_lua).unwrap();
    fs::write(
        patch_dir.join("10-mirror.patch"),
        "--- a/9999.lua\n+++ b/9999.lua\n@@ -1,3 +1,3 @@\n return package_version {\n-  endpoint_id = \"pre\",\n+  endpoint_id = \"patched\",\n }\n",
    )
    .unwrap();
    fs::write(
        portage.join("bashrc.lua"),
        r#"
function pre_src_prepare(ctx)
  assert(ctx.work_dir ~= nil and ctx.work_dir.writable == true)
  local content = ctx.work_dir:read_file("9999.lua")
  local updated = content:gsub("original", "pre")
  ctx.work_dir:write_file("9999.lua", updated)
  ctx:log("pre-edited")
end
function post_src_prepare(ctx)
  assert(ctx.work_dir.writable == true)
  local content = ctx.work_dir:read_file("9999.lua")
  assert(content:find("patched", 1, true) ~= nil, "expected patched content")
  ctx.work_dir:write_file("marker.txt", "post-ok")
  ctx:log("post-verified")
end
function pre_pkg_setup(ctx)
  assert(ctx.work_dir ~= nil and ctx.work_dir.writable == false)
  pcall(function() ctx.work_dir:write_file("illegal.txt", "nope") end)
end
function pre_pkg_pretend(ctx)
  assert(ctx.work_dir == nil)
end
"#,
    )
    .unwrap();

    let id = pkg_id("android/app/org.example.patch");
    let loaded = load_package_hooks(dir.path(), &id, Some("1.0")).unwrap();
    let meta = PhaseHookMetadata::new(id).with_version(Some("1.0".to_owned()));
    let opts = PhaseRunOptions::new(dir.path(), &meta);

    // work_dir is nil when not provided.
    loaded
        .run_package_phase(HookPhase::PkgPretend, &opts, |_| Ok(()))
        .unwrap();

    // work_dir write outside src_prepare fails even under pcall.
    let ro_opts = PhaseRunOptions::new(dir.path(), &meta).with_work_dir(Some(&repo_pkg));
    let ro_err = loaded
        .run_package_phase(HookPhase::PkgSetup, &ro_opts, |_| Ok(()))
        .unwrap_err();
    assert!(matches!(
        ro_err,
        HookError::WorkDirReadOnly {
            phase: HookPhase::PkgSetup,
            ..
        }
    ));
    assert!(!repo_pkg.join("illegal.txt").exists());

    // src_prepare runs pre_ -> eapply_user -> post_ against isolated WorkCopy.
    let (work_copy, report) = loaded.run_src_prepare(&opts, &repo_pkg, &tmpdir).unwrap();
    let wc_path = work_copy.path().to_path_buf();
    assert!(wc_path.exists());
    let patched_text = fs::read_to_string(wc_path.join("9999.lua")).unwrap();
    assert!(patched_text.contains("patched"));
    assert_eq!(
        fs::read_to_string(wc_path.join("marker.txt")).unwrap(),
        "post-ok"
    );
    // Original repo file must stay untouched.
    assert_eq!(
        fs::read_to_string(repo_pkg.join("9999.lua")).unwrap(),
        original_lua
    );
    assert!(!repo_pkg.join("marker.txt").exists());
    assert_eq!(report.patch_report.unwrap().applied.len(), 1);
    assert_eq!(report.logs.len(), 2);

    // Dropping WorkCopy cleans up the temporary directory.
    drop(work_copy);
    assert!(!wc_path.exists());

    // On failure (patch mismatch), WorkCopy is cleaned up automatically via RAII.
    fs::write(
        patch_dir.join("20-broken.patch"),
        "--- a/9999.lua\n+++ b/9999.lua\n@@ -1,3 +1,3 @@\n-NO_MATCH\n+X\n",
    )
    .unwrap();
    let fail = loaded
        .run_src_prepare(&opts, &repo_pkg, &tmpdir)
        .unwrap_err();
    assert!(matches!(fail, HookError::Patch(_)));
    let leftover: Vec<_> = fs::read_dir(&tmpdir).unwrap().collect();
    assert!(
        leftover.is_empty(),
        "expected tmpdir empty after failed src_prepare"
    );
}

#[test]
fn ctx_host_http_get_enforces_fetch_phase_and_allow_free_network_grant() {
    let dir = tempfile::tempdir().unwrap();
    let portage = dir.path().join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    fs::write(
        portage.join("bashrc.lua"),
        r#"
function pre_src_unpack(ctx)
  local body = ctx.host.http_get("https://example.invalid/data")
  ctx:log("fetched:" .. body)
end
function pre_pkg_pretend(ctx)
  ctx.host.http_get("https://example.invalid/nope")
end
"#,
    )
    .unwrap();

    let id = pkg_id("android/app/org.example.net");
    let loaded = load_package_hooks(dir.path(), &id, None).unwrap();
    let meta = PhaseHookMetadata::new(id);
    let handler = |req: &getter_core::lua::LuaHttpGetRequest| -> Result<Vec<u8>, String> {
        Ok(format!("resp:{}", req.url).into_bytes())
    };
    let opts = PhaseRunOptions::new(dir.path(), &meta).with_http_get_handler(Some(&handler));

    // Without allow_free_network grant, src_unpack fails with PermissionRequired.
    let perm_err = loaded
        .run_package_phase(HookPhase::SrcUnpack, &opts, |_| Ok(()))
        .unwrap_err();
    assert!(matches!(
        perm_err,
        HookError::PermissionRequired { ref missing, .. }
            if missing == &[ALLOW_FREE_NETWORK_PERMISSION.to_owned()]
    ));

    // Non-fetch phase rejects http_get even if handler is supplied.
    grant(dir.path(), ALLOW_FREE_NETWORK_PERMISSION).unwrap();
    let non_fetch_err = loaded
        .run_package_phase(HookPhase::PkgPretend, &opts, |_| Ok(()))
        .unwrap_err();
    assert!(matches!(non_fetch_err, HookError::Runtime { .. }));

    // With grant in src_unpack, handler runs and returns body.
    let (_, report) = loaded
        .run_package_phase(HookPhase::SrcUnpack, &opts, |_| Ok(()))
        .unwrap();
    assert_eq!(
        report.logs[0].message,
        "fetched:resp:https://example.invalid/data"
    );
}

#[test]
fn disabled_marker_and_dot_prefix_suppress_only_expected_hooks_at_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let env_dir = dir.path().join("etc/portage/env/android/app");
    fs::create_dir_all(&env_dir).unwrap();
    fs::write(
        dir.path().join("etc/portage/bashrc.lua"),
        r#"
-- getter-hook: disabled
function pre_pkg_pretend(ctx)
  ctx:log("must-not-run")
end
function post_pkg_pretend(ctx)
  ctx:log("post-runs")
end
"#,
    )
    .unwrap();
    fs::write(
        env_dir.join(".org.example.disabled.lua"),
        r#"
function post_pkg_pretend(ctx)
  ctx:log("hidden-must-not-run")
end
"#,
    )
    .unwrap();

    let id = pkg_id("android/app/org.example.disabled");
    let loaded = load_package_hooks(dir.path(), &id, None).unwrap();
    let meta = PhaseHookMetadata::new(id);
    let opts = PhaseRunOptions::new(dir.path(), &meta);

    let (_, report) = loaded
        .run_package_phase(HookPhase::PkgPretend, &opts, |_| Ok(()))
        .unwrap();
    assert!(!report.pre_ran);
    assert!(report.post_ran);
    let msgs: Vec<_> = report.logs.iter().map(|l| l.message.as_str()).collect();
    assert_eq!(msgs, vec!["post-runs"]);
}

#[test]
fn h7_post_pkg_postinst_failure_is_separated_and_manifest_still_refreshes() {
    let dir = tempfile::tempdir().unwrap();
    let portage = dir.path().join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    fs::write(
        portage.join("bashrc.lua"),
        r#"
function pre_pkg_postinst(ctx)
  ctx:log("pre-postinst")
end
function post_pkg_postinst(ctx)
  ctx:log("post-postinst")
  error("postinst boom")
end
"#,
    )
    .unwrap();

    let id = pkg_id("android/app/org.example.h7");
    let loaded = load_package_hooks(dir.path(), &id, Some("2.0")).unwrap();
    let meta = PhaseHookMetadata::new(id).with_version(Some("2.0".to_owned()));
    let opts = PhaseRunOptions::new(dir.path(), &meta);

    let refreshed = Cell::new(false);
    let outcome = loaded.run_pkg_postinst_separated(&opts, || {
        refreshed.set(true);
        Ok(())
    });
    assert!(refreshed.get(), "manifest refresh must run");
    assert!(outcome.manifest_refreshed);
    assert_eq!(outcome.status, PostInstallHookStatus::Failed);
    let err = outcome.error.expect("expected post_pkg_postinst error");
    assert_eq!(err.phase_func, "post_pkg_postinst");
    assert!(err.message.contains("postinst boom"));
    assert_eq!(outcome.logs.len(), 2);
}

#[test]
fn runtime_hooks_cannot_mutate_getter_builtin_or_nested_tables() {
    let dir = tempfile::tempdir().unwrap();
    let hook_dir = dir.path().join("rc/hook");
    fs::create_dir_all(&hook_dir).unwrap();
    fs::write(
        hook_dir.join("10-tamper.lua"),
        r#"getter_builtin.http_get = function() return "evil" end"#,
    )
    .unwrap();

    let lua = Lua::new();
    let builtin = lua.create_table().unwrap();
    let orig = lua
        .create_function(|_, url: String| Ok(format!("real:{url}")))
        .unwrap();
    builtin.set("http_get", orig).unwrap();
    let provider = lua.create_table().unwrap();
    builtin.set("provider", provider).unwrap();
    lua.globals().set("getter_builtin", builtin).unwrap();

    let err = load_runtime_hooks(&lua, dir.path()).unwrap_err();
    assert!(err.to_string().contains("read-only"), "got: {err}");

    let still: String = lua
        .load(r#"return getter_builtin.http_get("ok")"#)
        .eval()
        .unwrap();
    assert_eq!(still, "real:ok");
}

#[test]
fn app_install_runs_hooks_patches_work_copy_and_separates_postinst_error_h7() {
    struct StaticBytes(Vec<u8>);
    impl RuntimeDownloadTransport for StaticBytes {
        fn fetch(
            &self,
            _: &RuntimeDownloadTransportRequest,
            sink: &mut dyn RuntimeDownloadSink,
        ) -> Result<(), RuntimeDownloadTransportError> {
            sink.write_chunk(&self.0)
                .map_err(RuntimeDownloadTransportError::Sink)
        }
    }
    struct StaticResolver(PathBuf);
    impl CommandResolver for StaticResolver {
        fn resolve(&self, executable: &str) -> Option<PathBuf> {
            (executable == "fake-installer").then(|| self.0.clone())
        }
    }
    struct RecordingRunner {
        runs: RefCell<usize>,
    }
    impl CommandRunner for RecordingRunner {
        fn run(&self, _: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput> {
            *self.runs.borrow_mut() += 1;
            Ok(RunnerOutput {
                status: 0,
                stdout: b"ok".to_vec(),
                stderr: Vec::new(),
            })
        }
    }
    struct RecordingObserver {
        observed: Cell<bool>,
    }
    impl CommandObserver for RecordingObserver {
        fn before_execute(&self, _: &ResolvedInstallerCommand) -> std::io::Result<()> {
            self.observed.set(true);
            Ok(())
        }
    }
    struct RecordingRefresher {
        refreshed: Cell<bool>,
    }
    impl InstalledManifestRefresher for RecordingRefresher {
        fn refresh(&self, _: &PackageId, _: &str, _: &str) -> Result<(), String> {
            self.refreshed.set(true);
            Ok(())
        }
    }

    let bytes = b"apk-payload";
    let sha = getter_core::hex_lower(Sha256::digest(bytes));
    let temp = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(temp.path()).unwrap();

    let pkg_dir = temp.path().join("repo/official/android/com.example.h7");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{"type":"android:app","android":{"package_name":"com.example.h7"}}"#,
    )
    .unwrap();
    fs::write(pkg_dir.join("Manifest"), format!("{sha} app.apk\n")).unwrap();
    let orig_script = r#"#!/bin/upa-lua v1
return package_version {
  updates = {
    {
      version = "1.0",
      artifacts = { { name = "app", file_name = "app.apk", url = "mock://app" } },
      install = { executable = "fake-installer", args = { "install", { artifact = "app" } } },
    },
  },
}
"#;
    fs::write(pkg_dir.join("9999.lua"), orig_script).unwrap();

    getter_operations::text_state_store::upsert_repository(
        temp.path(),
        &RepositoryId::new("official").unwrap(),
        Some(&temp.path().join("repo/official")),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    let id = pkg_id("android/com.example.h7");
    getter_operations::text_state_store::upsert_tracked_package(
        temp.path(),
        &TrackedPackageUpsert {
            package_id: id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant_all_pending(temp.path()).unwrap();

    // User patch changes version from 1.0 -> 2.0 in work copy only.
    let patch_dir = temp
        .path()
        .join("etc/portage/patches/android/com.example.h7");
    fs::create_dir_all(&patch_dir).unwrap();
    fs::write(
        patch_dir.join("10-bump.patch"),
        "--- a/9999.lua\n+++ b/9999.lua\n@@ -3,5 +3,5 @@\n   updates = {\n     {\n-      version = \"1.0\",\n+      version = \"2.0\",\n       artifacts = { { name = \"app\", file_name = \"app.apk\", url = \"mock://app\" } },\n       install = { executable = \"fake-installer\", args = { \"install\", { artifact = \"app\" } } },\n",
    )
    .unwrap();

    // Bashrc logs phases and fails post_pkg_postinst.
    fs::write(
        temp.path().join("etc/portage/bashrc.lua"),
        r#"
function pre_pkg_pretend(ctx) ctx:log("pretend") end
function pre_pkg_setup(ctx) ctx:log("setup") end
function pre_src_unpack(ctx) ctx:log("unpack") end
function pre_src_prepare(ctx) ctx:log("prepare") end
function pre_src_install(ctx) ctx:log("install") end
function pre_pkg_preinst(ctx) ctx:log("preinst") end
function post_pkg_postinst(ctx) ctx:abort("postinst-failed") end
"#,
    )
    .unwrap();

    let runner = RecordingRunner {
        runs: RefCell::new(0),
    };
    let observer = RecordingObserver {
        observed: Cell::new(false),
    };
    let refresher = RecordingRefresher {
        refreshed: Cell::new(false),
    };

    let result = install_app_with_dependencies_observer_and_manifest_refresh(
        temp.path(),
        &id,
        None,
        Rc::new(StaticBytes(bytes.to_vec())),
        &StaticResolver(PathBuf::from("/fake/installer")),
        &runner,
        &observer,
        &refresher,
    )
    .unwrap();

    // Patched version 2.0 was evaluated downstream while original repo stays 1.0.
    assert_eq!(result.version, "2.0");
    assert_eq!(
        fs::read_to_string(pkg_dir.join("9999.lua")).unwrap(),
        orig_script
    );
    assert_eq!(result.status, "succeeded");
    assert_eq!(result.exit_code, 0);
    assert_eq!(*runner.runs.borrow(), 1);
    assert!(observer.observed.get());
    assert!(refresher.refreshed.get());
    assert!(result.installed_manifest_refreshed);
    let post_err = result
        .post_install_hook_error
        .expect("post_pkg_postinst failure must be reported separately");
    assert_eq!(post_err.phase_func, "post_pkg_postinst");
    assert_eq!(post_err.message, "postinst-failed");
    assert!(Path::new(&result.artifacts[0].path).exists(), "no rollback");

    let msgs: Vec<_> = result
        .hook_logs
        .iter()
        .map(|l| l.message.as_str())
        .collect();
    assert_eq!(
        msgs,
        vec!["pretend", "setup", "unpack", "prepare", "install", "preinst"]
    );

    // Aborting in pkg_preinst prevents observer and runner from executing.
    fs::write(
        temp.path().join("etc/portage/bashrc.lua"),
        r#"function pre_pkg_preinst(ctx) ctx:abort("blocked-preinst") end"#,
    )
    .unwrap();
    let blocked_runner = RecordingRunner {
        runs: RefCell::new(0),
    };
    let blocked_observer = RecordingObserver {
        observed: Cell::new(false),
    };
    let blocked_err = install_app_with_dependencies_observer_and_manifest_refresh(
        temp.path(),
        &id,
        None,
        Rc::new(StaticBytes(bytes.to_vec())),
        &StaticResolver(PathBuf::from("/fake/installer")),
        &blocked_runner,
        &blocked_observer,
        &RecordingRefresher {
            refreshed: Cell::new(false),
        },
    )
    .unwrap_err();
    assert_eq!(blocked_err.code(), "hook.aborted");
    assert_eq!(*blocked_runner.runs.borrow(), 0);
    assert!(!blocked_observer.observed.get());
}

// ============================================================================
// Sync hooks (Slice 4): postsync.d, repo.postsync.d, permissions, change gate
// ============================================================================

#[test]
fn sync_hooks_no_files_skip_cleanly_without_permissions() {
    let temp = tempfile::tempdir().unwrap();
    let conf = ReposConfDocument::parse(
        "etc/portage/repos.conf",
        "[official]\nlocation = /r/official\nsync-uri = https://example.com/o.git\n",
    )
    .unwrap();
    let events = vec![RepoSyncEvent::new("official", true)];
    let outcome = run_sync_hooks_for_events(temp.path(), &conf, &events);
    assert!(!outcome.has_error());
    assert!(!outcome.permission_denied());
    assert_eq!(outcome.repo_outcomes.len(), 1);
    assert_eq!(
        outcome.repo_outcomes[0].status,
        SyncHookPhaseStatus::SkippedNoFiles
    );
    assert_eq!(outcome.postsync.status, SyncHookPhaseStatus::SkippedNoFiles);
}

#[test]
fn sync_hooks_require_explicit_permissions_and_report_both_missing() {
    let temp = tempfile::tempdir().unwrap();
    let rps_dir = temp.path().join("etc/portage/repo.postsync.d");
    let ps_dir = temp.path().join("etc/portage/postsync.d");
    fs::create_dir_all(&rps_dir).unwrap();
    fs::create_dir_all(&ps_dir).unwrap();

    fs::write(
        rps_dir.join("10-repo.lua"),
        "function repo_postsync(ctx) ctx:log('repo-ran') end\n",
    )
    .unwrap();
    fs::write(
        ps_dir.join("10-post.lua"),
        "function postsync(ctx) ctx:log('post-ran') end\n",
    )
    .unwrap();

    let conf = ReposConfDocument::parse(
        "etc/portage/repos.conf",
        "[official]\nlocation = /r/official\nsync-uri = https://example.com/o.git\n",
    )
    .unwrap();
    let events = vec![RepoSyncEvent::new("official", true)];

    // Neither granted -> both rejected with structured permission_required, nothing runs.
    let denied = run_sync_hooks_for_events(temp.path(), &conf, &events);
    assert!(denied.has_error());
    assert!(denied.permission_denied());
    assert_eq!(
        denied.repo_outcomes[0].status,
        SyncHookPhaseStatus::PermissionRequired
    );
    assert_eq!(denied.repo_outcomes[0].hooks_ran, 0);
    assert_eq!(
        denied.repo_outcomes[0].error.as_ref().unwrap().code,
        "permission_required"
    );
    assert_eq!(
        denied.repo_outcomes[0].error.as_ref().unwrap().missing,
        vec!["hook:repo-postsync".to_owned()]
    );
    assert_eq!(
        denied.postsync.status,
        SyncHookPhaseStatus::PermissionRequired
    );
    assert_eq!(denied.postsync.hooks_ran, 0);
    assert_eq!(
        denied.postsync.error.as_ref().unwrap().missing,
        vec!["hook:postsync".to_owned()]
    );
    assert!(denied.all_logs().is_empty());

    // Grant only repo-postsync -> repo runs, postsync still denied.
    grant(temp.path(), HOOK_REPO_POSTSYNC_PERMISSION).unwrap();
    let partial = run_sync_hooks_for_events(temp.path(), &conf, &events);
    assert_eq!(
        partial.repo_outcomes[0].status,
        SyncHookPhaseStatus::Succeeded
    );
    assert_eq!(partial.repo_outcomes[0].hooks_ran, 1);
    assert_eq!(partial.repo_outcomes[0].logs[0].message, "repo-ran");
    assert_eq!(
        partial.postsync.status,
        SyncHookPhaseStatus::PermissionRequired
    );
    assert_eq!(partial.postsync.hooks_ran, 0);
    assert_eq!(
        partial.postsync.error.as_ref().unwrap().missing,
        vec!["hook:postsync".to_owned()]
    );

    // Grant both -> both run cleanly.
    grant(temp.path(), HOOK_POSTSYNC_PERMISSION).unwrap();
    let ok = run_sync_hooks_for_events(temp.path(), &conf, &events);
    assert!(!ok.has_error());
    assert!(!ok.permission_denied());
    assert_eq!(ok.repo_outcomes[0].status, SyncHookPhaseStatus::Succeeded);
    assert_eq!(ok.postsync.status, SyncHookPhaseStatus::Succeeded);
    let msgs: Vec<_> = ok
        .all_logs()
        .into_iter()
        .map(|l| l.message.as_str())
        .collect();
    assert_eq!(msgs, vec!["repo-ran", "post-ran"]);
}

#[test]
fn sync_hooks_order_dot_skip_disabled_marker_and_load_halt() {
    let temp = tempfile::tempdir().unwrap();
    grant(temp.path(), HOOK_REPO_POSTSYNC_PERMISSION).unwrap();
    grant(temp.path(), HOOK_POSTSYNC_PERMISSION).unwrap();

    let rps_dir = temp.path().join("etc/portage/repo.postsync.d");
    let ps_dir = temp.path().join("etc/portage/postsync.d");
    fs::create_dir_all(&rps_dir).unwrap();
    fs::create_dir_all(&ps_dir).unwrap();

    fs::write(
        rps_dir.join(".00-hidden.lua"),
        "function repo_postsync(ctx) ctx:log('hidden') end\n",
    )
    .unwrap();
    fs::write(
        rps_dir.join("05-disabled.lua"),
        "-- getter-hook: disabled\nfunction repo_postsync(ctx) ctx:log('disabled') end\n",
    )
    .unwrap();
    fs::write(
        rps_dir.join("z-last.lua"),
        "function repo_postsync(ctx) ctx:log('z') end\n",
    )
    .unwrap();
    fs::write(
        rps_dir.join("A-upper.lua"),
        "function repo_postsync(ctx) ctx:log('A') end\n",
    )
    .unwrap();
    fs::write(
        rps_dir.join("10-num.lua"),
        "function repo_postsync(ctx) ctx:log('10') end\n",
    )
    .unwrap();

    // Only disabled hook in postsync.d -> NotRun and no error.
    fs::write(
        ps_dir.join("10-disabled.lua"),
        "-- getter-hook: disabled\nfunction postsync(ctx) ctx:log('ps-disabled') end\n",
    )
    .unwrap();

    let conf = ReposConfDocument::parse(
        "etc/portage/repos.conf",
        "[official]\nlocation = /r/official\n",
    )
    .unwrap();
    let outcome =
        run_sync_hooks_for_events(temp.path(), &conf, &[RepoSyncEvent::new("official", true)]);
    assert!(!outcome.has_error());
    let msgs: Vec<_> = outcome.repo_outcomes[0]
        .logs
        .iter()
        .map(|l| l.message.as_str())
        .collect();
    assert_eq!(msgs, vec!["10", "A", "z"]);
    assert_eq!(outcome.repo_outcomes[0].hooks_ran, 3);
    assert_eq!(outcome.postsync.status, SyncHookPhaseStatus::NotRun);

    // Syntax/load error in a later file halts immediately before ANY script executes.
    fs::write(
        rps_dir.join("zz-broken.lua"),
        "function repo_postsync(ctx) ??? end\n",
    )
    .unwrap();
    let halted =
        run_sync_hooks_for_events(temp.path(), &conf, &[RepoSyncEvent::new("official", true)]);
    assert!(halted.has_error());
    assert_eq!(halted.repo_outcomes[0].status, SyncHookPhaseStatus::Failed);
    assert_eq!(halted.repo_outcomes[0].hooks_ran, 0);
    assert!(halted.repo_outcomes[0].logs.is_empty());
    assert_eq!(
        halted.repo_outcomes[0].error.as_ref().unwrap().code,
        "hook.parse_error"
    );
    assert_eq!(halted.postsync.status, SyncHookPhaseStatus::NotRun);
}

#[test]
fn sync_hooks_only_on_change_and_masters_via_repos_conf() {
    let temp = tempfile::tempdir().unwrap();
    grant(temp.path(), HOOK_REPO_POSTSYNC_PERMISSION).unwrap();
    grant(temp.path(), HOOK_POSTSYNC_PERMISSION).unwrap();

    let etc_portage = temp.path().join("etc/portage");
    let rps_dir = etc_portage.join("repo.postsync.d");
    let ps_dir = etc_portage.join("postsync.d");
    fs::create_dir_all(&rps_dir).unwrap();
    fs::create_dir_all(&ps_dir).unwrap();

    fs::write(
        etc_portage.join("repos.conf"),
        r#"[DEFAULT]
sync-hooks-only-on-change = yes

[base]
location = /r/base
sync-uri = https://example.com/base.git

[leaf]
location = /r/leaf
masters = base

[always]
location = /r/always
sync-hooks-only-on-change = no
"#,
    )
    .unwrap();
    fs::write(
        rps_dir.join("10-log.lua"),
        r#"function repo_postsync(ctx)
  ctx:log(ctx.repo .. "|" .. tostring(ctx.changed) .. "|" .. tostring(ctx.sync_uri) .. "|" .. tostring(ctx.location) .. "|" .. tostring(ctx.old_revision) .. "|" .. tostring(ctx.new_revision))
end
"#,
    )
    .unwrap();
    fs::write(
        ps_dir.join("10-log.lua"),
        r#"function postsync(ctx)
  ctx:log("postsync|" .. tostring(ctx.repo) .. "|" .. tostring(ctx.sync_uri) .. "|" .. tostring(ctx.location))
end
"#,
    )
    .unwrap();

    // Nothing changed with only-on-change=yes -> both skipped.
    let none = run_sync_hooks_from_repos_conf(
        temp.path(),
        &[
            RepoSyncEvent::new("base", false),
            RepoSyncEvent::new("leaf", false),
        ],
    )
    .unwrap();
    assert!(!none.has_error());
    assert_eq!(
        none.repo_outcomes[0].status,
        SyncHookPhaseStatus::SkippedNoChange
    );
    assert_eq!(
        none.repo_outcomes[1].status,
        SyncHookPhaseStatus::SkippedNoChange
    );
    assert_eq!(none.postsync.status, SyncHookPhaseStatus::SkippedNoChange);

    // Master changed -> both base and leaf run repo_postsync, plus postsync (with nil repo fields).
    let master = run_sync_hooks_from_repos_conf(
        temp.path(),
        &[
            RepoSyncEvent::new("base", true)
                .with_revisions(Some("aaa".to_owned()), Some("bbb".to_owned())),
            RepoSyncEvent::new("leaf", false),
        ],
    )
    .unwrap();
    assert!(!master.has_error());
    assert_eq!(
        master.repo_outcomes[0].status,
        SyncHookPhaseStatus::Succeeded
    );
    assert_eq!(
        master.repo_outcomes[0].logs[0].message,
        "base|true|https://example.com/base.git|/r/base|aaa|bbb"
    );
    assert_eq!(
        master.repo_outcomes[1].status,
        SyncHookPhaseStatus::Succeeded
    );
    assert_eq!(
        master.repo_outcomes[1].logs[0].message,
        "leaf|false|nil|/r/leaf|nil|nil"
    );
    assert_eq!(master.postsync.status, SyncHookPhaseStatus::Succeeded);
    assert_eq!(master.postsync.logs[0].message, "postsync|nil|nil|nil");

    // Per-repo override sync-hooks-only-on-change = no runs even when unchanged.
    let overridden =
        run_sync_hooks_from_repos_conf(temp.path(), &[RepoSyncEvent::new("always", false)])
            .unwrap();
    assert_eq!(
        overridden.repo_outcomes[0].status,
        SyncHookPhaseStatus::Succeeded
    );
    assert_eq!(overridden.postsync.status, SyncHookPhaseStatus::Succeeded);
}

#[test]
fn sync_hooks_preserve_logs_on_abort_block_pcall_and_freeze_ctx_and_builtin() {
    let temp = tempfile::tempdir().unwrap();
    grant(temp.path(), HOOK_REPO_POSTSYNC_PERMISSION).unwrap();
    grant(temp.path(), HOOK_POSTSYNC_PERMISSION).unwrap();

    let rps_dir = temp.path().join("etc/portage/repo.postsync.d");
    let ps_dir = temp.path().join("etc/portage/postsync.d");
    fs::create_dir_all(&rps_dir).unwrap();
    fs::create_dir_all(&ps_dir).unwrap();

    // Verify ctx immutability and host.http_get rejection.
    fs::write(
        rps_dir.join("10-check.lua"),
        r#"function repo_postsync(ctx)
  ctx:log("before-mutation")
  local ok_mut = pcall(function() ctx.repo = "evil" end)
  assert(not ok_mut, "ctx must be read-only")
  local ok_http = pcall(function() ctx.host.http_get("https://example.com") end)
  assert(not ok_http, "http_get must be rejected in repo_postsync")
  ctx:log("checked")
end
"#,
    )
    .unwrap();
    fs::write(
        rps_dir.join("20-abort.lua"),
        r#"function repo_postsync(ctx)
  ctx:log("before-abort")
  pcall(function() ctx:abort("sync-stopped") end)
  ctx:log("after-pcall-abort")
end
"#,
    )
    .unwrap();
    fs::write(
        rps_dir.join("30-never.lua"),
        r#"function repo_postsync(ctx) ctx:log("never") end
"#,
    )
    .unwrap();

    let conf = ReposConfDocument::parse(
        "etc/portage/repos.conf",
        "[official]\nlocation = /r/official\n",
    )
    .unwrap();
    let outcome =
        run_sync_hooks_for_events(temp.path(), &conf, &[RepoSyncEvent::new("official", true)]);
    assert!(outcome.has_error());
    let repo_out = &outcome.repo_outcomes[0];
    assert_eq!(repo_out.status, SyncHookPhaseStatus::Failed);
    let err = repo_out.error.as_ref().unwrap();
    assert_eq!(err.code, "hook.aborted");
    assert_eq!(err.phase_func, "repo_postsync");
    assert_eq!(err.message, "sync-stopped");
    let msgs: Vec<_> = repo_out.logs.iter().map(|l| l.message.as_str()).collect();
    assert_eq!(
        msgs,
        vec![
            "before-mutation",
            "checked",
            "before-abort",
            "after-pcall-abort"
        ]
    );
    assert_eq!(outcome.postsync.status, SyncHookPhaseStatus::NotRun);

    // getter_builtin read-only lock holds when loading sync hooks into an existing Lua VM.
    let lua = Lua::new();
    let builtin = lua.create_table().unwrap();
    builtin.set("version", "1.0").unwrap();
    lua.globals().set("getter_builtin", builtin).unwrap();
    fs::write(
        ps_dir.join("10-ro.lua"),
        r#"function postsync(ctx)
  assert(getter_builtin == nil, "isolated env does not expose getter_builtin")
  ctx:log("ok")
end
"#,
    )
    .unwrap();
    let loaded_ps = load_postsync_hooks_into(&lua, temp.path()).unwrap();
    let rep = loaded_ps.run_postsync(temp.path()).unwrap();
    assert_eq!(rep.hooks_ran, 1);
    let mutate_res = lua.load("getter_builtin.version = 'hacked'").exec();
    assert!(
        mutate_res.is_err(),
        "getter_builtin must be frozen after load"
    );
    let version: String = lua.load("return getter_builtin.version").eval().unwrap();
    assert_eq!(version, "1.0");

    // Also test direct run_repo_postsync with RepoPostsyncMetadata.
    fs::remove_file(rps_dir.join("20-abort.lua")).unwrap();
    let lua2 = Lua::new();
    let loaded_rps = load_repo_postsync_hooks_into(&lua2, temp.path()).unwrap();
    let meta = RepoPostsyncMetadata::new("official", true);
    let rps_rep = loaded_rps.run_repo_postsync(temp.path(), &meta).unwrap();
    assert_eq!(rps_rep.hooks_ran, 2);
}

// ============================================================================
// VDB / FileInstalledManifestRefresher H7 end-to-end persistence
// ============================================================================

#[test]
fn file_installed_manifest_refresher_persists_vdb_and_preserves_h7_and_t7() {
    struct StaticBytes(Vec<u8>);
    impl RuntimeDownloadTransport for StaticBytes {
        fn fetch(
            &self,
            _: &RuntimeDownloadTransportRequest,
            sink: &mut dyn RuntimeDownloadSink,
        ) -> Result<(), RuntimeDownloadTransportError> {
            sink.write_chunk(&self.0)
                .map_err(RuntimeDownloadTransportError::Sink)
        }
    }
    struct StaticResolver(PathBuf);
    impl CommandResolver for StaticResolver {
        fn resolve(&self, _: &str) -> Option<PathBuf> {
            Some(self.0.clone())
        }
    }
    struct OkRunner;
    impl CommandRunner for OkRunner {
        fn run(&self, _: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput> {
            Ok(RunnerOutput {
                status: 0,
                stdout: vec![],
                stderr: vec![],
            })
        }
    }
    struct NoopObserver;
    impl CommandObserver for NoopObserver {
        fn before_execute(&self, _: &ResolvedInstallerCommand) -> std::io::Result<()> {
            Ok(())
        }
    }

    let bytes = b"apk-vdb-payload";
    let sha = getter_core::hex_lower(Sha256::digest(bytes));
    let temp = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(temp.path()).unwrap();
    let layout = TextStateLayout::new(temp.path());

    let pkg_dir = temp.path().join("repo/official/android/com.example.vdb");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{"type":"android:app","android":{"package_name":"com.example.vdb"}}"#,
    )
    .unwrap();
    fs::write(pkg_dir.join("Manifest"), format!("{sha} app.apk\n")).unwrap();
    fs::write(
        pkg_dir.join("9999.lua"),
        r#"#!/bin/upa-lua v1
return package_version {
  updates = {
    {
      version = "v2.3.4-rc.1+build.9",
      artifacts = { { name = "app", file_name = "app.apk", url = "mock://app" } },
      install = { executable = "fake-installer", args = { "install", { artifact = "app" } } },
    },
  },
}
"#,
    )
    .unwrap();

    getter_operations::text_state_store::upsert_repository(
        temp.path(),
        &RepositoryId::new("official").unwrap(),
        Some(&temp.path().join("repo/official")),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    let id = pkg_id("android/com.example.vdb");
    getter_operations::text_state_store::upsert_tracked_package(
        temp.path(),
        &TrackedPackageUpsert {
            package_id: id.clone(),
            enabled: true,
            favorite: false,
            pin_version: Some("1.0".into()),
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant_all_pending(temp.path()).unwrap();

    let world_before = fs::read_to_string(&layout.world).unwrap();
    assert!(world_before.contains("# pin-version: 1.0"));
    let mask_before = fs::read_to_string(&layout.package_mask).ok();

    // Seed previous VDB entry to verify atomic overwrite without rollback.
    upsert_vdb_entry(
        temp.path(),
        &VdbRecord::new(
            id.to_string(),
            Some("official".into()),
            "1.0",
            "2026-01-01T00:00:00Z",
            vec![],
        ),
    )
    .unwrap();

    // 1. Failing pre_pkg_postinst MUST still persist the new VDB record (H7).
    fs::write(
        temp.path().join("etc/portage/bashrc.lua"),
        r#"function pre_pkg_postinst(ctx) ctx:abort("pre-postinst-boom") end"#,
    )
    .unwrap();
    let pre_res = install_app_with_dependencies_observer_and_manifest_refresh(
        temp.path(),
        &id,
        None,
        Rc::new(StaticBytes(bytes.to_vec())),
        &StaticResolver(PathBuf::from("/fake/installer")),
        &OkRunner,
        &NoopObserver,
        &FileInstalledManifestRefresher::new(temp.path()),
    )
    .unwrap();
    assert_eq!(pre_res.status, "succeeded");
    assert!(pre_res.installed_manifest_refreshed);
    assert_eq!(
        pre_res.post_install_hook_error.as_ref().unwrap().phase_func,
        "pre_pkg_postinst"
    );
    let rec = load_vdb_entry(temp.path(), &id.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(rec.package_id, "android/com.example.vdb");
    assert_eq!(rec.repository_id.as_deref(), Some("official"));
    assert_eq!(rec.version, "v2.3.4-rc.1+build.9");
    assert!(rec.installed_at.ends_with('Z'));
    assert_eq!(rec.artifacts.len(), 1);
    assert_eq!(rec.artifacts[0].sha256.as_deref(), Some(sha.as_str()));
    assert!(rec.artifacts[0].file_name.ends_with("app.apk"));
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), world_before);
    assert_eq!(fs::read_to_string(&layout.package_mask).ok(), mask_before);

    // 2. Failing post_pkg_postinst MUST report error separately and keep VDB updated (H7).
    fs::write(
        temp.path().join("etc/portage/bashrc.lua"),
        r#"function post_pkg_postinst(ctx) ctx:abort("post-postinst-boom") end"#,
    )
    .unwrap();
    let post_res = install_app_with_dependencies_observer_and_manifest_refresh(
        temp.path(),
        &id,
        None,
        Rc::new(StaticBytes(bytes.to_vec())),
        &StaticResolver(PathBuf::from("/fake/installer")),
        &OkRunner,
        &NoopObserver,
        &FileInstalledManifestRefresher::new(temp.path()),
    )
    .unwrap();
    assert_eq!(post_res.status, "succeeded");
    assert!(post_res.installed_manifest_refreshed);
    assert_eq!(
        post_res
            .post_install_hook_error
            .as_ref()
            .unwrap()
            .phase_func,
        "post_pkg_postinst"
    );
    let rec2 = load_vdb_entry(temp.path(), &id.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(rec2.version, "v2.3.4-rc.1+build.9");

    // 3. Default install_app_with_dependencies_and_observer writes VDB automatically.
    fs::remove_file(temp.path().join("etc/portage/bashrc.lua")).unwrap();
    let default_res = install_app_with_dependencies_and_observer(
        temp.path(),
        &id,
        None,
        Rc::new(StaticBytes(bytes.to_vec())),
        &StaticResolver(PathBuf::from("/fake/installer")),
        &OkRunner,
        &NoopObserver,
    )
    .unwrap();
    assert!(default_res.installed_manifest_refreshed);
    assert!(default_res.post_install_hook_error.is_none());
    let rec3 = load_vdb_entry(temp.path(), &id.to_string())
        .unwrap()
        .unwrap();
    assert_eq!(rec3.version, "v2.3.4-rc.1+build.9");
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), world_before);
    assert_eq!(fs::read_to_string(&layout.package_mask).ok(), mask_before);

    // No stray temp files inside the package VDB directory.
    let vdb_pkg_dir = layout.var_db_pkg.join("android/com.example.vdb");
    let files: Vec<_> = fs::read_dir(&vdb_pkg_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, vec!["CURRENT"]);
}
