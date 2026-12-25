//! Sandboxed late Lua hook loader and registry (`docs/design/hooks.md`).
//!
//! Slice 1 scope:
//! - Loads `etc/portage/bashrc.lua`, `etc/portage/env/<package-id>.lua`, and
//!   `etc/portage/env/<package-id>-<version>.lua` (and sync hook dirs
//!   `etc/portage/postsync.d/*.lua`, `etc/portage/repo.postsync.d/*.lua`) in
//!   exact Portage/getter discovery order.
//! - Uses a pure, isolated per-file Lua environment matching `config_lua.rs`
//!   (`os`, `io`, `debug`, `package`, `require`, `dofile`, `load`, `loadfile`,
//!   `loadstring`, `coroutine`, `collectgarbage`, `print`, `_G`, `math.random`,
//!   `math.randomseed`, `string.dump` removed; text mode only).
//! - Rejects bare phase function names and disallowed/unexposed phase hook names
//!   with file path and line diagnostics.
//! - Honors single-function `-- getter-hook: disabled` markers: keeps source
//!   intact and skips registering only the disabled function.
//! - Halts immediately on any read, syntax, validation, or runtime failure in an
//!   enabled hook file.
//!
//! Deferred to later slices:
//! - Slice 2: `src_prepare` work-copy user patch application (`eapply_user`).
//! - Slice 3: 8-phase execution, `ctx` (`log`, `abort`, `work_dir`, `image_dir`,
//!   `candidate`, permission-gated `ctx:host`), and H7 `post_pkg_postinst`
//!   failure separation.
//! - Slice 4: `postsync` / `repo.postsync.d` execution and
//!   `sync-hooks-only-on-change`.

use crate::config::extract_lua_error_line;
use crate::config_lua::{build_pure_config_env, remove_unsafe_globals};
use crate::hooks::{
    classify_global_hook_name, discover_package_hook_files, discover_postsync_hook_files,
    discover_repo_postsync_hook_files, scan_hook_source, HookError, HookFileEntry, HookFileKind,
    HookNameClassification, HookPhase, HookTiming, PackageHookSlot,
};
use getter_core::PackageId;
use mlua::{ChunkMode, Function, Lua, Table, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// A registered, enabled package phase hook function.
#[derive(Debug, Clone)]
pub struct RegisteredHook {
    pub slot: PackageHookSlot,
    pub source_path: PathBuf,
    pub line: Option<usize>,
    pub function: Function,
}

/// A registered, enabled sync hook function (`postsync` or `repo_postsync`).
#[derive(Debug, Clone)]
pub struct RegisteredSyncHook {
    pub phase: HookPhase,
    pub source_path: PathBuf,
    pub line: Option<usize>,
    pub function: Function,
}

/// Metadata for a hook function skipped due to `-- getter-hook: disabled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisabledHookRecord {
    pub source_path: PathBuf,
    pub kind: HookFileKind,
    pub name: String,
    pub line: Option<usize>,
}

/// Loaded functions and metadata from a single hook file.
#[derive(Debug)]
pub struct LoadedHookFile {
    pub entry: HookFileEntry,
    pub package_hooks: Vec<RegisteredHook>,
    pub sync_hooks: Vec<RegisteredSyncHook>,
    pub disabled_hooks: Vec<DisabledHookRecord>,
}

/// Registry of late Lua hooks loaded in deterministic order into a `Lua` VM.
#[derive(Debug)]
pub struct LoadedHooks {
    lua: Lua,
    loaded_files: Vec<HookFileEntry>,
    package_hooks: BTreeMap<PackageHookSlot, RegisteredHook>,
    sync_hooks: Vec<RegisteredSyncHook>,
    disabled_hooks: Vec<DisabledHookRecord>,
}

impl LoadedHooks {
    pub fn lua(&self) -> &Lua {
        &self.lua
    }

    pub fn loaded_files(&self) -> &[HookFileEntry] {
        &self.loaded_files
    }

    pub fn package_hooks(&self) -> &BTreeMap<PackageHookSlot, RegisteredHook> {
        &self.package_hooks
    }

    pub fn get_package_hook(
        &self,
        phase: HookPhase,
        timing: HookTiming,
    ) -> Option<&RegisteredHook> {
        self.package_hooks.get(&PackageHookSlot::new(phase, timing))
    }

    pub fn sync_hooks(&self) -> &[RegisteredSyncHook] {
        &self.sync_hooks
    }

    pub fn disabled_hooks(&self) -> &[DisabledHookRecord] {
        &self.disabled_hooks
    }
}

/// Discovers and loads late package hooks into a fresh sandboxed `Lua` VM.
pub fn load_package_hooks(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
) -> Result<LoadedHooks, HookError> {
    let lua = Lua::new();
    load_package_hooks_into(&lua, data_dir, package_id, version)
}

/// Discovers and loads late package hooks in order (`bashrc.lua` ->
/// `env/<package-id>.lua` -> `env/<package-id>-<version>.lua`) into `lua`.
pub fn load_package_hooks_into(
    lua: &Lua,
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
) -> Result<LoadedHooks, HookError> {
    let entries = discover_package_hook_files(data_dir, package_id, version)?;
    load_hook_entries_into(lua, entries)
}

/// Discovers and loads `etc/portage/postsync.d/*.lua` into a fresh sandboxed `Lua` VM.
pub fn load_postsync_hooks(data_dir: &Path) -> Result<LoadedHooks, HookError> {
    let lua = Lua::new();
    load_postsync_hooks_into(&lua, data_dir)
}

/// Discovers and loads `etc/portage/postsync.d/*.lua` into `lua`.
pub fn load_postsync_hooks_into(lua: &Lua, data_dir: &Path) -> Result<LoadedHooks, HookError> {
    let entries = discover_postsync_hook_files(data_dir)?;
    load_hook_entries_into(lua, entries)
}

/// Discovers and loads `etc/portage/repo.postsync.d/*.lua` into a fresh sandboxed `Lua` VM.
pub fn load_repo_postsync_hooks(data_dir: &Path) -> Result<LoadedHooks, HookError> {
    let lua = Lua::new();
    load_repo_postsync_hooks_into(&lua, data_dir)
}

/// Discovers and loads `etc/portage/repo.postsync.d/*.lua` into `lua`.
pub fn load_repo_postsync_hooks_into(lua: &Lua, data_dir: &Path) -> Result<LoadedHooks, HookError> {
    let entries = discover_repo_postsync_hook_files(data_dir)?;
    load_hook_entries_into(lua, entries)
}

fn load_hook_entries_into(
    lua: &Lua,
    entries: Vec<HookFileEntry>,
) -> Result<LoadedHooks, HookError> {
    let mut loaded_files = Vec::with_capacity(entries.len());
    let mut package_hooks = BTreeMap::new();
    let mut sync_hooks = Vec::new();
    let mut disabled_hooks = Vec::new();

    for entry in entries {
        let loaded = load_hook_file(lua, &entry)?;
        for hook in loaded.package_hooks {
            // Later files replace same-named functions per docs/design/hooks.md.
            package_hooks.insert(hook.slot, hook);
        }
        sync_hooks.extend(loaded.sync_hooks);
        disabled_hooks.extend(loaded.disabled_hooks);
        loaded_files.push(loaded.entry);
    }

    Ok(LoadedHooks {
        lua: lua.clone(),
        loaded_files,
        package_hooks,
        sync_hooks,
        disabled_hooks,
    })
}

/// Reads, validates, and loads a single hook file into its own isolated pure sandbox env.
pub fn load_hook_file(lua: &Lua, entry: &HookFileEntry) -> Result<LoadedHookFile, HookError> {
    let source = fs::read_to_string(&entry.path).map_err(|source| HookError::Read {
        path: entry.path.clone(),
        source,
    })?;
    load_hook_source(lua, entry, &source)
}

/// Compiles, validates, executes, and extracts hook functions from Lua source text.
///
/// Order of checks:
/// 1. Compile with `ChunkMode::Text` (rejects bytecode and reports syntax line).
/// 2. Validate statically discovered top-level global names (rejects bare or
///    disallowed phases with exact `path:line`, even inside dead branches).
/// 3. Execute top-level chunk in an isolated pure sandbox environment (halts
///    immediately on runtime error with `path:line`).
/// 4. Inspect assigned globals: reject dynamically created invalid hook names,
///    require valid hook slots to be functions, skip single functions marked
///    `-- getter-hook: disabled`, and register enabled functions.
pub fn load_hook_source(
    lua: &Lua,
    entry: &HookFileEntry,
    source: &str,
) -> Result<LoadedHookFile, HookError> {
    let path = &entry.path;
    let env = build_pure_config_env(lua).map_err(|err| lua_err_to_load(path, &err))?;
    remove_unsafe_globals(lua).map_err(|err| lua_err_to_load(path, &err))?;

    let chunk_fn = lua
        .load(source)
        .set_name(path.to_string_lossy().as_ref())
        .set_mode(ChunkMode::Text)
        .set_environment(env.clone())
        .into_function()
        .map_err(|err| lua_err_to_parse(path, &err))?;

    let scanned = scan_hook_source(source);
    for def in &scanned.defs {
        if let HookNameClassification::Invalid { reason } =
            classify_global_hook_name(entry.kind, &def.name)
        {
            return Err(HookError::InvalidHookName {
                path: path.clone(),
                line: Some(def.def_line),
                name: def.name.clone(),
                reason,
            });
        }
    }

    chunk_fn
        .call::<()>(())
        .map_err(|err| lua_err_to_load(path, &err))?;

    extract_hooks(entry, &env, &scanned)
}

fn extract_hooks(
    entry: &HookFileEntry,
    env: &Table,
    scanned: &crate::hooks::ScannedHookSource,
) -> Result<LoadedHookFile, HookError> {
    let path = &entry.path;
    let mut package_hooks = Vec::new();
    let mut sync_hooks = Vec::new();
    let mut disabled_hooks = Vec::new();

    for pair in env.clone().pairs::<Value, Value>() {
        let (key, value) = pair.map_err(|err| lua_err_to_load(path, &err))?;
        let Value::String(key_str) = key else {
            continue;
        };
        let key_name = key_str
            .to_str()
            .map(|b| b.to_owned())
            .map_err(|err| lua_err_to_load(path, &err))?;

        match classify_global_hook_name(entry.kind, &key_name) {
            HookNameClassification::NotAHook => continue,
            HookNameClassification::Invalid { reason } => {
                let line = match &value {
                    Value::Function(f) => f.info().line_defined,
                    _ => scanned
                        .defs
                        .iter()
                        .rev()
                        .find(|d| d.name == key_name)
                        .map(|d| d.def_line),
                };
                return Err(HookError::InvalidHookName {
                    path: path.clone(),
                    line,
                    name: key_name,
                    reason,
                });
            }
            HookNameClassification::ValidPackageSlot(slot) => {
                let Value::Function(function) = value else {
                    let line = scanned
                        .defs
                        .iter()
                        .rev()
                        .find(|d| d.name == key_name)
                        .map(|d| d.def_line);
                    return Err(HookError::InvalidHookName {
                        path: path.clone(),
                        line,
                        name: key_name,
                        reason: format!("hook slot must be a function, got {}", value.type_name()),
                    });
                };
                let fn_line = function.info().line_defined;
                if scanned.is_disabled(&key_name, fn_line) {
                    disabled_hooks.push(DisabledHookRecord {
                        source_path: path.clone(),
                        kind: entry.kind,
                        name: key_name,
                        line: fn_line,
                    });
                    continue;
                }
                package_hooks.push(RegisteredHook {
                    slot,
                    source_path: path.clone(),
                    line: fn_line,
                    function,
                });
            }
            HookNameClassification::ValidSyncEntry(phase) => {
                let Value::Function(function) = value else {
                    let line = scanned
                        .defs
                        .iter()
                        .rev()
                        .find(|d| d.name == key_name)
                        .map(|d| d.def_line);
                    return Err(HookError::InvalidHookName {
                        path: path.clone(),
                        line,
                        name: key_name,
                        reason: format!(
                            "sync hook entry must be a function, got {}",
                            value.type_name()
                        ),
                    });
                };
                let fn_line = function.info().line_defined;
                if scanned.is_disabled(&key_name, fn_line) {
                    disabled_hooks.push(DisabledHookRecord {
                        source_path: path.clone(),
                        kind: entry.kind,
                        name: key_name,
                        line: fn_line,
                    });
                    continue;
                }
                sync_hooks.push(RegisteredSyncHook {
                    phase,
                    source_path: path.clone(),
                    line: fn_line,
                    function,
                });
            }
        }
    }

    Ok(LoadedHookFile {
        entry: entry.clone(),
        package_hooks,
        sync_hooks,
        disabled_hooks,
    })
}

fn lua_err_to_parse(path: &Path, err: &mlua::Error) -> HookError {
    let reason = err.to_string();
    HookError::Parse {
        path: path.to_path_buf(),
        line: extract_lua_error_line(&reason),
        reason,
    }
}

fn lua_err_to_load(path: &Path, err: &mlua::Error) -> HookError {
    let reason = err.to_string();
    HookError::Load {
        path: path.to_path_buf(),
        line: extract_lua_error_line(&reason),
        reason,
    }
}
