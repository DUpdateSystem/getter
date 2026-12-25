//! Sandboxed late Lua hook loader and 8-phase executor (`docs/design/hooks.md`).
//!
//! Covers:
//! - Loading `etc/portage/bashrc.lua`, `etc/portage/env/<package-id>.lua`, and
//!   `etc/portage/env/<package-id>-<version>.lua` (plus sync hook dirs
//!   `etc/portage/postsync.d/*.lua`, `etc/portage/repo.postsync.d/*.lua`) in
//!   exact Portage/getter discovery order.
//! - Pure, isolated per-file Lua environment matching `config_lua.rs`
//!   (`os`, `io`, `debug`, `package`, `require`, `dofile`, `load`, `loadfile`,
//!   `loadstring`, `coroutine`, `collectgarbage`, `print`, `_G`, `math.random`,
//!   `math.randomseed`, `string.dump` removed; text mode only; LuaJIT 5.1
//!   `setfenv` semantics via `Chunk::set_environment`).
//! - Locking `getter_builtin` (if present in the VM) behind read-only proxies
//!   before loading or executing hooks.
//! - Rejecting bare phase function names and disallowed/unexposed phase hook
//!   names with file path and line diagnostics.
//! - Honoring single-function `-- getter-hook: disabled` markers.
//! - Executing the 8 package/install phases (`pkg_pretend`, `pkg_setup`,
//!   `pkg_nofetch`, `src_unpack`, `src_prepare`, `src_install`, `pkg_preinst`,
//!   `pkg_postinst`) with read-only `ctx`, `ctx:log`, `ctx:abort` (strictly
//!   forbidden in `pkg_nofetch`), `ctx.work_dir` (writable only during
//!   `src_prepare`), permission-gated `ctx.host`, `eapply_user` integration
//!   over RAII `WorkCopy`, and H7 `post_pkg_postinst` failure separation.
//!
//! Deferred to Slice 4:
//! - `postsync` / `repo.postsync.d` execution, `hook:postsync` /
//!   `hook:repo-postsync` permissions, and `sync-hooks-only-on-change`.

use crate::config::extract_lua_error_line;
use crate::config_lua::{build_pure_config_env, remove_unsafe_globals};
use crate::hooks::{
    classify_global_hook_name, discover_package_hook_files, discover_postsync_hook_files,
    discover_repo_postsync_hook_files, scan_hook_source, validate_work_dir_relative_path,
    HookError, HookFileEntry, HookFileKind, HookLogEntry, HookNameClassification, HookPhase,
    HookTiming, PackageHookSlot, PhaseExecutionReport, PhaseHookMetadata, PostInstallHookError,
    PostInstallHookOutcome, PostInstallHookStatus,
};
use crate::patches::{eapply_user, WorkCopy};
use crate::permissions::{require_ids, ALLOW_FREE_NETWORK_PERMISSION};
use getter_core::lua::{freeze_getter_builtin, LuaHttpGetRequest};
use getter_core::PackageId;
use mlua::{ChunkMode, Function, Lua, Table, Value, Variadic};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Optional transport callback for `ctx.host.http_get` inside fetch phases.
pub type HookHttpGetHandler<'a> = dyn Fn(&LuaHttpGetRequest) -> Result<Vec<u8>, String> + 'a;

/// Configuration for executing one package phase via [`LoadedHooks`].
pub struct PhaseRunOptions<'a> {
    pub data_dir: &'a Path,
    pub context: &'a PhaseHookMetadata,
    pub work_dir: Option<&'a Path>,
    pub http_get_handler: Option<&'a HookHttpGetHandler<'a>>,
}

impl<'a> PhaseRunOptions<'a> {
    pub fn new(data_dir: &'a Path, context: &'a PhaseHookMetadata) -> Self {
        Self {
            data_dir,
            context,
            work_dir: None,
            http_get_handler: None,
        }
    }

    pub fn with_work_dir(mut self, work_dir: Option<&'a Path>) -> Self {
        self.work_dir = work_dir;
        self
    }

    pub fn with_http_get_handler(mut self, handler: Option<&'a HookHttpGetHandler<'a>>) -> Self {
        self.http_get_handler = handler;
        self
    }
}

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

    /// Executes a single package phase in exact order:
    /// `pre_<phase>` -> `body` -> `post_<phase>`.
    ///
    /// Invariants enforced:
    /// - `ctx` and `ctx.candidate` are read-only proxy tables.
    /// - `ctx.work_dir` is writable ONLY during `HookPhase::SrcPrepare`.
    /// - `ctx:abort(...)` is strictly forbidden in `HookPhase::PkgNofetch`
    ///   (returns `HookError::AbortForbidden`, even if wrapped in `pcall`).
    /// - `ctx.host.http_get(...)` is only available in `HookPhase::SrcUnpack`
    ///   and requires `allow_free_network` (returns `HookError::PermissionRequired`,
    ///   even if wrapped in `pcall`).
    /// - If `pre_<phase>` fails or aborts, neither `body` nor `post_<phase>` runs.
    /// - If `body` fails, `post_<phase>` does not run.
    pub fn run_package_phase<T, F>(
        &self,
        phase: HookPhase,
        options: &PhaseRunOptions<'_>,
        body: F,
    ) -> Result<(T, PhaseExecutionReport), HookError>
    where
        F: FnOnce(&mut Vec<HookLogEntry>) -> Result<T, HookError>,
    {
        if phase.is_sync() {
            return Err(HookError::InvalidHookName {
                path: PathBuf::new(),
                line: None,
                name: phase.as_func_name().to_owned(),
                reason: "sync hook phase cannot be executed via run_package_phase".to_owned(),
            });
        }

        let mut logs = Vec::new();
        let mut pre_ran = false;
        let mut post_ran = false;

        if let Some(hook) = self.get_package_hook(phase, HookTiming::Pre) {
            pre_ran = true;
            let hook_logs = invoke_package_hook_scoped(&self.lua, hook, options)?;
            logs.extend(hook_logs);
        }

        let value = body(&mut logs)?;

        if let Some(hook) = self.get_package_hook(phase, HookTiming::Post) {
            post_ran = true;
            let hook_logs = invoke_package_hook_scoped(&self.lua, hook, options)?;
            logs.extend(hook_logs);
        }

        Ok((
            value,
            PhaseExecutionReport {
                phase,
                pre_ran,
                post_ran,
                logs,
                patch_report: None,
            },
        ))
    }

    /// Executes `src_prepare` against an isolated RAII `WorkCopy` created under
    /// `portage_tmpdir`:
    /// `pre_src_prepare(ctx)` -> `eapply_user(...)` -> `post_src_prepare(ctx)`.
    ///
    /// On any error, `WorkCopy` is automatically removed via `Drop`. The original
    /// `source_package_dir` is never modified.
    pub fn run_src_prepare(
        &self,
        options: &PhaseRunOptions<'_>,
        source_package_dir: &Path,
        portage_tmpdir: &Path,
    ) -> Result<(WorkCopy, PhaseExecutionReport), HookError> {
        let work_copy = WorkCopy::create(source_package_dir, portage_tmpdir)?;
        let prep_options = PhaseRunOptions {
            data_dir: options.data_dir,
            context: options.context,
            work_dir: Some(work_copy.path()),
            http_get_handler: None,
        };
        let (patch_report, mut report) =
            self.run_package_phase(HookPhase::SrcPrepare, &prep_options, |_| {
                eapply_user(
                    options.data_dir,
                    &options.context.package_id,
                    options.context.version.as_deref(),
                    work_copy.path(),
                )
                .map_err(HookError::Patch)
            })?;
        report.patch_report = Some(patch_report);
        Ok((work_copy, report))
    }

    /// Runs `pkg_postinst` with H7 failure separation after a successful device
    /// install:
    /// 1. `pre_pkg_postinst` (if registered)
    /// 2. `refresh_manifest()` (ALWAYS executed, even if `pre_` failed)
    /// 3. `post_pkg_postinst` (if registered and `pre_` did not fail)
    ///
    /// Never returns an install error or triggers rollback. Any hook error is
    /// captured in `PostInstallHookOutcome::error`.
    pub fn run_pkg_postinst_separated<F>(
        &self,
        options: &PhaseRunOptions<'_>,
        refresh_manifest: F,
    ) -> PostInstallHookOutcome
    where
        F: FnOnce() -> Result<(), String>,
    {
        let mut logs = Vec::new();
        let mut hook_error: Option<PostInstallHookError> = None;
        let mut ran_any = false;

        if let Some(pre_hook) = self.get_package_hook(HookPhase::PkgPostinst, HookTiming::Pre) {
            ran_any = true;
            match invoke_package_hook_scoped(&self.lua, pre_hook, options) {
                Ok(hook_logs) => logs.extend(hook_logs),
                Err(err) => {
                    hook_error = Some(PostInstallHookError::from_hook_error(
                        &err,
                        "pre_pkg_postinst",
                    ));
                }
            }
        }

        let (manifest_refreshed, manifest_refresh_error) = match refresh_manifest() {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };

        if hook_error.is_none() {
            if let Some(post_hook) = self.get_package_hook(HookPhase::PkgPostinst, HookTiming::Post)
            {
                ran_any = true;
                match invoke_package_hook_scoped(&self.lua, post_hook, options) {
                    Ok(hook_logs) => logs.extend(hook_logs),
                    Err(err) => {
                        hook_error = Some(PostInstallHookError::from_hook_error(
                            &err,
                            "post_pkg_postinst",
                        ));
                    }
                }
            }
        }

        let status = if hook_error.is_some() {
            PostInstallHookStatus::Failed
        } else if ran_any {
            PostInstallHookStatus::Succeeded
        } else {
            PostInstallHookStatus::NotRun
        };

        PostInstallHookOutcome {
            status,
            manifest_refreshed,
            manifest_refresh_error,
            logs,
            error: hook_error,
        }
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
    freeze_getter_builtin(lua).map_err(|err| HookError::Load {
        path: PathBuf::from("getter_builtin"),
        line: None,
        reason: err.to_string(),
    })?;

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

fn build_phase_ctx(
    lua: &Lua,
    hook: &RegisteredHook,
    options: &PhaseRunOptions<'_>,
    logs: Rc<RefCell<Vec<HookLogEntry>>>,
    trap: Rc<RefCell<Option<HookError>>>,
) -> mlua::Result<Table> {
    let phase = hook.slot.phase;
    let timing = hook.slot.timing;
    let phase_func = hook.slot.function_name();
    let backing = lua.create_table()?;

    backing.raw_set("phase", phase.short_name())?;
    backing.raw_set("phase_func", phase.as_func_name())?;
    backing.raw_set("package_id", options.context.package_id.to_string())?;
    match &options.context.version {
        Some(ver) => backing.raw_set("version", ver.as_str())?,
        None => backing.raw_set("version", Value::Nil)?,
    }
    match &options.context.repo {
        Some(repo) => backing.raw_set("repo", repo.as_str())?,
        None => backing.raw_set("repo", Value::Nil)?,
    }
    backing.raw_set("atom", options.context.atom.as_str())?;
    match &options.context.image_dir {
        Some(dir) => backing.raw_set("image_dir", dir.display().to_string())?,
        None => backing.raw_set("image_dir", Value::Nil)?,
    }

    if let Some(work_dir) = options.work_dir {
        let wd = build_work_dir_proxy(lua, phase, work_dir, Rc::clone(&trap))?;
        backing.raw_set("work_dir", wd)?;
    } else {
        backing.raw_set("work_dir", Value::Nil)?;
    }

    if let Some(candidate) = &options.context.candidate {
        let cand_val = json_to_readonly_lua(lua, candidate, "ctx.candidate")?;
        backing.raw_set("candidate", cand_val)?;
    } else {
        backing.raw_set("candidate", Value::Nil)?;
    }

    let host = build_host_proxy(lua, phase, options.data_dir, Rc::clone(&trap))?;
    backing.raw_set("host", host)?;

    // ctx:log(message)
    let log_path = hook.source_path.clone();
    backing.raw_set(
        "log",
        lua.create_function(move |_, (_self, msg): (Value, Value)| {
            let message = format_lua_log_value(&msg);
            logs.borrow_mut().push(HookLogEntry {
                phase,
                timing: Some(timing),
                source_path: Some(log_path.clone()),
                message,
            });
            Ok(())
        })?,
    )?;

    // ctx:abort(message)
    let abort_path = hook.source_path.clone();
    let abort_trap = Rc::clone(&trap);
    let abort_phase_func = phase_func.clone();
    backing.raw_set(
        "abort",
        lua.create_function(move |_, (_self, msg): (Value, Value)| -> mlua::Result<()> {
            let message = format_lua_log_value(&msg);
            if !phase.may_abort() {
                set_first_trap(
                    &abort_trap,
                    HookError::AbortForbidden {
                        phase,
                        phase_func: abort_phase_func.clone(),
                        source_path: Some(abort_path.clone()),
                        message: message.clone(),
                    },
                );
                return Err(mlua::Error::external(format!(
                    "{abort_phase_func} is forbidden from aborting: {message}"
                )));
            }
            set_first_trap(
                &abort_trap,
                HookError::Aborted {
                    phase,
                    phase_func: abort_phase_func.clone(),
                    timing: Some(timing),
                    source_path: Some(abort_path.clone()),
                    message: message.clone(),
                },
            );
            Err(mlua::Error::external(format!(
                "{abort_phase_func} aborted: {message}"
            )))
        })?,
    )?;

    make_readonly_proxy(lua, backing, "ctx", None)
}

fn build_work_dir_proxy(
    lua: &Lua,
    phase: HookPhase,
    work_dir: &Path,
    trap: Rc<RefCell<Option<HookError>>>,
) -> mlua::Result<Table> {
    let writable = phase == HookPhase::SrcPrepare;
    let backing = lua.create_table()?;
    let path_str = work_dir.display().to_string();
    backing.raw_set("path", path_str.as_str())?;
    backing.raw_set("writable", writable)?;

    let exists_root = work_dir.to_path_buf();
    backing.raw_set(
        "exists",
        lua.create_function(move |_, (_self, rel): (Value, String)| {
            let target = validate_work_dir_relative_path(&exists_root, &rel)
                .map_err(|err| mlua::Error::external(err.to_string()))?;
            Ok(target.exists())
        })?,
    )?;

    let read_root = work_dir.to_path_buf();
    backing.raw_set(
        "read_file",
        lua.create_function(move |lua, (_self, rel): (Value, String)| {
            let target = validate_work_dir_relative_path(&read_root, &rel)
                .map_err(|err| mlua::Error::external(err.to_string()))?;
            let meta = fs::symlink_metadata(&target).map_err(mlua::Error::external)?;
            if !meta.is_file() {
                return Err(mlua::Error::external(format!(
                    "work_dir read_file target '{rel}' is not a regular file"
                )));
            }
            let bytes = fs::read(&target).map_err(mlua::Error::external)?;
            lua.create_string(&bytes)
        })?,
    )?;

    let write_root = work_dir.to_path_buf();
    let write_trap = Rc::clone(&trap);
    backing.raw_set(
        "write_file",
        lua.create_function(
            move |_, (_self, rel, content): (Value, String, mlua::String)| -> mlua::Result<()> {
                if !writable {
                    let err = HookError::WorkDirReadOnly {
                        phase,
                        operation: "write_file".to_owned(),
                    };
                    let msg = err.to_string();
                    set_first_trap(&write_trap, err);
                    return Err(mlua::Error::external(msg));
                }
                let target = validate_work_dir_relative_path(&write_root, &rel)
                    .map_err(|err| mlua::Error::external(err.to_string()))?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(mlua::Error::external)?;
                }
                // Re-check target itself isn't a directory.
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.file_type().is_symlink() || meta.is_dir() {
                        return Err(mlua::Error::external(format!(
                            "work_dir write_file target '{rel}' must be a regular file"
                        )));
                    }
                }
                fs::write(&target, content.as_bytes()).map_err(mlua::Error::external)
            },
        )?,
    )?;

    let remove_root = work_dir.to_path_buf();
    let remove_trap = Rc::clone(&trap);
    backing.raw_set(
        "remove_file",
        lua.create_function(
            move |_, (_self, rel): (Value, String)| -> mlua::Result<()> {
                if !writable {
                    let err = HookError::WorkDirReadOnly {
                        phase,
                        operation: "remove_file".to_owned(),
                    };
                    let msg = err.to_string();
                    set_first_trap(&remove_trap, err);
                    return Err(mlua::Error::external(msg));
                }
                let target = validate_work_dir_relative_path(&remove_root, &rel)
                    .map_err(|err| mlua::Error::external(err.to_string()))?;
                let meta = fs::symlink_metadata(&target).map_err(mlua::Error::external)?;
                if !meta.is_file() {
                    return Err(mlua::Error::external(format!(
                        "work_dir remove_file target '{rel}' is not a regular file"
                    )));
                }
                fs::remove_file(&target).map_err(mlua::Error::external)
            },
        )?,
    )?;

    make_readonly_proxy(lua, backing, "ctx.work_dir", Some(path_str))
}

fn build_host_proxy(
    lua: &Lua,
    phase: HookPhase,
    data_dir: &Path,
    trap: Rc<RefCell<Option<HookError>>>,
) -> mlua::Result<Table> {
    let backing = lua.create_table()?;
    let data_dir = data_dir.to_path_buf();

    if phase == HookPhase::SrcUnpack {
        let http_trap = Rc::clone(&trap);
        let http_fn = lua.create_function(
            move |_, args: Variadic<Value>| -> mlua::Result<mlua::String> {
                let _request = parse_hook_http_get_request(args)?;
                if let Err(err) =
                    require_ids(&data_dir, &[ALLOW_FREE_NETWORK_PERMISSION.to_owned()])
                {
                    let missing = match err {
                        crate::permissions::PermissionError::Required(req) => req.missing,
                        other => return Err(mlua::Error::external(other.to_string())),
                    };
                    let msg = crate::permissions::format_permission_required(&missing);
                    set_first_trap(&http_trap, HookError::PermissionRequired { phase, missing });
                    return Err(mlua::Error::external(msg));
                }
                Err(mlua::Error::external(
                    "ctx.host.http_get transport is not available",
                ))
            },
        )?;
        backing.raw_set("http_get", http_fn)?;
    } else {
        backing.raw_set(
            "http_get",
            lua.create_function(
                move |_, _args: Variadic<Value>| -> mlua::Result<mlua::String> {
                    Err(mlua::Error::external(format!(
                    "ctx.host.http_get is only available in fetch phases (src_unpack), not '{}'",
                    phase.as_func_name()
                )))
                },
            )?,
        )?;
    }

    make_readonly_proxy(lua, backing, "ctx.host", None)
}

/// Executes a single package hook inside `lua.scope` so non-`'static`
/// `http_get_handler` closures can safely serve `ctx.host.http_get` calls
/// without leaking or requiring `'static`.
fn invoke_package_hook_scoped(
    lua: &Lua,
    hook: &RegisteredHook,
    options: &PhaseRunOptions<'_>,
) -> Result<Vec<HookLogEntry>, HookError> {
    let phase = hook.slot.phase;
    let timing = hook.slot.timing;
    let phase_func = hook.slot.function_name();
    let logs: Rc<RefCell<Vec<HookLogEntry>>> = Rc::new(RefCell::new(Vec::new()));
    let trap: Rc<RefCell<Option<HookError>>> = Rc::new(RefCell::new(None));

    let call_result = lua.scope(|scope| {
        let ctx = build_phase_ctx(lua, hook, options, Rc::clone(&logs), Rc::clone(&trap))?;
        if phase == HookPhase::SrcUnpack {
            if let Some(handler) = options.http_get_handler {
                let data_dir = options.data_dir.to_path_buf();
                let http_trap = Rc::clone(&trap);
                let scoped_http_get =
                    scope.create_function(move |lua, args: Variadic<Value>| {
                        let request = parse_hook_http_get_request(args)?;
                        if let Err(err) =
                            require_ids(&data_dir, &[ALLOW_FREE_NETWORK_PERMISSION.to_owned()])
                        {
                            let missing = match err {
                                crate::permissions::PermissionError::Required(req) => req.missing,
                                other => return Err(mlua::Error::external(other.to_string())),
                            };
                            let msg = crate::permissions::format_permission_required(&missing);
                            set_first_trap(
                                &http_trap,
                                HookError::PermissionRequired { phase, missing },
                            );
                            return Err(mlua::Error::external(msg));
                        }
                        let bytes = handler(&request).map_err(mlua::Error::external)?;
                        lua.create_string(&bytes)
                    })?;
                if let Some(mt) = ctx.get_metatable() {
                    let backing: Table = mt.raw_get("__index")?;
                    let host: Table = backing.raw_get("host")?;
                    if let Some(host_mt) = host.get_metatable() {
                        let host_backing: Table = host_mt.raw_get("__index")?;
                        host_backing.raw_set("http_get", scoped_http_get)?;
                    }
                }
            }
        }
        hook.function.call::<()>(ctx)
    });

    if let Some(trapped) = trap.borrow_mut().take() {
        return Err(trapped);
    }

    if let Err(err) = call_result {
        let reason = err.to_string();
        return Err(HookError::Runtime {
            path: hook.source_path.clone(),
            phase,
            timing: Some(timing),
            line: extract_lua_error_line(&reason).or(hook.line),
            reason: format!("{phase_func}: {reason}"),
        });
    }

    let collected = logs.borrow().clone();
    Ok(collected)
}

fn parse_hook_http_get_request(args: Variadic<Value>) -> mlua::Result<LuaHttpGetRequest> {
    if args.is_empty() || args.len() > 2 {
        return Err(mlua::Error::external(
            "ctx.host.http_get expects url and optional options table",
        ));
    }
    let url = match &args[0] {
        Value::String(s) => s.to_str()?.to_owned(),
        other => {
            return Err(mlua::Error::external(format!(
                "ctx.host.http_get url must be a string, got {}",
                other.type_name()
            )));
        }
    };
    let mut headers = BTreeMap::new();
    let mut cache = false;
    if let Some(opts) = args.get(1) {
        match opts {
            Value::Nil => {}
            Value::Table(tbl) => {
                if let Value::Boolean(b) = tbl.get::<Value>("cache")? {
                    cache = b;
                }
                if let Value::Table(hdrs) = tbl.get::<Value>("headers")? {
                    for pair in hdrs.pairs::<Value, Value>() {
                        let (k, v) = pair?;
                        if let (Value::String(ks), Value::String(vs)) = (k, v) {
                            headers.insert(ks.to_str()?.to_owned(), vs.to_str()?.to_owned());
                        } else {
                            return Err(mlua::Error::external(
                                "ctx.host.http_get headers keys and values must be strings",
                            ));
                        }
                    }
                }
            }
            other => {
                return Err(mlua::Error::external(format!(
                    "ctx.host.http_get options must be a table, got {}",
                    other.type_name()
                )));
            }
        }
    }
    Ok(LuaHttpGetRequest {
        url,
        headers,
        cache,
    })
}

fn set_first_trap(trap: &Rc<RefCell<Option<HookError>>>, error: HookError) {
    let mut guard = trap.borrow_mut();
    if guard.is_none() {
        *guard = Some(error);
    }
}

fn make_readonly_proxy(
    lua: &Lua,
    backing: Table,
    label: &str,
    tostring_value: Option<String>,
) -> mlua::Result<Table> {
    let proxy = lua.create_table()?;
    let mt = lua.create_table()?;
    mt.raw_set("__index", backing)?;
    let err_label = label.to_owned();
    mt.raw_set(
        "__newindex",
        lua.create_function(
            move |_, (_t, key, _v): (Table, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::external(format!(
                    "{err_label} is read-only and cannot assign key '{}'",
                    format_lua_log_value(&key)
                )))
            },
        )?,
    )?;
    if let Some(s) = tostring_value {
        mt.raw_set(
            "__tostring",
            lua.create_function(move |_, _: Value| Ok(s.clone()))?,
        )?;
    }
    mt.raw_set("__metatable", false)?;
    proxy.set_metatable(Some(mt));
    Ok(proxy)
}

fn json_to_readonly_lua(lua: &Lua, value: &serde_json::Value, label: &str) -> mlua::Result<Value> {
    match value {
        serde_json::Value::Null => Ok(Value::Nil),
        serde_json::Value::Bool(b) => Ok(Value::Boolean(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(mlua::Integer::try_from(i)
                    .map(Value::Integer)
                    .unwrap_or(Value::Number(i as f64)))
            } else if let Some(f) = n.as_f64() {
                Ok(Value::Number(f))
            } else {
                Ok(Value::Nil)
            }
        }
        serde_json::Value::String(s) => Ok(Value::String(lua.create_string(s)?)),
        serde_json::Value::Array(items) => {
            let backing = lua.create_table()?;
            for (idx, item) in items.iter().enumerate() {
                let child_label = format!("{label}[{}]", idx + 1);
                backing.raw_set(idx + 1, json_to_readonly_lua(lua, item, &child_label)?)?;
            }
            Ok(Value::Table(make_readonly_proxy(
                lua, backing, label, None,
            )?))
        }
        serde_json::Value::Object(map) => {
            let backing = lua.create_table()?;
            for (k, v) in map {
                let child_label = format!("{label}.{k}");
                backing.raw_set(k.as_str(), json_to_readonly_lua(lua, v, &child_label)?)?;
            }
            Ok(Value::Table(make_readonly_proxy(
                lua, backing, label, None,
            )?))
        }
    }
}

fn format_lua_log_value(value: &Value) -> String {
    match value {
        Value::Nil => "nil".to_owned(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(i) => i.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s
            .to_str()
            .map(|b| b.to_owned())
            .unwrap_or_else(|_| "<non-utf8>".to_owned()),
        other => other.type_name().to_owned(),
    }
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
