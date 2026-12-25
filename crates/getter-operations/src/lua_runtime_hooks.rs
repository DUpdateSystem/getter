//! Operation-owned runtime/local Lua hook loading.
//!
//! This module is an internal harness for ADR-0012 `rc/hook/*.lua` runtime
//! policy. It only loads local hook source into an already prepared Lua
//! environment; callers still decide which host functions exist and which
//! operation policy applies. It intentionally does not expose hooks through
//! CLI/native/Flutter surfaces or make hook policy part of `getter-core`.
//!
//! Per `docs/design/hooks.md`, phase hooks do NOT replace `rc/hook/*.lua`:
//! - scripts load in POSIX lexical byte order of the file name,
//! - leading `.`-prefixed file names are not discovered,
//! - original entry points stay reachable via `getter_builtin`,
//! - text mode only (bytecode chunks are rejected),
//! - any read, syntax, or runtime error in an enabled script stops immediately.

use mlua::chunk::ChunkMode;
use mlua::Lua;
use std::fs;
use std::path::{Path, PathBuf};

const RUNTIME_HOOK_DIR: &str = "rc/hook";

/// Loads enabled runtime hooks from `<data-dir>/rc/hook/*.lua`.
///
/// Hooks are discovered from the filesystem only, dot-prefixed Lua basenames
/// are ignored, and the remaining hooks are loaded in POSIX lexical byte order
/// of the file name. Any read, syntax, or runtime error fails closed by
/// returning an error to the caller immediately.
pub fn load_runtime_hooks(lua: &Lua, data_dir: &Path) -> mlua::Result<Vec<PathBuf>> {
    // Lock getter_builtin (and any nested tables) before any user hook executes.
    getter_core::lua::freeze_getter_builtin(lua)?;
    let hooks = discover_runtime_hooks(data_dir)?;

    for hook in &hooks {
        let source = fs::read_to_string(hook).map_err(|source| {
            mlua::Error::external(format!(
                "failed to read runtime hook {}: {source}",
                hook.display()
            ))
        })?;
        lua.load(&source)
            .set_name(hook.to_string_lossy().as_ref())
            .set_mode(ChunkMode::Text)
            .exec()
            .map_err(|source| {
                mlua::Error::external(format!(
                    "failed to execute runtime hook {}: {source}",
                    hook.display()
                ))
            })?;
    }

    Ok(hooks)
}

/// Discovers enabled runtime hook files under `<data-dir>/rc/hook/*.lua`,
/// skipping dot-prefixed file names and sorting in POSIX lexical byte order
/// of the file name.
pub fn discover_runtime_hooks(data_dir: &Path) -> mlua::Result<Vec<PathBuf>> {
    let hook_dir = data_dir.join(RUNTIME_HOOK_DIR);
    let entries = match fs::read_dir(&hook_dir) {
        Ok(entries) => entries,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(mlua::Error::external(format!(
                "failed to read runtime hook directory {}: {source}",
                hook_dir.display()
            )))
        }
    };

    let mut hooks = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| {
            mlua::Error::external(format!(
                "failed to read runtime hook directory entry in {}: {source}",
                hook_dir.display()
            ))
        })?;
        let path = entry.path();
        if !is_enabled_lua_hook(&path) {
            continue;
        }
        hooks.push(path);
    }
    hooks.sort_by(|a, b| {
        let a_bytes = a
            .file_name()
            .map(|name| name.as_encoded_bytes())
            .unwrap_or_default();
        let b_bytes = b
            .file_name()
            .map(|name| name.as_encoded_bytes())
            .unwrap_or_default();
        a_bytes.cmp(b_bytes)
    });

    Ok(hooks)
}

fn is_enabled_lua_hook(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if path.extension().and_then(|extension| extension.to_str()) != Some("lua") {
        return false;
    }
    let Some(file_name) = path.file_name().and_then(|file_name| file_name.to_str()) else {
        return false;
    };
    !file_name.starts_with('.')
}
