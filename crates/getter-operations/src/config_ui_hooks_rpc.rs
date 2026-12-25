//! Hook listing and **U1** enable/disable RPCs for `docs/design/config-ui.md`:
//! `hooks.list` and `hooks.set_enabled`.
//!
//! Invariants:
//! - Hook files are always `mode: "advanced"` (never promoted to a simple form).
//! - Only the 10 exposed phases are listed (`pkg_pretend`, `pkg_setup`,
//!   `pkg_nofetch`, `src_unpack`, `src_prepare`, `src_install`, `pkg_preinst`,
//!   `pkg_postinst`, `postsync`, `repo_postsync`).
//! - Disabling/enabling a whole file (`function: null`) toggles a leading `.`
//!   prefix via atomic same-directory rename (checking symlinks, conflicts, and
//!   `base_hash`).
//! - Disabling/enabling a single function writes or removes
//!   `-- getter-hook: disabled` directly above that function while keeping the
//!   entire function body and surrounding comments intact.

use crate::config_format::{
    is_dot_prefixed_filename, validate_and_format_for_save, ConfigDiagnostic, ConfigFileKind,
    ConfigMode,
};
use crate::config_ui_rpc::{
    atomic_write_safe, is_atomic_temp_name, load_referenced_env_names,
    read_existing_bytes_and_hash, require_string_param, resolve_safe_path, validate_relative_path,
    ConfigUiRpcError, EnvLookup,
};
use crate::hooks::{
    classify_global_hook_name, is_disabled_marker_comment, scan_hook_source, HookFileKind,
    HookNameClassification, HookPhase, DISABLED_HOOK_MARKER, POSTSYNC_DIR_REL_PATH,
    REPO_POSTSYNC_DIR_REL_PATH,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const BASHRC_REL_PATH: &str = "etc/portage/bashrc.lua";
const BASHRC_DISABLED_REL_PATH: &str = "etc/portage/.bashrc.lua";
const ENV_DIR_REL_PATH: &str = "etc/portage/env";

/// Single exposed hook function discovered in a hook file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookFunctionEntry {
    pub name: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timing: Option<String>,
    pub file: String,
    pub line: usize,
    pub enabled: bool,
    pub file_enabled: bool,
    pub function_enabled: bool,
    pub may_abort: bool,
    pub status: &'static str,
}

/// Summary of one discovered hook file (including dot-prefixed disabled files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookFileSummary {
    pub file: String,
    pub path: String,
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub enabled: bool,
    pub hidden: bool,
    pub base_hash: String,
    pub valid: bool,
    pub diagnostics: Vec<ConfigDiagnostic>,
    pub functions: Vec<HookFunctionEntry>,
}

/// Response returned by `hooks.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HooksListResponse {
    pub exposed_phases: Vec<&'static str>,
    pub files: Vec<HookFileSummary>,
    pub functions: Vec<HookFunctionEntry>,
}

/// Response returned by `hooks.set_enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookSetEnabledResponse {
    pub file: String,
    pub previous_file: String,
    pub function: Option<String>,
    pub enabled: bool,
    pub file_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_enabled: Option<bool>,
    pub mode: ConfigMode,
    pub base_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ConfigDiagnostic>,
}

/// Lists `bashrc.lua`, late `env/*.lua` hook files, `postsync.d/*.lua`, and
/// `repo.postsync.d/*.lua` (including dot-prefixed disabled files), their
/// exposed functions, enabled state, and syntax/validation status.
pub fn hooks_list(data_dir: &Path) -> Result<HooksListResponse, ConfigUiRpcError> {
    let env_lookup = load_referenced_env_names(data_dir);
    let referenced_env = match &env_lookup {
        EnvLookup::Loaded(names) => names.clone(),
        EnvLookup::Unreadable(_) => BTreeSet::new(),
    };

    let mut discovered: Vec<(String, ConfigFileKind, HookFileKind)> = Vec::new();

    for rel in [BASHRC_REL_PATH, BASHRC_DISABLED_REL_PATH] {
        let full = resolve_safe_path(data_dir, rel)?;
        if is_regular_file_no_symlink(&full, rel)? {
            discovered.push((
                rel.to_owned(),
                ConfigFileKind::BashrcHook,
                HookFileKind::Bashrc,
            ));
        }
    }

    collect_hook_dir(
        data_dir,
        ENV_DIR_REL_PATH,
        ConfigFileKind::EnvHook,
        HookFileKind::PackageEnv,
        Some(&referenced_env),
        &mut discovered,
    )?;
    collect_hook_dir(
        data_dir,
        REPO_POSTSYNC_DIR_REL_PATH,
        ConfigFileKind::RepoPostsyncHook,
        HookFileKind::RepoPostsync,
        None,
        &mut discovered,
    )?;
    collect_hook_dir(
        data_dir,
        POSTSYNC_DIR_REL_PATH,
        ConfigFileKind::PostsyncHook,
        HookFileKind::Postsync,
        None,
        &mut discovered,
    )?;

    let mut files = Vec::new();
    let mut all_functions = Vec::new();

    for (rel, cfg_kind, hook_kind) in discovered {
        let full = resolve_safe_path(data_dir, &rel)?;
        let (bytes_opt, base_hash) = read_existing_bytes_and_hash(&full, &rel)?;
        let Some(bytes) = bytes_opt else {
            continue;
        };
        let hidden = is_dot_prefixed_filename(Path::new(&rel));
        let file_enabled = !hidden;

        let (valid, diagnostics, functions) = match String::from_utf8(bytes) {
            Err(_) => (
                false,
                vec![ConfigDiagnostic::error(
                    1,
                    1,
                    1,
                    1,
                    "config.invalid_utf8",
                    BTreeMap::new(),
                )],
                Vec::new(),
            ),
            Ok(source) => {
                let (valid, diags) =
                    match validate_and_format_for_save(cfg_kind, Path::new(&rel), &source) {
                        Ok(out) => (true, out.diagnostics),
                        Err(err) => (false, err.diagnostics),
                    };
                let scanned = scan_hook_source(&source);
                let mut fns = Vec::new();
                for def in &scanned.defs {
                    let (phase, timing) = match classify_global_hook_name(hook_kind, &def.name) {
                        HookNameClassification::ValidPackageSlot(slot) => (
                            slot.phase,
                            Some(match slot.timing {
                                crate::hooks::HookTiming::Pre => "pre".to_owned(),
                                crate::hooks::HookTiming::Post => "post".to_owned(),
                            }),
                        ),
                        HookNameClassification::ValidSyncEntry(phase) => (phase, None),
                        HookNameClassification::NotAHook
                        | HookNameClassification::Invalid { .. } => {
                            // Unexposed phases are never listed in hooks.list (they surface as diagnostics if invalid).
                            continue;
                        }
                    };
                    let function_enabled = !def.disabled;
                    let entry = HookFunctionEntry {
                        name: def.name.clone(),
                        phase: phase.as_func_name().to_owned(),
                        timing,
                        file: rel.clone(),
                        line: def.def_line,
                        enabled: file_enabled && function_enabled,
                        file_enabled,
                        function_enabled,
                        may_abort: phase.may_abort(),
                        status: "exposed",
                    };
                    fns.push(entry);
                }
                (valid, diags, fns)
            }
        };

        all_functions.extend(functions.clone());
        files.push(HookFileSummary {
            file: rel.clone(),
            path: rel,
            kind: cfg_kind,
            mode: ConfigMode::Advanced,
            enabled: file_enabled,
            hidden,
            base_hash,
            valid,
            diagnostics,
            functions,
        });
    }

    let exposed_phases = HookPhase::ALL
        .into_iter()
        .map(HookPhase::as_func_name)
        .collect();

    Ok(HooksListResponse {
        exposed_phases,
        files,
        functions: all_functions,
    })
}

/// Toggles a whole hook file (leading `.` rename) when `function` is `None`,
/// or a single top-level hook function (`-- getter-hook: disabled` comment
/// marker directly above the definition) when `function` is `Some`.
pub fn hooks_set_enabled(
    data_dir: &Path,
    raw_file: &str,
    function: Option<&str>,
    enabled: bool,
    expected_base_hash: &str,
) -> Result<HookSetEnabledResponse, ConfigUiRpcError> {
    let (rel, cfg_kind) = resolve_hook_file_target(data_dir, raw_file)?;
    let full_path = resolve_safe_path(data_dir, &rel)?;

    let (bytes_opt, actual_base_hash) = read_existing_bytes_and_hash(&full_path, &rel)?;
    let Some(bytes) = bytes_opt else {
        return Err(ConfigUiRpcError::InvalidPath {
            path: rel,
            message: "hook file does not exist".to_owned(),
        });
    };
    if actual_base_hash != expected_base_hash {
        return Err(ConfigUiRpcError::Conflict {
            path: rel,
            expected_base_hash: expected_base_hash.to_owned(),
            actual_base_hash,
        });
    }

    match function {
        None => toggle_whole_hook_file(data_dir, &rel, &full_path, enabled, actual_base_hash),
        Some(func_name) => {
            let trimmed = func_name.trim();
            if trimmed.is_empty() {
                return Err(ConfigUiRpcError::InvalidParams(
                    "'function' must be a non-empty string or null".to_owned(),
                ));
            }
            let source = String::from_utf8(bytes)
                .map_err(|_| ConfigUiRpcError::InvalidUtf8 { path: rel.clone() })?;
            toggle_single_hook_function(data_dir, &rel, cfg_kind, &source, trimmed, enabled)
        }
    }
}

fn toggle_whole_hook_file(
    data_dir: &Path,
    rel: &str,
    full_path: &Path,
    enabled: bool,
    current_hash: String,
) -> Result<HookSetEnabledResponse, ConfigUiRpcError> {
    let (parent_rel, file_name) = match rel.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => {
            return Err(ConfigUiRpcError::InvalidPath {
                path: rel.to_owned(),
                message: "hook file must live under etc/portage/".to_owned(),
            });
        }
    };
    let clean_name = file_name.strip_prefix('.').unwrap_or(file_name);
    let target_name = if enabled {
        clean_name.to_owned()
    } else {
        format!(".{clean_name}")
    };
    let target_rel = format!("{parent_rel}/{target_name}");

    if target_rel == rel {
        return Ok(HookSetEnabledResponse {
            file: target_rel,
            previous_file: rel.to_owned(),
            function: None,
            enabled,
            file_enabled: enabled,
            function_enabled: None,
            mode: ConfigMode::Advanced,
            base_hash: current_hash,
            diagnostics: Vec::new(),
        });
    }

    let target_full = resolve_safe_path(data_dir, &target_rel)?;
    if fs::symlink_metadata(&target_full).is_ok() {
        return Err(ConfigUiRpcError::Conflict {
            path: target_rel,
            expected_base_hash: "<absent>".to_owned(),
            actual_base_hash: "<exists>".to_owned(),
        });
    }

    fs::rename(full_path, &target_full).map_err(|err| ConfigUiRpcError::Io {
        path: rel.to_owned(),
        message: err.to_string(),
    })?;

    Ok(HookSetEnabledResponse {
        file: target_rel,
        previous_file: rel.to_owned(),
        function: None,
        enabled,
        file_enabled: enabled,
        function_enabled: None,
        mode: ConfigMode::Advanced,
        base_hash: current_hash,
        diagnostics: Vec::new(),
    })
}

fn toggle_single_hook_function(
    data_dir: &Path,
    rel: &str,
    cfg_kind: ConfigFileKind,
    source: &str,
    func_name: &str,
    enabled: bool,
) -> Result<HookSetEnabledResponse, ConfigUiRpcError> {
    let scanned = scan_hook_source(source);
    let Some(def) = scanned.defs.iter().rev().find(|d| d.name == func_name) else {
        return Err(ConfigUiRpcError::Invalid {
            path: rel.to_owned(),
            diagnostics: vec![ConfigDiagnostic::error(
                1,
                1,
                1,
                1,
                "hook.function_not_found",
                BTreeMap::from([("name".to_owned(), func_name.to_owned())]),
            )],
        });
    };

    let updated = apply_disabled_marker(source, def.def_line, enabled);
    let out = validate_and_format_for_save(cfg_kind, Path::new(rel), &updated).map_err(|err| {
        ConfigUiRpcError::Invalid {
            path: rel.to_owned(),
            diagnostics: err.diagnostics,
        }
    })?;

    let post_scan = scan_hook_source(&out.formatted);
    let is_disabled = post_scan
        .defs
        .iter()
        .rev()
        .find(|d| d.name == func_name)
        .is_some_and(|d| d.disabled);
    if is_disabled != !enabled {
        return Err(ConfigUiRpcError::Invalid {
            path: rel.to_owned(),
            diagnostics: vec![ConfigDiagnostic::error(
                def.def_line.max(1),
                1,
                def.def_line.max(1),
                1,
                "hook.marker_update_failed",
                BTreeMap::from([("name".to_owned(), func_name.to_owned())]),
            )],
        });
    }

    atomic_write_safe(data_dir, rel, &out.formatted)?;

    let file_enabled = !is_dot_prefixed_filename(Path::new(rel));
    Ok(HookSetEnabledResponse {
        file: rel.to_owned(),
        previous_file: rel.to_owned(),
        function: Some(func_name.to_owned()),
        enabled,
        file_enabled,
        function_enabled: Some(enabled),
        mode: ConfigMode::Advanced,
        base_hash: out.base_hash,
        diagnostics: out.diagnostics,
    })
}

/// Inserts or removes `-- getter-hook: disabled` in the contiguous comment
/// block immediately above 1-based `def_line`, preserving all other comments
/// and the entire function body.
pub(crate) fn apply_disabled_marker(source: &str, def_line: usize, enabled: bool) -> String {
    let had_trailing_newline = source.ends_with('\n');
    let normalized = source.replace("\r\n", "\n");
    let mut lines: Vec<String> = normalized.lines().map(str::to_owned).collect();
    if def_line == 0 || def_line > lines.len() {
        return source.to_owned();
    }
    let def_idx = def_line - 1;

    // Locate contiguous comment block directly above the function definition.
    let mut block_start = def_idx;
    while block_start > 0 {
        let prev = lines[block_start - 1].trim();
        if prev.starts_with("--") {
            block_start -= 1;
        } else {
            break;
        }
    }

    if enabled {
        let mut idx = block_start;
        let mut end = def_idx;
        while idx < end {
            let is_marker = lines[idx]
                .trim()
                .strip_prefix("--")
                .is_some_and(is_disabled_marker_comment);
            if is_marker {
                lines.remove(idx);
                end -= 1;
            } else {
                idx += 1;
            }
        }
    } else {
        let already_marked = lines[block_start..def_idx].iter().any(|l| {
            l.trim()
                .strip_prefix("--")
                .is_some_and(is_disabled_marker_comment)
        });
        if !already_marked {
            let indent: String = lines[def_idx]
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect();
            lines.insert(def_idx, format!("{indent}{DISABLED_HOOK_MARKER}"));
        }
    }

    let mut out = lines.join("\n");
    if had_trailing_newline || !out.is_empty() {
        out.push('\n');
    }
    out
}

fn resolve_hook_file_target(
    data_dir: &Path,
    raw_file: &str,
) -> Result<(String, ConfigFileKind), ConfigUiRpcError> {
    let rel = validate_relative_path(raw_file, false)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let referenced_env = match &env_lookup {
        EnvLookup::Loaded(names) => names,
        EnvLookup::Unreadable(_) => {
            // Fall through and let resolve_file_kind check.
            return Err(ConfigUiRpcError::UnsupportedPath {
                path: rel,
                message: "cannot inspect package.env to distinguish config vs hook env files"
                    .to_owned(),
            });
        }
    };

    if rel == BASHRC_REL_PATH || rel == BASHRC_DISABLED_REL_PATH {
        return Ok((rel, ConfigFileKind::BashrcHook));
    }
    if let Some(rest) = rel.strip_prefix("etc/portage/env/") {
        if let Some(stem) = rest.strip_suffix(".lua") {
            if !stem.contains('/') {
                let clean_stem = stem.strip_prefix('.').unwrap_or(stem);
                if referenced_env.contains(clean_stem) {
                    return Err(ConfigUiRpcError::UnsupportedPath {
                        path: rel,
                        message:
                            "file is referenced by package.env as an early config file, not a hook"
                                .to_owned(),
                    });
                }
            }
            return Ok((rel, ConfigFileKind::EnvHook));
        }
    }
    if let Some(rest) = rel.strip_prefix("etc/portage/postsync.d/") {
        if rest.ends_with(".lua") && !rest.contains('/') {
            return Ok((rel, ConfigFileKind::PostsyncHook));
        }
    }
    if let Some(rest) = rel.strip_prefix("etc/portage/repo.postsync.d/") {
        if rest.ends_with(".lua") && !rest.contains('/') {
            return Ok((rel, ConfigFileKind::RepoPostsyncHook));
        }
    }

    Err(ConfigUiRpcError::UnsupportedPath {
        path: rel,
        message: "path is not a supported Lua hook file".to_owned(),
    })
}

fn collect_hook_dir(
    data_dir: &Path,
    dir_rel: &str,
    cfg_kind: ConfigFileKind,
    hook_kind: HookFileKind,
    referenced_env: Option<&BTreeSet<String>>,
    out: &mut Vec<(String, ConfigFileKind, HookFileKind)>,
) -> Result<(), ConfigUiRpcError> {
    let dir_full = resolve_safe_path(data_dir, dir_rel)?;
    let mut rels = Vec::new();
    let recurse = referenced_env.is_some();
    collect_hook_dir_walk(&dir_full, dir_rel, recurse, referenced_env, &mut rels)?;
    // POSIX lexical byte order.
    rels.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    for rel in rels {
        out.push((rel, cfg_kind, hook_kind));
    }
    Ok(())
}

fn collect_hook_dir_walk(
    dir_full: &Path,
    dir_rel: &str,
    recurse: bool,
    referenced_env: Option<&BTreeSet<String>>,
    out: &mut Vec<String>,
) -> Result<(), ConfigUiRpcError> {
    let read_dir = match fs::read_dir(dir_full) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(ConfigUiRpcError::Io {
                path: dir_rel.to_owned(),
                message: err.to_string(),
            });
        }
    };

    for entry in read_dir {
        let entry = entry.map_err(|err| ConfigUiRpcError::Io {
            path: dir_rel.to_owned(),
            message: err.to_string(),
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if is_atomic_temp_name(name) {
            continue;
        }
        let rel = format!("{dir_rel}/{name}");
        let meta = fs::symlink_metadata(entry.path()).map_err(|err| ConfigUiRpcError::Io {
            path: rel.clone(),
            message: err.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            return Err(ConfigUiRpcError::SymlinkRejected {
                path: rel,
                message: "hook file is a symlink".to_owned(),
            });
        }
        if meta.file_type().is_dir() && recurse {
            collect_hook_dir_walk(&entry.path(), &rel, true, None, out)?;
            continue;
        }
        if !meta.file_type().is_file() || !name.ends_with(".lua") {
            continue;
        }
        if let Some(env_names) = referenced_env {
            let stem = name.strip_suffix(".lua").unwrap_or(name);
            let clean_stem = stem.strip_prefix('.').unwrap_or(stem);
            if env_names.contains(clean_stem) {
                continue;
            }
        }
        out.push(rel);
    }
    Ok(())
}

fn is_regular_file_no_symlink(path: &Path, rel: &str) -> Result<bool, ConfigUiRpcError> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ConfigUiRpcError::Io {
            path: rel.to_owned(),
            message: err.to_string(),
        }),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ConfigUiRpcError::SymlinkRejected {
                    path: rel.to_owned(),
                    message: "hook file is a symlink".to_owned(),
                });
            }
            Ok(meta.file_type().is_file())
        }
    }
}

pub(crate) fn dispatch_hooks_rpc(
    data_dir: &Path,
    method: &str,
    params: &Value,
) -> Option<Result<Value, ConfigUiRpcError>> {
    match method {
        "hooks.list" => Some(hooks_list(data_dir).and_then(|resp| {
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: String::new(),
                message: e.to_string(),
            })
        })),
        "hooks.set_enabled" => Some((|| {
            let file = require_string_param(params, "file")?;
            let function = match params.get("function") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => {
                    return Err(ConfigUiRpcError::InvalidParams(
                        "'function' must be a string or null".to_owned(),
                    ));
                }
            };
            let enabled = params
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    ConfigUiRpcError::InvalidParams("'enabled' boolean is required".to_owned())
                })?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp =
                hooks_set_enabled(data_dir, &file, function.as_deref(), enabled, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: file,
                message: e.to_string(),
            })
        })()),
        _ => None,
    }
}
