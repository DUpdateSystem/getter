//! Minimal pure-Rust editor intelligence RPCs for `docs/design/config-ui.md`:
//! `editor.complete`, `editor.hover`, and `editor.diagnostics`.
//!
//! Zero `mlua` / LuaJIT runtime dependency: diagnostics reuse
//! `config_format::validate_and_format_for_save`, while completion and hover
//! draw directly from `config::KNOWN_VARIABLES`, `config::KNOWN_FEATURES`,
//! `config_format::REPOS_CONF_TEMPLATE_ATTRIBUTES`, `hooks::HookPhase::ALL`,
//! and the hook `ctx` contract.

use crate::config::{KNOWN_FEATURES, KNOWN_VARIABLES};
use crate::config_format::{
    validate_and_format_for_save, ConfigDiagnostic, ConfigFileKind, ConfigMode,
    REPOS_CONF_TEMPLATE_ATTRIBUTES,
};
use crate::config_ui_rpc::{
    load_referenced_env_names, read_existing_bytes_and_hash, require_string_param,
    resolve_file_kind, resolve_safe_path, validate_relative_path, ConfigUiRpcError,
    ADVANCED_REPOS_CONF_ATTRIBUTES,
};
use crate::hooks::{HookPhase, DISABLED_HOOK_MARKER};
use crate::permissions::{
    ALLOW_FREE_NETWORK_PERMISSION, HOOK_POSTSYNC_PERMISSION, HOOK_REPO_POSTSYNC_PERMISSION,
};
use getter_core::repository::{RepositoryPackageDirectoryLayout, REPOSITORY_ROOT_DIR};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const ACCEPT_KEYWORD_TOKENS: &[&str] = &[
    "stable",
    "~beta",
    "~prerelease",
    "**",
    "-*",
    "-~beta",
    "-~prerelease",
    "-**",
];

const ATOM_OPERATORS: &[(&str, &str)] = &[
    ("=", "atom.op.eq"),
    (">=", "atom.op.gte"),
    ("<=", "atom.op.lte"),
    (">", "atom.op.gt"),
    ("<", "atom.op.lt"),
    ("~", "atom.op.tilde"),
];

const PACKAGE_CTX_API: &[(&str, &str, &str)] = &[
    ("ctx:log", "hook.ctx.log", "ctx:log(msg)"),
    ("ctx:abort", "hook.ctx.abort", "ctx:abort(reason)"),
    ("ctx.phase", "hook.ctx.phase", "ctx.phase"),
    ("ctx.phase_func", "hook.ctx.phase_func", "ctx.phase_func"),
    ("ctx.package_id", "hook.ctx.package_id", "ctx.package_id"),
    ("ctx.version", "hook.ctx.version", "ctx.version"),
    ("ctx.repo", "hook.ctx.repo", "ctx.repo"),
    ("ctx.atom", "hook.ctx.atom", "ctx.atom"),
    ("ctx.image_dir", "hook.ctx.image_dir", "ctx.image_dir"),
    ("ctx.work_dir", "hook.ctx.work_dir", "ctx.work_dir"),
    (
        "ctx.work_dir:exists",
        "hook.ctx.work_dir_exists",
        "ctx.work_dir:exists(rel)",
    ),
    (
        "ctx.work_dir:read_file",
        "hook.ctx.work_dir_read_file",
        "ctx.work_dir:read_file(rel)",
    ),
    (
        "ctx.work_dir:write_file",
        "hook.ctx.work_dir_write_file",
        "ctx.work_dir:write_file(rel, data)",
    ),
    (
        "ctx.work_dir:remove",
        "hook.ctx.work_dir_remove",
        "ctx.work_dir:remove(rel)",
    ),
    (
        "ctx.work_dir:mkdir_all",
        "hook.ctx.work_dir_mkdir_all",
        "ctx.work_dir:mkdir_all(rel)",
    ),
    ("ctx.candidate", "hook.ctx.candidate", "ctx.candidate"),
    ("ctx.host", "hook.ctx.host", "ctx.host"),
    (
        "ctx.host.http_get",
        "hook.ctx.host_http_get",
        "ctx.host.http_get(url)",
    ),
    ("eapply_user", "hook.api.eapply_user", "eapply_user()"),
    (
        "getter_builtin",
        "hook.api.getter_builtin",
        "getter_builtin",
    ),
];

const SYNC_CTX_API: &[(&str, &str, &str)] = &[
    ("ctx:log", "hook.ctx.log", "ctx:log(msg)"),
    ("ctx:abort", "hook.ctx.abort", "ctx:abort(reason)"),
    ("ctx.phase", "hook.ctx.phase", "ctx.phase"),
    ("ctx.phase_func", "hook.ctx.phase_func", "ctx.phase_func"),
    ("ctx.repo", "hook.ctx.repo", "ctx.repo"),
    ("ctx.sync_uri", "hook.ctx.sync_uri", "ctx.sync_uri"),
    ("ctx.location", "hook.ctx.location", "ctx.location"),
    ("ctx.changed", "hook.ctx.changed", "ctx.changed"),
    (
        "ctx.old_revision",
        "hook.ctx.old_revision",
        "ctx.old_revision",
    ),
    (
        "ctx.new_revision",
        "hook.ctx.new_revision",
        "ctx.new_revision",
    ),
    ("ctx.host", "hook.ctx.host", "ctx.host"),
    (
        "getter_builtin",
        "hook.api.getter_builtin",
        "getter_builtin",
    ),
];

/// Single completion item returned by `editor.complete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompletionItem {
    pub label: String,
    pub kind: &'static str,
    pub detail_i18n: String,
    pub insert: String,
}

/// Response returned by `editor.complete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditorCompleteResponse {
    pub path: String,
    pub kind: ConfigFileKind,
    pub items: Vec<CompletionItem>,
}

/// Response payload returned by `editor.hover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditorHoverInfo {
    pub title: String,
    pub description_i18n: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<&'static str>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<&'static str>,
}

/// Response returned by `editor.diagnostics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditorDiagnosticsResponse {
    pub path: String,
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub valid: bool,
    pub diagnostics: Vec<ConfigDiagnostic>,
}

/// Returns diagnostics for an unsaved buffer using the exact Save validation
/// pipeline (no disk writes).
pub fn editor_diagnostics(
    data_dir: &Path,
    raw_path: &str,
    bytes: &str,
) -> Result<EditorDiagnosticsResponse, ConfigUiRpcError> {
    let rel = validate_relative_path(raw_path, true)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let (kind, _) = resolve_file_kind(&rel, &env_lookup)?;
    match validate_and_format_for_save(kind, Path::new(&rel), bytes) {
        Ok(out) => Ok(EditorDiagnosticsResponse {
            path: rel,
            kind: out.kind,
            mode: out.mode,
            valid: true,
            diagnostics: out.diagnostics,
        }),
        Err(err) => {
            let mode = if kind.is_hook() || kind == ConfigFileKind::Patch {
                ConfigMode::Advanced
            } else {
                crate::config_format::classify_file(kind, Path::new(&rel), bytes).mode
            };
            Ok(EditorDiagnosticsResponse {
                path: rel,
                kind,
                mode,
                valid: false,
                diagnostics: err.diagnostics,
            })
        }
    }
}

/// Returns context-aware completions for `path` at 1-based `(line, column)`.
pub fn editor_complete(
    data_dir: &Path,
    raw_path: &str,
    line: usize,
    column: usize,
    bytes_override: Option<&str>,
) -> Result<EditorCompleteResponse, ConfigUiRpcError> {
    let rel = validate_relative_path(raw_path, true)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let (kind, _) = resolve_file_kind(&rel, &env_lookup)?;
    let source = load_editor_source(data_dir, &rel, bytes_override)?;
    let prefix = line_prefix_before_cursor(&source, line, column);
    let mut items = Vec::new();

    match kind {
        ConfigFileKind::MakeConf
        | ConfigFileKind::MakeGlobals
        | ConfigFileKind::MakeDefaults
        | ConfigFileKind::EnvConfig => {
            let active_var = detect_lua_assignment_var(&prefix);
            match active_var.as_deref() {
                Some("FEATURES") => {
                    for feat in KNOWN_FEATURES {
                        items.push(CompletionItem {
                            label: (*feat).to_owned(),
                            kind: "enum",
                            detail_i18n: format!("config.features.{feat}"),
                            insert: (*feat).to_owned(),
                        });
                    }
                    for neg in ["-test", "-unknown-features-warn", "-*"] {
                        items.push(CompletionItem {
                            label: neg.to_owned(),
                            kind: "enum",
                            detail_i18n: format!("config.features.{neg}"),
                            insert: neg.to_owned(),
                        });
                    }
                }
                Some("ACCEPT_KEYWORDS") => {
                    for kw in ACCEPT_KEYWORD_TOKENS {
                        items.push(CompletionItem {
                            label: (*kw).to_owned(),
                            kind: "enum",
                            detail_i18n: format!("config.accept_keywords.{kw}"),
                            insert: (*kw).to_owned(),
                        });
                    }
                }
                Some("MAKEOPTS") => {
                    for opt in ["-j1", "-j2", "-j4", "-j8", "-j16"] {
                        items.push(CompletionItem {
                            label: opt.to_owned(),
                            kind: "enum",
                            detail_i18n: "config.makeopts.description".to_owned(),
                            insert: opt.to_owned(),
                        });
                    }
                }
                Some("ACCEPT_LICENSE") => {
                    for tok in ["*", "-*"] {
                        items.push(CompletionItem {
                            label: tok.to_owned(),
                            kind: "enum",
                            detail_i18n: "config.accept_license.description".to_owned(),
                            insert: tok.to_owned(),
                        });
                    }
                }
                Some("USE") => {
                    for tok in ["-*", "debug"] {
                        items.push(CompletionItem {
                            label: tok.to_owned(),
                            kind: "enum",
                            detail_i18n: "config.use.description".to_owned(),
                            insert: tok.to_owned(),
                        });
                    }
                }
                _ => {
                    for var in KNOWN_VARIABLES {
                        items.push(CompletionItem {
                            label: (*var).to_owned(),
                            kind: "variable",
                            detail_i18n: format!("config.{}.description", var.to_lowercase()),
                            insert: format!("{var} = "),
                        });
                    }
                }
            }
        }
        ConfigFileKind::BashrcHook | ConfigFileKind::EnvHook => {
            for phase in HookPhase::PACKAGE_PHASES {
                let name = phase.as_func_name();
                for prefix in ["pre_", "post_"] {
                    let fn_name = format!("{prefix}{name}");
                    items.push(CompletionItem {
                        label: fn_name.clone(),
                        kind: "hook",
                        detail_i18n: format!("hook.{name}.description"),
                        insert: format!("function {fn_name}(ctx)\n  \nend"),
                    });
                }
            }
            for (label, detail_i18n, insert) in PACKAGE_CTX_API {
                items.push(CompletionItem {
                    label: (*label).to_owned(),
                    kind: "api",
                    detail_i18n: (*detail_i18n).to_owned(),
                    insert: (*insert).to_owned(),
                });
            }
        }
        ConfigFileKind::PostsyncHook => {
            items.push(CompletionItem {
                label: "postsync".to_owned(),
                kind: "hook",
                detail_i18n: "hook.postsync.description".to_owned(),
                insert: "function postsync(ctx)\n  \nend".to_owned(),
            });
            for (label, detail_i18n, insert) in SYNC_CTX_API {
                items.push(CompletionItem {
                    label: (*label).to_owned(),
                    kind: "api",
                    detail_i18n: (*detail_i18n).to_owned(),
                    insert: (*insert).to_owned(),
                });
            }
        }
        ConfigFileKind::RepoPostsyncHook => {
            items.push(CompletionItem {
                label: "repo_postsync".to_owned(),
                kind: "hook",
                detail_i18n: "hook.repo_postsync.description".to_owned(),
                insert: "function repo_postsync(ctx)\n  \nend".to_owned(),
            });
            for (label, detail_i18n, insert) in SYNC_CTX_API {
                items.push(CompletionItem {
                    label: (*label).to_owned(),
                    kind: "api",
                    detail_i18n: (*detail_i18n).to_owned(),
                    insert: (*insert).to_owned(),
                });
            }
        }
        ConfigFileKind::ReposConf => {
            if prefix.contains('=') {
                for val in ["yes", "no"] {
                    items.push(CompletionItem {
                        label: val.to_owned(),
                        kind: "enum",
                        detail_i18n: "config.repos_conf.boolean".to_owned(),
                        insert: val.to_owned(),
                    });
                }
            } else {
                for key in REPOS_CONF_TEMPLATE_ATTRIBUTES
                    .iter()
                    .chain(ADVANCED_REPOS_CONF_ATTRIBUTES.iter())
                {
                    items.push(CompletionItem {
                        label: (*key).to_owned(),
                        kind: "variable",
                        detail_i18n: format!("config.repos_conf.{key}"),
                        insert: format!("{key} = "),
                    });
                }
            }
        }
        ConfigFileKind::Permissions => {
            for perm in [
                ALLOW_FREE_NETWORK_PERMISSION,
                HOOK_POSTSYNC_PERMISSION,
                HOOK_REPO_POSTSYNC_PERMISSION,
            ] {
                items.push(CompletionItem {
                    label: perm.to_owned(),
                    kind: "enum",
                    detail_i18n: format!("permission.{perm}"),
                    insert: perm.to_owned(),
                });
            }
        }
        ConfigFileKind::WorldSets => {
            for set_name in discover_set_names(data_dir) {
                items.push(CompletionItem {
                    label: format!("@{set_name}"),
                    kind: "enum",
                    detail_i18n: "config.world_sets.description".to_owned(),
                    insert: format!("@{set_name}"),
                });
            }
        }
        ConfigFileKind::PackageMask
        | ConfigFileKind::PackageUnmask
        | ConfigFileKind::PackageAcceptKeywords
        | ConfigFileKind::PackageUse
        | ConfigFileKind::PackageEnv
        | ConfigFileKind::PackageLicense
        | ConfigFileKind::World
        | ConfigFileKind::Set => {
            for (op, i18n) in ATOM_OPERATORS {
                items.push(CompletionItem {
                    label: (*op).to_owned(),
                    kind: "atom",
                    detail_i18n: (*i18n).to_owned(),
                    insert: (*op).to_owned(),
                });
            }
            for pkg_id in discover_repository_packages(data_dir, 200) {
                items.push(CompletionItem {
                    label: pkg_id.clone(),
                    kind: "atom",
                    detail_i18n: "atom.package".to_owned(),
                    insert: pkg_id,
                });
            }
            if kind == ConfigFileKind::PackageAcceptKeywords {
                for kw in ACCEPT_KEYWORD_TOKENS {
                    items.push(CompletionItem {
                        label: (*kw).to_owned(),
                        kind: "enum",
                        detail_i18n: format!("config.accept_keywords.{kw}"),
                        insert: (*kw).to_owned(),
                    });
                }
            }
            if kind == ConfigFileKind::PackageLicense {
                for tok in ["*", "-*"] {
                    items.push(CompletionItem {
                        label: tok.to_owned(),
                        kind: "enum",
                        detail_i18n: "config.accept_license.description".to_owned(),
                        insert: tok.to_owned(),
                    });
                }
            }
        }
        ConfigFileKind::Mirrors | ConfigFileKind::Patch => {}
    }

    Ok(EditorCompleteResponse {
        path: rel,
        kind,
        items,
    })
}

/// Returns concise structured hover metadata for the token at 1-based
/// `(line, column)`, or `None` if unknown.
pub fn editor_hover(
    data_dir: &Path,
    raw_path: &str,
    line: usize,
    column: usize,
    bytes_override: Option<&str>,
) -> Result<Option<EditorHoverInfo>, ConfigUiRpcError> {
    let rel = validate_relative_path(raw_path, true)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let (_kind, _) = resolve_file_kind(&rel, &env_lookup)?;
    let source = load_editor_source(data_dir, &rel, bytes_override)?;

    let Some(raw_line) = source.lines().nth(line.saturating_sub(1)) else {
        return Ok(None);
    };
    let trimmed = raw_line.trim();
    if trimmed.starts_with(DISABLED_HOOK_MARKER) {
        return Ok(Some(EditorHoverInfo {
            title: DISABLED_HOOK_MARKER.to_owned(),
            description_i18n: "hook.disabled_marker.description".to_owned(),
            kind: "hook",
            value_type: Some("comment_marker"),
            default: None,
            invariants: vec!["U1"],
        }));
    }
    if trimmed.starts_with("# pin-version:") {
        return Ok(Some(EditorHoverInfo {
            title: "# pin-version:".to_owned(),
            description_i18n: "world.pin_version.description".to_owned(),
            kind: "annotation",
            value_type: Some("string"),
            default: None,
            invariants: vec!["T7"],
        }));
    }
    if trimmed.starts_with("# tags:") {
        return Ok(Some(EditorHoverInfo {
            title: "# tags:".to_owned(),
            description_i18n: "config.tags.description".to_owned(),
            kind: "annotation",
            value_type: Some("string_list"),
            default: None,
            invariants: vec![],
        }));
    }
    if trimmed.starts_with("# note:") {
        return Ok(Some(EditorHoverInfo {
            title: "# note:".to_owned(),
            description_i18n: "config.notes.description".to_owned(),
            kind: "annotation",
            value_type: Some("text"),
            default: None,
            invariants: vec![],
        }));
    }

    let Some(token) = token_at_cursor(raw_line, column) else {
        return Ok(None);
    };

    Ok(lookup_hover(&token))
}

fn lookup_hover(token: &str) -> Option<EditorHoverInfo> {
    match token {
        "ACCEPT_KEYWORDS" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.accept_keywords.description".to_owned(),
            kind: "variable",
            value_type: Some("incremental_list"),
            default: Some("stable"),
            invariants: vec!["C5"],
        }),
        "ACCEPT_LICENSE" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.accept_license.description".to_owned(),
            kind: "variable",
            value_type: Some("incremental_list"),
            default: Some("*"),
            invariants: vec![],
        }),
        "FEATURES" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.features.description".to_owned(),
            kind: "variable",
            value_type: Some("incremental_list"),
            default: Some("userpriv"),
            invariants: vec!["C7"],
        }),
        "USE" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.use.description".to_owned(),
            kind: "variable",
            value_type: Some("incremental_list"),
            default: Some(""),
            invariants: vec![],
        }),
        "USE_ORDER" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.use_order.description".to_owned(),
            kind: "variable",
            value_type: Some("string"),
            default: Some("env:pkg:conf:defaults:pkginternal:features:repo:env.d"),
            invariants: vec!["readonly"],
        }),
        "MAKEOPTS" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.makeopts.description".to_owned(),
            kind: "variable",
            value_type: Some("string"),
            default: Some("-j4"),
            invariants: vec!["U7"],
        }),
        "GENTOO_MIRRORS" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.gentoo_mirrors.description".to_owned(),
            kind: "variable",
            value_type: Some("string_list"),
            default: Some(""),
            invariants: vec!["C2"],
        }),
        "DISTDIR" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.distdir.description".to_owned(),
            kind: "variable",
            value_type: Some("string"),
            default: Some("var/cache/distfiles"),
            invariants: vec![],
        }),
        "PORTAGE_TMPDIR" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.portage_tmpdir.description".to_owned(),
            kind: "variable",
            value_type: Some("string"),
            default: Some("var/tmp"),
            invariants: vec![],
        }),
        "PORTAGE_LOGDIR" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.portage_logdir.description".to_owned(),
            kind: "variable",
            value_type: Some("string"),
            default: Some("var/log/portage"),
            invariants: vec![],
        }),
        "EMERGE_DEFAULT_OPTS" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.emerge_default_opts.description".to_owned(),
            kind: "variable",
            value_type: Some("string"),
            default: Some(""),
            invariants: vec![],
        }),
        "FETCHCOMMAND" | "RESUMECOMMAND" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: format!("config.{}.description", token.to_lowercase()),
            kind: "variable",
            value_type: Some("string"),
            default: None,
            invariants: vec![],
        }),
        "http_proxy" | "https_proxy" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: format!("config.{token}.description"),
            kind: "variable",
            value_type: Some("string"),
            default: None,
            invariants: vec![],
        }),
        "userpriv" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.features.userpriv.description".to_owned(),
            kind: "enum",
            value_type: Some("feature"),
            default: Some("on"),
            invariants: vec!["C7"],
        }),
        "unknown-features-warn" | "-unknown-features-warn" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.features.unknown_features_warn.description".to_owned(),
            kind: "enum",
            value_type: Some("feature"),
            default: Some("on"),
            invariants: vec!["C7"],
        }),
        "test" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.features.test.description".to_owned(),
            kind: "enum",
            value_type: Some("feature"),
            default: Some("off"),
            invariants: vec![],
        }),
        "stable" | "~beta" | "~prerelease" | "**" | "-*" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: format!("config.accept_keywords.{token}.description"),
            kind: "enum",
            value_type: Some("keyword"),
            default: None,
            invariants: vec!["C5"],
        }),
        "priority" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.repos_conf.priority.description".to_owned(),
            kind: "variable",
            value_type: Some("int"),
            default: Some("0"),
            invariants: vec!["higher_wins"],
        }),
        "sync-hooks-only-on-change" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "config.repos_conf.sync_hooks_only_on_change.description".to_owned(),
            kind: "variable",
            value_type: Some("yes_no"),
            default: Some("no"),
            invariants: vec!["advanced_attribute"],
        }),
        "ctx:log" => Some(EditorHoverInfo {
            title: "ctx:log(msg)".to_owned(),
            description_i18n: "hook.ctx.log.description".to_owned(),
            kind: "api",
            value_type: Some("method"),
            default: None,
            invariants: vec![],
        }),
        "ctx:abort" => Some(EditorHoverInfo {
            title: "ctx:abort(reason)".to_owned(),
            description_i18n: "hook.ctx.abort.description".to_owned(),
            kind: "api",
            value_type: Some("method"),
            default: None,
            invariants: vec!["forbidden_in_pkg_nofetch", "unbypassable_by_pcall"],
        }),
        "ctx.work_dir" => Some(EditorHoverInfo {
            title: "ctx.work_dir".to_owned(),
            description_i18n: "hook.ctx.work_dir.description".to_owned(),
            kind: "api",
            value_type: Some("object"),
            default: None,
            invariants: vec!["writable_only_in_src_prepare"],
        }),
        "ctx.host" | "ctx.host.http_get" => Some(EditorHoverInfo {
            title: token.to_owned(),
            description_i18n: "hook.ctx.host_http_get.description".to_owned(),
            kind: "api",
            value_type: Some("function"),
            default: None,
            invariants: vec!["src_unpack_only", "requires_allow_free_network"],
        }),
        "eapply_user" => Some(EditorHoverInfo {
            title: "eapply_user()".to_owned(),
            description_i18n: "hook.api.eapply_user.description".to_owned(),
            kind: "api",
            value_type: Some("function"),
            default: None,
            invariants: vec!["src_prepare_only"],
        }),
        "getter_builtin" => Some(EditorHoverInfo {
            title: "getter_builtin".to_owned(),
            description_i18n: "hook.api.getter_builtin.description".to_owned(),
            kind: "api",
            value_type: Some("readonly_table"),
            default: None,
            invariants: vec!["readonly"],
        }),
        other => {
            // Check exposed hook phases and pre_/post_ slots.
            let stripped = other
                .strip_prefix("pre_")
                .or_else(|| other.strip_prefix("post_"))
                .unwrap_or(other);
            if let Some(phase) = HookPhase::from_func_name(stripped) {
                let mut invariants = vec!["U1"];
                if !phase.may_abort() {
                    invariants.push("may_abort:false");
                }
                if phase.is_sync() {
                    invariants.push("requires_sync_permission");
                }
                if phase == HookPhase::PkgPostinst {
                    invariants.push("H7");
                }
                return Some(EditorHoverInfo {
                    title: other.to_owned(),
                    description_i18n: format!("hook.{}.description", phase.as_func_name()),
                    kind: "hook",
                    value_type: Some("function"),
                    default: None,
                    invariants,
                });
            }
            None
        }
    }
}

fn load_editor_source(
    data_dir: &Path,
    rel: &str,
    bytes_override: Option<&str>,
) -> Result<String, ConfigUiRpcError> {
    if let Some(buf) = bytes_override {
        return Ok(buf.to_owned());
    }
    let full = resolve_safe_path(data_dir, rel)?;
    let (bytes_opt, _) = read_existing_bytes_and_hash(&full, rel)?;
    match bytes_opt {
        Some(bytes) => String::from_utf8(bytes).map_err(|_| ConfigUiRpcError::InvalidUtf8 {
            path: rel.to_owned(),
        }),
        None => Ok(String::new()),
    }
}

fn line_prefix_before_cursor(source: &str, line: usize, column: usize) -> String {
    let Some(raw_line) = source.lines().nth(line.saturating_sub(1)) else {
        return String::new();
    };
    let take_chars = column.saturating_sub(1);
    raw_line.chars().take(take_chars).collect()
}

fn detect_lua_assignment_var(prefix: &str) -> Option<String> {
    let (lhs, _rhs) = prefix.split_once('=')?;
    let name = lhs.trim();
    if KNOWN_VARIABLES.contains(&name) {
        Some(name.to_owned())
    } else {
        None
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '~' | '*')
}

fn token_at_cursor(line: &str, column: usize) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let mut idx = column.saturating_sub(1).min(chars.len().saturating_sub(1));
    if !is_token_char(chars[idx]) {
        if idx > 0 && is_token_char(chars[idx - 1]) {
            idx -= 1;
        } else {
            return None;
        }
    }
    let mut start = idx;
    while start > 0 && is_token_char(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && is_token_char(chars[end]) {
        end += 1;
    }
    let tok: String = chars[start..end].iter().collect();
    let trimmed = tok.trim_end_matches('.');
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn discover_set_names(data_dir: &Path) -> Vec<String> {
    let Ok(dir) = resolve_safe_path(data_dir, "etc/portage/sets") else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = BTreeSet::new();
    for entry in rd.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if !name.starts_with('.') {
                names.insert(name.to_owned());
            }
        }
    }
    names.into_iter().collect()
}

fn discover_repository_packages(data_dir: &Path, limit: usize) -> Vec<String> {
    let repo_root = data_dir.join(REPOSITORY_ROOT_DIR);
    let Ok(repos) = fs::read_dir(repo_root) else {
        return Vec::new();
    };
    let mut pkgs = BTreeSet::new();
    for repo in repos.flatten() {
        let Ok(meta) = fs::symlink_metadata(repo.path()) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        if let Ok(layout) = RepositoryPackageDirectoryLayout::load(repo.path()) {
            for pkg in layout.packages {
                pkgs.insert(pkg.id.to_string());
                if pkgs.len() >= limit {
                    return pkgs.into_iter().collect();
                }
            }
        }
    }
    pkgs.into_iter().collect()
}

fn require_pos(params: &Value) -> Result<(usize, usize), ConfigUiRpcError> {
    let line = params
        .get("line")
        .and_then(Value::as_u64)
        .filter(|&n| n >= 1)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| {
            ConfigUiRpcError::InvalidParams("'line' must be a positive 1-based integer".to_owned())
        })?;
    let column = params
        .get("column")
        .and_then(Value::as_u64)
        .filter(|&n| n >= 1)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| {
            ConfigUiRpcError::InvalidParams(
                "'column' must be a positive 1-based integer".to_owned(),
            )
        })?;
    Ok((line, column))
}

fn optional_string_param(params: &Value, key: &str) -> Result<Option<String>, ConfigUiRpcError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ConfigUiRpcError::InvalidParams(format!(
            "'{key}' must be a string or null"
        ))),
    }
}

pub(crate) fn dispatch_editor_rpc(
    data_dir: &Path,
    method: &str,
    params: &Value,
) -> Option<Result<Value, ConfigUiRpcError>> {
    match method {
        "editor.diagnostics" => Some((|| {
            let path = require_string_param(params, "path")?;
            let bytes = require_string_param(params, "bytes")?;
            let resp = editor_diagnostics(data_dir, &path, &bytes)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path,
                message: e.to_string(),
            })
        })()),
        "editor.complete" => Some((|| {
            let path = require_string_param(params, "path")?;
            let (line, column) = require_pos(params)?;
            let bytes = optional_string_param(params, "bytes")?;
            let resp = editor_complete(data_dir, &path, line, column, bytes.as_deref())?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path,
                message: e.to_string(),
            })
        })()),
        "editor.hover" => Some((|| {
            let path = require_string_param(params, "path")?;
            let (line, column) = require_pos(params)?;
            let bytes = optional_string_param(params, "bytes")?;
            let resp = editor_hover(data_dir, &path, line, column, bytes.as_deref())?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path,
                message: e.to_string(),
            })
        })()),
        _ => None,
    }
}
