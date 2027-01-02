//! Configuration UI JSON-RPC handlers implementing Slice 2 of
//! `docs/design/config-ui.md`.
//!
//! Exposes:
//! - `config.schema`: versioned schema describing all `config.md` variables,
//!   Portage text-state files, `world`/`world_sets`/`sets/`, and `hooks.md`
//!   exposed/candidate phases using stable i18n keys.
//! - `config.classify`: whole-file `simple` vs `advanced` classification (with
//!   `paths: null` discovery, `make.conf/` directory mode aggregation, and
//!   `package.env` -> `env/*.lua` resolution).
//! - `file.read` / `file.write`: strictly contained editor reads and Save
//!   writes enforcing `base_hash` optimistic locking, U8 formatting, semantic
//!   validation, symlink rejection, read-only `make.globals.lua`, and atomic
//!   same-directory temp-file replacement.
//! - `config.set`: lossless structured edits for simple `make.conf.lua` or
//!   `package.env` target files, refusing `advanced` files with
//!   `config.advanced` and preserving comments and untouched **U7** values
//!   (such as `MAKEOPTS = "-j32"`).

use crate::config::{
    DEFAULT_ACCEPT_KEYWORDS, DEFAULT_ACCEPT_LICENSE, DEFAULT_DISTDIR_REL_PATH, DEFAULT_FEATURES,
    DEFAULT_LOGDIR_REL_PATH, DEFAULT_MAKEOPTS, DEFAULT_TMPDIR_REL_PATH, ENV_DIR_REL_PATH,
    KNOWN_FEATURES, KNOWN_VARIABLES, MAKE_CONF_DIR_REL_PATH, MAKE_CONF_FILE_REL_PATH,
    MAKE_GLOBALS_REL_PATH, PACKAGE_ENV_REL_PATH, USE_ORDER,
};
use crate::config_format::{
    classify_directory_mode, classify_file, classify_lua_config, is_dot_prefixed_filename,
    sha256_hex, validate_and_format_for_save, ClassificationReason, ConfigDiagnostic,
    ConfigFileKind, ConfigMode, REPOS_CONF_TEMPLATE_ATTRIBUTES, STRING_ONLY_VARIABLES,
    STRING_OR_ARRAY_VARIABLES,
};
use crate::config_rpc::CONFIG_ERROR_RPC_CODE;
use crate::hooks::HookPhase;
use crate::permissions::{HOOK_POSTSYNC_PERMISSION, HOOK_REPO_POSTSYNC_PERMISSION};
use full_moon::ast::{Ast, Stmt, Var};
use full_moon::node::Node;
use getter_storage::text_state::{
    is_ignored_portage_member, validate_env_name, Atom, PackageEnvDocument,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Current schema document version returned by `config.schema`.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// JSON-RPC numeric error codes for config-ui structured errors.
pub const CONFIG_CONFLICT_RPC_CODE: i64 = -32002;
pub const CONFIG_ADVANCED_RPC_CODE: i64 = -32003;
pub const CONFIG_READONLY_RPC_CODE: i64 = -32004;
const INVALID_PARAMS_RPC_CODE: i64 = -32602;

/// Canonical string error codes included in `error.data.code`.
pub const CODE_INVALID: &str = "config.invalid";
pub const CODE_CONFLICT: &str = "config.conflict";
pub const CODE_ADVANCED: &str = "config.advanced";
pub const CODE_READONLY_FILE: &str = "config.readonly_file";
pub const CODE_INVALID_PATH: &str = "config.invalid_path";
pub const CODE_SYMLINK_REJECTED: &str = "config.symlink_rejected";
pub const CODE_UNSUPPORTED_PATH: &str = "config.unsupported_path";
pub const CODE_INVALID_PARAMS: &str = "config.invalid_params";
pub const CODE_MISSING_PACKAGE_ENV: &str = "config.missing_package_env";
pub const CODE_INVALID_UTF8: &str = "config.invalid_utf8";
pub const CODE_IO_ERROR: &str = "config.io_error";

/// Candidate hook phase names documented in `docs/design/hooks.md` that are
/// intentionally not exposed by the current getter runtime.
const CANDIDATE_HOOK_PHASES: &[&str] = &[
    "src_configure",
    "src_compile",
    "src_test",
    "pkg_prerm",
    "pkg_postrm",
    "pkg_config",
    "pkg_info",
    "pkg_autogen",
];

/// Allowed Portage `repos.conf` attribute from `hooks.md` that stays outside
/// the 7-attribute `config-ui.md` simple template.
pub(crate) const ADVANCED_REPOS_CONF_ATTRIBUTES: &[&str] = &["sync-hooks-only-on-change"];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Structured error returned by `config.classify`, `config.set`, `file.read`,
/// and `file.write`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigUiRpcError {
    InvalidParams(String),
    InvalidPath {
        path: String,
        message: String,
    },
    SymlinkRejected {
        path: String,
        message: String,
    },
    UnsupportedPath {
        path: String,
        message: String,
    },
    ReadonlyFile {
        path: String,
    },
    Conflict {
        path: String,
        expected_base_hash: String,
        actual_base_hash: String,
    },
    Advanced {
        path: String,
        reasons: Vec<ClassificationReason>,
    },
    Invalid {
        path: String,
        diagnostics: Vec<ConfigDiagnostic>,
    },
    MissingPackageEnv {
        atom: String,
    },
    InvalidUtf8 {
        path: String,
    },
    Io {
        path: String,
        message: String,
    },
}

impl ConfigUiRpcError {
    pub fn rpc_code(&self) -> i64 {
        match self {
            Self::InvalidParams(_)
            | Self::InvalidPath { .. }
            | Self::SymlinkRejected { .. }
            | Self::UnsupportedPath { .. } => INVALID_PARAMS_RPC_CODE,
            Self::ReadonlyFile { .. } => CONFIG_READONLY_RPC_CODE,
            Self::Conflict { .. } => CONFIG_CONFLICT_RPC_CODE,
            Self::Advanced { .. } => CONFIG_ADVANCED_RPC_CODE,
            Self::Invalid { .. }
            | Self::MissingPackageEnv { .. }
            | Self::InvalidUtf8 { .. }
            | Self::Io { .. } => CONFIG_ERROR_RPC_CODE,
        }
    }

    pub fn string_code(&self) -> &'static str {
        match self {
            Self::InvalidParams(_) => CODE_INVALID_PARAMS,
            Self::InvalidPath { .. } => CODE_INVALID_PATH,
            Self::SymlinkRejected { .. } => CODE_SYMLINK_REJECTED,
            Self::UnsupportedPath { .. } => CODE_UNSUPPORTED_PATH,
            Self::ReadonlyFile { .. } => CODE_READONLY_FILE,
            Self::Conflict { .. } => CODE_CONFLICT,
            Self::Advanced { .. } => CODE_ADVANCED,
            Self::Invalid { .. } => CODE_INVALID,
            Self::MissingPackageEnv { .. } => CODE_MISSING_PACKAGE_ENV,
            Self::InvalidUtf8 { .. } => CODE_INVALID_UTF8,
            Self::Io { .. } => CODE_IO_ERROR,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::InvalidParams(msg) => format!("{CODE_INVALID_PARAMS}: {msg}"),
            Self::InvalidPath { path, message } => {
                format!("{CODE_INVALID_PATH}: '{path}': {message}")
            }
            Self::SymlinkRejected { path, message } => {
                format!("{CODE_SYMLINK_REJECTED}: '{path}': {message}")
            }
            Self::UnsupportedPath { path, message } => {
                format!("{CODE_UNSUPPORTED_PATH}: '{path}': {message}")
            }
            Self::ReadonlyFile { path } => {
                format!("{CODE_READONLY_FILE}: '{path}' is read-only")
            }
            Self::Conflict {
                path,
                expected_base_hash,
                actual_base_hash,
            } => format!(
                "{CODE_CONFLICT}: '{path}' changed on disk (expected {expected_base_hash}, actual {actual_base_hash})"
            ),
            Self::Advanced { path, .. } => {
                format!("{CODE_ADVANCED}: '{path}' does not match the simple template")
            }
            Self::Invalid { path, .. } => {
                format!("{CODE_INVALID}: validation failed for '{path}'")
            }
            Self::MissingPackageEnv { atom } => {
                format!("{CODE_MISSING_PACKAGE_ENV}: no package.env entry matches '{atom}'")
            }
            Self::InvalidUtf8 { path } => {
                format!("{CODE_INVALID_UTF8}: '{path}' is not valid UTF-8")
            }
            Self::Io { path, message } => {
                format!("{CODE_IO_ERROR}: '{path}': {message}")
            }
        }
    }

    pub fn error_data(&self) -> Value {
        match self {
            Self::InvalidParams(message) => json!({
                "code": CODE_INVALID_PARAMS,
                "message": message,
            }),
            Self::InvalidPath { path, message } => json!({
                "code": CODE_INVALID_PATH,
                "path": path,
                "message": message,
            }),
            Self::SymlinkRejected { path, message } => json!({
                "code": CODE_SYMLINK_REJECTED,
                "path": path,
                "message": message,
            }),
            Self::UnsupportedPath { path, message } => json!({
                "code": CODE_UNSUPPORTED_PATH,
                "path": path,
                "message": message,
            }),
            Self::ReadonlyFile { path } => json!({
                "code": CODE_READONLY_FILE,
                "path": path,
            }),
            Self::Conflict {
                path,
                expected_base_hash,
                actual_base_hash,
            } => json!({
                "code": CODE_CONFLICT,
                "path": path,
                "expected_base_hash": expected_base_hash,
                "actual_base_hash": actual_base_hash,
            }),
            Self::Advanced { path, reasons } => json!({
                "code": CODE_ADVANCED,
                "path": path,
                "reasons": reasons,
            }),
            Self::Invalid { path, diagnostics } => json!({
                "code": CODE_INVALID,
                "path": path,
                "diagnostics": diagnostics,
            }),
            Self::MissingPackageEnv { atom } => json!({
                "code": CODE_MISSING_PACKAGE_ENV,
                "atom": atom,
                "message_i18n": CODE_MISSING_PACKAGE_ENV,
            }),
            Self::InvalidUtf8 { path } => json!({
                "code": CODE_INVALID_UTF8,
                "path": path,
            }),
            Self::Io { path, message } => json!({
                "code": CODE_IO_ERROR,
                "path": path,
                "message": message,
            }),
        }
    }
}

/// One classified entry returned by `config.classify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedFileEntry {
    pub path: String,
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub exists: bool,
    pub readonly: bool,
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_directory: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<ClassificationReason>,
}

/// Aggregated directory mode summary (e.g. `etc/portage/make.conf/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedDirectorySummary {
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub members: Vec<String>,
}

/// Result payload of `config.classify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigClassifyResponse {
    pub files: Vec<ClassifiedFileEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub directories: BTreeMap<String, ClassifiedDirectorySummary>,
}

/// Result payload of `file.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadResponse {
    pub path: String,
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub bytes: String,
    pub base_hash: String,
    pub exists: bool,
    pub readonly: bool,
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<ClassificationReason>,
}

/// Result payload of `file.write`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteResponse {
    pub path: String,
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub bytes: String,
    pub base_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ConfigDiagnostic>,
}

/// Result payload of `config.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSetResponse {
    pub path: String,
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub name: String,
    pub atom: Option<String>,
    pub bytes: String,
    pub base_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ConfigDiagnostic>,
}

/// Builds the versioned `config.schema` JSON document using stable i18n keys.
pub fn build_config_schema() -> Value {
    let variables = json!([
        {
            "name": "ACCEPT_KEYWORDS",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "incremental_list",
            "item": {
                "type": "enum",
                "values": ["stable", "~beta", "~prerelease", "**"],
            },
            "clear": "-*",
            "remove_prefix": "-",
            "default": [DEFAULT_ACCEPT_KEYWORDS],
            "widget": "chips",
            "description_i18n": "config.accept_keywords.description",
        },
        {
            "name": "ACCEPT_LICENSE",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "incremental_list",
            "item": { "type": "string" },
            "clear": "-*",
            "remove_prefix": "-",
            "default": [DEFAULT_ACCEPT_LICENSE],
            "widget": "chips",
            "description_i18n": "config.accept_license.description",
        },
        {
            "name": "FEATURES",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "incremental_list",
            "item": {
                "type": "enum",
                "values": KNOWN_FEATURES,
            },
            "clear": "-*",
            "remove_prefix": "-",
            "default": [DEFAULT_FEATURES],
            "locked_on": ["userpriv"],
            "warn_unknown_flag": "unknown-features-warn",
            "immutable_invariants": ["manifest_verification", "userpriv"],
            "widget": "chips",
            "description_i18n": "config.features.description",
            "note_i18n": "config.features.userpriv_locked",
        },
        {
            "name": "USE",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "incremental_list",
            "item": { "type": "string" },
            "clear": "-*",
            "remove_prefix": "-",
            "default": [],
            "widget": "chips",
            "description_i18n": "config.use.description",
        },
        {
            "name": "DISTDIR",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": DEFAULT_DISTDIR_REL_PATH,
            "description_i18n": "config.distdir.description",
        },
        {
            "name": "PORTAGE_TMPDIR",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": DEFAULT_TMPDIR_REL_PATH,
            "description_i18n": "config.portage_tmpdir.description",
        },
        {
            "name": "PORTAGE_LOGDIR",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": DEFAULT_LOGDIR_REL_PATH,
            "description_i18n": "config.portage_logdir.description",
        },
        {
            "name": "GENTOO_MIRRORS",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string_list",
            "default": [],
            "widget": "chips",
            "description_i18n": "config.gentoo_mirrors.description",
        },
        {
            "name": "MAKEOPTS",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "pattern": "^-j[0-9]+$",
            "widget": "slider",
            "range": { "min": 1, "max": 16, "maps": "-j{n}" },
            "preserve_out_of_range": true,
            "default": DEFAULT_MAKEOPTS,
            "description_i18n": "config.makeopts.description",
            "note_i18n": "config.makeopts.no_truncate",
        },
        {
            "name": "EMERGE_DEFAULT_OPTS",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": "",
            "description_i18n": "config.emerge_default_opts.description",
        },
        {
            "name": "FETCHCOMMAND",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": Value::Null,
            "never_executed": true,
            "description_i18n": "config.fetchcommand.description",
        },
        {
            "name": "RESUMECOMMAND",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": Value::Null,
            "never_executed": true,
            "description_i18n": "config.resumecommand.description",
        },
        {
            "name": "http_proxy",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": "",
            "env_wins": true,
            "description_i18n": "config.http_proxy.description",
        },
        {
            "name": "https_proxy",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": "",
            "env_wins": true,
            "description_i18n": "config.https_proxy.description",
        },
        {
            "name": "DOWNLOAD_RESUME",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": "true",
            "description_i18n": "config.download_resume.description",
        },
        {
            "name": "DOWNLOAD_AUTO_RETRY_MAX_ATTEMPTS",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": "3",
            "description_i18n": "config.download_auto_retry_max_attempts.description",
        },
        {
            "name": "DOWNLOAD_RETRY_BACKOFF_MS",
            "layer": ["profile", "globals", "make.conf", "package.env", "env"],
            "type": "string",
            "default": "500",
            "description_i18n": "config.download_retry_backoff_ms.description",
        },
        {
            "name": "TLS_CERT_PRIORITY",
            "layer": ["profile", "globals", "make.conf", "env"],
            "type": "string",
            "default": "system",
            "description_i18n": "config.tls_cert_priority.description",
        },
        {
            "name": "TLS_EXTRA_CA_CERTS",
            "layer": ["profile", "globals", "make.conf", "env"],
            "type": "string_or_string_array",
            "default": "",
            "description_i18n": "config.tls_extra_ca_certs.description",
        },
    ]);

    let readonly_variables = json!([
        {
            "name": "USE_ORDER",
            "type": "string",
            "value": USE_ORDER,
            "readonly": true,
            "description_i18n": "config.use_order.description",
        }
    ]);

    let files = json!([
        {
            "id": "repos.conf",
            "path": "etc/portage/repos.conf",
            "entry": "section",
            "widget": "reorder",
            "template_attributes": REPOS_CONF_TEMPLATE_ATTRIBUTES,
            "advanced_attributes": ADVANCED_REPOS_CONF_ATTRIBUTES,
            "description_i18n": "config.repos_conf.description",
            "note_i18n": "config.repos_conf.advanced_attributes_note",
        },
        {
            "id": "package.mask",
            "path": "etc/portage/package.mask",
            "entry": "atom",
            "description_i18n": "config.package_mask.description",
        },
        {
            "id": "package.unmask",
            "path": "etc/portage/package.unmask",
            "entry": "atom",
            "description_i18n": "config.package_unmask.description",
        },
        {
            "id": "package.accept_keywords",
            "path": "etc/portage/package.accept_keywords",
            "entry": "atom",
            "description_i18n": "config.package_accept_keywords.description",
        },
        {
            "id": "package.use",
            "path": "etc/portage/package.use",
            "entry": "atom",
            "description_i18n": "config.package_use.description",
        },
        {
            "id": "package.license",
            "path": "etc/portage/package.license",
            "entry": "atom",
            "description_i18n": "config.package_license.description",
        },
        {
            "id": "package.env",
            "path": PACKAGE_ENV_REL_PATH,
            "entry": "atom",
            "description_i18n": "config.package_env.description",
        },
        {
            "id": "mirrors",
            "path": "etc/portage/mirrors",
            "entry": "mirror",
            "description_i18n": "config.mirrors.description",
        },
        {
            "id": "permissions",
            "path": "etc/permissions",
            "entry": "permission",
            "description_i18n": "config.permissions.description",
        },
        {
            "id": "world",
            "path": "var/lib/portage/world",
            "entry": "atom",
            "annotations": ["tags", "notes", "pin-version"],
            "tag_pattern": "^[A-Za-z0-9-]+$",
            "known_tags": ["favorite"],
            "description_i18n": "config.world.description",
        },
        {
            "id": "world_sets",
            "path": "var/lib/portage/world_sets",
            "entry": "set",
            "description_i18n": "config.world_sets.description",
        },
        {
            "id": "sets",
            "path": "etc/portage/sets",
            "entry": "atom",
            "is_directory": true,
            "description_i18n": "config.sets.description",
        },
    ]);

    let mut hooks = Vec::new();
    for phase in HookPhase::ALL {
        let name = phase.as_func_name();
        if phase.is_sync() {
            let permission = match phase {
                HookPhase::Postsync => HOOK_POSTSYNC_PERMISSION,
                HookPhase::RepoPostsync => HOOK_REPO_POSTSYNC_PERMISSION,
                _ => unreachable!(),
            };
            hooks.push(json!({
                "phase_func": name,
                "entry_func": name,
                "pre": Value::Null,
                "post": Value::Null,
                "may_abort": true,
                "permission": permission,
                "status": "exposed",
                "description_i18n": format!("hook.{name}.description"),
            }));
        } else {
            hooks.push(json!({
                "phase_func": name,
                "pre": format!("pre_{name}"),
                "post": format!("post_{name}"),
                "may_abort": phase.may_abort(),
                "status": "exposed",
                "description_i18n": format!("hook.{name}.description"),
            }));
        }
    }
    for name in CANDIDATE_HOOK_PHASES {
        hooks.push(json!({
            "phase_func": name,
            "pre": format!("pre_{name}"),
            "post": format!("post_{name}"),
            "status": "candidate",
            "description_i18n": format!("hook.{name}.description"),
        }));
    }

    let annotations = json!({
        "tags": {
            "type": "string_list",
            "pattern": "^[A-Za-z0-9-]+$",
            "known_values": ["favorite"],
            "description_i18n": "config.tags.description",
        },
        "notes": {
            "type": "text",
            "max_length": Value::Null,
            "description_i18n": "config.notes.description",
        },
    });

    json!({
        "version": CONFIG_SCHEMA_VERSION,
        "variables": variables,
        "readonly_variables": readonly_variables,
        "files": files,
        "hooks": hooks,
        "annotations": annotations,
    })
}

/// Classifies explicit relative paths or discovers all config/hook/text-state
/// files under `data_dir` when `paths` is `None`.
pub fn config_classify(
    data_dir: &Path,
    paths: Option<&[String]>,
) -> Result<ConfigClassifyResponse, ConfigUiRpcError> {
    let env_lookup = load_referenced_env_names(data_dir);
    let mut files = Vec::new();
    let mut directories = BTreeMap::new();

    match paths {
        Some(requested) => {
            for raw in requested {
                let rel = validate_relative_path(raw, true)?;
                let full_path = resolve_safe_path(data_dir, &rel)?;
                if rel == MAKE_CONF_DIR_REL_PATH && is_existing_dir(&full_path)? {
                    let (dir_entry, summary) =
                        classify_make_conf_directory(data_dir, &full_path, &env_lookup)?;
                    directories.insert(MAKE_CONF_DIR_REL_PATH.to_owned(), summary);
                    files.push(dir_entry);
                    continue;
                }
                let entry = classify_single_path(&full_path, &rel, &env_lookup)?;
                files.push(entry);
            }
        }
        None => {
            let discovered = discover_config_files(data_dir)?;
            for item in discovered {
                match item {
                    DiscoveredItem::File(rel) => {
                        let full_path = resolve_safe_path(data_dir, &rel)?;
                        if rel.starts_with("etc/portage/env/") && !rel.ends_with(".lua") {
                            continue;
                        }
                        if resolve_file_kind(&rel, &env_lookup).is_err() {
                            continue;
                        }
                        files.push(classify_single_path(&full_path, &rel, &env_lookup)?);
                    }
                    DiscoveredItem::Symlink(rel) => {
                        let kind = resolve_file_kind(&rel, &env_lookup)
                            .map(|(k, _)| k)
                            .unwrap_or(ConfigFileKind::MakeConf);
                        files.push(ClassifiedFileEntry {
                            path: rel.clone(),
                            kind,
                            mode: ConfigMode::Advanced,
                            exists: true,
                            readonly: !kind.is_user_editable(),
                            hidden: is_dot_prefixed_filename(Path::new(&rel)),
                            is_directory: false,
                            members: Vec::new(),
                            reasons: vec![make_reason(
                                1,
                                1,
                                CODE_SYMLINK_REJECTED,
                                BTreeMap::new(),
                            )],
                        });
                    }
                }
            }

            let make_conf_dir = data_dir.join(MAKE_CONF_DIR_REL_PATH);
            if let Ok(safe_dir) = resolve_safe_path(data_dir, MAKE_CONF_DIR_REL_PATH) {
                if is_existing_dir(&safe_dir)? {
                    let (_entry, summary) =
                        classify_make_conf_directory(data_dir, &make_conf_dir, &env_lookup)?;
                    directories.insert(MAKE_CONF_DIR_REL_PATH.to_owned(), summary);
                }
            }
        }
    }

    Ok(ConfigClassifyResponse { files, directories })
}

/// Reads a single allowed config, hook, patch, or text-state file for editing.
pub fn file_read(data_dir: &Path, raw_path: &str) -> Result<FileReadResponse, ConfigUiRpcError> {
    let rel = validate_relative_path(raw_path, true)?;
    let full_path = resolve_safe_path(data_dir, &rel)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let (kind, mut extra_reasons) = resolve_file_kind(&rel, &env_lookup)?;
    let hidden = is_dot_prefixed_filename(Path::new(&rel));
    let readonly = !kind.is_user_editable();

    match fs::symlink_metadata(&full_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut mode = default_mode_for_kind(kind);
            if !extra_reasons.is_empty() {
                mode = ConfigMode::Advanced;
            }
            return Ok(FileReadResponse {
                path: rel,
                kind,
                mode,
                bytes: String::new(),
                base_hash: sha256_hex(b""),
                exists: false,
                readonly,
                hidden,
                reasons: extra_reasons,
            });
        }
        Err(err) => {
            return Err(ConfigUiRpcError::Io {
                path: rel,
                message: err.to_string(),
            });
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ConfigUiRpcError::SymlinkRejected {
                    path: rel,
                    message: "target path is a symlink".to_owned(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(ConfigUiRpcError::InvalidPath {
                    path: rel,
                    message: "target path is not a regular file".to_owned(),
                });
            }
        }
    }

    let raw_bytes = fs::read(&full_path).map_err(|err| ConfigUiRpcError::Io {
        path: rel.clone(),
        message: err.to_string(),
    })?;
    let base_hash = sha256_hex(&raw_bytes);
    let text = String::from_utf8(raw_bytes)
        .map_err(|_| ConfigUiRpcError::InvalidUtf8 { path: rel.clone() })?;
    let classification = classify_file(kind, Path::new(&rel), &text);
    extra_reasons.extend(classification.reasons);
    let mode = if extra_reasons.is_empty() && classification.mode == ConfigMode::Simple {
        ConfigMode::Simple
    } else {
        ConfigMode::Advanced
    };

    Ok(FileReadResponse {
        path: rel,
        kind,
        mode,
        bytes: text,
        base_hash,
        exists: true,
        readonly,
        hidden,
        reasons: extra_reasons,
    })
}

/// The native-extension download consent store is managed only by
/// `ext.consent.*`; generic file writes must never modify it.
fn is_ext_consent_path(rel: &str) -> bool {
    let normalized = rel.trim_start_matches('/').replace('\\', "/");
    normalized.eq_ignore_ascii_case("etc/ext-download-consent")
        || normalized.eq_ignore_ascii_case("etc/.ext-download-consent.lock")
}

/// Formats, validates, and atomically writes a user-editable file if `base_hash`
/// matches the current disk bytes.
fn permission_tokens(source: &str) -> std::collections::BTreeSet<String> {
    let mut ids = std::collections::BTreeSet::new();
    for raw_line in source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let token = trimmed.split('#').next().unwrap_or(trimmed).trim();
        if !token.is_empty() {
            ids.insert(token.to_owned());
        }
    }
    ids
}

pub(crate) fn reject_new_local_only_grants(existing: &str, proposed: &str) -> Result<(), String> {
    let before = permission_tokens(existing);
    for id in permission_tokens(proposed) {
        if crate::permissions::is_local_only_exec_permission(&id) && !before.contains(&id) {
            return Err(id);
        }
    }
    Ok(())
}

pub(crate) fn reject_new_command_grants(existing: &str, proposed: &str) -> Result<(), String> {
    let before = permission_tokens(existing);
    for id in permission_tokens(proposed) {
        if crate::permissions::is_command_permission(&id) && !before.contains(&id) {
            return Err(id);
        }
    }
    Ok(())
}

pub fn file_write(
    data_dir: &Path,
    raw_path: &str,
    bytes: &str,
    expected_base_hash: &str,
) -> Result<FileWriteResponse, ConfigUiRpcError> {
    let rel = validate_relative_path(raw_path, true)?;
    if rel == MAKE_GLOBALS_REL_PATH {
        return Err(ConfigUiRpcError::ReadonlyFile { path: rel });
    }
    if is_ext_consent_path(&rel) {
        return Err(ConfigUiRpcError::ReadonlyFile { path: rel });
    }
    let rel = validate_relative_path(&rel, false)?;
    let full_path = resolve_safe_path(data_dir, &rel)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let (kind, _) = resolve_file_kind(&rel, &env_lookup)?;
    if !kind.is_user_editable() {
        return Err(ConfigUiRpcError::ReadonlyFile { path: rel });
    }

    let (_existing_bytes, actual_base_hash) = read_existing_bytes_and_hash(&full_path, &rel)?;
    if actual_base_hash != expected_base_hash {
        return Err(ConfigUiRpcError::Conflict {
            path: rel,
            expected_base_hash: expected_base_hash.to_owned(),
            actual_base_hash,
        });
    }

    let existing_permissions = if rel == "etc/permissions" {
        fs::read_to_string(&full_path).unwrap_or_default()
    } else {
        String::new()
    };

    let out = validate_and_format_for_save(kind, Path::new(&rel), bytes).map_err(|err| {
        ConfigUiRpcError::Invalid {
            path: rel.clone(),
            diagnostics: err.diagnostics,
        }
    })?;

    if rel == "etc/permissions" {
        reject_new_local_only_grants(&existing_permissions, &out.formatted).map_err(|id| {
            ConfigUiRpcError::InvalidParams(format!(
                "execution permission '{id}' cannot be added via file.write; grant it explicitly via local permissions.grant or CLI"
            ))
        })?;
    }

    if rel == "etc/permissions" {
        reject_new_command_grants(&existing_permissions, &out.formatted).map_err(|id| {
            ConfigUiRpcError::InvalidParams(format!(
                "command permission '{id}' can only be granted locally with `getter permissions grant`"
            ))
        })?;
    }

    atomic_write_safe(data_dir, &rel, &out.formatted)?;

    Ok(FileWriteResponse {
        path: rel,
        kind: out.kind,
        mode: out.mode,
        bytes: out.formatted,
        base_hash: out.base_hash,
        diagnostics: out.diagnostics,
    })
}

/// Edits a single variable in a simple `make.conf.lua` (default) or
/// `package.env` target file losslessly, refusing `advanced` files with
/// `config.advanced` and preserving comments and untouched **U7** values.
pub fn config_set(
    data_dir: &Path,
    name: &str,
    atom: Option<&str>,
    value: &Value,
    expected_base_hash: &str,
) -> Result<ConfigSetResponse, ConfigUiRpcError> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err(ConfigUiRpcError::InvalidParams(
            "'name' must be non-empty".to_owned(),
        ));
    }

    let (rel, kind) = resolve_config_set_target(data_dir, atom)?;
    let full_path = resolve_safe_path(data_dir, &rel)?;

    // Reject read-only and unknown variable names before mutating anything.
    validate_config_set_variable_and_value(&rel, trimmed_name, value)?;

    // Optimistic concurrency check comes before classification so stale clients
    // always reload on conflict.
    let (existing_opt, actual_base_hash) = read_existing_bytes_and_hash(&full_path, &rel)?;
    if actual_base_hash != expected_base_hash {
        return Err(ConfigUiRpcError::Conflict {
            path: rel,
            expected_base_hash: expected_base_hash.to_owned(),
            actual_base_hash,
        });
    }

    let existing_text = match existing_opt {
        Some(raw) => String::from_utf8(raw)
            .map_err(|_| ConfigUiRpcError::InvalidUtf8 { path: rel.clone() })?,
        None => String::new(),
    };

    if !existing_text.is_empty() {
        let classification = classify_lua_config(kind, &existing_text);
        if classification.mode == ConfigMode::Advanced {
            return Err(ConfigUiRpcError::Advanced {
                path: rel,
                reasons: classification.reasons,
            });
        }
    }

    let edited = apply_lossless_lua_assignment(&existing_text, trimmed_name, value)?;
    let out = validate_and_format_for_save(kind, Path::new(&rel), &edited).map_err(|err| {
        ConfigUiRpcError::Invalid {
            path: rel.clone(),
            diagnostics: err.diagnostics,
        }
    })?;

    atomic_write_safe(data_dir, &rel, &out.formatted)?;

    Ok(ConfigSetResponse {
        path: rel,
        kind: out.kind,
        mode: out.mode,
        name: trimmed_name.to_owned(),
        atom: atom.map(|s| s.trim().to_owned()),
        bytes: out.formatted,
        base_hash: out.base_hash,
        diagnostics: out.diagnostics,
    })
}

/// Dispatches `config.schema`, `config.classify`, `config.set`, `file.read`,
/// and `file.write` JSON-RPC requests.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(value) => value,
        Err(_) => return rpc_error(None, -32700, "parse error", None),
    };
    let id = value.get("id").cloned();
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let params = match value.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(Value::Object(_)) => value["params"].clone(),
        Some(_) => {
            return rpc_error(
                id,
                INVALID_PARAMS_RPC_CODE,
                "invalid params: expected object",
                Some(json!({ "code": CODE_INVALID_PARAMS })),
            );
        }
    };

    match method {
        "config.schema" => rpc_result(id, build_config_schema()),
        "config.classify" => match parse_classify_paths(&params)
            .and_then(|paths| config_classify(data_dir, paths.as_deref()))
        {
            Ok(resp) => serialize_rpc_result(id, resp),
            Err(err) => ui_rpc_error(id, err),
        },
        "file.read" => match require_string_param(&params, "path")
            .and_then(|path| file_read(data_dir, &path))
        {
            Ok(resp) => serialize_rpc_result(id, resp),
            Err(err) => ui_rpc_error(id, err),
        },
        "file.write" => match parse_file_write_params(&params)
            .and_then(|(path, bytes, base_hash)| file_write(data_dir, &path, &bytes, &base_hash))
        {
            Ok(resp) => serialize_rpc_result(id, resp),
            Err(err) => ui_rpc_error(id, err),
        },
        "config.set" => {
            match parse_config_set_params(&params).and_then(|(name, atom, val, base_hash)| {
                config_set(data_dir, &name, atom.as_deref(), &val, &base_hash)
            }) {
                Ok(resp) => serialize_rpc_result(id, resp),
                Err(err) => ui_rpc_error(id, err),
            }
        }
        _ => {
            if let Some(res) =
                crate::config_ui_entries::dispatch_entries_rpc(data_dir, method, &params)
                    .or_else(|| {
                        crate::config_ui_hooks_rpc::dispatch_hooks_rpc(data_dir, method, &params)
                    })
                    .or_else(|| {
                        crate::config_ui_editor::dispatch_editor_rpc(data_dir, method, &params)
                    })
            {
                match res {
                    Ok(val) => rpc_result(id, val),
                    Err(err) => ui_rpc_error(id, err),
                }
            } else {
                rpc_error(id, -32601, "method not found", None)
            }
        }
    }
}

/// Validates and normalizes a relative path against allowed config/text-state roots.
///
/// Rejects empty paths, NUL bytes, backslashes, leading/trailing slashes,
/// Windows drive prefixes, `.` / `..` segments, and paths outside allowed roots.
pub fn validate_relative_path(raw: &str, allow_globals: bool) -> Result<String, ConfigUiRpcError> {
    let err = |msg: &str| ConfigUiRpcError::InvalidPath {
        path: raw.to_owned(),
        message: msg.to_owned(),
    };

    if raw.is_empty() || raw.trim().is_empty() {
        return Err(err("path must be non-empty"));
    }
    if raw.contains('\0') {
        return Err(err("path must not contain NUL bytes"));
    }
    if raw.contains('\\') {
        return Err(err("path must not contain backslashes"));
    }
    if raw.starts_with('/') {
        return Err(err("path must be relative, not absolute"));
    }
    if raw.ends_with('/') {
        return Err(err("path must not end with '/'"));
    }
    if raw.as_bytes().get(1) == Some(&b':')
        && raw.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    {
        return Err(err("path must not contain a drive letter"));
    }

    let mut normalized_parts = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err(err("path must not contain empty segments"));
        }
        if segment == "." || segment == ".." {
            return Err(err("path must not contain '.' or '..' segments"));
        }
        normalized_parts.push(segment);
    }

    for comp in Path::new(raw).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(err("path contains disallowed component"));
        }
    }

    let normalized = normalized_parts.join("/");
    let allowed = normalized.starts_with("etc/portage/")
        || normalized == MAKE_CONF_DIR_REL_PATH
        || normalized == "etc/permissions"
        || normalized.starts_with("var/lib/portage/")
        || (allow_globals && normalized == MAKE_GLOBALS_REL_PATH);

    if !allowed {
        return Err(err("path is outside allowed configuration roots"));
    }

    Ok(normalized)
}

/// Checks every path component below `data_dir` with `symlink_metadata` so
/// neither intermediate directories nor the target file can escape via symlinks.
pub(crate) fn resolve_safe_path(
    data_dir: &Path,
    rel_path: &str,
) -> Result<PathBuf, ConfigUiRpcError> {
    let base = match fs::canonicalize(data_dir) {
        Ok(canon) => canon,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => data_dir.to_path_buf(),
        Err(err) => {
            return Err(ConfigUiRpcError::Io {
                path: rel_path.to_owned(),
                message: err.to_string(),
            });
        }
    };

    let mut current = base;
    for component in rel_path.split('/') {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ConfigUiRpcError::SymlinkRejected {
                        path: rel_path.to_owned(),
                        message: format!("component '{component}' is a symlink"),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components do not exist yet; keep building path.
            }
            Err(err) => {
                return Err(ConfigUiRpcError::Io {
                    path: rel_path.to_owned(),
                    message: err.to_string(),
                });
            }
        }
    }

    Ok(current)
}

fn ensure_parent_dirs_safe(data_dir: &Path, rel_path: &str) -> Result<PathBuf, ConfigUiRpcError> {
    let base = match fs::canonicalize(data_dir) {
        Ok(canon) => canon,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(data_dir).map_err(|io_err| ConfigUiRpcError::Io {
                path: rel_path.to_owned(),
                message: io_err.to_string(),
            })?;
            fs::canonicalize(data_dir).map_err(|io_err| ConfigUiRpcError::Io {
                path: rel_path.to_owned(),
                message: io_err.to_string(),
            })?
        }
        Err(err) => {
            return Err(ConfigUiRpcError::Io {
                path: rel_path.to_owned(),
                message: err.to_string(),
            });
        }
    };

    let parts: Vec<&str> = rel_path.split('/').collect();
    let (file_name, parent_parts) =
        parts
            .split_last()
            .ok_or_else(|| ConfigUiRpcError::InvalidPath {
                path: rel_path.to_owned(),
                message: "path must name a file".to_owned(),
            })?;

    let mut current = base;
    for component in parent_parts {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ConfigUiRpcError::SymlinkRejected {
                        path: rel_path.to_owned(),
                        message: format!("parent component '{component}' is a symlink"),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(ConfigUiRpcError::InvalidPath {
                        path: rel_path.to_owned(),
                        message: format!("parent component '{component}' is not a directory"),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|io_err| ConfigUiRpcError::Io {
                    path: rel_path.to_owned(),
                    message: io_err.to_string(),
                })?;
            }
            Err(err) => {
                return Err(ConfigUiRpcError::Io {
                    path: rel_path.to_owned(),
                    message: err.to_string(),
                });
            }
        }
    }

    current.push(file_name);
    if let Ok(meta) = fs::symlink_metadata(&current) {
        if meta.file_type().is_symlink() {
            return Err(ConfigUiRpcError::SymlinkRejected {
                path: rel_path.to_owned(),
                message: "target path is a symlink".to_owned(),
            });
        }
        if !meta.file_type().is_file() {
            return Err(ConfigUiRpcError::InvalidPath {
                path: rel_path.to_owned(),
                message: "target path is not a regular file".to_owned(),
            });
        }
    }

    Ok(current)
}

pub(crate) fn atomic_write_safe(
    data_dir: &Path,
    rel_path: &str,
    contents: &str,
) -> Result<(), ConfigUiRpcError> {
    let target = ensure_parent_dirs_safe(data_dir, rel_path)?;
    let parent = target
        .parent()
        .ok_or_else(|| ConfigUiRpcError::InvalidPath {
            path: rel_path.to_owned(),
            message: "target path has no parent directory".to_owned(),
        })?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let pid = std::process::id();

    let (tmp_path, mut file) = {
        let mut attempt = 0u32;
        loop {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".{file_name}.{pid}.{seq}.tmp");
            let candidate = parent.join(tmp_name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(f) => break (candidate, f),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => {
                    attempt += 1;
                }
                Err(err) => {
                    return Err(ConfigUiRpcError::Io {
                        path: rel_path.to_owned(),
                        message: err.to_string(),
                    });
                }
            }
        }
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigUiRpcError::Io {
            path: rel_path.to_owned(),
            message: err.to_string(),
        });
    }

    Ok(())
}

pub(crate) fn read_existing_bytes_and_hash(
    full_path: &Path,
    rel_path: &str,
) -> Result<(Option<Vec<u8>>, String), ConfigUiRpcError> {
    match fs::symlink_metadata(full_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok((None, sha256_hex(b""))),
        Err(err) => Err(ConfigUiRpcError::Io {
            path: rel_path.to_owned(),
            message: err.to_string(),
        }),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ConfigUiRpcError::SymlinkRejected {
                    path: rel_path.to_owned(),
                    message: "target path is a symlink".to_owned(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(ConfigUiRpcError::InvalidPath {
                    path: rel_path.to_owned(),
                    message: "target path is not a regular file".to_owned(),
                });
            }
            let bytes = fs::read(full_path).map_err(|err| ConfigUiRpcError::Io {
                path: rel_path.to_owned(),
                message: err.to_string(),
            })?;
            let hash = sha256_hex(&bytes);
            Ok((Some(bytes), hash))
        }
    }
}

fn is_existing_dir(path: &Path) -> Result<bool, ConfigUiRpcError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_dir()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ConfigUiRpcError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        }),
    }
}

pub(crate) enum EnvLookup {
    Loaded(BTreeSet<String>),
    Unreadable(String),
}

pub(crate) fn load_referenced_env_names(data_dir: &Path) -> EnvLookup {
    let pkg_env_path = match resolve_safe_path(data_dir, PACKAGE_ENV_REL_PATH) {
        Ok(p) => p,
        Err(err) => return EnvLookup::Unreadable(err.message()),
    };
    match PackageEnvDocument::load(&pkg_env_path) {
        Ok(doc) => {
            let mut names = BTreeSet::new();
            for entry in doc.entries() {
                for env_name in &entry.env_names {
                    names.insert(env_name.clone());
                }
            }
            EnvLookup::Loaded(names)
        }
        Err(err) => EnvLookup::Unreadable(err.to_string()),
    }
}

pub(crate) fn resolve_file_kind(
    rel_path: &str,
    env_lookup: &EnvLookup,
) -> Result<(ConfigFileKind, Vec<ClassificationReason>), ConfigUiRpcError> {
    if let Some(kind) = ConfigFileKind::from_rel_path(rel_path) {
        return Ok((kind, Vec::new()));
    }

    if let Some(rest) = rel_path.strip_prefix("etc/portage/env/") {
        if let Some(stem) = rest.strip_suffix(".lua") {
            let is_flat_name = !stem.contains('/');
            return match env_lookup {
                EnvLookup::Loaded(names) if is_flat_name && names.contains(stem) => {
                    Ok((ConfigFileKind::EnvConfig, Vec::new()))
                }
                EnvLookup::Loaded(_) => Ok((ConfigFileKind::EnvHook, Vec::new())),
                EnvLookup::Unreadable(err) => {
                    let mut args = BTreeMap::new();
                    args.insert("reason".to_owned(), err.clone());
                    Ok((
                        ConfigFileKind::EnvHook,
                        vec![make_reason(1, 1, "config.package_env_unreadable", args)],
                    ))
                }
            };
        }
    }

    Err(ConfigUiRpcError::UnsupportedPath {
        path: rel_path.to_owned(),
        message: "path is not a recognized getter config, hook, patch, or text-state file"
            .to_owned(),
    })
}

fn default_mode_for_kind(kind: ConfigFileKind) -> ConfigMode {
    if kind.is_hook() || kind == ConfigFileKind::Patch {
        ConfigMode::Advanced
    } else {
        ConfigMode::Simple
    }
}

pub(crate) fn classify_single_path(
    full_path: &Path,
    rel_path: &str,
    env_lookup: &EnvLookup,
) -> Result<ClassifiedFileEntry, ConfigUiRpcError> {
    let (kind, mut extra_reasons) = resolve_file_kind(rel_path, env_lookup)?;
    let hidden = is_dot_prefixed_filename(Path::new(rel_path));
    let readonly = !kind.is_user_editable();

    match fs::symlink_metadata(full_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mode = if extra_reasons.is_empty() {
                default_mode_for_kind(kind)
            } else {
                ConfigMode::Advanced
            };
            Ok(ClassifiedFileEntry {
                path: rel_path.to_owned(),
                kind,
                mode,
                exists: false,
                readonly,
                hidden,
                is_directory: false,
                members: Vec::new(),
                reasons: extra_reasons,
            })
        }
        Err(err) => Err(ConfigUiRpcError::Io {
            path: rel_path.to_owned(),
            message: err.to_string(),
        }),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ConfigUiRpcError::SymlinkRejected {
                    path: rel_path.to_owned(),
                    message: "target path is a symlink".to_owned(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(ConfigUiRpcError::InvalidPath {
                    path: rel_path.to_owned(),
                    message: "target path is not a regular file".to_owned(),
                });
            }
            let raw = fs::read(full_path).map_err(|err| ConfigUiRpcError::Io {
                path: rel_path.to_owned(),
                message: err.to_string(),
            })?;
            match String::from_utf8(raw) {
                Ok(text) => {
                    let cls = classify_file(kind, Path::new(rel_path), &text);
                    extra_reasons.extend(cls.reasons);
                    let mode = if extra_reasons.is_empty() && cls.mode == ConfigMode::Simple {
                        ConfigMode::Simple
                    } else {
                        ConfigMode::Advanced
                    };
                    Ok(ClassifiedFileEntry {
                        path: rel_path.to_owned(),
                        kind,
                        mode,
                        exists: true,
                        readonly,
                        hidden,
                        is_directory: false,
                        members: Vec::new(),
                        reasons: extra_reasons,
                    })
                }
                Err(_) => {
                    extra_reasons.push(make_reason(1, 1, CODE_INVALID_UTF8, BTreeMap::new()));
                    Ok(ClassifiedFileEntry {
                        path: rel_path.to_owned(),
                        kind,
                        mode: ConfigMode::Advanced,
                        exists: true,
                        readonly,
                        hidden,
                        is_directory: false,
                        members: Vec::new(),
                        reasons: extra_reasons,
                    })
                }
            }
        }
    }
}

fn classify_make_conf_directory(
    data_dir: &Path,
    dir_path: &Path,
    env_lookup: &EnvLookup,
) -> Result<(ClassifiedFileEntry, ClassifiedDirectorySummary), ConfigUiRpcError> {
    let mut member_names = Vec::new();
    let entries = fs::read_dir(dir_path).map_err(|err| ConfigUiRpcError::Io {
        path: MAKE_CONF_DIR_REL_PATH.to_owned(),
        message: err.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| ConfigUiRpcError::Io {
            path: MAKE_CONF_DIR_REL_PATH.to_owned(),
            message: err.to_string(),
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_ignored_portage_member(&name) || !name.ends_with(".lua") || is_atomic_temp_name(&name)
        {
            continue;
        }
        member_names.push(name);
    }
    member_names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

    let mut member_rel_paths = Vec::new();
    let mut member_classifications = Vec::new();
    let mut reasons = Vec::new();

    for name in member_names {
        let rel = format!("{MAKE_CONF_DIR_REL_PATH}/{name}");
        let full = resolve_safe_path(data_dir, &rel)?;
        let classified = classify_single_path(&full, &rel, env_lookup)?;
        if classified.mode == ConfigMode::Advanced {
            let mut args = BTreeMap::new();
            args.insert("member".to_owned(), rel.clone());
            reasons.push(make_reason(1, 1, "config.advanced_member", args));
        }
        member_classifications.push(crate::config_format::FileClassification {
            kind: ConfigFileKind::MakeConf,
            mode: classified.mode,
            reasons: classified.reasons,
        });
        member_rel_paths.push(rel);
    }

    let mode = classify_directory_mode(&member_classifications);
    let summary = ClassifiedDirectorySummary {
        kind: ConfigFileKind::MakeConf,
        mode,
        members: member_rel_paths.clone(),
    };
    let entry = ClassifiedFileEntry {
        path: MAKE_CONF_DIR_REL_PATH.to_owned(),
        kind: ConfigFileKind::MakeConf,
        mode,
        exists: true,
        readonly: false,
        hidden: false,
        is_directory: true,
        members: member_rel_paths,
        reasons,
    };
    Ok((entry, summary))
}

enum DiscoveredItem {
    File(String),
    Symlink(String),
}

fn discover_config_files(data_dir: &Path) -> Result<Vec<DiscoveredItem>, ConfigUiRpcError> {
    let mut items = Vec::new();

    for single in [
        MAKE_GLOBALS_REL_PATH,
        "etc/permissions",
        "var/lib/portage/world",
        "var/lib/portage/world_sets",
    ] {
        let path = data_dir.join(single);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                items.push(DiscoveredItem::Symlink(single.to_owned()));
            }
            Ok(meta) if meta.file_type().is_file() => {
                items.push(DiscoveredItem::File(single.to_owned()));
            }
            Ok(_) | Err(_) => {}
        }
    }

    let etc_portage = data_dir.join("etc/portage");
    match fs::symlink_metadata(&etc_portage) {
        Ok(meta) if meta.file_type().is_symlink() => {
            items.push(DiscoveredItem::Symlink("etc/portage".to_owned()));
        }
        Ok(meta) if meta.file_type().is_dir() => {
            walk_dir_no_symlink(&etc_portage, "etc/portage", &mut items)?;
        }
        Ok(_) | Err(_) => {}
    }

    items.sort_by(|a, b| {
        let pa = match a {
            DiscoveredItem::File(p) | DiscoveredItem::Symlink(p) => p,
        };
        let pb = match b {
            DiscoveredItem::File(p) | DiscoveredItem::Symlink(p) => p,
        };
        pa.as_bytes().cmp(pb.as_bytes())
    });
    Ok(items)
}

fn walk_dir_no_symlink(
    abs_dir: &Path,
    rel_dir: &str,
    out: &mut Vec<DiscoveredItem>,
) -> Result<(), ConfigUiRpcError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(abs_dir).map_err(|err| ConfigUiRpcError::Io {
        path: rel_dir.to_owned(),
        message: err.to_string(),
    })? {
        let entry = entry.map_err(|err| ConfigUiRpcError::Io {
            path: rel_dir.to_owned(),
            message: err.to_string(),
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_atomic_temp_name(&name) {
            continue;
        }
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    for (name, full_path) in entries {
        let rel = format!("{rel_dir}/{name}");
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            out.push(DiscoveredItem::Symlink(rel));
        } else if meta.file_type().is_dir() {
            walk_dir_no_symlink(&full_path, &rel, out)?;
        } else if meta.file_type().is_file() {
            out.push(DiscoveredItem::File(rel));
        }
    }
    Ok(())
}

pub(crate) fn is_atomic_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.ends_with(".tmp")
}

fn resolve_config_set_target(
    data_dir: &Path,
    atom_raw: Option<&str>,
) -> Result<(String, ConfigFileKind), ConfigUiRpcError> {
    let Some(raw) = atom_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((MAKE_CONF_FILE_REL_PATH.to_owned(), ConfigFileKind::MakeConf));
    };

    let atom = Atom::parse_at(Path::new("<rpc>"), 1, raw)
        .map_err(|err| ConfigUiRpcError::InvalidParams(format!("invalid atom '{raw}': {err}")))?;
    let pkg_env_path = resolve_safe_path(data_dir, PACKAGE_ENV_REL_PATH)?;
    let doc = PackageEnvDocument::load(&pkg_env_path).map_err(|err| ConfigUiRpcError::Io {
        path: PACKAGE_ENV_REL_PATH.to_owned(),
        message: err.to_string(),
    })?;

    let matches = doc.matching_refs(
        &atom.package_id,
        atom.version.as_deref(),
        atom.repository.as_ref(),
    );
    let Some((entry, env_name)) = matches.last().copied() else {
        return Err(ConfigUiRpcError::MissingPackageEnv {
            atom: raw.to_owned(),
        });
    };

    validate_env_name(&entry.source_path, entry.line, env_name).map_err(|err| {
        ConfigUiRpcError::InvalidPath {
            path: format!("{ENV_DIR_REL_PATH}/{env_name}.lua"),
            message: err.to_string(),
        }
    })?;

    let target_pkg_str = atom.package_id.to_string();
    let entry_pkg_str = entry.atom.package_id.to_string();
    let target_ver_name = atom
        .version
        .as_deref()
        .map(|v| format!("{target_pkg_str}-{v}"));
    let entry_ver_name = entry
        .atom
        .version
        .as_deref()
        .map(|v| format!("{entry_pkg_str}-{v}"));
    if env_name == target_pkg_str
        || env_name == entry_pkg_str
        || target_ver_name.as_deref() == Some(env_name)
        || entry_ver_name.as_deref() == Some(env_name)
    {
        return Err(ConfigUiRpcError::InvalidPath {
            path: format!("{ENV_DIR_REL_PATH}/{env_name}.lua"),
            message: format!("package.env cannot select late hook file 'env/{env_name}.lua'"),
        });
    }

    let rel = format!("{ENV_DIR_REL_PATH}/{env_name}.lua");
    let rel = validate_relative_path(&rel, false)?;
    Ok((rel, ConfigFileKind::EnvConfig))
}

fn validate_config_set_variable_and_value(
    rel_path: &str,
    name: &str,
    value: &Value,
) -> Result<(), ConfigUiRpcError> {
    if name == "USE_ORDER" {
        let mut args = BTreeMap::new();
        args.insert("name".to_owned(), name.to_owned());
        return Err(ConfigUiRpcError::Invalid {
            path: rel_path.to_owned(),
            diagnostics: vec![ConfigDiagnostic::error(
                1,
                1,
                1,
                1,
                "config.readonly_variable",
                args,
            )],
        });
    }

    if !KNOWN_VARIABLES.contains(&name) {
        let mut args = BTreeMap::new();
        args.insert("name".to_owned(), name.to_owned());
        return Err(ConfigUiRpcError::Invalid {
            path: rel_path.to_owned(),
            diagnostics: vec![ConfigDiagnostic::error(
                1,
                1,
                1,
                1,
                "config.unknown_variable",
                args,
            )],
        });
    }

    if value.is_null() {
        return Ok(());
    }

    if STRING_ONLY_VARIABLES.contains(&name) || name == "MAKEOPTS" {
        if !value.is_string() {
            let mut args = BTreeMap::new();
            args.insert("name".to_owned(), name.to_owned());
            args.insert("expected".to_owned(), "string".to_owned());
            return Err(ConfigUiRpcError::Invalid {
                path: rel_path.to_owned(),
                diagnostics: vec![ConfigDiagnostic::error(
                    1,
                    1,
                    1,
                    1,
                    "config.invalid_value_type",
                    args,
                )],
            });
        }
        return Ok(());
    }

    if STRING_OR_ARRAY_VARIABLES.contains(&name) {
        let valid = match value {
            Value::String(_) => true,
            Value::Array(items) => items.iter().all(Value::is_string),
            _ => false,
        };
        if !valid {
            let mut args = BTreeMap::new();
            args.insert("name".to_owned(), name.to_owned());
            args.insert("expected".to_owned(), "string_or_string_array".to_owned());
            return Err(ConfigUiRpcError::Invalid {
                path: rel_path.to_owned(),
                diagnostics: vec![ConfigDiagnostic::error(
                    1,
                    1,
                    1,
                    1,
                    "config.invalid_value_type",
                    args,
                )],
            });
        }
    }

    Ok(())
}

/// Losslessly edits a single assignment in a verified-simple Lua config file by
/// splicing only the RHS expression byte span (or removing the assignment line
/// on `Value::Null`). Comments and unrelated variables stay untouched.
fn apply_lossless_lua_assignment(
    source: &str,
    name: &str,
    value: &Value,
) -> Result<String, ConfigUiRpcError> {
    if source.is_empty() {
        return Ok(if value.is_null() {
            String::new()
        } else {
            format!("{name} = {}\n", render_lua_value(value))
        });
    }

    let ast: Ast = full_moon::parse_fallible(source, full_moon::LuaVersion::luajit())
        .into_result()
        .map_err(|errs| ConfigUiRpcError::InvalidParams(format!("parse failed: {errs:?}")))?;

    let mut last_match: Option<(usize, usize, usize, usize)> = None;
    for stmt in ast.nodes().stmts() {
        let Stmt::Assignment(assignment) = stmt else {
            continue;
        };
        if assignment.variables().len() != 1 || assignment.expressions().len() != 1 {
            continue;
        }
        let Some(Var::Name(var_tok)) = assignment.variables().iter().next() else {
            continue;
        };
        if var_tok.token().to_string() != name {
            continue;
        }
        let expr = assignment.expressions().iter().next().unwrap();
        // .range() excludes leading/trailing trivia so inline comments stay intact.
        let Some((stmt_start, stmt_end)) = assignment.range() else {
            continue;
        };
        let Some((expr_start, expr_end)) = expr.range() else {
            continue;
        };
        last_match = Some((
            stmt_start.bytes(),
            stmt_end.bytes(),
            expr_start.bytes(),
            expr_end.bytes(),
        ));
    }

    if value.is_null() {
        let Some((stmt_start, stmt_end, _, _)) = last_match else {
            return Ok(source.to_owned());
        };
        // Expand backward to start of line if only whitespace precedes the statement.
        let line_start = source[..stmt_start].rfind('\n').map_or(0, |pos| pos + 1);
        let prefix_is_blank = source[line_start..stmt_start].trim().is_empty();
        // Expand forward past trailing horizontal whitespace and newline if no inline comment.
        let line_end = source[stmt_end..]
            .find('\n')
            .map_or(source.len(), |offset| stmt_end + offset + 1);
        let suffix_without_nl = source[stmt_end..line_end].trim_end_matches(['\r', '\n']);
        if prefix_is_blank && suffix_without_nl.trim().is_empty() {
            let mut out = String::with_capacity(source.len());
            out.push_str(&source[..line_start]);
            out.push_str(&source[line_end..]);
            return Ok(out);
        }
        // Preserve inline trailing comment on the same line.
        let mut out = String::with_capacity(source.len());
        out.push_str(&source[..stmt_start]);
        out.push_str(source[stmt_end..].trim_start_matches([' ', '\t']));
        return Ok(out);
    }

    let rendered = render_lua_value(value);
    if let Some((_, _, expr_start, expr_end)) = last_match {
        let mut out = String::with_capacity(source.len() + rendered.len());
        out.push_str(&source[..expr_start]);
        out.push_str(&rendered);
        out.push_str(&source[expr_end..]);
        Ok(out)
    } else {
        let mut out = source.to_owned();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("{name} = {rendered}\n"));
        Ok(out)
    }
}

fn render_lua_value(value: &Value) -> String {
    match value {
        Value::String(s) => quote_lua_string(s),
        Value::Array(items) => {
            if items.is_empty() {
                "{}".to_owned()
            } else {
                let inner: Vec<String> = items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(quote_lua_string)
                    .collect();
                format!("{{ {} }}", inner.join(", "))
            }
        }
        Value::Null => "nil".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Object(_) => "{}".to_owned(),
    }
}

fn quote_lua_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => out.push_str(&format!("\\{:03}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn make_reason(
    line: usize,
    column: usize,
    message_i18n: &str,
    args: BTreeMap<String, String>,
) -> ClassificationReason {
    ClassificationReason {
        line,
        column,
        message_i18n: message_i18n.to_owned(),
        args,
    }
}

fn parse_classify_paths(params: &Value) -> Result<Option<Vec<String>>, ConfigUiRpcError> {
    match params.get("paths") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(ConfigUiRpcError::InvalidParams(
                        "'paths' entries must be strings".to_owned(),
                    ));
                };
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
        Some(_) => Err(ConfigUiRpcError::InvalidParams(
            "'paths' must be an array of strings or null".to_owned(),
        )),
    }
}

pub(crate) fn require_string_param(params: &Value, key: &str) -> Result<String, ConfigUiRpcError> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| ConfigUiRpcError::InvalidParams(format!("'{key}' string is required")))
}

fn parse_file_write_params(params: &Value) -> Result<(String, String, String), ConfigUiRpcError> {
    let path = require_string_param(params, "path")?;
    let bytes = require_string_param(params, "bytes")?;
    let base_hash = require_string_param(params, "base_hash")?;
    Ok((path, bytes, base_hash))
}

fn parse_config_set_params(
    params: &Value,
) -> Result<(String, Option<String>, Value, String), ConfigUiRpcError> {
    let name = require_string_param(params, "name")?;
    let atom = match params.get("atom") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ConfigUiRpcError::InvalidParams(
                "'atom' must be a string or null".to_owned(),
            ));
        }
    };
    let value = params
        .get("value")
        .cloned()
        .ok_or_else(|| ConfigUiRpcError::InvalidParams("'value' is required".to_owned()))?;
    let base_hash = require_string_param(params, "base_hash")?;
    Ok((name, atom, value, base_hash))
}

fn serialize_rpc_result<T: Serialize>(id: Option<Value>, payload: T) -> String {
    match serde_json::to_value(payload) {
        Ok(value) => rpc_result(id, value),
        Err(err) => rpc_error(id, -32603, &err.to_string(), None),
    }
}

fn ui_rpc_error(id: Option<Value>, err: ConfigUiRpcError) -> String {
    rpc_error(id, err.rpc_code(), &err.message(), Some(err.error_data()))
}

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str, data: Option<Value>) -> String {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": error,
    })
    .to_string()
}
