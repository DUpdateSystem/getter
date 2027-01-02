//! Read-only `config.get` JSON-RPC dispatcher and structured config snapshot DTOs.
//!
//! Exposes effective Portage-style configuration, provenance (`winning_source`,
//! `contributing_sources`), `mirrors` (**C2**: separate from Lua URL rewriting),
//! `unknown_variables`, `warnings`, `has_functions`, and `package.use` /
//! `package.license` layer contributions. Invalid Lua or text-state config files
//! are surfaced as structured JSON-RPC errors rather than swallowed.

use crate::config::{
    load_runtime_effective_config, load_runtime_effective_config_for_package,
    load_runtime_effective_config_for_package_with_env, load_runtime_effective_config_with_env,
    ConfigError, ConfigLayerKind, ConfigSourceRef, ConfigWarning, EffectiveConfig,
    UnknownVariableRecord,
};
use getter_core::{PackageId, RepositoryId};
use getter_storage::text_state::Atom;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Structured JSON-RPC error code for configuration load/parse/validation failures.
pub const CONFIG_ERROR_RPC_CODE: i64 = -32001;

/// Package scope echoed on package-specific config responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigPackageScope {
    pub atom: Option<String>,
    pub package_id: String,
    pub version: Option<String>,
    pub repository: Option<String>,
}

/// Summary of a keyword/feature/license/USE incremental variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TokenListSummary {
    pub raw: String,
    pub tokens: Vec<String>,
}

/// Summary of MAKEOPTS without capping -jN (**U7**).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MakeOptsSummary {
    pub raw: String,
    pub parallel_jobs: Option<usize>,
    pub effective_jobs: usize,
}

/// Effective values for all recognized Portage-style configuration variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigValuesSummary {
    #[serde(rename = "ACCEPT_KEYWORDS")]
    pub accept_keywords: TokenListSummary,
    #[serde(rename = "ACCEPT_LICENSE")]
    pub accept_license: TokenListSummary,
    #[serde(rename = "FEATURES")]
    pub features: TokenListSummary,
    #[serde(rename = "USE")]
    pub use_flags: TokenListSummary,
    #[serde(rename = "USE_ORDER")]
    pub use_order: String,
    #[serde(rename = "DISTDIR")]
    pub distdir: PathBuf,
    #[serde(rename = "DISTDIR_RAW")]
    pub distdir_raw: String,
    #[serde(rename = "PORTAGE_TMPDIR")]
    pub portage_tmpdir: PathBuf,
    #[serde(rename = "PORTAGE_TMPDIR_RAW")]
    pub portage_tmpdir_raw: String,
    #[serde(rename = "PORTAGE_LOGDIR")]
    pub portage_logdir: PathBuf,
    #[serde(rename = "PORTAGE_LOGDIR_RAW")]
    pub portage_logdir_raw: String,
    #[serde(rename = "GENTOO_MIRRORS")]
    pub gentoo_mirrors: Vec<String>,
    #[serde(rename = "GENTOO_MIRRORS_RAW")]
    pub gentoo_mirrors_raw: String,
    #[serde(rename = "MAKEOPTS")]
    pub makeopts: MakeOptsSummary,
    #[serde(rename = "EMERGE_DEFAULT_OPTS")]
    pub emerge_default_opts: String,
    #[serde(rename = "FETCHCOMMAND")]
    pub fetchcommand: Option<String>,
    #[serde(rename = "RESUMECOMMAND")]
    pub resumecommand: Option<String>,
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    #[serde(flatten)]
    pub build: BTreeMap<String, String>,
}

/// Provenance summary for a single active configuration layer/file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigLayerSummary {
    pub layer: ConfigLayerKind,
    pub path: Option<PathBuf>,
    pub variables: Vec<String>,
    pub has_functions: bool,
}

/// Full read-only response for config.get and getter config show.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigShowResponse {
    pub package: Option<ConfigPackageScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective: Option<Value>,
    pub values: ConfigValuesSummary,
    pub mirrors: BTreeMap<String, Vec<String>>,
    /// **C2**: /etc/portage/mirrors group github never replaces Lua URL rewriting.
    pub mirrors_replace_lua_url_rewriting: bool,
    /// **C7**: userpriv is always enforced on.
    pub userpriv_enforced: bool,
    /// **C7**: Manifest verification cannot be weakened by FEATURES.
    pub manifest_verification_immutable: bool,
    pub winning_source: BTreeMap<String, ConfigSourceRef>,
    pub contributing_sources: BTreeMap<String, Vec<ConfigSourceRef>>,
    pub unknown_variables: Vec<UnknownVariableRecord>,
    pub warnings: Vec<ConfigWarning>,
    pub has_functions: bool,
    pub files_with_functions: Vec<PathBuf>,
    pub layers: Vec<ConfigLayerSummary>,
}

/// Request options for [show_config] and [show_config_with_env].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigShowRequest {
    pub atom: Option<String>,
    pub package_id: Option<String>,
    pub version: Option<String>,
    pub repository: Option<String>,
    pub name: Option<String>,
}

/// Errors produced when parsing config.get / config show parameters or loading config.
#[derive(Debug, thiserror::Error)]
pub enum ConfigOperationError {
    #[error("invalid params: {0}")]
    InvalidParams(String),
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl ConfigOperationError {
    pub fn rpc_code(&self) -> i64 {
        match self {
            Self::InvalidParams(_) => -32602,
            Self::Config(_) => CONFIG_ERROR_RPC_CODE,
        }
    }

    pub fn error_data(&self) -> Option<Value> {
        match self {
            Self::InvalidParams(_) => None,
            Self::Config(ConfigError::Read { path, source }) => Some(json!({
                "kind": "read",
                "path": path,
                "message": source.to_string(),
            })),
            Self::Config(ConfigError::Conflict { message }) => Some(json!({
                "kind": "conflict",
                "message": message,
            })),
            Self::Config(ConfigError::Parse {
                path,
                line,
                message,
            }) => Some(json!({
                "kind": "parse",
                "path": path,
                "line": line,
                "message": message,
            })),
            Self::Config(ConfigError::Validation {
                path,
                line,
                variable,
                message,
            }) => Some(json!({
                "kind": "validation",
                "path": path,
                "line": line,
                "variable": variable,
                "message": message,
            })),
        }
    }
}

/// Resolves and returns the effective configuration snapshot using the process environment.
pub fn show_config(
    data_dir: &Path,
    request: &ConfigShowRequest,
) -> Result<ConfigShowResponse, ConfigOperationError> {
    let scope = resolve_package_scope(request)?;
    let cfg = match &scope {
        Some((pkg_id, version, repo, _)) => load_runtime_effective_config_for_package(
            data_dir,
            pkg_id,
            version.as_deref(),
            repo.as_ref(),
        )?,
        None => load_runtime_effective_config(data_dir)?,
    };
    Ok(build_response(
        cfg,
        scope.map(|(_, _, _, s)| s),
        request.name.clone(),
    ))
}

/// Resolves and returns the effective configuration snapshot using an explicit env map.
pub fn show_config_with_env(
    data_dir: &Path,
    request: &ConfigShowRequest,
    env_vars: &BTreeMap<String, String>,
) -> Result<ConfigShowResponse, ConfigOperationError> {
    let scope = resolve_package_scope(request)?;
    let cfg = match &scope {
        Some((pkg_id, version, repo, _)) => load_runtime_effective_config_for_package_with_env(
            data_dir,
            pkg_id,
            version.as_deref(),
            repo.as_ref(),
            env_vars,
        )?,
        None => load_runtime_effective_config_with_env(data_dir, env_vars)?,
    };
    Ok(build_response(
        cfg,
        scope.map(|(_, _, _, s)| s),
        request.name.clone(),
    ))
}

/// Handles JSON-RPC requests for `config.get`, `config.schema`,
/// `config.classify`, `config.set`, and `config.list_entries`. All other `config.*` methods return -32601.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(value) => value,
        Err(_) => return rpc_error(None, -32700, "parse error", None),
    };
    let id = value.get("id").cloned();
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    if matches!(
        method,
        "config.schema" | "config.classify" | "config.set" | "config.list_entries"
    ) {
        return crate::config_ui_rpc::handle_json_rpc_at(data_dir, request);
    }
    if method != "config.get" {
        return rpc_error(id, -32601, "method not found", None);
    }
    let params = match value.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(Value::Object(_)) => value["params"].clone(),
        Some(_) => return rpc_error(id, -32602, "invalid params: expected object", None),
    };
    let req = match parse_show_request(&params) {
        Ok(req) => req,
        Err(err) => return rpc_error(id, err.rpc_code(), &err.to_string(), err.error_data()),
    };
    match show_config(data_dir, &req) {
        Ok(snapshot) => match serde_json::to_value(snapshot) {
            Ok(result) => rpc_result(id, result),
            Err(err) => rpc_error(id, -32603, &err.to_string(), None),
        },
        Err(err) => rpc_error(id, err.rpc_code(), &err.to_string(), err.error_data()),
    }
}

fn parse_show_request(params: &Value) -> Result<ConfigShowRequest, ConfigOperationError> {
    let parse_opt_str = |key: &str| -> Result<Option<String>, ConfigOperationError> {
        match params.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(ConfigOperationError::InvalidParams(format!(
                "'{key}' must be a string or null"
            ))),
        }
    };
    let name = parse_opt_str("name")?;
    if let Some(ref n) = name {
        if n.trim().is_empty() {
            return Err(ConfigOperationError::InvalidParams(
                "'name' must be non-empty".to_owned(),
            ));
        }
    }
    Ok(ConfigShowRequest {
        atom: parse_opt_str("atom")?,
        package_id: parse_opt_str("package_id")?,
        version: parse_opt_str("version")?,
        repository: parse_opt_str("repository")?,
        name,
    })
}

type ResolvedScope = (
    PackageId,
    Option<String>,
    Option<RepositoryId>,
    ConfigPackageScope,
);

fn resolve_package_scope(
    request: &ConfigShowRequest,
) -> Result<Option<ResolvedScope>, ConfigOperationError> {
    let parsed_atom = match request.atom.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigOperationError::InvalidParams(
                    "'atom' must be non-empty".to_owned(),
                ));
            }
            Some(
                Atom::parse_at(Path::new("<rpc>"), 1, trimmed).map_err(|err| {
                    ConfigOperationError::InvalidParams(format!("invalid atom '{trimmed}': {err}"))
                })?,
            )
        }
        None => None,
    };

    let explicit_pkg_id = match request.package_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigOperationError::InvalidParams(
                    "'package_id' must be non-empty".to_owned(),
                ));
            }
            Some(trimmed.parse::<PackageId>().map_err(|err| {
                ConfigOperationError::InvalidParams(format!(
                    "invalid package_id '{trimmed}': {err}"
                ))
            })?)
        }
        None => None,
    };

    let explicit_repo = match request.repository.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ConfigOperationError::InvalidParams(
                    "'repository' must be non-empty".to_owned(),
                ));
            }
            Some(RepositoryId::new(trimmed).map_err(|err| {
                ConfigOperationError::InvalidParams(format!(
                    "invalid repository '{trimmed}': {err}"
                ))
            })?)
        }
        None => None,
    };

    let explicit_version = request
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);

    match (parsed_atom, explicit_pkg_id) {
        (None, None) => {
            if explicit_version.is_some() || explicit_repo.is_some() {
                return Err(ConfigOperationError::InvalidParams(
                    "'version' and 'repository' require 'atom' or 'package_id'".to_owned(),
                ));
            }
            Ok(None)
        }
        (Some(atom), explicit_id) => {
            if let Some(id) = explicit_id {
                if id != atom.package_id {
                    return Err(ConfigOperationError::InvalidParams(format!(
                        "'atom' package_id '{}' does not match 'package_id' '{id}'",
                        atom.package_id
                    )));
                }
            }
            if let (Some(atom_ver), Some(ref exp_ver)) = (&atom.version, &explicit_version) {
                if atom_ver != exp_ver {
                    return Err(ConfigOperationError::InvalidParams(format!(
                        "'atom' version '{atom_ver}' does not match 'version' '{exp_ver}'"
                    )));
                }
            }
            if let (Some(atom_repo), Some(ref exp_repo)) = (&atom.repository, &explicit_repo) {
                if atom_repo != exp_repo {
                    return Err(ConfigOperationError::InvalidParams(format!(
                        "'atom' repository '{atom_repo}' does not match 'repository' '{exp_repo}'"
                    )));
                }
            }
            let version = explicit_version.or(atom.version);
            let repository = explicit_repo.or(atom.repository);
            let pkg_id = atom.package_id;
            let scope = ConfigPackageScope {
                atom: request.atom.as_deref().map(|s| s.trim().to_owned()),
                package_id: pkg_id.to_string(),
                version: version.clone(),
                repository: repository.as_ref().map(|r| r.as_str().to_owned()),
            };
            Ok(Some((pkg_id, version, repository, scope)))
        }
        (None, Some(pkg_id)) => {
            let scope = ConfigPackageScope {
                atom: None,
                package_id: pkg_id.to_string(),
                version: explicit_version.clone(),
                repository: explicit_repo.as_ref().map(|r| r.as_str().to_owned()),
            };
            Ok(Some((pkg_id, explicit_version, explicit_repo, scope)))
        }
    }
}

fn build_response(
    cfg: EffectiveConfig,
    package: Option<ConfigPackageScope>,
    name: Option<String>,
) -> ConfigShowResponse {
    let values = ConfigValuesSummary {
        accept_keywords: TokenListSummary {
            raw: cfg.accept_keywords_raw.clone(),
            tokens: cfg
                .accept_keywords
                .iter()
                .map(|tok| tok.as_str().to_owned())
                .collect(),
        },
        accept_license: TokenListSummary {
            raw: cfg.accept_license_raw.clone(),
            tokens: cfg.accept_license.tokens().iter().cloned().collect(),
        },
        features: TokenListSummary {
            raw: cfg.features_raw.clone(),
            tokens: cfg.features.tokens().iter().cloned().collect(),
        },
        use_flags: TokenListSummary {
            raw: cfg.use_flags_raw.clone(),
            tokens: cfg.use_flags.iter().map(str::to_owned).collect(),
        },
        use_order: cfg.use_order.to_owned(),
        distdir: cfg.distdir.clone(),
        distdir_raw: cfg.distdir_raw.clone(),
        portage_tmpdir: cfg.portage_tmpdir.clone(),
        portage_tmpdir_raw: cfg.portage_tmpdir_raw.clone(),
        portage_logdir: cfg.portage_logdir.clone(),
        portage_logdir_raw: cfg.portage_logdir_raw.clone(),
        gentoo_mirrors: cfg.gentoo_mirrors.clone(),
        gentoo_mirrors_raw: cfg.gentoo_mirrors_raw.clone(),
        makeopts: MakeOptsSummary {
            raw: cfg.makeopts.raw.clone(),
            parallel_jobs: cfg.makeopts.parallel_jobs,
            effective_jobs: cfg.makeopts.effective_jobs(),
        },
        emerge_default_opts: cfg.emerge_default_opts.clone(),
        fetchcommand: cfg.fetchcommand.clone(),
        resumecommand: cfg.resumecommand.clone(),
        http_proxy: cfg.http_proxy.clone(),
        https_proxy: cfg.https_proxy.clone(),
        build: cfg.build.clone(),
    };

    let effective = name
        .as_deref()
        .map(|var| effective_value_for_name(&cfg, &values, var));

    let layers = build_layer_summaries(&cfg);

    ConfigShowResponse {
        package,
        name,
        effective,
        values,
        mirrors: cfg.mirrors.clone(),
        mirrors_replace_lua_url_rewriting: cfg.mirrors_replace_lua_url_rewriting(),
        userpriv_enforced: cfg.features.contains("userpriv"),
        manifest_verification_immutable: true,
        winning_source: cfg.winning_source,
        contributing_sources: cfg.contributing_sources,
        unknown_variables: cfg.unknown_variables,
        warnings: cfg.warnings,
        has_functions: cfg.has_functions,
        files_with_functions: cfg.files_with_functions,
        layers,
    }
}

fn effective_value_for_name(
    cfg: &EffectiveConfig,
    values: &ConfigValuesSummary,
    name: &str,
) -> Value {
    match name {
        "ACCEPT_KEYWORDS" => json!(values.accept_keywords.tokens),
        "ACCEPT_LICENSE" => json!(values.accept_license.tokens),
        "FEATURES" => json!(values.features.tokens),
        "USE" => json!(values.use_flags.tokens),
        "USE_ORDER" => json!(values.use_order),
        "DISTDIR" => json!(values.distdir),
        "PORTAGE_TMPDIR" => json!(values.portage_tmpdir),
        "PORTAGE_LOGDIR" => json!(values.portage_logdir),
        "GENTOO_MIRRORS" => json!(values.gentoo_mirrors),
        "MAKEOPTS" => json!(values.makeopts.raw),
        "EMERGE_DEFAULT_OPTS" => json!(values.emerge_default_opts),
        "FETCHCOMMAND" => json!(values.fetchcommand),
        "RESUMECOMMAND" => json!(values.resumecommand),
        "http_proxy" => json!(values.http_proxy),
        "https_proxy" => json!(values.https_proxy),
        other if values.build.contains_key(other) => json!(values.build[other]),
        other => cfg
            .unknown_variables
            .iter()
            .rev()
            .find(|rec| rec.name == other)
            .and_then(|rec| serde_json::to_value(&rec.value).ok())
            .unwrap_or(Value::Null),
    }
}

fn build_layer_summaries(cfg: &EffectiveConfig) -> Vec<ConfigLayerSummary> {
    let fn_files: BTreeSet<&Path> = cfg
        .files_with_functions
        .iter()
        .map(PathBuf::as_path)
        .collect();
    let mut by_key: BTreeMap<(ConfigLayerKind, Option<PathBuf>), BTreeSet<String>> =
        BTreeMap::new();
    for (var, sources) in &cfg.contributing_sources {
        for src in sources {
            by_key
                .entry((src.layer, src.path.clone()))
                .or_default()
                .insert(var.clone());
        }
    }
    for path in &cfg.files_with_functions {
        let already_present = by_key.keys().any(|(_, p)| p.as_ref() == Some(path));
        if !already_present {
            by_key
                .entry((ConfigLayerKind::MakeConf, Some(path.clone())))
                .or_default();
        }
    }
    by_key
        .into_iter()
        .map(|((layer, path), vars)| {
            let has_functions = path.as_deref().is_some_and(|p| fn_files.contains(p));
            ConfigLayerSummary {
                layer,
                path,
                variables: vars.into_iter().collect(),
                has_functions,
            }
        })
        .collect()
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
