//! Portage-style Lua configuration core (`make.conf.lua`, defaults, stacking, validation).
//!
//! This module owns the non-Lua typed configuration model, path layout, shipped
//! defaults, incremental list stacking, `USE_ORDER` evaluation, provenance
//! tracking, and validation rules from `docs/design/config.md`. Lua chunk
//! evaluation lives in [`crate::config_lua`] behind the `lua` feature.

use getter_core::{PackageId, RepositoryId};
use getter_storage::text_state::{
    has_migration_stamp, is_ignored_portage_member, parse_keyword_action, parse_license_action,
    parse_use_action, validate_env_name, write_migration_record_stamp, KeywordSet, LicenseAction,
    MirrorsDocument, PackageEnvDocument, PackageLicenseDocument, PackageUseDocument,
    TextStateError, TextStateLayout, UseFlagSet,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Fixed Portage `USE_ORDER` precedence string (highest to lowest, left to right).
/// Users cannot change `USE_ORDER`.
pub const USE_ORDER: &str = "env:pkg:conf:defaults:pkginternal:features:repo:env.d";

/// Relative paths under a getter data directory.
pub const MAKE_GLOBALS_REL_PATH: &str = "usr/share/getter/make.globals.lua";
pub const PROFILE_MAKE_DEFAULTS_FILE_REL_PATH: &str = "etc/portage/profile/make.defaults.lua";
pub const PROFILE_MAKE_DEFAULTS_DIR_REL_PATH: &str = "etc/portage/profile/make.defaults";
pub const MAKE_CONF_FILE_REL_PATH: &str = "etc/portage/make.conf.lua";
pub const MAKE_CONF_DIR_REL_PATH: &str = "etc/portage/make.conf";
pub const PACKAGE_USE_REL_PATH: &str = "etc/portage/package.use";
pub const PACKAGE_ENV_REL_PATH: &str = "etc/portage/package.env";
pub const PACKAGE_LICENSE_REL_PATH: &str = "etc/portage/package.license";
pub const ENV_DIR_REL_PATH: &str = "etc/portage/env";
pub const MIRRORS_REL_PATH: &str = "etc/portage/mirrors";
pub const BASHRC_REL_PATH: &str = "etc/portage/bashrc.lua";

pub const DEFAULT_DISTDIR_REL_PATH: &str = "var/cache/distfiles";
pub const DEFAULT_TMPDIR_REL_PATH: &str = "var/tmp";
pub const DEFAULT_LOGDIR_REL_PATH: &str = "var/log/portage";

/// Compiled defaults matching the illustrative `make.globals.lua` in `docs/design/config.md`.
pub const DEFAULT_ACCEPT_KEYWORDS: &str = "stable";
pub const DEFAULT_ACCEPT_LICENSE: &str = "*";
pub const DEFAULT_FEATURES: &str = "userpriv";
pub const DEFAULT_MAKEOPTS: &str = "-j4";
pub const DEFAULT_PARALLEL_JOBS: usize = 4;

/// Variables recognized in `make.conf.lua`, `make.globals.lua`, `make.defaults.lua`,
/// and early `package.env` config files.
pub const KNOWN_VARIABLES: &[&str] = &[
    "ACCEPT_KEYWORDS",
    "ACCEPT_LICENSE",
    "FEATURES",
    "USE",
    "DISTDIR",
    "PORTAGE_TMPDIR",
    "PORTAGE_LOGDIR",
    "GENTOO_MIRRORS",
    "MAKEOPTS",
    "EMERGE_DEFAULT_OPTS",
    "FETCHCOMMAND",
    "RESUMECOMMAND",
    "http_proxy",
    "https_proxy",
    "DOWNLOAD_RESUME",
    "DOWNLOAD_AUTO_RETRY_MAX_ATTEMPTS",
    "DOWNLOAD_RETRY_BACKOFF_MS",
    "TLS_CERT_PRIORITY",
    "TLS_EXTRA_CA_CERTS",
];

/// Advanced-only scalar overrides; not part of the simple form schema.
pub const BUILD_VARIABLES: &[&str] = &[
    "BUILD_NODE",
    "BUILD_EXECUTOR",
    "BUILD_RUNNER",
    "CONTAINER_RUNTIME",
    "CONTAINER_IMAGE",
    "CONTAINER_INIT",
    "CONTAINER_FILE",
];

/// Only these CLI overrides cross local IPC. Never forward arbitrary process variables.
pub fn build_override_names() -> impl Iterator<Item = &'static str> {
    BUILD_VARIABLES.iter().copied().chain(["MAKEOPTS"])
}

/// Variables stacked incrementally under Portage rules.
/// `-token` removal, and `-*` clear.
pub const INCREMENTAL_VARIABLES: &[&str] =
    &["FEATURES", "USE", "ACCEPT_KEYWORDS", "ACCEPT_LICENSE"];

/// Recognized `FEATURES` tokens.
pub const KNOWN_FEATURES: &[&str] = &["userpriv", "test", "unknown-features-warn"];

/// Error returned when loading, parsing, or validating configuration files.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config at {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("config path conflict: {message}")]
    Conflict { message: String },
    #[error("config parse error in {path}:{line}: {message}")]
    Parse {
        path: PathBuf,
        line: usize,
        message: String,
    },
    #[error("config validation error in {path}:{line} ({variable}): {message}")]
    Validation {
        path: PathBuf,
        line: usize,
        variable: String,
        message: String,
    },
}

impl ConfigError {
    pub fn parse(path: impl Into<PathBuf>, line: usize, message: impl Into<String>) -> Self {
        Self::Parse {
            path: path.into(),
            line,
            message: message.into(),
        }
    }

    pub fn validation(
        path: impl Into<PathBuf>,
        line: usize,
        variable: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::Validation {
            path: path.into(),
            line,
            variable: variable.into(),
            message: message.into(),
        }
    }
}

/// Canonical configuration paths under a getter data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLayout {
    pub root: PathBuf,
    pub make_globals: PathBuf,
    pub profile_make_defaults: PathBuf,
    pub profile_make_defaults_dir: PathBuf,
    pub make_conf: PathBuf,
    pub make_conf_dir: PathBuf,
    pub package_use: PathBuf,
    pub package_env: PathBuf,
    pub package_license: PathBuf,
    pub env_dir: PathBuf,
    pub mirrors: PathBuf,
    pub bashrc: PathBuf,
    pub default_distdir: PathBuf,
    pub default_tmpdir: PathBuf,
    pub default_logdir: PathBuf,
}

impl ConfigLayout {
    pub fn new(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            make_globals: root.join(MAKE_GLOBALS_REL_PATH),
            profile_make_defaults: root.join(PROFILE_MAKE_DEFAULTS_FILE_REL_PATH),
            profile_make_defaults_dir: root.join(PROFILE_MAKE_DEFAULTS_DIR_REL_PATH),
            make_conf: root.join(MAKE_CONF_FILE_REL_PATH),
            make_conf_dir: root.join(MAKE_CONF_DIR_REL_PATH),
            package_use: root.join(PACKAGE_USE_REL_PATH),
            package_env: root.join(PACKAGE_ENV_REL_PATH),
            package_license: root.join(PACKAGE_LICENSE_REL_PATH),
            env_dir: root.join(ENV_DIR_REL_PATH),
            mirrors: root.join(MIRRORS_REL_PATH),
            bashrc: root.join(BASHRC_REL_PATH),
            default_distdir: root.join(DEFAULT_DISTDIR_REL_PATH),
            default_tmpdir: root.join(DEFAULT_TMPDIR_REL_PATH),
            default_logdir: root.join(DEFAULT_LOGDIR_REL_PATH),
            root,
        }
    }
}

/// Stack layer ordering from lowest to highest precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigLayerKind {
    Profile,
    Globals,
    MakeConf,
    PackageEnv,
    PackageUse,
    PackageLicense,
    Env,
}

impl ConfigLayerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Globals => "globals",
            Self::MakeConf => "make.conf",
            Self::PackageEnv => "package.env",
            Self::PackageUse => "package.use",
            Self::PackageLicense => "package.license",
            Self::Env => "env",
        }
    }
}

/// Raw value preserved for unknown variables so unknown names do not fail load
/// and remain inspectable for advanced/simple classification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ConfigRawValue {
    String(String),
    Number(f64),
    Bool(bool),
    List(Vec<String>),
    Other(String),
}

/// Structured non-fatal warning produced while evaluating configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigWarning {
    pub code: String,
    pub path: Option<PathBuf>,
    pub variable: String,
    pub token: Option<String>,
    pub message: String,
}

/// Record of an unknown variable assigned in a config layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnknownVariableRecord {
    pub layer: ConfigLayerKind,
    pub source: Option<PathBuf>,
    pub name: String,
    pub value: ConfigRawValue,
}

/// Provenance record identifying which layer/file contributed a variable value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSourceRef {
    pub layer: ConfigLayerKind,
    pub path: Option<PathBuf>,
}

/// Validated assignments produced by one configuration file or environment source.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigLayer {
    pub kind: ConfigLayerKind,
    pub source: Option<PathBuf>,
    pub values: BTreeMap<String, String>,
    pub unknown_variables: BTreeMap<String, ConfigRawValue>,
    pub has_functions: bool,
}

impl ConfigLayer {
    pub fn new(kind: ConfigLayerKind, source: Option<PathBuf>) -> Self {
        Self {
            kind,
            source,
            values: BTreeMap::new(),
            unknown_variables: BTreeMap::new(),
            has_functions: false,
        }
    }

    pub fn set_value(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.values.insert(name.into(), value.into());
    }
}

/// Returns `true` if `name` is a recognized `make.conf.lua` variable.
pub fn is_known_variable(name: &str) -> bool {
    KNOWN_VARIABLES.contains(&name)
}

/// Returns `true` if `name` is an incremental list variable.
pub fn is_incremental_variable(name: &str) -> bool {
    INCREMENTAL_VARIABLES.contains(&name)
}

/// Returns `true` if `name` accepts Lua string-array sugar (`{ "a", "b" }`).
pub fn accepts_array_sugar(name: &str) -> bool {
    matches!(
        name,
        "FEATURES"
            | "USE"
            | "ACCEPT_KEYWORDS"
            | "ACCEPT_LICENSE"
            | "GENTOO_MIRRORS"
            | "TLS_EXTRA_CA_CERTS"
    )
}

/// Returns the built-in shipped defaults layer matching `docs/design/config.md`.
pub fn shipped_globals_layer() -> ConfigLayer {
    let mut layer = ConfigLayer::new(ConfigLayerKind::Globals, None);
    layer.set_value("ACCEPT_KEYWORDS", DEFAULT_ACCEPT_KEYWORDS);
    layer.set_value("ACCEPT_LICENSE", DEFAULT_ACCEPT_LICENSE);
    layer.set_value("FEATURES", DEFAULT_FEATURES);
    layer.set_value("DISTDIR", "");
    layer.set_value("PORTAGE_TMPDIR", "");
    layer.set_value("PORTAGE_LOGDIR", "");
    layer.set_value("GENTOO_MIRRORS", "");
    layer.set_value("MAKEOPTS", DEFAULT_MAKEOPTS);
    layer.set_value("EMERGE_DEFAULT_OPTS", "");
    layer.set_value("http_proxy", "");
    layer.set_value("https_proxy", "");
    layer
}

/// Extracts recognized configuration variables (plus read-only `USE_ORDER` for
/// validation) from a key-value environment map.
pub fn env_layer_from_map(vars: &BTreeMap<String, String>) -> ConfigLayer {
    let mut layer = ConfigLayer::new(ConfigLayerKind::Env, None);
    for (key, value) in vars {
        if is_known_variable(key) || BUILD_VARIABLES.contains(&key.as_str()) || key == "USE_ORDER" {
            layer.set_value(key.clone(), value.clone());
        }
    }
    layer
}

/// Extracts recognized configuration variables from the current process environment.
pub fn env_layer_from_process() -> ConfigLayer {
    let mut vars = BTreeMap::new();
    for &key in KNOWN_VARIABLES.iter().chain(BUILD_VARIABLES) {
        if let Ok(value) = std::env::var(key) {
            vars.insert(key.to_owned(), value);
        }
    }
    if let Ok(value) = std::env::var("USE_ORDER") {
        vars.insert("USE_ORDER".to_owned(), value);
    }
    env_layer_from_map(&vars)
}

/// Evaluated `FEATURES` set.
///
/// `userpriv` is always forced on (decision/config.md), and `FEATURES` can never
/// weaken Manifest verification (**C7**). Pure local packages are not required
/// to have a Manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureSet {
    tokens: BTreeSet<String>,
    unknown_tokens: BTreeSet<String>,
}

impl Default for FeatureSet {
    fn default() -> Self {
        let mut tokens = BTreeSet::new();
        tokens.insert("userpriv".to_owned());
        Self {
            tokens,
            unknown_tokens: BTreeSet::new(),
        }
    }
}

impl FeatureSet {
    pub fn contains(&self, token: &str) -> bool {
        self.tokens.contains(token)
    }

    pub fn tokens(&self) -> &BTreeSet<String> {
        &self.tokens
    }

    pub fn unknown_tokens(&self) -> &BTreeSet<String> {
        &self.unknown_tokens
    }

    /// **C7** invariant: `FEATURES` must never weaken Manifest verification.
    pub fn allows_manifest_bypass(&self) -> bool {
        false
    }

    /// **C7** invariant: non-local packages always require Manifest verification;
    /// pure local packages are not required to have a Manifest.
    pub fn manifest_required_for_package(&self, is_pure_local: bool) -> bool {
        !is_pure_local
    }

    fn apply_layer(&mut self, raw: &str, source: Option<&Path>, warnings: &mut Vec<ConfigWarning>) {
        let mut saw_remove_userpriv = false;
        let mut newly_unknown = Vec::new();
        for token in raw.split_whitespace() {
            if token == "-*" {
                self.tokens.clear();
                self.unknown_tokens.clear();
                continue;
            }
            if let Some(removed) = token.strip_prefix('-') {
                if removed == "userpriv" {
                    saw_remove_userpriv = true;
                    continue;
                }
                if !KNOWN_FEATURES.contains(&removed) {
                    newly_unknown.push(token.to_owned());
                }
                self.tokens.remove(removed);
                self.unknown_tokens.remove(removed);
            } else {
                if !KNOWN_FEATURES.contains(&token) {
                    newly_unknown.push(token.to_owned());
                    self.unknown_tokens.insert(token.to_owned());
                }
                self.tokens.insert(token.to_owned());
            }
        }
        // userpriv is always forced on.
        self.tokens.insert("userpriv".to_owned());
        if saw_remove_userpriv {
            warnings.push(ConfigWarning {
                code: "config.feature_userpriv_forced".to_owned(),
                path: source.map(Path::to_path_buf),
                variable: "FEATURES".to_owned(),
                token: Some("-userpriv".to_owned()),
                message: "'-userpriv' is ignored; 'userpriv' is always enabled".to_owned(),
            });
        }
        for unknown in newly_unknown {
            warnings.push(ConfigWarning {
                code: "config.feature_unknown".to_owned(),
                path: source.map(Path::to_path_buf),
                variable: "FEATURES".to_owned(),
                token: Some(unknown.clone()),
                message: format!("unknown FEATURES token '{unknown}'"),
            });
        }
    }
}

/// Evaluated `ACCEPT_LICENSE` token set (`*`, `-*`, `@GROUP`, or license ids).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseSet {
    tokens: BTreeSet<String>,
}

impl Default for LicenseSet {
    fn default() -> Self {
        let mut tokens = BTreeSet::new();
        tokens.insert("*".to_owned());
        Self { tokens }
    }
}

impl LicenseSet {
    pub fn empty() -> Self {
        Self {
            tokens: BTreeSet::new(),
        }
    }

    pub fn tokens(&self) -> &BTreeSet<String> {
        &self.tokens
    }

    pub fn contains(&self, token: &str) -> bool {
        self.tokens.contains(token)
    }

    pub fn accepts(&self, license: &str) -> bool {
        self.tokens.contains("*") || self.tokens.contains(license)
    }

    pub fn apply_str(&mut self, raw: &str, source: Option<&Path>) -> Result<(), ConfigError> {
        let path = source.unwrap_or_else(|| Path::new("<env>"));
        for token in raw.split_whitespace() {
            let action = parse_license_action(path, 0, token).map_err(|err| {
                ConfigError::validation(path, 0, "ACCEPT_LICENSE", text_state_reason(&err))
            })?;
            match action {
                LicenseAction::Clear => self.tokens.clear(),
                LicenseAction::Deny(removed) => {
                    self.tokens.remove(&removed);
                }
                LicenseAction::Allow(added) => {
                    self.tokens.insert(added);
                }
            }
        }
        Ok(())
    }
}

/// Parsed `MAKEOPTS` value preserving all tokens verbatim.
///
/// **U7** invariant: `-jN` is never capped or truncated (e.g. `-j32` parses as `Some(32)`,
/// even though the UI slider max is 16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakeOpts {
    pub raw: String,
    pub parallel_jobs: Option<usize>,
}

impl Default for MakeOpts {
    fn default() -> Self {
        Self {
            raw: DEFAULT_MAKEOPTS.to_owned(),
            parallel_jobs: Some(DEFAULT_PARALLEL_JOBS),
        }
    }
}

impl MakeOpts {
    pub fn parse(raw: &str, source: Option<&Path>) -> Result<Self, ConfigError> {
        let path = source.unwrap_or_else(|| Path::new("<env>"));
        let mut parallel_jobs = None;
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        let mut i = 0;
        while i < tokens.len() {
            let token = tokens[i];
            let jobs_str = if token == "-j" {
                let next = tokens.get(i + 1).ok_or_else(|| {
                    ConfigError::validation(
                        path,
                        0,
                        "MAKEOPTS",
                        "'-j' flag requires a positive integer job count",
                    )
                })?;
                i += 1;
                Some(*next)
            } else {
                token.strip_prefix("-j")
            };
            if let Some(num_str) = jobs_str {
                let jobs = num_str.parse::<usize>().map_err(|_| {
                    ConfigError::validation(
                        path,
                        0,
                        "MAKEOPTS",
                        format!("invalid '-j' job count '{num_str}'"),
                    )
                })?;
                if jobs == 0 {
                    return Err(ConfigError::validation(
                        path,
                        0,
                        "MAKEOPTS",
                        "'-j' job count must be at least 1",
                    ));
                }
                parallel_jobs = Some(jobs);
            }
            i += 1;
        }
        Ok(Self {
            raw: raw.to_owned(),
            parallel_jobs,
        })
    }

    /// Returns parsed `-jN` without capping, or [`DEFAULT_PARALLEL_JOBS`] if unset.
    pub fn effective_jobs(&self) -> usize {
        self.parallel_jobs.unwrap_or(DEFAULT_PARALLEL_JOBS)
    }
}

/// Fully resolved configuration produced by stacking layers in Portage order:
/// `profile/make.defaults.lua` -> `make.globals.lua` -> `make.conf.lua` ->
/// `package.env` -> process environment.
///
/// `USE` additionally follows [`USE_ORDER`].
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveConfig {
    pub accept_keywords: KeywordSet,
    pub accept_keywords_raw: String,
    pub accept_license: LicenseSet,
    pub accept_license_raw: String,
    pub features: FeatureSet,
    pub features_raw: String,
    pub use_flags: UseFlagSet,
    pub use_flags_raw: String,
    pub use_order: &'static str,
    pub distdir: PathBuf,
    pub distdir_raw: String,
    pub portage_tmpdir: PathBuf,
    pub portage_tmpdir_raw: String,
    pub portage_logdir: PathBuf,
    pub portage_logdir_raw: String,
    pub gentoo_mirrors: Vec<String>,
    pub gentoo_mirrors_raw: String,
    pub mirrors: BTreeMap<String, Vec<String>>,
    /// Only explicit overrides, including empty strings.
    pub build: BTreeMap<String, String>,
    pub makeopts: MakeOpts,
    pub emerge_default_opts: String,
    pub fetchcommand: Option<String>,
    pub resumecommand: Option<String>,
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    /// `DOWNLOAD_RESUME`: resume partial `.part` downloads with HTTP `Range`
    /// (default enabled when unset).
    pub download_resume: Option<bool>,
    /// `DOWNLOAD_AUTO_RETRY_MAX_ATTEMPTS`: automatic retries per download URL
    /// after transient failures (default 3 when unset).
    pub download_auto_retry_max_attempts: Option<u32>,
    /// `DOWNLOAD_RETRY_BACKOFF_MS`: base exponential backoff between download
    /// retries in milliseconds (default 500 when unset).
    pub download_retry_backoff_ms: Option<u64>,
    /// `TLS_CERT_PRIORITY`: `system` (default, OS trust store first) or
    /// `builtin` (bundled Mozilla roots first).
    pub tls_cert_priority: crate::tls_policy::TlsCertPriority,
    /// TLS_EXTRA_CA_CERTS: paths of additional CA certificate files (PEM or
    /// DER) trusted by getter only, on top of the source selected by
    /// TLS_CERT_PRIORITY. Stored as written; array sugar is joined with
    /// newlines so paths containing spaces survive.
    pub tls_extra_ca_certs_raw: String,
    pub winning_source: BTreeMap<String, ConfigSourceRef>,
    pub contributing_sources: BTreeMap<String, Vec<ConfigSourceRef>>,
    pub unknown_variables: Vec<UnknownVariableRecord>,
    pub warnings: Vec<ConfigWarning>,
    pub has_functions: bool,
    pub files_with_functions: Vec<PathBuf>,
}

impl EffectiveConfig {
    /// **C2** invariant: `/etc/portage/mirrors` group `github` never replaces Lua URL rewriting.
    pub fn mirrors_replace_lua_url_rewriting(&self) -> bool {
        false
    }

    /// Returns the ordered URIs registered under an `etc/portage/mirrors` group.
    pub fn mirror_group(&self, group: &str) -> Option<&[String]> {
        self.mirrors.get(group).map(Vec::as_slice)
    }

    /// **C7** invariant: Manifest verification cannot be weakened by `FEATURES`.
    /// Pure local packages are exempt from requiring a Manifest.
    pub fn manifest_required_for_package(&self, is_pure_local: bool) -> bool {
        self.features.manifest_required_for_package(is_pure_local)
    }

    /// Returns the resolved `DISTDIR`, `PORTAGE_TMPDIR`, and `PORTAGE_LOGDIR`.
    pub fn runtime_directories(&self) -> RuntimeDirectories {
        RuntimeDirectories {
            distdir: self.distdir.clone(),
            portage_tmpdir: self.portage_tmpdir.clone(),
            portage_logdir: self.portage_logdir.clone(),
        }
    }
}

/// Evaluates stacked configuration layers into an [`EffectiveConfig`].
///
/// Order from lowest to highest precedence:
/// 1. `profile_layers` (`etc/portage/profile/make.defaults.lua` or directory)
/// 2. `globals_layers` (built-in shipped defaults + optional `usr/share/getter/make.globals.lua`)
/// 3. `make_conf_layers` (`etc/portage/make.conf.lua` or directory)
/// 4. `package_env_layers` (early `package.env` config files, if a package is in scope)
/// 5. `env_layer` (process environment)
///
/// For `USE`, `USE_ORDER` (`env:pkg:conf:defaults:pkginternal:features:repo:env.d`)
/// orders `defaults` (profile) < `conf` (globals + make.conf + package.env) <
/// `pkg` (`package.use`) < `env` (process environment).
/// Per-package overrides resolved from `package.env`, `package.use`,
/// `package.license`, and global `etc/portage/mirrors`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PackageConfigInputs {
    pub package_env_layers: Vec<ConfigLayer>,
    pub pkg_use_tokens: Vec<String>,
    pub pkg_license_tokens: Vec<String>,
    pub mirrors: BTreeMap<String, Vec<String>>,
}

pub fn resolve_effective_config(
    layout: &ConfigLayout,
    profile_layers: &[ConfigLayer],
    globals_layers: &[ConfigLayer],
    make_conf_layers: &[ConfigLayer],
    package_env_layers: &[ConfigLayer],
    pkg_use_tokens: &[String],
    env_layer: Option<&ConfigLayer>,
) -> Result<EffectiveConfig, ConfigError> {
    let inputs = PackageConfigInputs {
        package_env_layers: package_env_layers.to_vec(),
        pkg_use_tokens: pkg_use_tokens.to_vec(),
        pkg_license_tokens: Vec::new(),
        mirrors: BTreeMap::new(),
    };
    resolve_effective_config_for_package(
        layout,
        profile_layers,
        globals_layers,
        make_conf_layers,
        &inputs,
        env_layer,
    )
}

/// Evaluates stacked configuration layers together with per-package
/// `package.env`, `package.use`, `package.license`, and `etc/portage/mirrors`.
///
/// Order from lowest to highest precedence:
/// - Incremental `ACCEPT_KEYWORDS`, `FEATURES`: profile < globals < make.conf < package.env < env
/// - Incremental `ACCEPT_LICENSE`: profile < globals < make.conf < package.env < package.license < env
/// - Incremental `USE` (per fixed `USE_ORDER`): defaults (profile) < conf (globals, make.conf, package.env) < pkg (`package.use`) < env
/// - Non-incremental scalars: last layer that sets a key wins (profile < globals < make.conf < package.env < env)
pub fn resolve_effective_config_for_package(
    layout: &ConfigLayout,
    profile_layers: &[ConfigLayer],
    globals_layers: &[ConfigLayer],
    make_conf_layers: &[ConfigLayer],
    package_inputs: &PackageConfigInputs,
    env_layer: Option<&ConfigLayer>,
) -> Result<EffectiveConfig, ConfigError> {
    let package_env_layers = package_inputs.package_env_layers.as_slice();
    let pkg_use_tokens = package_inputs.pkg_use_tokens.as_slice();
    let pkg_license_tokens = package_inputs.pkg_license_tokens.as_slice();

    let mut all_layers: Vec<&ConfigLayer> = Vec::new();
    all_layers.extend(profile_layers);
    all_layers.extend(globals_layers);
    all_layers.extend(make_conf_layers);
    all_layers.extend(package_env_layers);
    if let Some(env) = env_layer {
        all_layers.push(env);
    }

    // Validate read-only USE_ORDER and collect unknown variables & provenance.
    let mut unknown_variables = Vec::new();
    let mut warnings = Vec::new();
    let mut contributing_sources: BTreeMap<String, Vec<ConfigSourceRef>> = BTreeMap::new();
    let mut winning_source: BTreeMap<String, ConfigSourceRef> = BTreeMap::new();
    let mut files_with_functions: Vec<PathBuf> = Vec::new();

    for layer in &all_layers {
        if layer.values.contains_key("USE_ORDER") {
            let path = layer
                .source
                .clone()
                .unwrap_or_else(|| PathBuf::from("<env>"));
            return Err(ConfigError::validation(
                path,
                0,
                "USE_ORDER",
                format!("USE_ORDER is read-only and fixed to '{USE_ORDER}'"),
            ));
        }
        for (name, value) in &layer.unknown_variables {
            unknown_variables.push(UnknownVariableRecord {
                layer: layer.kind,
                source: layer.source.clone(),
                name: name.clone(),
                value: value.clone(),
            });
            warnings.push(ConfigWarning {
                code: "config.unknown_variable".to_owned(),
                path: layer.source.clone(),
                variable: name.clone(),
                token: None,
                message: format!("unknown configuration variable '{name}'"),
            });
        }
        let source_ref = ConfigSourceRef {
            layer: layer.kind,
            path: layer.source.clone(),
        };
        if layer.has_functions {
            if let Some(path) = &layer.source {
                if !files_with_functions.contains(path) {
                    files_with_functions.push(path.clone());
                }
            }
        }
        for name in layer.values.keys() {
            contributing_sources
                .entry(name.clone())
                .or_default()
                .push(source_ref.clone());
        }
    }
    let has_functions = all_layers.iter().any(|layer| layer.has_functions);

    // Incremental: ACCEPT_KEYWORDS (**C5**: ~beta != ~prerelease; live rejected)
    let mut accept_keywords = KeywordSet::empty();
    let mut accept_keywords_parts = Vec::new();
    for layer in &all_layers {
        if let Some(raw) = layer.values.get("ACCEPT_KEYWORDS") {
            let path = layer
                .source
                .as_deref()
                .unwrap_or_else(|| Path::new("<env>"));
            for token in raw.split_whitespace() {
                let action = parse_keyword_action(path, 0, token).map_err(|err| {
                    ConfigError::validation(path, 0, "ACCEPT_KEYWORDS", text_state_reason(&err))
                })?;
                accept_keywords.apply(action);
            }
            if !raw.trim().is_empty() {
                accept_keywords_parts.push(raw.trim().to_owned());
            }
            winning_source.insert(
                "ACCEPT_KEYWORDS".to_owned(),
                ConfigSourceRef {
                    layer: layer.kind,
                    path: layer.source.clone(),
                },
            );
        }
    }

    // Incremental: ACCEPT_LICENSE (profile < globals < make.conf < package.env < package.license < env)
    let mut accept_license = LicenseSet::empty();
    let mut accept_license_parts = Vec::new();
    for layer in profile_layers
        .iter()
        .chain(globals_layers.iter())
        .chain(make_conf_layers.iter())
        .chain(package_env_layers.iter())
    {
        if let Some(raw) = layer.values.get("ACCEPT_LICENSE") {
            accept_license.apply_str(raw, layer.source.as_deref())?;
            if !raw.trim().is_empty() {
                accept_license_parts.push(raw.trim().to_owned());
            }
            winning_source.insert(
                "ACCEPT_LICENSE".to_owned(),
                ConfigSourceRef {
                    layer: layer.kind,
                    path: layer.source.clone(),
                },
            );
        }
    }
    if !pkg_license_tokens.is_empty() {
        let pkg_license_src = ConfigSourceRef {
            layer: ConfigLayerKind::PackageLicense,
            path: Some(layout.package_license.clone()),
        };
        let mut applied_any = false;
        for raw in pkg_license_tokens {
            accept_license.apply_str(raw, Some(&layout.package_license))?;
            if !raw.trim().is_empty() {
                accept_license_parts.push(raw.trim().to_owned());
                applied_any = true;
            }
        }
        if applied_any {
            contributing_sources
                .entry("ACCEPT_LICENSE".to_owned())
                .or_default()
                .push(pkg_license_src.clone());
            winning_source.insert("ACCEPT_LICENSE".to_owned(), pkg_license_src);
        }
    }
    if let Some(env) = env_layer {
        if let Some(raw) = env.values.get("ACCEPT_LICENSE") {
            accept_license.apply_str(raw, env.source.as_deref())?;
            if !raw.trim().is_empty() {
                accept_license_parts.push(raw.trim().to_owned());
            }
            winning_source.insert(
                "ACCEPT_LICENSE".to_owned(),
                ConfigSourceRef {
                    layer: env.kind,
                    path: env.source.clone(),
                },
            );
        }
    }

    // Incremental: FEATURES (userpriv forced on; unknown warns; **C7** immutable)
    let mut features = FeatureSet::default();
    let mut features_parts = Vec::new();
    for layer in &all_layers {
        if let Some(raw) = layer.values.get("FEATURES") {
            features.apply_layer(raw, layer.source.as_deref(), &mut warnings);
            if !raw.trim().is_empty() {
                features_parts.push(raw.trim().to_owned());
            }
            winning_source.insert(
                "FEATURES".to_owned(),
                ConfigSourceRef {
                    layer: layer.kind,
                    path: layer.source.clone(),
                },
            );
        }
    }
    // Always enforce userpriv even if an empty/clearing layer ran.
    features.tokens.insert("userpriv".to_owned());

    // Incremental: USE following USE_ORDER (defaults < conf < pkg < env).
    let mut use_flags = UseFlagSet::default();
    let mut use_parts = Vec::new();
    // 1. defaults (profile make.defaults.lua)
    for layer in profile_layers {
        apply_use_layer(&mut use_flags, &mut use_parts, layer, &mut winning_source)?;
    }
    // 2. conf (globals, make.conf, package.env)
    for layer in globals_layers
        .iter()
        .chain(make_conf_layers.iter())
        .chain(package_env_layers.iter())
    {
        apply_use_layer(&mut use_flags, &mut use_parts, layer, &mut winning_source)?;
    }
    // 3. pkg (package.use)
    if !pkg_use_tokens.is_empty() {
        let pkg_use_src = ConfigSourceRef {
            layer: ConfigLayerKind::PackageUse,
            path: Some(layout.package_use.clone()),
        };
        let mut applied_any = false;
        for raw in pkg_use_tokens {
            for token in raw.split_whitespace() {
                let action = parse_use_action(&layout.package_use, 0, token).map_err(|err| {
                    ConfigError::validation(&layout.package_use, 0, "USE", text_state_reason(&err))
                })?;
                use_flags.apply(&action);
            }
            if !raw.trim().is_empty() {
                use_parts.push(raw.trim().to_owned());
                applied_any = true;
            }
        }
        if applied_any {
            contributing_sources
                .entry("USE".to_owned())
                .or_default()
                .push(pkg_use_src.clone());
            winning_source.insert("USE".to_owned(), pkg_use_src);
        }
    }
    // 4. env (process environment)
    if let Some(env) = env_layer {
        apply_use_layer(&mut use_flags, &mut use_parts, env, &mut winning_source)?;
    }

    // Non-incremental: last layer that sets a key wins.
    let resolve_scalar =
        |key: &str, winning: &mut BTreeMap<String, ConfigSourceRef>| -> (String, Option<PathBuf>) {
            let mut value = String::new();
            let mut src = None;
            for layer in &all_layers {
                if let Some(v) = layer.values.get(key) {
                    value = v.clone();
                    src = layer.source.clone();
                    winning.insert(
                        key.to_owned(),
                        ConfigSourceRef {
                            layer: layer.kind,
                            path: layer.source.clone(),
                        },
                    );
                }
            }
            (value, src)
        };

    let (distdir_raw, _) = resolve_scalar("DISTDIR", &mut winning_source);
    let distdir = if distdir_raw.trim().is_empty() {
        layout.default_distdir.clone()
    } else {
        PathBuf::from(distdir_raw.trim())
    };

    let (portage_tmpdir_raw, _) = resolve_scalar("PORTAGE_TMPDIR", &mut winning_source);
    let portage_tmpdir = if portage_tmpdir_raw.trim().is_empty() {
        layout.default_tmpdir.clone()
    } else {
        PathBuf::from(portage_tmpdir_raw.trim())
    };

    let (portage_logdir_raw, _) = resolve_scalar("PORTAGE_LOGDIR", &mut winning_source);
    let portage_logdir = if portage_logdir_raw.trim().is_empty() {
        layout.default_logdir.clone()
    } else {
        PathBuf::from(portage_logdir_raw.trim())
    };

    let (gentoo_mirrors_raw, _) = resolve_scalar("GENTOO_MIRRORS", &mut winning_source);
    let gentoo_mirrors: Vec<String> = gentoo_mirrors_raw
        .split_whitespace()
        .map(str::to_owned)
        .collect();

    let mut build = BTreeMap::new();
    for &key in BUILD_VARIABLES {
        if contributing_sources.contains_key(key) {
            let (value, _) = resolve_scalar(key, &mut winning_source);
            build.insert(key.to_owned(), value);
        }
    }

    let (makeopts_raw, makeopts_src) = resolve_scalar("MAKEOPTS", &mut winning_source);
    let makeopts = MakeOpts::parse(&makeopts_raw, makeopts_src.as_deref())?;

    let (emerge_default_opts, _) = resolve_scalar("EMERGE_DEFAULT_OPTS", &mut winning_source);
    let (fetchcommand_raw, _) = resolve_scalar("FETCHCOMMAND", &mut winning_source);
    let (resumecommand_raw, _) = resolve_scalar("RESUMECOMMAND", &mut winning_source);
    let (http_proxy_raw, _) = resolve_scalar("http_proxy", &mut winning_source);
    let (https_proxy_raw, _) = resolve_scalar("https_proxy", &mut winning_source);
    let (download_resume_raw, _) = resolve_scalar("DOWNLOAD_RESUME", &mut winning_source);
    let (download_retries_raw, _) =
        resolve_scalar("DOWNLOAD_AUTO_RETRY_MAX_ATTEMPTS", &mut winning_source);
    let (download_backoff_raw, _) =
        resolve_scalar("DOWNLOAD_RETRY_BACKOFF_MS", &mut winning_source);
    let (tls_cert_priority_raw, _) = resolve_scalar("TLS_CERT_PRIORITY", &mut winning_source);
    let tls_cert_priority =
        crate::tls_policy::TlsCertPriority::parse(&tls_cert_priority_raw).unwrap_or_default();
    let (tls_extra_ca_certs_raw, _) = resolve_scalar("TLS_EXTRA_CA_CERTS", &mut winning_source);
    let download_resume = match download_resume_raw.trim().to_ascii_lowercase().as_str() {
        "" => None,
        "0" | "false" | "no" | "off" => Some(false),
        _ => Some(true),
    };

    Ok(EffectiveConfig {
        accept_keywords,
        accept_keywords_raw: accept_keywords_parts.join(" "),
        accept_license,
        accept_license_raw: accept_license_parts.join(" "),
        features,
        features_raw: features_parts.join(" "),
        use_flags,
        use_flags_raw: use_parts.join(" "),
        use_order: USE_ORDER,
        distdir,
        distdir_raw,
        portage_tmpdir,
        portage_tmpdir_raw,
        portage_logdir,
        portage_logdir_raw,
        gentoo_mirrors,
        gentoo_mirrors_raw,
        mirrors: package_inputs.mirrors.clone(),
        build,
        makeopts,
        emerge_default_opts,
        fetchcommand: non_empty_string(fetchcommand_raw),
        resumecommand: non_empty_string(resumecommand_raw),
        http_proxy: non_empty_string(http_proxy_raw),
        https_proxy: non_empty_string(https_proxy_raw),
        download_resume,
        download_auto_retry_max_attempts: download_retries_raw.trim().parse::<u32>().ok(),
        download_retry_backoff_ms: download_backoff_raw.trim().parse::<u64>().ok(),
        tls_cert_priority,
        tls_extra_ca_certs_raw,
        winning_source,
        contributing_sources,
        unknown_variables,
        warnings,
        has_functions,
        files_with_functions,
    })
}

fn apply_use_layer(
    use_flags: &mut UseFlagSet,
    use_parts: &mut Vec<String>,
    layer: &ConfigLayer,
    winning_source: &mut BTreeMap<String, ConfigSourceRef>,
) -> Result<(), ConfigError> {
    let Some(raw) = layer.values.get("USE") else {
        return Ok(());
    };
    let path = layer
        .source
        .as_deref()
        .unwrap_or_else(|| Path::new("<env>"));
    for token in raw.split_whitespace() {
        let action = parse_use_action(path, 0, token)
            .map_err(|err| ConfigError::validation(path, 0, "USE", text_state_reason(&err)))?;
        use_flags.apply(&action);
    }
    if !raw.trim().is_empty() {
        use_parts.push(raw.trim().to_owned());
    }
    winning_source.insert(
        "USE".to_owned(),
        ConfigSourceRef {
            layer: layer.kind,
            path: layer.source.clone(),
        },
    );
    Ok(())
}

fn non_empty_string(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn text_state_reason(err: &TextStateError) -> String {
    match err {
        TextStateError::Parse { reason, .. } | TextStateError::Validation { reason, .. } => {
            reason.clone()
        }
        other => other.to_string(),
    }
}

/// Collects Lua config files for a file-or-directory entry (e.g. `make.conf.lua`
/// or `make.conf/`).
///
/// If both the file and directory exist simultaneously, returns
/// [`ConfigError::Conflict`]. Inside a directory, skips names starting with `.`
/// or ending with `~` and non-`.lua` files, sorting lexically by file name.
pub fn collect_lua_entry_files(
    file_path: &Path,
    dir_path: &Path,
) -> Result<Vec<PathBuf>, ConfigError> {
    let file_exists = file_path.exists();
    let dir_exists = dir_path.exists();
    if file_exists && dir_exists {
        return Err(ConfigError::Conflict {
            message: format!(
                "both {} and {} exist; keep only the file or the directory",
                file_path.display(),
                dir_path.display()
            ),
        });
    }
    if file_exists {
        let meta = fs::metadata(file_path).map_err(|source| ConfigError::Read {
            path: file_path.to_path_buf(),
            source,
        })?;
        if !meta.is_file() {
            return Err(ConfigError::Conflict {
                message: format!("{} exists but is not a regular file", file_path.display()),
            });
        }
        return Ok(vec![file_path.to_path_buf()]);
    }
    if dir_exists {
        let meta = fs::metadata(dir_path).map_err(|source| ConfigError::Read {
            path: dir_path.to_path_buf(),
            source,
        })?;
        if !meta.is_dir() {
            return Err(ConfigError::Conflict {
                message: format!("{} exists but is not a directory", dir_path.display()),
            });
        }
        let mut members: Vec<(String, PathBuf)> = Vec::new();
        let read_dir = fs::read_dir(dir_path).map_err(|source| ConfigError::Read {
            path: dir_path.to_path_buf(),
            source,
        })?;
        for entry in read_dir {
            let entry = entry.map_err(|source| ConfigError::Read {
                path: dir_path.to_path_buf(),
                source,
            })?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if is_ignored_portage_member(name_str) {
                continue;
            }
            let entry_path = entry.path();
            if entry_path.extension().and_then(|ext| ext.to_str()) != Some("lua") {
                continue;
            }
            let entry_meta = fs::metadata(&entry_path).map_err(|source| ConfigError::Read {
                path: entry_path.clone(),
                source,
            })?;
            if entry_meta.is_file() {
                members.push((name_str.to_owned(), entry_path));
            }
        }
        members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        return Ok(members.into_iter().map(|(_, path)| path).collect());
    }
    Ok(Vec::new())
}

/// Extracts a 1-based line number from a Lua syntax/runtime error message
/// such as `[string "make.conf.lua"]:4: unexpected symbol`.
pub fn extract_lua_error_line(message: &str) -> Option<usize> {
    let after_bracket = message.find("]:").map(|idx| &message[idx + 2..])?;
    let digits: String = after_bracket
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<usize>().ok()
}

/// Converts a [`TextStateError`] into a [`ConfigError`] while preserving file
/// path and line number context.
pub fn text_state_error_to_config_error(err: TextStateError) -> ConfigError {
    match err {
        TextStateError::Read { path, source } => ConfigError::Read { path, source },
        TextStateError::Parse { path, line, reason } => ConfigError::parse(path, line, reason),
        TextStateError::Validation { path, line, reason } => {
            if reason.contains("exist; keep only the file or the directory") {
                ConfigError::Conflict { message: reason }
            } else {
                ConfigError::validation(path, line, "text_state", reason)
            }
        }
        other => ConfigError::Conflict {
            message: other.to_string(),
        },
    }
}

/// Loads `etc/portage/package.env` (file or directory, POSIX lexical order).
pub fn load_package_env_document(layout: &ConfigLayout) -> Result<PackageEnvDocument, ConfigError> {
    PackageEnvDocument::load(&layout.package_env).map_err(text_state_error_to_config_error)
}

/// Loads `etc/portage/package.use` (file or directory, POSIX lexical order).
pub fn load_package_use_document(layout: &ConfigLayout) -> Result<PackageUseDocument, ConfigError> {
    PackageUseDocument::load(&layout.package_use).map_err(text_state_error_to_config_error)
}

/// Loads `etc/portage/package.license` (file or directory, POSIX lexical order).
pub fn load_package_license_document(
    layout: &ConfigLayout,
) -> Result<PackageLicenseDocument, ConfigError> {
    PackageLicenseDocument::load(&layout.package_license).map_err(text_state_error_to_config_error)
}

/// Loads `etc/portage/mirrors` (file or directory, POSIX lexical order).
pub fn load_mirrors_document(layout: &ConfigLayout) -> Result<MirrorsDocument, ConfigError> {
    MirrorsDocument::load(&layout.mirrors).map_err(text_state_error_to_config_error)
}

/// Validates that an env name referenced by `etc/portage/package.env` does not
/// collide with late per-package hook files (`env/<package-id>.lua` or
/// `env/<package-id>-<version>.lua`, no slots), and resolves to an existing
/// regular file under `env_dir`.
#[allow(clippy::too_many_arguments)]
pub fn validate_package_env_target(
    env_dir: &Path,
    entry_atom_package_id: &PackageId,
    entry_atom_version: Option<&str>,
    target_package_id: &PackageId,
    target_version: Option<&str>,
    env_name: &str,
    source_path: &Path,
    line: usize,
) -> Result<PathBuf, ConfigError> {
    if env_name.contains(':') {
        return Err(ConfigError::Conflict {
            message: format!(
                "{}:{}: package.env reference '{env_name}' uses ':' slot syntax; late slot env files are not supported",
                source_path.display(),
                line
            ),
        });
    }
    validate_env_name(source_path, line, env_name).map_err(|err| {
        ConfigError::validation(source_path, line, "package.env", text_state_reason(&err))
    })?;

    let target_pkg_str = target_package_id.to_string();
    let entry_pkg_str = entry_atom_package_id.to_string();
    let target_ver_name = target_version.map(|v| format!("{target_pkg_str}-{v}"));
    let entry_ver_name = entry_atom_version.map(|v| format!("{entry_pkg_str}-{v}"));

    let collides_with_late_hook = env_name == target_pkg_str
        || env_name == entry_pkg_str
        || target_ver_name.as_deref() == Some(env_name)
        || entry_ver_name.as_deref() == Some(env_name);
    if collides_with_late_hook {
        return Err(ConfigError::Conflict {
            message: format!(
                "{}:{}: package.env cannot select late hook file 'env/{env_name}.lua' (early config env files and late env/<package-id>[-<version>].lua hook files must stay separate)",
                source_path.display(),
                line
            ),
        });
    }

    let file_path = env_dir.join(format!("{env_name}.lua"));
    if !file_path.exists() {
        return Err(ConfigError::validation(
            source_path,
            line,
            "package.env",
            format!(
                "referenced env file '{}' does not exist",
                file_path.display()
            ),
        ));
    }
    let meta = fs::metadata(&file_path).map_err(|source| ConfigError::Read {
        path: file_path.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ConfigError::Conflict {
            message: format!(
                "{}:{}: package.env target '{}' exists but is not a regular file",
                source_path.display(),
                line,
                file_path.display()
            ),
        });
    }
    Ok(file_path)
}

/// Resolves all matching `package.env` references for a target package into
/// ordered `etc/portage/env/<name>.lua` file paths, enforcing early-vs-late
/// separation and rejecting missing or non-regular targets.
pub fn resolve_package_env_paths(
    layout: &ConfigLayout,
    package_env: &PackageEnvDocument,
    package_id: &PackageId,
    version: Option<&str>,
    repository: Option<&RepositoryId>,
) -> Result<Vec<PathBuf>, ConfigError> {
    let mut paths = Vec::new();
    for (entry, env_name) in package_env.matching_refs(package_id, version, repository) {
        let resolved = validate_package_env_target(
            &layout.env_dir,
            &entry.atom.package_id,
            entry.atom.version.as_deref(),
            package_id,
            version,
            env_name,
            &entry.source_path,
            entry.line,
        )?;
        paths.push(resolved);
    }
    Ok(paths)
}

/// Idempotent migration identifier for copying legacy `downloads/` files into `DISTDIR`.
pub const DISTDIR_MIGRATION_ID: &str = "downloads-to-distdir-v1";

/// Resolved runtime directories derived from `EffectiveConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDirectories {
    pub distdir: PathBuf,
    pub portage_tmpdir: PathBuf,
    pub portage_logdir: PathBuf,
}

/// Structured report persisted at `var/lib/getter/migrations/downloads-to-distdir-v1.report`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistdirMigrationReport {
    pub migration_id: String,
    pub source: PathBuf,
    pub destination: PathBuf,
    pub migrated_files: Vec<String>,
    pub skipped_existing: Vec<String>,
    pub distdir_matches_legacy: bool,
    pub skipped: bool,
}

/// Loads effective configuration using Lua when the `lua` feature is enabled, or
/// falls back safely to shipped defaults + validated text-state files + process env
/// when `lua` is disabled (emitting a `config.lua_disabled` warning if Lua files exist).
pub fn load_runtime_effective_config(data_dir: &Path) -> Result<EffectiveConfig, ConfigError> {
    #[cfg(feature = "lua")]
    {
        crate::config_lua::load_effective_config(data_dir)
    }
    #[cfg(not(feature = "lua"))]
    {
        let env_layer = env_layer_from_process();
        load_non_lua_effective_config(data_dir, None, Some(&env_layer))
    }
}

/// Like [`load_runtime_effective_config`], using an explicit env map.
pub fn load_runtime_effective_config_with_env(
    data_dir: &Path,
    env_vars: &BTreeMap<String, String>,
) -> Result<EffectiveConfig, ConfigError> {
    #[cfg(feature = "lua")]
    {
        crate::config_lua::load_effective_config_with_env(data_dir, env_vars)
    }
    #[cfg(not(feature = "lua"))]
    {
        let env_layer = env_layer_from_map(env_vars);
        load_non_lua_effective_config(data_dir, None, Some(&env_layer))
    }
}

/// Loads effective configuration for a specific package using Lua when enabled,
/// or safe non-Lua fallback otherwise.
pub fn load_runtime_effective_config_for_package(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    repository: Option<&RepositoryId>,
) -> Result<EffectiveConfig, ConfigError> {
    #[cfg(feature = "lua")]
    {
        crate::config_lua::load_effective_config_for_package(
            data_dir, package_id, version, repository,
        )
    }
    #[cfg(not(feature = "lua"))]
    {
        let env_layer = env_layer_from_process();
        load_non_lua_effective_config(
            data_dir,
            Some((package_id, version, repository)),
            Some(&env_layer),
        )
    }
}

/// Like [`load_runtime_effective_config_for_package`], using an explicit env map.
pub fn load_runtime_effective_config_for_package_with_env(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    repository: Option<&RepositoryId>,
    env_vars: &BTreeMap<String, String>,
) -> Result<EffectiveConfig, ConfigError> {
    #[cfg(feature = "lua")]
    {
        crate::config_lua::load_effective_config_for_package_with_env(
            data_dir, package_id, version, repository, env_vars,
        )
    }
    #[cfg(not(feature = "lua"))]
    {
        let env_layer = env_layer_from_map(env_vars);
        load_non_lua_effective_config(
            data_dir,
            Some((package_id, version, repository)),
            Some(&env_layer),
        )
    }
}

#[cfg(not(feature = "lua"))]
fn load_non_lua_effective_config(
    data_dir: &Path,
    package: Option<(&PackageId, Option<&str>, Option<&RepositoryId>)>,
    env_layer: Option<&ConfigLayer>,
) -> Result<EffectiveConfig, ConfigError> {
    let layout = ConfigLayout::new(data_dir);
    let globals = vec![shipped_globals_layer()];
    let mirrors = load_mirrors_document(&layout)?.groups();
    let (pkg_use_tokens, pkg_license_tokens) = match package {
        Some((pkg_id, version, repo)) => {
            let use_doc = load_package_use_document(&layout)?;
            let lic_doc = load_package_license_document(&layout)?;
            (
                use_doc.matching_action_tokens(pkg_id, version, repo),
                lic_doc.matching_action_tokens(pkg_id, version, repo),
            )
        }
        None => (Vec::new(), Vec::new()),
    };
    let inputs = PackageConfigInputs {
        package_env_layers: Vec::new(),
        pkg_use_tokens,
        pkg_license_tokens,
        mirrors,
    };
    let mut cfg =
        resolve_effective_config_for_package(&layout, &[], &globals, &[], &inputs, env_layer)?;
    let lua_paths = [
        &layout.profile_make_defaults,
        &layout.profile_make_defaults_dir,
        &layout.make_globals,
        &layout.make_conf,
        &layout.make_conf_dir,
        &layout.package_env,
    ];
    for path in lua_paths {
        if path.exists() {
            cfg.warnings.push(ConfigWarning {
                code: "config.lua_disabled".to_owned(),
                path: Some(path.clone()),
                variable: String::new(),
                token: None,
                message: format!(
                    "configuration file {} was not evaluated because getter was built without the 'lua' feature",
                    path.display()
                ),
            });
        }
    }
    Ok(cfg)
}

/// Safely and idempotently migrates files from legacy `{data_dir}/downloads/`
/// into `effective.distdir`.
///
/// Safety guarantees:
/// - Never overwrites an existing file in `DISTDIR` (uses `create_new(true)`).
/// - Never deletes source files from `downloads/`.
/// - Skips completely if the `downloads-to-distdir-v1` stamp already exists or
///   if `downloads/` does not exist.
/// - Records `var/lib/getter/migrations/downloads-to-distdir-v1` and `.report`
///   atomically once migration runs.
pub fn migrate_downloads_to_distdir(
    data_dir: &Path,
    effective: &EffectiveConfig,
) -> Result<DistdirMigrationReport, ConfigError> {
    let state_layout = TextStateLayout::new(data_dir);
    let source = data_dir.join("downloads");
    let destination = effective.distdir.clone();
    if has_migration_stamp(&state_layout, DISTDIR_MIGRATION_ID) {
        return Ok(DistdirMigrationReport {
            migration_id: DISTDIR_MIGRATION_ID.to_owned(),
            source,
            destination,
            migrated_files: Vec::new(),
            skipped_existing: Vec::new(),
            distdir_matches_legacy: false,
            skipped: true,
        });
    }
    if !source.is_dir() {
        return Ok(DistdirMigrationReport {
            migration_id: DISTDIR_MIGRATION_ID.to_owned(),
            source,
            destination,
            migrated_files: Vec::new(),
            skipped_existing: Vec::new(),
            distdir_matches_legacy: false,
            skipped: true,
        });
    }
    let matches_legacy = paths_refer_to_same_location(&source, &destination);
    let mut migrated_files = Vec::new();
    let mut skipped_existing = Vec::new();
    if !matches_legacy {
        copy_missing_files_recursively(
            &source,
            &source,
            &destination,
            &mut migrated_files,
            &mut skipped_existing,
        )?;
        migrated_files.sort();
        skipped_existing.sort();
    }
    let report = DistdirMigrationReport {
        migration_id: DISTDIR_MIGRATION_ID.to_owned(),
        source,
        destination,
        migrated_files,
        skipped_existing,
        distdir_matches_legacy: matches_legacy,
        skipped: false,
    };
    let report_json =
        serde_json::to_string_pretty(&report).map_err(|err| ConfigError::Conflict {
            message: format!("failed to serialize distdir migration report: {err}"),
        })?;
    write_migration_record_stamp(
        &state_layout,
        DISTDIR_MIGRATION_ID,
        "downloads-to-distdir",
        &report_json,
    )
    .map_err(|err| ConfigError::Conflict {
        message: format!("failed to write distdir migration stamp: {err}"),
    })?;
    Ok(report)
}

fn paths_refer_to_same_location(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn copy_missing_files_recursively(
    root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    migrated: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<(), ConfigError> {
    let entries = fs::read_dir(src_dir).map_err(|source| ConfigError::Read {
        path: src_dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| ConfigError::Read {
            path: src_dir.to_path_buf(),
            source,
        })?;
        let src_path = entry.path();
        let file_type = entry.file_type().map_err(|source| ConfigError::Read {
            path: src_path.clone(),
            source,
        })?;
        let rel = src_path
            .strip_prefix(root)
            .unwrap_or(&src_path)
            .to_path_buf();
        let dst_path = dst_dir.join(&rel);
        if file_type.is_dir() {
            copy_missing_files_recursively(root, &src_path, dst_dir, migrated, skipped)?;
        } else if file_type.is_file() {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if dst_path.exists() {
                skipped.push(rel_str);
                continue;
            }
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent).map_err(|source| ConfigError::Read {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst_path)
            {
                Ok(mut out) => {
                    let mut input =
                        fs::File::open(&src_path).map_err(|source| ConfigError::Read {
                            path: src_path.clone(),
                            source,
                        })?;
                    io::copy(&mut input, &mut out).map_err(|source| ConfigError::Read {
                        path: dst_path.clone(),
                        source,
                    })?;
                    out.sync_all().map_err(|source| ConfigError::Read {
                        path: dst_path.clone(),
                        source,
                    })?;
                    migrated.push(rel_str);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    skipped.push(rel_str);
                }
                Err(source) => {
                    return Err(ConfigError::Read {
                        path: dst_path,
                        source,
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_storage::text_state::KeywordToken;

    fn test_layout(root: &Path) -> ConfigLayout {
        ConfigLayout::new(root)
    }

    #[test]
    fn shipped_defaults_resolve_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let cfg = resolve_effective_config(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[],
            &[],
            &[],
            None,
        )
        .unwrap();

        assert!(cfg.accept_keywords.accepts(KeywordToken::Stable));
        assert!(!cfg.accept_keywords.accepts(KeywordToken::Beta));
        assert!(!cfg.accept_keywords.accepts(KeywordToken::Prerelease));
        assert!(cfg.accept_license.accepts("MIT"));
        assert!(cfg.features.contains("userpriv"));
        assert!(!cfg.features.allows_manifest_bypass());
        assert!(cfg.manifest_required_for_package(false));
        assert!(!cfg.manifest_required_for_package(true));
        assert!(!cfg.mirrors_replace_lua_url_rewriting());
        assert_eq!(cfg.use_order, USE_ORDER);
        assert_eq!(cfg.distdir, dir.path().join("var/cache/distfiles"));
        assert_eq!(cfg.portage_tmpdir, dir.path().join("var/tmp"));
        assert_eq!(cfg.portage_logdir, dir.path().join("var/log/portage"));
        assert_eq!(cfg.makeopts.raw, "-j4");
        assert_eq!(cfg.makeopts.effective_jobs(), 4);
        assert!(cfg.gentoo_mirrors.is_empty());
        assert!(cfg.http_proxy.is_none());
        assert!(cfg.https_proxy.is_none());
        assert!(cfg.fetchcommand.is_none());
        assert!(cfg.resumecommand.is_none());
        assert!(cfg.warnings.is_empty());
    }

    #[test]
    fn incremental_stacking_and_precedence_match_portage() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());

        let mut profile = ConfigLayer::new(ConfigLayerKind::Profile, Some("profile.lua".into()));
        profile.set_value("ACCEPT_KEYWORDS", "stable ~beta");
        profile.set_value("USE", "alpha beta");
        profile.set_value("MAKEOPTS", "-j2");

        let globals = shipped_globals_layer();

        let mut make_conf =
            ConfigLayer::new(ConfigLayerKind::MakeConf, Some("make.conf.lua".into()));
        make_conf.set_value("ACCEPT_KEYWORDS", "-~beta ~prerelease");
        make_conf.set_value("ACCEPT_LICENSE", "-* @FREE Apache-2.0");
        make_conf.set_value("FEATURES", "test -userpriv custom-flag");
        make_conf.set_value("USE", "-alpha gamma");
        make_conf.set_value("DISTDIR", "/custom/distfiles");
        make_conf.set_value("GENTOO_MIRRORS", "https://m1.example https://m2.example");
        make_conf.set_value("MAKEOPTS", "-j32 -l8");
        make_conf.set_value("FETCHCOMMAND", "curl -o ${FILE} ${URI}");
        make_conf.set_value("http_proxy", "http://127.0.0.1:8080");

        let mut pkg_env = ConfigLayer::new(ConfigLayerKind::PackageEnv, Some("env/pkg.lua".into()));
        pkg_env.set_value("ACCEPT_KEYWORDS", "~beta");

        let mut env_vars = BTreeMap::new();
        env_vars.insert("http_proxy".to_owned(), "http://proxy.env:3128".to_owned());
        env_vars.insert("USE".to_owned(), "-gamma envflag".to_owned());
        let env = env_layer_from_map(&env_vars);

        let cfg = resolve_effective_config(
            &layout,
            &[profile],
            &[globals],
            &[make_conf],
            &[pkg_env],
            &["pkgflag".to_owned()],
            Some(&env),
        )
        .unwrap();

        // C5: ~beta and ~prerelease are independent channels.
        assert!(cfg.accept_keywords.accepts(KeywordToken::Stable));
        assert!(cfg.accept_keywords.accepts(KeywordToken::Prerelease));
        assert!(cfg.accept_keywords.accepts(KeywordToken::Beta));

        assert!(!cfg.accept_license.accepts("MIT"));
        assert!(cfg.accept_license.contains("@FREE"));
        assert!(cfg.accept_license.accepts("Apache-2.0"));

        // FEATURES: userpriv forced on even after -userpriv; custom-flag kept & warned.
        assert!(cfg.features.contains("userpriv"));
        assert!(cfg.features.contains("test"));
        assert!(cfg.features.contains("custom-flag"));
        assert!(cfg.features.unknown_tokens().contains("custom-flag"));
        assert!(cfg
            .warnings
            .iter()
            .any(|w| w.code == "config.feature_userpriv_forced"));
        assert!(cfg.warnings.iter().any(
            |w| w.code == "config.feature_unknown" && w.token.as_deref() == Some("custom-flag")
        ));
        // C7: Manifest checks stay immutable.
        assert!(!cfg.features.allows_manifest_bypass());
        assert!(cfg.manifest_required_for_package(false));
        assert!(!cfg.manifest_required_for_package(true));

        // U7: -j32 is NOT truncated to 16, and -l8 is preserved.
        assert_eq!(cfg.makeopts.raw, "-j32 -l8");
        assert_eq!(cfg.makeopts.effective_jobs(), 32);

        // Non-incremental precedence: env overrides make.conf.
        assert_eq!(cfg.http_proxy.as_deref(), Some("http://proxy.env:3128"));
        assert_eq!(
            cfg.winning_source.get("http_proxy").map(|s| s.layer),
            Some(ConfigLayerKind::Env)
        );
        assert_eq!(cfg.distdir, PathBuf::from("/custom/distfiles"));
        assert_eq!(
            cfg.gentoo_mirrors,
            vec!["https://m1.example", "https://m2.example"]
        );
        assert_eq!(cfg.fetchcommand.as_deref(), Some("curl -o ${FILE} ${URI}"));

        // USE_ORDER: defaults < conf < pkg < env.
        assert!(!cfg.use_flags.is_enabled("alpha"));
        assert!(cfg.use_flags.is_enabled("beta"));
        assert!(!cfg.use_flags.is_enabled("gamma"));
        assert!(cfg.use_flags.is_enabled("pkgflag"));
        assert!(cfg.use_flags.is_enabled("envflag"));
    }

    #[test]
    fn reject_live_as_accept_keywords_token_and_use_order_override() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());

        let mut bad_kw = ConfigLayer::new(ConfigLayerKind::MakeConf, Some("make.conf.lua".into()));
        bad_kw.set_value("ACCEPT_KEYWORDS", "live");
        let err = resolve_effective_config(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[bad_kw],
            &[],
            &[],
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("live"));

        let mut bad_order =
            ConfigLayer::new(ConfigLayerKind::MakeConf, Some("make.conf.lua".into()));
        bad_order.set_value("USE_ORDER", "conf:env");
        let err = resolve_effective_config(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[bad_order],
            &[],
            &[],
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("USE_ORDER"));
    }

    #[test]
    fn c5_beta_and_prerelease_do_not_imply_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());

        let mut mc = ConfigLayer::new(ConfigLayerKind::MakeConf, None);
        mc.set_value("ACCEPT_KEYWORDS", "-* ~prerelease");
        let cfg = resolve_effective_config(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[mc],
            &[],
            &[],
            None,
        )
        .unwrap();
        assert!(cfg.accept_keywords.accepts(KeywordToken::Prerelease));
        assert!(!cfg.accept_keywords.accepts(KeywordToken::Beta));
        assert!(!cfg.accept_keywords.accepts(KeywordToken::Stable));
    }

    #[test]
    fn features_clear_still_forces_userpriv() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());

        let mut mc = ConfigLayer::new(ConfigLayerKind::MakeConf, None);
        mc.set_value("FEATURES", "-*");
        let cfg = resolve_effective_config(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[mc],
            &[],
            &[],
            None,
        )
        .unwrap();
        assert!(cfg.features.contains("userpriv"));
    }

    #[test]
    fn makeopts_validation_rejects_zero_and_non_numeric() {
        assert!(MakeOpts::parse("-j0", None).is_err());
        assert!(MakeOpts::parse("-jabc", None).is_err());
        assert!(MakeOpts::parse("-j", None).is_err());
        assert_eq!(MakeOpts::parse("-j 12", None).unwrap().effective_jobs(), 12);
        assert_eq!(
            MakeOpts::parse("-pipe -O2", None).unwrap().parallel_jobs,
            None
        );
        assert_eq!(
            MakeOpts::parse("-pipe -O2", None).unwrap().effective_jobs(),
            4
        );
    }

    #[test]
    fn unknown_variables_do_not_fail_load_and_are_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let mut mc = ConfigLayer::new(ConfigLayerKind::MakeConf, Some("make.conf.lua".into()));
        mc.unknown_variables.insert(
            "MY_CUSTOM".to_owned(),
            ConfigRawValue::String("hello".to_owned()),
        );

        let cfg = resolve_effective_config(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[mc],
            &[],
            &[],
            None,
        )
        .unwrap();
        assert_eq!(cfg.unknown_variables.len(), 1);
        assert_eq!(cfg.unknown_variables[0].name, "MY_CUSTOM");
        assert!(cfg
            .warnings
            .iter()
            .any(|w| w.code == "config.unknown_variable" && w.variable == "MY_CUSTOM"));
    }

    #[test]
    fn collect_lua_entry_files_handles_dir_order_ignores_and_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("make.conf.lua");
        let dir_path = dir.path().join("make.conf");

        assert!(collect_lua_entry_files(&file_path, &dir_path)
            .unwrap()
            .is_empty());

        fs::create_dir(&dir_path).unwrap();
        fs::write(dir_path.join("20-second.lua"), "").unwrap();
        fs::write(dir_path.join("10-first.lua"), "").unwrap();
        fs::write(dir_path.join(".hidden.lua"), "").unwrap();
        fs::write(dir_path.join("backup.lua~"), "").unwrap();
        fs::write(dir_path.join("readme.txt"), "").unwrap();

        let files = collect_lua_entry_files(&file_path, &dir_path).unwrap();
        let names: Vec<_> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(names, vec!["10-first.lua", "20-second.lua"]);

        fs::write(&file_path, "").unwrap();
        assert!(matches!(
            collect_lua_entry_files(&file_path, &dir_path),
            Err(ConfigError::Conflict { .. })
        ));
    }

    #[test]
    fn extract_lua_error_line_parses_standard_messages() {
        assert_eq!(
            extract_lua_error_line("[string \"etc/portage/make.conf.lua\"]:12: unexpected symbol"),
            Some(12)
        );
        assert_eq!(extract_lua_error_line("no line number here"), None);
    }

    #[test]
    fn package_env_separation_rejects_late_hook_paths_slots_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let layout = ConfigLayout::new(dir.path());
        fs::create_dir_all(layout.env_dir.join("android/app")).unwrap();
        fs::write(layout.env_dir.join("custom.lua"), "MAKEOPTS = \"-j8\"\n").unwrap();
        fs::write(
            layout.env_dir.join("android/app/org.example.lua"),
            "function pre_pkg_pretend(ctx) end\n",
        )
        .unwrap();
        fs::write(
            layout.env_dir.join("android/app/org.example-1.2.3.lua"),
            "function pre_pkg_pretend(ctx) end\n",
        )
        .unwrap();
        fs::create_dir_all(layout.env_dir.join("dir_target.lua")).unwrap();

        let pkg_id: PackageId = "android/app/org.example".parse().unwrap();

        // Early config name succeeds even when a separate late hook file exists.
        let ok_path = validate_package_env_target(
            &layout.env_dir,
            &pkg_id,
            None,
            &pkg_id,
            Some("1.2.3"),
            "custom",
            Path::new("etc/portage/package.env"),
            1,
        )
        .unwrap();
        assert_eq!(ok_path, layout.env_dir.join("custom.lua"));

        // Direct collision with env/<package-id>.lua is rejected.
        let err = validate_package_env_target(
            &layout.env_dir,
            &pkg_id,
            None,
            &pkg_id,
            Some("1.2.3"),
            "android/app/org.example",
            Path::new("etc/portage/package.env"),
            2,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));

        // Direct collision with env/<package-id>-<version>.lua is rejected.
        let err = validate_package_env_target(
            &layout.env_dir,
            &pkg_id,
            None,
            &pkg_id,
            Some("1.2.3"),
            "android/app/org.example-1.2.3",
            Path::new("etc/portage/package.env"),
            3,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));

        // Slot syntax is rejected.
        let err = validate_package_env_target(
            &layout.env_dir,
            &pkg_id,
            None,
            &pkg_id,
            Some("1.2.3"),
            "android/app/org.example:0",
            Path::new("etc/portage/package.env"),
            4,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));

        // Missing file is rejected with validation error.
        let err = validate_package_env_target(
            &layout.env_dir,
            &pkg_id,
            None,
            &pkg_id,
            None,
            "missing",
            Path::new("etc/portage/package.env"),
            5,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Validation { line: 5, .. }));

        // Directory target where regular file expected is rejected.
        let err = validate_package_env_target(
            &layout.env_dir,
            &pkg_id,
            None,
            &pkg_id,
            None,
            "dir_target",
            Path::new("etc/portage/package.env"),
            6,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }));
    }

    #[test]
    fn resolve_effective_config_for_package_stacks_license_use_mirrors_and_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let layout = ConfigLayout::new(dir.path());

        let mut make_conf =
            ConfigLayer::new(ConfigLayerKind::MakeConf, Some(layout.make_conf.clone()));
        make_conf.set_value("ACCEPT_KEYWORDS", "stable ~prerelease");
        make_conf.set_value("ACCEPT_LICENSE", "-* @FREE");
        make_conf.set_value("FEATURES", "userpriv unknown-features-warn custom-feat");
        make_conf.set_value("USE", "from_conf shared");
        make_conf.set_value("MAKEOPTS", "-j32");

        let mut pkg_env = ConfigLayer::new(
            ConfigLayerKind::PackageEnv,
            Some(layout.env_dir.join("override.lua")),
        );
        pkg_env.set_value("ACCEPT_LICENSE", "BSD");
        pkg_env.set_value("USE", "-shared from_pkg_env");

        let mut mirrors = BTreeMap::new();
        mirrors.insert(
            "github".to_owned(),
            vec!["https://ghproxy.example/".to_owned()],
        );

        let inputs = PackageConfigInputs {
            package_env_layers: vec![pkg_env],
            pkg_use_tokens: vec!["-from_conf pkg_flag".to_owned()],
            pkg_license_tokens: vec!["-BSD Apache-2.0".to_owned()],
            mirrors,
        };

        let cfg = resolve_effective_config_for_package(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[make_conf],
            &inputs,
            None,
        )
        .unwrap();

        // C5: ~prerelease does not imply ~beta
        assert!(cfg.accept_keywords.accepts(KeywordToken::Prerelease));
        assert!(!cfg.accept_keywords.accepts(KeywordToken::Beta));

        // C7: userpriv forced, manifest bypass impossible
        assert!(cfg.features.contains("userpriv"));
        assert!(!cfg.features.allows_manifest_bypass());
        assert!(cfg.manifest_required_for_package(false));
        assert!(!cfg.manifest_required_for_package(true));

        // U7: -j32 preserved verbatim
        assert_eq!(cfg.makeopts.effective_jobs(), 32);

        // C2: github mirror group present and never replaces Lua URL rewriting
        assert!(!cfg.mirrors_replace_lua_url_rewriting());
        assert_eq!(
            cfg.mirror_group("github"),
            Some(["https://ghproxy.example/".to_owned()].as_slice())
        );

        // package.license overrides package.env/make.conf and records provenance
        assert!(cfg.accept_license.accepts("@FREE"));
        assert!(cfg.accept_license.accepts("Apache-2.0"));
        assert!(!cfg.accept_license.accepts("BSD"));
        assert_eq!(
            cfg.winning_source.get("ACCEPT_LICENSE").map(|s| s.layer),
            Some(ConfigLayerKind::PackageLicense)
        );

        // package.use overrides conf per USE_ORDER and records provenance
        assert!(!cfg.use_flags.is_enabled("from_conf"));
        assert!(!cfg.use_flags.is_enabled("shared"));
        assert!(cfg.use_flags.is_enabled("from_pkg_env"));
        assert!(cfg.use_flags.is_enabled("pkg_flag"));
        assert_eq!(
            cfg.winning_source.get("USE").map(|s| s.layer),
            Some(ConfigLayerKind::PackageUse)
        );
        assert_eq!(cfg.use_order, USE_ORDER);

        // unknown-features-warn emits warning for custom-feat, not for unknown-features-warn itself
        assert!(cfg.warnings.iter().any(
            |w| w.code == "config.feature_unknown" && w.token.as_deref() == Some("custom-feat")
        ));
        assert!(!cfg
            .warnings
            .iter()
            .any(|w| w.code == "config.feature_unknown"
                && w.token.as_deref() == Some("unknown-features-warn")));
    }

    #[test]
    fn unknown_features_warn_stays_enabled_by_default() {
        let layout = test_layout(Path::new("/data/getter"));
        let mut mc = ConfigLayer::new(ConfigLayerKind::MakeConf, Some("make.conf.lua".into()));
        mc.set_value("FEATURES", "-unknown-features-warn mystery-flag");

        let cfg = resolve_effective_config(
            &layout,
            &[],
            &[shipped_globals_layer()],
            &[mc],
            &[],
            &[],
            None,
        )
        .unwrap();

        assert!(cfg
            .warnings
            .iter()
            .any(|w| w.code == "config.feature_unknown"
                && w.token.as_deref() == Some("mystery-flag")));
    }
}
