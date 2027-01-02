//! Node.js environment auto-discovery, read-only global package inventory,
//! per-app / global default environment preferences, and permission-gated
//! package installation/upgrade (npm, pnpm, Yarn 1, Bun).
//!
//! Confirmed product decisions:
//! 1. Auto-discover Node environments without sourcing shell startup scripts;
//!    default to the first `node` on `PATH`; allow global default and per-app
//!    override persisted in `{data_dir}/etc/node-environments.json`.
//! 2. Apps with multiple install methods upgrade via the method actually
//!    detected on the machine.
//! 3. Lifecycle (`postinstall`) scripts follow each package manager's own
//!    default behavior (do NOT force `--ignore-scripts`).
//! 4. All package-manager execution is strictly permission-gated via
//!    `exec:node-package-manager` and `install:node/<pkg>`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::permissions::{self, PermissionError};

pub const NODE_ENV_PREFS_REL_PATH: &str = "etc/node-environments.json";
pub const NODE_EXEC_PERMISSION: &str = "exec:node-package-manager";

/// Supported Node.js / JS runtime global package managers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeManagerKind {
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

impl NodeManagerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "npm" => Some(Self::Npm),
            "pnpm" => Some(Self::Pnpm),
            "yarn" => Some(Self::Yarn),
            "bun" => Some(Self::Bun),
            _ => None,
        }
    }
}

/// How a Node.js environment was discovered on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeEnvSource {
    Path,
    Nvm,
    Fnm,
    Volta,
    Mise,
    Asdf,
    N,
    Bun,
}

impl NodeEnvSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Nvm => "nvm",
            Self::Fnm => "fnm",
            Self::Volta => "volta",
            Self::Mise => "mise",
            Self::Asdf => "asdf",
            Self::N => "n",
            Self::Bun => "bun",
        }
    }
}

/// Detected package manager binary and its global `node_modules` directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeManagerInfo {
    pub kind: NodeManagerKind,
    pub bin_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_node_modules: Option<PathBuf>,
}

/// Discovered Node.js (or standalone Bun) environment on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeEnvironment {
    pub env_id: String,
    pub source: NodeEnvSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_version: Option<String>,
    pub bin_dir: PathBuf,
    pub managers: Vec<NodeManagerInfo>,
    pub is_path_default: bool,
}

/// A globally installed Node package discovered by reading `package.json` files
/// directly on disk (100% read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeGlobalPackage {
    pub name: String,
    pub version: String,
    pub manager: NodeManagerKind,
    pub env_id: String,
    pub install_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engines_node: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bins: Vec<String>,
}

/// User-configured Node environment selection preferences persisted under
/// `{data_dir}/etc/node-environments.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeEnvPreferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_default_env_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app_overrides: BTreeMap<String, String>,
}

impl NodeEnvPreferences {
    pub fn load(data_dir: &Path) -> Result<Self, NodeEnvError> {
        let path = data_dir.join(NODE_ENV_PREFS_REL_PATH);
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| NodeEnvError::ConfigParse(format!("{}: {e}", path.display()))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(NodeEnvError::Io(err)),
        }
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), NodeEnvError> {
        let path = data_dir.join(NODE_ENV_PREFS_REL_PATH);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| NodeEnvError::ConfigParse(e.to_string()))?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Resolves the effective Node environment for `app_key`:
    /// 1. Per-app override (`app_overrides[app_key]`)
    /// 2. User global default (`global_default_env_id`)
    /// 3. First `node` found on `PATH` (`is_path_default == true`)
    /// 4. First discovered environment
    pub fn resolve_env<'a>(
        &self,
        discovered: &'a [NodeEnvironment],
        app_key: Option<&str>,
    ) -> Option<&'a NodeEnvironment> {
        if let Some(key) = app_key {
            if let Some(override_id) = self.app_overrides.get(key) {
                if let Some(env) = discovered.iter().find(|e| e.env_id == *override_id) {
                    return Some(env);
                }
            }
        }
        if let Some(default_id) = self.global_default_env_id.as_deref() {
            if let Some(env) = discovered.iter().find(|e| e.env_id == default_id) {
                return Some(env);
            }
        }
        discovered
            .iter()
            .find(|e| e.is_path_default)
            .or_else(|| discovered.first())
    }
}

/// Planned non-shell invocation for a Node package manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCommandPlan {
    pub env_id: String,
    pub manager: NodeManagerKind,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub prepend_path_dir: PathBuf,
    pub required_permissions: Vec<String>,
}

/// Output from executing a permission-gated Node package manager command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCommandResult {
    pub env_id: String,
    pub manager: NodeManagerKind,
    pub executable: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Error)]
pub enum NodeEnvError {
    #[error("invalid npm package specification '{0}'")]
    InvalidPackageSpec(String),
    #[error("node environment '{0}' not found")]
    EnvironmentNotFound(String),
    #[error("package manager '{manager}' is not available in environment '{env_id}'")]
    ManagerNotAvailable { env_id: String, manager: String },
    #[error(transparent)]
    Permission(#[from] PermissionError),
    #[error("node preferences parse error: {0}")]
    ConfigParse(String),
    #[error("command timed out after {timeout_secs}s")]
    Timeout { timeout_secs: u64 },
    #[error("invalid project path '{0}'")]
    InvalidProjectPath(String),
    #[error("filesystem or process error: {0}")]
    Io(#[from] std::io::Error),
}

/// Returns the install permission id for a Node package (e.g.
/// `install:node/deepseek-ai/dsh` for `@deepseek-ai/dsh`).
pub fn node_install_permission_id(package_spec: &str) -> String {
    let base = strip_version_from_spec(package_spec);
    let sanitized: String = base
        .trim_start_matches('@')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("install:node/{sanitized}")
}

/// Extracts the package name (without trailing `@version` or `@dist-tag`).
pub fn strip_version_from_spec(spec: &str) -> &str {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        if let Some(slash) = rest.find('/') {
            let after_slash = &rest[slash + 1..];
            if let Some(at) = after_slash.find('@') {
                return &trimmed[..1 + slash + 1 + at];
            }
        }
        trimmed
    } else if let Some(at) = trimmed.find('@') {
        &trimmed[..at]
    } else {
        trimmed
    }
}

fn is_valid_npm_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 214
        && !seg.starts_with('-')
        && !seg.starts_with('.')
        && !seg.starts_with('_')
        && !seg.contains("..")
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn is_valid_npm_version_or_tag(ver: &str) -> bool {
    !ver.is_empty()
        && ver.len() <= 128
        && !ver.starts_with('-')
        && !ver.starts_with('.')
        && !ver.contains("..")
        && ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Validates an npm package name or `name@version` / `@scope/name@tag` spec.
/// Strictly validates both the package name and any version/dist-tag to prevent
/// CLI option injection, shell metacharacters, path traversal, and URL specs.
pub fn validate_npm_package_spec(spec: &str) -> Result<&str, NodeEnvError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.starts_with('-') {
        return Err(NodeEnvError::InvalidPackageSpec(spec.to_owned()));
    }
    let name = strip_version_from_spec(trimmed);
    let version_opt = trimmed
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('@'));
    if let Some(version) = version_opt {
        if !is_valid_npm_version_or_tag(version) {
            return Err(NodeEnvError::InvalidPackageSpec(spec.to_owned()));
        }
    } else if trimmed.len() != name.len() {
        return Err(NodeEnvError::InvalidPackageSpec(spec.to_owned()));
    }

    if let Some(scoped) = name.strip_prefix('@') {
        let mut parts = scoped.split('/');
        let scope = parts.next().unwrap_or("");
        let pkg = parts.next().unwrap_or("");
        if !is_valid_npm_segment(scope) || !is_valid_npm_segment(pkg) || parts.next().is_some() {
            return Err(NodeEnvError::InvalidPackageSpec(spec.to_owned()));
        }
    } else if !is_valid_npm_segment(name) {
        return Err(NodeEnvError::InvalidPackageSpec(spec.to_owned()));
    }
    Ok(trimmed)
}

/// Environment snapshot passed to `discover_node_environments_with` for
/// deterministic testing without mutating process env vars.
#[derive(Debug, Clone, Default)]
pub struct DiscoveryContext {
    pub home_dir: Option<PathBuf>,
    pub path_entries: Vec<PathBuf>,
    pub env_vars: BTreeMap<String, String>,
}

impl DiscoveryContext {
    pub fn from_host() -> Self {
        let home_dir = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let path_entries = env::var_os("PATH")
            .map(|p| env::split_paths(&p).collect())
            .unwrap_or_default();
        let mut env_vars = BTreeMap::new();
        for key in [
            "NVM_DIR",
            "FNM_DIR",
            "VOLTA_HOME",
            "MISE_DATA_DIR",
            "ASDF_DATA_DIR",
            "N_PREFIX",
            "NPM_CONFIG_PREFIX",
            "PNPM_HOME",
            "YARN_GLOBAL_FOLDER",
            "BUN_INSTALL",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            if let Ok(val) = env::var(key) {
                if !val.trim().is_empty() {
                    env_vars.insert(key.to_owned(), val);
                }
            }
        }
        Self {
            home_dir,
            path_entries,
            env_vars,
        }
    }

    fn env_path(&self, key: &str) -> Option<PathBuf> {
        self.env_vars.get(key).map(PathBuf::from)
    }
}

/// Auto-discovers all Node.js / Bun environments on the current host (read-only).
pub fn discover_node_environments() -> Vec<NodeEnvironment> {
    discover_node_environments_with(&DiscoveryContext::from_host())
}

/// Auto-discovers Node.js / Bun environments using an explicit `DiscoveryContext`.
pub fn discover_node_environments_with(ctx: &DiscoveryContext) -> Vec<NodeEnvironment> {
    let mut envs: Vec<NodeEnvironment> = Vec::new();
    let mut seen_node_bins: BTreeMap<PathBuf, usize> = BTreeMap::new();

    let node_exe = if cfg!(windows) { "node.exe" } else { "node" };
    let bun_exe = if cfg!(windows) { "bun.exe" } else { "bun" };

    // 1. Scan PATH in order — the very first node binary is the default.
    let mut found_path_default = false;
    for dir in &ctx.path_entries {
        let candidate = dir.join(node_exe);
        if candidate.is_file() {
            let canon = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if let Some(&idx) = seen_node_bins.get(&canon) {
                if !found_path_default {
                    envs[idx].is_path_default = true;
                    found_path_default = true;
                }
                continue;
            }
            let is_default = !found_path_default;
            found_path_default = true;
            let version = infer_version_from_path(&canon);
            let env_id = if is_default {
                "path:default".to_owned()
            } else {
                format!("path:{}", sanitize_id_segment(&dir.display().to_string()))
            };
            let managers = detect_managers_for_bin_dir(dir, ctx);
            seen_node_bins.insert(canon, envs.len());
            envs.push(NodeEnvironment {
                env_id,
                source: NodeEnvSource::Path,
                node_bin: Some(candidate),
                node_version: version,
                bin_dir: dir.clone(),
                managers,
                is_path_default: is_default,
            });
        }
    }

    // 2. Scan well-known version manager directories (read-only, no shell init).
    let mut version_roots: Vec<(NodeEnvSource, PathBuf, bool)> = Vec::new();
    if let Some(home) = ctx.home_dir.as_deref() {
        let nvm_dir = ctx.env_path("NVM_DIR").unwrap_or_else(|| home.join(".nvm"));
        version_roots.push((NodeEnvSource::Nvm, nvm_dir.join("versions/node"), false));

        let fnm_dir = ctx
            .env_path("FNM_DIR")
            .unwrap_or_else(|| home.join(".local/share/fnm"));
        version_roots.push((NodeEnvSource::Fnm, fnm_dir.join("node-versions"), true));
        version_roots.push((NodeEnvSource::Fnm, home.join(".fnm/node-versions"), true));

        let volta_home = ctx
            .env_path("VOLTA_HOME")
            .unwrap_or_else(|| home.join(".volta"));
        version_roots.push((
            NodeEnvSource::Volta,
            volta_home.join("tools/image/node"),
            false,
        ));

        let mise_dir = ctx
            .env_path("MISE_DATA_DIR")
            .unwrap_or_else(|| home.join(".local/share/mise"));
        version_roots.push((NodeEnvSource::Mise, mise_dir.join("installs/node"), false));

        let asdf_dir = ctx
            .env_path("ASDF_DATA_DIR")
            .unwrap_or_else(|| home.join(".asdf"));
        version_roots.push((NodeEnvSource::Asdf, asdf_dir.join("installs/nodejs"), false));
    }
    let n_prefix = ctx
        .env_path("N_PREFIX")
        .unwrap_or_else(|| PathBuf::from("/usr/local"));
    version_roots.push((NodeEnvSource::N, n_prefix.join("n/versions/node"), false));

    for (source, root, fnm_nested) in version_roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut version_dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        version_dirs.sort();
        for vdir in version_dirs {
            let ver_name = vdir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_owned();
            let bin_dir = if fnm_nested {
                vdir.join("installation/bin")
            } else if cfg!(windows) && vdir.join(node_exe).is_file() {
                vdir.clone()
            } else {
                vdir.join("bin")
            };
            let node_bin = bin_dir.join(node_exe);
            if !node_bin.is_file() {
                continue;
            }
            let canon = fs::canonicalize(&node_bin).unwrap_or_else(|_| node_bin.clone());
            if let Some(&idx) = seen_node_bins.get(&canon) {
                if envs[idx].node_version.is_none() {
                    envs[idx].node_version = Some(ver_name);
                }
                continue;
            }
            let env_id = format!("{}:{}", source.as_str(), sanitize_id_segment(&ver_name));
            let managers = detect_managers_for_bin_dir(&bin_dir, ctx);
            seen_node_bins.insert(canon, envs.len());
            envs.push(NodeEnvironment {
                env_id,
                source,
                node_bin: Some(node_bin),
                node_version: Some(ver_name),
                bin_dir,
                managers,
                is_path_default: false,
            });
        }
    }

    // 3. Standalone Bun environment (if bun exists and wasn't already covered).
    let bun_home = ctx
        .env_path("BUN_INSTALL")
        .or_else(|| ctx.home_dir.as_ref().map(|h| h.join(".bun")));
    if let Some(bhome) = bun_home {
        let bun_bin_dir = bhome.join("bin");
        let bun_bin = bun_bin_dir.join(bun_exe);
        if bun_bin.is_file() {
            let global_root = bhome.join("install/global/node_modules");
            envs.push(NodeEnvironment {
                env_id: "bun:default".to_owned(),
                source: NodeEnvSource::Bun,
                node_bin: None,
                node_version: None,
                bin_dir: bun_bin_dir,
                managers: vec![NodeManagerInfo {
                    kind: NodeManagerKind::Bun,
                    bin_path: bun_bin,
                    global_node_modules: global_root.is_dir().then_some(global_root),
                }],
                is_path_default: false,
            });
        }
    }

    envs
}

fn sanitize_id_segment(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn infer_version_from_path(path: &Path) -> Option<String> {
    for comp in path.components() {
        if let std::path::Component::Normal(s) = comp {
            let text = s.to_string_lossy();
            let trimmed = text.strip_prefix('v').unwrap_or(&text);
            let mut parts = trimmed.split('.');
            if let (Some(a), Some(b)) = (parts.next(), parts.next()) {
                if !a.is_empty()
                    && !b.is_empty()
                    && a.chars().all(|c| c.is_ascii_digit())
                    && b.chars().all(|c| c.is_ascii_digit())
                {
                    return Some(text.into_owned());
                }
            }
        }
    }
    None
}

fn find_manager_bin(bin_dir: &Path, name: &str, ctx: &DiscoveryContext) -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        match name {
            "npm" => &["npm.cmd", "npm.exe", "npm"],
            "pnpm" => &["pnpm.cmd", "pnpm.exe", "pnpm"],
            "yarn" => &["yarn.cmd", "yarn.exe", "yarn"],
            "bun" => &["bun.exe", "bun"],
            _ => &[name],
        }
    } else {
        &[name]
    };
    for c in candidates {
        let p = bin_dir.join(c);
        if p.is_file() {
            return Some(p);
        }
    }
    for dir in &ctx.path_entries {
        for c in candidates {
            let p = dir.join(c);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn detect_managers_for_bin_dir(bin_dir: &Path, ctx: &DiscoveryContext) -> Vec<NodeManagerInfo> {
    let mut managers = Vec::new();

    if let Some(npm_bin) = find_manager_bin(bin_dir, "npm", ctx) {
        let global_root = resolve_npm_global_node_modules(bin_dir, ctx);
        managers.push(NodeManagerInfo {
            kind: NodeManagerKind::Npm,
            bin_path: npm_bin,
            global_node_modules: global_root,
        });
    }
    if let Some(pnpm_bin) = find_manager_bin(bin_dir, "pnpm", ctx) {
        let global_root = resolve_pnpm_global_node_modules(ctx);
        managers.push(NodeManagerInfo {
            kind: NodeManagerKind::Pnpm,
            bin_path: pnpm_bin,
            global_node_modules: global_root,
        });
    }
    if let Some(yarn_bin) = find_manager_bin(bin_dir, "yarn", ctx) {
        let global_root = resolve_yarn_global_node_modules(ctx);
        managers.push(NodeManagerInfo {
            kind: NodeManagerKind::Yarn,
            bin_path: yarn_bin,
            global_node_modules: global_root,
        });
    }
    if let Some(bun_bin) = find_manager_bin(bin_dir, "bun", ctx) {
        let global_root = ctx
            .env_path("BUN_INSTALL")
            .or_else(|| ctx.home_dir.as_ref().map(|h| h.join(".bun")))
            .map(|b| b.join("install/global/node_modules"))
            .filter(|p| p.is_dir());
        managers.push(NodeManagerInfo {
            kind: NodeManagerKind::Bun,
            bin_path: bun_bin,
            global_node_modules: global_root,
        });
    }

    managers
}

fn resolve_npm_global_node_modules(bin_dir: &Path, ctx: &DiscoveryContext) -> Option<PathBuf> {
    if let Some(prefix) = ctx.env_path("NPM_CONFIG_PREFIX") {
        let unix = prefix.join("lib/node_modules");
        if unix.is_dir() {
            return Some(unix);
        }
        let win = prefix.join("node_modules");
        if win.is_dir() {
            return Some(win);
        }
    }
    if let Some(prefix) = bin_dir.parent() {
        let unix = prefix.join("lib/node_modules");
        if unix.is_dir() {
            return Some(unix);
        }
    }
    if let Some(appdata) = ctx.env_path("APPDATA") {
        let win_appdata = appdata.join("npm/node_modules");
        if win_appdata.is_dir() {
            return Some(win_appdata);
        }
    }
    let direct = bin_dir.join("node_modules");
    if direct.is_dir() {
        return Some(direct);
    }
    None
}

fn resolve_pnpm_global_node_modules(ctx: &DiscoveryContext) -> Option<PathBuf> {
    let mut bases = Vec::new();
    if let Some(p) = ctx.env_path("PNPM_HOME") {
        bases.push(p.join("global"));
    }
    if let Some(local_appdata) = ctx.env_path("LOCALAPPDATA") {
        bases.push(local_appdata.join("pnpm/global"));
    }
    if let Some(home) = ctx.home_dir.as_deref() {
        bases.push(home.join(".local/share/pnpm/global"));
        bases.push(home.join("Library/pnpm/global"));
    }
    for base in bases {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("node_modules"))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest);
        }
    }
    None
}

fn resolve_yarn_global_node_modules(ctx: &DiscoveryContext) -> Option<PathBuf> {
    if let Some(folder) = ctx.env_path("YARN_GLOBAL_FOLDER") {
        let nm = folder.join("node_modules");
        if nm.is_dir() {
            return Some(nm);
        }
    }
    if let Some(local_appdata) = ctx.env_path("LOCALAPPDATA") {
        let win_nm = local_appdata.join("Yarn/Data/global/node_modules");
        if win_nm.is_dir() {
            return Some(win_nm);
        }
    }
    if let Some(home) = ctx.home_dir.as_deref() {
        let nm = home.join(".config/yarn/global/node_modules");
        if nm.is_dir() {
            return Some(nm);
        }
    }
    None
}

/// Scans a single `node_modules` directory (including scoped `@org/pkg`
/// packages) purely by reading `package.json` files on disk.
pub fn scan_global_packages_in_root(
    node_modules_dir: &Path,
    manager: NodeManagerKind,
    env_id: &str,
) -> Vec<NodeGlobalPackage> {
    let mut pkgs = Vec::new();
    let Ok(entries) = fs::read_dir(node_modules_dir) else {
        return pkgs;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if name.starts_with('@') {
            if let Ok(scoped_entries) = fs::read_dir(&path) {
                for sub in scoped_entries.flatten() {
                    let sub_path = sub.path();
                    if sub_path.is_dir() {
                        if let Some(pkg) = read_package_json(&sub_path, manager, env_id) {
                            pkgs.push(pkg);
                        }
                    }
                }
            }
        } else if let Some(pkg) = read_package_json(&path, manager, env_id) {
            pkgs.push(pkg);
        }
    }
    pkgs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.env_id.cmp(&b.env_id)));
    pkgs
}

fn read_package_json(
    pkg_dir: &Path,
    manager: NodeManagerKind,
    env_id: &str,
) -> Option<NodeGlobalPackage> {
    let raw = fs::read_to_string(pkg_dir.join("package.json")).ok()?;
    let json: Value = serde_json::from_str(&raw).ok()?;
    let name = json.get("name")?.as_str()?.trim().to_owned();
    let version = json.get("version")?.as_str()?.trim().to_owned();
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let engines_node = json
        .get("engines")
        .and_then(|e| e.get("node"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut bins = Vec::new();
    match json.get("bin") {
        Some(Value::String(_)) => {
            let short = name.rsplit('/').next().unwrap_or(&name);
            bins.push(short.to_owned());
        }
        Some(Value::Object(map)) => {
            for k in map.keys() {
                bins.push(k.clone());
            }
        }
        _ => {}
    }
    Some(NodeGlobalPackage {
        name,
        version,
        manager,
        env_id: env_id.to_owned(),
        install_path: pkg_dir.to_path_buf(),
        engines_node,
        bins,
    })
}

/// Lists all globally installed packages across the discovered environments
/// (deduplicated by canonical `node_modules` root).
pub fn list_global_packages(environments: &[NodeEnvironment]) -> Vec<NodeGlobalPackage> {
    let mut seen_roots: BTreeSet<(NodeManagerKind, PathBuf)> = BTreeSet::new();
    let mut all = Vec::new();
    for env in environments {
        for mgr in &env.managers {
            if let Some(root) = mgr.global_node_modules.as_deref() {
                let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
                if seen_roots.insert((mgr.kind, canon)) {
                    all.extend(scan_global_packages_in_root(root, mgr.kind, &env.env_id));
                }
            }
        }
    }
    all
}

/// Finds an existing global installation of `package_name` so multi-method
/// upgrades stay with the package manager & environment actually detected.
pub fn detect_installed_node_package(
    environments: &[NodeEnvironment],
    package_name: &str,
) -> Option<NodeGlobalPackage> {
    let target = strip_version_from_spec(package_name);
    list_global_packages(environments)
        .into_iter()
        .find(|pkg| pkg.name == target)
}

/// Plans the exact non-shell command to install or upgrade a global Node
/// package in `env` using `manager`.
///
/// Follows the user's decision: does NOT force `--ignore-scripts`; each package
/// manager uses its own default postinstall script behavior.
pub fn plan_node_manager_command(
    env: &NodeEnvironment,
    manager: NodeManagerKind,
    package_spec: &str,
    upgrade: bool,
) -> Result<NodeCommandPlan, NodeEnvError> {
    let spec = validate_npm_package_spec(package_spec)?;
    let mgr_info = env
        .managers
        .iter()
        .find(|m| m.kind == manager)
        .ok_or_else(|| NodeEnvError::ManagerNotAvailable {
            env_id: env.env_id.clone(),
            manager: manager.as_str().to_owned(),
        })?;

    // For upgrades without an explicit version pin, append `@latest` so npm/pnpm/
    // yarn/bun consistently upgrade across major/minor tags.
    let target_spec = if upgrade && strip_version_from_spec(spec) == spec {
        format!("{spec}@latest")
    } else {
        spec.to_owned()
    };

    let args = match manager {
        NodeManagerKind::Npm => vec!["install".to_owned(), "-g".to_owned(), target_spec],
        NodeManagerKind::Pnpm => vec!["add".to_owned(), "-g".to_owned(), target_spec],
        NodeManagerKind::Yarn => vec!["global".to_owned(), "add".to_owned(), target_spec],
        NodeManagerKind::Bun => vec!["add".to_owned(), "-g".to_owned(), target_spec],
    };

    let required_permissions = vec![
        NODE_EXEC_PERMISSION.to_owned(),
        node_install_permission_id(spec),
    ];

    Ok(NodeCommandPlan {
        env_id: env.env_id.clone(),
        manager,
        executable: mgr_info.bin_path.clone(),
        args,
        prepend_path_dir: env.bin_dir.clone(),
        required_permissions,
    })
}

/// Executes a permission-gated global Node package install or upgrade.
///
/// Requires `exec:node-package-manager` and `install:node/<pkg>` to be granted
/// in `{data_dir}/etc/permissions` before spawning any subprocess.
pub fn install_or_upgrade_node_package(
    data_dir: &Path,
    env: &NodeEnvironment,
    manager: NodeManagerKind,
    package_spec: &str,
    upgrade: bool,
) -> Result<NodeCommandResult, NodeEnvError> {
    let plan = plan_node_manager_command(env, manager, package_spec, upgrade)?;
    permissions::require_ids(data_dir, &plan.required_permissions)?;

    run_node_command_plan_with_timeout(
        &plan,
        std::time::Duration::from_secs(DEFAULT_NODE_CMD_TIMEOUT_SECS),
    )
}

pub const DEFAULT_NODE_CMD_TIMEOUT_SECS: u64 = 300;
const MAX_NODE_CMD_OUTPUT_BYTES: usize = 1024 * 1024;

pub(crate) fn run_bounded_subprocess(
    cmd: &mut Command,
    timeout: std::time::Duration,
    max_output_bytes: usize,
) -> Result<(i32, String, String), Result<u64, std::io::Error>> {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(Err)?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let spawn_reader = |pipe: Option<std::process::ChildStdout>| {
        std::thread::spawn(move || -> Vec<u8> {
            let Some(mut p) = pipe else {
                return Vec::new();
            };
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match p.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = max_output_bytes.saturating_sub(out.len());
                        if remaining > 0 {
                            out.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                    }
                }
            }
            out
        })
    };
    let spawn_err_reader = |pipe: Option<std::process::ChildStderr>| {
        std::thread::spawn(move || -> Vec<u8> {
            let Some(mut p) = pipe else {
                return Vec::new();
            };
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match p.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = max_output_bytes.saturating_sub(out.len());
                        if remaining > 0 {
                            out.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                    }
                }
            }
            out
        })
    };

    let out_handle = spawn_reader(stdout_pipe);
    let err_handle = spawn_err_reader(stderr_pipe);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_group(&mut child);
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(Ok(timeout.as_secs().max(1)));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                kill_process_group(&mut child);
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(Err(e));
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    Ok((
        status.code().unwrap_or(-1),
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
        String::from_utf8_lossy(&stderr_bytes).into_owned(),
    ))
}

fn kill_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        if pid > 0 {
            unsafe {
                kill(-pid, 9);
            }
        }
    }
    let _ = child.kill();
}

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

pub fn run_node_command_plan_with_timeout(
    plan: &NodeCommandPlan,
    timeout: std::time::Duration,
) -> Result<NodeCommandResult, NodeEnvError> {
    let mut cmd = Command::new(&plan.executable);
    cmd.args(&plan.args);
    // Clean environment variables that can alter Node/module resolution.
    cmd.env_remove("NODE_OPTIONS");
    cmd.env_remove("NODE_PATH");
    cmd.env("CI", "true");

    let mut path_entries = vec![plan.prepend_path_dir.clone()];
    // pnpm requires PNPM_HOME (or its global bin dir) to be present on PATH
    // when running pnpm add -g.
    if plan.manager == NodeManagerKind::Pnpm {
        if let Some(pnpm_home) = env::var_os("PNPM_HOME") {
            let p = PathBuf::from(pnpm_home);
            if !p.as_os_str().is_empty() {
                path_entries.push(p);
            }
        }
    }
    if let Some(existing) = env::var_os("PATH") {
        path_entries.extend(env::split_paths(&existing));
    }
    if let Ok(joined) = env::join_paths(path_entries) {
        cmd.env("PATH", joined);
    }

    match run_bounded_subprocess(&mut cmd, timeout, MAX_NODE_CMD_OUTPUT_BYTES) {
        Ok((exit_code, stdout, stderr)) => Ok(NodeCommandResult {
            env_id: plan.env_id.clone(),
            manager: plan.manager,
            executable: plan.executable.display().to_string(),
            args: plan.args.clone(),
            exit_code,
            stdout,
            stderr,
        }),
        Err(Ok(timeout_secs)) => Err(NodeEnvError::Timeout { timeout_secs }),
        Err(Err(io_err)) => Err(NodeEnvError::Io(io_err)),
    }
}

/// Supported project-level Node.js lockfile formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeLockfileKind {
    NpmPackageLock,
    PnpmLock,
    YarnLock,
    BunLock,
}

/// A resolved dependency parsed read-only from a project-level Node lockfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProjectDependency {
    pub name: String,
    pub version: String,
    pub lockfile: NodeLockfileKind,
}

const MAX_LOCKFILE_BYTES: u64 = 8 * 1024 * 1024;

/// Scans a project directory read-only for package-lock.json, pnpm-lock.yaml,
/// yarn.lock, or bun.lock and returns resolved package versions.
pub fn scan_project_node_lockfile(
    project_dir: &Path,
) -> Result<(NodeLockfileKind, Vec<NodeProjectDependency>), NodeEnvError> {
    if !project_dir.is_absolute()
        || project_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || !project_dir.is_dir()
    {
        return Err(NodeEnvError::InvalidProjectPath(
            project_dir.display().to_string(),
        ));
    }

    let read_capped = |file: &Path| -> Result<String, NodeEnvError> {
        let meta = fs::symlink_metadata(file)?;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() > MAX_LOCKFILE_BYTES
        {
            return Err(NodeEnvError::InvalidProjectPath(file.display().to_string()));
        }
        Ok(fs::read_to_string(file)?)
    };

    let npm_lock = project_dir.join("package-lock.json");
    if npm_lock.is_file() {
        let raw = read_capped(&npm_lock)?;
        let json: Value =
            serde_json::from_str(&raw).map_err(|e| NodeEnvError::ConfigParse(e.to_string()))?;
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        if let Some(pkgs) = json.get("packages").and_then(Value::as_object) {
            for (k, v) in pkgs {
                if k.is_empty() {
                    continue;
                }
                let name = k.rsplit("node_modules/").next().unwrap_or(k).trim();
                if let Some(ver) = v.get("version").and_then(Value::as_str) {
                    if !name.is_empty() && !ver.is_empty() {
                        seen.entry(name.to_owned())
                            .or_insert_with(|| ver.to_owned());
                    }
                }
            }
        } else if let Some(deps) = json.get("dependencies").and_then(Value::as_object) {
            for (name, v) in deps {
                if let Some(ver) = v.get("version").and_then(Value::as_str) {
                    if !name.is_empty() && !ver.is_empty() {
                        seen.insert(name.clone(), ver.to_owned());
                    }
                }
            }
        }
        let deps = seen
            .into_iter()
            .map(|(name, version)| NodeProjectDependency {
                name,
                version,
                lockfile: NodeLockfileKind::NpmPackageLock,
            })
            .collect();
        return Ok((NodeLockfileKind::NpmPackageLock, deps));
    }

    let pnpm_lock = project_dir.join("pnpm-lock.yaml");
    if pnpm_lock.is_file() {
        let raw = read_capped(&pnpm_lock)?;
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        let mut in_packages = false;
        for line in raw.lines() {
            if !line.starts_with(' ') && !line.starts_with('\t') {
                in_packages = line.trim_end() == "packages:";
                continue;
            }
            if in_packages && line.starts_with("  ") && !line.starts_with("   ") {
                let key = line
                    .trim()
                    .trim_end_matches(':')
                    .trim_matches('\'')
                    .trim_matches('"');
                let key = key.trim_start_matches('/');
                // pnpm v9: pkg@1.2.3 or @scope/pkg@1.2.3 (strip peer suffix in parens)
                let base = key.split('(').next().unwrap_or(key);
                if let Some(at) = base.rfind('@') {
                    if at > 0 {
                        let name = &base[..at];
                        let ver = &base[at + 1..];
                        if !name.is_empty() && !ver.is_empty() {
                            seen.entry(name.to_owned())
                                .or_insert_with(|| ver.to_owned());
                        }
                    }
                }
            }
        }
        let deps = seen
            .into_iter()
            .map(|(name, version)| NodeProjectDependency {
                name,
                version,
                lockfile: NodeLockfileKind::PnpmLock,
            })
            .collect();
        return Ok((NodeLockfileKind::PnpmLock, deps));
    }

    let yarn_lock = project_dir.join("yarn.lock");
    if yarn_lock.is_file() {
        let raw = read_capped(&yarn_lock)?;
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        let mut current_name: Option<String> = None;
        for line in raw.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') && line.ends_with(':') {
                let first = line
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches(':')
                    .trim_matches('"');
                current_name = if let Some(at) = first.rfind('@') {
                    (at > 0).then(|| first[..at].to_owned())
                } else {
                    None
                };
            } else if let Some(ref name) = current_name {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("version ") {
                    let ver = rest.trim().trim_matches('"');
                    if !ver.is_empty() {
                        seen.entry(name.clone()).or_insert_with(|| ver.to_owned());
                    }
                    current_name = None;
                }
            }
        }
        let deps = seen
            .into_iter()
            .map(|(name, version)| NodeProjectDependency {
                name,
                version,
                lockfile: NodeLockfileKind::YarnLock,
            })
            .collect();
        return Ok((NodeLockfileKind::YarnLock, deps));
    }

    let bun_lock = project_dir.join("bun.lock");
    if bun_lock.is_file() {
        let raw = read_capped(&bun_lock)?;
        let json: Value = json_comments::StripComments::new(raw.as_bytes())
            .pipe_json()
            .map_err(|e| NodeEnvError::ConfigParse(e.to_string()))?;
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        if let Some(pkgs) = json.get("packages").and_then(Value::as_object) {
            for (_k, v) in pkgs {
                if let Some(first) = v
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
                {
                    if let Some(at) = first.rfind('@') {
                        if at > 0 {
                            let name = &first[..at];
                            let ver = &first[at + 1..];
                            seen.entry(name.to_owned())
                                .or_insert_with(|| ver.to_owned());
                        }
                    }
                }
            }
        }
        let deps = seen
            .into_iter()
            .map(|(name, version)| NodeProjectDependency {
                name,
                version,
                lockfile: NodeLockfileKind::BunLock,
            })
            .collect();
        return Ok((NodeLockfileKind::BunLock, deps));
    }

    Err(NodeEnvError::InvalidProjectPath(format!(
        "no supported Node lockfile found in {}",
        project_dir.display()
    )))
}

trait PipeJson {
    fn pipe_json(self) -> Result<Value, serde_json::Error>;
}

impl<R: std::io::Read> PipeJson for R {
    fn pipe_json(self) -> Result<Value, serde_json::Error> {
        serde_json::from_reader(self)
    }
}

fn rpc_ok(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
    .to_string()
}

/// JSON-RPC handler for `node.*` methods:
/// - `node.environments.list`
/// - `node.environments.set_default` (`env_id`: string | null)
/// - `node.environments.set_app_override` (`app`: string, `env_id`: string | null)
/// - `node.packages.list` (optional `env_id`)
/// - `node.packages.plan` (`package`, optional `env_id`, optional `manager`, optional `upgrade`)
/// - `node.packages.install` / `node.packages.upgrade` (permission-gated)
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_err(Value::Null, -32700, "invalid JSON");
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "node.environments.list" => {
            let environments = discover_node_environments();
            let preferences = NodeEnvPreferences::load(data_dir).unwrap_or_default();
            let effective_default = preferences
                .resolve_env(&environments, None)
                .map(|e| e.env_id.clone());
            rpc_ok(
                id,
                json!({
                    "environments": environments,
                    "preferences": preferences,
                    "effective_default_env_id": effective_default,
                }),
            )
        }
        "node.environments.set_default" => {
            let mut prefs = match NodeEnvPreferences::load(data_dir) {
                Ok(p) => p,
                Err(e) => return rpc_err(id, -32000, e.to_string()),
            };
            prefs.global_default_env_id = params
                .get("env_id")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            match prefs.save(data_dir) {
                Ok(()) => rpc_ok(id, json!({ "preferences": prefs })),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "node.environments.set_app_override" => {
            let Some(app) = params
                .get("app")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return rpc_err(id, -32602, "missing required 'app' parameter");
            };
            let mut prefs = match NodeEnvPreferences::load(data_dir) {
                Ok(p) => p,
                Err(e) => return rpc_err(id, -32000, e.to_string()),
            };
            match params
                .get("env_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(env_id) => {
                    prefs
                        .app_overrides
                        .insert(app.to_owned(), env_id.to_owned());
                }
                None => {
                    prefs.app_overrides.remove(app);
                }
            }
            match prefs.save(data_dir) {
                Ok(()) => rpc_ok(id, json!({ "preferences": prefs })),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "node.packages.list" => {
            let environments = discover_node_environments();
            let env_filter = params.get("env_id").and_then(Value::as_str);
            let packages: Vec<NodeGlobalPackage> = list_global_packages(&environments)
                .into_iter()
                .filter(|p| env_filter.is_none_or(|e| p.env_id == e))
                .collect();
            rpc_ok(id, json!({ "packages": packages }))
        }
        "node.packages.plan" | "node.packages.install" | "node.packages.upgrade" => {
            let Some(pkg) = params.get("package").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required 'package' parameter");
            };
            let upgrade = method == "node.packages.upgrade"
                || params
                    .get("upgrade")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let environments = discover_node_environments();
            let prefs = NodeEnvPreferences::load(data_dir).unwrap_or_default();

            // For upgrades, prefer the environment & manager where the package is
            // actually detected (decision #2).
            let detected = if upgrade {
                detect_installed_node_package(&environments, pkg)
            } else {
                None
            };

            let target_env = if let Some(explicit_id) = params.get("env_id").and_then(Value::as_str)
            {
                environments.iter().find(|e| e.env_id == explicit_id)
            } else if let Some(ref det) = detected {
                environments.iter().find(|e| e.env_id == det.env_id)
            } else {
                prefs.resolve_env(&environments, Some(strip_version_from_spec(pkg)))
            };
            let Some(env) = target_env else {
                return rpc_err(id, -32004, "no matching Node.js environment found");
            };

            let manager = if let Some(raw_mgr) = params.get("manager").and_then(Value::as_str) {
                match NodeManagerKind::parse(raw_mgr) {
                    Some(m) => m,
                    None => {
                        return rpc_err(
                            id,
                            -32602,
                            format!("unsupported Node package manager '{raw_mgr}'"),
                        )
                    }
                }
            } else if let Some(ref det) = detected {
                det.manager
            } else {
                env.managers
                    .first()
                    .map(|m| m.kind)
                    .unwrap_or(NodeManagerKind::Npm)
            };

            if method == "node.packages.plan" {
                match plan_node_manager_command(env, manager, pkg, upgrade) {
                    Ok(plan) => rpc_ok(id, json!({ "plan": plan })),
                    Err(e) => rpc_err(id, -32000, e.to_string()),
                }
            } else {
                match install_or_upgrade_node_package(data_dir, env, manager, pkg, upgrade) {
                    Ok(res) => rpc_ok(id, json!({ "result": res })),
                    Err(e) => rpc_err(id, -32000, e.to_string()),
                }
            }
        }
        "node.project.lockfile" => {
            let Some(dir) = params.get("project_dir").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required 'project_dir' parameter");
            };
            match scan_project_node_lockfile(Path::new(dir)) {
                Ok((lockfile, dependencies)) => rpc_ok(
                    id,
                    json!({ "lockfile": lockfile, "dependencies": dependencies }),
                ),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        _ => rpc_err(id, -32601, format!("unknown node method '{method}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn touch_exec(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn discovers_path_default_nvm_fnm_bun_and_scans_global_packages() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let sys_bin = tmp.path().join("usr/local/bin");
        touch_exec(&sys_bin.join("node"), "#!/bin/sh\n");
        touch_exec(&sys_bin.join("npm"), "#!/bin/sh\n");

        // Global package under sys_bin's ../lib/node_modules
        let dsh_dir = tmp
            .path()
            .join("usr/local/lib/node_modules/@deepseek-ai/dsh");
        fs::create_dir_all(&dsh_dir).unwrap();
        fs::write(
            dsh_dir.join("package.json"),
            r#"{"name":"@deepseek-ai/dsh","version":"0.4.0-rc.2","engines":{"node":">=24.22.3"},"bin":{"dsh":"bin/dsh.js"}}"#,
        )
        .unwrap();

        // nvm v22.19.0
        let nvm_bin = home.join(".nvm/versions/node/v22.19.0/bin");
        touch_exec(&nvm_bin.join("node"), "#!/bin/sh\n");
        touch_exec(&nvm_bin.join("npm"), "#!/bin/sh\n");

        // fnm v24.1.0
        let fnm_bin = home.join(".local/share/fnm/node-versions/v24.1.0/installation/bin");
        touch_exec(&fnm_bin.join("node"), "#!/bin/sh\n");
        touch_exec(&fnm_bin.join("npm"), "#!/bin/sh\n");

        // bun standalone
        let bun_bin = home.join(".bun/bin/bun");
        touch_exec(&bun_bin, "#!/bin/sh\n");
        let bun_pkg = home.join(".bun/install/global/node_modules/typescript");
        fs::create_dir_all(&bun_pkg).unwrap();
        fs::write(
            bun_pkg.join("package.json"),
            r#"{"name":"typescript","version":"5.8.0","bin":{"tsc":"bin/tsc"}}"#,
        )
        .unwrap();

        let ctx = DiscoveryContext {
            home_dir: Some(home),
            path_entries: vec![sys_bin],
            env_vars: BTreeMap::new(),
        };

        let envs = discover_node_environments_with(&ctx);
        assert_eq!(envs.len(), 4);
        assert!(envs[0].is_path_default);
        assert_eq!(envs[0].env_id, "path:default");
        assert!(envs.iter().any(|e| e.env_id == "nvm:v22.19.0"));
        assert!(envs.iter().any(|e| e.env_id == "fnm:v24.1.0"));
        assert!(envs.iter().any(|e| e.env_id == "bun:default"));

        let pkgs = list_global_packages(&envs);
        assert_eq!(pkgs.len(), 2);
        let dsh = detect_installed_node_package(&envs, "@deepseek-ai/dsh").unwrap();
        assert_eq!(dsh.version, "0.4.0-rc.2");
        assert_eq!(dsh.manager, NodeManagerKind::Npm);
        assert_eq!(dsh.engines_node.as_deref(), Some(">=24.22.3"));
        assert_eq!(dsh.bins, vec!["dsh"]);

        // Preferences resolution precedence: app_override > global_default > path default
        let data_dir = tmp.path().join("data");
        let mut prefs = NodeEnvPreferences::default();
        assert_eq!(
            prefs
                .resolve_env(&envs, Some("@deepseek-ai/dsh"))
                .unwrap()
                .env_id,
            "path:default"
        );
        prefs.global_default_env_id = Some("nvm:v22.19.0".to_owned());
        prefs.save(&data_dir).unwrap();
        let loaded = NodeEnvPreferences::load(&data_dir).unwrap();
        assert_eq!(
            loaded
                .resolve_env(&envs, Some("@deepseek-ai/dsh"))
                .unwrap()
                .env_id,
            "nvm:v22.19.0"
        );
        let mut loaded = loaded;
        loaded
            .app_overrides
            .insert("@deepseek-ai/dsh".to_owned(), "fnm:v24.1.0".to_owned());
        assert_eq!(
            loaded
                .resolve_env(&envs, Some("@deepseek-ai/dsh"))
                .unwrap()
                .env_id,
            "fnm:v24.1.0"
        );
    }

    #[test]
    fn validates_package_specs_and_plans_commands_without_forcing_ignore_scripts() {
        assert!(validate_npm_package_spec("@deepseek-ai/dsh").is_ok());
        assert!(validate_npm_package_spec("@deepseek-ai/dsh@0.4.0-rc.2").is_ok());
        assert!(validate_npm_package_spec("typescript@5.8.0").is_ok());
        assert!(validate_npm_package_spec("--evil").is_err());
        assert!(validate_npm_package_spec("foo;rm -rf /").is_err());
        assert!(validate_npm_package_spec("file:../bad").is_err());
        assert!(validate_npm_package_spec("@onlyscope").is_err());
        assert!(validate_npm_package_spec("foo@--registry=https://evil.example").is_err());
        assert!(validate_npm_package_spec("foo@-g").is_err());
        assert!(validate_npm_package_spec("@scope/-bad").is_err());
        assert!(validate_npm_package_spec("foo@../bar").is_err());
        assert!(validate_npm_package_spec("foo@").is_err());

        let env = NodeEnvironment {
            env_id: "path:default".to_owned(),
            source: NodeEnvSource::Path,
            node_bin: Some(PathBuf::from("/usr/local/bin/node")),
            node_version: Some("v24.0.0".to_owned()),
            bin_dir: PathBuf::from("/usr/local/bin"),
            managers: vec![
                NodeManagerInfo {
                    kind: NodeManagerKind::Npm,
                    bin_path: PathBuf::from("/usr/local/bin/npm"),
                    global_node_modules: None,
                },
                NodeManagerInfo {
                    kind: NodeManagerKind::Pnpm,
                    bin_path: PathBuf::from("/usr/local/bin/pnpm"),
                    global_node_modules: None,
                },
                NodeManagerInfo {
                    kind: NodeManagerKind::Yarn,
                    bin_path: PathBuf::from("/usr/local/bin/yarn"),
                    global_node_modules: None,
                },
                NodeManagerInfo {
                    kind: NodeManagerKind::Bun,
                    bin_path: PathBuf::from("/usr/local/bin/bun"),
                    global_node_modules: None,
                },
            ],
            is_path_default: true,
        };

        let npm_plan =
            plan_node_manager_command(&env, NodeManagerKind::Npm, "@deepseek-ai/dsh", false)
                .unwrap();
        assert_eq!(npm_plan.args, vec!["install", "-g", "@deepseek-ai/dsh"]);
        assert!(!npm_plan.args.iter().any(|a| a.contains("ignore-scripts")));
        assert_eq!(
            npm_plan.required_permissions,
            vec![
                "exec:node-package-manager".to_owned(),
                "install:node/deepseek-ai/dsh".to_owned()
            ]
        );

        let npm_up =
            plan_node_manager_command(&env, NodeManagerKind::Npm, "@deepseek-ai/dsh", true)
                .unwrap();
        assert_eq!(
            npm_up.args,
            vec!["install", "-g", "@deepseek-ai/dsh@latest"]
        );

        let pnpm_plan =
            plan_node_manager_command(&env, NodeManagerKind::Pnpm, "typescript", false).unwrap();
        assert_eq!(pnpm_plan.args, vec!["add", "-g", "typescript"]);

        let yarn_plan =
            plan_node_manager_command(&env, NodeManagerKind::Yarn, "typescript", false).unwrap();
        assert_eq!(yarn_plan.args, vec!["global", "add", "typescript"]);

        let bun_plan =
            plan_node_manager_command(&env, NodeManagerKind::Bun, "typescript", false).unwrap();
        assert_eq!(bun_plan.args, vec!["add", "-g", "typescript"]);
    }

    #[cfg(unix)]
    #[test]
    fn install_or_upgrade_enforces_permissions_and_runs_with_clean_env() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let bin_dir = tmp.path().join("bin");
        let fake_npm = bin_dir.join("npm");
        touch_exec(
            &fake_npm,
            "#!/bin/sh\necho \"ARGS=$* NODE_OPTIONS=${NODE_OPTIONS:-unset}\"\n",
        );

        let env = NodeEnvironment {
            env_id: "path:default".to_owned(),
            source: NodeEnvSource::Path,
            node_bin: Some(bin_dir.join("node")),
            node_version: Some("v24.0.0".to_owned()),
            bin_dir,
            managers: vec![NodeManagerInfo {
                kind: NodeManagerKind::Npm,
                bin_path: fake_npm,
                global_node_modules: None,
            }],
            is_path_default: true,
        };

        // Must refuse before permissions are granted.
        let err = install_or_upgrade_node_package(
            &data_dir,
            &env,
            NodeManagerKind::Npm,
            "@deepseek-ai/dsh",
            false,
        )
        .unwrap_err();
        assert!(matches!(err, NodeEnvError::Permission(_)));

        // Grant both required permissions.
        fs::create_dir_all(data_dir.join("etc")).unwrap();
        fs::write(
            data_dir.join("etc/permissions"),
            "exec:node-package-manager\ninstall:node/deepseek-ai/dsh\n",
        )
        .unwrap();

        let res = install_or_upgrade_node_package(
            &data_dir,
            &env,
            NodeManagerKind::Npm,
            "@deepseek-ai/dsh",
            true,
        )
        .unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(res
            .stdout
            .contains("ARGS=install -g @deepseek-ai/dsh@latest NODE_OPTIONS=unset"));
    }

    #[test]
    fn json_rpc_sets_preferences_and_persists_them() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("data");

        let resp1 = handle_json_rpc_at(
            &data_dir,
            r#"{"jsonrpc":"2.0","id":1,"method":"node.environments.set_default","params":{"env_id":"nvm:v22.19.0"}}"#,
        );
        let v1: Value = serde_json::from_str(&resp1).unwrap();
        assert_eq!(
            v1["result"]["preferences"]["global_default_env_id"],
            "nvm:v22.19.0"
        );

        let resp2 = handle_json_rpc_at(
            &data_dir,
            r#"{"jsonrpc":"2.0","id":2,"method":"node.environments.set_app_override","params":{"app":"@deepseek-ai/dsh","env_id":"fnm:v24.1.0"}}"#,
        );
        let v2: Value = serde_json::from_str(&resp2).unwrap();
        assert_eq!(
            v2["result"]["preferences"]["app_overrides"]["@deepseek-ai/dsh"],
            "fnm:v24.1.0"
        );
    }

    #[test]
    fn scans_project_node_lockfiles_for_npm_pnpm_yarn_and_bun() {
        let tmp = tempdir().unwrap();

        // npm package-lock.json
        let npm_dir = tmp.path().join("npm-proj");
        fs::create_dir_all(&npm_dir).unwrap();
        fs::write(
            npm_dir.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{"name":"demo"},"node_modules/is-odd":{"version":"3.0.1"}}}"#,
        ).unwrap();
        let (kind, deps) = scan_project_node_lockfile(&npm_dir).unwrap();
        assert_eq!(kind, NodeLockfileKind::NpmPackageLock);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "is-odd");
        assert_eq!(deps[0].version, "3.0.1");

        // pnpm-lock.yaml
        let pnpm_dir = tmp.path().join("pnpm-proj");
        fs::create_dir_all(&pnpm_dir).unwrap();
        fs::write(
            pnpm_dir.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'
packages:
  '@scope/pkg@1.2.3':
    resolution: {}
",
        )
        .unwrap();
        let (kind, deps) = scan_project_node_lockfile(&pnpm_dir).unwrap();
        assert_eq!(kind, NodeLockfileKind::PnpmLock);
        assert_eq!(deps[0].name, "@scope/pkg");
        assert_eq!(deps[0].version, "1.2.3");

        // yarn.lock
        let yarn_dir = tmp.path().join("yarn-proj");
        fs::create_dir_all(&yarn_dir).unwrap();
        fs::write(
            yarn_dir.join("yarn.lock"),
            r#"# yarn lockfile v1
is-odd@^3.0.0:
  version "3.0.1"
"#,
        )
        .unwrap();
        let (kind, deps) = scan_project_node_lockfile(&yarn_dir).unwrap();
        assert_eq!(kind, NodeLockfileKind::YarnLock);
        assert_eq!(deps[0].name, "is-odd");
        assert_eq!(deps[0].version, "3.0.1");

        // bun.lock
        let bun_dir = tmp.path().join("bun-proj");
        fs::create_dir_all(&bun_dir).unwrap();
        fs::write(
            bun_dir.join("bun.lock"),
            r#"{"lockfileVersion":1,"packages":{"is-odd":["is-odd@3.0.1",""]}}"#,
        )
        .unwrap();
        let (kind, deps) = scan_project_node_lockfile(&bun_dir).unwrap();
        assert_eq!(kind, NodeLockfileKind::BunLock);
        assert_eq!(deps[0].name, "is-odd");
        assert_eq!(deps[0].version, "3.0.1");

        // Relative path must be rejected
        assert!(scan_project_node_lockfile(Path::new("relative/dir")).is_err());
    }
}
