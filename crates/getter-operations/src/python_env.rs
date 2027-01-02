//! Python environment auto-discovery, read-only package & requirements
//! inventory, PEP 668 externally-managed enforcement, per-app / global default
//! environment preferences, and permission-gated package installation/upgrade.
//!
//! Supported managers:
//! - plain `pip` (including `requirements.txt` and virtualenv `pip`)
//! - `uv tool`
//! - `pipx`
//! - `uv` (`uv pip`)
//! - `Poetry`
//!
//! **PEP 668 policy**: system Python installations containing an
//! `EXTERNALLY-MANAGED` marker are strictly **check-only** — `getter` refuses
//! to run `pip` or `uv pip` mutations against them and never passes
//! `--break-system-packages`.
//!
//! All execution is permission-gated via `exec:python-package-manager` (local
//! grant only; never remote or `grant_all_pending`) and `install:python/<pkg>`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::permissions::{self, PermissionError};

pub const PYTHON_ENV_PREFS_REL_PATH: &str = "etc/python-environments.json";
pub const PYTHON_EXEC_PERMISSION: &str = "exec:python-package-manager";

/// Supported Python package / tool managers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonManagerKind {
    Pip,
    UvTool,
    Pipx,
    Uv,
    Poetry,
}

impl PythonManagerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pip => "pip",
            Self::UvTool => "uv_tool",
            Self::Pipx => "pipx",
            Self::Uv => "uv",
            Self::Poetry => "poetry",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pip" => Some(Self::Pip),
            "uv_tool" | "uv-tool" | "uvtool" => Some(Self::UvTool),
            "pipx" => Some(Self::Pipx),
            "uv" => Some(Self::Uv),
            "poetry" => Some(Self::Poetry),
            _ => None,
        }
    }
}

/// How a Python environment was discovered on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonEnvSource {
    Path,
    Pyenv,
    UvManaged,
    Conda,
    Venv,
    UvTool,
    Pipx,
    Poetry,
}

impl PythonEnvSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Pyenv => "pyenv",
            Self::UvManaged => "uv_python",
            Self::Conda => "conda",
            Self::Venv => "venv",
            Self::UvTool => "uv_tool",
            Self::Pipx => "pipx",
            Self::Poetry => "poetry",
        }
    }
}

/// Detected Python package manager binary and its package root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonManagerInfo {
    pub kind: PythonManagerKind,
    pub bin_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages_root: Option<PathBuf>,
}

/// Discovered Python environment on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonEnvironment {
    pub env_id: String,
    pub source: PythonEnvSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_version: Option<String>,
    pub bin_dir: PathBuf,
    pub managers: Vec<PythonManagerInfo>,
    pub is_path_default: bool,
    /// True when the environment contains a PEP 668 `EXTERNALLY-MANAGED`
    /// marker file; such environments are strictly check-only.
    pub pep668_externally_managed: bool,
}

/// Installed Python distribution discovered read-only via `.dist-info/METADATA`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonInstalledPackage {
    pub name: String,
    pub version: String,
    pub manager: PythonManagerKind,
    pub env_id: String,
    pub dist_info_path: PathBuf,
}

/// Parsed requirement line from `requirements.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonRequirement {
    pub name: String,
    pub raw_spec: String,
    pub line: usize,
}

/// Persisted Python environment preferences under
/// `{data_dir}/etc/python-environments.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonEnvPreferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_default_env_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app_overrides: BTreeMap<String, String>,
    /// Optional user-registered virtualenv directories (for venv `pip` discovery).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registered_venvs: Vec<PathBuf>,
}

impl PythonEnvPreferences {
    pub fn load(data_dir: &Path) -> Result<Self, PythonEnvError> {
        let path = data_dir.join(PYTHON_ENV_PREFS_REL_PATH);
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| PythonEnvError::ConfigParse(format!("{}: {e}", path.display()))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(PythonEnvError::Io(err)),
        }
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), PythonEnvError> {
        let path = data_dir.join(PYTHON_ENV_PREFS_REL_PATH);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| PythonEnvError::ConfigParse(e.to_string()))?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Resolves effective Python environment:
    /// `app_override > global_default > first PATH python > first discovered`.
    pub fn resolve_env<'a>(
        &self,
        discovered: &'a [PythonEnvironment],
        app_key: Option<&str>,
    ) -> Option<&'a PythonEnvironment> {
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

/// Planned non-shell invocation for a Python package manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonCommandPlan {
    pub env_id: String,
    pub manager: PythonManagerKind,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub prepend_path_dir: PathBuf,
    pub required_permissions: Vec<String>,
}

/// Result of executing a permission-gated Python package manager command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonCommandResult {
    pub env_id: String,
    pub manager: PythonManagerKind,
    pub executable: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Error)]
pub enum PythonEnvError {
    #[error("invalid python package specification '{0}'")]
    InvalidPackageSpec(String),
    #[error(
        "python environment '{env_id}' is PEP 668 EXTERNALLY-MANAGED (check-only); use a virtualenv, uv tool, or pipx instead"
    )]
    Pep668ExternallyManaged { env_id: String },
    #[error("python environment '{0}' not found")]
    EnvironmentNotFound(String),
    #[error("package manager '{manager}' is not available in python environment '{env_id}'")]
    ManagerNotAvailable { env_id: String, manager: String },
    #[error(transparent)]
    Permission(#[from] PermissionError),
    #[error("python preferences parse error: {0}")]
    ConfigParse(String),
    #[error("command timed out after {timeout_secs}s")]
    Timeout { timeout_secs: u64 },
    #[error("unsafe or invalid requirements file '{path}': {reason}")]
    UnsafeRequirements { path: String, reason: String },
    #[error("invalid project directory '{path}': {reason}")]
    InvalidProjectDir { path: String, reason: String },
    #[error("filesystem or process error: {0}")]
    Io(#[from] std::io::Error),
}

/// Normalizes a PEP 503 Python distribution name (lowercased, runs of `[-_.]`
/// collapsed to `-`).
pub fn normalize_pep503_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    out.trim_end_matches('-').to_owned()
}

/// Extracts the bare distribution name from a PEP 508 spec (e.g.
/// `requests>=2.31,<3` -> `requests`).
pub fn extract_python_package_name(spec: &str) -> &str {
    let trimmed = spec.trim();
    let end = trimmed
        .find(['=', '<', '>', '!', '~', '[', ';'])
        .unwrap_or(trimmed.len());
    trimmed[..end].trim()
}

/// Returns the install permission id for a Python package (e.g.
/// `install:python/ruff`).
pub fn python_install_permission_id(package_spec: &str) -> String {
    let norm = normalize_pep503_name(extract_python_package_name(package_spec));
    format!("install:python/{norm}")
}

/// Strictly validates a Python package name or PEP 508 versioned requirement
/// (e.g. `ruff`, `ruff==0.9.1`, `requests>=2.31,<3.0`).
/// Rejects option injection (leading `-`), URLs, path traversal, and shell
/// metacharacters.
pub fn validate_python_package_spec(spec: &str) -> Result<&str, PythonEnvError> {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains("://")
        || trimmed.contains('@')
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, ';' | '|' | '&' | '$' | '`' | '/' | '\\' | '"' | '\'')
        })
    {
        return Err(PythonEnvError::InvalidPackageSpec(spec.to_owned()));
    }
    let name = extract_python_package_name(trimmed);
    if name.is_empty()
        || !name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !name
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(PythonEnvError::InvalidPackageSpec(spec.to_owned()));
    }
    let rest = &trimmed[name.len()..];
    if !rest.is_empty() {
        // Optional version specifier clauses only (e.g. `==1.2.3`, `>=1.0,<2`).
        if !rest.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '=' | '<' | '>' | '!' | '~' | '.' | ',' | '*' | '+' | '-')
        }) || rest.starts_with('-')
        {
            return Err(PythonEnvError::InvalidPackageSpec(spec.to_owned()));
        }
    }
    Ok(trimmed)
}

/// Checks whether a Python prefix is marked PEP 668 `EXTERNALLY-MANAGED`.
/// Virtualenvs (containing `pyvenv.cfg`) are never PEP 668 system Pythons.
fn prefix_has_externally_managed(prefix: &Path) -> bool {
    if prefix.join("pyvenv.cfg").is_file() {
        return false;
    }
    if prefix.join("EXTERNALLY-MANAGED").is_file()
        || prefix.join("Lib/EXTERNALLY-MANAGED").is_file()
    {
        return true;
    }
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        if let Ok(entries) = fs::read_dir(&lib_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("python") && entry.path().join("EXTERNALLY-MANAGED").is_file() {
                    return true;
                }
            }
        }
    }
    false
}

pub fn is_pep668_externally_managed(bin_dir: &Path) -> bool {
    if bin_dir.join("pyvenv.cfg").is_file() {
        return false;
    }
    if let Some(prefix) = bin_dir.parent() {
        if prefix.join("pyvenv.cfg").is_file() {
            return false;
        }
        if prefix_has_externally_managed(prefix) {
            return true;
        }
    }
    // Windows root installs place python.exe directly in the prefix (C:\Python312\python.exe).
    prefix_has_externally_managed(bin_dir)
}

pub fn is_pep668_externally_managed_for_python(bin_dir: &Path, python_bin: &Path) -> bool {
    // Real virtualenvs have pyvenv.cfg next to bin/ or Scripts/ and are never PEP 668.
    if bin_dir
        .parent()
        .is_some_and(|p| p.join("pyvenv.cfg").is_file())
    {
        return false;
    }
    if is_pep668_externally_managed(bin_dir) {
        return true;
    }
    // Resolve symlinked system Pythons (e.g. /bin/python3 -> /usr/bin/python3.13).
    if let Ok(canon) = fs::canonicalize(python_bin) {
        if let Some(canon_bin_dir) = canon.parent() {
            if is_pep668_externally_managed(canon_bin_dir) {
                return true;
            }
        }
    }
    false
}

/// Environment snapshot for deterministic Python environment discovery.
#[derive(Debug, Clone, Default)]
pub struct PythonDiscoveryContext {
    pub home_dir: Option<PathBuf>,
    pub path_entries: Vec<PathBuf>,
    pub env_vars: BTreeMap<String, String>,
    pub registered_venvs: Vec<PathBuf>,
}

impl PythonDiscoveryContext {
    pub fn from_host(registered_venvs: Vec<PathBuf>) -> Self {
        let home_dir = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let path_entries = env::var_os("PATH")
            .map(|p| env::split_paths(&p).collect())
            .unwrap_or_default();
        let mut env_vars = BTreeMap::new();
        for key in [
            "PYENV_ROOT",
            "VIRTUAL_ENV",
            "CONDA_PREFIX",
            "UV_TOOL_DIR",
            "UV_PYTHON_INSTALL_DIR",
            "PIPX_HOME",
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
            registered_venvs,
        }
    }

    fn env_path(&self, key: &str) -> Option<PathBuf> {
        self.env_vars.get(key).map(PathBuf::from)
    }
}

/// Auto-discovers Python environments on the current host (100% read-only).
pub fn discover_python_environments(registered_venvs: &[PathBuf]) -> Vec<PythonEnvironment> {
    discover_python_environments_with(&PythonDiscoveryContext::from_host(
        registered_venvs.to_vec(),
    ))
}

/// Auto-discovers Python environments using an explicit `PythonDiscoveryContext`.
pub fn discover_python_environments_with(ctx: &PythonDiscoveryContext) -> Vec<PythonEnvironment> {
    let mut envs: Vec<PythonEnvironment> = Vec::new();
    let mut seen_pythons: BTreeMap<PathBuf, usize> = BTreeMap::new();

    let py_names: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe"]
    } else {
        &["python3", "python"]
    };

    let find_py_in = |dir: &Path| -> Option<PathBuf> {
        py_names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
    };

    // 1. Scan PATH in order — first Python is the default.
    let mut found_path_default = false;
    for dir in &ctx.path_entries {
        let Some(py_bin) = find_py_in(dir) else {
            continue;
        };
        let canon = fs::canonicalize(&py_bin).unwrap_or_else(|_| py_bin.clone());
        if let Some(&idx) = seen_pythons.get(&canon) {
            if !found_path_default {
                envs[idx].is_path_default = true;
                found_path_default = true;
            }
            continue;
        }
        let is_default = !found_path_default;
        found_path_default = true;
        let is_venv = dir.parent().is_some_and(|p| p.join("pyvenv.cfg").is_file());
        let env_id = if is_default {
            "path:default".to_owned()
        } else {
            format!("path:{}", sanitize_id_segment(&dir.display().to_string()))
        };
        let pep668 = is_pep668_externally_managed_for_python(dir, &py_bin);
        let managers = detect_python_managers_for_bin_dir(dir, &py_bin, ctx);
        seen_pythons.insert(canon, envs.len());
        envs.push(PythonEnvironment {
            env_id,
            source: if is_venv {
                PythonEnvSource::Venv
            } else {
                PythonEnvSource::Path
            },
            python_bin: Some(py_bin),
            python_version: infer_python_version_from_dir(dir),
            bin_dir: dir.clone(),
            managers,
            is_path_default: is_default,
            pep668_externally_managed: pep668,
        });
    }

    // 2. Active VIRTUAL_ENV and user-registered venvs.
    let mut venv_roots: Vec<PathBuf> = ctx.registered_venvs.clone();
    if let Some(active) = ctx.env_path("VIRTUAL_ENV") {
        venv_roots.push(active);
    }
    for vroot in venv_roots {
        let bin_dir = if cfg!(windows) && vroot.join("Scripts").is_dir() {
            vroot.join("Scripts")
        } else {
            vroot.join("bin")
        };
        let Some(py_bin) = find_py_in(&bin_dir) else {
            continue;
        };
        let canon = fs::canonicalize(&py_bin).unwrap_or_else(|_| py_bin.clone());
        if seen_pythons.contains_key(&canon) {
            continue;
        }
        let label = vroot.file_name().and_then(|s| s.to_str()).unwrap_or("venv");
        let env_id = format!("venv:{}", sanitize_id_segment(label));
        let pep668 = is_pep668_externally_managed_for_python(&bin_dir, &py_bin);
        let managers = detect_python_managers_for_bin_dir(&bin_dir, &py_bin, ctx);
        seen_pythons.insert(canon, envs.len());
        envs.push(PythonEnvironment {
            env_id,
            source: PythonEnvSource::Venv,
            python_bin: Some(py_bin),
            python_version: infer_python_version_from_dir(&bin_dir),
            bin_dir,
            managers,
            is_path_default: false,
            pep668_externally_managed: pep668,
        });
    }

    // 3. pyenv & uv-managed Pythons & conda envs (read-only).
    let mut multi_roots: Vec<(PythonEnvSource, PathBuf)> = Vec::new();
    if let Some(home) = ctx.home_dir.as_deref() {
        let pyenv_root = ctx
            .env_path("PYENV_ROOT")
            .unwrap_or_else(|| home.join(".pyenv"));
        multi_roots.push((PythonEnvSource::Pyenv, pyenv_root.join("versions")));

        let uv_py_root = ctx
            .env_path("UV_PYTHON_INSTALL_DIR")
            .unwrap_or_else(|| home.join(".local/share/uv/python"));
        multi_roots.push((PythonEnvSource::UvManaged, uv_py_root));

        for conda_base in [
            home.join("miniconda3/envs"),
            home.join("miniforge3/envs"),
            home.join("anaconda3/envs"),
            home.join(".conda/envs"),
        ] {
            multi_roots.push((PythonEnvSource::Conda, conda_base));
        }
    }

    for (source, root) in multi_roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for env_dir in dirs {
            let name = env_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_owned();
            let bin_dir = if cfg!(windows) && env_dir.join("Scripts").is_dir() {
                env_dir.join("Scripts")
            } else {
                env_dir.join("bin")
            };
            let Some(py_bin) = find_py_in(&bin_dir) else {
                continue;
            };
            let canon = fs::canonicalize(&py_bin).unwrap_or_else(|_| py_bin.clone());
            if seen_pythons.contains_key(&canon) {
                continue;
            }
            let pep668 = is_pep668_externally_managed(&bin_dir);
            let managers = detect_python_managers_for_bin_dir(&bin_dir, &py_bin, ctx);
            let env_id = format!("{}:{}", source.as_str(), sanitize_id_segment(&name));
            seen_pythons.insert(canon, envs.len());
            envs.push(PythonEnvironment {
                env_id,
                source,
                python_bin: Some(py_bin),
                python_version: Some(name),
                bin_dir,
                managers,
                is_path_default: false,
                pep668_externally_managed: pep668,
            });
        }
    }

    // 4. uv tool environment (if uv binary is available)
    if let Some(uv_bin) = find_bin_in_path("uv", ctx) {
        let uv_tool_dir = ctx.env_path("UV_TOOL_DIR").or_else(|| {
            ctx.home_dir
                .as_ref()
                .map(|h| h.join(".local/share/uv/tools"))
        });
        envs.push(PythonEnvironment {
            env_id: "uv_tool:default".to_owned(),
            source: PythonEnvSource::UvTool,
            python_bin: None,
            python_version: None,
            bin_dir: uv_bin
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .to_path_buf(),
            managers: vec![PythonManagerInfo {
                kind: PythonManagerKind::UvTool,
                bin_path: uv_bin,
                packages_root: uv_tool_dir.filter(|p| p.is_dir()),
            }],
            is_path_default: false,
            pep668_externally_managed: false,
        });
    }

    // 5. pipx environment (if pipx binary is available)
    if let Some(pipx_bin) = find_bin_in_path("pipx", ctx) {
        let pipx_venvs = ctx
            .env_path("PIPX_HOME")
            .or_else(|| ctx.home_dir.as_ref().map(|h| h.join(".local/share/pipx")))
            .map(|p| p.join("venvs"));
        envs.push(PythonEnvironment {
            env_id: "pipx:default".to_owned(),
            source: PythonEnvSource::Pipx,
            python_bin: None,
            python_version: None,
            bin_dir: pipx_bin
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .to_path_buf(),
            managers: vec![PythonManagerInfo {
                kind: PythonManagerKind::Pipx,
                bin_path: pipx_bin,
                packages_root: pipx_venvs.filter(|p| p.is_dir()),
            }],
            is_path_default: false,
            pep668_externally_managed: false,
        });
    }

    // 6. Poetry environment (if poetry binary is available)
    if let Some(poetry_bin) = find_bin_in_path("poetry", ctx) {
        envs.push(PythonEnvironment {
            env_id: "poetry:default".to_owned(),
            source: PythonEnvSource::Poetry,
            python_bin: None,
            python_version: None,
            bin_dir: poetry_bin
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .to_path_buf(),
            managers: vec![PythonManagerInfo {
                kind: PythonManagerKind::Poetry,
                bin_path: poetry_bin,
                packages_root: None,
            }],
            is_path_default: false,
            pep668_externally_managed: false,
        });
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

fn find_bin_in_path(name: &str, ctx: &PythonDiscoveryContext) -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        match name {
            "uv" => &["uv.exe", "uv"],
            "pipx" => &["pipx.exe", "pipx"],
            "poetry" => &["poetry.exe", "poetry"],
            _ => &[name],
        }
    } else {
        &[name]
    };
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

fn find_site_packages(bin_dir: &Path) -> Option<PathBuf> {
    let direct_win_sp = bin_dir.join("Lib/site-packages");
    if direct_win_sp.is_dir() {
        return Some(direct_win_sp);
    }
    let prefix = bin_dir.parent()?;
    let win_sp = prefix.join("Lib/site-packages");
    if win_sp.is_dir() {
        return Some(win_sp);
    }
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        if let Ok(entries) = fs::read_dir(&lib_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("python") {
                    let sp = entry.path().join("site-packages");
                    if sp.is_dir() {
                        return Some(sp);
                    }
                    let dp = entry.path().join("dist-packages");
                    if dp.is_dir() {
                        return Some(dp);
                    }
                }
            }
        }
    }
    None
}

fn infer_python_version_from_dir(bin_dir: &Path) -> Option<String> {
    let prefix = bin_dir.parent()?;
    let lib_dir = prefix.join("lib");
    if let Ok(entries) = fs::read_dir(&lib_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(ver) = name.strip_prefix("python") {
                if ver.starts_with("3.") || ver.starts_with("2.") {
                    return Some(ver.to_owned());
                }
            }
        }
    }
    None
}

fn detect_python_managers_for_bin_dir(
    bin_dir: &Path,
    python_bin: &Path,
    ctx: &PythonDiscoveryContext,
) -> Vec<PythonManagerInfo> {
    let mut managers = Vec::new();
    let site_packages = find_site_packages(bin_dir);
    // `python -m pip` is the canonical way to invoke pip bound to this interpreter.
    managers.push(PythonManagerInfo {
        kind: PythonManagerKind::Pip,
        bin_path: python_bin.to_path_buf(),
        packages_root: site_packages.clone(),
    });
    if let Some(uv_bin) = find_bin_in_path("uv", ctx) {
        managers.push(PythonManagerInfo {
            kind: PythonManagerKind::Uv,
            bin_path: uv_bin,
            packages_root: site_packages,
        });
    }
    managers
}

/// Scans a `site-packages` directory for `*.dist-info/METADATA` files (read-only).
pub fn scan_site_packages(
    site_packages_dir: &Path,
    manager: PythonManagerKind,
    env_id: &str,
) -> Vec<PythonInstalledPackage> {
    let mut pkgs = Vec::new();
    let Ok(entries) = fs::read_dir(site_packages_dir) else {
        return pkgs;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".dist-info") {
            continue;
        }
        let dist_dir = entry.path();
        if let Some((pkg_name, version)) = parse_dist_info_metadata(&dist_dir.join("METADATA")) {
            pkgs.push(PythonInstalledPackage {
                name: pkg_name,
                version,
                manager,
                env_id: env_id.to_owned(),
                dist_info_path: dist_dir,
            });
        }
    }
    pkgs.sort_by(|a, b| a.name.cmp(&b.name));
    pkgs
}

fn parse_dist_info_metadata(metadata_path: &Path) -> Option<(String, String)> {
    let raw = fs::read_to_string(metadata_path).ok()?;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for line in raw.lines() {
        if line.is_empty() {
            break; // End of RFC 822 headers.
        }
        if let Some(v) = line.strip_prefix("Name:") {
            name = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("Version:") {
            version = Some(v.trim().to_owned());
        }
        if name.is_some() && version.is_some() {
            break;
        }
    }
    match (name, version) {
        (Some(n), Some(v)) if !n.is_empty() && !v.is_empty() => Some((n, v)),
        _ => None,
    }
}

/// Scans `uv tool` or `pipx` isolated tool venv directories read-only.
fn scan_isolated_tool_venvs(
    tools_root: &Path,
    manager: PythonManagerKind,
    env_id: &str,
) -> Vec<PythonInstalledPackage> {
    let mut pkgs = Vec::new();
    let Ok(entries) = fs::read_dir(tools_root) else {
        return pkgs;
    };
    for entry in entries.flatten() {
        let tool_dir = entry.path();
        if !tool_dir.is_dir() {
            continue;
        }
        let tool_name = normalize_pep503_name(&entry.file_name().to_string_lossy());
        let bin_dir = if cfg!(windows) && tool_dir.join("Scripts").is_dir() {
            tool_dir.join("Scripts")
        } else {
            tool_dir.join("bin")
        };
        if let Some(sp) = find_site_packages(&bin_dir) {
            for pkg in scan_site_packages(&sp, manager, env_id) {
                if normalize_pep503_name(&pkg.name) == tool_name {
                    pkgs.push(pkg);
                }
            }
        }
    }
    pkgs.sort_by(|a, b| a.name.cmp(&b.name));
    pkgs
}

/// Lists installed Python packages across all discovered environments (read-only).
pub fn list_installed_python_packages(
    environments: &[PythonEnvironment],
) -> Vec<PythonInstalledPackage> {
    let mut seen_roots: BTreeSet<(PythonManagerKind, PathBuf)> = BTreeSet::new();
    let mut all = Vec::new();
    for env in environments {
        for mgr in &env.managers {
            let Some(root) = mgr.packages_root.as_deref() else {
                continue;
            };
            let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
            if !seen_roots.insert((mgr.kind, canon)) {
                continue;
            }
            match mgr.kind {
                PythonManagerKind::UvTool | PythonManagerKind::Pipx => {
                    all.extend(scan_isolated_tool_venvs(root, mgr.kind, &env.env_id));
                }
                PythonManagerKind::Pip => {
                    all.extend(scan_site_packages(root, mgr.kind, &env.env_id));
                }
                PythonManagerKind::Uv | PythonManagerKind::Poetry => {}
            }
        }
    }
    all
}

/// Parses a `requirements.txt` file read-only (skipping comments, blank lines,
/// and pip option flags like `-r` / `--index-url`).
const MAX_REQUIREMENTS_FILE_BYTES: u64 = 1024 * 1024;

pub fn detect_installed_python_package(
    environments: &[PythonEnvironment],
    package_name: &str,
) -> Option<PythonInstalledPackage> {
    let target = normalize_pep503_name(extract_python_package_name(package_name));
    list_installed_python_packages(environments)
        .into_iter()
        .find(|pkg| normalize_pep503_name(&pkg.name) == target)
}

fn validate_requirements_file_path(path: &Path) -> Result<(), PythonEnvError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PythonEnvError::UnsafeRequirements {
            path: path.display().to_string(),
            reason: "requirements path must be an absolute path without '..'".to_owned(),
        });
    }
    let valid_name = path.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
        let lower = n.to_ascii_lowercase();
        lower.ends_with(".txt") || lower.ends_with(".in")
    });
    if !valid_name {
        return Err(PythonEnvError::UnsafeRequirements {
            path: path.display().to_string(),
            reason: "requirements file must have a .txt or .in extension".to_owned(),
        });
    }
    let meta = fs::symlink_metadata(path).map_err(|e| PythonEnvError::UnsafeRequirements {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PythonEnvError::UnsafeRequirements {
            path: path.display().to_string(),
            reason: "requirements path must be a regular non-symlink file".to_owned(),
        });
    }
    if meta.len() > MAX_REQUIREMENTS_FILE_BYTES {
        return Err(PythonEnvError::UnsafeRequirements {
            path: path.display().to_string(),
            reason: format!("requirements file exceeds {MAX_REQUIREMENTS_FILE_BYTES} bytes"),
        });
    }
    Ok(())
}

fn logical_requirements_lines(raw: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 1usize;
    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let no_comment = line.split('#').next().unwrap_or("");
        let trimmed_end = no_comment.trim_end();
        if buf.is_empty() {
            start_line = line_no;
        }
        if let Some(cont) = trimmed_end.strip_suffix('\\') {
            buf.push_str(cont.trim());
            buf.push(' ');
            continue;
        }
        buf.push_str(trimmed_end.trim());
        let combined = buf.trim().to_owned();
        buf.clear();
        if !combined.is_empty() {
            out.push((start_line, combined));
        }
    }
    if !buf.trim().is_empty() {
        out.push((start_line, buf.trim().to_owned()));
    }
    out
}

/// Strictly validates every non-comment line in a requirements.txt file before
/// passing it to pip -r, rejecting pip options (--index-url, -e, -r, -f, etc.),
/// direct URLs, VCS refs, and local paths.
pub fn validate_requirements_txt(path: &Path) -> Result<Vec<PythonRequirement>, PythonEnvError> {
    validate_requirements_file_path(path)?;
    let raw = fs::read_to_string(path)?;
    let mut out = Vec::new();
    for (line_no, line) in logical_requirements_lines(&raw) {
        if line.starts_with('-') {
            return Err(PythonEnvError::UnsafeRequirements {
                path: path.display().to_string(),
                reason: format!("line {line_no}: pip option flags are not allowed ('{line}')"),
            });
        }
        if line.contains("://")
            || line.contains('@')
            || line.starts_with('.')
            || line.starts_with('/')
        {
            return Err(PythonEnvError::UnsafeRequirements {
                path: path.display().to_string(),
                reason: format!("line {line_no}: URLs, VCS specs, and local paths are not allowed"),
            });
        }
        let valid = validate_python_package_spec(&line).map_err(|_| {
            PythonEnvError::UnsafeRequirements {
                path: path.display().to_string(),
                reason: format!("line {line_no}: invalid package spec '{line}'"),
            }
        })?;
        out.push(PythonRequirement {
            name: normalize_pep503_name(extract_python_package_name(valid)),
            raw_spec: valid.to_owned(),
            line: line_no,
        });
    }
    Ok(out)
}

pub fn parse_requirements_txt(path: &Path) -> Result<Vec<PythonRequirement>, PythonEnvError> {
    validate_requirements_file_path(path)?;
    let raw = fs::read_to_string(path)?;
    let mut out = Vec::new();
    for (line_no, line) in logical_requirements_lines(&raw) {
        if line.starts_with('-') {
            continue;
        }
        if let Ok(valid) = validate_python_package_spec(&line) {
            out.push(PythonRequirement {
                name: normalize_pep503_name(extract_python_package_name(valid)),
                raw_spec: valid.to_owned(),
                line: line_no,
            });
        }
    }
    Ok(out)
}

fn validate_poetry_project_dir(dir: &Path) -> Result<(), PythonEnvError> {
    let disp = dir.display().to_string();
    if disp.starts_with('-')
        || !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PythonEnvError::InvalidProjectDir {
            path: disp,
            reason: "project_dir must be an absolute path without '..'".to_owned(),
        });
    }
    if !dir.is_dir() || !dir.join("pyproject.toml").is_file() {
        return Err(PythonEnvError::InvalidProjectDir {
            path: disp,
            reason: "project_dir must be an existing directory containing pyproject.toml"
                .to_owned(),
        });
    }
    Ok(())
}

/// Plans a non-shell Python package manager command, enforcing PEP 668
/// check-only policy on externally-managed system Pythons.
pub fn plan_python_manager_command(
    env: &PythonEnvironment,
    manager: PythonManagerKind,
    package_spec: &str,
    upgrade: bool,
    project_dir: Option<&Path>,
) -> Result<PythonCommandPlan, PythonEnvError> {
    let spec = validate_python_package_spec(package_spec)?;
    if env.pep668_externally_managed
        && matches!(manager, PythonManagerKind::Pip | PythonManagerKind::Uv)
    {
        return Err(PythonEnvError::Pep668ExternallyManaged {
            env_id: env.env_id.clone(),
        });
    }
    let mgr_info = env
        .managers
        .iter()
        .find(|m| m.kind == manager)
        .ok_or_else(|| PythonEnvError::ManagerNotAvailable {
            env_id: env.env_id.clone(),
            manager: manager.as_str().to_owned(),
        })?;

    let bare_name = extract_python_package_name(spec);
    let args = match manager {
        PythonManagerKind::Pip => {
            let mut a = vec!["-m".to_owned(), "pip".to_owned(), "install".to_owned()];
            if upgrade {
                a.push("--upgrade".to_owned());
            }
            a.push(spec.to_owned());
            a
        }
        PythonManagerKind::UvTool => {
            if upgrade && spec == bare_name {
                vec![
                    "tool".to_owned(),
                    "upgrade".to_owned(),
                    bare_name.to_owned(),
                ]
            } else if upgrade {
                vec![
                    "tool".to_owned(),
                    "install".to_owned(),
                    "--upgrade".to_owned(),
                    spec.to_owned(),
                ]
            } else {
                vec!["tool".to_owned(), "install".to_owned(), spec.to_owned()]
            }
        }
        PythonManagerKind::Pipx => {
            if upgrade && spec == bare_name {
                vec!["upgrade".to_owned(), bare_name.to_owned()]
            } else if upgrade {
                vec!["install".to_owned(), "--force".to_owned(), spec.to_owned()]
            } else {
                vec!["install".to_owned(), spec.to_owned()]
            }
        }
        PythonManagerKind::Uv => {
            let mut a = vec!["pip".to_owned(), "install".to_owned()];
            if upgrade {
                a.push("--upgrade".to_owned());
            }
            if let Some(py) = env.python_bin.as_deref() {
                a.push("--python".to_owned());
                a.push(py.display().to_string());
            }
            a.push(spec.to_owned());
            a
        }
        PythonManagerKind::Poetry => {
            let mut a = Vec::new();
            if let Some(dir) = project_dir {
                validate_poetry_project_dir(dir)?;
                a.push("--directory".to_owned());
                a.push(dir.display().to_string());
            }
            if upgrade {
                a.push("update".to_owned());
                a.push(bare_name.to_owned());
            } else {
                a.push("add".to_owned());
                a.push(spec.to_owned());
            }
            a
        }
    };

    let required_permissions = vec![
        PYTHON_EXEC_PERMISSION.to_owned(),
        python_install_permission_id(spec),
    ];

    Ok(PythonCommandPlan {
        env_id: env.env_id.clone(),
        manager,
        executable: mgr_info.bin_path.clone(),
        args,
        prepend_path_dir: env.bin_dir.clone(),
        required_permissions,
    })
}

/// Plans `python -m pip install -r <requirements.txt>` inside a non-PEP-668
/// Python environment (e.g. a virtualenv).
pub fn plan_pip_requirements_command(
    env: &PythonEnvironment,
    requirements_file: &Path,
    upgrade: bool,
) -> Result<PythonCommandPlan, PythonEnvError> {
    if env.pep668_externally_managed {
        return Err(PythonEnvError::Pep668ExternallyManaged {
            env_id: env.env_id.clone(),
        });
    }
    validate_requirements_txt(requirements_file)?;
    let mgr_info = env
        .managers
        .iter()
        .find(|m| m.kind == PythonManagerKind::Pip)
        .ok_or_else(|| PythonEnvError::ManagerNotAvailable {
            env_id: env.env_id.clone(),
            manager: "pip".to_owned(),
        })?;
    let mut args = vec!["-m".to_owned(), "pip".to_owned(), "install".to_owned()];
    if upgrade {
        args.push("--upgrade".to_owned());
    }
    args.push("-r".to_owned());
    args.push(requirements_file.display().to_string());

    Ok(PythonCommandPlan {
        env_id: env.env_id.clone(),
        manager: PythonManagerKind::Pip,
        executable: mgr_info.bin_path.clone(),
        args,
        prepend_path_dir: env.bin_dir.clone(),
        required_permissions: vec![
            PYTHON_EXEC_PERMISSION.to_owned(),
            "install:python/requirements".to_owned(),
        ],
    })
}

/// Executes a permission-gated Python package manager command.
pub const DEFAULT_PYTHON_CMD_TIMEOUT_SECS: u64 = 300;
const MAX_PYTHON_CMD_OUTPUT_BYTES: usize = 1024 * 1024;

pub fn execute_python_command_plan(
    data_dir: &Path,
    plan: &PythonCommandPlan,
) -> Result<PythonCommandResult, PythonEnvError> {
    execute_python_command_plan_with_timeout(
        data_dir,
        plan,
        std::time::Duration::from_secs(DEFAULT_PYTHON_CMD_TIMEOUT_SECS),
    )
}

pub fn execute_python_command_plan_with_timeout(
    data_dir: &Path,
    plan: &PythonCommandPlan,
    timeout: std::time::Duration,
) -> Result<PythonCommandResult, PythonEnvError> {
    permissions::require_ids(data_dir, &plan.required_permissions)?;

    let mut cmd = Command::new(&plan.executable);
    cmd.args(&plan.args);
    // Strip env vars that can bypass PEP 668, redirect indexes, or inject startup code.
    for key in [
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PIP_BREAK_SYSTEM_PACKAGES",
        "UV_BREAK_SYSTEM_PACKAGES",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "PIP_CONFIG_FILE",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("PIP_NO_INPUT", "1");

    let mut path_entries = vec![plan.prepend_path_dir.clone()];
    if let Some(existing) = env::var_os("PATH") {
        path_entries.extend(env::split_paths(&existing));
    }
    if let Ok(joined) = env::join_paths(path_entries) {
        cmd.env("PATH", joined);
    }

    match crate::node_env::run_bounded_subprocess(&mut cmd, timeout, MAX_PYTHON_CMD_OUTPUT_BYTES) {
        Ok((exit_code, stdout, stderr)) => Ok(PythonCommandResult {
            env_id: plan.env_id.clone(),
            manager: plan.manager,
            executable: plan.executable.display().to_string(),
            args: plan.args.clone(),
            exit_code,
            stdout,
            stderr,
        }),
        Err(Ok(timeout_secs)) => Err(PythonEnvError::Timeout { timeout_secs }),
        Err(Err(io_err)) => Err(PythonEnvError::Io(io_err)),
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

/// JSON-RPC handler for `python.*` methods:
/// - `python.environments.list`
/// - `python.environments.set_default`
/// - `python.environments.set_app_override`
/// - `python.packages.list`
/// - `python.requirements.parse`
/// - `python.packages.plan` / `python.packages.install` / `python.packages.upgrade`
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_err(Value::Null, -32700, "invalid JSON");
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "python.environments.list" => {
            let prefs = PythonEnvPreferences::load(data_dir).unwrap_or_default();
            let environments = discover_python_environments(&prefs.registered_venvs);
            let effective_default = prefs
                .resolve_env(&environments, None)
                .map(|e| e.env_id.clone());
            rpc_ok(
                id,
                json!({
                    "environments": environments,
                    "preferences": prefs,
                    "effective_default_env_id": effective_default,
                }),
            )
        }
        "python.environments.set_default" => {
            let mut prefs = match PythonEnvPreferences::load(data_dir) {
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
        "python.environments.set_app_override" => {
            let Some(app) = params
                .get("app")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return rpc_err(id, -32602, "missing required 'app' parameter");
            };
            let mut prefs = match PythonEnvPreferences::load(data_dir) {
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
        "python.packages.list" => {
            let prefs = PythonEnvPreferences::load(data_dir).unwrap_or_default();
            let environments = discover_python_environments(&prefs.registered_venvs);
            let env_filter = params.get("env_id").and_then(Value::as_str);
            let packages: Vec<PythonInstalledPackage> =
                list_installed_python_packages(&environments)
                    .into_iter()
                    .filter(|p| env_filter.is_none_or(|e| p.env_id == e))
                    .collect();
            rpc_ok(id, json!({ "packages": packages }))
        }
        "python.requirements.parse" => {
            let Some(path) = params.get("path").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required 'path' parameter");
            };
            match parse_requirements_txt(Path::new(path)) {
                Ok(reqs) => rpc_ok(id, json!({ "requirements": reqs })),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "python.packages.plan" | "python.packages.install" | "python.packages.upgrade" => {
            let Some(pkg) = params.get("package").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required 'package' parameter");
            };
            let upgrade = method == "python.packages.upgrade"
                || params
                    .get("upgrade")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let project_dir = params
                .get("project_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let prefs = PythonEnvPreferences::load(data_dir).unwrap_or_default();
            let environments = discover_python_environments(&prefs.registered_venvs);

            let target_env = if let Some(explicit_id) = params.get("env_id").and_then(Value::as_str)
            {
                environments.iter().find(|e| e.env_id == explicit_id)
            } else {
                prefs.resolve_env(&environments, Some(extract_python_package_name(pkg)))
            };
            let Some(env) = target_env else {
                return rpc_err(id, -32004, "no matching Python environment found");
            };

            let manager = if let Some(raw_mgr) = params.get("manager").and_then(Value::as_str) {
                match PythonManagerKind::parse(raw_mgr) {
                    Some(m) => m,
                    None => {
                        return rpc_err(
                            id,
                            -32602,
                            format!("unsupported Python package manager '{raw_mgr}'"),
                        )
                    }
                }
            } else {
                env.managers
                    .first()
                    .map(|m| m.kind)
                    .unwrap_or(PythonManagerKind::Pip)
            };

            let plan = match plan_python_manager_command(
                env,
                manager,
                pkg,
                upgrade,
                project_dir.as_deref(),
            ) {
                Ok(p) => p,
                Err(e) => return rpc_err(id, -32000, e.to_string()),
            };

            if method == "python.packages.plan" {
                rpc_ok(id, json!({ "plan": plan }))
            } else {
                match execute_python_command_plan(data_dir, &plan) {
                    Ok(res) => rpc_ok(id, json!({ "result": res })),
                    Err(e) => rpc_err(id, -32000, e.to_string()),
                }
            }
        }
        _ => rpc_err(id, -32601, format!("unknown python method '{method}'")),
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
    fn discovers_pep668_system_python_venv_uv_tool_pipx_and_scans_metadata() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");

        // System Python with PEP 668 EXTERNALLY-MANAGED
        let sys_bin = tmp.path().join("usr/bin");
        touch_exec(&sys_bin.join("python3"), "#!/bin/sh\n");
        touch_exec(&sys_bin.join("uv"), "#!/bin/sh\n");
        touch_exec(&sys_bin.join("pipx"), "#!/bin/sh\n");
        touch_exec(&sys_bin.join("poetry"), "#!/bin/sh\n");
        let sys_stdlib = tmp.path().join("usr/lib/python3.12");
        fs::create_dir_all(&sys_stdlib).unwrap();
        fs::write(
            sys_stdlib.join("EXTERNALLY-MANAGED"),
            "[externally-managed]\n",
        )
        .unwrap();

        // User virtualenv (NOT PEP 668) with requests installed
        let venv = tmp.path().join("my-venv");
        fs::create_dir_all(&venv).unwrap();
        fs::write(venv.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        touch_exec(&venv.join("bin/python3"), "#!/bin/sh\n");
        let dist = venv.join("lib/python3.12/site-packages/requests-2.32.3.dist-info");
        fs::create_dir_all(&dist).unwrap();
        fs::write(
            dist.join("METADATA"),
            "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n\nBody",
        )
        .unwrap();

        // uv tool install for ruff
        let uv_tool_dist = home
            .join(".local/share/uv/tools/ruff/lib/python3.12/site-packages/ruff-0.9.1.dist-info");
        fs::create_dir_all(&uv_tool_dist).unwrap();
        fs::write(
            uv_tool_dist.join("METADATA"),
            "Name: ruff\nVersion: 0.9.1\n",
        )
        .unwrap();

        let ctx = PythonDiscoveryContext {
            home_dir: Some(home),
            path_entries: vec![sys_bin],
            env_vars: BTreeMap::new(),
            registered_venvs: vec![venv],
        };

        let envs = discover_python_environments_with(&ctx);
        let sys_env = envs.iter().find(|e| e.env_id == "path:default").unwrap();
        assert!(sys_env.is_path_default);
        assert!(sys_env.pep668_externally_managed);

        let venv_env = envs.iter().find(|e| e.env_id == "venv:my-venv").unwrap();
        assert!(!venv_env.pep668_externally_managed);

        // PEP 668 system Python MUST refuse pip & uv pip mutations (check-only!)
        let err =
            plan_python_manager_command(sys_env, PythonManagerKind::Pip, "requests", true, None)
                .unwrap_err();
        assert!(matches!(
            err,
            PythonEnvError::Pep668ExternallyManaged { .. }
        ));

        // Venv pip & uv tool planning succeed
        let pip_plan = plan_python_manager_command(
            venv_env,
            PythonManagerKind::Pip,
            "requests>=2.31",
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            pip_plan.args,
            vec!["-m", "pip", "install", "--upgrade", "requests>=2.31"]
        );
        assert_eq!(
            pip_plan.required_permissions,
            vec![
                "exec:python-package-manager".to_owned(),
                "install:python/requests".to_owned()
            ]
        );

        let uv_tool_env = envs.iter().find(|e| e.env_id == "uv_tool:default").unwrap();
        let uv_plan =
            plan_python_manager_command(uv_tool_env, PythonManagerKind::UvTool, "ruff", true, None)
                .unwrap();
        assert_eq!(uv_plan.args, vec!["tool", "upgrade", "ruff"]);

        let pkgs = list_installed_python_packages(&envs);
        assert!(pkgs
            .iter()
            .any(|p| p.name == "requests" && p.version == "2.32.3"));
        assert!(pkgs
            .iter()
            .any(|p| p.name == "ruff" && p.version == "0.9.1"));
    }

    #[test]
    fn validates_python_specs_and_parses_requirements_txt() {
        assert!(validate_python_package_spec("ruff").is_ok());
        assert!(validate_python_package_spec("requests>=2.31,<3.0").is_ok());
        assert!(validate_python_package_spec("--index-url=https://evil.example").is_err());
        assert!(validate_python_package_spec("foo;id").is_err());
        assert!(validate_python_package_spec("pkg@-evil").is_err());
        assert!(validate_python_package_spec("http://evil.example/a.whl").is_err());

        let tmp = tempdir().unwrap();
        let req_path = tmp.path().join("requirements.txt");
        fs::write(
            &req_path,
            "# comment\n-r base.txt\nrequests>=2.31 # inline\nruff==0.9.1\n",
        )
        .unwrap();
        let reqs = parse_requirements_txt(&req_path).unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].name, "requests");
        assert_eq!(reqs[1].name, "ruff");
    }

    #[cfg(unix)]
    #[test]
    fn pep668_catches_symlinked_system_python_and_registered_non_venv() {
        let tmp = tempdir().unwrap();
        let usr_bin = tmp.path().join("usr/bin");
        let usr_stdlib = tmp.path().join("usr/lib/python3.13");
        fs::create_dir_all(&usr_bin).unwrap();
        fs::create_dir_all(&usr_stdlib).unwrap();
        touch_exec(
            &usr_bin.join("python3.13"),
            "#!/bin/sh
",
        );
        fs::write(
            usr_stdlib.join("EXTERNALLY-MANAGED"),
            "[externally-managed]
",
        )
        .unwrap();

        // Symlinked /local/bin/python3 -> /usr/bin/python3.13 MUST still detect PEP 668
        let local_bin = tmp.path().join("local/bin");
        fs::create_dir_all(&local_bin).unwrap();
        std::os::unix::fs::symlink(usr_bin.join("python3.13"), local_bin.join("python3")).unwrap();
        assert!(is_pep668_externally_managed_for_python(
            &local_bin,
            &local_bin.join("python3")
        ));

        // Registering a non-venv system prefix in registered_venvs MUST NOT bypass PEP 668
        let ctx = PythonDiscoveryContext {
            home_dir: Some(tmp.path().join("home")),
            path_entries: vec![],
            env_vars: BTreeMap::new(),
            registered_venvs: vec![tmp.path().join("usr")],
        };
        touch_exec(
            &usr_bin.join("python3"),
            "#!/bin/sh
",
        );
        let envs = discover_python_environments_with(&ctx);
        let reg = envs.iter().find(|e| e.env_id == "venv:usr").unwrap();
        assert!(reg.pep668_externally_managed);
        assert!(matches!(
            plan_python_manager_command(reg, PythonManagerKind::Pip, "six", true, None),
            Err(PythonEnvError::Pep668ExternallyManaged { .. })
        ));
    }

    #[test]
    fn requirements_validation_rejects_options_urls_editable_and_unsafe_paths() {
        let tmp = tempdir().unwrap();
        let venv_env = PythonEnvironment {
            env_id: "venv:test".to_owned(),
            source: PythonEnvSource::Venv,
            python_bin: Some(tmp.path().join("bin/python3")),
            python_version: Some("3.13".to_owned()),
            bin_dir: tmp.path().join("bin"),
            managers: vec![PythonManagerInfo {
                kind: PythonManagerKind::Pip,
                bin_path: tmp.path().join("bin/python3"),
                packages_root: None,
            }],
            is_path_default: false,
            pep668_externally_managed: false,
        };

        for (name, content) in [
            (
                "index.txt",
                "--index-url https://evil.example/simple
requests==2.32.0
",
            ),
            (
                "editable.txt",
                "-e git+https://evil.example/repo.git#egg=foo
",
            ),
            (
                "include.txt",
                "-r other.txt
",
            ),
            (
                "url.txt",
                "https://evil.example/pkg-1.0-py3-none-any.whl
",
            ),
            (
                "direct.txt",
                "pkg @ https://evil.example/pkg.whl
",
            ),
            (
                "local.txt",
                "./local-pkg
",
            ),
        ] {
            let f = tmp.path().join(name);
            fs::write(&f, content).unwrap();
            let err = plan_pip_requirements_command(&venv_env, &f, false).unwrap_err();
            assert!(
                matches!(err, PythonEnvError::UnsafeRequirements { .. }),
                "expected UnsafeRequirements for {name}, got {err:?}"
            );
        }

        // Relative path and non-.txt file must be rejected
        assert!(parse_requirements_txt(Path::new("relative/requirements.txt")).is_err());
        let secret = tmp.path().join("id_rsa");
        fs::write(
            &secret,
            "requests==2.32.0
",
        )
        .unwrap();
        assert!(parse_requirements_txt(&secret).is_err());

        // Clean requirements.txt succeeds
        let good = tmp.path().join("requirements.txt");
        fs::write(
            &good,
            "# clean
requests>=2.31
six==1.17.0
",
        )
        .unwrap();
        let plan = plan_pip_requirements_command(&venv_env, &good, true).unwrap();
        assert_eq!(plan.args[0..4], ["-m", "pip", "install", "--upgrade"]);
    }

    #[test]
    fn poetry_project_dir_validation_and_pinned_tool_upgrades() {
        let tmp = tempdir().unwrap();
        let poetry_env = PythonEnvironment {
            env_id: "poetry:default".to_owned(),
            source: PythonEnvSource::Poetry,
            python_bin: None,
            python_version: None,
            bin_dir: tmp.path().join("bin"),
            managers: vec![PythonManagerInfo {
                kind: PythonManagerKind::Poetry,
                bin_path: tmp.path().join("bin/poetry"),
                packages_root: None,
            }],
            is_path_default: false,
            pep668_externally_managed: false,
        };
        assert!(matches!(
            plan_python_manager_command(
                &poetry_env,
                PythonManagerKind::Poetry,
                "ruff",
                false,
                Some(Path::new("relative"))
            ),
            Err(PythonEnvError::InvalidProjectDir { .. })
        ));
        assert!(matches!(
            plan_python_manager_command(
                &poetry_env,
                PythonManagerKind::Poetry,
                "ruff",
                false,
                Some(tmp.path())
            ),
            Err(PythonEnvError::InvalidProjectDir { .. })
        ));
        fs::write(
            tmp.path().join("pyproject.toml"),
            r#"[tool.poetry]
name = "demo"
"#,
        )
        .unwrap();
        assert!(plan_python_manager_command(
            &poetry_env,
            PythonManagerKind::Poetry,
            "ruff",
            false,
            Some(tmp.path())
        )
        .is_ok());

        let uv_env = PythonEnvironment {
            env_id: "uv_tool:default".to_owned(),
            source: PythonEnvSource::UvTool,
            python_bin: None,
            python_version: None,
            bin_dir: tmp.path().join("bin"),
            managers: vec![PythonManagerInfo {
                kind: PythonManagerKind::UvTool,
                bin_path: tmp.path().join("bin/uv"),
                packages_root: None,
            }],
            is_path_default: false,
            pep668_externally_managed: false,
        };
        let pinned = plan_python_manager_command(
            &uv_env,
            PythonManagerKind::UvTool,
            "ruff==0.9.1",
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            pinned.args,
            vec!["tool", "install", "--upgrade", "ruff==0.9.1"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn python_execution_enforces_timeout_and_strips_dangerous_env() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        permissions::grant(&data_dir, PYTHON_EXEC_PERMISSION).unwrap();
        permissions::grant(&data_dir, "install:python/six").unwrap();

        let slow = tmp.path().join("slow.sh");
        touch_exec(
            &slow,
            "#!/bin/sh
sleep 10
",
        );
        let plan = PythonCommandPlan {
            env_id: "venv:test".to_owned(),
            manager: PythonManagerKind::Pip,
            executable: slow,
            args: vec![],
            prepend_path_dir: tmp.path().to_path_buf(),
            required_permissions: vec![
                PYTHON_EXEC_PERMISSION.to_owned(),
                "install:python/six".to_owned(),
            ],
        };
        let err = execute_python_command_plan_with_timeout(
            &data_dir,
            &plan,
            std::time::Duration::from_millis(150),
        )
        .unwrap_err();
        assert!(matches!(err, PythonEnvError::Timeout { .. }), "{err:?}");
    }
}
