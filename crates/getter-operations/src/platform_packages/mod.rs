//! Direct-database local package managers & installed application version detectors
//! for Windows, macOS, and cross-platform Homebrew (macOS + Linuxbrew).

pub mod chocolatey;
pub mod homebrew;
pub mod macos_apps;
pub mod msys2;
pub mod native;
pub mod scoop;
pub mod windows_apps;
pub mod winget;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::privilege_escalation::{EscalatedOutput, EscalationError};

/// Supported local package manager / installed-app providers in this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManagerKind {
    WindowsApps,
    Winget,
    Scoop,
    Chocolatey,
    Msys2,
    MacosApps,
    Homebrew,
}

impl PackageManagerKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "windows_apps" => Some(Self::WindowsApps),
            "winget" => Some(Self::Winget),
            "scoop" => Some(Self::Scoop),
            "chocolatey" | "choco" => Some(Self::Chocolatey),
            "msys2" => Some(Self::Msys2),
            "macos_apps" => Some(Self::MacosApps),
            "homebrew" | "brew" => Some(Self::Homebrew),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsApps => "windows_apps",
            Self::Winget => "winget",
            Self::Scoop => "scoop",
            Self::Chocolatey => "chocolatey",
            Self::Msys2 => "msys2",
            Self::MacosApps => "macos_apps",
            Self::Homebrew => "homebrew",
        }
    }
}

/// Normalized locally installed package / application record read directly from local DBs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub provider: PackageManagerKind,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Normalized upstream package candidate returned by a package manager check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageCandidate {
    pub provider: PackageManagerKind,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Options for checking upstream package candidates.
#[derive(Debug, Default, Clone)]
pub struct CheckOptions {
    pub root_override: Option<PathBuf>,
    pub api_base_url: Option<String>,
    pub is_cask: Option<bool>,
}

/// Errors returned by platform package operations.
#[derive(Debug, Error)]
pub enum PlatformPackageError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parse error at {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("database error at {path}: {message}")]
    Database { path: PathBuf, message: String },
    #[error("network error fetching {url}: {message}")]
    Network { url: String, message: String },
    #[error("operation unsupported for provider '{provider}': {reason}")]
    Unsupported {
        provider: &'static str,
        reason: String,
    },
    #[error(transparent)]
    Escalation(#[from] EscalationError),
}

/// Lists locally installed packages for a provider directly from its local DB (always rootless).
pub fn list_installed(
    kind: PackageManagerKind,
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    match kind {
        PackageManagerKind::WindowsApps => windows_apps::list_installed_windows_apps(root_override),
        PackageManagerKind::Winget => winget::list_installed_winget(root_override),
        PackageManagerKind::Scoop => scoop::list_installed_scoop(root_override),
        PackageManagerKind::Chocolatey => chocolatey::list_installed_chocolatey(root_override),
        PackageManagerKind::Msys2 => msys2::list_installed_msys2(root_override),
        PackageManagerKind::MacosApps => macos_apps::list_installed_macos_apps(root_override),
        PackageManagerKind::Homebrew => homebrew::list_installed_homebrew(root_override),
    }
}

/// Checks upstream version candidates for `package_id` using direct DBs or official APIs.
pub fn check_candidates(
    kind: PackageManagerKind,
    package_id: &str,
    options: &CheckOptions,
) -> Result<Vec<PackageCandidate>, PlatformPackageError> {
    match kind {
        PackageManagerKind::Winget => {
            winget::check_winget_candidates(package_id, options.root_override.as_deref())
        }
        PackageManagerKind::Scoop => {
            scoop::check_scoop_candidates(package_id, options.root_override.as_deref())
        }
        PackageManagerKind::Chocolatey => {
            chocolatey::check_chocolatey_candidates(package_id, options.api_base_url.as_deref())
        }
        PackageManagerKind::Homebrew => homebrew::check_homebrew_candidates(
            package_id,
            options.is_cask,
            options.api_base_url.as_deref(),
        ),
        PackageManagerKind::WindowsApps
        | PackageManagerKind::MacosApps
        | PackageManagerKind::Msys2 => {
            let installed = list_installed(kind, options.root_override.as_deref())?;
            Ok(installed
                .into_iter()
                .filter(|p| {
                    p.id.eq_ignore_ascii_case(package_id) || p.name.eq_ignore_ascii_case(package_id)
                })
                .map(|p| PackageCandidate {
                    provider: p.provider,
                    id: p.id,
                    name: p.name,
                    version: p.version,
                    download_url: None,
                    sha256: None,
                    homepage: p.homepage,
                    description: p.metadata.get("description").cloned(),
                    metadata: p.metadata,
                })
                .collect())
        }
    }
}

/// Installs or upgrades a package using the provider's CLI, rootless-first with standard
/// privilege escalation fallback when needed.
pub fn install_or_upgrade(
    kind: PackageManagerKind,
    package_id: &str,
    upgrade: bool,
    is_cask: bool,
) -> Result<EscalatedOutput, PlatformPackageError> {
    match kind {
        PackageManagerKind::Winget => winget::run_winget_operation(package_id, upgrade),
        PackageManagerKind::Scoop => scoop::run_scoop_operation(package_id, upgrade),
        PackageManagerKind::Chocolatey => chocolatey::run_chocolatey_operation(package_id, upgrade),
        PackageManagerKind::Msys2 => msys2::run_msys2_operation(package_id, upgrade),
        PackageManagerKind::Homebrew => {
            homebrew::run_homebrew_operation(package_id, is_cask, upgrade)
        }
        PackageManagerKind::WindowsApps | PackageManagerKind::MacosApps => {
            Err(PlatformPackageError::Unsupported {
                provider: kind.as_str(),
                reason: "installed-app inventory providers are read-only version detectors"
                    .to_owned(),
            })
        }
    }
}

/// Handles `platform.packages.*` JSON-RPC requests.
pub fn handle_json_rpc_at(_data_dir: &Path, request: &str) -> String {
    let parsed: Value = match serde_json::from_str(request) {
        Ok(v) => v,
        Err(err) => return rpc_error(Value::Null, -32700, format!("parse error: {err}")),
    };
    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
    let method = parsed
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));

    let provider_str = params
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(kind) = PackageManagerKind::parse(provider_str) else {
        return rpc_error(
            id,
            -32602,
            format!("unknown or missing platform package provider '{provider_str}'"),
        );
    };
    let root_override = params
        .get("root")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    match method {
        "platform.packages.list" => match list_installed(kind, root_override.as_deref()) {
            Ok(packages) => rpc_ok(
                id,
                json!({ "provider": kind.as_str(), "packages": packages }),
            ),
            Err(err) => rpc_error(id, -32000, err.to_string()),
        },
        "platform.packages.check" => {
            let package_id = params
                .get("package_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let options = CheckOptions {
                root_override,
                api_base_url: params
                    .get("api_base_url")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                is_cask: params.get("cask").and_then(Value::as_bool),
            };
            match check_candidates(kind, package_id, &options) {
                Ok(candidates) => rpc_ok(
                    id,
                    json!({ "provider": kind.as_str(), "candidates": candidates }),
                ),
                Err(err) => rpc_error(id, -32000, err.to_string()),
            }
        }
        "platform.packages.install" | "platform.packages.upgrade" => {
            let package_id = params
                .get("package_id")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if package_id.trim().is_empty() {
                return rpc_error(id, -32602, "missing 'package_id'".to_owned());
            }
            let upgrade = method == "platform.packages.upgrade";
            let is_cask = params.get("cask").and_then(Value::as_bool).unwrap_or(false);
            match install_or_upgrade(kind, package_id, upgrade, is_cask) {
                Ok(out) => rpc_ok(id, json!({ "provider": kind.as_str(), "execution": out })),
                Err(err) => rpc_error(id, -32000, err.to_string()),
            }
        }
        "platform.packages.refresh" => match native::refresh_provider(kind) {
            Ok(out) => rpc_ok(id, json!({ "provider": kind.as_str(), "execution": out })),
            Err(err) => rpc_error(id, -32000, err.to_string()),
        },
        "platform.packages.outdated" => match native::list_outdated_native(kind) {
            Ok(packages) => rpc_ok(
                id,
                json!({ "provider": kind.as_str(), "outdated": packages }),
            ),
            Err(err) => rpc_error(id, -32000, err.to_string()),
        },
        "platform.packages.search" => {
            let query = params
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match native::search_provider(kind, query) {
                Ok(candidates) => rpc_ok(
                    id,
                    json!({ "provider": kind.as_str(), "query": query, "candidates": candidates }),
                ),
                Err(err) => rpc_error(id, -32000, err.to_string()),
            }
        }
        other => rpc_error(id, -32601, format!("method not found: {other}")),
    }
}

fn rpc_ok(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Value, code: i32, message: String) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string()
}
