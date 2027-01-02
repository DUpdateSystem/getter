//! Desktop portable archive installation, external package-manager detection &
//! delegation, archive safety, and manual-install adoption.
//!
//! Follows the user's installation method:
//! - If an existing installation is owned by a package manager (Scoop,
//!   Homebrew, Nix, Chocolatey, or OS system package manager), upgrades are
//!   delegated to that package manager when `getter` supports it and refused
//!   otherwise — never overwritten by archive extraction.
//! - Fresh installs compute package-manager recommendations from the rule's
//!   `recommended_managers` and `manager_packages` metadata.
//! - Manually extracted archives (including binaries placed in `~/.local/bin`)
//!   can be adopted without ever replacing a directory `getter` does not own.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use getter_core::{PackageId, PortableArchiveInstaller};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::platform_packages::{self, PackageManagerKind};
use crate::system_pkg::{self, SystemPackageManager};

pub const PORTABLE_RECEIPT_FILE: &str = ".getter-installed.json";

/// Default safety limits for portable archive extraction.
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 10_000;
pub const DEFAULT_MAX_SINGLE_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const DEFAULT_MAX_TOTAL_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
            max_file_bytes: DEFAULT_MAX_SINGLE_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_EXTRACTED_BYTES,
        }
    }
}

/// External package manager detected as owning an existing installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedInstallOwner {
    Scoop,
    Homebrew,
    Nix,
    Chocolatey,
    SystemPackageManager,
}

impl ManagedInstallOwner {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scoop => "scoop",
            Self::Homebrew => "homebrew",
            Self::Nix => "nix",
            Self::Chocolatey => "chocolatey",
            Self::SystemPackageManager => "system_package_manager",
        }
    }
}

/// Plan to delegate an upgrade to the owning package manager via getter's
/// built-in `platform_packages` or `system_pkg` executors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedUpgradePlan {
    PlatformPackage {
        kind: PackageManagerKind,
        package_id: String,
        is_cask: bool,
    },
    SystemPackage {
        manager: SystemPackageManager,
        package_name: String,
    },
}

impl ManagedUpgradePlan {
    pub fn cli_binary(&self) -> &'static str {
        match self {
            Self::PlatformPackage { kind, .. } => match kind {
                PackageManagerKind::Scoop => "scoop",
                PackageManagerKind::Homebrew => "brew",
                PackageManagerKind::Chocolatey => "choco",
                PackageManagerKind::Winget => "winget",
                PackageManagerKind::Msys2 => "pacman",
                PackageManagerKind::WindowsApps | PackageManagerKind::MacosApps => "",
            },
            Self::SystemPackage { manager, .. } => match manager {
                SystemPackageManager::Nix => "nix",
                SystemPackageManager::Apt => "apt-get",
                SystemPackageManager::Apk => "apk",
                SystemPackageManager::Rpm => "dnf",
                SystemPackageManager::Pacman => "pacman",
                SystemPackageManager::Xbps => "xbps-install",
                SystemPackageManager::Flatpak => "flatpak",
                SystemPackageManager::Snap => "snap",
                SystemPackageManager::Homebrew => "brew",
                SystemPackageManager::FreeBsdPkg => "pkg",
                SystemPackageManager::Emerge => "emerge",
                SystemPackageManager::Aur => "yay",
                SystemPackageManager::AppMan => "appman",
                SystemPackageManager::FreeBsdPorts => "make",
            },
        }
    }

    pub fn display_command(&self) -> String {
        match self {
            Self::PlatformPackage {
                kind: PackageManagerKind::Scoop,
                package_id,
                ..
            } => format!("scoop update {package_id}"),
            Self::PlatformPackage {
                kind: PackageManagerKind::Homebrew,
                package_id,
                is_cask,
            } => {
                let name = package_id.strip_prefix("cask:").unwrap_or(package_id);
                if *is_cask || package_id.starts_with("cask:") {
                    format!("brew upgrade --cask {name}")
                } else {
                    format!("brew upgrade {name}")
                }
            }
            Self::PlatformPackage {
                kind: PackageManagerKind::Chocolatey,
                package_id,
                ..
            } => format!("choco upgrade {package_id}"),
            Self::PlatformPackage {
                kind, package_id, ..
            } => format!("{} upgrade {package_id}", kind.as_str()),
            Self::SystemPackage {
                manager: SystemPackageManager::Nix,
                package_name,
            } => format!("nix profile upgrade {package_name}"),
            Self::SystemPackage {
                manager,
                package_name,
            } => format!("{} upgrade {package_name}", manager.provider_id()),
        }
    }
}

/// Outcome of a delegated package-manager upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedUpgradeResult {
    pub manager: String,
    pub package_name: String,
    pub command: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Recommendation for installing a package via a native package manager on a
/// fresh install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendedPackageManager {
    pub manager: String,
    pub package_name: String,
    pub available_on_host: bool,
    pub install_command: String,
}

/// Metadata recorded after a portable archive installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableInstallReceipt {
    pub package_id: String,
    pub version: String,
    pub archive_name: String,
    pub install_dir: String,
    pub binaries: Vec<String>,
    pub upgraded_existing: bool,
    #[serde(default)]
    pub adopted_existing: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_managers: Vec<RecommendedPackageManager>,
    pub installed_at_unix: u64,
}

#[derive(Debug, Error)]
pub enum DesktopInstallError {
    #[error(
        "refusing to overwrite installation managed by {manager:?} at {path}; upgrade via {manager:?} instead"
    )]
    ManagedByPackageManager {
        manager: ManagedInstallOwner,
        path: String,
    },
    #[error("refusing to replace unowned directory at {path}")]
    UnownedDestination { path: String },
    #[error("unsupported portable archive format: {0}")]
    UnsupportedArchiveFormat(String),
    #[error("unsafe archive path (traversal rejected): {0}")]
    PathTraversal(String),
    #[error("unsafe archive link or special entry rejected: {0}")]
    UnsafeLink(String),
    #[error("archive safety limit exceeded: {0}")]
    ArchiveLimitExceeded(String),
    #[error("archive extraction failed: {0}")]
    Archive(String),
    #[error("managed upgrade failed via {manager}: {message}")]
    ManagedUpgradeFailed { manager: String, message: String },
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
}

/// Detects whether `path` (or its canonical target / parent directory) belongs
/// to an external package manager such as Scoop, Homebrew, Nix, Chocolatey, or
/// an OS system package manager.
pub fn detect_managed_install(path: &Path) -> Option<ManagedInstallOwner> {
    if let Some(owner) = detect_lock_markers(path) {
        return Some(owner);
    }
    if let Some(owner) = classify_managed_prefix(path) {
        return Some(owner);
    }
    if let Ok(canon) = fs::canonicalize(path) {
        if let Some(owner) = detect_lock_markers(&canon) {
            return Some(owner);
        }
        if let Some(owner) = classify_managed_prefix(&canon) {
            return Some(owner);
        }
    }
    None
}

fn detect_lock_markers(path: &Path) -> Option<ManagedInstallOwner> {
    let dir = if path.is_dir() { path } else { path.parent()? };
    if dir.join(".scoop.managed.lock").exists() {
        return Some(ManagedInstallOwner::Scoop);
    }
    if dir.join(".nix.managed.lock").exists() {
        return Some(ManagedInstallOwner::Nix);
    }
    None
}

fn classify_managed_prefix(path: &Path) -> Option<ManagedInstallOwner> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();

    if lower.starts_with("/nix/store/")
        || lower.contains("/.nix-profile/")
        || lower.contains("/nix/var/nix/profiles/")
    {
        return Some(ManagedInstallOwner::Nix);
    }
    if lower.starts_with("/opt/homebrew/")
        || lower.starts_with("/usr/local/cellar/")
        || lower.starts_with("/usr/local/caskroom/")
        || lower.starts_with("/home/linuxbrew/.linuxbrew/")
        || lower.contains("/.linuxbrew/")
    {
        return Some(ManagedInstallOwner::Homebrew);
    }
    if cfg!(unix)
        && homebrew_prefixes()
            .iter()
            .any(|prefix| is_homebrew_prefix_path(path, prefix))
    {
        return Some(ManagedInstallOwner::Homebrew);
    }
    if lower.contains("/scoop/apps/") || lower.contains("/scoop/shims/") {
        return Some(ManagedInstallOwner::Scoop);
    }
    if lower.contains("/programdata/chocolatey/") {
        return Some(ManagedInstallOwner::Chocolatey);
    }
    if lower.starts_with("/usr/bin/")
        || lower.starts_with("/usr/sbin/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
    {
        return Some(ManagedInstallOwner::SystemPackageManager);
    }
    None
}

/// Homebrew prefixes, including a custom prefix discovered from PATH.
fn homebrew_prefixes() -> Vec<PathBuf> {
    let mut prefixes = platform_packages::homebrew::resolve_homebrew_prefixes(None);
    if let Some(found) = platform_packages::homebrew::find_homebrew() {
        if !prefixes.contains(&found.prefix) {
            prefixes.push(found.prefix);
        }
    }
    prefixes
}

/// Homebrew may live outside PATH, e.g. for macOS apps launched from Finder.
fn homebrew_available() -> bool {
    platform_packages::homebrew::find_homebrew().is_some() || which::which("brew").is_ok()
}

fn is_homebrew_prefix_path(path: &Path, prefix: &Path) -> bool {
    if !prefix.is_absolute() {
        return false;
    }
    let within = |root: &Path| {
        ["Cellar", "Caskroom"].iter().any(|dir| {
            let managed = root.join(dir);
            path != managed && path.starts_with(&managed)
        })
    };
    within(prefix)
        || fs::canonicalize(prefix)
            .ok()
            .is_some_and(|canon| within(&canon))
}

fn homebrew_package_location(prefixes: &[PathBuf], package_id: &str) -> Option<(PathBuf, bool)> {
    let name = platform_packages::homebrew::homebrew_short_name(package_id);
    if name.is_empty()
        || !matches!(
            Path::new(name).components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(_)]
        )
    {
        return None;
    }
    let dirs: &[(&str, bool)] = if package_id.starts_with("cask:") {
        &[("Caskroom", true)]
    } else {
        &[("Cellar", false), ("Caskroom", true)]
    };
    for prefix in prefixes {
        for (dir, is_cask) in dirs {
            let candidate = prefix.join(dir).join(name);
            if candidate.is_dir() {
                return Some((candidate, *is_cask));
            }
        }
    }
    None
}

/// Resolves the package name for a given package manager, preferring explicit
/// `manager_packages` declarations over the package's short name.
fn resolve_manager_package_name(
    manager_id: &str,
    installer: &PortableArchiveInstaller,
    package_id: &PackageId,
) -> String {
    installer
        .manager_packages
        .get(manager_id)
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| {
            package_id
                .to_string()
                .rsplit('/')
                .next()
                .unwrap_or("app")
                .to_owned()
        })
}

/// Plans an automated upgrade via `getter`'s built-in package-manager support
/// when an existing installation is owned by a supported manager.
fn explicit_manager_package_name(
    installer: &PortableArchiveInstaller,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        if let Some(pkg) = installer.manager_packages.get(*key) {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

pub fn plan_managed_upgrade(
    owner: ManagedInstallOwner,
    installer: &PortableArchiveInstaller,
    _package_id: &PackageId,
) -> Option<ManagedUpgradePlan> {
    match owner {
        ManagedInstallOwner::Scoop => {
            explicit_manager_package_name(installer, &["scoop"]).map(|package_id| {
                ManagedUpgradePlan::PlatformPackage {
                    kind: PackageManagerKind::Scoop,
                    package_id,
                    is_cask: false,
                }
            })
        }
        ManagedInstallOwner::Homebrew => {
            explicit_manager_package_name(installer, &["homebrew", "brew"]).map(|package_id| {
                let prefixes = match platform_packages::homebrew::find_homebrew() {
                    Some(found) => vec![found.prefix],
                    None => homebrew_prefixes(),
                };
                let is_cask = package_id.starts_with("cask:")
                    || homebrew_package_location(&prefixes, &package_id)
                        .is_some_and(|(_, cask)| cask);
                let package_id = package_id
                    .strip_prefix("cask:")
                    .unwrap_or(&package_id)
                    .to_owned();
                ManagedUpgradePlan::PlatformPackage {
                    kind: PackageManagerKind::Homebrew,
                    package_id,
                    is_cask,
                }
            })
        }
        ManagedInstallOwner::Chocolatey => {
            explicit_manager_package_name(installer, &["chocolatey", "choco"]).map(|package_id| {
                ManagedUpgradePlan::PlatformPackage {
                    kind: PackageManagerKind::Chocolatey,
                    package_id,
                    is_cask: false,
                }
            })
        }
        ManagedInstallOwner::Nix => {
            explicit_manager_package_name(installer, &["nix"]).map(|package_name| {
                ManagedUpgradePlan::SystemPackage {
                    manager: SystemPackageManager::Nix,
                    package_name,
                }
            })
        }
        ManagedInstallOwner::SystemPackageManager => {
            // Only delegate OS system package managers when the rule explicitly
            // declares a matching system_pkg provider that is available on host.
            for manager in system_pkg::detect_managers()
                .into_iter()
                // Homebrew owns separate installations and is delegated above;
                // never use it to upgrade an OS system package.
                .filter(|m| m.available && m.manager != SystemPackageManager::Homebrew)
            {
                if let Some(pkg) = installer.manager_packages.get(manager.provider_id) {
                    if !pkg.trim().is_empty() {
                        return Some(ManagedUpgradePlan::SystemPackage {
                            manager: manager.manager,
                            package_name: pkg.clone(),
                        });
                    }
                }
            }
            None
        }
    }
}

/// Detected upgrade route for a cross-platform desktop package that may be
/// installed via an external package manager, a Node.js package manager, or a
/// portable archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedUpgradeRoute {
    ExternalPackageManager {
        owner: ManagedInstallOwner,
        path: PathBuf,
    },
    NodePackageManager {
        env_id: String,
        manager: crate::node_env::NodeManagerKind,
        package_name: String,
        installed_version: String,
    },
    PythonPackageManager {
        env_id: String,
        manager: crate::python_env::PythonManagerKind,
        package_name: String,
        installed_version: String,
    },
    PortableArchive,
}

/// Detects how a package is actually installed on this machine so upgrades
/// follow the user's chosen installation method:
/// 1. External package manager (Scoop, Homebrew, Chocolatey, Nix, OS pkg)
/// 2. Global Node.js package manager (npm, pnpm, Yarn 1, Bun) when declared in
///    `installer.manager_packages`
/// 3. Portable archive (existing receipt, manual extraction adoption, or fresh)
pub fn detect_upgrade_route(
    data_dir: &Path,
    package_id: &PackageId,
    installer: &PortableArchiveInstaller,
    bin_dir_override: Option<&Path>,
) -> DetectedUpgradeRoute {
    let py_prefs = crate::python_env::PythonEnvPreferences::load(data_dir).unwrap_or_default();
    detect_upgrade_route_with_envs(
        data_dir,
        package_id,
        installer,
        bin_dir_override,
        &crate::node_env::discover_node_environments(),
        &crate::python_env::discover_python_environments(&py_prefs.registered_venvs),
    )
}

pub fn detect_upgrade_route_with_node_envs(
    data_dir: &Path,
    package_id: &PackageId,
    installer: &PortableArchiveInstaller,
    bin_dir_override: Option<&Path>,
    node_envs: &[crate::node_env::NodeEnvironment],
) -> DetectedUpgradeRoute {
    detect_upgrade_route_with_envs(
        data_dir,
        package_id,
        installer,
        bin_dir_override,
        node_envs,
        &[],
    )
}

pub fn detect_upgrade_route_with_envs(
    data_dir: &Path,
    package_id: &PackageId,
    installer: &PortableArchiveInstaller,
    bin_dir_override: Option<&Path>,
    node_envs: &[crate::node_env::NodeEnvironment],
    python_envs: &[crate::python_env::PythonEnvironment],
) -> DetectedUpgradeRoute {
    if let Some((owner, path)) =
        detect_existing_managed_install(data_dir, package_id, installer, bin_dir_override)
    {
        return DetectedUpgradeRoute::ExternalPackageManager { owner, path };
    }
    for key in ["npm", "pnpm", "yarn", "bun"] {
        if let Some(pkg_name) = installer.manager_packages.get(key) {
            if !pkg_name.trim().is_empty() {
                if let Some(found) =
                    crate::node_env::detect_installed_node_package(node_envs, pkg_name)
                {
                    return DetectedUpgradeRoute::NodePackageManager {
                        env_id: found.env_id,
                        manager: found.manager,
                        package_name: found.name,
                        installed_version: found.version,
                    };
                }
            }
        }
    }
    for key in ["uv_tool", "pipx", "pip", "uv", "poetry"] {
        if let Some(pkg_name) = installer.manager_packages.get(key) {
            if !pkg_name.trim().is_empty() {
                if let Some(found) =
                    crate::python_env::detect_installed_python_package(python_envs, pkg_name)
                {
                    return DetectedUpgradeRoute::PythonPackageManager {
                        env_id: found.env_id,
                        manager: found.manager,
                        package_name: found.name,
                        installed_version: found.version,
                    };
                }
            }
        }
    }
    DetectedUpgradeRoute::PortableArchive
}

/// Checks whether an existing installation of this package is owned by an
/// external package manager (inspecting `dest_dir`, `bin_dir_override`, and
/// declared binaries on `PATH`).
pub fn detect_existing_managed_install(
    data_dir: &Path,
    package_id: &PackageId,
    installer: &PortableArchiveInstaller,
    bin_dir_override: Option<&Path>,
) -> Option<(ManagedInstallOwner, PathBuf)> {
    let dest_dir = resolve_dest_dir(data_dir, package_id, installer);
    if let Some(owner) = detect_managed_install(&dest_dir) {
        return Some((owner, dest_dir));
    }
    if let Some(bin_dir) = bin_dir_override {
        for bin in &installer.binaries {
            let candidate = bin_dir.join(
                Path::new(bin)
                    .file_name()
                    .unwrap_or_else(|| std::ffi::OsStr::new(bin)),
            );
            if candidate.exists() || candidate.symlink_metadata().is_ok() {
                if let Some(owner) = detect_managed_install(&candidate) {
                    return Some((owner, candidate));
                }
            }
        }
    }
    for bin in &installer.binaries {
        let name = Path::new(bin)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(bin.as_str());
        if let Ok(found) = which::which(name) {
            if let Some(owner) = detect_managed_install(&found) {
                return Some((owner, found));
            }
        }
    }
    if cfg!(unix) {
        let prefixes = homebrew_prefixes();
        for prefix in &prefixes {
            if !prefix.is_absolute() {
                continue;
            }
            for bin in &installer.binaries {
                let Some(name) = Path::new(bin).file_name() else {
                    continue;
                };
                for dir in ["bin", "sbin"] {
                    let candidate = prefix.join(dir).join(name);
                    if candidate.symlink_metadata().is_ok()
                        && detect_managed_install(&candidate) == Some(ManagedInstallOwner::Homebrew)
                    {
                        return Some((ManagedInstallOwner::Homebrew, candidate));
                    }
                }
            }
        }
        if let Some(package) = explicit_manager_package_name(installer, &["homebrew", "brew"]) {
            if let Some((path, _)) = homebrew_package_location(&prefixes, &package) {
                return Some((ManagedInstallOwner::Homebrew, path));
            }
        }
    }
    None
}

/// Attempts to upgrade an existing managed installation via its owning package
/// manager when `getter` supports it and the manager CLI is available on host.
///
/// Returns `None` when automated delegation is not available on this host
/// (callers should then return `ManagedByPackageManager` instead of overwriting).
pub fn try_upgrade_managed_install(
    owner: ManagedInstallOwner,
    installer: &PortableArchiveInstaller,
    package_id: &PackageId,
) -> Option<Result<ManagedUpgradeResult, DesktopInstallError>> {
    let plan = plan_managed_upgrade(owner, installer, package_id)?;
    let cli = plan.cli_binary();
    if cli == "brew" {
        if let ManagedUpgradePlan::PlatformPackage { package_id, .. } = &plan {
            if let Err(message) = system_pkg::validate_package_name(package_id) {
                return Some(Err(DesktopInstallError::ManagedUpgradeFailed {
                    manager: "homebrew".to_owned(),
                    message,
                }));
            }
        }
        if !homebrew_available() {
            return None;
        }
    } else if cli.is_empty() || which::which(cli).is_err() {
        return None;
    }
    let display_cmd = plan.display_command();
    match plan {
        ManagedUpgradePlan::PlatformPackage {
            kind,
            package_id: pkg,
            is_cask,
        } => match platform_packages::install_or_upgrade(kind, &pkg, true, is_cask) {
            Ok(out) => Some(Ok(ManagedUpgradeResult {
                manager: kind.as_str().to_owned(),
                package_name: pkg,
                command: display_cmd,
                exit_code: out.status,
                stdout: out.stdout,
                stderr: out.stderr,
            })),
            Err(err) => Some(Err(DesktopInstallError::ManagedUpgradeFailed {
                manager: kind.as_str().to_owned(),
                message: err.to_string(),
            })),
        },
        ManagedUpgradePlan::SystemPackage {
            manager,
            package_name,
        } => match system_pkg::upgrade_package(manager, &package_name) {
            Ok(out) => Some(Ok(ManagedUpgradeResult {
                manager: manager.provider_id().to_owned(),
                package_name,
                command: display_cmd,
                exit_code: out.exit_code.unwrap_or(-1),
                stdout: out.stdout,
                stderr: out.stderr,
            })),
            Err(err) => Some(Err(DesktopInstallError::ManagedUpgradeFailed {
                manager: manager.provider_id().to_owned(),
                message: err,
            })),
        },
    }
}

/// Computes package-manager recommendations for a fresh installation based on
/// the rule's `recommended_managers` and what is available on this host.
pub fn recommend_fresh_install_managers(
    installer: &PortableArchiveInstaller,
    package_id: &PackageId,
) -> Vec<RecommendedPackageManager> {
    let available_sys: BTreeSet<&'static str> = system_pkg::detect_managers()
        .into_iter()
        .filter(|m| m.available)
        .map(|m| m.provider_id)
        .collect();

    let mut recs: Vec<RecommendedPackageManager> = installer
        .recommended_managers
        .iter()
        .filter_map(|raw| {
            let mgr = raw.trim().to_ascii_lowercase();
            if mgr.is_empty() {
                return None;
            }
            let mut pkg = resolve_manager_package_name(&mgr, installer, package_id);
            if matches!(mgr.as_str(), "homebrew" | "brew") {
                let keys: &[&str] = if mgr == "brew" {
                    &["brew", "homebrew"]
                } else {
                    &["homebrew", "brew"]
                };
                if let Some(explicit) = explicit_manager_package_name(installer, keys) {
                    pkg = explicit;
                }
            }
            let (available_on_host, install_command) = match mgr.as_str() {
                "scoop" => (
                    which::which("scoop").is_ok(),
                    format!("scoop install {pkg}"),
                ),
                "homebrew" | "brew" => {
                    let command = match pkg.strip_prefix("cask:") {
                        Some(name) => format!("brew install --cask {name}"),
                        None => format!("brew install {pkg}"),
                    };
                    (homebrew_available(), command)
                }
                "chocolatey" | "choco" => (
                    which::which("choco").is_ok(),
                    format!("choco install {pkg}"),
                ),
                "winget" => (
                    which::which("winget").is_ok(),
                    format!("winget install {pkg}"),
                ),
                "nix" => (
                    available_sys.contains("nix") || which::which("nix").is_ok(),
                    format!("nix profile add {pkg}"),
                ),
                other => (
                    available_sys.contains(other) || which::which(other).is_ok(),
                    format!("{other} install {pkg}"),
                ),
            };
            Some(RecommendedPackageManager {
                manager: mgr,
                package_name: pkg,
                available_on_host,
                install_command,
            })
        })
        .collect();
    // Surface host-available managers first while preserving relative order.
    recs.sort_by_key(|r| !r.available_on_host);
    recs
}

/// Default getter-managed portable installation directory under `data_dir`.
pub fn default_portable_install_dir(data_dir: &Path, package_id: &PackageId) -> PathBuf {
    let mut dir = data_dir
        .join("var")
        .join("lib")
        .join("getter")
        .join("portable");
    for segment in package_id.to_string().split('/') {
        if !segment.is_empty() && segment != "." && segment != ".." {
            dir.push(segment);
        }
    }
    dir
}

fn resolve_dest_dir(
    data_dir: &Path,
    package_id: &PackageId,
    installer: &PortableArchiveInstaller,
) -> PathBuf {
    match installer.install_dir.as_deref() {
        Some(custom) if !custom.trim().is_empty() => PathBuf::from(custom.trim()),
        _ => default_portable_install_dir(data_dir, package_id),
    }
}

/// Reads the `.getter-installed.json` receipt from `install_dir`, if present.
pub fn read_portable_install_receipt(install_dir: &Path) -> Option<PortableInstallReceipt> {
    let raw = fs::read_to_string(install_dir.join(PORTABLE_RECEIPT_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Determines whether `dest_dir` is exclusively owned by `getter` for this
/// package and therefore safe to swap atomically as a whole directory.
///
/// Shared directories like `~/.local/bin`, `/usr/local/bin`, `$HOME`, or any
/// existing directory holding unrelated files are NEVER treated as getter-owned.
fn is_getter_owned_dir(
    dest_dir: &Path,
    data_dir: &Path,
    package_id: &PackageId,
    declared_binaries: &[String],
) -> bool {
    let default_dir = default_portable_install_dir(data_dir, package_id);
    if dest_dir == default_dir {
        return true;
    }
    let norm = dest_dir
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if norm.ends_with("/.local/bin")
        || norm.ends_with("/usr/local/bin")
        || norm.ends_with("/bin")
        || norm == "/tmp"
        || norm == "/var/tmp"
    {
        return false;
    }
    if let Ok(home) = std::env::var("HOME") {
        if Path::new(&home) == dest_dir {
            return false;
        }
    }
    if !dest_dir.exists() {
        return true;
    }
    // Existing directory with matching receipt is owned by getter.
    if let Some(receipt) = read_portable_install_receipt(dest_dir) {
        return receipt.package_id == package_id.to_string();
    }
    // Existing dedicated directory containing ONLY declared binaries of this
    // package (e.g. Windows `Expand-Archive pi-*.zip -DestinationPath pi`) can
    // be adopted as package-owned.
    if !declared_binaries.is_empty() {
        let allowed: BTreeSet<String> = declared_binaries
            .iter()
            .filter_map(|b| Path::new(b).file_name()?.to_str().map(str::to_owned))
            .collect();
        if let Ok(entries) = fs::read_dir(dest_dir) {
            let mut saw_declared = false;
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if allowed.contains(&name) && entry.path().is_file() {
                    saw_declared = true;
                } else {
                    return false;
                }
            }
            return saw_declared;
        }
    }
    false
}

/// Extracts `archive_path` into `dest_dir` with archive safety limits, Zip-Slip
/// and symlink/hardlink protection, ownership-aware atomic replacement,
/// manual-install adoption, and receipt recording.
///
/// Refuses to overwrite if `dest_dir` (or an existing binary in `bin_dir`) is
/// owned by Scoop, Homebrew, Nix, Chocolatey, or a system package manager.
pub fn install_portable_archive(
    data_dir: &Path,
    package_id: &PackageId,
    version: &str,
    installer: &PortableArchiveInstaller,
    archive_path: &Path,
    archive_file_name: &str,
    bin_dir_override: Option<&Path>,
) -> Result<PortableInstallReceipt, DesktopInstallError> {
    install_portable_archive_with_limits(
        data_dir,
        package_id,
        version,
        installer,
        archive_path,
        archive_file_name,
        bin_dir_override,
        ExtractLimits::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn install_portable_archive_with_limits(
    data_dir: &Path,
    package_id: &PackageId,
    version: &str,
    installer: &PortableArchiveInstaller,
    archive_path: &Path,
    archive_file_name: &str,
    bin_dir_override: Option<&Path>,
    limits: ExtractLimits,
) -> Result<PortableInstallReceipt, DesktopInstallError> {
    let dest_dir = resolve_dest_dir(data_dir, package_id, installer);

    if let Some(manager) = detect_managed_install(&dest_dir) {
        return Err(DesktopInstallError::ManagedByPackageManager {
            manager,
            path: dest_dir.display().to_string(),
        });
    }
    if let Some(bin_dir) = bin_dir_override {
        for bin in &installer.binaries {
            let candidate = bin_dir.join(
                Path::new(bin)
                    .file_name()
                    .unwrap_or_else(|| std::ffi::OsStr::new(bin)),
            );
            if candidate.exists() || candidate.symlink_metadata().is_ok() {
                if let Some(manager) = detect_managed_install(&candidate) {
                    return Err(DesktopInstallError::ManagedByPackageManager {
                        manager,
                        path: candidate.display().to_string(),
                    });
                }
            }
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let owned = is_getter_owned_dir(&dest_dir, data_dir, package_id, &installer.binaries);

    if !owned {
        // NEVER atomically replace an unowned/shared directory (e.g. ~/.local/bin).
        // Only install/adopt declared binary files in-place; reject multi-file trees.
        if installer.binaries.is_empty() {
            return Err(DesktopInstallError::UnownedDestination {
                path: dest_dir.display().to_string(),
            });
        }
        return install_binaries_into_shared_dir(
            data_dir,
            package_id,
            version,
            installer,
            archive_path,
            archive_file_name,
            &dest_dir,
            now,
            limits,
        );
    }

    let parent = dest_dir.parent().ok_or_else(|| {
        DesktopInstallError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid portable install destination '{}'",
                dest_dir.display()
            ),
        ))
    })?;
    fs::create_dir_all(parent)?;

    let dir_name = dest_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app");
    let staging_dir = parent.join(format!(".{dir_name}.staging.{now}.{}", std::process::id()));
    let backup_dir = parent.join(format!(".{dir_name}.backup.{now}.{}", std::process::id()));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir)?;

    let extract_res = extract_archive(
        archive_path,
        archive_file_name,
        &staging_dir,
        installer.strip_top_dir,
        limits,
    );
    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let installed_binaries = finalize_binaries(&staging_dir, &installer.binaries)?;
    let had_receipt = read_portable_install_receipt(&dest_dir).is_some();
    let had_existing_dir = dest_dir.exists();
    let mut adopted_existing = had_existing_dir && !had_receipt;

    // Check if an existing unmanaged binary in bin_dir_override is being adopted.
    if let Some(bin_dir) = bin_dir_override {
        for rel_bin in &installed_binaries {
            if let Some(file_name) = Path::new(rel_bin).file_name() {
                let candidate = bin_dir.join(file_name);
                if candidate.is_file()
                    && candidate
                        .symlink_metadata()
                        .map(|m| !m.file_type().is_symlink())
                        .unwrap_or(false)
                {
                    adopted_existing = true;
                }
            }
        }
    }

    let upgraded_existing = had_receipt;
    let recommended_managers = if !upgraded_existing && !adopted_existing {
        recommend_fresh_install_managers(installer, package_id)
    } else {
        Vec::new()
    };

    let receipt = PortableInstallReceipt {
        package_id: package_id.to_string(),
        version: version.to_owned(),
        archive_name: archive_file_name.to_owned(),
        install_dir: dest_dir.display().to_string(),
        binaries: installed_binaries.clone(),
        upgraded_existing,
        adopted_existing,
        recommended_managers,
        installed_at_unix: now,
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| DesktopInstallError::Archive(e.to_string()))?;
    fs::write(staging_dir.join(PORTABLE_RECEIPT_FILE), receipt_bytes)?;

    // Atomic directory swap with rollback on failure (safe because dest_dir is getter-owned).
    if had_existing_dir {
        if backup_dir.exists() {
            let _ = fs::remove_dir_all(&backup_dir);
        }
        fs::rename(&dest_dir, &backup_dir)?;
    }
    if let Err(err) = fs::rename(&staging_dir, &dest_dir) {
        if had_existing_dir && backup_dir.exists() {
            let _ = fs::rename(&backup_dir, &dest_dir);
        }
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(DesktopInstallError::Io(err));
    }
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }

    if let Some(bin_dir) = bin_dir_override {
        link_or_adopt_binaries(&dest_dir, bin_dir, &installed_binaries)?;
    }

    Ok(receipt)
}

#[allow(clippy::too_many_arguments)]
fn install_binaries_into_shared_dir(
    data_dir: &Path,
    package_id: &PackageId,
    version: &str,
    installer: &PortableArchiveInstaller,
    archive_path: &Path,
    archive_file_name: &str,
    shared_dir: &Path,
    now: u64,
    limits: ExtractLimits,
) -> Result<PortableInstallReceipt, DesktopInstallError> {
    fs::create_dir_all(shared_dir)?;
    let receipt_dir = default_portable_install_dir(data_dir, package_id);
    fs::create_dir_all(&receipt_dir)?;

    let staging_dir = receipt_dir.join(format!(".staging.{now}.{}", std::process::id()));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir)?;

    let extract_res = extract_archive(
        archive_path,
        archive_file_name,
        &staging_dir,
        installer.strip_top_dir,
        limits,
    );
    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let found_binaries = finalize_binaries(&staging_dir, &installer.binaries)?;
    if found_binaries.is_empty() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(DesktopInstallError::Archive(
            "no declared binaries found in archive for shared directory install".to_owned(),
        ));
    }

    let had_receipt = read_portable_install_receipt(&receipt_dir).is_some();
    let mut adopted_existing = false;
    let mut installed_names = Vec::new();

    for rel_bin in &found_binaries {
        let src = staging_dir.join(rel_bin);
        let Some(file_name) = Path::new(rel_bin).file_name() else {
            continue;
        };
        let target = shared_dir.join(file_name);
        if target.exists() || target.symlink_metadata().is_ok() {
            if let Some(manager) = detect_managed_install(&target) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(DesktopInstallError::ManagedByPackageManager {
                    manager,
                    path: target.display().to_string(),
                });
            }
            if target.is_dir() {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(DesktopInstallError::UnownedDestination {
                    path: target.display().to_string(),
                });
            }
            if !had_receipt {
                adopted_existing = true;
            }
        }
        // Atomic single-file replacement inside shared_dir (never touches siblings).
        let tmp_target = shared_dir.join(format!(
            ".{}.getter-tmp.{now}.{}",
            file_name.to_string_lossy(),
            std::process::id()
        ));
        fs::copy(&src, &tmp_target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_target, fs::Permissions::from_mode(0o755));
        }
        fs::rename(&tmp_target, &target)?;
        installed_names.push(file_name.to_string_lossy().into_owned());
    }

    let _ = fs::remove_dir_all(&staging_dir);

    let upgraded_existing = had_receipt;
    let recommended_managers = if !upgraded_existing && !adopted_existing {
        recommend_fresh_install_managers(installer, package_id)
    } else {
        Vec::new()
    };

    let receipt = PortableInstallReceipt {
        package_id: package_id.to_string(),
        version: version.to_owned(),
        archive_name: archive_file_name.to_owned(),
        install_dir: shared_dir.display().to_string(),
        binaries: installed_names,
        upgraded_existing,
        adopted_existing,
        recommended_managers,
        installed_at_unix: now,
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| DesktopInstallError::Archive(e.to_string()))?;
    fs::write(receipt_dir.join(PORTABLE_RECEIPT_FILE), receipt_bytes)?;

    Ok(receipt)
}

fn extract_archive(
    archive_path: &Path,
    archive_file_name: &str,
    dest: &Path,
    strip_top_dir: bool,
    limits: ExtractLimits,
) -> Result<(), DesktopInstallError> {
    let lower = archive_file_name.to_ascii_lowercase();
    if lower.ends_with(".zip") {
        extract_zip(archive_path, dest, strip_top_dir, limits)
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let file = File::open(archive_path)?;
        let decoder = flate2::read::GzDecoder::new(file);
        extract_tar(decoder, dest, strip_top_dir, limits)
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        struct BoundedVecWriter {
            buf: Vec<u8>,
            limit: u64,
        }
        impl Write for BoundedVecWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                if (self.buf.len() as u64).saturating_add(data.len() as u64) > self.limit {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "xz decompressed stream exceeded safety limit",
                    ));
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut file = io::BufReader::new(File::open(archive_path)?);
        let mut writer = BoundedVecWriter {
            buf: Vec::new(),
            limit: limits.max_total_bytes.saturating_add(16 * 1024 * 1024),
        };
        lzma_rs::xz_decompress(&mut file, &mut writer).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("safety limit") {
                DesktopInstallError::ArchiveLimitExceeded(msg)
            } else {
                DesktopInstallError::Archive(format!("xz decompress failed: {e}"))
            }
        })?;
        extract_tar(Cursor::new(writer.buf), dest, strip_top_dir, limits)
    } else if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        let file = File::open(archive_path)?;
        let decoder = ruzstd::decoding::StreamingDecoder::new(file)
            .map_err(|e| DesktopInstallError::Archive(format!("zstd init failed: {e}")))?;
        extract_tar(decoder, dest, strip_top_dir, limits)
    } else {
        Err(DesktopInstallError::UnsupportedArchiveFormat(
            archive_file_name.to_owned(),
        ))
    }
}

fn sanitize_relative_path(raw: &Path) -> Result<PathBuf, DesktopInstallError> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DesktopInstallError::PathTraversal(
                    raw.display().to_string(),
                ));
            }
        }
    }
    Ok(clean)
}

fn ensure_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<(), DesktopInstallError> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(DesktopInstallError::UnsafeLink(cur.display().to_string()));
                }
            }
        }
    }
    Ok(())
}

fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    total_written: &mut u64,
    limits: ExtractLimits,
    entry_label: &str,
) -> Result<(), DesktopInstallError> {
    let remaining_total = limits.max_total_bytes.saturating_sub(*total_written);
    let cap = limits.max_file_bytes.min(remaining_total);
    let mut limited = reader.take(cap.saturating_add(1));
    let copied = io::copy(&mut limited, writer)?;
    if copied > limits.max_file_bytes {
        return Err(DesktopInstallError::ArchiveLimitExceeded(format!(
            "entry '{entry_label}' exceeds max single file size ({} bytes)",
            limits.max_file_bytes
        )));
    }
    *total_written = total_written.saturating_add(copied);
    if *total_written > limits.max_total_bytes {
        return Err(DesktopInstallError::ArchiveLimitExceeded(format!(
            "archive exceeds max total extracted size ({} bytes)",
            limits.max_total_bytes
        )));
    }
    Ok(())
}

fn common_top_dir(paths: &[PathBuf]) -> Option<std::ffi::OsString> {
    let mut top: Option<std::ffi::OsString> = None;
    for path in paths {
        let mut comps = path.components();
        let first = match comps.next() {
            Some(Component::Normal(name)) => name,
            _ => return None,
        };
        comps.next()?;
        match &top {
            None => top = Some(first.to_os_string()),
            Some(existing) if existing != first => return None,
            Some(_) => {}
        }
    }
    top
}

const MAX_SYMLINK_HOPS: usize = 40;

fn validate_symlink_target_syntax(
    link_rel: &Path,
    target: &Path,
) -> Result<(), DesktopInstallError> {
    let target_str = target.to_string_lossy();
    if target_str.is_empty()
        || target_str.contains('\0')
        || target_str.contains('\\')
        || target.is_absolute()
        || target_str.starts_with('/')
    {
        return Err(DesktopInstallError::UnsafeLink(format!(
            "{} -> {}",
            link_rel.display(),
            target.display()
        )));
    }
    for comp in target.components() {
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            return Err(DesktopInstallError::UnsafeLink(format!(
                "{} -> {}",
                link_rel.display(),
                target.display()
            )));
        }
    }
    Ok(())
}

/// Resolves link_rel -> target through the entire set of archive symlinks
/// (link_map) using POSIX component-by-component semantics. Rejects any
/// single-hop or multi-hop escape above the extraction root, any symlink cycle,
/// and any chain exceeding MAX_SYMLINK_HOPS.
fn resolve_virtual_symlink_chain(
    link_rel: &Path,
    target: &Path,
    link_map: &BTreeMap<PathBuf, PathBuf>,
) -> Result<PathBuf, DesktopInstallError> {
    use std::collections::VecDeque;
    use std::ffi::OsString;

    let mut stack: Vec<OsString> = link_rel
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(seg) => Some(seg.to_os_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let mut queue: VecDeque<OsString> = VecDeque::new();
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => queue.push_back(OsString::from("..")),
            Component::Normal(seg) => queue.push_back(seg.to_os_string()),
            Component::RootDir | Component::Prefix(_) => {
                return Err(DesktopInstallError::UnsafeLink(format!(
                    "{} -> {}",
                    link_rel.display(),
                    target.display()
                )));
            }
        }
    }

    let mut hops: usize = 0;
    while let Some(seg) = queue.pop_front() {
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(DesktopInstallError::UnsafeLink(format!(
                    "{} -> {}",
                    link_rel.display(),
                    target.display()
                )));
            }
            continue;
        }
        stack.push(seg);
        let cur_path: PathBuf = stack.iter().collect();
        if let Some(next_target) = link_map.get(&cur_path) {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(DesktopInstallError::UnsafeLink(format!(
                    "symlink cycle or excessive chain at {}",
                    link_rel.display()
                )));
            }
            // Resolve the symlink relative to its own parent directory.
            stack.pop();
            let mut next_segs: Vec<OsString> = Vec::new();
            for comp in next_target.components() {
                match comp {
                    Component::CurDir => {}
                    Component::ParentDir => next_segs.push(OsString::from("..")),
                    Component::Normal(s) => next_segs.push(s.to_os_string()),
                    Component::RootDir | Component::Prefix(_) => {
                        return Err(DesktopInstallError::UnsafeLink(format!(
                            "{} -> {}",
                            cur_path.display(),
                            next_target.display()
                        )));
                    }
                }
            }
            for s in next_segs.into_iter().rev() {
                queue.push_front(s);
            }
        }
    }

    Ok(stack.iter().collect())
}

/// Materializes validated relative symlinks AFTER all regular files,
/// directories, and hardlinks have been extracted. Validates the entire
/// symlink graph (rejecting chained escapes, links under links, and cycles)
/// before creating any symlink on disk.
fn materialize_deferred_symlinks(
    dest: &Path,
    pending: &[(PathBuf, PathBuf)],
    strip_prefix: Option<&std::ffi::OsStr>,
) -> Result<(), DesktopInstallError> {
    let mut link_map: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let mut ordered: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(pending.len());

    for (raw_link, target) in pending {
        let rel = match strip_prefix {
            Some(prefix) => match raw_link.strip_prefix(prefix) {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => raw_link.clone(),
            },
            None => raw_link.clone(),
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        validate_symlink_target_syntax(&rel, target)?;
        if link_map.contains_key(&rel) {
            return Err(DesktopInstallError::UnsafeLink(format!(
                "duplicate symlink entry {}",
                rel.display()
            )));
        }
        link_map.insert(rel.clone(), target.clone());
        ordered.push((rel, target.clone()));
    }

    // Reject any symlink whose proper ancestor is another symlink in the archive
    // or an existing symlink on disk, and reject symlinks targeting existing dirs.
    for (rel, target) in &ordered {
        let mut ancestor = PathBuf::new();
        if let Some(parent) = rel.parent() {
            for comp in parent.components() {
                if let Component::Normal(seg) = comp {
                    ancestor.push(seg);
                    if link_map.contains_key(&ancestor) {
                        return Err(DesktopInstallError::UnsafeLink(format!(
                            "symlink {} has symlink ancestor {}",
                            rel.display(),
                            ancestor.display()
                        )));
                    }
                }
            }
        }
        ensure_no_symlink_ancestors(dest, rel)?;
        let out_path = dest.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&out_path) {
            if meta.is_dir() {
                return Err(DesktopInstallError::UnsafeLink(rel.display().to_string()));
            }
        }
        resolve_virtual_symlink_chain(rel, target, &link_map)?;
    }

    // All links validated; now materialize on disk.
    for (rel, target) in &ordered {
        let out_path = dest.join(rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&out_path) {
            if meta.is_dir() {
                return Err(DesktopInstallError::UnsafeLink(rel.display().to_string()));
            }
            let _ = fs::remove_file(&out_path);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, &out_path)?;
        }
        #[cfg(not(unix))]
        {
            if let Some(parent) = out_path.parent() {
                let resolved = parent.join(target);
                if resolved.is_file() {
                    let _ = fs::copy(&resolved, &out_path);
                }
            }
        }
    }
    Ok(())
}

/// Materializes validated tar hardlinks AFTER regular files and strip_top_dir
/// (and BEFORE symlinks) so real tarballs with internal file hardlinks work
/// safely while rejecting escaping, dangling, directory, or symlink targets.
fn materialize_deferred_hardlinks(
    dest: &Path,
    pending: &[(PathBuf, PathBuf)],
    strip_prefix: Option<&std::ffi::OsStr>,
) -> Result<(), DesktopInstallError> {
    for (raw_dest, raw_target) in pending {
        let rel_dest = match strip_prefix {
            Some(prefix) => match raw_dest.strip_prefix(prefix) {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => raw_dest.clone(),
            },
            None => raw_dest.clone(),
        };
        let rel_target = match strip_prefix {
            Some(prefix) => match raw_target.strip_prefix(prefix) {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => raw_target.clone(),
            },
            None => raw_target.clone(),
        };
        if rel_dest.as_os_str().is_empty() || rel_target.as_os_str().is_empty() {
            return Err(DesktopInstallError::UnsafeLink(format!(
                "invalid hardlink {} -> {}",
                raw_dest.display(),
                raw_target.display()
            )));
        }
        ensure_no_symlink_ancestors(dest, &rel_dest)?;
        ensure_no_symlink_ancestors(dest, &rel_target)?;
        let target_path = dest.join(&rel_target);
        let target_meta = fs::symlink_metadata(&target_path).map_err(|_| {
            DesktopInstallError::UnsafeLink(format!(
                "hardlink target does not exist: {} -> {}",
                rel_dest.display(),
                rel_target.display()
            ))
        })?;
        if !target_meta.file_type().is_file() {
            return Err(DesktopInstallError::UnsafeLink(format!(
                "hardlink target is not a regular file: {} -> {}",
                rel_dest.display(),
                rel_target.display()
            )));
        }
        let out_path = dest.join(&rel_dest);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&out_path) {
            if meta.is_dir() || meta.file_type().is_symlink() {
                return Err(DesktopInstallError::UnsafeLink(
                    rel_dest.display().to_string(),
                ));
            }
            let _ = fs::remove_file(&out_path);
        }
        if fs::hard_link(&target_path, &out_path).is_err() {
            fs::copy(&target_path, &out_path)?;
        }
    }
    Ok(())
}

fn extract_zip(
    archive_path: &Path,
    dest: &Path,
    strip_top_dir: bool,
    limits: ExtractLimits,
) -> Result<(), DesktopInstallError> {
    let file = File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| DesktopInstallError::Archive(format!("zip open failed: {e}")))?;

    if archive.len() > limits.max_entries {
        return Err(DesktopInstallError::ArchiveLimitExceeded(format!(
            "zip has {} entries (max {})",
            archive.len(),
            limits.max_entries
        )));
    }

    let mut clean_paths = Vec::with_capacity(archive.len());
    let mut is_symlink_entry = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| DesktopInstallError::Archive(format!("zip entry error: {e}")))?;
        let raw_name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        let symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170000) == 0o120000);
        let clean = sanitize_relative_path(Path::new(&raw_name))?;
        clean_paths.push(clean);
        is_symlink_entry.push(symlink);
    }

    let strip_prefix = if strip_top_dir {
        common_top_dir(&clean_paths)
    } else {
        None
    };

    let mut total_written: u64 = 0;
    let mut pending_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (i, clean) in clean_paths.iter().enumerate() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| DesktopInstallError::Archive(format!("zip entry error: {e}")))?;
        if is_symlink_entry[i] {
            let mut target_bytes = Vec::new();
            entry.take(4097).read_to_end(&mut target_bytes)?;
            if target_bytes.len() > 4096 {
                return Err(DesktopInstallError::UnsafeLink(clean.display().to_string()));
            }
            let target_str = String::from_utf8(target_bytes)
                .map_err(|_| DesktopInstallError::UnsafeLink(clean.display().to_string()))?;
            pending_symlinks.push((clean.clone(), PathBuf::from(target_str)));
            continue;
        }
        let rel = match &strip_prefix {
            Some(prefix) => match clean.strip_prefix(prefix) {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => clean.clone(),
            },
            None => clean.clone(),
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        ensure_no_symlink_ancestors(dest, &rel)?;
        let out_path = dest.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&out_path)?;
            copy_bounded(
                &mut entry,
                &mut out_file,
                &mut total_written,
                limits,
                &rel.display().to_string(),
            )?;
            #[cfg(unix)]
            if let Some(mode) = entry.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o777));
            }
        }
    }

    materialize_deferred_symlinks(dest, &pending_symlinks, strip_prefix.as_deref())?;
    Ok(())
}

fn extract_tar<R: Read>(
    reader: R,
    dest: &Path,
    strip_top_dir: bool,
    limits: ExtractLimits,
) -> Result<(), DesktopInstallError> {
    let mut archive = tar::Archive::new(reader);
    // Stream entries directly into staging disk (never buffer large binaries in RAM).
    let raw_stage = if strip_top_dir {
        let d = dest.join(".tar_raw_stage");
        fs::create_dir_all(&d)?;
        d
    } else {
        dest.to_path_buf()
    };

    let mut entry_count: usize = 0;
    let mut total_written: u64 = 0;
    let mut recorded_paths: Vec<PathBuf> = Vec::new();
    let mut pending_hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut pending_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();

    for entry_res in archive
        .entries()
        .map_err(|e| DesktopInstallError::Archive(format!("tar read failed: {e}")))?
    {
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(DesktopInstallError::ArchiveLimitExceeded(format!(
                "tar exceeds max entry count ({})",
                limits.max_entries
            )));
        }
        let mut entry =
            entry_res.map_err(|e| DesktopInstallError::Archive(format!("tar entry error: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| DesktopInstallError::Archive(format!("tar path error: {e}")))?
            .into_owned();
        let kind = entry.header().entry_type();
        if kind.is_block_special() || kind.is_character_special() || kind.is_fifo() {
            return Err(DesktopInstallError::UnsafeLink(
                raw_path.display().to_string(),
            ));
        }
        let clean = sanitize_relative_path(&raw_path)?;
        if clean.as_os_str().is_empty() {
            continue;
        }
        if kind.is_hard_link() {
            let link_target = entry
                .link_name()
                .map_err(|e| DesktopInstallError::Archive(format!("tar link name error: {e}")))?
                .ok_or_else(|| DesktopInstallError::UnsafeLink(clean.display().to_string()))?
                .into_owned();
            let clean_target = sanitize_relative_path(&link_target).map_err(|_| {
                DesktopInstallError::UnsafeLink(format!(
                    "{} -> {}",
                    clean.display(),
                    link_target.display()
                ))
            })?;
            pending_hardlinks.push((clean.clone(), clean_target));
            recorded_paths.push(clean);
            continue;
        }
        if kind.is_symlink() {
            let link_target = entry
                .link_name()
                .map_err(|e| DesktopInstallError::Archive(format!("tar link name error: {e}")))?
                .ok_or_else(|| DesktopInstallError::UnsafeLink(clean.display().to_string()))?
                .into_owned();
            pending_symlinks.push((clean.clone(), link_target));
            recorded_paths.push(clean);
            continue;
        }
        ensure_no_symlink_ancestors(&raw_stage, &clean)?;
        let out_path = raw_stage.join(&clean);
        if kind.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else if kind.is_file() {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mode = entry.header().mode().ok();
            let mut out_file = File::create(&out_path)?;
            copy_bounded(
                &mut entry,
                &mut out_file,
                &mut total_written,
                limits,
                &clean.display().to_string(),
            )?;
            #[cfg(unix)]
            if let Some(m) = mode {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(m & 0o777));
            }
            recorded_paths.push(clean);
        }
    }

    let strip_prefix = if strip_top_dir {
        let prefix = common_top_dir(&recorded_paths);
        let src_root = match &prefix {
            Some(p) => raw_stage.join(p),
            None => raw_stage.clone(),
        };
        if src_root.is_dir() {
            for entry in fs::read_dir(&src_root)? {
                let entry = entry?;
                let target = dest.join(entry.file_name());
                fs::rename(entry.path(), target)?;
            }
        }
        let _ = fs::remove_dir_all(&raw_stage);
        prefix
    } else {
        None
    };

    materialize_deferred_hardlinks(dest, &pending_hardlinks, strip_prefix.as_deref())?;
    materialize_deferred_symlinks(dest, &pending_symlinks, strip_prefix.as_deref())?;
    Ok(())
}

fn finalize_binaries(root: &Path, declared: &[String]) -> Result<Vec<String>, DesktopInstallError> {
    let mut found = Vec::new();
    for bin in declared {
        let rel = Path::new(bin);
        let direct = root.join(rel);
        let located = if direct.is_file() {
            Some(rel.to_path_buf())
        } else {
            find_file_by_name(root, bin)
        };
        if let Some(rel_found) = located {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let full = root.join(&rel_found);
                if let Ok(meta) = fs::metadata(&full) {
                    let mode = meta.permissions().mode();
                    let _ = fs::set_permissions(&full, fs::Permissions::from_mode(mode | 0o755));
                }
            }
            found.push(rel_found.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(found)
}

fn find_file_by_name(root: &Path, target_name: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if ft.is_dir() && !ft.is_symlink() {
                stack.push(path);
            } else if !ft.is_symlink()
                && ft.is_file()
                && path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n == target_name)
            {
                if let Ok(rel) = path.strip_prefix(root) {
                    return Some(rel.to_path_buf());
                }
            }
        }
    }
    None
}

fn link_or_adopt_binaries(
    install_dir: &Path,
    bin_dir: &Path,
    rel_binaries: &[String],
) -> Result<(), DesktopInstallError> {
    fs::create_dir_all(bin_dir)?;
    for rel in rel_binaries {
        let src = install_dir.join(rel);
        let Some(name) = Path::new(rel).file_name() else {
            continue;
        };
        let dst = bin_dir.join(name);
        if dst.exists() || dst.symlink_metadata().is_ok() {
            if let Some(manager) = detect_managed_install(&dst) {
                return Err(DesktopInstallError::ManagedByPackageManager {
                    manager,
                    path: dst.display().to_string(),
                });
            }
            let _ = fs::remove_file(&dst);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&src, &dst)?;
        }
        #[cfg(not(unix))]
        {
            fs::copy(&src, &dst)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            zip.start_file(*name, options).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    fn make_tar_gz(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).unwrap();
        let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, *name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn detect_managed_install_identifies_lock_files_and_prefixes() {
        let tmp = tempdir().unwrap();
        let scoop_dir = tmp.path().join("pi-scoop");
        fs::create_dir_all(&scoop_dir).unwrap();
        fs::write(scoop_dir.join(".scoop.managed.lock"), b"").unwrap();
        assert_eq!(
            detect_managed_install(&scoop_dir),
            Some(ManagedInstallOwner::Scoop)
        );

        let nix_dir = tmp.path().join("pi-nix");
        fs::create_dir_all(&nix_dir).unwrap();
        fs::write(nix_dir.join(".nix.managed.lock"), b"").unwrap();
        assert_eq!(
            detect_managed_install(&nix_dir.join("pi")),
            Some(ManagedInstallOwner::Nix)
        );

        assert_eq!(
            detect_managed_install(Path::new("/opt/homebrew/bin/neomacs")),
            Some(ManagedInstallOwner::Homebrew)
        );
        assert_eq!(
            detect_managed_install(Path::new("/nix/store/abc-pi/bin/pi")),
            Some(ManagedInstallOwner::Nix)
        );
        assert_eq!(
            detect_managed_install(Path::new("/usr/bin/pi")),
            Some(ManagedInstallOwner::SystemPackageManager)
        );
        assert_eq!(
            detect_managed_install(&tmp.path().join("portable-pi")),
            None
        );
    }

    #[test]
    fn plan_managed_upgrade_maps_supported_managers() {
        let pkg = PackageId::new(getter_core::PackageKind::Generic, "github/xz-dev/pi").unwrap();
        let mut manager_packages = BTreeMap::new();
        manager_packages.insert("scoop".to_owned(), "pi".to_owned());
        manager_packages.insert("nix".to_owned(), "pi".to_owned());
        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["pi".to_owned()],
            strip_top_dir: false,
            install_dir: None,
            recommended_managers: vec!["scoop".to_owned(), "nix".to_owned()],
            manager_packages,
        };

        assert_eq!(
            plan_managed_upgrade(ManagedInstallOwner::Scoop, &installer, &pkg),
            Some(ManagedUpgradePlan::PlatformPackage {
                kind: PackageManagerKind::Scoop,
                package_id: "pi".to_owned(),
                is_cask: false,
            })
        );
        assert_eq!(
            plan_managed_upgrade(ManagedInstallOwner::Nix, &installer, &pkg),
            Some(ManagedUpgradePlan::SystemPackage {
                manager: SystemPackageManager::Nix,
                package_name: "pi".to_owned(),
            })
        );
        // Undeclared managers MUST NOT guess package_id short name (risks upgrading unrelated package)
        assert_eq!(
            plan_managed_upgrade(ManagedInstallOwner::Homebrew, &installer, &pkg),
            None
        );
        assert_eq!(
            plan_managed_upgrade(ManagedInstallOwner::Chocolatey, &installer, &pkg),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn custom_homebrew_prefixes_and_casks_are_distinguished() {
        let tmp = tempdir().unwrap();
        let prefix = tmp.path().join("custom-brew");
        let formula = prefix.join("Cellar/pi/1.0");
        let cask = prefix.join("Caskroom/firefox/120.0");
        fs::create_dir_all(&formula).unwrap();
        fs::create_dir_all(&cask).unwrap();
        let prefixes = vec![prefix.clone()];

        assert!(is_homebrew_prefix_path(&formula.join("bin/pi"), &prefix));
        assert!(is_homebrew_prefix_path(&cask, &prefix));
        assert!(!is_homebrew_prefix_path(
            &prefix.join("bin/manual"),
            &prefix
        ));
        assert!(!is_homebrew_prefix_path(
            &prefix.join("Cellar-backup/pi"),
            &prefix
        ));

        assert_eq!(
            homebrew_package_location(&prefixes, "user/tap/pi"),
            Some((prefix.join("Cellar/pi"), false))
        );
        assert_eq!(
            homebrew_package_location(&prefixes, "firefox"),
            Some((prefix.join("Caskroom/firefox"), true))
        );
        assert_eq!(homebrew_package_location(&prefixes, "cask:pi"), None);
        assert_eq!(homebrew_package_location(&prefixes, ".."), None);

        let pkg = PackageId::new(getter_core::PackageKind::Generic, "github/xz-dev/pi").unwrap();
        let mut installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec![],
            strip_top_dir: false,
            install_dir: None,
            recommended_managers: vec!["brew".to_owned()],
            manager_packages: BTreeMap::from([("homebrew".to_owned(), "cask:firefox".to_owned())]),
        };
        let plan = plan_managed_upgrade(ManagedInstallOwner::Homebrew, &installer, &pkg).unwrap();
        assert_eq!(
            plan,
            ManagedUpgradePlan::PlatformPackage {
                kind: PackageManagerKind::Homebrew,
                package_id: "firefox".to_owned(),
                is_cask: true,
            }
        );
        assert_eq!(plan.display_command(), "brew upgrade --cask firefox");
        let recs = recommend_fresh_install_managers(&installer, &pkg);
        assert_eq!(recs[0].install_command, "brew install --cask firefox");

        // An OS-managed installation must not be upgraded through Homebrew.
        assert_eq!(
            plan_managed_upgrade(ManagedInstallOwner::SystemPackageManager, &installer, &pkg),
            None
        );

        installer
            .manager_packages
            .insert("homebrew".to_owned(), "cask:--force".to_owned());
        assert!(matches!(
            try_upgrade_managed_install(ManagedInstallOwner::Homebrew, &installer, &pkg),
            Some(Err(DesktopInstallError::ManagedUpgradeFailed { .. }))
        ));
    }

    #[test]
    fn fresh_install_populates_recommended_managers() {
        let tmp = tempdir().unwrap();
        let zip_path = tmp.path().join("pi.zip");
        make_zip(&zip_path, &[("pi", b"#!/bin/sh\necho v1\n")]);

        let pkg = PackageId::new(getter_core::PackageKind::Generic, "github/xz-dev/pi").unwrap();
        let mut manager_packages = BTreeMap::new();
        manager_packages.insert("scoop".to_owned(), "xz-dev/pi".to_owned());
        manager_packages.insert("nix".to_owned(), "github:xz-dev/pi/nix".to_owned());
        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["pi".to_owned()],
            strip_top_dir: false,
            install_dir: None,
            recommended_managers: vec!["scoop".to_owned(), "nix".to_owned()],
            manager_packages,
        };

        let receipt = install_portable_archive(
            tmp.path(),
            &pkg,
            "1.0.0",
            &installer,
            &zip_path,
            "pi-linux-x64-gnu-modern.zip",
            None,
        )
        .unwrap();
        assert!(!receipt.upgraded_existing);
        assert!(!receipt.adopted_existing);
        assert_eq!(receipt.recommended_managers.len(), 2);
        assert!(receipt
            .recommended_managers
            .iter()
            .any(|r| r.manager == "scoop" && r.install_command == "scoop install xz-dev/pi"));
        assert!(receipt
            .recommended_managers
            .iter()
            .any(|r| r.manager == "nix"
                && r.install_command == "nix profile add github:xz-dev/pi/nix"));
    }

    #[test]
    fn shared_dir_never_replaced_and_adopts_existing_manual_binary() {
        let tmp = tempdir().unwrap();
        let local_bin = tmp.path().join(".local").join("bin");
        fs::create_dir_all(&local_bin).unwrap();
        // Existing sibling tool and manually extracted `pi` (without getter receipt).
        fs::write(local_bin.join("other-tool"), b"keep-me").unwrap();
        fs::write(local_bin.join("pi"), b"manual-v0").unwrap();

        let zip_path = tmp.path().join("pi-v1.zip");
        make_zip(&zip_path, &[("pi", b"#!/bin/sh\necho v1\n")]);

        let pkg = PackageId::new(getter_core::PackageKind::Generic, "github/xz-dev/pi").unwrap();
        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["pi".to_owned()],
            strip_top_dir: false,
            install_dir: Some(local_bin.display().to_string()),
            recommended_managers: vec!["nix".to_owned()],
            manager_packages: BTreeMap::new(),
        };

        let receipt = install_portable_archive(
            tmp.path(),
            &pkg,
            "1.0.0",
            &installer,
            &zip_path,
            "pi-linux-x64-gnu-modern.zip",
            None,
        )
        .unwrap();

        assert!(receipt.adopted_existing);
        assert!(!receipt.upgraded_existing);
        assert!(receipt.recommended_managers.is_empty());
        // Sibling file MUST be completely untouched and no receipt written inside ~/.local/bin!
        assert_eq!(fs::read(local_bin.join("other-tool")).unwrap(), b"keep-me");
        assert_eq!(
            fs::read(local_bin.join("pi")).unwrap(),
            b"#!/bin/sh\necho v1\n"
        );
        assert!(!local_bin.join(PORTABLE_RECEIPT_FILE).exists());
        assert!(
            read_portable_install_receipt(&default_portable_install_dir(tmp.path(), &pkg))
                .is_some()
        );
    }

    #[test]
    fn install_portable_archive_extracts_upgrades_and_strips_top_dir() {
        let tmp = tempdir().unwrap();
        let tar_v1 = tmp.path().join("tool-v1.tar.gz");
        make_tar_gz(&tar_v1, &[("tool-1.0/bin/tool", b"#!/bin/sh\necho v1\n")]);
        let tar_v2 = tmp.path().join("tool-v2.tar.gz");
        make_tar_gz(&tar_v2, &[("tool-2.0/bin/tool", b"#!/bin/sh\necho v2\n")]);

        let pkg = PackageId::new(getter_core::PackageKind::Generic, "github/example/tool").unwrap();
        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["bin/tool".to_owned()],
            strip_top_dir: true,
            install_dir: None,
            recommended_managers: vec![],
            manager_packages: BTreeMap::new(),
        };
        let bin_dir = tmp.path().join("user-bin");

        let r1 = install_portable_archive(
            tmp.path(),
            &pkg,
            "1.0.0",
            &installer,
            &tar_v1,
            "tool-v1.tar.gz",
            Some(&bin_dir),
        )
        .unwrap();
        assert!(!r1.upgraded_existing);
        assert_eq!(r1.binaries, vec!["bin/tool"]);
        assert!(bin_dir.join("tool").exists());

        let r2 = install_portable_archive(
            tmp.path(),
            &pkg,
            "2.0.0",
            &installer,
            &tar_v2,
            "tool-v2.tar.gz",
            Some(&bin_dir),
        )
        .unwrap();
        assert!(r2.upgraded_existing);
        let content = fs::read_to_string(Path::new(&r2.install_dir).join("bin/tool")).unwrap();
        assert!(content.contains("v2"));
    }

    #[test]
    fn install_portable_archive_rejects_zip_slip_and_managed_installs() {
        let tmp = tempdir().unwrap();
        let evil_zip = tmp.path().join("evil.zip");
        make_zip(&evil_zip, &[("../escape.txt", b"boom")]);

        let pkg = PackageId::new(getter_core::PackageKind::Generic, "github/example/evil").unwrap();
        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec![],
            strip_top_dir: false,
            install_dir: None,
            recommended_managers: vec![],
            manager_packages: BTreeMap::new(),
        };
        let err = install_portable_archive(
            tmp.path(),
            &pkg,
            "1.0.0",
            &installer,
            &evil_zip,
            "evil.zip",
            None,
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::PathTraversal(_)));

        // Managed install refusal
        let managed_dir = tmp.path().join("managed");
        fs::create_dir_all(&managed_dir).unwrap();
        fs::write(managed_dir.join(".scoop.managed.lock"), b"").unwrap();
        let good_zip = tmp.path().join("good.zip");
        make_zip(&good_zip, &[("pi.exe", b"mz")]);
        let managed_installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["pi.exe".to_owned()],
            strip_top_dir: false,
            install_dir: Some(managed_dir.display().to_string()),
            recommended_managers: vec!["scoop".to_owned()],
            manager_packages: BTreeMap::new(),
        };
        let err = install_portable_archive(
            tmp.path(),
            &pkg,
            "1.0.0",
            &managed_installer,
            &good_zip,
            "good.zip",
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            DesktopInstallError::ManagedByPackageManager {
                manager: ManagedInstallOwner::Scoop,
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn allows_safe_relative_symlinks_and_rejects_escaping_ones() {
        let tmp = tempdir().unwrap();

        // 1. Valid relative symlinks in tar.gz (versioned .so + bin/../libexec)
        let good_tar = tmp.path().join("good-links.tar.gz");
        {
            let file = File::create(&good_tar).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);

            let mut h1 = tar::Header::new_gnu();
            let payload = b"so-bytes";
            h1.set_size(payload.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "pkg-1.0/lib/libfoo.so.1", &payload[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(tar::EntryType::Symlink);
            h2.set_size(0);
            h2.set_cksum();
            builder
                .append_link(&mut h2, "pkg-1.0/lib/libfoo.so", "libfoo.so.1")
                .unwrap();

            let mut h3 = tar::Header::new_gnu();
            h3.set_entry_type(tar::EntryType::Symlink);
            h3.set_size(0);
            h3.set_cksum();
            builder
                .append_link(&mut h3, "pkg-1.0/bin/tool", "../lib/libfoo.so.1")
                .unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }
        let dest_good = tmp.path().join("good-out");
        fs::create_dir_all(&dest_good).unwrap();
        extract_archive(
            &good_tar,
            "good-links.tar.gz",
            &dest_good,
            true,
            ExtractLimits::default(),
        )
        .unwrap();
        assert_eq!(
            fs::read_link(dest_good.join("lib/libfoo.so")).unwrap(),
            PathBuf::from("libfoo.so.1")
        );
        assert_eq!(
            fs::read_link(dest_good.join("bin/tool")).unwrap(),
            PathBuf::from("../lib/libfoo.so.1")
        );

        // 2. Relative symlink that escapes extraction root (after strip_top_dir) is rejected
        let escape_tar = tmp.path().join("escape-links.tar.gz");
        {
            let file = File::create(&escape_tar).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_cksum();
            builder
                .append_link(&mut h, "pkg-1.0/bin/escape", "../../etc/passwd")
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let dest_esc = tmp.path().join("esc-out");
        fs::create_dir_all(&dest_esc).unwrap();
        let err = extract_archive(
            &escape_tar,
            "escape-links.tar.gz",
            &dest_esc,
            true,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)));
    }

    #[test]
    fn tar_rejects_symlinks_hardlinks_and_decompression_bombs() {
        let tmp = tempdir().unwrap();

        // 1. Tar symlink rejected
        let symlink_tar = tmp.path().join("sym.tar.gz");
        {
            let file = File::create(&symlink_tar).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_cksum();
            builder
                .append_link(&mut header, "evil-link", "/etc/passwd")
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let dest1 = tmp.path().join("out1");
        fs::create_dir_all(&dest1).unwrap();
        let err = extract_archive(
            &symlink_tar,
            "sym.tar.gz",
            &dest1,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)));

        // 2. Tar hardlink rejected
        let hardlink_tar = tmp.path().join("hard.tar.gz");
        {
            let file = File::create(&hardlink_tar).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Link);
            header.set_size(0);
            header.set_cksum();
            builder
                .append_link(&mut header, "hard-link", "/etc/passwd")
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let dest2 = tmp.path().join("out2");
        fs::create_dir_all(&dest2).unwrap();
        let err = extract_archive(
            &hardlink_tar,
            "hard.tar.gz",
            &dest2,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)));

        // 3. Decompression bomb limit enforced on both zip and tar.gz
        let big_payload = vec![b'A'; 4096];
        let bomb_tar = tmp.path().join("bomb.tar.gz");
        make_tar_gz(&bomb_tar, &[("big.bin", &big_payload)]);
        let dest3 = tmp.path().join("out3");
        fs::create_dir_all(&dest3).unwrap();
        let tiny_limits = ExtractLimits {
            max_entries: 10,
            max_file_bytes: 1024,
            max_total_bytes: 2048,
        };
        let err =
            extract_archive(&bomb_tar, "bomb.tar.gz", &dest3, false, tiny_limits).unwrap_err();
        assert!(matches!(err, DesktopInstallError::ArchiveLimitExceeded(_)));

        let bomb_zip = tmp.path().join("bomb.zip");
        make_zip(&bomb_zip, &[("big.bin", &big_payload)]);
        let dest4 = tmp.path().join("out4");
        fs::create_dir_all(&dest4).unwrap();
        let err = extract_archive(&bomb_zip, "bomb.zip", &dest4, false, tiny_limits).unwrap_err();
        assert!(matches!(err, DesktopInstallError::ArchiveLimitExceeded(_)));
    }

    #[test]
    fn detect_upgrade_route_prefers_detected_external_or_node_manager() {
        let tmp = tempdir().unwrap();
        let pkg = PackageId::new(
            getter_core::PackageKind::Generic,
            "github/earendil-works/pi",
        )
        .unwrap();
        let mut manager_packages = BTreeMap::new();
        manager_packages.insert(
            "npm".to_owned(),
            "@earendil-works/pi-coding-agent".to_owned(),
        );
        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["pi".to_owned()],
            strip_top_dir: false,
            install_dir: None,
            recommended_managers: vec!["npm".to_owned()],
            manager_packages,
        };

        // 1. No external manager, no Node install -> PortableArchive
        assert_eq!(
            detect_upgrade_route_with_node_envs(tmp.path(), &pkg, &installer, None, &[]),
            DetectedUpgradeRoute::PortableArchive
        );

        // 2. Installed globally via npm -> routes to NodePackageManager
        let nm = tmp
            .path()
            .join("node_modules/@earendil-works/pi-coding-agent");
        fs::create_dir_all(&nm).unwrap();
        fs::write(
            nm.join("package.json"),
            r#"{"name":"@earendil-works/pi-coding-agent","version":"1.12.0"}"#,
        )
        .unwrap();
        let fake_env = crate::node_env::NodeEnvironment {
            env_id: "path:default".to_owned(),
            source: crate::node_env::NodeEnvSource::Path,
            node_bin: Some(tmp.path().join("bin/node")),
            node_version: Some("v22.19.0".to_owned()),
            bin_dir: tmp.path().join("bin"),
            managers: vec![crate::node_env::NodeManagerInfo {
                kind: crate::node_env::NodeManagerKind::Npm,
                bin_path: tmp.path().join("bin/npm"),
                global_node_modules: Some(tmp.path().join("node_modules")),
            }],
            is_path_default: true,
        };
        assert_eq!(
            detect_upgrade_route_with_node_envs(tmp.path(), &pkg, &installer, None, &[fake_env]),
            DetectedUpgradeRoute::NodePackageManager {
                env_id: "path:default".to_owned(),
                manager: crate::node_env::NodeManagerKind::Npm,
                package_name: "@earendil-works/pi-coding-agent".to_owned(),
                installed_version: "1.12.0".to_owned(),
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_chained_symlink_escapes_link_under_link_and_cycles() {
        let tmp = tempdir().unwrap();

        let make_link_tar = |name: &str, links: &[(&str, &str)]| -> PathBuf {
            let p = tmp.path().join(name);
            let file = File::create(&p).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            for (src, dst) in links {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_size(0);
                h.set_cksum();
                builder.append_link(&mut h, src, dst).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
            p
        };

        // 1. Chained escape: a/b -> .. (root), c -> a/b/../x (escapes above root)
        let chained = make_link_tar("chained.tar.gz", &[("a/b", ".."), ("c", "a/b/../x")]);
        let d1 = tmp.path().join("d1");
        fs::create_dir_all(&d1).unwrap();
        let err = extract_archive(
            &chained,
            "chained.tar.gz",
            &d1,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)), "{err:?}");

        // 2. Link whose parent is another link (both orders)
        let under1 = make_link_tar("under1.tar.gz", &[("a", "real"), ("a/b", "x")]);
        let d2 = tmp.path().join("d2");
        fs::create_dir_all(&d2).unwrap();
        let err = extract_archive(
            &under1,
            "under1.tar.gz",
            &d2,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)), "{err:?}");

        let under2 = make_link_tar("under2.tar.gz", &[("a/b", "x"), ("a", "real")]);
        let d3 = tmp.path().join("d3");
        fs::create_dir_all(&d3).unwrap();
        let err = extract_archive(
            &under2,
            "under2.tar.gz",
            &d3,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)), "{err:?}");

        // 3. Symlink cycles (direct and mutual)
        let self_cycle = make_link_tar("self.tar.gz", &[("a", "a")]);
        let d4 = tmp.path().join("d4");
        fs::create_dir_all(&d4).unwrap();
        let err = extract_archive(
            &self_cycle,
            "self.tar.gz",
            &d4,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)), "{err:?}");

        let mutual = make_link_tar("mutual.tar.gz", &[("a", "b"), ("b", "a")]);
        let d5 = tmp.path().join("d5");
        fs::create_dir_all(&d5).unwrap();
        let err = extract_archive(
            &mutual,
            "mutual.tar.gz",
            &d5,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)), "{err:?}");
    }

    #[test]
    fn tar_allows_safe_internal_hardlinks_and_rejects_unsafe_ones() {
        let tmp = tempdir().unwrap();

        // Safe internal hardlink inside stripped top dir (common in git/coreutils tarballs)
        let good_hl = tmp.path().join("good-hl.tar.gz");
        {
            let file = File::create(&good_hl).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let payload = b"binary-content";
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(payload.len() as u64);
            h1.set_mode(0o755);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "pkg-1.0/bin/tool", &payload[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(tar::EntryType::Link);
            h2.set_size(0);
            h2.set_cksum();
            builder
                .append_link(&mut h2, "pkg-1.0/bin/tool-alias", "pkg-1.0/bin/tool")
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let d_good = tmp.path().join("hl-good");
        fs::create_dir_all(&d_good).unwrap();
        extract_archive(
            &good_hl,
            "good-hl.tar.gz",
            &d_good,
            true,
            ExtractLimits::default(),
        )
        .unwrap();
        assert_eq!(
            fs::read(d_good.join("bin/tool-alias")).unwrap(),
            b"binary-content"
        );

        // Dangling hardlink (target does not exist) must be rejected
        let dangling_hl = tmp.path().join("dangling-hl.tar.gz");
        {
            let file = File::create(&dangling_hl).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Link);
            h.set_size(0);
            h.set_cksum();
            builder
                .append_link(&mut h, "alias", "missing-target")
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let d_bad = tmp.path().join("hl-bad");
        fs::create_dir_all(&d_bad).unwrap();
        let err = extract_archive(
            &dangling_hl,
            "dangling-hl.tar.gz",
            &d_bad,
            false,
            ExtractLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::UnsafeLink(_)), "{err:?}");
    }
}
