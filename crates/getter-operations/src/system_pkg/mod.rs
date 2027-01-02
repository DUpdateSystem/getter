//! Direct-database Linux, Homebrew, AppMan, and FreeBSD system package manager support.
//!
//! All installed-package inspection and update checking is 100% rootless by
//! directly parsing native package databases (Deb822, APKINDEX, RPM SQLite +
//! binary headers, Portage VDB, Pacman local/sync tarballs + AUR RPC v5, XBPS
//! plist, Flatpak INI + Flathub API, Snap state.json, Homebrew Cellar and
//! Caskroom directories with `brew outdated`, Nix manifest.json, AppMan/AM
//! directories, FreeBSD `local.sqlite`, `packagesite.yaml`, and Ports
//! `INDEX-*` / `Makefile`).
//!
//! Install and upgrade commands ALWAYS attempt unprivileged execution first and
//! only escalate via `crate::privilege` (`pkexec` / `doas` / `sudo`) when
//! permission is denied. Homebrew never escalates because `brew` refuses to run
//! as root.

pub mod apk;
pub mod appman;
pub mod apt;
pub mod archive;
pub mod emerge;
pub mod flatpak;
pub mod freebsd_pkg;
pub mod freebsd_ports;
pub mod homebrew;
pub mod native;
pub mod nix;
pub mod pacman;
pub mod rpm;
pub mod snap;
pub mod updates;
pub mod version;
pub mod xbps;

use crate::privilege::{run_rootless_then_escalate, CommandExecutionResult, CommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Supported Linux, Homebrew, AppMan, and FreeBSD system package managers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemPackageManager {
    Apt,
    Apk,
    Rpm,
    Emerge,
    Pacman,
    Aur,
    Xbps,
    Flatpak,
    Snap,
    Homebrew,
    Nix,
    #[serde(rename = "appman")]
    AppMan,
    #[serde(rename = "freebsd_pkg")]
    FreeBsdPkg,
    #[serde(rename = "freebsd_ports")]
    FreeBsdPorts,
}

impl SystemPackageManager {
    /// All supported managers in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Apt,
        Self::Apk,
        Self::Rpm,
        Self::Emerge,
        Self::Pacman,
        Self::Aur,
        Self::Xbps,
        Self::Flatpak,
        Self::Snap,
        Self::Homebrew,
        Self::Nix,
        Self::AppMan,
        Self::FreeBsdPkg,
        Self::FreeBsdPorts,
    ];

    /// Canonical `provider_id` matching `crates/getter-core/src/setup/*.lua`.
    pub fn provider_id(self) -> &'static str {
        match self {
            Self::Apt => "apt",
            Self::Apk => "apk",
            Self::Rpm => "rpm",
            Self::Emerge => "emerge",
            Self::Pacman => "pacman",
            Self::Aur => "aur",
            Self::Xbps => "xbps",
            Self::Flatpak => "flatpak",
            Self::Snap => "snap",
            Self::Homebrew => "homebrew",
            Self::Nix => "nix",
            Self::AppMan => "appman",
            Self::FreeBsdPkg => "freebsd_pkg",
            Self::FreeBsdPorts => "freebsd_ports",
        }
    }

    /// Parses a `provider_id` string into a `SystemPackageManager`.
    pub fn from_provider_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "apt" | "dpkg" => Some(Self::Apt),
            "apk" => Some(Self::Apk),
            "rpm" | "dnf" | "yum" | "zypper" => Some(Self::Rpm),
            "emerge" | "portage" => Some(Self::Emerge),
            "pacman" => Some(Self::Pacman),
            "aur" => Some(Self::Aur),
            "xbps" => Some(Self::Xbps),
            "flatpak" => Some(Self::Flatpak),
            "snap" => Some(Self::Snap),
            "homebrew" | "brew" => Some(Self::Homebrew),
            "nix" => Some(Self::Nix),
            "appman" | "am" => Some(Self::AppMan),
            "freebsd_pkg" | "pkg" => Some(Self::FreeBsdPkg),
            "freebsd_ports" | "ports" => Some(Self::FreeBsdPorts),
            _ => None,
        }
    }

    /// Platform tags for this package manager.
    pub fn platforms(self) -> &'static [&'static str] {
        match self {
            Self::Homebrew | Self::Nix => &["linux", "macos"],
            Self::FreeBsdPkg | Self::FreeBsdPorts => &["freebsd"],
            _ => &["linux"],
        }
    }

    /// Whether this manager normally installs/upgrades without root privileges.
    pub fn is_rootless_install(self) -> bool {
        matches!(
            self,
            Self::Aur | Self::Flatpak | Self::Homebrew | Self::Nix | Self::AppMan
        )
    }

    /// Builds a structured install `CommandSpec` for `package_name`.
    pub fn plan_install_command(self, package_name: &str) -> CommandSpec {
        match self {
            Self::Apt => CommandSpec::new("apt-get", ["install", "-y", "--", package_name]),
            Self::Apk => CommandSpec::new("apk", ["add", "--", package_name]),
            Self::Rpm => {
                let frontend = rpm::detect_rpm_frontend();
                if frontend == "zypper" {
                    CommandSpec::new(
                        "zypper",
                        ["--non-interactive", "install", "--", package_name],
                    )
                } else {
                    CommandSpec::new(frontend, ["install", "-y", "--", package_name])
                }
            }
            Self::Emerge => CommandSpec::new("emerge", ["--ask=n", "--", package_name]),
            Self::Pacman => CommandSpec::new("pacman", ["-S", "--noconfirm", "--", package_name]),
            Self::Aur => {
                let helper = if which::which("paru").is_ok() {
                    "paru"
                } else {
                    "yay"
                };
                CommandSpec::new(helper, ["-S", "--noconfirm", "--", package_name])
            }
            Self::Xbps => CommandSpec::new("xbps-install", ["-y", "--", package_name]),
            Self::Flatpak => {
                CommandSpec::new("flatpak", ["install", "--user", "-y", "--", package_name])
            }
            Self::Snap => CommandSpec::new("snap", ["install", package_name]),
            Self::Homebrew => homebrew::plan_homebrew_command(package_name, false),
            Self::Nix => CommandSpec::new("nix", ["profile", "install", package_name]),
            Self::AppMan => {
                let (bin, _) = appman::detect_appman_binary();
                CommandSpec::new(bin, ["-i", package_name])
            }
            Self::FreeBsdPkg => CommandSpec::new("pkg", ["install", "-y", "--", package_name]),
            Self::FreeBsdPorts => {
                let port_dir = format!(
                    "{}/{package_name}",
                    freebsd_ports::DEFAULT_FREEBSD_PORTS_DIR
                );
                CommandSpec::new("make", ["-C", &port_dir, "install", "clean"])
            }
        }
    }

    /// Builds a structured upgrade `CommandSpec` for `package_name`.
    pub fn plan_upgrade_command(self, package_name: &str) -> CommandSpec {
        match self {
            Self::Apt => CommandSpec::new(
                "apt-get",
                ["install", "--only-upgrade", "-y", "--", package_name],
            ),
            Self::Apk => CommandSpec::new("apk", ["upgrade", "--", package_name]),
            Self::Rpm => {
                let frontend = rpm::detect_rpm_frontend();
                if frontend == "zypper" {
                    CommandSpec::new(
                        "zypper",
                        ["--non-interactive", "update", "--", package_name],
                    )
                } else {
                    CommandSpec::new(frontend, ["upgrade", "-y", "--", package_name])
                }
            }
            Self::Emerge => CommandSpec::new("emerge", ["--ask=n", "--update", "--", package_name]),
            Self::Pacman => CommandSpec::new("pacman", ["-S", "--noconfirm", "--", package_name]),
            Self::Aur => {
                let helper = if which::which("paru").is_ok() {
                    "paru"
                } else {
                    "yay"
                };
                CommandSpec::new(helper, ["-S", "--noconfirm", "--", package_name])
            }
            Self::Xbps => CommandSpec::new("xbps-install", ["-Su", "-y", "--", package_name]),
            Self::Flatpak => {
                CommandSpec::new("flatpak", ["update", "--user", "-y", "--", package_name])
            }
            Self::Snap => CommandSpec::new("snap", ["refresh", package_name]),
            Self::Homebrew => homebrew::plan_homebrew_command(package_name, true),
            Self::Nix => CommandSpec::new("nix", ["profile", "upgrade", package_name]),
            Self::AppMan => {
                let (bin, _) = appman::detect_appman_binary();
                CommandSpec::new(bin, ["-u", package_name])
            }
            Self::FreeBsdPkg => CommandSpec::new("pkg", ["upgrade", "-y", "--", package_name]),
            Self::FreeBsdPorts => {
                let port_dir = format!(
                    "{}/{package_name}",
                    freebsd_ports::DEFAULT_FREEBSD_PORTS_DIR
                );
                CommandSpec::new("make", ["-C", &port_dir, "reinstall", "clean"])
            }
        }
    }
}

/// Whether a package is installed at system scope or user scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallScope {
    System,
    User,
}

/// Normalized package record parsed directly from a system package database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemPackageRecord {
    pub manager: SystemPackageManager,
    pub name: String,
    pub version: String,
    pub candidate_version: Option<String>,
    pub architecture: Option<String>,
    pub origin: Option<String>,
    pub description: Option<String>,
    pub repository: Option<String>,
    pub installed_size: Option<u64>,
    pub install_scope: InstallScope,
    pub update_available: bool,
    #[serde(default = "default_installed_true")]
    pub installed: bool,
}

fn default_installed_true() -> bool {
    true
}

/// Detection status for a local system package manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerDetection {
    pub manager: SystemPackageManager,
    pub provider_id: &'static str,
    pub platforms: Vec<&'static str>,
    pub available: bool,
    pub db_paths: Vec<String>,
    pub rootless_install: bool,
    pub active_frontend: Option<String>,
}

/// Detects which Linux, Homebrew, AppMan, and FreeBSD package managers have local
/// databases present on the current host (100% rootless).
pub fn detect_managers() -> Vec<ManagerDetection> {
    let mut results = Vec::with_capacity(SystemPackageManager::ALL.len());
    for &manager in SystemPackageManager::ALL {
        let (db_paths, active_frontend) = match manager {
            SystemPackageManager::Apt => {
                let mut paths = Vec::new();
                if Path::new(apt::DEFAULT_DPKG_STATUS_PATH).is_file() {
                    paths.push(apt::DEFAULT_DPKG_STATUS_PATH.to_owned());
                }
                if Path::new(apt::DEFAULT_APT_LISTS_DIR).is_dir() {
                    paths.push(apt::DEFAULT_APT_LISTS_DIR.to_owned());
                }
                (paths, Some("apt-get".to_owned()))
            }
            SystemPackageManager::Apk => {
                let mut paths = Vec::new();
                if Path::new(apk::DEFAULT_APK_INSTALLED_PATH).is_file() {
                    paths.push(apk::DEFAULT_APK_INSTALLED_PATH.to_owned());
                }
                (paths, Some("apk".to_owned()))
            }
            SystemPackageManager::Rpm => {
                let paths = rpm::find_default_rpmdb_path()
                    .into_iter()
                    .map(|p| p.display().to_string())
                    .collect();
                (paths, Some(rpm::detect_rpm_frontend().to_owned()))
            }
            SystemPackageManager::Emerge => {
                let mut paths = Vec::new();
                if Path::new(emerge::DEFAULT_PORTAGE_VDB_DIR).is_dir() {
                    paths.push(emerge::DEFAULT_PORTAGE_VDB_DIR.to_owned());
                }
                (paths, Some("emerge".to_owned()))
            }
            SystemPackageManager::Pacman | SystemPackageManager::Aur => {
                let mut paths = Vec::new();
                if Path::new(pacman::DEFAULT_PACMAN_LOCAL_DIR).is_dir() {
                    paths.push(pacman::DEFAULT_PACMAN_LOCAL_DIR.to_owned());
                }
                let frontend = if manager == SystemPackageManager::Aur {
                    if which::which("paru").is_ok() {
                        Some("paru".to_owned())
                    } else if which::which("yay").is_ok() {
                        Some("yay".to_owned())
                    } else {
                        Some("aur-rpc-v5".to_owned())
                    }
                } else {
                    Some("pacman".to_owned())
                };
                (paths, frontend)
            }
            SystemPackageManager::Xbps => {
                let mut paths = Vec::new();
                if Path::new(xbps::DEFAULT_XBPS_DB_DIR).is_dir() {
                    paths.push(xbps::DEFAULT_XBPS_DB_DIR.to_owned());
                }
                (paths, Some("xbps-install".to_owned()))
            }
            SystemPackageManager::Flatpak => {
                let mut paths = Vec::new();
                if Path::new(flatpak::DEFAULT_SYSTEM_FLATPAK_APP_DIR).is_dir() {
                    paths.push(flatpak::DEFAULT_SYSTEM_FLATPAK_APP_DIR.to_owned());
                }
                if let Some(user_dir) = flatpak::default_user_flatpak_app_dir() {
                    if user_dir.is_dir() {
                        paths.push(user_dir.display().to_string());
                    }
                }
                (paths, Some("flatpak".to_owned()))
            }
            SystemPackageManager::Snap => {
                let mut paths = Vec::new();
                if Path::new(snap::DEFAULT_SNAPD_STATE_PATH).is_file() {
                    paths.push(snap::DEFAULT_SNAPD_STATE_PATH.to_owned());
                }
                if paths.is_empty() {
                    for dir in updates::snap_mount_dirs() {
                        if dir.is_dir() {
                            paths.push(dir.display().to_string());
                        }
                    }
                }
                (paths, Some("snap".to_owned()))
            }
            SystemPackageManager::Homebrew => {
                let found = crate::platform_packages::homebrew::find_homebrew();
                let paths = found.as_ref().map(homebrew::homebrew_db_paths);
                (paths.unwrap_or_default(), Some("brew".to_owned()))
            }
            SystemPackageManager::Nix => {
                let paths = nix::default_nix_manifest_paths()
                    .into_iter()
                    .filter(|(p, _)| p.is_file())
                    .map(|(p, _)| p.display().to_string())
                    .collect();
                (paths, Some("nix".to_owned()))
            }
            SystemPackageManager::AppMan => {
                let paths: Vec<String> = appman::resolve_appman_dirs()
                    .into_iter()
                    .filter(|(p, _)| p.is_dir())
                    .map(|(p, _)| p.display().to_string())
                    .collect();
                let (bin, _) = appman::detect_appman_binary();
                let available_bin = which::which("appman").is_ok() || which::which("am").is_ok();
                let final_paths = if available_bin || !paths.is_empty() {
                    paths
                } else {
                    Vec::new()
                };
                (final_paths, Some(bin.to_owned()))
            }
            SystemPackageManager::FreeBsdPkg => {
                let mut paths = Vec::new();
                if Path::new(freebsd_pkg::DEFAULT_FREEBSD_PKG_DB_PATH).is_file() {
                    paths.push(freebsd_pkg::DEFAULT_FREEBSD_PKG_DB_PATH.to_owned());
                }
                (paths, Some("pkg".to_owned()))
            }
            SystemPackageManager::FreeBsdPorts => {
                let mut paths = Vec::new();
                if Path::new(freebsd_ports::DEFAULT_FREEBSD_PORTS_DIR).is_dir()
                    && Path::new(freebsd_pkg::DEFAULT_FREEBSD_PKG_DB_PATH).is_file()
                {
                    paths.push(freebsd_ports::DEFAULT_FREEBSD_PORTS_DIR.to_owned());
                    paths.push(freebsd_pkg::DEFAULT_FREEBSD_PKG_DB_PATH.to_owned());
                }
                (paths, Some("make".to_owned()))
            }
        };
        let available = !db_paths.is_empty();
        results.push(ManagerDetection {
            manager,
            provider_id: manager.provider_id(),
            platforms: manager.platforms().to_vec(),
            available,
            db_paths,
            rootless_install: manager.is_rootless_install(),
            active_frontend,
        });
    }
    results
}

/// Lists installed packages for a single manager by directly reading its local
/// database (100% rootless).
pub fn list_installed_for_manager(
    manager: SystemPackageManager,
) -> Result<Vec<SystemPackageRecord>, String> {
    list_installed_with_options(manager, true)
}

/// Lists installed packages, optionally resolving updates via the package manager's
/// own native resolver (never naive version comparison).
pub fn list_installed_with_options(
    manager: SystemPackageManager,
    check_updates: bool,
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut packages = read_local_inventory(manager)?;
    if check_updates {
        native::check_updates_native(manager, &mut packages);
    }
    Ok(packages)
}

fn read_local_inventory(manager: SystemPackageManager) -> Result<Vec<SystemPackageRecord>, String> {
    match manager {
        SystemPackageManager::Apt => {
            apt::parse_dpkg_status(Path::new(apt::DEFAULT_DPKG_STATUS_PATH))
        }
        SystemPackageManager::Apk => {
            apk::parse_apk_installed(Path::new(apk::DEFAULT_APK_INSTALLED_PATH))
        }
        SystemPackageManager::Rpm => {
            rpm::list_installed_rpm_packages(rpm::find_default_rpmdb_path().as_deref())
        }
        SystemPackageManager::Emerge => {
            emerge::parse_portage_vdb(Path::new(emerge::DEFAULT_PORTAGE_VDB_DIR))
        }
        SystemPackageManager::Pacman => {
            pacman::parse_pacman_local(Path::new(pacman::DEFAULT_PACMAN_LOCAL_DIR))
        }
        SystemPackageManager::Aur => pacman::list_foreign_aur_packages(
            Path::new(pacman::DEFAULT_PACMAN_LOCAL_DIR),
            Path::new(pacman::DEFAULT_PACMAN_SYNC_DIR),
        ),
        SystemPackageManager::Xbps => {
            let mut pkgs = xbps::read_xbps_packages(Path::new(xbps::DEFAULT_XBPS_DB_DIR))?;
            for pkg in &mut pkgs {
                pkg.candidate_version = None;
                pkg.update_available = false;
            }
            Ok(pkgs)
        }
        SystemPackageManager::Flatpak => {
            let mut all = flatpak::parse_flatpak_app_dir(
                Path::new(flatpak::DEFAULT_SYSTEM_FLATPAK_APP_DIR),
                InstallScope::System,
            )?;
            if let Some(user_dir) = flatpak::default_user_flatpak_app_dir() {
                all.extend(flatpak::parse_flatpak_app_dir(
                    &user_dir,
                    InstallScope::User,
                )?);
            }
            all.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(all)
        }
        SystemPackageManager::Snap => {
            match snap::read_snap_packages(Path::new(snap::DEFAULT_SNAPD_STATE_PATH)) {
                Ok(packages) => Ok(packages),
                Err(err) => {
                    let mounted = updates::read_mounted_snaps(&updates::snap_mount_dirs())?;
                    if mounted.is_empty() {
                        Err(err)
                    } else {
                        Ok(mounted)
                    }
                }
            }
        }
        SystemPackageManager::Homebrew => homebrew::read_homebrew_packages(),
        SystemPackageManager::Nix => nix::read_nix_packages(&nix::default_nix_manifest_paths()),
        SystemPackageManager::AppMan => {
            let empty_catalog = BTreeMap::new();
            let empty_cands = BTreeMap::new();
            let mut all: Vec<SystemPackageRecord> = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            for (dir, scope) in appman::resolve_appman_dirs() {
                if dir.is_dir()
                    && seen.insert(std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone()))
                {
                    if let Ok(recs) =
                        appman::parse_appman_install_dir(&dir, scope, &empty_catalog, &empty_cands)
                    {
                        all.extend(recs);
                    }
                }
            }
            all.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(all)
        }
        SystemPackageManager::FreeBsdPkg => freebsd_pkg::parse_freebsd_local_sqlite(Path::new(
            freebsd_pkg::DEFAULT_FREEBSD_PKG_DB_PATH,
        )),
        SystemPackageManager::FreeBsdPorts => {
            let mut pkgs = freebsd_pkg::parse_freebsd_local_sqlite(Path::new(
                freebsd_pkg::DEFAULT_FREEBSD_PKG_DB_PATH,
            ))?;
            for pkg in &mut pkgs {
                pkg.manager = SystemPackageManager::FreeBsdPorts;
                pkg.candidate_version = None;
                pkg.update_available = false;
            }
            Ok(pkgs)
        }
    }
}

/// Validates a package name before passing it as a CLI argument (rejects empty,
/// whitespace, control chars, or leading `-` flag injection).
pub fn validate_package_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("package name must not be empty".to_owned());
    }
    // The `cask:` marker is removed before the name reaches `brew`, so check what follows it.
    let target = trimmed.strip_prefix("cask:").unwrap_or(trimmed);
    if target.is_empty() {
        return Err("package name must not be empty".to_owned());
    }
    if target.starts_with('-') {
        return Err("package name must not start with '-'".to_owned());
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '|' | '&' | '$' | '`'))
    {
        return Err(format!(
            "package name '{trimmed}' contains invalid characters"
        ));
    }
    Ok(trimmed)
}

/// Plans an operation for a specific installation scope.
pub fn plan_scoped_command(
    manager: SystemPackageManager,
    package: &str,
    upgrade: bool,
    scope: Option<InstallScope>,
) -> CommandSpec {
    match (manager, scope) {
        (SystemPackageManager::AppMan, Some(InstallScope::System)) => {
            CommandSpec::new("am", [if upgrade { "-u" } else { "-i" }, package])
        }
        (SystemPackageManager::AppMan, Some(InstallScope::User)) => {
            CommandSpec::new("appman", [if upgrade { "-u" } else { "-i" }, package])
        }
        (SystemPackageManager::Flatpak, Some(scope)) => CommandSpec::new(
            "flatpak",
            [
                if upgrade { "update" } else { "install" },
                if scope == InstallScope::System {
                    "--system"
                } else {
                    "--user"
                },
                "-y",
                "--",
                package,
            ],
        ),
        _ if upgrade => manager.plan_upgrade_command(package),
        _ => manager.plan_install_command(package),
    }
}

fn infer_upgrade_scope(manager: SystemPackageManager, package: &str) -> Option<InstallScope> {
    if !matches!(
        manager,
        SystemPackageManager::AppMan | SystemPackageManager::Flatpak
    ) {
        return None;
    }
    let records = read_local_inventory(manager).ok()?;
    let scopes: Vec<_> = records
        .iter()
        .filter(|p| p.name == package)
        .map(|p| p.install_scope)
        .collect();
    if scopes.contains(&InstallScope::User) {
        Some(InstallScope::User)
    } else {
        scopes.first().copied()
    }
}

/// Installs or upgrades a package, trying unprivileged execution before escalation.
pub fn change_package(
    manager: SystemPackageManager,
    package_name: &str,
    upgrade: bool,
    scope: Option<InstallScope>,
) -> Result<CommandExecutionResult, String> {
    let pkg = validate_package_name(package_name)?;
    if matches!(
        manager,
        SystemPackageManager::FreeBsdPorts | SystemPackageManager::AppMan
    ) && (pkg.starts_with('/') || pkg.split('/').any(|part| part == ".."))
    {
        return Err(format!("invalid package path '{pkg}'"));
    }
    let scope = scope.or_else(|| {
        if upgrade {
            infer_upgrade_scope(manager, pkg)
        } else {
            None
        }
    });
    let spec = plan_scoped_command(manager, pkg, upgrade, scope);
    // AUR helpers, Homebrew, and user-level AppMan must remain unprivileged.
    let allow_escalation = !matches!(
        manager,
        SystemPackageManager::Aur | SystemPackageManager::Homebrew
    ) && !(manager == SystemPackageManager::AppMan
        && spec.program == "appman");
    run_rootless_then_escalate(&spec, allow_escalation)
}

/// Installs a package, escalating only when permission is denied.
pub fn install_package(
    manager: SystemPackageManager,
    package_name: &str,
) -> Result<CommandExecutionResult, String> {
    change_package(manager, package_name, false, None)
}

/// Upgrades a package, escalating only when permission is denied.
pub fn upgrade_package(
    manager: SystemPackageManager,
    package_name: &str,
) -> Result<CommandExecutionResult, String> {
    change_package(manager, package_name, true, None)
}

fn parse_scope(params: &Value) -> Result<Option<InstallScope>, String> {
    match params.get("scope") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s == "user" => Ok(Some(InstallScope::User)),
        Some(Value::String(s)) if s == "system" => Ok(Some(InstallScope::System)),
        _ => Err("scope must be 'user' or 'system'".to_owned()),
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

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
    .to_string()
}

/// JSON-RPC handler for `syspkg.*` methods:
/// - `syspkg.managers`
/// - `syspkg.installed` (optional `manager` param)
/// - `syspkg.plan_command` (`manager`, `package`, `action`: `install`|`upgrade`)
/// - `syspkg.install` (`manager`, `package`)
/// - `syspkg.upgrade` (`manager`, `package`)
pub fn handle_json_rpc_at(_data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_err(Value::Null, -32700, "invalid JSON");
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "syspkg.managers" => {
            let managers = detect_managers();
            rpc_ok(id, json!({ "managers": managers }))
        }
        "syspkg.installed" => {
            if let Some(mgr_id) = params.get("manager").and_then(Value::as_str) {
                let Some(mgr) = SystemPackageManager::from_provider_id(mgr_id) else {
                    return rpc_err(
                        id,
                        -32602,
                        format!("unknown system package manager '{mgr_id}'"),
                    );
                };
                let check = params
                    .get("check_updates")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                match list_installed_with_options(mgr, check) {
                    Ok(packages) => rpc_ok(id, json!({ "manager": mgr, "packages": packages })),
                    Err(err) => rpc_err(id, -32000, err),
                }
            } else {
                let mut packages = Vec::new();
                let check = params
                    .get("check_updates")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                for det in detect_managers().into_iter().filter(|d| d.available) {
                    if let Ok(list) = list_installed_with_options(det.manager, check) {
                        packages.extend(list);
                    }
                }
                rpc_ok(id, json!({ "packages": packages }))
            }
        }
        "syspkg.plan_command" => {
            let Some(mgr_id) = params.get("manager").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required param 'manager'");
            };
            let Some(mgr) = SystemPackageManager::from_provider_id(mgr_id) else {
                return rpc_err(
                    id,
                    -32602,
                    format!("unknown system package manager '{mgr_id}'"),
                );
            };
            let action = params
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("install");
            if action == "refresh" {
                let (spec, rootless_refresh) = native::plan_refresh_command(mgr);
                return rpc_ok(
                    id,
                    json!({
                        "manager": mgr,
                        "action": "refresh",
                        "command": spec,
                        "rootless_preferred": rootless_refresh,
                        "available_escalators": crate::privilege::detect_available_escalators(),
                    }),
                );
            }
            let Some(pkg) = params.get("package").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required param 'package'");
            };
            let pkg = match validate_package_name(pkg) {
                Ok(p) => p,
                Err(err) => return rpc_err(id, -32602, err),
            };
            let scope = match parse_scope(&params) {
                Ok(scope) => scope,
                Err(err) => return rpc_err(id, -32602, err),
            };
            let spec = match action {
                "install" => plan_scoped_command(mgr, pkg, false, scope),
                "upgrade" => plan_scoped_command(
                    mgr,
                    pkg,
                    true,
                    scope.or_else(|| infer_upgrade_scope(mgr, pkg)),
                ),
                other => {
                    return rpc_err(
                        id,
                        -32602,
                        format!("unknown action '{other}' (expected install|upgrade)"),
                    );
                }
            };
            rpc_ok(
                id,
                json!({
                    "manager": mgr,
                    "action": action,
                    "command": spec,
                    "rootless_preferred": mgr.is_rootless_install(),
                    "available_escalators": crate::privilege::detect_available_escalators(),
                }),
            )
        }
        "syspkg.install" | "syspkg.upgrade" => {
            let Some(mgr_id) = params.get("manager").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required param 'manager'");
            };
            let Some(mgr) = SystemPackageManager::from_provider_id(mgr_id) else {
                return rpc_err(
                    id,
                    -32602,
                    format!("unknown system package manager '{mgr_id}'"),
                );
            };
            let Some(pkg) = params.get("package").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required param 'package'");
            };
            let scope = match parse_scope(&params) {
                Ok(scope) => scope,
                Err(err) => return rpc_err(id, -32602, err),
            };
            match change_package(mgr, pkg, method == "syspkg.upgrade", scope) {
                Ok(res) => rpc_ok(id, json!(res)),
                Err(err) => rpc_err(id, -32000, err),
            }
        }
        "syspkg.refresh" => {
            let Some(mgr_id) = params.get("manager").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required param 'manager'");
            };
            let Some(mgr) = SystemPackageManager::from_provider_id(mgr_id) else {
                return rpc_err(
                    id,
                    -32602,
                    format!("unknown system package manager '{mgr_id}'"),
                );
            };
            match native::refresh_manager(mgr) {
                Ok(res) => rpc_ok(id, json!(res)),
                Err(err) => rpc_err(id, -32000, err),
            }
        }
        "syspkg.search" => {
            let Some(mgr_id) = params.get("manager").and_then(Value::as_str) else {
                return rpc_err(id, -32602, "missing required param 'manager'");
            };
            let Some(mgr) = SystemPackageManager::from_provider_id(mgr_id) else {
                return rpc_err(
                    id,
                    -32602,
                    format!("unknown system package manager '{mgr_id}'"),
                );
            };
            let query = params
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let limit = params
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            match native::search_packages(mgr, query, limit) {
                Ok(packages) => rpc_ok(
                    id,
                    json!({ "manager": mgr, "query": query, "packages": packages }),
                ),
                Err(err) => rpc_err(id, -32000, err),
            }
        }
        _ => rpc_err(id, -32601, format!("method '{method}' not found")),
    }
}
