//! Adapts the shared Homebrew reader in `platform_packages::homebrew` to system package
//! records (macOS and Linuxbrew).
//!
//! Casks are named `cask:<token>` because a formula and a cask may share a name.

use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use crate::platform_packages::homebrew::{
    brew_program, build_homebrew_command, find_homebrew, homebrew_short_name, scan_homebrew_prefix,
    search_homebrew, HomebrewInstallation,
};
use crate::platform_packages::native::{list_outdated_native, NativeOutdatedPackage};
use crate::platform_packages::{InstalledPackage, PackageCandidate, PackageManagerKind};
use crate::privilege::CommandSpec;

/// Package directories of the active Homebrew installation, or the prefix itself when nothing
/// has been installed yet.
pub fn homebrew_db_paths(found: &HomebrewInstallation) -> Vec<String> {
    let mut paths: Vec<String> = ["Cellar", "Caskroom"]
        .iter()
        .map(|dir| found.prefix.join(dir))
        .filter(|path| path.is_dir())
        .map(|path| path.display().to_string())
        .collect();
    if paths.is_empty() {
        paths.push(found.prefix.display().to_string());
    }
    paths
}

/// Reads the packages of the installation that `brew` manages. Other prefixes are left out
/// because this `brew` could not upgrade them.
pub fn read_homebrew_packages() -> Result<Vec<SystemPackageRecord>, String> {
    let Some(found) = find_homebrew() else {
        return Ok(Vec::new());
    };
    Ok(scan_homebrew_prefix(&found.prefix)
        .map_err(|err| err.to_string())?
        .into_iter()
        .map(installed_record)
        .collect())
}

/// Converts an installed formula or cask into a system package record.
pub fn installed_record(pkg: InstalledPackage) -> SystemPackageRecord {
    // The keg directory carries the formula revision (`1.2.3_1`), the receipt does not.
    let version = pkg
        .install_path
        .as_deref()
        .and_then(|path| path.file_name()?.to_str())
        .map_or(pkg.version, str::to_owned);
    SystemPackageRecord {
        manager: SystemPackageManager::Homebrew,
        name: pkg.id,
        version,
        candidate_version: None,
        architecture: pkg.architecture,
        origin: None,
        description: None,
        repository: pkg.metadata.get("tap").cloned(),
        installed_size: None,
        install_scope: InstallScope::User,
        update_available: false,
        installed: true,
    }
}

/// Marks packages that `brew outdated` reports as upgradable.
pub fn apply_outdated(pkgs: &mut [SystemPackageRecord], outdated: &[NativeOutdatedPackage]) {
    for pkg in pkgs {
        let is_cask = pkg.name.starts_with("cask:");
        // `brew outdated` reports tapped formulae as `user/tap/name`; kegs use the short name.
        let update = outdated.iter().find(|o| {
            o.is_cask == is_cask && homebrew_short_name(&o.id) == homebrew_short_name(&pkg.name)
        });
        if let Some(update) = update {
            pkg.candidate_version = Some(update.candidate_version.clone());
            pkg.update_available = true;
        }
    }
}

/// Resolves updates with `brew outdated`.
pub fn check_homebrew_updates(pkgs: &mut [SystemPackageRecord]) {
    if let Ok(outdated) = list_outdated_native(PackageManagerKind::Homebrew) {
        apply_outdated(pkgs, &outdated);
    }
}

/// Searches formulae and casks.
pub fn search_homebrew_packages(query: &str, limit: usize) -> Vec<SystemPackageRecord> {
    search_homebrew(query, limit)
        .into_iter()
        .map(search_record)
        .collect()
}

/// Converts a search result into a system package record.
pub fn search_record(candidate: PackageCandidate) -> SystemPackageRecord {
    let installed_version = candidate.metadata.get("installed_version").cloned();
    let installed = installed_version.is_some();
    let candidate_version = installed_version
        .as_ref()
        .filter(|version| **version != candidate.version)
        .map(|_| candidate.version.clone());
    SystemPackageRecord {
        manager: SystemPackageManager::Homebrew,
        name: candidate.id,
        version: installed_version.unwrap_or(candidate.version),
        candidate_version,
        architecture: None,
        origin: None,
        description: candidate.description,
        repository: candidate.metadata.get("tap").cloned(),
        installed_size: None,
        install_scope: InstallScope::User,
        update_available: false,
        installed,
    }
}

/// Plans `brew install` or `brew upgrade` with the resolved `brew` path.
pub fn plan_homebrew_command(package: &str, upgrade: bool) -> CommandSpec {
    CommandSpec::new(
        brew_program(),
        build_homebrew_command(package, false, upgrade).args,
    )
}
