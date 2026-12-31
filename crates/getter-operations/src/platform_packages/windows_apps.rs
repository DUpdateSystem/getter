//! Direct Windows installed application version detection.
//!
//! Reads:
//! 1. Windows Registry Uninstall keys (HKLM 64-bit, HKLM WOW6432Node, HKCU) via `winreg`
//!    on Windows, with a pure-Rust normalization/filtering layer testable on all platforms.
//! 2. MSIX / Appx `AppxManifest.xml` package manifests via `roxmltree`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{InstalledPackage, PackageManagerKind, PlatformPackageError};

/// Raw entry read from a Windows Registry `Uninstall` subkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsRegistryAppEntry {
    pub registry_key: String,
    pub hive: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_info_about: Option<String>,
    #[serde(default)]
    pub system_component: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_key_name: Option<String>,
}

/// Filters and deduplicates raw Windows Registry Uninstall entries into normalized
/// [`InstalledPackage`] records.
pub fn normalize_registry_entries(entries: &[WindowsRegistryAppEntry]) -> Vec<InstalledPackage> {
    let mut by_id: BTreeMap<String, InstalledPackage> = BTreeMap::new();

    for entry in entries {
        let name = entry.display_name.trim();
        if name.is_empty() || entry.system_component {
            continue;
        }
        if entry
            .parent_key_name
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
        {
            continue;
        }
        if let Some(rt) = entry.release_type.as_deref() {
            let lower = rt.trim().to_ascii_lowercase();
            if lower.contains("update")
                || lower.contains("hotfix")
                || lower.contains("service pack")
            {
                continue;
            }
        }
        let version = entry
            .display_version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("unknown")
            .to_owned();

        let id = if !entry.registry_key.trim().is_empty() {
            entry.registry_key.trim().to_owned()
        } else {
            name.to_owned()
        };

        let mut metadata = BTreeMap::new();
        metadata.insert("source_kind".to_owned(), "registry".to_owned());
        if !entry.hive.is_empty() {
            metadata.insert("hive".to_owned(), entry.hive.clone());
        }
        if let Some(ref pub_name) = entry.publisher {
            if !pub_name.trim().is_empty() {
                metadata.insert("publisher".to_owned(), pub_name.trim().to_owned());
            }
        }

        let pkg = InstalledPackage {
            provider: PackageManagerKind::WindowsApps,
            id: id.clone(),
            name: name.to_owned(),
            version,
            architecture: None,
            homepage: entry
                .url_info_about
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            install_path: entry
                .install_location
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            metadata,
        };

        let dedup_key = format!("{}::{}", name.to_ascii_lowercase(), id.to_ascii_lowercase());
        match by_id.get(&dedup_key) {
            Some(existing) if existing.version != "unknown" && pkg.version == "unknown" => {}
            _ => {
                by_id.insert(dedup_key, pkg);
            }
        }
    }

    by_id.into_values().collect()
}

/// Parses a single MSIX / Appx `AppxManifest.xml` file using `roxmltree`.
pub fn parse_appx_manifest_xml(
    xml: &str,
    manifest_path: &Path,
) -> Result<InstalledPackage, PlatformPackageError> {
    let doc = roxmltree::Document::parse(xml).map_err(|err| PlatformPackageError::Parse {
        path: manifest_path.to_path_buf(),
        message: format!("invalid AppxManifest.xml: {err}"),
    })?;

    let root = doc.root_element();
    let identity = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Identity")
        .ok_or_else(|| PlatformPackageError::Parse {
            path: manifest_path.to_path_buf(),
            message: "AppxManifest.xml missing <Identity> element".to_owned(),
        })?;

    let id = identity
        .attribute("Name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlatformPackageError::Parse {
            path: manifest_path.to_path_buf(),
            message: "<Identity> missing Name attribute".to_owned(),
        })?
        .to_owned();

    let version = identity
        .attribute("Version")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_owned();

    let architecture = identity
        .attribute("ProcessorArchitecture")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let properties = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Properties");

    let display_name = properties
        .and_then(|p| {
            p.children()
                .find(|n| n.is_element() && n.tag_name().name() == "DisplayName")
                .and_then(|n| n.text())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with("ms-resource:"))
        })
        .map(str::to_owned)
        .unwrap_or_else(|| id.clone());

    let mut metadata = BTreeMap::new();
    metadata.insert("source_kind".to_owned(), "appx".to_owned());
    if let Some(pub_str) = identity
        .attribute("Publisher")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        metadata.insert("publisher".to_owned(), pub_str.to_owned());
    }
    if let Some(pub_display) = properties.and_then(|p| {
        p.children()
            .find(|n| n.is_element() && n.tag_name().name() == "PublisherDisplayName")
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("ms-resource:"))
    }) {
        metadata.insert("publisher_display_name".to_owned(), pub_display.to_owned());
    }

    Ok(InstalledPackage {
        provider: PackageManagerKind::WindowsApps,
        id,
        name: display_name,
        version,
        architecture,
        homepage: None,
        install_path: manifest_path.parent().map(Path::to_path_buf),
        metadata,
    })
}

/// Scans a directory containing MSIX / Appx package folders for `AppxManifest.xml`.
pub fn scan_appx_manifests(root: &Path) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut results = Vec::new();
    let entries = fs::read_dir(root).map_err(|source| PlatformPackageError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    for entry in entries.flatten() {
        let pkg_dir = entry.path();
        if !pkg_dir.is_dir() {
            continue;
        }
        let manifest = pkg_dir.join("AppxManifest.xml");
        if !manifest.is_file() {
            continue;
        }
        if let Ok(xml) = fs::read_to_string(&manifest) {
            if let Ok(pkg) = parse_appx_manifest_xml(&xml, &manifest) {
                results.push(pkg);
            }
        }
    }
    results.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.version.cmp(&b.version)));
    Ok(results)
}

/// Reads Windows Registry Uninstall keys directly via `winreg` on Windows.
#[cfg(target_os = "windows")]
pub fn read_windows_registry_uninstall() -> Vec<WindowsRegistryAppEntry> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    const UNINSTALL_PATHS: &[(&str, winreg::HKEY, &str)] = &[
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            "HKLM_WOW6432",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];

    let mut out = Vec::new();
    for &(hive_label, hive, sub_path) in UNINSTALL_PATHS {
        let root = RegKey::predef(hive);
        let Ok(uninstall) = root.open_subkey_with_flags(sub_path, KEY_READ) else {
            continue;
        };
        for key_name in uninstall.enum_keys().flatten() {
            let Ok(subkey) = uninstall.open_subkey_with_flags(&key_name, KEY_READ) else {
                continue;
            };
            let display_name: String = match subkey.get_value("DisplayName") {
                Ok(v) => v,
                Err(_) => continue,
            };
            let system_component = subkey
                .get_value::<u32, _>("SystemComponent")
                .is_ok_and(|v| v == 1);
            out.push(WindowsRegistryAppEntry {
                registry_key: key_name,
                hive: hive_label.to_owned(),
                display_name,
                display_version: subkey.get_value("DisplayVersion").ok(),
                publisher: subkey.get_value("Publisher").ok(),
                install_location: subkey.get_value("InstallLocation").ok(),
                url_info_about: subkey.get_value("URLInfoAbout").ok(),
                system_component,
                release_type: subkey.get_value("ReleaseType").ok(),
                parent_key_name: subkey.get_value("ParentKeyName").ok(),
            });
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub fn read_windows_registry_uninstall() -> Vec<WindowsRegistryAppEntry> {
    Vec::new()
}

/// Lists installed Windows applications from Registry Uninstall keys and Appx manifests.
///
/// When `root_override` is provided, scans that directory for Appx manifests (and
/// optional `registry_entries.json` fixture file for cross-platform testing).
pub fn list_installed_windows_apps(
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let mut packages = Vec::new();
    if let Some(root) = root_override {
        let reg_fixture = root.join("registry_entries.json");
        if reg_fixture.is_file() {
            let raw =
                fs::read_to_string(&reg_fixture).map_err(|source| PlatformPackageError::Io {
                    path: reg_fixture.clone(),
                    source,
                })?;
            let entries: Vec<WindowsRegistryAppEntry> =
                serde_json::from_str(&raw).map_err(|err| PlatformPackageError::Parse {
                    path: reg_fixture,
                    message: err.to_string(),
                })?;
            packages.extend(normalize_registry_entries(&entries));
        }
        packages.extend(scan_appx_manifests(root)?);
    } else {
        packages.extend(normalize_registry_entries(
            &read_windows_registry_uninstall(),
        ));
        if let Ok(program_files) = std::env::var("ProgramFiles") {
            let win_apps = PathBuf::from(program_files).join("WindowsApps");
            if let Ok(appx) = scan_appx_manifests(&win_apps) {
                packages.extend(appx);
            }
        }
    }
    packages.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.version.cmp(&b.version)));
    Ok(packages)
}
