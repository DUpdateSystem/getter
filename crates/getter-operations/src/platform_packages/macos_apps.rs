//! Direct macOS installed `.app` bundle `Info.plist` version detector.
//!
//! Uses the pure-Rust `plist` crate to parse both XML and binary `Info.plist`
//! files under `/Applications` and `~/Applications` (including nested `.app` bundles),
//! 100% rootless and testable on any OS.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::{InstalledPackage, PackageManagerKind, PlatformPackageError};

/// Parses a single macOS `Contents/Info.plist` file into an installed package record.
pub fn parse_info_plist(
    plist_path: &Path,
    app_bundle_path: &Path,
) -> Result<InstalledPackage, PlatformPackageError> {
    let value = plist::Value::from_file(plist_path).map_err(|err| PlatformPackageError::Parse {
        path: plist_path.to_path_buf(),
        message: format!("failed to parse Info.plist: {err}"),
    })?;

    let dict = value
        .as_dictionary()
        .ok_or_else(|| PlatformPackageError::Parse {
            path: plist_path.to_path_buf(),
            message: "Info.plist root is not a dictionary".to_owned(),
        })?;

    let get_str = |key: &str| -> Option<String> {
        dict.get(key)
            .and_then(plist::Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let fallback_name = app_bundle_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_owned();

    let name = get_str("CFBundleDisplayName")
        .or_else(|| get_str("CFBundleName"))
        .unwrap_or_else(|| fallback_name.clone());

    let id = get_str("CFBundleIdentifier").unwrap_or_else(|| fallback_name.clone());

    let short_version = get_str("CFBundleShortVersionString");
    let build_version = get_str("CFBundleVersion");
    let version = short_version
        .clone()
        .or_else(|| build_version.clone())
        .unwrap_or_else(|| "unknown".to_owned());

    let mut metadata = BTreeMap::new();
    if let Some(bv) = build_version {
        metadata.insert("bundle_version".to_owned(), bv);
    }
    if let Some(sv) = short_version {
        metadata.insert("short_version".to_owned(), sv);
    }
    if let Some(min_os) = get_str("LSMinimumSystemVersion") {
        metadata.insert("min_macos_version".to_owned(), min_os);
    }

    Ok(InstalledPackage {
        provider: PackageManagerKind::MacosApps,
        id,
        name,
        version,
        architecture: None,
        homepage: None,
        install_path: Some(app_bundle_path.to_path_buf()),
        metadata,
    })
}

/// Scans an Applications directory for `.app` bundles (including nested folders up to `max_depth`).
pub fn scan_macos_applications_dir(
    dir: &Path,
    max_depth: usize,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut results = Vec::new();
    scan_dir_recursive(dir, 0, max_depth, &mut results);
    results.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.name.cmp(&b.name)));
    Ok(results)
}

fn scan_dir_recursive(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<InstalledPackage>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let is_app_bundle = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
        if is_app_bundle {
            let plist_path = path.join("Contents").join("Info.plist");
            if plist_path.is_file() {
                if let Ok(pkg) = parse_info_plist(&plist_path, &path) {
                    out.push(pkg);
                }
            }
            // Do not recurse inside an .app bundle's Contents/ directory.
            continue;
        }
        scan_dir_recursive(&path, depth + 1, max_depth, out);
    }
}

/// Resolves default macOS Applications directories (`/Applications`, `~/Applications`).
pub fn default_macos_application_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(home).join("Applications"));
    }
    dirs
}

/// Lists installed macOS `.app` bundles from `/Applications` and `~/Applications`
/// (or `root_override` when provided).
pub fn list_installed_macos_apps(
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let dirs = match root_override {
        Some(root) => vec![root.to_path_buf()],
        None => default_macos_application_dirs(),
    };
    let mut by_id: BTreeMap<String, InstalledPackage> = BTreeMap::new();
    for dir in dirs {
        for pkg in scan_macos_applications_dir(&dir, 2)? {
            by_id.insert(pkg.id.clone(), pkg);
        }
    }
    Ok(by_id.into_values().collect())
}
