//! Direct Scoop JSON manifest/install/bucket reader + rootless Scoop operations.
//!
//! 100% pure JSON filesystem reading (zero subprocesses, zero elevation needed):
//! - Installed apps: `<scoop>/apps/<app>/current/manifest.json` & `install.json`
//! - Bucket catalog: `<scoop>/buckets/<bucket>/bucket/<app>.json` (and legacy `<bucket>/<app>.json`)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::privilege_escalation::{run_with_escalation, CommandSpec, EscalatedOutput};

use super::{InstalledPackage, PackageCandidate, PackageManagerKind, PlatformPackageError};

/// Resolves Scoop root directories (`$SCOOP`, `%USERPROFILE%\scoop`, `$SCOOP_GLOBAL`).
pub fn resolve_scoop_roots(root_override: Option<&Path>) -> Vec<PathBuf> {
    if let Some(root) = root_override {
        return vec![root.to_path_buf()];
    }
    let mut roots = Vec::new();
    if let Some(scoop) = std::env::var_os("SCOOP").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(scoop));
    }
    if let Some(home) = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|v| !v.is_empty())
    {
        let candidate = PathBuf::from(home).join("scoop");
        if !roots.contains(&candidate) {
            roots.push(candidate);
        }
    }
    if let Some(global) = std::env::var_os("SCOOP_GLOBAL").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(global);
        if !roots.contains(&candidate) {
            roots.push(candidate);
        }
    }
    roots
}

/// Lists installed Scoop applications by directly parsing `manifest.json` and `install.json`.
pub fn list_installed_scoop(
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let mut by_id: BTreeMap<String, InstalledPackage> = BTreeMap::new();
    for root in resolve_scoop_roots(root_override) {
        let apps_dir = root.join("apps");
        if !apps_dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&apps_dir).map_err(|source| PlatformPackageError::Io {
            path: apps_dir.clone(),
            source,
        })?;
        for entry in entries.flatten() {
            let app_dir = entry.path();
            if !app_dir.is_dir() {
                continue;
            }
            let Some(app_name) = app_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let current_dir = app_dir.join("current");
            let manifest_path = current_dir.join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            let manifest_raw = match fs::read_to_string(&manifest_path) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let manifest: Value = match serde_json::from_str(&manifest_raw) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let version = manifest
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_owned();
            let homepage = manifest
                .get("homepage")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let mut metadata = BTreeMap::new();
            if let Some(desc) = manifest
                .get("description")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                metadata.insert("description".to_owned(), desc.to_owned());
            }

            let mut architecture = None;
            let install_json_path = current_dir.join("install.json");
            if let Ok(install_raw) = fs::read_to_string(&install_json_path) {
                if let Ok(install_val) = serde_json::from_str::<Value>(&install_raw) {
                    if let Some(bucket) = install_val
                        .get("bucket")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        metadata.insert("bucket".to_owned(), bucket.to_owned());
                    }
                    architecture = install_val
                        .get("architecture")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
            }

            by_id.insert(
                app_name.to_owned(),
                InstalledPackage {
                    provider: PackageManagerKind::Scoop,
                    id: app_name.to_owned(),
                    name: app_name.to_owned(),
                    version,
                    architecture,
                    homepage,
                    install_path: Some(current_dir),
                    metadata,
                },
            );
        }
    }
    Ok(by_id.into_values().collect())
}

/// Checks local Scoop buckets for the latest manifest version of `package_id`.
///
/// `package_id` may be `"<app>"` or `"<bucket>/<app>"`.
pub fn check_scoop_candidates(
    package_id: &str,
    root_override: Option<&Path>,
) -> Result<Vec<PackageCandidate>, PlatformPackageError> {
    let trimmed = package_id.trim();
    if trimmed.is_empty() {
        return Err(PlatformPackageError::InvalidArgument(
            "scoop package_id cannot be empty".to_owned(),
        ));
    }
    let (bucket_filter, app_name) = match trimmed.split_once('/') {
        Some((b, a)) => (Some(b.trim()), a.trim()),
        None => (None, trimmed),
    };

    let mut candidates = Vec::new();
    for root in resolve_scoop_roots(root_override) {
        let buckets_dir = root.join("buckets");
        if !buckets_dir.is_dir() {
            continue;
        }
        let Ok(buckets) = fs::read_dir(&buckets_dir) else {
            continue;
        };
        for bucket_entry in buckets.flatten() {
            let bucket_dir = bucket_entry.path();
            if !bucket_dir.is_dir() {
                continue;
            }
            let Some(bucket_name) = bucket_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(filter) = bucket_filter {
                if !bucket_name.eq_ignore_ascii_case(filter) {
                    continue;
                }
            }
            let manifest_file = bucket_dir.join("bucket").join(format!("{app_name}.json"));
            let legacy_file = bucket_dir.join(format!("{app_name}.json"));
            let path = if manifest_file.is_file() {
                manifest_file
            } else if legacy_file.is_file() {
                legacy_file
            } else {
                continue;
            };

            let raw = fs::read_to_string(&path).map_err(|source| PlatformPackageError::Io {
                path: path.clone(),
                source,
            })?;
            let manifest: Value =
                serde_json::from_str(&raw).map_err(|err| PlatformPackageError::Parse {
                    path: path.clone(),
                    message: err.to_string(),
                })?;

            let Some(version) = manifest
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };

            let (download_url, sha256) = extract_scoop_url_and_hash(&manifest);
            let mut metadata = BTreeMap::new();
            metadata.insert("bucket".to_owned(), bucket_name.to_owned());
            candidates.push(PackageCandidate {
                provider: PackageManagerKind::Scoop,
                id: format!("{bucket_name}/{app_name}"),
                name: app_name.to_owned(),
                version: version.to_owned(),
                download_url,
                sha256,
                homepage: manifest
                    .get("homepage")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                description: manifest
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                metadata,
            });
        }
    }
    Ok(candidates)
}

fn first_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Array(arr) => arr
            .iter()
            .find_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(str::to_owned),
        _ => None,
    }
}

fn extract_scoop_url_and_hash(manifest: &Value) -> (Option<String>, Option<String>) {
    if let Some(url) = first_string(manifest.get("url")) {
        let hash = first_string(manifest.get("hash"));
        return (Some(url), hash);
    }
    if let Some(arch) = manifest.get("architecture").and_then(Value::as_object) {
        for key in ["64bit", "arm64", "32bit"] {
            if let Some(section) = arch.get(key) {
                if let Some(url) = first_string(section.get("url")) {
                    return (Some(url), first_string(section.get("hash")));
                }
            }
        }
    }
    (None, None)
}

/// Builds the structured argv command for `scoop install` or `scoop update`.
pub fn build_scoop_command(package_id: &str, upgrade: bool) -> CommandSpec {
    let subcmd = if upgrade { "update" } else { "install" };
    CommandSpec::new("scoop", [subcmd, package_id])
}

/// Runs `scoop install` / `scoop update` (rootless by default).
pub fn run_scoop_operation(
    package_id: &str,
    upgrade: bool,
) -> Result<EscalatedOutput, PlatformPackageError> {
    let spec = build_scoop_command(package_id, upgrade);
    run_with_escalation(&spec).map_err(PlatformPackageError::from)
}
