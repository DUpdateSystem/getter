//! Direct profile `manifest.json` parser for `nix` (cross-platform: Linux & macOS).
//!
//! Checks both Linux and macOS Nix profile paths without root:
//! - `~/.nix-profile/manifest.json`
//! - `/nix/var/nix/profiles/default/manifest.json`
//! - `~/.local/state/nix/profiles/profile/manifest.json`

use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

pub const DEFAULT_SYSTEM_NIX_MANIFEST: &str = "/nix/var/nix/profiles/default/manifest.json";

/// Returns all standard Linux & macOS Nix profile `manifest.json` candidate paths
/// along with their install scope.
pub fn default_nix_manifest_paths() -> Vec<(PathBuf, InstallScope)> {
    let mut paths = Vec::new();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        paths.push((home.join(".nix-profile/manifest.json"), InstallScope::User));
        paths.push((
            home.join(".local/state/nix/profiles/profile/manifest.json"),
            InstallScope::User,
        ));
    }
    paths.push((
        PathBuf::from(DEFAULT_SYSTEM_NIX_MANIFEST),
        InstallScope::System,
    ));
    paths
}

/// Extracts `(name, version)` from a Nix store path like
/// `/nix/store/abc123...-ripgrep-14.1.0`.
pub fn parse_nix_store_path_name_version(store_path: &str) -> Option<(String, String)> {
    let base = store_path.rsplit('/').next()?;
    let after_hash = base.split_once('-').map(|(_, rest)| rest).unwrap_or(base);
    let bytes = after_hash.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'-' && idx + 1 < bytes.len() && bytes[idx + 1].is_ascii_digit() {
            let name = &after_hash[..idx];
            let ver = &after_hash[idx + 1..];
            if !name.is_empty() && !ver.is_empty() {
                return Some((name.to_owned(), ver.to_owned()));
            }
        }
    }
    if !after_hash.is_empty() {
        Some((after_hash.to_owned(), "unknown".to_owned()))
    } else {
        None
    }
}

/// Parses a Nix profile `manifest.json` (v2 array `elements` or v3 map `elements`).
pub fn parse_nix_manifest_json(
    json_str: &str,
    scope: InstallScope,
) -> Result<Vec<SystemPackageRecord>, String> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| format!("failed to parse Nix manifest.json: {err}"))?;
    let mut out = Vec::new();

    let mut handle_element = |key_hint: Option<&str>, elem: &Value| {
        if elem.get("active").and_then(Value::as_bool) == Some(false) {
            return;
        }
        let store_path = elem
            .get("storePaths")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str);
        let attr_path = elem.get("attrPath").and_then(Value::as_str);
        let original_url = elem
            .get("originalUrl")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let (parsed_name, parsed_ver) = store_path
            .and_then(parse_nix_store_path_name_version)
            .unwrap_or_else(|| {
                let fallback = key_hint.or(attr_path).unwrap_or("unknown").to_owned();
                (fallback, "unknown".to_owned())
            });

        let name = key_hint
            .filter(|k| !k.is_empty())
            .map(str::to_owned)
            .unwrap_or(parsed_name);

        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Nix,
            name,
            version: parsed_ver,
            candidate_version: None,
            architecture: None,
            origin: attr_path.map(str::to_owned),
            description: None,
            repository: original_url,
            installed_size: None,
            install_scope: scope,
            installed: true,
            update_available: false,
        });
    };

    match root.get("elements") {
        Some(Value::Object(map)) => {
            for (k, v) in map {
                handle_element(Some(k), v);
            }
        }
        Some(Value::Array(arr)) => {
            for v in arr {
                handle_element(None, v);
            }
        }
        _ => {}
    }

    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Reads Nix packages from one or more profile `manifest.json` paths, deduplicating by name.
pub fn read_nix_packages(
    paths: &[(PathBuf, InstallScope)],
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut by_name: BTreeMap<String, SystemPackageRecord> = BTreeMap::new();
    for (path, scope) in paths {
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        let records = parse_nix_manifest_json(&raw, *scope)?;
        for rec in records {
            by_name.entry(rec.name.clone()).or_insert(rec);
        }
    }
    Ok(by_name.into_values().collect())
}
