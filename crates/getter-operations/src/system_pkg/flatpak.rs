//! Direct metadata parser for `flatpak` and Flathub API v2 version checks.
//!
//! Reads `/var/lib/flatpak/app/<app_id>/current/active/metadata` (system) and
//! `~/.local/share/flatpak/app/<app_id>/current/active/metadata` (user, rootless).

use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_SYSTEM_FLATPAK_APP_DIR: &str = "/var/lib/flatpak/app";
pub const DEFAULT_FLATHUB_APPSTREAM_URL: &str = "https://flathub.org/api/v2/appstream";

/// Returns the default user Flatpak app directory (`~/.local/share/flatpak/app`).
pub fn default_user_flatpak_app_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share/flatpak/app"))
}

/// Parses an INI-style Flatpak `metadata` file into `section -> (key -> value)`.
pub fn parse_ini_sections(content: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current_section = String::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            current_section = line[1..line.len() - 1].trim().to_owned();
            sections.entry(current_section.clone()).or_default();
        } else if let Some((k, v)) = line.split_once('=') {
            sections
                .entry(current_section.clone())
                .or_default()
                .insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    sections
}

/// Scans a Flatpak `app/` directory (either system or user) directly without spawning `flatpak`.
pub fn parse_flatpak_app_dir(
    app_dir: &Path,
    scope: InstallScope,
) -> Result<Vec<SystemPackageRecord>, String> {
    let entries = match fs::read_dir(app_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "failed to read flatpak app dir '{}': {err}",
                app_dir.display()
            ));
        }
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let app_root = entry.path();
        if !app_root.is_dir() {
            continue;
        }
        let Some(app_id) = app_root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let active_dir = app_root.join("current").join("active");
        let metadata_path = active_dir.join("metadata");
        let Ok(content) = fs::read_to_string(&metadata_path) else {
            continue;
        };
        let sections = parse_ini_sections(&content);
        let app_sec = sections.get("Application");
        let name = app_sec
            .and_then(|s| s.get("name"))
            .cloned()
            .unwrap_or_else(|| app_id.to_owned());
        let runtime = app_sec.and_then(|s| s.get("runtime")).cloned();
        let arch = runtime
            .as_deref()
            .and_then(|r| r.split('/').nth(1))
            .map(str::to_owned);
        let appstream_version = fs::read(
            active_dir
                .join("files/share/app-info/xmls")
                .join(format!("{name}.xml.gz")),
        )
        .ok()
        .and_then(|bytes| super::archive::decompress_auto(&bytes).ok())
        .and_then(|bytes| {
            let text = String::from_utf8(bytes).ok()?;
            let doc = roxmltree::Document::parse(&text).ok()?;
            doc.descendants()
                .find(|n| n.has_tag_name("release"))
                .and_then(|n| n.attribute("version"))
                .map(str::to_owned)
        });
        let version = app_sec
            .and_then(|s| s.get("version"))
            .cloned()
            .or(appstream_version)
            .or_else(|| {
                fs::read_to_string(active_dir.join("commit"))
                    .ok()
                    .map(|c| c.trim().chars().take(12).collect::<String>())
                    .filter(|c| !c.is_empty())
            })
            .or_else(|| {
                runtime
                    .as_deref()
                    .and_then(|r| r.split('/').nth(2))
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "installed".to_owned());
        let origin = fs::read_to_string(active_dir.join("origin"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Flatpak,
            name,
            version,
            candidate_version: None,
            architecture: arch,
            origin: runtime,
            description: None,
            repository: origin,
            installed_size: None,
            install_scope: scope,
            installed: true,
            update_available: false,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Parses a Flathub `/api/v2/appstream/<app_id>` JSON response and extracts the
/// latest release version string.
pub fn parse_flathub_appstream_latest_version(json_str: &str) -> Result<Option<String>, String> {
    let val: Value = serde_json::from_str(json_str)
        .map_err(|err| format!("failed to parse Flathub appstream JSON: {err}"))?;
    let releases = val.get("releases").and_then(Value::as_array);
    let latest = releases.and_then(|arr| {
        arr.iter()
            .filter_map(|r| r.get("version").and_then(Value::as_str))
            .find(|v| !v.is_empty())
            .map(str::to_owned)
    });
    Ok(latest)
}

/// Enriches a Flatpak record with a Flathub candidate version.
pub fn apply_flathub_candidate(pkg: &mut SystemPackageRecord, latest_version: &str) {
    pkg.update_available = is_newer_version(&pkg.version, latest_version);
    pkg.candidate_version = Some(latest_version.to_owned());
}
