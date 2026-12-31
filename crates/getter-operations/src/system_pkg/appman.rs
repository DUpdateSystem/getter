//! Direct local directory & portable-linux-apps parser for AppMan / AM
//! (`https://github.com/ivan-hc/AppMan`).
//!
//! - Installed apps: `$APPMAN_DIR`, `~/.config/appman/appman-config`, `~/Applications/*`,
//!   `~/.local/share/AM`, and `/opt` (system-wide `am`) containing `AM-updater` and `.version`.
//! - Portable application catalog: `portable-linux-apps` list files (`x86_64-apps`, `aarch64-apps`).
//! - Supports rootless `appman -i <app>` / `appman -u <app>` (and `am` when system-wide).

use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Metadata parsed from an AppMan / AM `portable-linux-apps` list file
/// (lines formatted as `◆ <app_name> : <description>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManCatalogEntry {
    pub name: String,
    pub description: String,
}

/// Resolves the user's AppMan install directory from `$APPMAN_DIR`,
/// `~/.config/appman/appman-config`, or defaults (`~/Applications`).
pub fn resolve_appman_dirs() -> Vec<(PathBuf, InstallScope)> {
    let mut dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("APPMAN_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if !p.as_os_str().is_empty() {
            dirs.push((p, InstallScope::User));
        }
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let cfg = home.join(".config/appman/appman-config");
        if let Ok(raw) = fs::read_to_string(&cfg) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = if let Some(rest) = trimmed.strip_prefix("~/") {
                    home.join(rest)
                } else if Path::new(trimmed).is_absolute() {
                    PathBuf::from(trimmed)
                } else {
                    home.join(trimmed)
                };
                if !dirs.iter().any(|(d, _)| d == &p) {
                    dirs.push((p, InstallScope::User));
                }
            }
        }
        for rel in ["Applications", ".local/share/AM"] {
            let p = home.join(rel);
            if !dirs.iter().any(|(d, _)| d == &p) {
                dirs.push((p, InstallScope::User));
            }
        }
    }
    dirs.push((PathBuf::from("/opt"), InstallScope::System));
    dirs
}

/// Parses an AppMan / AM `portable-linux-apps` list (`x86_64-apps`, `aarch64-apps`, etc.).
pub fn parse_portable_linux_apps_list(content: &str) -> BTreeMap<String, AppManCatalogEntry> {
    let mut out = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        let rest = line
            .strip_prefix('◆')
            .or_else(|| line.strip_prefix('*'))
            .map(str::trim);
        let Some(rest) = rest else {
            continue;
        };
        let Some((name, desc)) = rest.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let desc = desc.trim();
        if !name.is_empty() {
            out.insert(
                name.to_owned(),
                AppManCatalogEntry {
                    name: name.to_owned(),
                    description: desc.to_owned(),
                },
            );
        }
    }
    out
}

/// Extracts an upstream URL or GitHub repo reference from an `AM-updater` script if present.
pub fn extract_am_updater_source(updater_content: &str) -> Option<String> {
    if let Some(source) = super::updates::parse_appman_source(updater_content) {
        let host = match source.forge.as_str() {
            "gitlab" => "gitlab.com",
            "codeberg" => "codeberg.org",
            _ => "github.com",
        };
        return Some(format!("https://{host}/{}", source.repo));
    }
    for line in updater_content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(idx) = trimmed.find("https://") {
            let tail = &trimmed[idx..];
            let end = tail
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ')')
                .unwrap_or(tail.len());
            let url = &tail[..end];
            if url.len() > "https://".len() {
                return Some(url.to_owned());
            }
        }
    }
    None
}

/// Scans an AppMan / AM installation directory for installed apps (subdirectories
/// containing `AM-updater` or `version`/`.version`).
pub fn parse_appman_install_dir(
    root_dir: &Path,
    scope: InstallScope,
    catalog: &BTreeMap<String, AppManCatalogEntry>,
    candidate_versions: &BTreeMap<String, String>,
) -> Result<Vec<SystemPackageRecord>, String> {
    let entries = match fs::read_dir(root_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "failed to read AppMan dir '{}': {err}",
                root_dir.display()
            ));
        }
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let app_dir = entry.path();
        if !app_dir.is_dir() {
            continue;
        }
        let Some(app_name) = app_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if app_name.starts_with('.') {
            continue;
        }
        let updater_path = app_dir.join("AM-updater");
        let dot_version_path = app_dir.join(".version");
        let version_path = app_dir.join("version");

        // Unrelated /opt applications may also contain generic version files.
        if scope == InstallScope::System {
            if !updater_path.is_file() {
                continue;
            }
        } else if !updater_path.is_file() && !dot_version_path.is_file() && !version_path.is_file()
        {
            continue;
        }
        let version = fs::read_to_string(&version_path)
            .or_else(|_| fs::read_to_string(&dot_version_path))
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.trim().to_owned()))
            .filter(|s| !s.is_empty())
            .map(|s| super::updates::normalize_appman_version(&s))
            .unwrap_or_else(|| "installed".to_owned());
        let origin = fs::read_to_string(&updater_path)
            .ok()
            .and_then(|s| extract_am_updater_source(&s));
        let description = catalog.get(app_name).map(|c| c.description.clone());
        let candidate_version = candidate_versions.get(app_name).cloned();
        let update_available = candidate_version
            .as_deref()
            .is_some_and(|cand| is_newer_version(&version, cand));

        out.push(SystemPackageRecord {
            manager: SystemPackageManager::AppMan,
            name: app_name.to_owned(),
            version,
            candidate_version,
            architecture: None,
            origin,
            description,
            repository: Some("portable-linux-apps".to_owned()),
            installed_size: None,
            install_scope: scope,
            installed: true,
            update_available,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Detects the preferred AppMan / AM CLI binary (`appman` rootless first, then `am`).
pub fn detect_appman_binary() -> (&'static str, bool) {
    if which::which("appman").is_ok() {
        ("appman", true)
    } else if which::which("am").is_ok() {
        ("am", false)
    } else {
        ("appman", true)
    }
}
