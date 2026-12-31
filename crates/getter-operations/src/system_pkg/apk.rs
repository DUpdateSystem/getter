//! Direct database parser for Alpine Linux `apk`.
//!
//! - Installed packages: `/lib/apk/db/installed`
//! - Candidate versions: `APKINDEX.tar.gz` archives under `/var/cache/apk`

use super::archive::visit_tar_entries;
use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_APK_INSTALLED_PATH: &str = "/lib/apk/db/installed";
pub const DEFAULT_APK_CACHE_DIR: &str = "/var/cache/apk";

/// Parses APK stanza format (used by both `/lib/apk/db/installed` and `APKINDEX`).
pub fn parse_apk_stanzas(content: &str) -> Vec<BTreeMap<char, String>> {
    let mut stanzas = Vec::new();
    let mut current = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !current.is_empty() {
                stanzas.push(std::mem::take(&mut current));
            }
            continue;
        }
        let mut chars = line.chars();
        if let (Some(key), Some(':')) = (chars.next(), chars.next()) {
            current.insert(key, chars.as_str().to_owned());
        }
    }
    if !current.is_empty() {
        stanzas.push(current);
    }
    stanzas
}

/// Parses `/lib/apk/db/installed`.
pub fn parse_apk_installed(path: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let content = fs::read_to_string(path).map_err(|err| {
        format!(
            "failed to read apk installed db '{}': {err}",
            path.display()
        )
    })?;
    let mut out = Vec::new();
    for stanza in parse_apk_stanzas(&content) {
        let Some(name) = stanza.get(&'P').filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(version) = stanza.get(&'V').filter(|s| !s.is_empty()) else {
            continue;
        };
        let installed_size = stanza.get(&'I').and_then(|s| s.parse::<u64>().ok());
        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Apk,
            name: name.clone(),
            version: version.clone(),
            candidate_version: None,
            architecture: stanza.get(&'A').cloned(),
            origin: stanza.get(&'o').cloned(),
            description: stanza.get(&'T').cloned(),
            repository: None,
            installed_size,
            install_scope: InstallScope::System,
            update_available: false,
            installed: true,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Parses an `APKINDEX.tar.gz` archive and extracts `name -> highest_version`.
pub fn parse_apkindex_archive(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    visit_tar_entries(bytes, |entry_path, data| {
        if entry_path == "APKINDEX" || entry_path.ends_with("/APKINDEX") {
            let text = String::from_utf8_lossy(data);
            for stanza in parse_apk_stanzas(&text) {
                let (Some(pkg), Some(ver)) = (stanza.get(&'P'), stanza.get(&'V')) else {
                    continue;
                };
                match candidates.get(pkg) {
                    Some(existing) if !is_newer_version(existing, ver) => {}
                    _ => {
                        candidates.insert(pkg.clone(), ver.clone());
                    }
                }
            }
        }
    })?;
    Ok(candidates)
}

/// Reads installed APK packages and enriches them with candidate versions from
/// any `APKINDEX*.tar.gz` files found in `cache_dir`.
pub fn read_apk_packages(
    installed_path: &Path,
    cache_dir: &Path,
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut pkgs = parse_apk_installed(installed_path)?;
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(cache_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("APKINDEX") || !name.ends_with(".tar.gz") {
                continue;
            }
            if let Ok(bytes) = fs::read(&p) {
                if let Ok(map) = parse_apkindex_archive(&bytes) {
                    for (k, v) in map {
                        match candidates.get(&k) {
                            Some(existing) if !is_newer_version(existing, &v) => {}
                            _ => {
                                candidates.insert(k, v);
                            }
                        }
                    }
                }
            }
        }
    }
    for pkg in &mut pkgs {
        if let Some(cand) = candidates.get(&pkg.name) {
            pkg.update_available = is_newer_version(&pkg.version, cand);
            pkg.candidate_version = Some(cand.clone());
        }
    }
    Ok(pkgs)
}
