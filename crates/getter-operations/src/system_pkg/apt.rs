//! Direct database parser for Debian/Ubuntu `dpkg` & `apt`.
//!
//! - Installed packages: `/var/lib/dpkg/status` (Deb822/RFC822 stanzas)
//! - Candidate versions: `/var/lib/apt/lists/*_Packages` (and `.gz`/`.xz`/`.zst`)

use super::archive::decompress_auto;
use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_DPKG_STATUS_PATH: &str = "/var/lib/dpkg/status";
pub const DEFAULT_APT_LISTS_DIR: &str = "/var/lib/apt/lists";

/// Parses Deb822 / RFC822 stanzas separated by blank lines into key-value maps
/// (keys lowercased). Handles folded multi-line continuation lines.
pub fn parse_deb822_stanzas(content: &str) -> Vec<BTreeMap<String, String>> {
    let mut stanzas = Vec::new();
    let mut current: BTreeMap<String, String> = BTreeMap::new();
    let mut last_key: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            if !current.is_empty() {
                stanzas.push(std::mem::take(&mut current));
                last_key = None;
            }
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(ref key) = last_key {
                if let Some(val) = current.get_mut(key) {
                    val.push('\n');
                    val.push_str(line.trim());
                }
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let k = key.trim().to_ascii_lowercase();
            let v = value.trim().to_owned();
            current.insert(k.clone(), v);
            last_key = Some(k);
        }
    }
    if !current.is_empty() {
        stanzas.push(current);
    }
    stanzas
}

/// Parses installed packages from a `dpkg/status` file.
pub fn parse_dpkg_status(path: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read dpkg status '{}': {err}", path.display()))?;
    let mut out = Vec::new();
    for stanza in parse_deb822_stanzas(&content) {
        let status = stanza.get("status").map(String::as_str).unwrap_or("");
        if !status.split_whitespace().any(|w| w == "installed") {
            continue;
        }
        let Some(name) = stanza.get("package").filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(version) = stanza.get("version").filter(|s| !s.is_empty()) else {
            continue;
        };
        let description = stanza
            .get("description")
            .and_then(|d| d.lines().next())
            .map(|s| s.trim().to_owned());
        let installed_size = stanza
            .get("installed-size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|kb| kb.saturating_mul(1024));
        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Apt,
            name: name.clone(),
            version: version.clone(),
            candidate_version: None,
            architecture: stanza.get("architecture").cloned(),
            origin: stanza.get("source").cloned(),
            description,
            repository: stanza.get("section").cloned(),
            installed_size,
            install_scope: InstallScope::System,
            installed: true,
            update_available: false,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Parses candidate package versions from `apt/lists/*_Packages*` files.
/// Returns a map `package_name -> highest_candidate_version`.
pub fn parse_apt_lists_candidates(lists_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    let entries = match fs::read_dir(lists_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(candidates),
        Err(err) => {
            return Err(format!(
                "failed to read apt lists dir '{}': {err}",
                lists_dir.display()
            ));
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_packages = fname.ends_with("_Packages")
            || fname.ends_with("_Packages.gz")
            || fname.ends_with("_Packages.xz")
            || fname.ends_with("_Packages.zst")
            || fname == "Packages";
        if !is_packages {
            continue;
        }
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        let Ok(decompressed) = decompress_auto(&raw) else {
            continue;
        };
        let text = String::from_utf8_lossy(&decompressed);
        for stanza in parse_deb822_stanzas(&text) {
            let (Some(pkg), Some(ver)) = (stanza.get("package"), stanza.get("version")) else {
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
    Ok(candidates)
}

/// Reads installed dpkg packages and enriches them with candidate versions from apt lists.
pub fn read_apt_packages(
    dpkg_status_path: &Path,
    apt_lists_dir: &Path,
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut pkgs = parse_dpkg_status(dpkg_status_path)?;
    let candidates = parse_apt_lists_candidates(apt_lists_dir).unwrap_or_default();
    for pkg in &mut pkgs {
        if let Some(cand) = candidates.get(&pkg.name) {
            pkg.update_available = is_newer_version(&pkg.version, cand);
            pkg.candidate_version = Some(cand.clone());
        }
    }
    Ok(pkgs)
}
