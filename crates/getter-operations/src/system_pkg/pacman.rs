//! Direct database parser for Arch Linux `pacman` and AUR RPC v5 JSON API.
//!
//! - Installed packages: `/var/lib/pacman/local/*/desc`
//! - Repo sync databases: `/var/lib/pacman/sync/*.db` (tar, `.gz`, `.zst`, `.xz`)
//! - AUR version checks: `https://aur.archlinux.org/rpc/v5/info`

use super::archive::visit_tar_entries;
use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_PACMAN_LOCAL_DIR: &str = "/var/lib/pacman/local";
pub const DEFAULT_PACMAN_SYNC_DIR: &str = "/var/lib/pacman/sync";
pub const DEFAULT_AUR_RPC_V5_URL: &str = "https://aur.archlinux.org/rpc/v5/info";

/// Parses a pacman `desc` file into section `NAME -> Vec<lines>`.
pub fn parse_pacman_desc(content: &str) -> BTreeMap<String, Vec<String>> {
    let mut sections: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_key: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with('%') && line.ends_with('%') && line.len() > 2 {
            let key = line[1..line.len() - 1].to_owned();
            sections.entry(key.clone()).or_default();
            current_key = Some(key);
        } else if line.is_empty() {
            current_key = None;
        } else if let Some(ref key) = current_key {
            if let Some(vals) = sections.get_mut(key) {
                vals.push(line.to_owned());
            }
        }
    }
    sections
}

fn first_val(map: &BTreeMap<String, Vec<String>>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(|v| v.first())
        .cloned()
        .filter(|s| !s.is_empty())
}

/// Parses installed packages from `/var/lib/pacman/local/*/desc`.
pub fn parse_pacman_local(local_dir: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let entries = fs::read_dir(local_dir).map_err(|err| {
        format!(
            "failed to read pacman local dir '{}': {err}",
            local_dir.display()
        )
    })?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let desc_path = entry.path().join("desc");
        if !desc_path.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&desc_path) else {
            continue;
        };
        let sections = parse_pacman_desc(&content);
        let (Some(name), Some(version)) = (
            first_val(&sections, "NAME"),
            first_val(&sections, "VERSION"),
        ) else {
            continue;
        };
        let installed_size = first_val(&sections, "SIZE").and_then(|s| s.parse::<u64>().ok());
        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Pacman,
            name,
            version,
            candidate_version: None,
            architecture: first_val(&sections, "ARCH"),
            origin: first_val(&sections, "BASE"),
            description: first_val(&sections, "DESC"),
            repository: None,
            installed_size,
            install_scope: InstallScope::System,
            installed: true,
            update_available: false,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Parses a single pacman sync `.db` archive (uncompressed tar, gzip, zstd, or xz)
/// and returns `package_name -> (version, repo_name)`.
pub fn parse_pacman_sync_db(
    repo_name: &str,
    bytes: &[u8],
) -> Result<BTreeMap<String, (String, String)>, String> {
    let mut out: BTreeMap<String, (String, String)> = BTreeMap::new();
    visit_tar_entries(bytes, |entry_path, data| {
        if entry_path.ends_with("/desc") || entry_path == "desc" {
            let text = String::from_utf8_lossy(data);
            let sections = parse_pacman_desc(&text);
            if let (Some(name), Some(version)) = (
                first_val(&sections, "NAME"),
                first_val(&sections, "VERSION"),
            ) {
                out.insert(name, (version, repo_name.to_owned()));
            }
        }
    })?;
    Ok(out)
}

/// Scans all `*.db` files in `sync_dir`.
pub fn parse_pacman_sync_dir(sync_dir: &Path) -> BTreeMap<String, (String, String)> {
    let mut all: BTreeMap<String, (String, String)> = BTreeMap::new();
    let Ok(entries) = fs::read_dir(sync_dir) else {
        return all;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(repo) = fname.strip_suffix(".db") else {
            continue;
        };
        if let Ok(bytes) = fs::read(&p) {
            if let Ok(map) = parse_pacman_sync_db(repo, &bytes) {
                for (k, (v, r)) in map {
                    match all.get(&k) {
                        Some((existing, _)) if !is_newer_version(existing, &v) => {}
                        _ => {
                            all.insert(k, (v, r));
                        }
                    }
                }
            }
        }
    }
    all
}

/// Reads installed pacman packages and enriches them with repo sync candidates.
pub fn read_pacman_packages(
    local_dir: &Path,
    sync_dir: &Path,
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut pkgs = parse_pacman_local(local_dir)?;
    let sync = parse_pacman_sync_dir(sync_dir);
    for pkg in &mut pkgs {
        if let Some((cand, repo)) = sync.get(&pkg.name) {
            pkg.repository = Some(repo.clone());
            pkg.update_available = is_newer_version(&pkg.version, cand);
            pkg.candidate_version = Some(cand.clone());
        }
    }
    Ok(pkgs)
}

/// Returns installed pacman packages that are NOT present in any sync `.db`
/// (foreign / AUR packages).
pub fn list_foreign_aur_packages(
    local_dir: &Path,
    sync_dir: &Path,
) -> Result<Vec<SystemPackageRecord>, String> {
    let pkgs = parse_pacman_local(local_dir)?;
    let sync = parse_pacman_sync_dir(sync_dir);
    let mut foreign: Vec<SystemPackageRecord> = pkgs
        .into_iter()
        .filter(|p| !sync.contains_key(&p.name))
        .map(|mut p| {
            p.manager = SystemPackageManager::Aur;
            p.repository = Some("aur".to_owned());
            p
        })
        .collect();
    foreign.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(foreign)
}

#[derive(Debug, Deserialize)]
struct AurRpcResponse {
    #[serde(default)]
    results: Vec<AurPackageInfo>,
}

/// Metadata entry returned by AUR RPC v5 `/rpc/v5/info`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AurPackageInfo {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "PackageBase")]
    pub package_base: Option<String>,
    #[serde(rename = "OutOfDate")]
    pub out_of_date: Option<u64>,
}

/// Parses an AUR RPC v5 JSON response payload.
pub fn parse_aur_rpc_v5_response(
    json_str: &str,
) -> Result<BTreeMap<String, AurPackageInfo>, String> {
    let parsed: AurRpcResponse = serde_json::from_str(json_str)
        .map_err(|err| format!("failed to parse AUR RPC v5 response: {err}"))?;
    let mut map = BTreeMap::new();
    for item in parsed.results {
        map.insert(item.name.clone(), item);
    }
    Ok(map)
}

/// Builds an AUR RPC v5 info query URL for a batch of package names.
pub fn build_aur_rpc_v5_url(base_url: &str, names: &[&str]) -> String {
    let mut url = String::from(base_url);
    for (idx, name) in names.iter().enumerate() {
        url.push(if idx == 0 { '?' } else { '&' });
        url.push_str("arg[]=");
        for byte in name.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'+' | b'@' => {
                    url.push(byte as char);
                }
                _ => {
                    url.push_str(&format!("%{byte:02X}"));
                }
            }
        }
    }
    url
}

/// Queries AUR RPC v5 in batches of 100 packages (100% rootless).
pub fn fetch_aur_rpc_v5_info(
    base_url: &str,
    names: &[String],
) -> Result<BTreeMap<String, AurPackageInfo>, String> {
    let mut all = BTreeMap::new();
    if names.is_empty() {
        return Ok(all);
    }
    let agent = crate::http_agent::getter_http_agent(Some(std::time::Duration::from_secs(15)));
    for chunk in names.chunks(100) {
        let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
        let url = build_aur_rpc_v5_url(base_url, &refs);
        let mut resp = agent
            .get(&url)
            .call()
            .map_err(|err| format!("AUR RPC v5 request failed: {err}"))?;
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|err| format!("failed reading AUR RPC v5 response: {err}"))?;
        let batch = parse_aur_rpc_v5_response(&body)?;
        all.extend(batch);
    }
    Ok(all)
}

/// Enriches foreign pacman packages with AUR RPC v5 candidate versions.
pub fn enrich_aur_packages(
    pkgs: &mut [SystemPackageRecord],
    aur_info: &BTreeMap<String, AurPackageInfo>,
) {
    for pkg in pkgs.iter_mut() {
        if let Some(info) = aur_info.get(&pkg.name) {
            pkg.update_available = is_newer_version(&pkg.version, &info.version);
            pkg.candidate_version = Some(info.version.clone());
            if pkg.description.is_none() {
                pkg.description = info.description.clone();
            }
        }
    }
}
