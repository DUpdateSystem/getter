//! Direct plist database parser for Void Linux `xbps`.
//!
//! Uses the pure-Rust `plist` crate to parse `/var/db/xbps/pkgdb-*.plist` and
//! remote repo `*-repodata` archives (`index.plist`).

use super::archive::visit_tar_entries;
use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use plist::Value as PlistValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_XBPS_DB_DIR: &str = "/var/db/xbps";

/// Splits an XBPS `pkgver` (e.g. `ripgrep-14.1.0_1`) into `(name, version)`.
pub fn split_xbps_pkgver(pkgver: &str) -> Option<(String, String)> {
    let (name, version) = pkgver.rsplit_once('-')?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_owned(), version.to_owned()))
}

fn dict_str(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(PlistValue::as_string)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
}

fn dict_u64(dict: &plist::Dictionary, key: &str) -> Option<u64> {
    dict.get(key).and_then(|v| {
        v.as_unsigned_integer()
            .or_else(|| v.as_signed_integer().and_then(|i| u64::try_from(i).ok()))
    })
}

/// Parses an XBPS `pkgdb-*.plist` file using the `plist` crate.
pub fn parse_xbps_pkgdb_plist(bytes: &[u8]) -> Result<Vec<SystemPackageRecord>, String> {
    let value = PlistValue::from_reader(std::io::Cursor::new(bytes))
        .map_err(|err| format!("failed to parse XBPS plist: {err}"))?;
    let Some(root) = value.as_dictionary() else {
        return Err("XBPS pkgdb plist root is not a dictionary".to_owned());
    };
    let mut out = Vec::new();
    for (pkg_key, entry) in root {
        let Some(dict) = entry.as_dictionary() else {
            continue;
        };
        // Only include installed packages when `state` is present
        if let Some(state) = dict_str(dict, "state") {
            if state != "installed" {
                continue;
            }
        }
        let Some(pkgver) = dict_str(dict, "pkgver") else {
            continue;
        };
        let (name, version) =
            split_xbps_pkgver(&pkgver).unwrap_or_else(|| (pkg_key.clone(), pkgver.clone()));
        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Xbps,
            name,
            version,
            candidate_version: None,
            architecture: dict_str(dict, "architecture"),
            origin: dict_str(dict, "source-revisions"),
            description: dict_str(dict, "short_desc"),
            repository: dict_str(dict, "repository"),
            installed_size: dict_u64(dict, "installed_size"),
            install_scope: InstallScope::System,
            installed: true,
            update_available: false,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Parses an XBPS repo `index.plist` (either raw plist bytes or a tar/zst `*-repodata` archive)
/// into `name -> highest_version`.
pub fn parse_xbps_repodata(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    let mut parse_index = |plist_bytes: &[u8]| {
        if let Ok(value) = PlistValue::from_reader(std::io::Cursor::new(plist_bytes)) {
            if let Some(root) = value.as_dictionary() {
                for (pkg_key, entry) in root {
                    if let Some(dict) = entry.as_dictionary() {
                        if let Some(pkgver) = dict_str(dict, "pkgver") {
                            let (name, version) = split_xbps_pkgver(&pkgver)
                                .unwrap_or_else(|| (pkg_key.clone(), pkgver));
                            match candidates.get(&name) {
                                Some(existing) if !is_newer_version(existing, &version) => {}
                                _ => {
                                    candidates.insert(name, version);
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    if bytes.starts_with(b"<?xml") || bytes.starts_with(b"bplist") || bytes.starts_with(b"<plist") {
        parse_index(bytes);
    } else {
        let _ = visit_tar_entries(bytes, |entry_path, data| {
            if entry_path == "index.plist" || entry_path.ends_with("/index.plist") {
                parse_index(data);
            }
        });
    }
    Ok(candidates)
}

/// Reads all `pkgdb-*.plist` and repo `*-repodata` under `xbps_db_dir` (`/var/db/xbps`).
pub fn read_xbps_packages(xbps_db_dir: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let entries = fs::read_dir(xbps_db_dir).map_err(|err| {
        format!(
            "failed to read XBPS db dir '{}': {err}",
            xbps_db_dir.display()
        )
    })?;
    let mut installed = Vec::new();
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if p.is_file() && fname.starts_with("pkgdb-") && fname.ends_with(".plist") {
            let bytes =
                fs::read(&p).map_err(|err| format!("failed to read '{}': {err}", p.display()))?;
            installed.extend(parse_xbps_pkgdb_plist(&bytes)?);
        } else if p.is_dir() {
            if let Ok(sub) = fs::read_dir(&p) {
                for sub_entry in sub.flatten() {
                    let sp = sub_entry.path();
                    if sp.is_file()
                        && sp
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.ends_with("-repodata"))
                    {
                        if let Ok(bytes) = fs::read(&sp) {
                            if let Ok(map) = parse_xbps_repodata(&bytes) {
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
            }
        }
    }
    for pkg in &mut installed {
        if let Some(cand) = candidates.get(&pkg.name) {
            pkg.update_available = is_newer_version(&pkg.version, cand);
            pkg.candidate_version = Some(cand.clone());
        }
    }
    installed.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(installed)
}
