//! Direct VDB & repository parser for Gentoo Portage (`emerge`).
//!
//! - Installed packages: `/var/db/pkg/<category>/<pf>/` (`PF`, `SLOT`, `REPOSITORY`, `DESCRIPTION`, `SIZE`)
//! - Repo candidates: `/var/db/repos/<repo>/<category>/<pn>/*.ebuild`

use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_PORTAGE_VDB_DIR: &str = "/var/db/pkg";
pub const DEFAULT_PORTAGE_REPOS_DIR: &str = "/var/db/repos";

/// Splits a Gentoo `PF` (package name + version, e.g. `ripgrep-14.1.0-r1` or
/// `gtk+-3.24.41`) into `(pn, pvr)` per PMS rules.
pub fn split_gentoo_pf(pf: &str) -> Option<(String, String)> {
    let bytes = pf.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'-' && idx + 1 < bytes.len() && bytes[idx + 1].is_ascii_digit() {
            let pn = &pf[..idx];
            let pvr = &pf[idx + 1..];
            if !pn.is_empty() && !pvr.is_empty() {
                return Some((pn.to_owned(), pvr.to_owned()));
            }
        }
    }
    None
}

fn read_trimmed_file(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Parses installed Gentoo packages from Portage VDB (`/var/db/pkg`).
pub fn parse_portage_vdb(vdb_dir: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let cats = fs::read_dir(vdb_dir)
        .map_err(|err| format!("failed to read Portage VDB '{}': {err}", vdb_dir.display()))?;
    let mut out = Vec::new();
    for cat_entry in cats.flatten() {
        let cat_path = cat_entry.path();
        if !cat_path.is_dir() {
            continue;
        }
        let Some(category) = cat_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if category.starts_with('.') {
            continue;
        }
        let Ok(pkg_entries) = fs::read_dir(&cat_path) else {
            continue;
        };
        for pkg_entry in pkg_entries.flatten() {
            let pkg_path = pkg_entry.path();
            if !pkg_path.is_dir() {
                continue;
            }
            let Some(dir_name) = pkg_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let pf = read_trimmed_file(&pkg_path.join("PF")).unwrap_or_else(|| dir_name.to_owned());
            let Some((pn, pvr)) = split_gentoo_pf(&pf) else {
                continue;
            };
            let repository = read_trimmed_file(&pkg_path.join("REPOSITORY"));
            let description = read_trimmed_file(&pkg_path.join("DESCRIPTION"));
            let installed_size =
                read_trimmed_file(&pkg_path.join("SIZE")).and_then(|s| s.parse::<u64>().ok());
            let slot = read_trimmed_file(&pkg_path.join("SLOT"));
            let atom = format!("{category}/{pn}");
            out.push(SystemPackageRecord {
                manager: SystemPackageManager::Emerge,
                name: atom.clone(),
                version: pvr,
                candidate_version: None,
                architecture: None,
                origin: slot.map(|s| format!("{atom}:{s}")),
                description,
                repository,
                installed_size,
                install_scope: InstallScope::System,
                installed: true,
                update_available: false,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Scans Portage repo ebuilds under `repos_dir` (`/var/db/repos/<repo>/<cat>/<pn>/*.ebuild`)
/// and returns `category/pn -> highest_non_live_version`.
pub fn scan_portage_repo_candidates(repos_dir: &Path) -> BTreeMap<String, String> {
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    let Ok(repos) = fs::read_dir(repos_dir) else {
        return candidates;
    };
    for repo_entry in repos.flatten() {
        let repo_path = repo_entry.path();
        if !repo_path.is_dir() {
            continue;
        }
        let Ok(cats) = fs::read_dir(&repo_path) else {
            continue;
        };
        for cat_entry in cats.flatten() {
            let cat_path = cat_entry.path();
            if !cat_path.is_dir() {
                continue;
            }
            let Some(cat) = cat_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !cat.contains('-') {
                continue;
            }
            let Ok(pkgs) = fs::read_dir(&cat_path) else {
                continue;
            };
            for pkg_entry in pkgs.flatten() {
                let pkg_path = pkg_entry.path();
                if !pkg_path.is_dir() {
                    continue;
                }
                let Some(pn) = pkg_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Ok(files) = fs::read_dir(&pkg_path) else {
                    continue;
                };
                let atom = format!("{cat}/{pn}");
                let prefix = format!("{pn}-");
                for f in files.flatten() {
                    let Some(fname) = f.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    let Some(stem) = fname.strip_suffix(".ebuild") else {
                        continue;
                    };
                    let Some(ver) = stem.strip_prefix(&prefix) else {
                        continue;
                    };
                    // Skip live 9999 ebuilds (including 9999-r1, 99999999, *.9999-r*) as automatic upgrade candidates
                    let base_ver = ver.split("-r").next().unwrap_or(ver);
                    if base_ver == "9999" || base_ver.ends_with(".9999") || base_ver == "99999999" {
                        continue;
                    }
                    match candidates.get(&atom) {
                        Some(existing) if !is_newer_version(existing, ver) => {}
                        _ => {
                            candidates.insert(atom.clone(), ver.to_owned());
                        }
                    }
                }
            }
        }
    }
    candidates
}

/// Reads installed Gentoo packages and enriches them with repo ebuild candidates.
pub fn read_emerge_packages(
    vdb_dir: &Path,
    repos_dir: &Path,
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut pkgs = parse_portage_vdb(vdb_dir)?;
    let candidates = scan_portage_repo_candidates(repos_dir);
    for pkg in &mut pkgs {
        if let Some(cand) = candidates.get(&pkg.name) {
            pkg.update_available = is_newer_version(&pkg.version, cand);
            pkg.candidate_version = Some(cand.clone());
        }
    }
    Ok(pkgs)
}
