//! Direct Ports INDEX & Makefile parser for FreeBSD Ports.
//!
//! - Parses `/usr/ports/INDEX-*` (official pipe-delimited format)
//! - Parses `/usr/ports/<origin>/Makefile` (`PORTVERSION`, `DISTVERSION`, `PORTREVISION`, `PORTEPOCH`)
//! - Matches against installed port origins from `/var/db/pkg/local.sqlite`!

use super::freebsd_pkg::parse_freebsd_local_sqlite;
use super::version::is_newer_version;
use super::{SystemPackageManager, SystemPackageRecord};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_FREEBSD_PORTS_DIR: &str = "/usr/ports";

/// Entry parsed from a FreeBSD `INDEX-*` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortsIndexEntry {
    pub name: String,
    pub version: String,
    pub origin: String,
    pub comment: String,
}

/// Parses FreeBSD `/usr/ports/INDEX-*` content (pipe-delimited fields:
/// `pkg-name|port-dir|prefix|comment|...`) into `origin -> PortsIndexEntry`.
pub fn parse_freebsd_ports_index(content: &str) -> BTreeMap<String, PortsIndexEntry> {
    let mut out = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split('|');
        let (Some(pkg_full), Some(port_dir), Some(_prefix), Some(comment)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Some((name, version)) = pkg_full.rsplit_once('-') else {
            continue;
        };
        // Convert "/usr/ports/editors/vim" -> "editors/vim"
        let origin = port_dir
            .strip_prefix("/usr/ports/")
            .unwrap_or(port_dir)
            .trim_start_matches('/')
            .to_owned();
        if origin.is_empty() || name.is_empty() || version.is_empty() {
            continue;
        }
        out.insert(
            origin.clone(),
            PortsIndexEntry {
                name: name.to_owned(),
                version: version.to_owned(),
                origin,
                comment: comment.to_owned(),
            },
        );
    }
    out
}

/// Finds the highest-numbered `INDEX-*` file inside `ports_dir` (e.g. `INDEX-15`, `INDEX-14`).
pub fn find_latest_ports_index(ports_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(ports_dir).ok()?;
    let mut best: Option<(u32, PathBuf)> = None;
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(suffix) = fname.strip_prefix("INDEX-") else {
            continue;
        };
        if let Ok(num) = suffix.parse::<u32>() {
            if best.as_ref().is_none_or(|(b, _)| num > *b) {
                best = Some((num, p));
            }
        }
    }
    best.map(|(_, p)| p)
}

/// Parses `PORTVERSION`, `DISTVERSION`, `PORTREVISION`, and `PORTEPOCH` from
/// a FreeBSD port `Makefile` and computes the canonical FreeBSD version string
/// `<ver>[_<portrevision>][,<portepoch>]`.
pub fn parse_freebsd_port_makefile_version(content: &str) -> Option<String> {
    let mut portversion: Option<String> = None;
    let mut distversion: Option<String> = None;
    let mut portrevision: Option<u32> = None;
    let mut portepoch: Option<u32> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim_end_matches(['?', '+', ':']).trim();
        let val = rhs.split('#').next().unwrap_or("").trim();
        if val.is_empty() || val.contains('$') {
            continue;
        }
        match key {
            "PORTVERSION" => portversion = Some(val.to_owned()),
            "DISTVERSION" => distversion = Some(val.to_owned()),
            "PORTREVISION" => portrevision = val.parse::<u32>().ok(),
            "PORTEPOCH" => portepoch = val.parse::<u32>().ok(),
            _ => {}
        }
    }

    let mut base = portversion.or_else(|| distversion.map(|d| d.replace('-', ".")))?;
    if let Some(rev) = portrevision.filter(|&r| r > 0) {
        base.push('_');
        base.push_str(&rev.to_string());
    }
    if let Some(ep) = portepoch.filter(|&e| e > 0) {
        base.push(',');
        base.push_str(&ep.to_string());
    }
    Some(base)
}

/// Reads installed packages from `local.sqlite` and matches their origins against
/// `/usr/ports/INDEX-*` and `/usr/ports/<origin>/Makefile` for candidate versions.
pub fn read_freebsd_ports_packages(
    local_sqlite_path: &Path,
    ports_dir: &Path,
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut pkgs = parse_freebsd_local_sqlite(local_sqlite_path)?;
    let index_map = find_latest_ports_index(ports_dir)
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|raw| parse_freebsd_ports_index(&raw))
        .unwrap_or_default();

    for pkg in &mut pkgs {
        pkg.manager = SystemPackageManager::FreeBsdPorts;
        pkg.repository = Some("freebsd-ports".to_owned());
        let Some(ref origin) = pkg.origin else {
            continue;
        };
        // Prefer direct Makefile version if port directory exists, else INDEX-*
        let makefile_path = ports_dir.join(origin).join("Makefile");
        let candidate = fs::read_to_string(&makefile_path)
            .ok()
            .and_then(|raw| parse_freebsd_port_makefile_version(&raw))
            .or_else(|| index_map.get(origin).map(|e| e.version.clone()));

        if let Some(cand) = candidate {
            pkg.update_available = is_newer_version(&pkg.version, &cand);
            pkg.candidate_version = Some(cand);
        }
    }
    Ok(pkgs)
}
