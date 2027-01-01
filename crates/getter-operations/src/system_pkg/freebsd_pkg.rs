//! Direct SQLite & packagesite parser for FreeBSD `pkg`.
//!
//! - Installed packages: `/var/db/pkg/local.sqlite` (`packages` table) via `rusqlite`
//! - Remote repo candidates: `packagesite.pkg` (tar + zst/xz/gz) or `packagesite.yaml` (JSON-lines)

use super::archive::visit_tar_entries;
use super::version::is_newer_version;
use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub const DEFAULT_FREEBSD_PKG_DB_PATH: &str = "/var/db/pkg/local.sqlite";

/// Reads installed FreeBSD packages directly from `/var/db/pkg/local.sqlite` in read-only mode.
pub fn parse_freebsd_local_sqlite(db_path: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| {
        format!(
            "failed to open FreeBSD local.sqlite '{}': {err}",
            db_path.display()
        )
    })?;

    let mut stmt = conn
        .prepare("SELECT name, origin, version, comment, arch, flatsize FROM packages")
        .map_err(|err| format!("failed to query FreeBSD packages table: {err}"))?;

    let rows = stmt
        .query_map([], |row| {
            let name: String = row.get(0)?;
            let origin: Option<String> = row.get(1)?;
            let version: String = row.get(2)?;
            let comment: Option<String> = row.get(3)?;
            let arch: Option<String> = row.get(4)?;
            let flatsize: Option<i64> = row.get(5)?;
            Ok(SystemPackageRecord {
                manager: SystemPackageManager::FreeBsdPkg,
                name,
                version,
                candidate_version: None,
                architecture: arch,
                origin,
                description: comment,
                repository: None,
                installed_size: flatsize.and_then(|s| u64::try_from(s).ok()),
                install_scope: InstallScope::System,
                installed: true,
                update_available: false,
            })
        })
        .map_err(|err| format!("failed to iterate FreeBSD packages rows: {err}"))?;

    let mut out = Vec::new();
    for rec in rows.flatten() {
        out.push(rec);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Parses FreeBSD `packagesite.yaml` (JSON-lines format) into `name -> highest_version`.
pub fn parse_freebsd_packagesite_yaml(content: &str) -> BTreeMap<String, String> {
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let (Some(name), Some(version)) = (
            val.get("name").and_then(Value::as_str),
            val.get("version").and_then(Value::as_str),
        ) else {
            continue;
        };
        match candidates.get(name) {
            Some(existing) if !is_newer_version(existing, version) => {}
            _ => {
                candidates.insert(name.to_owned(), version.to_owned());
            }
        }
    }
    candidates
}

/// Parses a FreeBSD `packagesite.pkg` / `packagesite.txz` archive containing `packagesite.yaml`.
pub fn parse_freebsd_packagesite_archive(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    visit_tar_entries(bytes, |entry_path, data| {
        if entry_path == "packagesite.yaml" || entry_path.ends_with("/packagesite.yaml") {
            let text = String::from_utf8_lossy(data);
            for (k, v) in parse_freebsd_packagesite_yaml(&text) {
                match candidates.get(&k) {
                    Some(existing) if !is_newer_version(existing, &v) => {}
                    _ => {
                        candidates.insert(k, v);
                    }
                }
            }
        }
    })?;
    Ok(candidates)
}

/// Reads installed FreeBSD `pkg` packages and enriches them with `packagesite` candidates.
pub fn read_freebsd_pkg_with_candidates(
    db_path: &Path,
    candidates: &BTreeMap<String, String>,
) -> Result<Vec<SystemPackageRecord>, String> {
    let mut pkgs = parse_freebsd_local_sqlite(db_path)?;
    for pkg in &mut pkgs {
        if let Some(cand) = candidates.get(&pkg.name) {
            pkg.update_available = is_newer_version(&pkg.version, cand);
            pkg.candidate_version = Some(cand.clone());
        }
    }
    Ok(pkgs)
}
