//! Direct WinGet SQLite database reader + rootless-first WinGet operations.
//!
//! Reads WinGet's local SQLite databases directly via `rusqlite` (read-only, rootless)
//! under `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState`,
//! with structured `winget` CLI fallback and standard UAC escalation only when install/upgrade
//! encounters permission denied.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use crate::privilege_escalation::{run_with_escalation, CommandSpec, EscalatedOutput};

use super::{InstalledPackage, PackageCandidate, PackageManagerKind, PlatformPackageError};

/// Discovers WinGet SQLite database files under a `LocalState` directory (or custom root).
pub fn discover_winget_sqlite_dbs(base_dir: &Path) -> Vec<PathBuf> {
    let mut dbs = Vec::new();
    if !base_dir.exists() {
        return dbs;
    }
    if base_dir.is_file() {
        dbs.push(base_dir.to_path_buf());
        return dbs;
    }
    collect_sqlite_files(base_dir, 0, 3, &mut dbs);
    dbs.sort();
    dbs
}

fn collect_sqlite_files(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_sqlite_files(&path, depth + 1, max_depth, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("db") || ext.eq_ignore_ascii_case("sqlite"))
        {
            out.push(path);
        }
    }
}

/// Resolves the default Windows WinGet `LocalState` directory.
pub fn default_winget_local_state_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| {
        PathBuf::from(base)
            .join("Packages")
            .join("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe")
            .join("LocalState")
    })
}

/// Reads packages directly from a WinGet SQLite database file (read-only, rootless).
///
/// Supports both:
/// - WinGet's normalized index/installed schema (`manifest` + `ids` + `names` + `versions`)
/// - Flat `packages(id, name, version)` schema used by local state snapshots
pub fn read_winget_sqlite_db(
    db_path: &Path,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| PlatformPackageError::Database {
        path: db_path.to_path_buf(),
        message: err.to_string(),
    })?;

    let mut results = Vec::new();

    // Schema 1: Official WinGet normalized schema (manifest + ids + names + versions)
    if has_tables(&conn, &["manifest", "ids", "names", "versions"]) {
        let mut stmt = conn
            .prepare(
                "SELECT i.id, n.name, v.version                  FROM manifest m                  JOIN ids i ON m.id = i.rowid                  JOIN names n ON m.name = n.rowid                  JOIN versions v ON m.version = v.rowid                  ORDER BY i.id, v.version",
            )
            .map_err(|err| PlatformPackageError::Database {
                path: db_path.to_path_buf(),
                message: err.to_string(),
            })?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|err| PlatformPackageError::Database {
                path: db_path.to_path_buf(),
                message: err.to_string(),
            })?;

        for row in rows.flatten() {
            let mut metadata = BTreeMap::new();
            metadata.insert("db_path".to_owned(), db_path.to_string_lossy().into_owned());
            results.push(InstalledPackage {
                provider: PackageManagerKind::Winget,
                id: row.0,
                name: row.1,
                version: row.2,
                architecture: None,
                homepage: None,
                install_path: None,
                metadata,
            });
        }
        return Ok(results);
    }

    // Schema 2: Simplified local packages table
    if has_tables(&conn, &["packages"]) {
        let mut stmt = conn
            .prepare("SELECT id, name, version FROM packages ORDER BY id, version")
            .map_err(|err| PlatformPackageError::Database {
                path: db_path.to_path_buf(),
                message: err.to_string(),
            })?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|err| PlatformPackageError::Database {
                path: db_path.to_path_buf(),
                message: err.to_string(),
            })?;
        for row in rows.flatten() {
            let mut metadata = BTreeMap::new();
            metadata.insert("db_path".to_owned(), db_path.to_string_lossy().into_owned());
            results.push(InstalledPackage {
                provider: PackageManagerKind::Winget,
                id: row.0,
                name: row.1,
                version: row.2,
                architecture: None,
                homepage: None,
                install_path: None,
                metadata,
            });
        }
    }

    Ok(results)
}

fn has_tables(conn: &Connection, names: &[&str]) -> bool {
    for name in names {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                [name],
                |row| row.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false);
        if !exists {
            return false;
        }
    }
    true
}

/// Lists installed WinGet packages by reading local SQLite databases directly.
pub fn list_installed_winget(
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let base = match root_override {
        Some(p) => p.to_path_buf(),
        None => match default_winget_local_state_dir() {
            Some(p) => p,
            None => return Ok(Vec::new()),
        },
    };
    let dbs = discover_winget_sqlite_dbs(&base);
    let mut dedup: BTreeMap<(String, String), InstalledPackage> = BTreeMap::new();
    for db in dbs {
        // Prefer installed/state DBs over full catalog index.db when listing installed apps.
        let file_name = db
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if root_override.is_none() && file_name == "index.db" {
            continue;
        }
        if let Ok(pkgs) = read_winget_sqlite_db(&db) {
            for pkg in pkgs {
                dedup.insert((pkg.id.clone(), pkg.version.clone()), pkg);
            }
        }
    }
    Ok(dedup.into_values().collect())
}

/// Queries WinGet SQLite index databases for available versions of `package_id`.
pub fn check_winget_candidates(
    package_id: &str,
    root_override: Option<&Path>,
) -> Result<Vec<PackageCandidate>, PlatformPackageError> {
    let target = package_id.trim();
    if target.is_empty() {
        return Err(PlatformPackageError::InvalidArgument(
            "winget package_id cannot be empty".to_owned(),
        ));
    }
    let base = match root_override {
        Some(p) => p.to_path_buf(),
        None => match default_winget_local_state_dir() {
            Some(p) => p,
            None => return Ok(Vec::new()),
        },
    };
    let mut candidates = Vec::new();
    for db in discover_winget_sqlite_dbs(&base) {
        if let Ok(pkgs) = read_winget_sqlite_db(&db) {
            for pkg in pkgs {
                if pkg.id.eq_ignore_ascii_case(target) {
                    candidates.push(PackageCandidate {
                        provider: PackageManagerKind::Winget,
                        id: pkg.id,
                        name: pkg.name,
                        version: pkg.version,
                        download_url: None,
                        sha256: None,
                        homepage: pkg.homepage,
                        description: None,
                        metadata: pkg.metadata,
                    });
                }
            }
        }
    }
    Ok(candidates)
}

/// Builds the structured argv command for `winget install` or `winget upgrade`.
pub fn build_winget_command(package_id: &str, upgrade: bool) -> CommandSpec {
    let subcmd = if upgrade { "upgrade" } else { "install" };
    CommandSpec::new(
        "winget",
        [
            subcmd,
            "--id",
            package_id,
            "--exact",
            "--accept-source-agreements",
            "--accept-package-agreements",
            "--silent",
        ],
    )
}

/// Runs `winget install` / `winget upgrade` rootless-first with UAC fallback.
pub fn run_winget_operation(
    package_id: &str,
    upgrade: bool,
) -> Result<EscalatedOutput, PlatformPackageError> {
    let spec = build_winget_command(package_id, upgrade);
    run_with_escalation(&spec).map_err(PlatformPackageError::from)
}
