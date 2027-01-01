//! Direct SQLite + pure-Rust RPM header blob parser for Fedora/RHEL/CentOS/Rocky/Alma/openSUSE,
//! with read-only WAL/immutable fallback and rootless `rpm -qa` fallback for NDB/BDB or unreadable DBs.

use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_RPMDB_PATHS: &[&str] = &[
    "/var/lib/rpm/rpmdb.sqlite",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages.db",
    "/usr/lib/sysimage/rpm/Packages.db",
    "/var/lib/rpm/Packages",
    "/usr/lib/sysimage/rpm/Packages",
];

// Standard RPM header tag constants
pub const RPMTAG_NAME: u32 = 1000;
pub const RPMTAG_VERSION: u32 = 1001;
pub const RPMTAG_RELEASE: u32 = 1002;
pub const RPMTAG_EPOCH: u32 = 1003;
pub const RPMTAG_SUMMARY: u32 = 1004;
pub const RPMTAG_SIZE: u32 = 1009;
pub const RPMTAG_ARCH: u32 = 1022;
pub const RPMTAG_SOURCERPM: u32 = 1044;
pub const RPMTAG_LONGSIZE: u32 = 5009;

// Standard RPM header entry types
pub const RPM_INT32_TYPE: u32 = 4;
pub const RPM_INT64_TYPE: u32 = 5;
pub const RPM_STRING_TYPE: u32 = 6;
pub const RPM_STRING_ARRAY_TYPE: u32 = 8;
pub const RPM_I18NSTRING_TYPE: u32 = 9;

/// Parsed fields from a single RPM header blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmHeaderMeta {
    pub name: String,
    pub epoch: Option<u32>,
    pub version: String,
    pub release: String,
    pub arch: Option<String>,
    pub summary: Option<String>,
    pub size: Option<u64>,
    pub source_rpm: Option<String>,
}

impl RpmHeaderMeta {
    /// Formats the canonical EVR string (`[epoch:]version-release`).
    pub fn formatted_version(&self) -> String {
        let base = if self.release.is_empty() {
            self.version.clone()
        } else {
            format!("{}-{}", self.version, self.release)
        };
        match self.epoch {
            Some(ep) if ep > 0 => format!("{ep}:{base}"),
            _ => base,
        }
    }
}

fn read_be_u32(slice: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn read_be_u64(slice: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = slice.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn read_cstr(store: &[u8], offset: usize) -> Option<String> {
    let tail = store.get(offset..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

/// Parses an RPM v4 header blob as stored in `rpmdb.sqlite` `Packages.blob`.
///
/// Accepts both raw header blobs (`[nindex: u32][hsize: u32][index...][store...]`)
/// and blobs prefixed with the 8-byte RPM header magic (`0x8e ad e8 01 00 00 00 00`).
pub fn parse_rpm_header_blob(blob: &[u8]) -> Result<RpmHeaderMeta, String> {
    let body = if blob.len() >= 16
        && blob[0] == 0x8e
        && blob[1] == 0xad
        && blob[2] == 0xe8
        && blob[3] == 0x01
    {
        &blob[8..]
    } else {
        blob
    };
    if body.len() < 8 {
        return Err("RPM header blob too short".to_owned());
    }
    let nindex = read_be_u32(body, 0).ok_or("missing nindex")? as usize;
    let hsize = read_be_u32(body, 4).ok_or("missing hsize")? as usize;
    let index_bytes = nindex.checked_mul(16).ok_or("RPM header nindex overflow")?;
    let store_start = 8usize
        .checked_add(index_bytes)
        .ok_or("RPM header offset overflow")?;
    let store_end = store_start
        .checked_add(hsize)
        .ok_or("RPM header size overflow")?;
    if store_end > body.len() {
        return Err(format!(
            "RPM header truncated: expected {store_end} bytes, got {}",
            body.len()
        ));
    }
    let store = &body[store_start..store_end];

    let mut name = None;
    let mut version = None;
    let mut release = None;
    let mut epoch = None;
    let mut arch = None;
    let mut summary = None;
    let mut size = None;
    let mut source_rpm = None;

    for i in 0..nindex {
        let entry_off = 8 + i * 16;
        let tag = read_be_u32(body, entry_off).ok_or("missing tag")?;
        let ty = read_be_u32(body, entry_off + 4).ok_or("missing type")?;
        let raw_offset = read_be_u32(body, entry_off + 8).ok_or("missing offset")?;
        let _count = read_be_u32(body, entry_off + 12).ok_or("missing count")?;
        // Skip region tags with negative offsets (e.g. RPMTAG_HEADERIMMUTABLE).
        if (raw_offset as i32) < 0 {
            continue;
        }
        let offset = raw_offset as usize;

        match (tag, ty) {
            (RPMTAG_NAME, RPM_STRING_TYPE | RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE) => {
                name = read_cstr(store, offset);
            }
            (RPMTAG_VERSION, RPM_STRING_TYPE | RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE) => {
                version = read_cstr(store, offset);
            }
            (RPMTAG_RELEASE, RPM_STRING_TYPE | RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE) => {
                release = read_cstr(store, offset);
            }
            (RPMTAG_EPOCH, RPM_INT32_TYPE) => epoch = read_be_u32(store, offset),
            (RPMTAG_SUMMARY, RPM_STRING_TYPE | RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE) => {
                summary = read_cstr(store, offset);
            }
            (RPMTAG_SIZE, RPM_INT32_TYPE) if size.is_none() => {
                size = read_be_u32(store, offset).map(u64::from);
            }
            (RPMTAG_LONGSIZE, RPM_INT64_TYPE) => {
                size = read_be_u64(store, offset);
            }
            (RPMTAG_ARCH, RPM_STRING_TYPE | RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE) => {
                arch = read_cstr(store, offset);
            }
            (RPMTAG_SOURCERPM, RPM_STRING_TYPE | RPM_STRING_ARRAY_TYPE | RPM_I18NSTRING_TYPE) => {
                source_rpm = read_cstr(store, offset);
            }
            _ => {}
        }
    }

    let name = name.ok_or("RPM header missing RPMTAG_NAME")?;
    let version = version.ok_or("RPM header missing RPMTAG_VERSION")?;
    let release = release.unwrap_or_default();

    Ok(RpmHeaderMeta {
        name,
        epoch,
        version,
        release,
        arch,
        summary,
        size,
        source_rpm,
    })
}

/// Finds the first existing RPM database path on the host.
pub fn find_default_rpmdb_path() -> Option<PathBuf> {
    DEFAULT_RPMDB_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// Detects the preferred RPM frontend binary (`dnf5`, `dnf`, `zypper`, `yum`).
pub fn detect_rpm_frontend() -> &'static str {
    for bin in ["dnf5", "dnf", "zypper", "yum"] {
        if which::which(bin).is_ok() {
            return bin;
        }
    }
    "dnf"
}

fn encode_sqlite_uri_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 32);
    out.push_str("file:");
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            _ => out.push(ch),
        }
    }
    out.push_str("?mode=ro&immutable=1");
    out
}

fn open_rpmdb_connection(db_path: &Path) -> Result<Connection, String> {
    let direct_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(db_path, direct_flags) {
        if conn.prepare("SELECT 1 FROM Packages LIMIT 1").is_ok() {
            return Ok(conn);
        }
    }
    // Root-owned WAL-mode rpmdb.sqlite directories prevent SQLite from creating
    // a -shm file in normal read-only mode; opening with immutable=1 succeeds rootlessly.
    let uri = encode_sqlite_uri_path(db_path);
    Connection::open_with_flags(&uri, direct_flags | OpenFlags::SQLITE_OPEN_URI)
        .map_err(|err| format!("failed to open rpmdb.sqlite '{}': {err}", db_path.display()))
}

/// Reads installed packages directly from `rpmdb.sqlite` in read-only mode.
pub fn parse_rpmdb_sqlite(db_path: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let (records, _row_count, _parse_errors) = parse_rpmdb_sqlite_with_stats(db_path)?;
    Ok(records)
}

fn parse_rpmdb_sqlite_with_stats(
    db_path: &Path,
) -> Result<(Vec<SystemPackageRecord>, usize, usize), String> {
    let conn = open_rpmdb_connection(db_path)?;
    let mut stmt = conn
        .prepare("SELECT blob FROM Packages")
        .map_err(|err| format!("failed to query rpmdb Packages table: {err}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(|err| format!("failed to iterate rpmdb Packages rows: {err}"))?;

    let mut out = Vec::new();
    let mut row_count = 0usize;
    let mut parse_errors = 0usize;
    for row in rows {
        row_count += 1;
        let Ok(blob) = row else {
            parse_errors += 1;
            continue;
        };
        let Ok(meta) = parse_rpm_header_blob(&blob) else {
            parse_errors += 1;
            continue;
        };
        if meta.name == "gpg-pubkey" {
            continue;
        }
        let ver = meta.formatted_version();
        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Rpm,
            name: meta.name,
            version: ver,
            candidate_version: None,
            architecture: meta.arch,
            origin: meta.source_rpm,
            description: meta.summary,
            repository: None,
            installed_size: meta.size,
            install_scope: InstallScope::System,
            update_available: false,
            installed: true,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((out, row_count, parse_errors))
}

/// Parses rootless `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SIZE}\t%{SOURCERPM}\t%{SUMMARY}\n'` output.
pub fn parse_rpm_qa_output(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[0].trim();
        if name.is_empty() || name == "gpg-pubkey" {
            continue;
        }
        let epoch = parts[1].trim().parse::<u32>().ok().filter(|&e| e > 0);
        let version = parts[2].trim().to_owned();
        let release = parts[3].trim().to_owned();
        let arch = parts
            .get(4)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "(none)")
            .map(str::to_owned);
        let size = parts.get(5).and_then(|s| s.trim().parse::<u64>().ok());
        let origin = parts
            .get(6)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "(none)")
            .map(str::to_owned);
        let description = parts
            .get(7)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "(none)")
            .map(str::to_owned);
        let meta = RpmHeaderMeta {
            name: name.to_owned(),
            epoch,
            version,
            release,
            arch,
            summary: description,
            size,
            source_rpm: origin,
        };
        let ver = meta.formatted_version();
        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Rpm,
            name: meta.name,
            version: ver,
            candidate_version: None,
            architecture: meta.arch,
            origin: meta.source_rpm,
            description: meta.summary,
            repository: None,
            installed_size: meta.size,
            install_scope: InstallScope::System,
            update_available: false,
            installed: true,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn query_rpm_qa() -> Option<Vec<SystemPackageRecord>> {
    let output = Command::new("rpm")
        .env("LC_ALL", "C")
        .args([
            "-qa",
            "--qf",
            "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SIZE}\t%{SOURCERPM}\t%{SUMMARY}\n",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(parse_rpm_qa_output(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Lists installed RPM packages, preferring direct `rpmdb.sqlite` parsing and falling back
/// to rootless `rpm -qa` when the DB is NDB/BDB, unreadable, or has unparsed blobs.
pub fn list_installed_rpm_packages(
    db_path: Option<&Path>,
) -> Result<Vec<SystemPackageRecord>, String> {
    if let Some(path) = db_path {
        if path.extension().and_then(|s| s.to_str()) == Some("sqlite") {
            match parse_rpmdb_sqlite_with_stats(path) {
                Ok((pkgs, row_count, parse_errors)) => {
                    if !pkgs.is_empty() || (row_count == 0 && parse_errors == 0) {
                        // If SQLite DB is completely empty, still check rpm -qa in case
                        // rpm is configured to use a different dbpath (e.g. /usr/lib/sysimage/rpm).
                        if !pkgs.is_empty() {
                            return Ok(pkgs);
                        }
                        if let Some(fallback) = query_rpm_qa() {
                            if !fallback.is_empty() {
                                return Ok(fallback);
                            }
                        }
                        return Ok(pkgs);
                    }
                    if let Some(fallback) = query_rpm_qa() {
                        return Ok(fallback);
                    }
                    return Ok(pkgs);
                }
                Err(err) => {
                    if let Some(fallback) = query_rpm_qa() {
                        return Ok(fallback);
                    }
                    return Err(err);
                }
            }
        }
    }
    if let Some(fallback) = query_rpm_qa() {
        return Ok(fallback);
    }
    Ok(Vec::new())
}
