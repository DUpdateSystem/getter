//! Direct SQLite + pure-Rust RPM header blob parser for Fedora/RHEL/CentOS/Rocky/Alma/openSUSE.
//!
//! Reads `/var/lib/rpm/rpmdb.sqlite` (or `/usr/lib/sysimage/rpm/rpmdb.sqlite`)
//! using `rusqlite` and parses the binary RPM header blobs directly in pure Rust
//! without `librpm-sys` or shelling out to `rpm -qa`.

use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};

pub const DEFAULT_RPMDB_PATHS: &[&str] = &[
    "/var/lib/rpm/rpmdb.sqlite",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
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

// Standard RPM header entry types
pub const RPM_INT32_TYPE: u32 = 4;
pub const RPM_STRING_TYPE: u32 = 6;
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
        match self.epoch {
            Some(ep) if ep > 0 => format!("{ep}:{}-{}", self.version, self.release),
            _ => format!("{}-{}", self.version, self.release),
        }
    }
}

fn read_be_u32(slice: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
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
        let offset = read_be_u32(body, entry_off + 8).ok_or("missing offset")? as usize;
        let _count = read_be_u32(body, entry_off + 12).ok_or("missing count")?;

        match (tag, ty) {
            (RPMTAG_NAME, RPM_STRING_TYPE) => name = read_cstr(store, offset),
            (RPMTAG_VERSION, RPM_STRING_TYPE) => version = read_cstr(store, offset),
            (RPMTAG_RELEASE, RPM_STRING_TYPE) => release = read_cstr(store, offset),
            (RPMTAG_EPOCH, RPM_INT32_TYPE) => epoch = read_be_u32(store, offset),
            (RPMTAG_SUMMARY, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                summary = read_cstr(store, offset);
            }
            (RPMTAG_SIZE, RPM_INT32_TYPE) => size = read_be_u32(store, offset).map(u64::from),
            (RPMTAG_ARCH, RPM_STRING_TYPE) => arch = read_cstr(store, offset),
            (RPMTAG_SOURCERPM, RPM_STRING_TYPE) => source_rpm = read_cstr(store, offset),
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

/// Finds the first existing RPM SQLite database path on the host.
pub fn find_default_rpmdb_path() -> Option<PathBuf> {
    DEFAULT_RPMDB_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// Detects the preferred RPM frontend binary (`dnf5`, `dnf`, `yum`, `zypper`).
pub fn detect_rpm_frontend() -> &'static str {
    for bin in ["dnf5", "dnf", "zypper", "yum"] {
        if which::which(bin).is_ok() {
            return bin;
        }
    }
    "dnf"
}

/// Reads installed packages directly from `rpmdb.sqlite` in read-only mode.
pub fn parse_rpmdb_sqlite(db_path: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| format!("failed to open rpmdb.sqlite '{}': {err}", db_path.display()))?;

    let mut stmt = conn
        .prepare("SELECT blob FROM Packages")
        .map_err(|err| format!("failed to query rpmdb Packages table: {err}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(|err| format!("failed to iterate rpmdb Packages rows: {err}"))?;

    let mut out = Vec::new();
    for row in rows {
        let Ok(blob) = row else {
            continue;
        };
        let Ok(meta) = parse_rpm_header_blob(&blob) else {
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
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}
