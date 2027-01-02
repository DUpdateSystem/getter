//! Portage-style plain-text VDB (`var/db/pkg/<package-id>/CURRENT`).
//!
//! Records actually-installed package metadata in human-readable plain-text
//! files without SQLite. Full multi-level package IDs are kept as directory
//! segments (slashes intact) and raw version strings are stored losslessly
//! without hyphen splitting (**T4/T5**). This store never reads or writes
//! `package.mask` or `world` `# pin-version:` comments (**T7**).

use super::{ConfigLock, TextStateError, TextStateLayout};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const VAR_DB_PKG_DIR: &str = "var/db/pkg";
pub const VDB_RECORD_FILE_NAME: &str = "CURRENT";

const RECORD_HEADER: &str = "# getter installed package record (vdb v1)";
const PREFIX_PACKAGE_ID: &str = "package_id = ";
const PREFIX_REPOSITORY_ID: &str = "repository_id = ";
const PREFIX_VERSION: &str = "version = ";
const PREFIX_INSTALLED_AT: &str = "installed_at = ";
const PREFIX_ARTIFACT: &str = "artifact = ";
const PREFIX_ARTIFACT_FILE: &str = "artifact_file = ";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Artifact metadata recorded alongside an installed VDB entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdbArtifact {
    pub file_name: String,
    pub sha256: Option<String>,
}

impl VdbArtifact {
    pub fn new(file_name: impl Into<String>, sha256: Option<String>) -> Self {
        Self {
            file_name: file_name.into(),
            sha256,
        }
    }
}

/// Installed package record persisted at
/// `{data-dir}/var/db/pkg/<package-id>/CURRENT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdbRecord {
    pub package_id: String,
    pub repository_id: Option<String>,
    pub version: String,
    pub installed_at: String,
    pub artifacts: Vec<VdbArtifact>,
}

impl VdbRecord {
    pub fn new(
        package_id: impl Into<String>,
        repository_id: Option<String>,
        version: impl Into<String>,
        installed_at: impl Into<String>,
        artifacts: Vec<VdbArtifact>,
    ) -> Self {
        Self {
            package_id: package_id.into(),
            repository_id,
            version: version.into(),
            installed_at: installed_at.into(),
            artifacts,
        }
    }

    /// Creates a record stamped with the current UTC time formatted as RFC 3339.
    pub fn with_now(
        package_id: impl Into<String>,
        repository_id: Option<String>,
        version: impl Into<String>,
        artifacts: Vec<VdbArtifact>,
    ) -> Self {
        Self::new(
            package_id,
            repository_id,
            version,
            format_utc_rfc3339(SystemTime::now()),
            artifacts,
        )
    }

    /// Validates all fields and formats this record as canonical plain text.
    pub fn format_text(&self, path: &Path) -> Result<String, TextStateError> {
        validate_vdb_package_id(path, &self.package_id)?;
        if let Some(ref repo) = self.repository_id {
            validate_repository_id(path, repo)?;
        }
        validate_raw_version(path, &self.version)?;
        validate_installed_at(path, &self.installed_at)?;

        let mut out = String::new();
        out.push_str(RECORD_HEADER);
        out.push('\n');
        out.push_str(PREFIX_PACKAGE_ID);
        out.push_str(&self.package_id);
        out.push('\n');
        if let Some(ref repo) = self.repository_id {
            out.push_str(PREFIX_REPOSITORY_ID);
            out.push_str(repo);
            out.push('\n');
        }
        out.push_str(PREFIX_VERSION);
        out.push_str(&self.version);
        out.push('\n');
        out.push_str(PREFIX_INSTALLED_AT);
        out.push_str(&self.installed_at);
        out.push('\n');
        for artifact in &self.artifacts {
            validate_artifact_file_name(path, &artifact.file_name)?;
            match artifact.sha256.as_deref() {
                Some(digest) => {
                    let normalized = validate_sha256(path, digest)?;
                    out.push_str(PREFIX_ARTIFACT);
                    out.push_str(&normalized);
                    out.push(' ');
                    out.push_str(&artifact.file_name);
                    out.push('\n');
                }
                None => {
                    out.push_str(PREFIX_ARTIFACT_FILE);
                    out.push_str(&artifact.file_name);
                    out.push('\n');
                }
            }
        }
        Ok(out)
    }

    /// Parses a plain-text `CURRENT` VDB record losslessly.
    pub fn parse_text(path: &Path, content: &str) -> Result<Self, TextStateError> {
        if content.contains('\0') {
            return Err(TextStateError::parse(path, 0, "record contains NUL byte"));
        }

        let mut package_id: Option<String> = None;
        let mut repository_id: Option<String> = None;
        let mut version: Option<String> = None;
        let mut installed_at: Option<String> = None;
        let mut artifacts: Vec<VdbArtifact> = Vec::new();

        for (line_no, raw_line) in super::split_lines(content) {
            if raw_line.is_empty() || raw_line.starts_with('#') {
                continue;
            }
            if let Some(val) = raw_line.strip_prefix(PREFIX_PACKAGE_ID) {
                if package_id.is_some() {
                    return Err(TextStateError::parse(
                        path,
                        line_no,
                        "duplicate package_id field",
                    ));
                }
                validate_vdb_package_id(path, val).map_err(|_| {
                    TextStateError::parse(path, line_no, format!("invalid package_id '{val}'"))
                })?;
                package_id = Some(val.to_owned());
            } else if let Some(val) = raw_line.strip_prefix(PREFIX_REPOSITORY_ID) {
                if repository_id.is_some() {
                    return Err(TextStateError::parse(
                        path,
                        line_no,
                        "duplicate repository_id field",
                    ));
                }
                validate_repository_id(path, val).map_err(|_| {
                    TextStateError::parse(path, line_no, format!("invalid repository_id '{val}'"))
                })?;
                repository_id = Some(val.to_owned());
            } else if let Some(val) = raw_line.strip_prefix(PREFIX_VERSION) {
                if version.is_some() {
                    return Err(TextStateError::parse(
                        path,
                        line_no,
                        "duplicate version field",
                    ));
                }
                validate_raw_version(path, val)
                    .map_err(|_| TextStateError::parse(path, line_no, "invalid version field"))?;
                version = Some(val.to_owned());
            } else if let Some(val) = raw_line.strip_prefix(PREFIX_INSTALLED_AT) {
                if installed_at.is_some() {
                    return Err(TextStateError::parse(
                        path,
                        line_no,
                        "duplicate installed_at field",
                    ));
                }
                validate_installed_at(path, val).map_err(|_| {
                    TextStateError::parse(path, line_no, format!("invalid installed_at '{val}'"))
                })?;
                installed_at = Some(val.to_owned());
            } else if let Some(val) = raw_line.strip_prefix(PREFIX_ARTIFACT) {
                let Some((digest, file_name)) = val.split_once(' ') else {
                    return Err(TextStateError::parse(
                        path,
                        line_no,
                        "artifact field must be '<sha256> <file_name>'",
                    ));
                };
                let normalized = validate_sha256(path, digest).map_err(|_| {
                    TextStateError::parse(
                        path,
                        line_no,
                        format!("invalid artifact sha256 '{digest}'"),
                    )
                })?;
                validate_artifact_file_name(path, file_name).map_err(|_| {
                    TextStateError::parse(
                        path,
                        line_no,
                        format!("invalid artifact file_name '{file_name}'"),
                    )
                })?;
                artifacts.push(VdbArtifact {
                    file_name: file_name.to_owned(),
                    sha256: Some(normalized),
                });
            } else if let Some(val) = raw_line.strip_prefix(PREFIX_ARTIFACT_FILE) {
                validate_artifact_file_name(path, val).map_err(|_| {
                    TextStateError::parse(path, line_no, format!("invalid artifact_file '{val}'"))
                })?;
                artifacts.push(VdbArtifact {
                    file_name: val.to_owned(),
                    sha256: None,
                });
            } else {
                return Err(TextStateError::parse(
                    path,
                    line_no,
                    format!("unrecognized VDB record line '{raw_line}'"),
                ));
            }
        }

        let package_id = package_id
            .ok_or_else(|| TextStateError::parse(path, 0, "missing required package_id field"))?;
        let version = version
            .ok_or_else(|| TextStateError::parse(path, 0, "missing required version field"))?;
        let installed_at = installed_at
            .ok_or_else(|| TextStateError::parse(path, 0, "missing required installed_at field"))?;

        Ok(Self {
            package_id,
            repository_id,
            version,
            installed_at,
            artifacts,
        })
    }
}

/// Formats a `SystemTime` as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_rfc3339(time: SystemTime) -> String {
    let total_secs = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's Gregorian civil-from-days conversion (epoch = 1970-01-01).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Validates a multi-level package ID for safe relative VDB path storage.
///
/// Preserves slashes intact (**T4**) while rejecting empty IDs, leading or
/// trailing slashes, duplicate slashes, backslashes, NUL/control characters,
/// and `.\/` or `..` traversal segments.
pub fn validate_vdb_package_id<'a>(
    context_path: &Path,
    package_id: &'a str,
) -> Result<Vec<&'a str>, TextStateError> {
    if package_id.is_empty() {
        return Err(TextStateError::validation(
            context_path,
            0,
            "VDB package_id must not be empty",
        ));
    }
    if package_id.starts_with('/') || package_id.ends_with('/') {
        return Err(TextStateError::validation(
            context_path,
            0,
            format!("VDB package_id must not start or end with '/': '{package_id}'"),
        ));
    }
    if package_id.contains('\0') || package_id.contains('\\') {
        return Err(TextStateError::validation(
            context_path,
            0,
            "VDB package_id contains forbidden NUL or backslash character",
        ));
    }
    if package_id.chars().any(char::is_control) {
        return Err(TextStateError::validation(
            context_path,
            0,
            "VDB package_id contains control character",
        ));
    }
    let mut segments = Vec::new();
    for segment in package_id.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(TextStateError::validation(
                context_path,
                0,
                format!("VDB package_id contains invalid path segment '{segment}'"),
            ));
        }
        segments.push(segment);
    }
    Ok(segments)
}

fn validate_repository_id(path: &Path, repository_id: &str) -> Result<(), TextStateError> {
    if repository_id.is_empty() {
        return Err(TextStateError::validation(
            path,
            0,
            "VDB repository_id must not be empty",
        ));
    }
    if repository_id.contains('\0') || repository_id.chars().any(char::is_control) {
        return Err(TextStateError::validation(
            path,
            0,
            "VDB repository_id contains forbidden NUL or control character",
        ));
    }
    Ok(())
}

fn validate_raw_version(path: &Path, version: &str) -> Result<(), TextStateError> {
    if version.is_empty() {
        return Err(TextStateError::validation(
            path,
            0,
            "VDB version must not be empty",
        ));
    }
    if version.contains('\0') || version.contains('\n') || version.contains('\r') {
        return Err(TextStateError::validation(
            path,
            0,
            "VDB version contains forbidden NUL or newline character",
        ));
    }
    Ok(())
}

fn validate_installed_at(path: &Path, installed_at: &str) -> Result<(), TextStateError> {
    if installed_at.is_empty() {
        return Err(TextStateError::validation(
            path,
            0,
            "VDB installed_at must not be empty",
        ));
    }
    if installed_at.contains('\0') || installed_at.chars().any(char::is_control) {
        return Err(TextStateError::validation(
            path,
            0,
            "VDB installed_at contains forbidden NUL or control character",
        ));
    }
    Ok(())
}

fn validate_artifact_file_name(path: &Path, file_name: &str) -> Result<(), TextStateError> {
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains('\0')
        || file_name.chars().any(char::is_control)
    {
        return Err(TextStateError::validation(
            path,
            0,
            format!("invalid VDB artifact file_name '{file_name}'"),
        ));
    }
    Ok(())
}

fn validate_sha256(path: &Path, digest: &str) -> Result<String, TextStateError> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TextStateError::validation(
            path,
            0,
            format!("invalid VDB artifact sha256 '{digest}'"),
        ));
    }
    Ok(digest.to_ascii_lowercase())
}

/// Computes the canonical `var/db/pkg/<package-id>/CURRENT` path after
/// validating `package_id`.
pub fn vdb_record_path(
    layout: &TextStateLayout,
    package_id: &str,
) -> Result<PathBuf, TextStateError> {
    let segments = validate_vdb_package_id(&layout.var_db_pkg, package_id)?;
    let mut path = layout.var_db_pkg.clone();
    for seg in segments {
        path.push(seg);
    }
    path.push(VDB_RECORD_FILE_NAME);
    Ok(path)
}

/// Checks every existing directory component strictly below `root` to ensure
/// none is a symlink or non-directory.
fn check_existing_dir_chain(root: &Path, segments: &[&str]) -> Result<PathBuf, TextStateError> {
    let mut current = root.to_path_buf();
    for seg in segments {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(TextStateError::validation(
                        &current,
                        0,
                        "symlink is not allowed in VDB path",
                    ));
                }
                if !meta.is_dir() {
                    return Err(TextStateError::validation(
                        &current,
                        0,
                        "expected a directory in VDB path",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(TextStateError::Read {
                    path: current,
                    source,
                });
            }
        }
    }
    Ok(current)
}

/// Ensures every directory component strictly below `root` exists as a real
/// directory (creating missing directories without following symlinks).
fn ensure_dir_chain_no_symlinks(root: &Path, segments: &[&str]) -> Result<PathBuf, TextStateError> {
    if !root.exists() {
        getter_core::private_dirs::create_dir_all(root).map_err(|source| {
            TextStateError::Write {
                path: root.to_path_buf(),
                source,
            }
        })?;
    }
    let mut current = root.to_path_buf();
    for seg in segments {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(TextStateError::validation(
                        &current,
                        0,
                        "symlink is not allowed in VDB path",
                    ));
                }
                if !meta.is_dir() {
                    return Err(TextStateError::validation(
                        &current,
                        0,
                        "expected a directory in VDB path",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match getter_core::private_dirs::create_dir(&current) {
                    Ok(()) => {}
                    // Another writer raced us before acquiring ConfigLock; re-verify
                    // that the winning entry is a real directory and not a symlink.
                    Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&current).map_err(|source| {
                            TextStateError::Write {
                                path: current.clone(),
                                source,
                            }
                        })?;
                        if meta.file_type().is_symlink() {
                            return Err(TextStateError::validation(
                                &current,
                                0,
                                "symlink is not allowed in VDB path",
                            ));
                        }
                        if !meta.is_dir() {
                            return Err(TextStateError::validation(
                                &current,
                                0,
                                "expected a directory in VDB path",
                            ));
                        }
                    }
                    Err(source) => {
                        return Err(TextStateError::Write {
                            path: current.clone(),
                            source,
                        });
                    }
                }
            }
            Err(source) => {
                return Err(TextStateError::Write {
                    path: current,
                    source,
                });
            }
        }
    }
    Ok(current)
}

fn ensure_target_not_symlink_or_dir(target: &Path) -> Result<bool, TextStateError> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(TextStateError::validation(
                    target,
                    0,
                    "symlink is not allowed at VDB record path",
                ));
            }
            if !meta.is_file() {
                return Err(TextStateError::validation(
                    target,
                    0,
                    "expected a regular file at VDB record path",
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(TextStateError::Read {
            path: target.to_path_buf(),
            source,
        }),
    }
}

fn ensure_lock_path_safe(layout: &TextStateLayout) -> Result<(), TextStateError> {
    ensure_dir_chain_no_symlinks(&layout.root, &["var", "lib", "portage"])?;
    match fs::symlink_metadata(&layout.config_lock) {
        Ok(meta) if meta.file_type().is_symlink() => Err(TextStateError::validation(
            &layout.config_lock,
            0,
            "symlink is not allowed at config lock path",
        )),
        Ok(meta) if !meta.is_file() => Err(TextStateError::validation(
            &layout.config_lock,
            0,
            "expected a regular file at config lock path",
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(TextStateError::Lock {
            path: layout.config_lock.clone(),
            source,
        }),
    }
}

fn atomic_write_new_temp(target: &Path, contents: &str) -> Result<(), TextStateError> {
    let parent = target.parent().ok_or_else(|| {
        TextStateError::validation(target, 0, "VDB record path has no parent directory")
    })?;
    let mut attempt = 0u32;
    let (tmp_path, mut file): (PathBuf, File) = loop {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.{}.{}.tmp",
            VDB_RECORD_FILE_NAME,
            std::process::id(),
            seq
        );
        let candidate = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 16 => {
                attempt += 1;
            }
            Err(source) => {
                return Err(TextStateError::Write {
                    path: candidate,
                    source,
                });
            }
        }
    };

    let write_result = (|| -> io::Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(TextStateError::Write {
            path: target.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Inserts or replaces an installed VDB record atomically under `ConfigLock`.
///
/// Rejects path traversal and symlinks along any path component below
/// `data_dir`. Writes via a same-directory temp file, `sync_all`, and atomic
/// `rename`, never touching `package.mask` or `world` `# pin-version:`.
pub fn upsert_vdb_entry(data_dir: &Path, record: &VdbRecord) -> Result<PathBuf, TextStateError> {
    let layout = TextStateLayout::new(data_dir);
    let segments = validate_vdb_package_id(&layout.var_db_pkg, &record.package_id)?;
    let mut target = layout.var_db_pkg.clone();
    for seg in &segments {
        target.push(seg);
    }
    target.push(VDB_RECORD_FILE_NAME);
    let contents = record.format_text(&target)?;

    ensure_lock_path_safe(&layout)?;
    let _lock = ConfigLock::acquire(&layout.config_lock)?;

    let mut dir_segments = Vec::with_capacity(3 + segments.len());
    dir_segments.extend_from_slice(&["var", "db", "pkg"]);
    dir_segments.extend(segments);
    let pkg_dir = ensure_dir_chain_no_symlinks(&layout.root, &dir_segments)?;
    let target = pkg_dir.join(VDB_RECORD_FILE_NAME);
    ensure_target_not_symlink_or_dir(&target)?;
    atomic_write_new_temp(&target, &contents)?;
    Ok(target)
}

/// Loads a single installed VDB record if present, validating path safety and
/// verifying that the stored `package_id` matches the requested path.
pub fn load_vdb_entry(
    data_dir: &Path,
    package_id: &str,
) -> Result<Option<VdbRecord>, TextStateError> {
    let layout = TextStateLayout::new(data_dir);
    let segments = validate_vdb_package_id(&layout.var_db_pkg, package_id)?;
    let mut dir_segments = Vec::with_capacity(3 + segments.len());
    dir_segments.extend_from_slice(&["var", "db", "pkg"]);
    dir_segments.extend(segments);
    let pkg_dir = check_existing_dir_chain(&layout.root, &dir_segments)?;
    let target = pkg_dir.join(VDB_RECORD_FILE_NAME);
    if !ensure_target_not_symlink_or_dir(&target)? {
        return Ok(None);
    }
    let content = fs::read_to_string(&target).map_err(|source| TextStateError::Read {
        path: target.clone(),
        source,
    })?;
    let record = VdbRecord::parse_text(&target, &content)?;
    if record.package_id != package_id {
        return Err(TextStateError::validation(
            &target,
            0,
            format!(
                "VDB record package_id '{}' does not match path '{package_id}'",
                record.package_id
            ),
        ));
    }
    Ok(Some(record))
}

/// Lists all installed VDB records under `var/db/pkg`, sorted lexically by
/// `package_id`. Rejects any symlink encountered beneath `var/db/pkg`.
pub fn list_vdb_entries(data_dir: &Path) -> Result<Vec<VdbRecord>, TextStateError> {
    let layout = TextStateLayout::new(data_dir);
    let vdb_root = check_existing_dir_chain(&layout.root, &["var", "db", "pkg"])?;
    match fs::symlink_metadata(&vdb_root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(TextStateError::validation(
                &vdb_root,
                0,
                "expected a directory at var/db/pkg",
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(TextStateError::Read {
                path: vdb_root,
                source,
            });
        }
    }

    let mut records = Vec::new();
    let mut rel_segments = Vec::new();
    collect_vdb_entries(&vdb_root, &mut rel_segments, &mut records)?;
    records.sort_by(|a, b| a.package_id.cmp(&b.package_id));
    Ok(records)
}

fn collect_vdb_entries(
    dir: &Path,
    rel_segments: &mut Vec<String>,
    out: &mut Vec<VdbRecord>,
) -> Result<(), TextStateError> {
    let read_dir = fs::read_dir(dir).map_err(|source| TextStateError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| TextStateError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            TextStateError::validation(entry.path(), 0, "non-UTF-8 entry in VDB directory")
        })?;
        entries.push((name_str.to_owned(), entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        let meta = fs::symlink_metadata(&path).map_err(|source| TextStateError::Read {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(TextStateError::validation(
                &path,
                0,
                "symlink is not allowed inside var/db/pkg",
            ));
        }
        if meta.is_dir() {
            rel_segments.push(name);
            collect_vdb_entries(&path, rel_segments, out)?;
            rel_segments.pop();
        } else if meta.is_file() && name == VDB_RECORD_FILE_NAME {
            if rel_segments.is_empty() {
                return Err(TextStateError::validation(
                    &path,
                    0,
                    "unexpected CURRENT file directly under var/db/pkg",
                ));
            }
            let expected_id = rel_segments.join("/");
            let content = fs::read_to_string(&path).map_err(|source| TextStateError::Read {
                path: path.clone(),
                source,
            })?;
            let record = VdbRecord::parse_text(&path, &content)?;
            if record.package_id != expected_id {
                return Err(TextStateError::validation(
                    &path,
                    0,
                    format!(
                        "VDB record package_id '{}' does not match path '{expected_id}'",
                        record.package_id
                    ),
                ));
            }
            out.push(record);
        }
    }
    Ok(())
}

/// Removes an installed VDB record under `ConfigLock` and prunes any emptied
/// parent directories strictly below `var/db/pkg`. Returns `Ok(true)` if a
/// record existed and was removed, or `Ok(false)` if absent.
pub fn remove_vdb_entry(data_dir: &Path, package_id: &str) -> Result<bool, TextStateError> {
    let layout = TextStateLayout::new(data_dir);
    let segments = validate_vdb_package_id(&layout.var_db_pkg, package_id)?;
    ensure_lock_path_safe(&layout)?;
    let _lock = ConfigLock::acquire(&layout.config_lock)?;

    let mut dir_segments = Vec::with_capacity(3 + segments.len());
    dir_segments.extend_from_slice(&["var", "db", "pkg"]);
    dir_segments.extend(segments.iter().copied());
    let pkg_dir = check_existing_dir_chain(&layout.root, &dir_segments)?;
    let target = pkg_dir.join(VDB_RECORD_FILE_NAME);
    if !ensure_target_not_symlink_or_dir(&target)? {
        return Ok(false);
    }

    fs::remove_file(&target).map_err(|source| TextStateError::Write {
        path: target,
        source,
    })?;

    // Prune empty directories back up toward (but never removing) var/db/pkg.
    let mut current = pkg_dir;
    for _ in 0..segments.len() {
        if current == layout.var_db_pkg {
            break;
        }
        match fs::remove_dir(&current) {
            Ok(()) => match current.parent() {
                Some(parent) => current = parent.to_path_buf(),
                None => break,
            },
            // Stop cleanly if non-empty or already removed.
            Err(_) => break,
        }
    }
    Ok(true)
}
