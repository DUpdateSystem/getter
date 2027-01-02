//! Portage-style user patch discovery, isolated work copies, and strict `-p1`
//! unified diff application (`docs/design/hooks.md`).
//!
//! This module implements the non-Lua core for Hooks Slice 2:
//! - Discovers user patches under:
//!   1. `etc/portage/patches/<package-id>-<version>/` (most specific)
//!   2. `etc/portage/patches/<package-id>/` (generic)
//!
//!   No slot directories (`:` is rejected). Same file name in the
//!   version-specific directory replaces the generic one (per-filename override).
//!   Remaining regular `.patch` / `.diff` files apply in POSIX lexical byte
//!   order of the file name (`OsStr::as_encoded_bytes()`).
//! - Leading `.`-prefixed file names are never discovered (U1).
//! - Creates isolated temporary work copies under `PORTAGE_TMPDIR` with RAII
//!   cleanup on `Drop` so repository trees are never modified. Symlinks
//!   inside source package trees are rejected.
//! - Applies unified diffs strictly at patch level `-p1` in pure Rust (no
//!   external `patch` binary required): supports multi-file, multi-hunk,
//!   modification, creation (`--- /dev/null`), deletion (`+++ /dev/null`), and
//!   `\ No newline at end of file`, while preserving Unix newlines and
//!   rejecting traversal, absolute paths, drive prefixes, backslashes, NUL
//!   bytes, binary patches, symlinks in the work copy, and any hunk mismatch.

use crate::config::RuntimeDirectories;
use getter_core::PackageId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Relative path to user patches under a getter data directory.
pub const PATCHES_DIR_REL_PATH: &str = "etc/portage/patches";

static WORK_COPY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Filesystem paths for user patches under a getter data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchLayout {
    pub patches_dir: PathBuf,
}

impl PatchLayout {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            patches_dir: root.as_ref().join(PATCHES_DIR_REL_PATH),
        }
    }
}

/// Which patch directory won for a discovered patch file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserPatchSource {
    Generic,
    VersionSpecific,
}

/// A discovered user patch file in application order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPatchEntry {
    pub file_name: String,
    pub path: PathBuf,
    pub source: UserPatchSource,
}

/// Summary of a single applied unified patch file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedPatch {
    pub patch_path: PathBuf,
    pub created_files: Vec<String>,
    pub modified_files: Vec<String>,
    pub deleted_files: Vec<String>,
}

/// Summary of all user patches applied during `eapply_user`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPatchReport {
    pub applied: Vec<AppliedPatch>,
}

/// Diagnostic details for a failed unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunkMismatchDetail {
    pub patch_path: PathBuf,
    pub target_path: String,
    pub hunk_index: usize,
    pub header: String,
    pub target_line: Option<usize>,
    pub patch_line: Option<usize>,
    pub reason: String,
}

impl std::fmt::Display for HunkMismatchDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: hunk #{} ({}) failed for '{}'{}: {}",
            format_patch_line(&self.patch_path, self.patch_line),
            self.hunk_index,
            self.header,
            self.target_path,
            format_target_line(self.target_line),
            self.reason
        )
    }
}

/// Errors produced during user patch discovery, work-copy creation, or patching.
#[derive(Debug, thiserror::Error)]
pub enum UserPatchError {
    #[error("failed to read patch path {path}: {source}")]
    Read { path: PathBuf, source: io::Error },

    #[error("failed to write work copy path {path}: {source}")]
    Write { path: PathBuf, source: io::Error },

    #[error("invalid patch path {path}: {reason}")]
    InvalidPath { path: PathBuf, reason: String },

    #[error("patch path conflict at {path}: {reason}")]
    Conflict { path: PathBuf, reason: String },

    #[error("symlink rejected at {path}: {reason}")]
    SymlinkNotAllowed { path: PathBuf, reason: String },

    #[error("{patch_path}:{line}: binary patch is not supported: {reason}", patch_path = .patch_path.display())]
    BinaryPatch {
        patch_path: PathBuf,
        line: usize,
        reason: String,
    },

    #[error("{patch_path}:{line}: unsupported patch construct: {reason}", patch_path = .patch_path.display())]
    Unsupported {
        patch_path: PathBuf,
        line: usize,
        reason: String,
    },

    #[error("{}: {reason}", format_patch_line(.patch_path, *.line))]
    InvalidPatch {
        patch_path: PathBuf,
        line: Option<usize>,
        reason: String,
    },

    #[error("{0}")]
    HunkMismatch(Box<HunkMismatchDetail>),

    #[error("{patch_path}: missing target file '{target_path}': {reason}", patch_path = .patch_path.display())]
    MissingTarget {
        patch_path: PathBuf,
        target_path: String,
        reason: String,
    },

    #[error("{patch_path}: target file '{target_path}' already exists: {reason}", patch_path = .patch_path.display())]
    TargetAlreadyExists {
        patch_path: PathBuf,
        target_path: String,
        reason: String,
    },
}

fn format_patch_line(path: &Path, line: Option<usize>) -> String {
    match line {
        Some(line) if line > 0 => format!("{}:{line}", path.display()),
        _ => path.display().to_string(),
    }
}

fn format_target_line(line: Option<usize>) -> String {
    match line {
        Some(line) if line > 0 => format!(" at target line {line}"),
        _ => String::new(),
    }
}

/// Isolated temporary work copy of a package directory created under `PORTAGE_TMPDIR`.
///
/// The temporary directory is automatically removed when dropped so repository
/// trees stay untouched and failed runs do not leak scratch state.
#[derive(Debug)]
pub struct WorkCopy {
    path: PathBuf,
    source_dir: PathBuf,
    cleaned: bool,
}

impl WorkCopy {
    /// Copies all regular files inside `source_dir` into a new unique directory
    /// under `portage_tmpdir`. Rejects any symlink inside `source_dir`.
    pub fn create(source_dir: &Path, portage_tmpdir: &Path) -> Result<Self, UserPatchError> {
        let src_meta = fs::metadata(source_dir).map_err(|source| UserPatchError::Read {
            path: source_dir.to_path_buf(),
            source,
        })?;
        if !src_meta.is_dir() {
            return Err(UserPatchError::InvalidPath {
                path: source_dir.to_path_buf(),
                reason: "source package path is not a directory".to_owned(),
            });
        }

        fs::create_dir_all(portage_tmpdir).map_err(|source| UserPatchError::Write {
            path: portage_tmpdir.to_path_buf(),
            source,
        })?;

        let tmp_path = create_unique_work_dir(portage_tmpdir)?;
        let work = Self {
            path: tmp_path,
            source_dir: source_dir.to_path_buf(),
            cleaned: false,
        };

        copy_dir_no_symlinks(source_dir, &work.path)?;
        Ok(work)
    }

    /// Convenience wrapper using `RuntimeDirectories::portage_tmpdir`.
    pub fn create_from_runtime_dirs(
        source_dir: &Path,
        dirs: &RuntimeDirectories,
    ) -> Result<Self, UserPatchError> {
        Self::create(source_dir, &dirs.portage_tmpdir)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn source_dir(&self) -> &Path {
        &self.source_dir
    }

    /// Explicitly removes the temporary work copy directory and reports any I/O error.
    pub fn cleanup(mut self) -> Result<(), UserPatchError> {
        self.cleaned = true;
        match fs::remove_dir_all(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(UserPatchError::Write {
                path: self.path.clone(),
                source,
            }),
        }
    }
}

impl Drop for WorkCopy {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = fs::remove_dir_all(&self.path);
            self.cleaned = true;
        }
    }
}

fn create_unique_work_dir(parent: &Path) -> Result<PathBuf, UserPatchError> {
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = WORK_COPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|err| UserPatchError::Write {
            path: parent.to_path_buf(),
            source: io::Error::other(format!("failed to generate temp directory entropy: {err}")),
        })?;
        let suffix = rand_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let candidate = parent.join(format!("getter-work-{pid}-{seq}-{suffix}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(UserPatchError::Write {
                    path: candidate,
                    source,
                })
            }
        }
    }
    Err(UserPatchError::Write {
        path: parent.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique temporary work copy directory",
        ),
    })
}

pub(crate) fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> Result<(), UserPatchError> {
    let read_dir = fs::read_dir(src).map_err(|source| UserPatchError::Read {
        path: src.to_path_buf(),
        source,
    })?;
    for item in read_dir {
        let item = item.map_err(|source| UserPatchError::Read {
            path: src.to_path_buf(),
            source,
        })?;
        let src_path = item.path();
        let meta = fs::symlink_metadata(&src_path).map_err(|source| UserPatchError::Read {
            path: src_path.clone(),
            source,
        })?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            return Err(UserPatchError::SymlinkNotAllowed {
                path: src_path,
                reason: "refusing to copy symlink into package work copy".to_owned(),
            });
        }
        let dst_path = dst.join(item.file_name());
        if file_type.is_dir() {
            fs::create_dir(&dst_path).map_err(|source| UserPatchError::Write {
                path: dst_path.clone(),
                source,
            })?;
            copy_dir_no_symlinks(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|source| UserPatchError::Write {
                path: dst_path,
                source,
            })?;
        } else {
            return Err(UserPatchError::InvalidPath {
                path: src_path,
                reason: "unsupported non-regular entry in source package directory".to_owned(),
            });
        }
    }
    Ok(())
}

/// Discovers user patch files for `package_id` and optional `version` under
/// `etc/portage/patches/`.
///
/// Per `docs/design/hooks.md`:
/// - Generic directory: `etc/portage/patches/<package-id>/`
/// - Version-specific directory: `etc/portage/patches/<package-id>-<version>/`
/// - Same file name in the version-specific directory replaces the generic one.
/// - No slot directories (`:` is rejected).
/// - Leading `.`-prefixed file names are skipped (U1).
/// - Only regular `.patch` and `.diff` files are discovered.
/// - Returned entries are sorted in POSIX lexical byte order of the file name.
pub fn discover_user_patch_files(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
) -> Result<Vec<UserPatchEntry>, UserPatchError> {
    discover_user_patch_files_raw(data_dir, &package_id.to_string(), version)
}

/// Like [`discover_user_patch_files`], accepting a raw package id string so
/// callers and tests can validate untrusted id inputs directly.
pub fn discover_user_patch_files_raw(
    data_dir: &Path,
    package_id: &str,
    version: Option<&str>,
) -> Result<Vec<UserPatchEntry>, UserPatchError> {
    let layout = PatchLayout::new(data_dir);
    validate_package_id_for_patches(&layout.patches_dir, package_id)?;

    let mut merged: BTreeMap<Vec<u8>, UserPatchEntry> = BTreeMap::new();

    collect_patch_dir(
        &layout.patches_dir,
        package_id,
        PatchTarget::PackageDefinition,
        UserPatchSource::Generic,
        &mut merged,
    )?;

    if let Some(version) = version {
        validate_version_for_patches(&layout.patches_dir, version)?;
        let versioned_rel = format!("{package_id}-{version}");
        collect_patch_dir(
            &layout.patches_dir,
            &versioned_rel,
            PatchTarget::PackageDefinition,
            UserPatchSource::VersionSpecific,
            &mut merged,
        )?;
    }

    Ok(merged.into_values().collect())
}

/// Discovers only `source/` patches in POSIX filename order. Version-specific
/// files replace generic ones; an empty file masks that name entirely.
pub fn discover_source_patch_files(
    data_dir: &Path,
    package_id: &PackageId,
    version: &str,
) -> Result<Vec<UserPatchEntry>, UserPatchError> {
    let layout = PatchLayout::new(data_dir);
    let package_id = package_id.to_string();
    validate_package_id_for_patches(&layout.patches_dir, &package_id)?;
    validate_version_for_patches(&layout.patches_dir, version)?;

    // Start at data_dir so the collector checks etc/ and portage/ for symlinks too.
    let base = format!("{PATCHES_DIR_REL_PATH}/{package_id}");
    let mut merged = BTreeMap::new();
    collect_patch_dir(
        data_dir,
        &format!("{base}/source"),
        PatchTarget::Source,
        UserPatchSource::Generic,
        &mut merged,
    )?;
    collect_patch_dir(
        data_dir,
        &format!("{base}-{version}/source"),
        PatchTarget::Source,
        UserPatchSource::VersionSpecific,
        &mut merged,
    )?;
    Ok(merged.into_values().collect())
}

fn validate_package_id_for_patches(patches_dir: &Path, value: &str) -> Result<(), UserPatchError> {
    if value.is_empty() {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: "package id must not be empty".to_owned(),
        });
    }
    if value.contains('\0') {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: "package id must not contain NUL bytes".to_owned(),
        });
    }
    if value.contains(':') {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: format!(
                "package id '{value}' must not contain ':' (slot patch directories are not supported)"
            ),
        });
    }
    if value.starts_with('/') || value.contains('\\') {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: format!("package id '{value}' contains an invalid path separator"),
        });
    }
    for segment in value.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(UserPatchError::InvalidPath {
                path: patches_dir.to_path_buf(),
                reason: format!("package id '{value}' contains an invalid path segment"),
            });
        }
        if has_drive_letter_prefix(segment) {
            return Err(UserPatchError::InvalidPath {
                path: patches_dir.to_path_buf(),
                reason: format!("package id '{value}' contains a drive-letter prefix"),
            });
        }
    }
    Ok(())
}

fn validate_version_for_patches(patches_dir: &Path, version: &str) -> Result<(), UserPatchError> {
    if version.is_empty() {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: "version must not be empty".to_owned(),
        });
    }
    if version.contains('\0') {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: "version must not contain NUL bytes".to_owned(),
        });
    }
    if version.contains(':') {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: format!(
                "version '{version}' must not contain ':' (slot patch directories are not supported)"
            ),
        });
    }
    if version.contains('/') || version.contains('\\') || version == "." || version == ".." {
        return Err(UserPatchError::InvalidPath {
            path: patches_dir.to_path_buf(),
            reason: format!("version '{version}' is not a valid single path component"),
        });
    }
    Ok(())
}

enum PatchTarget {
    PackageDefinition,
    Source,
}

fn collect_patch_dir(
    patches_dir: &Path,
    rel_dir: &str,
    target: PatchTarget,
    source: UserPatchSource,
    out: &mut BTreeMap<Vec<u8>, UserPatchEntry>,
) -> Result<(), UserPatchError> {
    match fs::symlink_metadata(patches_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(UserPatchError::SymlinkNotAllowed {
                path: patches_dir.to_path_buf(),
                reason: "patches root directory must not be a symlink".to_owned(),
            });
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(UserPatchError::Conflict {
                path: patches_dir.to_path_buf(),
                reason: "expected patches directory, found a non-directory entry".to_owned(),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(UserPatchError::Read {
                path: patches_dir.to_path_buf(),
                source,
            })
        }
    }

    let mut current = patches_dir.to_path_buf();
    for segment in rel_dir.split('/') {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(UserPatchError::SymlinkNotAllowed {
                    path: current,
                    reason: "patch directory component must not be a symlink".to_owned(),
                });
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(UserPatchError::Conflict {
                    path: current,
                    reason: "expected a patch directory, found a non-directory entry".to_owned(),
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(UserPatchError::Read {
                    path: current,
                    source,
                })
            }
        }
    }

    let read_dir = fs::read_dir(&current).map_err(|source| UserPatchError::Read {
        path: current.clone(),
        source,
    })?;
    for item in read_dir {
        let item = item.map_err(|source| UserPatchError::Read {
            path: current.clone(),
            source,
        })?;
        let raw_name = item.file_name();
        let name_bytes = raw_name.as_encoded_bytes();
        // U1: leading '.' disables discovery entirely.
        if name_bytes.starts_with(b".") {
            continue;
        }
        if !is_patch_extension(name_bytes) {
            continue;
        }

        let path = item.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| UserPatchError::Read {
            path: path.clone(),
            source,
        })?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            return Err(UserPatchError::SymlinkNotAllowed {
                path,
                reason: "user patch file must not be a symlink".to_owned(),
            });
        }
        if !file_type.is_file() {
            continue;
        }

        let file_name = raw_name
            .to_str()
            .ok_or_else(|| UserPatchError::InvalidPath {
                path: path.clone(),
                reason: "patch file name must be valid UTF-8".to_owned(),
            })?
            .to_owned();

        if matches!(target, PatchTarget::Source) && meta.len() == 0 {
            out.remove(name_bytes);
            continue;
        }

        // Version-specific entries are collected after generic entries, so inserting
        // by raw file-name bytes replaces same-named generic patches and keeps POSIX
        // lexical byte order automatically.
        out.insert(
            name_bytes.to_vec(),
            UserPatchEntry {
                file_name,
                path,
                source,
            },
        );
    }

    Ok(())
}

fn is_patch_extension(name_bytes: &[u8]) -> bool {
    name_bytes.ends_with(b".patch") || name_bytes.ends_with(b".diff")
}

/// Applies all discovered user patches for `package_id` / optional `version` onto
/// `work_dir` in strict POSIX lexical byte order.
pub fn apply_user_patches(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    work_dir: &Path,
) -> Result<UserPatchReport, UserPatchError> {
    let entries = discover_user_patch_files(data_dir, package_id, version)?;
    let mut applied = Vec::with_capacity(entries.len());
    for entry in entries {
        applied.push(apply_unified_patch_file(work_dir, &entry.path)?);
    }
    Ok(UserPatchReport { applied })
}

/// Portage-named `eapply_user` entry point used by default `src_prepare`.
pub fn eapply_user(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    work_dir: &Path,
) -> Result<UserPatchReport, UserPatchError> {
    apply_user_patches(data_dir, package_id, version, work_dir)
}

/// Creates an isolated work copy under `portage_tmpdir` and applies all user
/// patches for `package_id` / optional `version`. If any patch fails, the
/// temporary work copy is automatically discarded before returning the error.
pub fn prepare_work_copy_with_user_patches(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    source_package_dir: &Path,
    portage_tmpdir: &Path,
) -> Result<(WorkCopy, UserPatchReport), UserPatchError> {
    let work_copy = WorkCopy::create(source_package_dir, portage_tmpdir)?;
    let report = eapply_user(data_dir, package_id, version, work_copy.path())?;
    Ok((work_copy, report))
}

/// Reads and strictly applies a single unified diff file at patch level `-p1`
/// onto `work_dir`.
pub fn apply_unified_patch_file(
    work_dir: &Path,
    patch_path: &Path,
) -> Result<AppliedPatch, UserPatchError> {
    let bytes = fs::read(patch_path).map_err(|source| UserPatchError::Read {
        path: patch_path.to_path_buf(),
        source,
    })?;
    if bytes.contains(&0) {
        return Err(UserPatchError::BinaryPatch {
            patch_path: patch_path.to_path_buf(),
            line: 1,
            reason: "patch contains NUL byte".to_owned(),
        });
    }
    let text = std::str::from_utf8(&bytes).map_err(|err| UserPatchError::InvalidPatch {
        patch_path: patch_path.to_path_buf(),
        line: None,
        reason: format!("patch is not valid UTF-8: {err}"),
    })?;
    apply_unified_patch_str(work_dir, patch_path, text)
}

/// Strictly parses and applies a unified diff string at patch level `-p1` onto
/// `work_dir`. No files inside `work_dir` are modified if any file patch or hunk
/// fails validation or matching.
pub fn apply_unified_patch_str(
    work_dir: &Path,
    patch_path: &Path,
    patch_text: &str,
) -> Result<AppliedPatch, UserPatchError> {
    if patch_text.as_bytes().contains(&0) {
        return Err(UserPatchError::BinaryPatch {
            patch_path: patch_path.to_path_buf(),
            line: 1,
            reason: "patch contains NUL byte".to_owned(),
        });
    }

    let file_patches = parse_unified_patch(patch_path, patch_text)?;
    if file_patches.is_empty() {
        return Err(UserPatchError::InvalidPatch {
            patch_path: patch_path.to_path_buf(),
            line: None,
            reason: "patch contains no file changes".to_owned(),
        });
    }

    let work_meta = fs::symlink_metadata(work_dir).map_err(|source| UserPatchError::Read {
        path: work_dir.to_path_buf(),
        source,
    })?;
    if !work_meta.file_type().is_dir() {
        return Err(UserPatchError::InvalidPath {
            path: work_dir.to_path_buf(),
            reason: "work copy path is not a directory".to_owned(),
        });
    }

    // Stage all edits in memory so a failing file patch never leaves the work
    // copy half-patched.
    let mut staged: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut created_files = Vec::new();
    let mut modified_files = Vec::new();
    let mut deleted_files = Vec::new();

    for file_patch in &file_patches {
        let target_rel = file_patch.target_path();
        ensure_no_symlink_components(work_dir, target_rel, false)?;

        match &file_patch.kind {
            FilePatchKind::Create => {
                if staged_exists(work_dir, target_rel, &staged)? {
                    return Err(UserPatchError::TargetAlreadyExists {
                        patch_path: patch_path.to_path_buf(),
                        target_path: target_rel.to_owned(),
                        reason: "cannot create a file that already exists".to_owned(),
                    });
                }
                let empty = FileText::empty();
                let next = apply_hunks(patch_path, target_rel, &empty, &file_patch.hunks)?;
                staged.insert(target_rel.to_owned(), Some(next.into_bytes()));
                created_files.push(target_rel.to_owned());
            }
            FilePatchKind::Delete => {
                let bytes = read_staged_or_disk(work_dir, patch_path, target_rel, &staged)?;
                let original = decode_target_file(patch_path, target_rel, &bytes)?;
                let next = apply_hunks(patch_path, target_rel, &original, &file_patch.hunks)?;
                if !next.lines.is_empty() || next.ends_with_newline {
                    return Err(UserPatchError::InvalidPatch {
                        patch_path: patch_path.to_path_buf(),
                        line: Some(file_patch.header_line),
                        reason: format!(
                            "delete patch for '{target_rel}' did not remove all original content"
                        ),
                    });
                }
                staged.insert(target_rel.to_owned(), None);
                deleted_files.push(target_rel.to_owned());
            }
            FilePatchKind::Modify => {
                let bytes = read_staged_or_disk(work_dir, patch_path, target_rel, &staged)?;
                let original = decode_target_file(patch_path, target_rel, &bytes)?;
                let next = apply_hunks(patch_path, target_rel, &original, &file_patch.hunks)?;
                staged.insert(target_rel.to_owned(), Some(next.into_bytes()));
                modified_files.push(target_rel.to_owned());
            }
        }
    }

    // Commit staged writes/deletions cleanly inside work_dir.
    for (target_rel, content) in staged {
        match content {
            Some(bytes) => {
                let abs_path = ensure_no_symlink_components(work_dir, &target_rel, true)?;
                fs::write(&abs_path, bytes).map_err(|source| UserPatchError::Write {
                    path: abs_path,
                    source,
                })?;
            }
            None => {
                let abs_path = ensure_no_symlink_components(work_dir, &target_rel, false)?;
                fs::remove_file(&abs_path).map_err(|source| UserPatchError::Write {
                    path: abs_path,
                    source,
                })?;
            }
        }
    }

    Ok(AppliedPatch {
        patch_path: patch_path.to_path_buf(),
        created_files,
        modified_files,
        deleted_files,
    })
}

fn staged_exists(
    work_dir: &Path,
    target_rel: &str,
    staged: &BTreeMap<String, Option<Vec<u8>>>,
) -> Result<bool, UserPatchError> {
    if let Some(entry) = staged.get(target_rel) {
        return Ok(entry.is_some());
    }
    let abs = work_dir.join(target_rel);
    match fs::symlink_metadata(&abs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UserPatchError::SymlinkNotAllowed {
                    path: abs,
                    reason: "patch target must not be a symlink".to_owned(),
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(UserPatchError::Read { path: abs, source }),
    }
}

fn read_staged_or_disk(
    work_dir: &Path,
    patch_path: &Path,
    target_rel: &str,
    staged: &BTreeMap<String, Option<Vec<u8>>>,
) -> Result<Vec<u8>, UserPatchError> {
    if let Some(entry) = staged.get(target_rel) {
        return entry.clone().ok_or_else(|| UserPatchError::MissingTarget {
            patch_path: patch_path.to_path_buf(),
            target_path: target_rel.to_owned(),
            reason: "file was already deleted earlier in this patch".to_owned(),
        });
    }
    let abs = ensure_no_symlink_components(work_dir, target_rel, false)?;
    match fs::symlink_metadata(&abs) {
        Ok(meta) if meta.file_type().is_symlink() => Err(UserPatchError::SymlinkNotAllowed {
            path: abs,
            reason: "patch target must not be a symlink".to_owned(),
        }),
        Ok(meta) if !meta.file_type().is_file() => Err(UserPatchError::InvalidPath {
            path: abs,
            reason: "patch target is not a regular file".to_owned(),
        }),
        Ok(_) => fs::read(&abs).map_err(|source| UserPatchError::Read { path: abs, source }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(UserPatchError::MissingTarget {
            patch_path: patch_path.to_path_buf(),
            target_path: target_rel.to_owned(),
            reason: "file does not exist in work copy".to_owned(),
        }),
        Err(source) => Err(UserPatchError::Read { path: abs, source }),
    }
}

fn ensure_no_symlink_components(
    work_dir: &Path,
    target_rel: &str,
    create_parents: bool,
) -> Result<PathBuf, UserPatchError> {
    let mut current = work_dir.to_path_buf();
    let segments: Vec<&str> = target_rel.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(UserPatchError::SymlinkNotAllowed {
                        path: current,
                        reason: "refusing to traverse or modify symlink inside work copy"
                            .to_owned(),
                    });
                }
                if !is_last && !meta.file_type().is_dir() {
                    return Err(UserPatchError::Conflict {
                        path: current,
                        reason: "expected directory component inside work copy".to_owned(),
                    });
                }
                if is_last && !meta.file_type().is_file() {
                    return Err(UserPatchError::InvalidPath {
                        path: current,
                        reason: "patch target exists and is not a regular file".to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !is_last && create_parents {
                    fs::create_dir(&current).map_err(|source| UserPatchError::Write {
                        path: current.clone(),
                        source,
                    })?;
                }
            }
            Err(source) => {
                return Err(UserPatchError::Read {
                    path: current,
                    source,
                })
            }
        }
    }
    Ok(current)
}

fn decode_target_file(
    patch_path: &Path,
    target_rel: &str,
    bytes: &[u8],
) -> Result<FileText, UserPatchError> {
    if bytes.contains(&0) {
        return Err(UserPatchError::BinaryPatch {
            patch_path: patch_path.to_path_buf(),
            line: 1,
            reason: format!("target file '{target_rel}' contains NUL bytes"),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| UserPatchError::InvalidPatch {
        patch_path: patch_path.to_path_buf(),
        line: None,
        reason: format!("target file '{target_rel}' is not valid UTF-8: {err}"),
    })?;
    Ok(FileText::from_str(text))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileText {
    lines: Vec<String>,
    ends_with_newline: bool,
}

impl FileText {
    fn empty() -> Self {
        Self {
            lines: Vec::new(),
            ends_with_newline: false,
        }
    }

    fn from_str(text: &str) -> Self {
        if text.is_empty() {
            return Self::empty();
        }
        let ends_with_newline = text.ends_with('\n');
        let trimmed = if ends_with_newline {
            &text[..text.len() - 1]
        } else {
            text
        };
        let lines = trimmed.split('\n').map(str::to_owned).collect();
        Self {
            lines,
            ends_with_newline,
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        if self.lines.is_empty() {
            return Vec::new();
        }
        let mut out = self.lines.join("\n");
        if self.ends_with_newline {
            out.push('\n');
        }
        out.into_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilePatchKind {
    Create,
    Modify,
    Delete,
}

#[derive(Debug)]
struct FilePatch {
    kind: FilePatchKind,
    target: String,
    header_line: usize,
    hunks: Vec<Hunk>,
}

impl FilePatch {
    fn target_path(&self) -> &str {
        &self.target
    }
}

#[derive(Debug)]
struct Hunk {
    header: String,
    header_line: usize,
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
    ops: Vec<HunkOp>,
    old_no_newline: bool,
    new_no_newline: bool,
}

#[derive(Debug)]
enum HunkOp {
    Context { patch_line: usize, text: String },
    Remove { patch_line: usize, text: String },
    Add { text: String },
}

fn split_patch_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    // Strip a trailing '\r' per line so CRLF-saved patches targeting Unix LF
    // files still produce clean Unix '\n' output without leaking '\r'.
    trimmed
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

fn parse_unified_patch(
    patch_path: &Path,
    patch_text: &str,
) -> Result<Vec<FilePatch>, UserPatchError> {
    let lines = split_patch_lines(patch_text);
    if lines.is_empty() || lines.iter().all(|l| l.trim().is_empty()) {
        return Err(UserPatchError::InvalidPatch {
            patch_path: patch_path.to_path_buf(),
            line: None,
            reason: "patch file is empty".to_owned(),
        });
    }

    let mut patches = Vec::new();
    let mut idx = 0usize;
    let mut saw_any_content = false;

    while idx < lines.len() {
        let line_no = idx + 1;
        let line = lines[idx];

        if let Some(reason) = detect_disallowed_metadata_line(line) {
            return match reason {
                DisallowedLine::Binary(msg) => Err(UserPatchError::BinaryPatch {
                    patch_path: patch_path.to_path_buf(),
                    line: line_no,
                    reason: msg.to_owned(),
                }),
                DisallowedLine::Unsupported(msg) => Err(UserPatchError::Unsupported {
                    patch_path: patch_path.to_path_buf(),
                    line: line_no,
                    reason: msg.to_owned(),
                }),
            };
        }

        if let Some(old_raw) = line.strip_prefix("--- ") {
            saw_any_content = true;
            let header_line = line_no;
            idx += 1;
            if idx >= lines.len() {
                return Err(UserPatchError::InvalidPatch {
                    patch_path: patch_path.to_path_buf(),
                    line: Some(header_line),
                    reason: "missing '+++ ' header after '--- '".to_owned(),
                });
            }
            let new_line_no = idx + 1;
            let Some(new_raw) = lines[idx].strip_prefix("+++ ") else {
                return Err(UserPatchError::InvalidPatch {
                    patch_path: patch_path.to_path_buf(),
                    line: Some(new_line_no),
                    reason: "expected '+++ ' header immediately after '--- '".to_owned(),
                });
            };
            idx += 1;

            let old_target = parse_header_path(patch_path, header_line, "---", old_raw)?;
            let new_target = parse_header_path(patch_path, new_line_no, "+++", new_raw)?;

            let (kind, target) = match (old_target, new_target) {
                (HeaderPath::DevNull, HeaderPath::DevNull) => {
                    return Err(UserPatchError::InvalidPatch {
                        patch_path: patch_path.to_path_buf(),
                        line: Some(header_line),
                        reason: "both '---' and '+++' cannot be /dev/null".to_owned(),
                    });
                }
                (HeaderPath::DevNull, HeaderPath::Rel(path)) => (FilePatchKind::Create, path),
                (HeaderPath::Rel(path), HeaderPath::DevNull) => (FilePatchKind::Delete, path),
                (HeaderPath::Rel(old_path), HeaderPath::Rel(new_path)) => {
                    if old_path != new_path {
                        return Err(UserPatchError::Unsupported {
                            patch_path: patch_path.to_path_buf(),
                            line: header_line,
                            reason: format!(
                                "mismatched '-p1' paths ('{old_path}' vs '{new_path}'); renames are not supported"
                            ),
                        });
                    }
                    (FilePatchKind::Modify, new_path)
                }
            };

            let mut hunks = Vec::new();
            while idx < lines.len() {
                let hunk_line = lines[idx];
                if hunk_line.starts_with("@@ ") {
                    let hunk = parse_hunk(patch_path, &lines, &mut idx)?;
                    hunks.push(hunk);
                } else if hunk_line.starts_with("--- ")
                    || hunk_line.starts_with("diff --git ")
                    || hunk_line.starts_with("diff -")
                    || detect_disallowed_metadata_line(hunk_line).is_some()
                {
                    break;
                } else if hunk_line.trim().is_empty() {
                    idx += 1;
                } else {
                    return Err(UserPatchError::InvalidPatch {
                        patch_path: patch_path.to_path_buf(),
                        line: Some(idx + 1),
                        reason: format!("unexpected line outside hunk: '{hunk_line}'"),
                    });
                }
            }

            if hunks.is_empty() {
                return Err(UserPatchError::InvalidPatch {
                    patch_path: patch_path.to_path_buf(),
                    line: Some(header_line),
                    reason: format!("missing hunk header for target '{target}'"),
                });
            }

            patches.push(FilePatch {
                kind,
                target,
                header_line,
                hunks,
            });
            continue;
        }

        if line.starts_with("@@ ") {
            return Err(UserPatchError::InvalidPatch {
                patch_path: patch_path.to_path_buf(),
                line: Some(line_no),
                reason: "found hunk header '@@' before '---'/'+++' file headers".to_owned(),
            });
        }

        if line.starts_with("diff --git ")
            || line.starts_with("diff -")
            || line.starts_with("index ")
            || line.starts_with("new file mode ")
            || line.starts_with("deleted file mode ")
            || line.starts_with("old mode ")
            || line.starts_with("new mode ")
            || line.starts_with("similarity index ")
            || line.trim().is_empty()
        {
            idx += 1;
            continue;
        }

        // Before the first '---', allow classic git-format-patch/comment preamble
        // lines only if followed by actual file patches; reject if no patch follows.
        if !saw_any_content {
            idx += 1;
            continue;
        }

        return Err(UserPatchError::InvalidPatch {
            patch_path: patch_path.to_path_buf(),
            line: Some(line_no),
            reason: format!("unexpected content between patches: '{line}'"),
        });
    }

    Ok(patches)
}

enum DisallowedLine {
    Binary(&'static str),
    Unsupported(&'static str),
}

fn detect_disallowed_metadata_line(line: &str) -> Option<DisallowedLine> {
    if line == "GIT binary patch" {
        return Some(DisallowedLine::Binary("GIT binary patch detected"));
    }
    if line.starts_with("Binary files ") && line.ends_with(" differ") {
        return Some(DisallowedLine::Binary("binary file diff detected"));
    }
    if line.starts_with("rename from ") || line.starts_with("rename to ") {
        return Some(DisallowedLine::Unsupported(
            "git rename patches are not supported",
        ));
    }
    if line.starts_with("copy from ") || line.starts_with("copy to ") {
        return Some(DisallowedLine::Unsupported(
            "git copy patches are not supported",
        ));
    }
    if line.starts_with("literal ") || line.starts_with("delta ") {
        return Some(DisallowedLine::Binary("git binary payload detected"));
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum HeaderPath {
    DevNull,
    Rel(String),
}

fn parse_header_path(
    patch_path: &Path,
    line: usize,
    marker: &str,
    raw: &str,
) -> Result<HeaderPath, UserPatchError> {
    let path_part = raw.split('\t').next().unwrap_or(raw).trim_end_matches(' ');
    if path_part.is_empty() {
        return Err(UserPatchError::InvalidPatch {
            patch_path: patch_path.to_path_buf(),
            line: Some(line),
            reason: format!("empty path in '{marker}' header"),
        });
    }
    if path_part == "/dev/null" {
        return Ok(HeaderPath::DevNull);
    }
    if path_part.starts_with('"') {
        return Err(UserPatchError::Unsupported {
            patch_path: patch_path.to_path_buf(),
            line,
            reason: format!("quoted path in '{marker}' header is not supported: {path_part}"),
        });
    }
    if path_part.contains('\0') {
        return Err(UserPatchError::InvalidPath {
            path: patch_path.to_path_buf(),
            reason: format!("line {line}: '{marker}' path contains NUL byte"),
        });
    }
    if path_part.contains('\\') {
        return Err(UserPatchError::InvalidPath {
            path: patch_path.to_path_buf(),
            reason: format!("line {line}: '{marker}' path contains backslash: '{path_part}'"),
        });
    }
    if path_part.starts_with('/') {
        return Err(UserPatchError::InvalidPath {
            path: patch_path.to_path_buf(),
            reason: format!(
                "line {line}: absolute path rejected in '{marker}' header: '{path_part}'"
            ),
        });
    }
    if has_drive_letter_prefix(path_part) {
        return Err(UserPatchError::InvalidPath {
            path: patch_path.to_path_buf(),
            reason: format!(
                "line {line}: drive-letter prefix rejected in '{marker}' header: '{path_part}'"
            ),
        });
    }

    // Strict -p1 strip: require at least <prefix>/<target> and reject any
    // empty, '.' or '..' segment in the resulting target path.
    let segments: Vec<&str> = path_part.split('/').collect();
    if segments.len() < 2 {
        return Err(UserPatchError::InvalidPath {
            path: patch_path.to_path_buf(),
            reason: format!(
                "line {line}: '-p1' requires at least one leading path component to strip: '{path_part}'"
            ),
        });
    }

    let prefix = segments[0];
    if prefix.is_empty() || prefix == ".." {
        return Err(UserPatchError::InvalidPath {
            path: patch_path.to_path_buf(),
            reason: format!(
                "line {line}: invalid leading path component '{prefix}' in '{marker}' header: '{path_part}'"
            ),
        });
    }

    let target_segments = &segments[1..];
    for seg in target_segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(UserPatchError::InvalidPath {
                path: patch_path.to_path_buf(),
                reason: format!(
                    "line {line}: path traversal or invalid segment in '{marker}' header: '{path_part}'"
                ),
            });
        }
        if has_drive_letter_prefix(seg) {
            return Err(UserPatchError::InvalidPath {
                path: patch_path.to_path_buf(),
                reason: format!(
                    "line {line}: drive-letter prefix rejected in '{marker}' header: '{path_part}'"
                ),
            });
        }
    }

    // Extra defense-in-depth check via std::path::Component.
    let joined = target_segments.join("/");
    let rel = Path::new(&joined);
    if rel.is_absolute() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(UserPatchError::InvalidPath {
            path: patch_path.to_path_buf(),
            reason: format!("line {line}: non-normalized target path '{joined}'"),
        });
    }

    Ok(HeaderPath::Rel(joined))
}

fn has_drive_letter_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn parse_hunk(patch_path: &Path, lines: &[&str], idx: &mut usize) -> Result<Hunk, UserPatchError> {
    let header_line = *idx + 1;
    let header = lines[*idx];
    let (old_start, old_count, new_start, new_count) =
        parse_hunk_header(patch_path, header_line, header)?;
    *idx += 1;

    let mut ops = Vec::new();
    let mut old_seen = 0usize;
    let mut new_seen = 0usize;
    let mut old_no_newline = false;
    let mut new_no_newline = false;
    let mut last_op_kind: Option<char> = None;

    while old_seen < old_count || new_seen < new_count {
        if *idx >= lines.len() {
            return Err(UserPatchError::InvalidPatch {
                patch_path: patch_path.to_path_buf(),
                line: Some(header_line),
                reason: format!(
                    "truncated hunk ({header}): expected {old_count} old / {new_count} new lines, got {old_seen} / {new_seen}"
                ),
            });
        }
        let patch_line = *idx + 1;
        let line = lines[*idx];
        *idx += 1;

        if line == r"\ No newline at end of file" {
            match last_op_kind {
                Some(' ') => {
                    old_no_newline = true;
                    new_no_newline = true;
                }
                Some('-') => old_no_newline = true,
                Some('+') => new_no_newline = true,
                _ => {
                    return Err(UserPatchError::InvalidPatch {
                        patch_path: patch_path.to_path_buf(),
                        line: Some(patch_line),
                        reason: "unexpected '\\ No newline at end of file' marker".to_owned(),
                    });
                }
            }
            continue;
        }

        let Some(first) = line.chars().next() else {
            return Err(UserPatchError::InvalidPatch {
                patch_path: patch_path.to_path_buf(),
                line: Some(patch_line),
                reason: format!("unexpected blank line inside hunk ({header})"),
            });
        };
        let rest = &line[first.len_utf8()..];
        match first {
            ' ' => {
                old_seen += 1;
                new_seen += 1;
                last_op_kind = Some(' ');
                ops.push(HunkOp::Context {
                    patch_line,
                    text: rest.to_owned(),
                });
            }
            '-' => {
                old_seen += 1;
                last_op_kind = Some('-');
                ops.push(HunkOp::Remove {
                    patch_line,
                    text: rest.to_owned(),
                });
            }
            '+' => {
                new_seen += 1;
                last_op_kind = Some('+');
                ops.push(HunkOp::Add {
                    text: rest.to_owned(),
                });
            }
            _ => {
                return Err(UserPatchError::InvalidPatch {
                    patch_path: patch_path.to_path_buf(),
                    line: Some(patch_line),
                    reason: format!("invalid hunk line prefix '{first}' in ({header})"),
                });
            }
        }

        if old_seen > old_count || new_seen > new_count {
            return Err(UserPatchError::InvalidPatch {
                patch_path: patch_path.to_path_buf(),
                line: Some(patch_line),
                reason: format!(
                    "hunk ({header}) exceeds declared line counts ({old_seen}>{old_count} or {new_seen}>{new_count})"
                ),
            });
        }
    }

    // Consume trailing "\ No newline at end of file" right after the final hunk line.
    if *idx < lines.len() && lines[*idx] == r"\ No newline at end of file" {
        let patch_line = *idx + 1;
        match last_op_kind {
            Some(' ') => {
                old_no_newline = true;
                new_no_newline = true;
            }
            Some('-') => old_no_newline = true,
            Some('+') => new_no_newline = true,
            _ => {
                return Err(UserPatchError::InvalidPatch {
                    patch_path: patch_path.to_path_buf(),
                    line: Some(patch_line),
                    reason: "unexpected '\\ No newline at end of file' marker".to_owned(),
                });
            }
        }
        *idx += 1;
    }

    Ok(Hunk {
        header: header.to_owned(),
        header_line,
        old_start,
        old_count,
        new_start,
        new_count,
        ops,
        old_no_newline,
        new_no_newline,
    })
}

fn parse_hunk_header(
    patch_path: &Path,
    line: usize,
    header: &str,
) -> Result<(usize, usize, usize, usize), UserPatchError> {
    let invalid = |msg: &str| UserPatchError::InvalidPatch {
        patch_path: patch_path.to_path_buf(),
        line: Some(line),
        reason: format!("invalid hunk header '{header}': {msg}"),
    };

    let after_open = header
        .strip_prefix("@@ ")
        .ok_or_else(|| invalid("missing '@@ ' prefix"))?;
    let end = after_open
        .find(" @@")
        .ok_or_else(|| invalid("missing ' @@' closing delimiter"))?;
    let range_spec = &after_open[..end];
    let mut parts = range_spec.split(' ');
    let old_spec = parts
        .next()
        .ok_or_else(|| invalid("missing old range"))?
        .strip_prefix('-')
        .ok_or_else(|| invalid("old range must start with '-'"))?;
    let new_spec = parts
        .next()
        .ok_or_else(|| invalid("missing new range"))?
        .strip_prefix('+')
        .ok_or_else(|| invalid("new range must start with '+'"))?;
    if parts.next().is_some() {
        return Err(invalid("unexpected extra token in range specification"));
    }

    let (old_start, old_count) = parse_hunk_range(old_spec).map_err(invalid)?;
    let (new_start, new_count) = parse_hunk_range(new_spec).map_err(invalid)?;
    Ok((old_start, old_count, new_start, new_count))
}

fn parse_hunk_range(spec: &str) -> Result<(usize, usize), &'static str> {
    if let Some((start_str, count_str)) = spec.split_once(',') {
        let start = start_str
            .parse::<usize>()
            .map_err(|_| "invalid range start")?;
        let count = count_str
            .parse::<usize>()
            .map_err(|_| "invalid range count")?;
        Ok((start, count))
    } else {
        let start = spec.parse::<usize>().map_err(|_| "invalid range start")?;
        Ok((start, 1))
    }
}

fn apply_hunks(
    patch_path: &Path,
    target_rel: &str,
    original: &FileText,
    hunks: &[Hunk],
) -> Result<FileText, UserPatchError> {
    let mut old_idx = 0usize;
    let mut new_lines = Vec::with_capacity(original.lines.len());
    let mut ends_with_newline = original.ends_with_newline;

    for (i, hunk) in hunks.iter().enumerate() {
        let hunk_index = i + 1;
        let target_idx = if hunk.old_count == 0 {
            hunk.old_start
        } else {
            if hunk.old_start == 0 {
                return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                    patch_path: patch_path.to_path_buf(),
                    target_path: target_rel.to_owned(),
                    hunk_index,
                    header: hunk.header.clone(),
                    target_line: None,
                    patch_line: Some(hunk.header_line),
                    reason: "old range start cannot be 0 when old count > 0".to_owned(),
                })));
            }
            hunk.old_start - 1
        };

        if target_idx < old_idx {
            return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                patch_path: patch_path.to_path_buf(),
                target_path: target_rel.to_owned(),
                hunk_index,
                header: hunk.header.clone(),
                target_line: Some(target_idx + 1),
                patch_line: Some(hunk.header_line),
                reason: "hunk overlaps or precedes an earlier hunk".to_owned(),
            })));
        }
        if target_idx > original.lines.len()
            || target_idx.saturating_add(hunk.old_count) > original.lines.len()
        {
            return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                patch_path: patch_path.to_path_buf(),
                target_path: target_rel.to_owned(),
                hunk_index,
                header: hunk.header.clone(),
                target_line: Some(target_idx + 1),
                patch_line: Some(hunk.header_line),
                reason: format!(
                    "hunk range exceeds target file length ({} lines)",
                    original.lines.len()
                ),
            })));
        }

        let expected_new_start = if hunk.new_count == 0 {
            new_lines.len() + (target_idx - old_idx)
        } else {
            new_lines.len() + (target_idx - old_idx) + 1
        };
        if hunk.new_start != expected_new_start {
            return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                patch_path: patch_path.to_path_buf(),
                target_path: target_rel.to_owned(),
                hunk_index,
                header: hunk.header.clone(),
                target_line: Some(target_idx + 1),
                patch_line: Some(hunk.header_line),
                reason: format!(
                    "new range start {} does not match expected line {expected_new_start}",
                    hunk.new_start
                ),
            })));
        }

        new_lines.extend(original.lines[old_idx..target_idx].iter().cloned());

        let mut cursor = target_idx;
        let mut last_new_touched_eof = false;
        let mut saw_old_line = false;
        let mut saw_new_line = false;
        for op in &hunk.ops {
            match op {
                HunkOp::Context { patch_line, text } => {
                    saw_old_line = true;
                    saw_new_line = true;
                    let actual = &original.lines[cursor];
                    if actual != text {
                        return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                            patch_path: patch_path.to_path_buf(),
                            target_path: target_rel.to_owned(),
                            hunk_index,
                            header: hunk.header.clone(),
                            target_line: Some(cursor + 1),
                            patch_line: Some(*patch_line),
                            reason: format!(
                                "context mismatch: expected {:?}, found {:?}",
                                text, actual
                            ),
                        })));
                    }
                    new_lines.push(actual.clone());
                    cursor += 1;
                    last_new_touched_eof = cursor == original.lines.len();
                }
                HunkOp::Remove { patch_line, text } => {
                    saw_old_line = true;
                    let actual = &original.lines[cursor];
                    if actual != text {
                        return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                            patch_path: patch_path.to_path_buf(),
                            target_path: target_rel.to_owned(),
                            hunk_index,
                            header: hunk.header.clone(),
                            target_line: Some(cursor + 1),
                            patch_line: Some(*patch_line),
                            reason: format!(
                                "removed line mismatch: expected {:?}, found {:?}",
                                text, actual
                            ),
                        })));
                    }
                    cursor += 1;
                }
                HunkOp::Add { text } => {
                    saw_new_line = true;
                    new_lines.push(text.clone());
                    last_new_touched_eof = cursor == original.lines.len();
                }
            }
        }

        old_idx = cursor;
        let reaches_eof = old_idx == original.lines.len();

        if hunk.old_no_newline {
            if !reaches_eof || original.ends_with_newline {
                return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                    patch_path: patch_path.to_path_buf(),
                    target_path: target_rel.to_owned(),
                    hunk_index,
                    header: hunk.header.clone(),
                    target_line: Some(old_idx.max(1)),
                    patch_line: Some(hunk.header_line),
                    reason: "patch expected EOF without trailing newline, but target file ends with newline".to_owned(),
                })));
            }
        } else if reaches_eof && saw_old_line && !original.ends_with_newline {
            return Err(UserPatchError::HunkMismatch(Box::new(HunkMismatchDetail {
                patch_path: patch_path.to_path_buf(),
                target_path: target_rel.to_owned(),
                hunk_index,
                header: hunk.header.clone(),
                target_line: Some(old_idx.max(1)),
                patch_line: Some(hunk.header_line),
                reason: "target file lacks trailing newline, but patch omitted '\\ No newline at end of file'".to_owned(),
            })));
        }

        if reaches_eof {
            if hunk.new_no_newline {
                ends_with_newline = false;
            } else if last_new_touched_eof || (saw_new_line && original.lines.is_empty()) {
                ends_with_newline = true;
            } else if !saw_new_line && old_idx == original.lines.len() && new_lines.is_empty() {
                ends_with_newline = false;
            }
        }
    }

    if old_idx < original.lines.len() {
        new_lines.extend(original.lines[old_idx..].iter().cloned());
        ends_with_newline = original.ends_with_newline;
    } else if new_lines.is_empty() {
        ends_with_newline = false;
    }

    Ok(FileText {
        lines: new_lines,
        ends_with_newline,
    })
}

/// Helper used by tests and diagnostics to compare file names in POSIX byte order.
pub fn compare_posix_file_names(a: &OsStr, b: &OsStr) -> std::cmp::Ordering {
    a.as_encoded_bytes().cmp(b.as_encoded_bytes())
}
