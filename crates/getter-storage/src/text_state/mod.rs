//! Portage-style plain-text state parsers, validators, and lossless writers.
//!
//! This module implements the file layout, atom syntax, structured comment
//! annotations, and round-trip writers described in `docs/design/text-state.md`.
//! `etc/permissions` stays outside this layout in `getter-operations`.

pub mod annotations;
pub mod atom;
pub mod migration;
pub mod package_config;
pub mod repos_conf;
pub mod vdb;
pub mod world;

pub use annotations::{
    AnnotationBlock, ParsedTag, SetAnnotations, FAVORITE_TAG, NOTE_PREFIX, PIN_VERSION_PREFIX,
    SET_NOTE_PREFIX, SET_TAGS_PREFIX, TAGS_PREFIX,
};
pub use atom::{Atom, VersionOp};
pub use migration::{
    has_autogen_committed_stamp, has_migration_stamp, migrate_autogen_transaction_commits,
    migrate_main_db_to_text_state, migration_report_path, migration_stamp_path,
    remove_autogen_committed_stamp, text_state_report_path, text_state_stamp_path,
    write_autogen_committed_stamp, write_migration_record_stamp, MigrationError, MigrationOptions,
    MigrationOutcome, MigrationPriorityConflict, MigrationReport, SkippedTaskCounts,
    AUTOGEN_COMMITTED_STAMP_FILE, AUTOGEN_TRANSACTION_DIR_PREFIX, TEXT_STATE_MIGRATION_ID,
};
pub use package_config::{
    parse_keyword_action, parse_keyword_token, parse_license_action, parse_use_action,
    validate_env_name, validate_license_token, validate_mirror_group_name, validate_mirror_uri,
    validate_use_flag, AcceptKeywordsDocument, AcceptKeywordsEntry, AtomListDocument,
    AtomListEntry, KeywordAction, KeywordSet, KeywordToken, LicenseAction, MirrorsDocument,
    MirrorsEntry, PackageEnvDocument, PackageEnvEntry, PackageLicenseDocument, PackageLicenseEntry,
    PackageMaskState, PackageUseDocument, PackageUseEntry, UseAction, UseFlagSet,
    GITHUB_MIRROR_GROUP,
};
pub use repos_conf::{
    default_priority_for_alias, resolve_migration_priority, resolve_repository_winner,
    PriorityConflict, PrioritySource, ReposConfDocument, ReposConfEntry, ReposConfSection,
    ResolvedPriority, AUTOGEN_TARGET_MARKER, DEFAULT_SECTION_NAME,
};
pub use vdb::{
    format_utc_rfc3339, list_vdb_entries, load_vdb_entry, remove_vdb_entry, upsert_vdb_entry,
    validate_vdb_package_id, vdb_record_path, VdbArtifact, VdbRecord, VAR_DB_PKG_DIR,
    VDB_RECORD_FILE_NAME,
};
pub use world::{
    resolve_world_selection, SetDocument, SetEntry, WorldDocument, WorldEntry, WorldSelection,
    WorldSetsDocument, AUTOGEN_SET_NAME, DISABLED_SET_NAME,
};

use fs2::FileExt;
use getter_core::repository::REPOSITORY_ROOT_DIR;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const ETC_PORTAGE_DIR: &str = "etc/portage";
pub const VAR_LIB_PORTAGE_DIR: &str = "var/lib/portage";
pub const MIGRATIONS_DIR: &str = "var/lib/getter/migrations";
pub const VDB_DIR: &str = vdb::VAR_DB_PKG_DIR;
pub const CONFIG_LOCK_FILE: &str = ".config.lock";

pub const REPOS_CONF_NAME: &str = "repos.conf";
pub const PACKAGE_MASK_NAME: &str = "package.mask";
pub const PACKAGE_UNMASK_NAME: &str = "package.unmask";
pub const PACKAGE_ACCEPT_KEYWORDS_NAME: &str = "package.accept_keywords";
pub const PACKAGE_KEYWORDS_NAME: &str = "package.keywords";
pub const PACKAGE_USE_NAME: &str = "package.use";
pub const PACKAGE_ENV_NAME: &str = "package.env";
pub const PACKAGE_LICENSE_NAME: &str = "package.license";
pub const MIRRORS_NAME: &str = "mirrors";
pub const SETS_DIR_NAME: &str = "sets";
pub const WORLD_FILE_NAME: &str = "world";
pub const WORLD_SETS_FILE_NAME: &str = "world_sets";

/// Errors produced when reading, parsing, validating, or writing Portage-style
/// text state files.
#[derive(Debug, thiserror::Error)]
pub enum TextStateError {
    #[error("failed to read text state at {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write text state at {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to acquire config lock at {path}: {source}")]
    Lock {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid text state {path}:{line}: {reason}")]
    Parse {
        path: PathBuf,
        line: usize,
        reason: String,
    },
    #[error("invalid text state {path}:{line}: {reason}")]
    Validation {
        path: PathBuf,
        line: usize,
        reason: String,
    },
    #[error("text state entry index {index} out of bounds (len {len})")]
    IndexOutOfBounds { index: usize, len: usize },
}

impl TextStateError {
    pub(crate) fn parse(path: impl Into<PathBuf>, line: usize, reason: impl Into<String>) -> Self {
        Self::Parse {
            path: path.into(),
            line,
            reason: reason.into(),
        }
    }

    pub(crate) fn validation(
        path: impl Into<PathBuf>,
        line: usize,
        reason: impl Into<String>,
    ) -> Self {
        Self::Validation {
            path: path.into(),
            line,
            reason: reason.into(),
        }
    }
}

/// Canonical paths for Portage-style text state under a getter data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextStateLayout {
    pub root: PathBuf,
    pub etc_portage: PathBuf,
    pub var_lib_portage: PathBuf,
    pub repos_conf: PathBuf,
    pub package_mask: PathBuf,
    pub package_unmask: PathBuf,
    pub package_accept_keywords: PathBuf,
    pub package_keywords: PathBuf,
    pub package_use: PathBuf,
    pub package_env: PathBuf,
    pub package_license: PathBuf,
    pub mirrors: PathBuf,
    pub sets_dir: PathBuf,
    pub world: PathBuf,
    pub world_sets: PathBuf,
    pub config_lock: PathBuf,
    pub var_db_pkg: PathBuf,
    pub migrations_dir: PathBuf,
    pub repo_root: PathBuf,
}

impl TextStateLayout {
    pub fn new(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        let etc_portage = root.join(ETC_PORTAGE_DIR);
        let var_lib_portage = root.join(VAR_LIB_PORTAGE_DIR);
        Self {
            repos_conf: etc_portage.join(REPOS_CONF_NAME),
            package_mask: etc_portage.join(PACKAGE_MASK_NAME),
            package_unmask: etc_portage.join(PACKAGE_UNMASK_NAME),
            package_accept_keywords: etc_portage.join(PACKAGE_ACCEPT_KEYWORDS_NAME),
            package_keywords: etc_portage.join(PACKAGE_KEYWORDS_NAME),
            package_use: etc_portage.join(PACKAGE_USE_NAME),
            package_env: etc_portage.join(PACKAGE_ENV_NAME),
            package_license: etc_portage.join(PACKAGE_LICENSE_NAME),
            mirrors: etc_portage.join(MIRRORS_NAME),
            sets_dir: etc_portage.join(SETS_DIR_NAME),
            world: var_lib_portage.join(WORLD_FILE_NAME),
            world_sets: var_lib_portage.join(WORLD_SETS_FILE_NAME),
            config_lock: var_lib_portage.join(CONFIG_LOCK_FILE),
            var_db_pkg: root.join(VAR_DB_PKG_DIR),
            migrations_dir: root.join(MIGRATIONS_DIR),
            repo_root: root.join(REPOSITORY_ROOT_DIR),
            etc_portage,
            var_lib_portage,
            root,
        }
    }

    pub fn set_path(&self, name: &str) -> PathBuf {
        self.sets_dir.join(name)
    }
}

/// Advisory `flock` guard on `{data-dir}/var/lib/portage/.config.lock`.
pub struct ConfigLock {
    file: File,
}

impl ConfigLock {
    pub fn acquire(lock_path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        Self::lock(lock_path.as_ref(), FileExt::lock_exclusive)
    }

    /// Return an error instead of waiting for a concurrent writer.
    pub fn try_acquire(lock_path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        Self::lock(lock_path.as_ref(), FileExt::try_lock_exclusive)
    }

    fn lock(
        path: &Path,
        acquire: fn(&File) -> std::io::Result<()>,
    ) -> Result<Self, TextStateError> {
        if let Some(parent) = path.parent() {
            getter_core::private_dirs::create_dir_all(parent).map_err(|source| {
                TextStateError::Lock {
                    path: parent.to_path_buf(),
                    source,
                }
            })?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(|source| TextStateError::Lock {
                path: path.to_path_buf(),
                source,
            })?;
        acquire(&file).map_err(|source| TextStateError::Lock {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(Self { file })
    }
}

impl Drop for ConfigLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// A single source file loaded from a Portage file-or-directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedTextFile {
    pub path: PathBuf,
    pub content: String,
}

/// Returns `true` if a directory member name should be skipped per Portage rules
/// (names beginning with `.` or ending with `~`).
pub fn is_ignored_portage_member(file_name: &str) -> bool {
    file_name.starts_with('.') || file_name.ends_with('~')
}

/// Loads either a single regular file or every non-ignored regular file inside
/// a directory, sorted lexically by file name. Missing paths return an empty
/// vector.
pub fn load_portage_entry(path: impl AsRef<Path>) -> Result<Vec<LoadedTextFile>, TextStateError> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let metadata = fs::metadata(path).map_err(|source| TextStateError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.is_file() {
        let content = fs::read_to_string(path).map_err(|source| TextStateError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        return Ok(vec![LoadedTextFile {
            path: path.to_path_buf(),
            content,
        }]);
    }
    if metadata.is_dir() {
        let mut members: Vec<(String, PathBuf)> = Vec::new();
        let read_dir = fs::read_dir(path).map_err(|source| TextStateError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        for entry in read_dir {
            let entry = entry.map_err(|source| TextStateError::Read {
                path: path.to_path_buf(),
                source,
            })?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if is_ignored_portage_member(name_str) {
                continue;
            }
            let entry_path = entry.path();
            let entry_meta = fs::metadata(&entry_path).map_err(|source| TextStateError::Read {
                path: entry_path.clone(),
                source,
            })?;
            if entry_meta.is_file() {
                members.push((name_str.to_owned(), entry_path));
            }
        }
        members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut files = Vec::with_capacity(members.len());
        for (_, member_path) in members {
            let content =
                fs::read_to_string(&member_path).map_err(|source| TextStateError::Read {
                    path: member_path.clone(),
                    source,
                })?;
            files.push(LoadedTextFile {
                path: member_path,
                content,
            });
        }
        return Ok(files);
    }
    Err(TextStateError::validation(
        path,
        0,
        "expected a regular file or directory",
    ))
}

/// Loads from either a file path or a directory path, rejecting coexistence
/// when both exist simultaneously.
pub fn load_portage_entry_pair(
    file_path: impl AsRef<Path>,
    dir_path: impl AsRef<Path>,
) -> Result<Vec<LoadedTextFile>, TextStateError> {
    let file_path = file_path.as_ref();
    let dir_path = dir_path.as_ref();
    let file_exists = file_path.exists();
    let dir_exists = dir_path.exists();
    if file_exists && dir_exists {
        return Err(TextStateError::validation(
            file_path,
            0,
            format!(
                "both {} and {} exist; keep only the file or the directory",
                file_path.display(),
                dir_path.display()
            ),
        ));
    }
    if file_exists {
        let meta = fs::metadata(file_path).map_err(|source| TextStateError::Read {
            path: file_path.to_path_buf(),
            source,
        })?;
        if !meta.is_file() {
            return Err(TextStateError::validation(
                file_path,
                0,
                "expected a regular file",
            ));
        }
        return load_portage_entry(file_path);
    }
    if dir_exists {
        let meta = fs::metadata(dir_path).map_err(|source| TextStateError::Read {
            path: dir_path.to_path_buf(),
            source,
        })?;
        if !meta.is_dir() {
            return Err(TextStateError::validation(
                dir_path,
                0,
                "expected a directory",
            ));
        }
        return load_portage_entry(dir_path);
    }
    Ok(Vec::new())
}

/// Writes `contents` atomically via a same-directory temporary file, `fsync`,
/// and `rename`.
pub fn atomic_write(path: impl AsRef<Path>, contents: &str) -> Result<(), TextStateError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        getter_core::private_dirs::create_dir_all(parent).map_err(|source| {
            TextStateError::Write {
                path: parent.to_path_buf(),
                source,
            }
        })?;
    }
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id()
    );
    let tmp = path.with_file_name(tmp_name);
    let write_result = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(TextStateError::Write {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Joins lines for writing, adding a trailing newline if non-empty.
pub(crate) fn join_lines(lines: &[String]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Splits input text into lines, stripping an optional trailing `\r` per line.
pub(crate) fn split_lines(content: &str) -> impl Iterator<Item = (usize, &str)> {
    content
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.strip_suffix('\r').unwrap_or(line)))
}
