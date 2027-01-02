//! Portable, atomic backup export and restore for getter user state.
//!
//! Exports and restores user-owned configuration, text-state files
//! (`etc/portage/**`, `etc/permissions`, `var/lib/portage/**`), and user-owned
//! local/generated package repositories (`repo/autogen/**`, `repo/local/**`,
//! and any non-synced local repository under `repo/<alias>/**`).
//!
//! Design guarantees:
//! - Portable `repos.conf` `location` paths: absolute paths under `data_dir`
//!   are rewritten to relative paths on export, and legacy v1 absolute
//!   `/.../repo/<alias>` locations for user-owned repos are normalized on
//!   restore.
//! - Explicit permission grants (ADR-0015): `etc/permissions` is validated on
//!   restore, but only written when the caller explicitly passes
//!   `restore_permissions: true`.
//! - Secret hygiene: URL userinfo credentials (`scheme://user:pass@host`) are
//!   stripped on export with a warning, and well-known token literals emit a
//!   warning.
//! - Atomic / rollback restore: all paths, file-vs-directory conflicts,
//!   symlinks, and file contents are validated up front under `ConfigLock`
//!   before writing a single byte; any mid-write I/O error rolls back all
//!   modified/created files.

use crate::config::MAKE_GLOBALS_REL_PATH;
use crate::config_format::{validate_and_format_for_save, ConfigFileKind};
use crate::config_ui_rpc::{
    config_classify, file_read, resolve_file_kind, resolve_safe_path, validate_relative_path,
    ConfigUiRpcError, EnvLookup,
};
use crate::text_state_store::{layout, load_repos_conf, resolve_repo_path};
use getter_core::repository::{DEFAULT_GENERATED_REPOSITORY_ALIAS, LOCAL_REPOSITORY_ALIAS};
use getter_core::RepositoryId;
use getter_storage::text_state::{ConfigLock, PackageEnvDocument, ReposConfDocument};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const BACKUP_FORMAT: &str = "upgradeall-getter-backup";
pub const BACKUP_VERSION: u32 = 2;
pub const MAX_BACKUP_BYTES: usize = 8 * 1024 * 1024;
const PERMISSIONS_REL_PATH: &str = "etc/permissions";
const PACKAGE_ENV_REL_PATH: &str = "etc/portage/package.env";

static BACKUP_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupWarning {
    pub code: String,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupBundle {
    pub format: String,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default = "default_true")]
    pub secrets_excluded: bool,
    pub files: Vec<BackupFile>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupExportResponse {
    pub bundle: BackupBundle,
    #[serde(default)]
    pub warnings: Vec<BackupWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRestoreRequest {
    pub bundle: BackupBundle,
    #[serde(default)]
    pub restore_permissions: bool,
    /// When true, removes existing config files under `etc/portage/**` and
    /// `var/lib/portage/**` (plus `etc/permissions` only when
    /// `restore_permissions` is also true) that are not present in `bundle`.
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRestoreResponse {
    pub restored: Vec<String>,
    pub skipped: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
    pub warnings: Vec<BackupWarning>,
    pub permissions_restored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    InvalidParams(String),
    InvalidBundle(String),
    InvalidPath { path: String, message: String },
    SymlinkRejected { path: String, message: String },
    Conflict { path: String, message: String },
    Validation { path: String, message: String },
    Io { path: String, message: String },
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(msg) | Self::InvalidBundle(msg) => write!(f, "{msg}"),
            Self::InvalidPath { path, message }
            | Self::SymlinkRejected { path, message }
            | Self::Conflict { path, message }
            | Self::Validation { path, message }
            | Self::Io { path, message } => write!(f, "{path}: {message}"),
        }
    }
}

impl std::error::Error for BackupError {}

impl BackupError {
    pub fn rpc_code(&self) -> i64 {
        match self {
            Self::InvalidParams(_) => -32602,
            Self::InvalidBundle(_) | Self::InvalidPath { .. } | Self::SymlinkRejected { .. } => {
                -32041
            }
            Self::Conflict { .. } => -32042,
            Self::Validation { .. } => -32043,
            Self::Io { .. } => -32040,
        }
    }

    pub fn code_str(&self) -> &'static str {
        match self {
            Self::InvalidParams(_) => "backup.invalid_params",
            Self::InvalidBundle(_) => "backup.invalid_bundle",
            Self::InvalidPath { .. } => "backup.invalid_path",
            Self::SymlinkRejected { .. } => "backup.symlink_rejected",
            Self::Conflict { .. } => "backup.conflict",
            Self::Validation { .. } => "backup.validation_failed",
            Self::Io { .. } => "backup.io_error",
        }
    }
}

impl From<ConfigUiRpcError> for BackupError {
    fn from(err: ConfigUiRpcError) -> Self {
        match err {
            ConfigUiRpcError::InvalidParams(msg) => Self::InvalidParams(msg),
            ConfigUiRpcError::InvalidPath { path, message } => Self::InvalidPath { path, message },
            ConfigUiRpcError::SymlinkRejected { path, message } => {
                Self::SymlinkRejected { path, message }
            }
            ConfigUiRpcError::UnsupportedPath { path, message } => {
                Self::InvalidPath { path, message }
            }
            ConfigUiRpcError::ReadonlyFile { path } => Self::InvalidPath {
                path,
                message: "file is read-only".to_owned(),
            },
            ConfigUiRpcError::Conflict { path, .. } => Self::Conflict {
                path,
                message: "file conflict".to_owned(),
            },
            ConfigUiRpcError::Invalid { path, diagnostics } => {
                let message = diagnostics
                    .iter()
                    .map(|d| d.message_i18n.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                Self::Validation { path, message }
            }
            ConfigUiRpcError::Advanced { path, .. } => Self::Validation {
                path,
                message: "file requires advanced editor".to_owned(),
            },
            ConfigUiRpcError::MissingPackageEnv { atom } => Self::Validation {
                path: PACKAGE_ENV_REL_PATH.to_owned(),
                message: format!("missing package.env entry for '{atom}'"),
            },
            ConfigUiRpcError::InvalidUtf8 { path } => Self::Validation {
                path,
                message: "file is not valid UTF-8".to_owned(),
            },
            ConfigUiRpcError::Io { path, message } => Self::Io { path, message },
        }
    }
}

/// Validates a relative path allowed inside a backup bundle.
pub fn validate_backup_path(raw: &str) -> Result<String, BackupError> {
    let err = |msg: &str| BackupError::InvalidPath {
        path: raw.to_owned(),
        message: msg.to_owned(),
    };
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(err("path must be non-empty"));
    }
    if raw.contains('\0') {
        return Err(err("path must not contain NUL bytes"));
    }
    if raw.contains('\\') {
        return Err(err("path must not contain backslashes"));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(err(
            "path must be relative without leading or trailing slash",
        ));
    }
    if raw.len() > 1 && raw.as_bytes()[1] == b':' {
        return Err(err("path must not contain a drive prefix"));
    }
    if raw == MAKE_GLOBALS_REL_PATH {
        return Err(err("built-in make.globals.lua is read-only"));
    }

    let segments: Vec<&str> = raw.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(err("path contains empty, '.', or '..' segment"));
    }

    if let Some(rest) = raw.strip_prefix("repo/") {
        let mut parts = rest.split('/');
        let alias = parts.next().unwrap_or("");
        if alias.parse::<RepositoryId>().is_err() {
            return Err(err("invalid repository alias under repo/"));
        }
        let remainder: Vec<&str> = parts.collect();
        if remainder.is_empty() {
            return Err(err("repo path must name a file inside the repository"));
        }
        for seg in &remainder {
            if *seg == ".git" || seg.starts_with(".autogen-transaction-") {
                return Err(err(
                    "transient or git-internal path is not allowed in backups",
                ));
            }
            if seg.starts_with('.') && seg.ends_with(".tmp") {
                return Err(err("temporary file path is not allowed in backups"));
            }
        }
        return Ok(raw.to_owned());
    }

    validate_relative_path(raw, false).map_err(BackupError::from)
}

fn is_repos_conf_path(rel: &str) -> bool {
    rel == "etc/portage/repos.conf" || rel.starts_with("etc/portage/repos.conf/")
}

fn is_credential_scannable_path(rel: &str) -> bool {
    is_repos_conf_path(rel)
        || rel == "etc/portage/make.conf"
        || rel == "etc/portage/make.conf.lua"
        || rel.starts_with("etc/portage/make.conf.d/")
        || rel == "etc/portage/mirrors"
        || rel.starts_with("etc/portage/env/")
}

/// Strips URL userinfo (`scheme://user:pass@host`) from text and returns
/// `(sanitized, redacted_count)`.
fn redact_url_userinfo(text: &str) -> (String, usize) {
    const SCHEMES: &[&str] = &[
        "https://",
        "http://",
        "ftp://",
        "socks5://",
        "socks5h://",
        "ssh://",
    ];
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut redacted = 0usize;
    let bytes = text.as_bytes();

    while cursor < text.len() {
        let rest = &text[cursor..];
        let mut next_match: Option<(usize, usize)> = None;
        for scheme in SCHEMES {
            if let Some(pos) = rest.find(scheme) {
                let candidate = (pos, scheme.len());
                if next_match.is_none_or(|best| candidate.0 < best.0) {
                    next_match = Some(candidate);
                }
            }
        }
        let Some((rel_pos, scheme_len)) = next_match else {
            out.push_str(rest);
            break;
        };
        let scheme_end = cursor + rel_pos + scheme_len;
        out.push_str(&text[cursor..scheme_end]);

        // Scan authority until whitespace, quote, '/', '?', '#', or newline.
        let mut auth_end = scheme_end;
        let mut last_at: Option<usize> = None;
        while auth_end < bytes.len() {
            let b = bytes[auth_end];
            if b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'>'
                )
            {
                break;
            }
            if b == b'@' {
                last_at = Some(auth_end);
            }
            auth_end += 1;
        }

        if let Some(at_idx) = last_at {
            if at_idx > scheme_end && at_idx + 1 < auth_end {
                redacted += 1;
                out.push_str(&text[at_idx + 1..auth_end]);
                cursor = auth_end;
                continue;
            }
        }
        out.push_str(&text[scheme_end..auth_end]);
        cursor = auth_end;
    }

    (out, redacted)
}

/// Collects URLs that carry userinfo (scheme://user:pass@host) from text,
/// keyed by the same URL with the userinfo removed.
fn credential_urls(text: &str) -> BTreeMap<String, String> {
    const SCHEMES: &[&str] = &[
        "https://",
        "http://",
        "ftp://",
        "socks5://",
        "socks5h://",
        "ssh://",
    ];
    let mut found = BTreeMap::new();
    for raw in text
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '>'))
    {
        let Some((pos, _)) = SCHEMES
            .iter()
            .filter_map(|scheme| raw.find(scheme).map(|pos| (pos, scheme.len())))
            .min()
        else {
            continue;
        };
        let url = &raw[pos..];
        let (stripped, count) = redact_url_userinfo(url);
        if count > 0 {
            found.entry(stripped).or_insert_with(|| url.to_owned());
        }
    }
    found
}

fn is_url_boundary(c: Option<char>) -> bool {
    c.is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '>'))
}

/// Restoring over the same install: export strips URL credentials, so a
/// synced private repository or an authenticated proxy would otherwise lose
/// them. When the target already has a URL with credentials whose redacted
/// form equals a credential-free URL in the backup, keep the target's
/// existing credentials. URLs that differ in any other way are left alone.
fn preserve_existing_url_credentials(
    rel_path: &str,
    incoming: &str,
    existing: &str,
    warnings: &mut Vec<BackupWarning>,
) -> String {
    if !is_credential_scannable_path(rel_path) {
        return incoming.to_owned();
    }
    let existing_urls = credential_urls(existing);
    if existing_urls.is_empty() {
        return incoming.to_owned();
    }
    let mut out = incoming.to_owned();
    let mut preserved = 0usize;
    // Longest first so a shorter URL that prefixes another is not replaced
    // inside it.
    let mut pairs: Vec<_> = existing_urls.into_iter().collect();
    pairs.sort_by_key(|(stripped, _)| std::cmp::Reverse(stripped.len()));
    for (stripped, with_credentials) in pairs {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.find(&stripped) {
            let after = &rest[pos + stripped.len()..];
            rebuilt.push_str(&rest[..pos]);
            if is_url_boundary(after.chars().next()) {
                rebuilt.push_str(&with_credentials);
                preserved += 1;
            } else {
                rebuilt.push_str(&stripped);
            }
            rest = after;
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }
    if preserved > 0 {
        warnings.push(BackupWarning {
            code: "backup.preserved_url_credentials".to_owned(),
            path: rel_path.to_owned(),
            message: format!(
                "Kept the existing URL credentials for {preserved} URL(s) in {rel_path}."
            ),
        });
    }
    out
}

fn contains_possible_secret_token(text: &str) -> bool {
    const MARKERS: &[&str] = &["ghp_", "github_pat_", "glpat-", "Bearer "];
    MARKERS.iter().any(|m| text.contains(m))
}

fn sanitize_exported_content(
    rel_path: &str,
    content: &str,
    warnings: &mut Vec<BackupWarning>,
) -> String {
    if !is_credential_scannable_path(rel_path) {
        return content.to_owned();
    }
    let (sanitized, redacted_count) = redact_url_userinfo(content);
    if redacted_count > 0 {
        warnings.push(BackupWarning {
            code: "backup.redacted_url_credentials".to_owned(),
            path: rel_path.to_owned(),
            message: format!(
                "Stripped URL credentials from {redacted_count} URL(s) in {rel_path} because backups exclude secrets."
            ),
        });
    }
    if contains_possible_secret_token(&sanitized) {
        warnings.push(BackupWarning {
            code: "backup.possible_secret_token".to_owned(),
            path: rel_path.to_owned(),
            message: format!(
                "{rel_path} appears to contain an inline token literal; move credentials to the secret store."
            ),
        });
    }
    sanitized
}

/// Rewrites absolute `location = <data_dir>/...` entries in `repos.conf` text to
/// portable relative paths on export.
fn normalize_repos_conf_for_export(data_dir: &Path, content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    for chunk in content.split_inclusive('\n') {
        let (line, newline) = match chunk.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (chunk, ""),
        };
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') && !trimmed.starts_with('[') {
            if let Some(eq_pos) = line.find('=') {
                let key = line[..eq_pos].trim();
                if key == "location" {
                    let raw_val = line[eq_pos + 1..].trim();
                    let loc_path = Path::new(raw_val);
                    if let Ok(rel) = loc_path.strip_prefix(data_dir) {
                        if !rel.as_os_str().is_empty()
                            && !rel.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            let portable = rel
                                .components()
                                .map(|c| c.as_os_str().to_string_lossy())
                                .collect::<Vec<_>>()
                                .join("/");
                            out.push_str(&line[..=eq_pos]);
                            out.push(' ');
                            out.push_str(&portable);
                            out.push_str(newline);
                            continue;
                        }
                    }
                }
            }
        }
        out.push_str(line);
        out.push_str(newline);
    }
    out
}

/// Normalizes legacy v1 absolute `location = /.../repo/<alias>` entries in
/// `repos.conf` on restore when `<alias>` is bundled under `repo/<alias>/` or
/// is a standard user-owned repo (`autogen` / `local`) pointing at `.../repo/<alias>`.
fn normalize_repos_conf_for_restore(
    rel_path: &str,
    content: &str,
    bundled_repos: &BTreeSet<String>,
    warnings: &mut Vec<BackupWarning>,
) -> String {
    let mut out = String::with_capacity(content.len());
    let mut current_section: Option<String> = None;

    for chunk in content.split_inclusive('\n') {
        let (line, newline) = match chunk.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (chunk, ""),
        };
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            current_section = Some(trimmed[1..trimmed.len() - 1].trim().to_owned());
        } else if !trimmed.starts_with('#') {
            if let Some(eq_pos) = line.find('=') {
                let key = line[..eq_pos].trim();
                if key == "location" {
                    let raw_val = line[eq_pos + 1..].trim();
                    let loc_path = Path::new(raw_val);
                    if loc_path.is_absolute() {
                        if let Some(alias) = current_section.as_deref() {
                            let expected_suffix = format!("/repo/{alias}");
                            let should_rewrite = bundled_repos.contains(alias)
                                || ((alias == DEFAULT_GENERATED_REPOSITORY_ALIAS
                                    || alias == LOCAL_REPOSITORY_ALIAS)
                                    && raw_val.ends_with(&expected_suffix));
                            if should_rewrite {
                                let portable = format!("repo/{alias}");
                                warnings.push(BackupWarning {
                                    code: "backup.normalized_repo_location".to_owned(),
                                    path: rel_path.to_owned(),
                                    message: format!(
                                        "Normalized absolute location '{raw_val}' for [{alias}] to '{portable}'."
                                    ),
                                });
                                out.push_str(&line[..=eq_pos]);
                                out.push(' ');
                                out.push_str(&portable);
                                out.push_str(newline);
                                continue;
                            }
                        }
                    }
                }
            }
        }
        out.push_str(line);
        out.push_str(newline);
    }
    out
}

fn discover_user_owned_repo_aliases(data_dir: &Path) -> BTreeSet<String> {
    let mut aliases = BTreeSet::new();
    aliases.insert(DEFAULT_GENERATED_REPOSITORY_ALIAS.to_owned());
    aliases.insert(LOCAL_REPOSITORY_ALIAS.to_owned());

    if let Ok(doc) = load_repos_conf(data_dir) {
        aliases.insert(doc.autogen_target_alias().to_owned());
        for (alias, _) in doc.ranked_repositories() {
            if let Some(section) = doc.section(alias) {
                let has_sync_uri = section
                    .attributes
                    .get("sync-uri")
                    .is_some_and(|v| !v.trim().is_empty());
                let auto_sync_yes = section.attributes.get("auto-sync").is_some_and(|v| {
                    matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1")
                });
                if !has_sync_uri && !auto_sync_yes {
                    aliases.insert(alias.to_owned());
                }
            }
        }
    }
    aliases
}

fn collect_repo_files(
    alias: &str,
    rel_prefix: &str,
    dir: &Path,
    out: &mut Vec<BackupFile>,
    warnings: &mut Vec<BackupWarning>,
) -> Result<(), BackupError> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|err| BackupError::Io {
            path: rel_prefix.to_owned(),
            message: err.to_string(),
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| BackupError::Io {
            path: rel_prefix.to_owned(),
            message: err.to_string(),
        })?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name == ".git"
            || name.starts_with(".autogen-transaction-")
            || (name.starts_with('.') && name.ends_with(".tmp"))
        {
            continue;
        }
        let full = entry.path();
        let rel = if rel_prefix.is_empty() {
            format!("repo/{alias}/{name}")
        } else {
            format!("{rel_prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&full).map_err(|err| BackupError::Io {
            path: rel.clone(),
            message: err.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            warnings.push(BackupWarning {
                code: "backup.skipped_symlink".to_owned(),
                path: rel,
                message: "Skipped symlink inside user-owned repository.".to_owned(),
            });
            continue;
        }
        if meta.file_type().is_dir() {
            collect_repo_files(alias, &rel, &full, out, warnings)?;
        } else if meta.file_type().is_file() {
            let bytes = fs::read(&full).map_err(|err| BackupError::Io {
                path: rel.clone(),
                message: err.to_string(),
            })?;
            match String::from_utf8(bytes) {
                Ok(content) => {
                    validate_backup_path(&rel)?;
                    out.push(BackupFile { path: rel, content });
                }
                Err(_) => {
                    warnings.push(BackupWarning {
                        code: "backup.skipped_non_utf8".to_owned(),
                        path: rel,
                        message: "Skipped non-UTF-8 file inside user-owned repository.".to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Exports getter user configuration, text state, permissions, hooks, and
/// user-owned local/generated repository recipes into a portable bundle.
pub fn export_backup(data_dir: &Path) -> Result<BackupExportResponse, BackupError> {
    let classified = config_classify(data_dir, None)?;
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = BTreeSet::new();

    for entry in classified.files {
        if !entry.exists || entry.is_directory {
            continue;
        }
        if entry.path == MAKE_GLOBALS_REL_PATH {
            continue;
        }
        if entry
            .reasons
            .iter()
            .any(|r| r.message_i18n.contains("symlink"))
        {
            warnings.push(BackupWarning {
                code: "backup.skipped_symlink".to_owned(),
                path: entry.path,
                message: "Skipped symlink during backup export.".to_owned(),
            });
            continue;
        }
        if validate_backup_path(&entry.path).is_err() {
            continue;
        }
        let read = file_read(data_dir, &entry.path)?;
        if !read.exists {
            continue;
        }
        let mut content = read.bytes;
        if is_repos_conf_path(&entry.path) {
            content = normalize_repos_conf_for_export(data_dir, &content);
        }
        content = sanitize_exported_content(&entry.path, &content, &mut warnings);
        if seen.insert(entry.path.clone()) {
            files.push(BackupFile {
                path: entry.path,
                content,
            });
        }
    }

    // Discover user-owned local/generated repositories under {data_dir}/repo/<alias>.
    let state_layout = layout(data_dir);
    let repo_root_ok = match fs::symlink_metadata(&state_layout.repo_root) {
        Ok(meta) => meta.file_type().is_dir() && !meta.file_type().is_symlink(),
        Err(_) => false,
    };
    if repo_root_ok {
        let doc = load_repos_conf(data_dir).ok();
        for alias in discover_user_owned_repo_aliases(data_dir) {
            if alias.parse::<RepositoryId>().is_err() {
                continue;
            }
            let expected_dir = state_layout.repo_root.join(&alias);
            let configured_loc = doc
                .as_ref()
                .and_then(|d| d.section(&alias))
                .and_then(|s| s.location());
            let resolved_dir = resolve_repo_path(data_dir, &alias, configured_loc);
            if resolved_dir != expected_dir {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&expected_dir) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }
            // Never back up git checkouts as user-owned local recipes.
            if expected_dir.join(".git").exists() {
                continue;
            }
            collect_repo_files(&alias, "", &expected_dir, &mut files, &mut warnings)?;
        }
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    // The app imports at most kMaxBackupBytes (8 MiB) of backup JSON, and the
    // Android file picker and WebDAV client use the same 8 MiB cap. Fail at
    // export instead of producing a backup that cannot be restored.
    // Measure the pretty-printed document the app writes (2-space indent),
    // including JSON escaping, so the limit matches what import checks.
    let probe = BackupBundle {
        format: BACKUP_FORMAT.to_owned(),
        version: BACKUP_VERSION,
        created_at: Some("1970-01-01T00:00:00.000000Z".to_owned()),
        secrets_excluded: true,
        files: files.clone(),
    };
    let encoded_bytes = serde_json::to_vec_pretty(&probe)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if encoded_bytes > MAX_BACKUP_BYTES {
        return Err(BackupError::InvalidBundle(format!(
            "The backup is too large ({encoded_bytes} bytes; the limit is {MAX_BACKUP_BYTES} bytes)."
        )));
    }
    let bundle = BackupBundle {
        format: BACKUP_FORMAT.to_owned(),
        version: BACKUP_VERSION,
        created_at: None,
        secrets_excluded: true,
        files,
    };
    Ok(BackupExportResponse { bundle, warnings })
}

fn restore_order_rank(path: &str) -> u8 {
    if path == PACKAGE_ENV_REL_PATH {
        0
    } else if path.starts_with("etc/portage/sets/") {
        1
    } else if is_repos_conf_path(path) {
        2
    } else if path.starts_with("repo/") {
        3
    } else if path.starts_with("etc/portage/env/") {
        5
    } else if path == "var/lib/portage/world_sets" {
        6
    } else if path == PERMISSIONS_REL_PATH {
        7
    } else {
        4
    }
}

fn check_target_path_conflicts(data_dir: &Path, rel_path: &str) -> Result<PathBuf, BackupError> {
    let mut cur = data_dir.to_path_buf();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let is_last = idx + 1 == segments.len();
        match fs::symlink_metadata(&cur) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components do not exist yet — safe.
                for rem in &segments[idx + 1..] {
                    cur.push(rem);
                }
                return Ok(cur);
            }
            Err(err) => {
                return Err(BackupError::Io {
                    path: rel_path.to_owned(),
                    message: err.to_string(),
                });
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BackupError::SymlinkRejected {
                        path: rel_path.to_owned(),
                        message: format!("symlink component rejected at '{}'", cur.display()),
                    });
                }
                if is_last {
                    if meta.file_type().is_dir() {
                        return Err(BackupError::Conflict {
                            path: rel_path.to_owned(),
                            message: "target path exists on disk as a directory".to_owned(),
                        });
                    }
                    if !meta.file_type().is_file() {
                        return Err(BackupError::Conflict {
                            path: rel_path.to_owned(),
                            message: "target path exists on disk and is not a regular file"
                                .to_owned(),
                        });
                    }
                } else if !meta.file_type().is_dir() {
                    return Err(BackupError::Conflict {
                        path: rel_path.to_owned(),
                        message: format!(
                            "parent path '{}' exists on disk as a non-directory",
                            segments[..=idx].join("/")
                        ),
                    });
                }
            }
        }
    }
    Ok(cur)
}

fn build_virtual_env_lookup(data_dir: &Path, bundle_files: &BTreeMap<String, String>) -> EnvLookup {
    if let Some(pkg_env_text) = bundle_files.get(PACKAGE_ENV_REL_PATH) {
        match PackageEnvDocument::parse(Path::new(PACKAGE_ENV_REL_PATH), pkg_env_text) {
            Ok(doc) => {
                let mut names = BTreeSet::new();
                for entry in doc.entries() {
                    for env_name in &entry.env_names {
                        names.insert(env_name.clone());
                    }
                }
                return EnvLookup::Loaded(names);
            }
            Err(err) => return EnvLookup::Unreadable(err.to_string()),
        }
    }
    crate::config_ui_rpc::load_referenced_env_names(data_dir)
}

fn atomic_write_bytes(target: &Path, rel_path: &str, bytes: &[u8]) -> Result<(), BackupError> {
    let parent = target.parent().ok_or_else(|| BackupError::InvalidPath {
        path: rel_path.to_owned(),
        message: "target path has no parent directory".to_owned(),
    })?;
    let pid = std::process::id();

    let (tmp_path, mut file) = {
        let mut attempt = 0u32;
        loop {
            let seq = BACKUP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            // A rollback target may already use the full filename limit.
            let candidate = parent.join(format!(".backup.{pid}.{seq}.tmp"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(f) => break (candidate, f),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => {
                    attempt += 1;
                }
                Err(err) => {
                    return Err(BackupError::Io {
                        path: rel_path.to_owned(),
                        message: err.to_string(),
                    });
                }
            }
        }
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(BackupError::Io {
            path: rel_path.to_owned(),
            message: err.to_string(),
        });
    }
    Ok(())
}

struct PreparedWrite {
    rel_path: String,
    full_path: PathBuf,
    bytes: Vec<u8>,
}

/// Validates and atomically restores a backup bundle into `data_dir`.
///
/// Performs all schema, path, conflict, symlink, and content validation up
/// front under `ConfigLock` before modifying any file on disk. If an I/O error
/// happens during apply, all modified files are rolled back to their previous
/// contents and newly created files/directories are removed.
pub fn restore_backup(
    data_dir: &Path,
    request: &BackupRestoreRequest,
) -> Result<BackupRestoreResponse, BackupError> {
    let bundle = &request.bundle;
    if bundle.format != BACKUP_FORMAT {
        return Err(BackupError::InvalidBundle(
            "The file is not an UpgradeAll getter backup.".to_owned(),
        ));
    }
    if bundle.version < 1 || bundle.version > BACKUP_VERSION {
        return Err(BackupError::InvalidBundle(format!(
            "Unsupported backup version: {}.",
            bundle.version
        )));
    }
    if bundle.files.is_empty() {
        return Err(BackupError::InvalidBundle(
            "The backup contains no files.".to_owned(),
        ));
    }

    let total_bytes: usize = bundle
        .files
        .iter()
        .map(|f| f.path.len() + f.content.len())
        .sum();
    if total_bytes > MAX_BACKUP_BYTES {
        return Err(BackupError::InvalidBundle(
            "The backup file is too large.".to_owned(),
        ));
    }

    // ConfigLock can create the parent directories and the lock itself.
    let lock_path = resolve_safe_path(data_dir, "var/lib/portage/.config.lock")?;
    let _lock = ConfigLock::acquire(lock_path).map_err(|err| BackupError::Io {
        path: "var/lib/portage/.config.lock".to_owned(),
        message: err.to_string(),
    })?;

    // Phase 1: Validate all paths, duplicates, internal conflicts, and on-disk conflicts.
    let mut normalized_map: BTreeMap<String, String> = BTreeMap::new();
    let mut bundled_repos: BTreeSet<String> = BTreeSet::new();
    for file in &bundle.files {
        let rel = validate_backup_path(&file.path)?;
        if normalized_map.contains_key(&rel) {
            return Err(BackupError::InvalidBundle(format!(
                "The backup lists '{rel}' twice."
            )));
        }
        if let Some(rest) = rel.strip_prefix("repo/") {
            if let Some(alias) = rest.split('/').next() {
                bundled_repos.insert(alias.to_owned());
            }
        }
        normalized_map.insert(rel, file.content.clone());
    }

    // Check internal file-vs-directory conflicts inside the bundle itself.
    let all_paths: Vec<String> = normalized_map.keys().cloned().collect();
    for (i, a) in all_paths.iter().enumerate() {
        let prefix = format!("{a}/");
        for b in &all_paths[i + 1..] {
            if b.starts_with(&prefix) {
                return Err(BackupError::Conflict {
                    path: a.clone(),
                    message: format!("bundle contains both file '{a}' and nested path '{b}'"),
                });
            }
            if !b.starts_with(a) {
                break;
            }
        }
    }

    let mut warnings = Vec::new();
    let mut skipped = Vec::new();

    // Normalize legacy absolute repo locations in repos.conf before validation.
    let repos_conf_keys: Vec<String> = normalized_map
        .keys()
        .filter(|k| is_repos_conf_path(k))
        .cloned()
        .collect();
    for key in repos_conf_keys {
        if let Some(content) = normalized_map.get(&key).cloned() {
            let rewritten =
                normalize_repos_conf_for_restore(&key, &content, &bundled_repos, &mut warnings);
            normalized_map.insert(key, rewritten);
        }
    }

    let env_lookup = build_virtual_env_lookup(data_dir, &normalized_map);

    let mut ordered_paths = all_paths;
    ordered_paths.sort_by(|a, b| {
        restore_order_rank(a)
            .cmp(&restore_order_rank(b))
            .then_with(|| a.cmp(b))
    });

    let mut prepared: Vec<PreparedWrite> = Vec::with_capacity(ordered_paths.len());
    let mut permissions_restored = false;

    for rel in &ordered_paths {
        let content = &normalized_map[rel];
        let full_path = check_target_path_conflicts(data_dir, rel)?;

        let final_text =
            if rel.starts_with("repo/") {
                content.clone()
            } else {
                let (kind, _) = resolve_file_kind(rel, &env_lookup)?;
                if !kind.is_user_editable() {
                    return Err(BackupError::InvalidPath {
                        path: rel.clone(),
                        message: "file is read-only".to_owned(),
                    });
                }
                let validated = validate_and_format_for_save(kind, Path::new(rel), content)
                    .map_err(|err| BackupError::Validation {
                        path: rel.clone(),
                        message: if err.diagnostics.is_empty() {
                            err.code.to_owned()
                        } else {
                            err.diagnostics
                                .iter()
                                .map(|d| d.message_i18n.as_str())
                                .collect::<Vec<_>>()
                                .join("; ")
                        },
                    })?;
                // Validate repos.conf structurally as well when restoring repos.conf.
                if kind == ConfigFileKind::ReposConf {
                    ReposConfDocument::parse(Path::new(rel), &validated.formatted).map_err(
                        |err| BackupError::Validation {
                            path: rel.clone(),
                            message: err.to_string(),
                        },
                    )?;
                }
                validated.formatted
            };

        let final_text = match fs::read_to_string(&full_path) {
            Ok(existing) => {
                preserve_existing_url_credentials(rel, &final_text, &existing, &mut warnings)
            }
            Err(_) => final_text,
        };

        if rel == PERMISSIONS_REL_PATH && request.restore_permissions {
            let existing = fs::read_to_string(&full_path).unwrap_or_default();
            if let Err(id) =
                crate::config_ui_rpc::reject_new_local_only_grants(&existing, &final_text)
            {
                return Err(BackupError::Validation {
                    path: rel.clone(),
                    message: format!(
                        "execution permission '{id}' cannot be restored from a backup; grant it explicitly locally"
                    ),
                });
            }
        }

        if rel == PERMISSIONS_REL_PATH && request.restore_permissions {
            let existing = fs::read_to_string(&full_path).unwrap_or_default();
            if let Err(id) = crate::config_ui_rpc::reject_new_command_grants(&existing, &final_text)
            {
                return Err(BackupError::Validation {
                    path: rel.clone(),
                    message: format!(
                        "command permission '{id}' cannot be restored from a backup; grant it locally with `getter permissions grant`"
                    ),
                });
            }
        }

        if rel == PERMISSIONS_REL_PATH && !request.restore_permissions {
            skipped.push(rel.clone());
            warnings.push(BackupWarning {
                code: "backup.permissions_skipped".to_owned(),
                path: rel.clone(),
                message: "Skipped etc/permissions because restore_permissions was not explicitly confirmed.".to_owned(),
            });
            continue;
        }
        if rel == PERMISSIONS_REL_PATH {
            permissions_restored = true;
        }

        prepared.push(PreparedWrite {
            rel_path: rel.clone(),
            full_path,
            bytes: final_text.into_bytes(),
        });
    }

    // Phase 2: Snapshot existing files and apply atomically with rollback on error.
    let candidates = if request.replace {
        collect_replaceable_config_files(data_dir, request.restore_permissions)?
    } else {
        Vec::new()
    };
    let mut snapshots: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut restored: Vec<String> = Vec::with_capacity(prepared.len());
    let mut removed: Vec<String> = Vec::new();

    let apply_result: Result<(), BackupError> = (|| {
        for item in &prepared {
            // Snapshot current file state if it exists.
            let prev = match fs::symlink_metadata(&item.full_path) {
                Ok(meta) if meta.file_type().is_file() => {
                    let existing = fs::read(&item.full_path).map_err(|err| BackupError::Io {
                        path: item.rel_path.clone(),
                        message: err.to_string(),
                    })?;
                    if existing == item.bytes {
                        restored.push(item.rel_path.clone());
                        continue;
                    }
                    Some(existing)
                }
                Ok(_) => {
                    return Err(BackupError::Conflict {
                        path: item.rel_path.clone(),
                        message: "target path changed to a non-regular file during restore"
                            .to_owned(),
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(BackupError::Io {
                        path: item.rel_path.clone(),
                        message: err.to_string(),
                    });
                }
            };

            // Create missing parent directories, recording each newly created one for rollback.
            if let Some(parent) = item.full_path.parent() {
                if let Ok(rel_parent) = parent.strip_prefix(data_dir) {
                    let mut cur = data_dir.to_path_buf();
                    for comp in rel_parent.components() {
                        cur.push(comp);
                        match fs::symlink_metadata(&cur) {
                            Ok(meta) if meta.file_type().is_dir() => {}
                            Ok(_) => {
                                return Err(BackupError::Conflict {
                                    path: item.rel_path.clone(),
                                    message: format!(
                                        "parent '{}' is not a directory",
                                        cur.display()
                                    ),
                                });
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                fs::create_dir(&cur).map_err(|err| BackupError::Io {
                                    path: item.rel_path.clone(),
                                    message: err.to_string(),
                                })?;
                                created_dirs.push(cur.clone());
                            }
                            Err(err) => {
                                return Err(BackupError::Io {
                                    path: item.rel_path.clone(),
                                    message: err.to_string(),
                                });
                            }
                        }
                    }
                }
            }

            atomic_write_bytes(&item.full_path, &item.rel_path, &item.bytes)?;
            snapshots.push((item.full_path.clone(), prev));
            restored.push(item.rel_path.clone());
        }
        if request.replace {
            let keep: std::collections::BTreeSet<&str> =
                prepared.iter().map(|p| p.rel_path.as_str()).collect();
            for (rel, full) in candidates {
                if keep.contains(rel.as_str()) {
                    continue;
                }
                let existing = fs::read(&full).map_err(|err| BackupError::Io {
                    path: rel.clone(),
                    message: err.to_string(),
                })?;
                fs::remove_file(&full).map_err(|err| BackupError::Io {
                    path: rel.clone(),
                    message: err.to_string(),
                })?;
                snapshots.push((full, Some(existing)));
                removed.push(rel);
            }
            removed.sort();
        }
        Ok(())
    })();

    if let Err(err) = apply_result {
        // Roll back in reverse order. Keep trying after the first rollback error.
        let mut rollback_error = None;
        for (path, prev) in snapshots.into_iter().rev() {
            let result = match prev {
                Some(bytes) => atomic_write_bytes(&path, &path.to_string_lossy(), &bytes),
                None => fs::remove_file(&path).map_err(|e| BackupError::Io {
                    path: path.display().to_string(),
                    message: e.to_string(),
                }),
            };
            if let Err(failure) = result {
                rollback_error.get_or_insert(failure);
            }
        }
        for dir in created_dirs.into_iter().rev() {
            let _ = fs::remove_dir(&dir);
        }
        if let Some(failure) = rollback_error {
            return Err(BackupError::Io {
                path: data_dir.display().to_string(),
                message: format!("{err}; rollback incomplete: {failure}"),
            });
        }
        return Err(err);
    }

    // Rollback needs the original parent directories until every removal succeeds.
    for rel in &removed {
        prune_empty_config_parents(data_dir, &data_dir.join(rel));
    }
    Ok(BackupRestoreResponse {
        restored,
        skipped,
        removed,
        warnings,
        permissions_restored,
    })
}

fn cleanup_file_type(path: &Path, rel: &str) -> Result<Option<fs::FileType>, BackupError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(BackupError::Io {
            path: rel.to_owned(),
            message: err.to_string(),
        }),
    }
}

fn collect_replaceable_config_files(
    data_dir: &Path,
    include_permissions: bool,
) -> Result<Vec<(String, PathBuf)>, BackupError> {
    // Reject linked ancestors, but skip unselected links at the leaves just
    // like links inside either tree.
    let etc = resolve_safe_path(data_dir, "etc")?;
    let var_lib = resolve_safe_path(data_dir, "var/lib")?;
    let mut out = Vec::new();
    for (root_rel, root_dir) in [
        ("etc/portage", etc.join("portage")),
        ("var/lib/portage", var_lib.join("portage")),
    ] {
        if cleanup_file_type(&root_dir, root_rel)?.is_some_and(|kind| kind.is_dir()) {
            collect_regular_files_under(&root_dir, root_rel, &mut out)?;
        }
    }
    if include_permissions {
        let perm_path = etc.join("permissions");
        if cleanup_file_type(&perm_path, PERMISSIONS_REL_PATH)?.is_some_and(|kind| kind.is_file()) {
            out.push((PERMISSIONS_REL_PATH.to_owned(), perm_path));
        }
    }
    Ok(out)
}

fn collect_regular_files_under(
    dir: &Path,
    rel_prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), BackupError> {
    let entries = fs::read_dir(dir).map_err(|err| BackupError::Io {
        path: rel_prefix.to_owned(),
        message: err.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| BackupError::Io {
            path: rel_prefix.to_owned(),
            message: err.to_string(),
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        // Skip temporary files and lock files.
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let rel = format!("{rel_prefix}/{name_str}");
        let Some(kind) = cleanup_file_type(&path, &rel)? else {
            continue;
        };
        if kind.is_dir() {
            collect_regular_files_under(&path, &rel, out)?;
        } else if kind.is_file() && validate_backup_path(&rel).is_ok() {
            out.push((rel, path));
        }
    }
    Ok(())
}

fn prune_empty_config_parents(data_dir: &Path, file_path: &Path) {
    let stop_roots = [
        data_dir.join("etc/portage"),
        data_dir.join("var/lib/portage"),
    ];
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if stop_roots.iter().any(|root| root == dir) || dir == data_dir {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str, data: Option<Value>) -> String {
    let mut err = json!({
        "code": code,
        "message": message,
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": err,
    })
    .to_string()
}

fn backup_rpc_error(id: Option<Value>, err: BackupError) -> String {
    let code = err.rpc_code();
    let kind = err.code_str();
    let msg = err.to_string();
    rpc_error(id, code, &msg, Some(json!({ "code": kind })))
}

/// Handles `backup.export` and `backup.restore` JSON-RPC 2.0 requests.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(v) => v,
        Err(err) => {
            return rpc_error(None, -32700, &format!("parse error: {err}"), None);
        }
    };
    let id = value.get("id").cloned();
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "backup.export" => match export_backup(data_dir) {
            Ok(resp) => match serde_json::to_value(resp) {
                Ok(v) => rpc_result(id, v),
                Err(err) => rpc_error(id, -32603, &err.to_string(), None),
            },
            Err(err) => backup_rpc_error(id, err),
        },
        "backup.restore" => {
            let req: BackupRestoreRequest = match serde_json::from_value(params) {
                Ok(r) => r,
                Err(err) => {
                    return rpc_error(
                        id,
                        -32602,
                        &format!("invalid backup.restore params: {err}"),
                        None,
                    );
                }
            };
            match restore_backup(data_dir, &req) {
                Ok(resp) => match serde_json::to_value(resp) {
                    Ok(v) => rpc_result(id, v),
                    Err(err) => rpc_error(id, -32603, &err.to_string(), None),
                },
                Err(err) => backup_rpc_error(id, err),
            }
        }
        _ => rpc_error(id, -32601, "method not found", None),
    }
}
