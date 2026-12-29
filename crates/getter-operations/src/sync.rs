//! Live repository sync engine wired to `repo.postsync.d` and `postsync.d` hooks.
//!
//! Implements `sync-type = git` using `std::process::Command::new("git")` with
//! explicit argv (never a shell), strict URI/path validation, deterministic
//! lexicographical ordering, partial-failure isolation, `PORTAGE_LOGDIR/sync/`
//! persistence, and clean `#[cfg(feature = "lua")]` gating for sync hooks.

use crate::hooks::{
    append_runtime_log_line, resolve_portage_logdir, PostsyncOutcome, RepoPostsyncOutcome,
    RepoSyncEvent, SyncHookPhaseStatus, SyncHooksOutcome,
};
use getter_core::RepositoryId;
use getter_storage::text_state::repos_conf::validate_git_branch_name;
use getter_storage::text_state::{ReposConfDocument, TextStateError, TextStateLayout};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Structured JSON-RPC error code for `repo.sync` config/load failures.
pub const SYNC_ERROR_RPC_CODE: i64 = -32005;
const INVALID_PARAMS_RPC_CODE: i64 = -32602;
const METHOD_NOT_FOUND_RPC_CODE: i64 = -32601;

pub const CODE_SYNC_INVALID_PARAMS: &str = "repo.sync.invalid_params";
pub const CODE_SYNC_CONFIG_ERROR: &str = "repo.sync.config_error";
pub const CODE_SYNC_REPO_NOT_FOUND: &str = "repo.sync.repo_not_found";
pub const CODE_SYNC_UNSUPPORTED_TYPE: &str = "repo.sync.unsupported_type";
pub const CODE_SYNC_UNSAFE_URI: &str = "repo.sync.unsafe_uri";
pub const CODE_SYNC_UNSAFE_LOCATION: &str = "repo.sync.unsafe_location";
pub const CODE_SYNC_GIT_FAILED: &str = "repo.sync.git_failed";
pub const CODE_SYNC_INVALID_BRANCH: &str = "repo.sync.invalid_branch";

/// Structured JSON-RPC error code for `repo.packages` failures.
pub const PACKAGES_ERROR_RPC_CODE: i64 = -32006;
pub const CODE_PACKAGES_INVALID_PARAMS: &str = "repo.packages.invalid_params";
pub const CODE_PACKAGES_CONFIG_ERROR: &str = "repo.packages.config_error";
pub const CODE_PACKAGES_REPO_NOT_FOUND: &str = "repo.packages.repo_not_found";
pub const CODE_PACKAGES_UNSAFE_LOCATION: &str = "repo.packages.unsafe_location";
pub const CODE_PACKAGES_READ_FAILED: &str = "repo.packages.read_failed";

/// Request passed to a [`RepoSyncBackend`] for a single repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoSyncRequest<'a> {
    pub repo: &'a str,
    pub sync_type: &'a str,
    pub sync_uri: &'a str,
    pub location: &'a Path,
    /// Optional `sync-git-branch`. `None` preserves the default-branch behavior.
    pub sync_git_branch: Option<&'a str>,
}

/// Result returned by a [`RepoSyncBackend`] after syncing a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSyncBackendOutcome {
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_rev: Option<String>,
}

/// Structured backend error for a single repository sync attempt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepoSyncBackendError {
    #[error("unsupported sync-type '{sync_type}' for repository '{repo}'")]
    UnsupportedSyncType { repo: String, sync_type: String },
    #[error("unsafe sync-uri for repository '{repo}': {reason}")]
    UnsafeUri { repo: String, reason: String },
    #[error("unsafe repository location '{location}' for repository '{repo}': {reason}")]
    UnsafeLocation {
        repo: String,
        location: PathBuf,
        reason: String,
    },
    #[error("git sync failed for repository '{repo}': {message}")]
    Failed { repo: String, message: String },
    #[error("invalid sync-git-branch for repository '{repo}': {reason}")]
    InvalidBranch { repo: String, reason: String },
}

impl RepoSyncBackendError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedSyncType { .. } => CODE_SYNC_UNSUPPORTED_TYPE,
            Self::UnsafeUri { .. } => CODE_SYNC_UNSAFE_URI,
            Self::UnsafeLocation { .. } => CODE_SYNC_UNSAFE_LOCATION,
            Self::Failed { .. } => CODE_SYNC_GIT_FAILED,
            Self::InvalidBranch { .. } => CODE_SYNC_INVALID_BRANCH,
        }
    }
}

/// Top-level error when `repos.conf` cannot be loaded or request parameters are invalid.
#[derive(Debug, thiserror::Error)]
pub enum RepoSyncError {
    #[error("invalid repo sync parameters: {0}")]
    InvalidParams(String),
    #[error("failed to load repos.conf: {0}")]
    Config(#[from] TextStateError),
}

/// Pluggable backend for syncing a single repository.
pub trait RepoSyncBackend {
    fn sync_repo(
        &self,
        request: &RepoSyncRequest<'_>,
    ) -> Result<RepoSyncBackendOutcome, RepoSyncBackendError>;
}

/// Per-repository sync outcome inside [`RepoSyncReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RepoSyncEntryStatus {
    Synced {
        changed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pre_rev: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        post_rev: Option<String>,
    },
    Skipped {
        reason: String,
    },
    Failed {
        code: String,
        error: String,
    },
}

/// Report entry for one repository processed during `repo.sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSyncEntryReport {
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<PathBuf>,
    #[serde(flatten)]
    pub outcome: RepoSyncEntryStatus,
}

/// Summary of sync hook execution (`repo.postsync.d` and `postsync.d`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSyncHooksSummary {
    pub executed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<SyncHooksOutcome>,
}

/// Structured report returned by [`sync_repositories`] / `repo.sync` / `getter repo sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSyncReport {
    pub repo_results: Vec<RepoSyncEntryReport>,
    pub changed_repos: Vec<String>,
    pub sync_hooks: RepoSyncHooksSummary,
}

/// Default backend implementing `sync-type = git` via `/usr/bin/git` / `git` on `PATH`.
#[derive(Debug, Clone, Default)]
pub struct GitCliSyncBackend;

impl GitCliSyncBackend {
    pub fn new() -> Self {
        Self
    }
}

impl RepoSyncBackend for GitCliSyncBackend {
    fn sync_repo(
        &self,
        request: &RepoSyncRequest<'_>,
    ) -> Result<RepoSyncBackendOutcome, RepoSyncBackendError> {
        if !request.sync_type.eq_ignore_ascii_case("git") {
            return Err(RepoSyncBackendError::UnsupportedSyncType {
                repo: request.repo.to_owned(),
                sync_type: request.sync_type.to_owned(),
            });
        }
        validate_git_sync_uri(request.repo, request.sync_uri)?;
        validate_location_path(request.repo, request.location, None)?;
        let branch = match request.sync_git_branch.map(str::trim) {
            Some("") | None => None,
            Some(branch) => {
                validate_git_branch_name(branch).map_err(|reason| {
                    RepoSyncBackendError::InvalidBranch {
                        repo: request.repo.to_owned(),
                        reason: reason.to_owned(),
                    }
                })?;
                Some(branch)
            }
        };

        let exists = fs::symlink_metadata(request.location).is_ok();
        if !exists {
            if let Some(parent) = request.location.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|err| RepoSyncBackendError::Failed {
                        repo: request.repo.to_owned(),
                        message: format!(
                            "failed to create parent directory '{}': {err}",
                            parent.display()
                        ),
                    })?;
                }
            }
            clone_git_repo(request.repo, request.sync_uri, request.location, branch)?;
            let post_rev = git_rev_parse_head(request.location).ok().flatten();
            return Ok(RepoSyncBackendOutcome {
                changed: true,
                pre_rev: None,
                post_rev,
            });
        }

        let meta =
            fs::symlink_metadata(request.location).map_err(|err| RepoSyncBackendError::Failed {
                repo: request.repo.to_owned(),
                message: format!("failed to stat '{}': {err}", request.location.display()),
            })?;
        if meta.file_type().is_symlink() {
            return Err(RepoSyncBackendError::UnsafeLocation {
                repo: request.repo.to_owned(),
                location: request.location.to_path_buf(),
                reason: "repository location must not be a symlink".to_owned(),
            });
        }
        if !meta.is_dir() {
            return Err(RepoSyncBackendError::Failed {
                repo: request.repo.to_owned(),
                message: format!(
                    "repository location '{}' exists and is not a directory",
                    request.location.display()
                ),
            });
        }

        if is_empty_dir(request.location).unwrap_or(false) {
            clone_git_repo(request.repo, request.sync_uri, request.location, branch)?;
            let post_rev = git_rev_parse_head(request.location).ok().flatten();
            return Ok(RepoSyncBackendOutcome {
                changed: true,
                pre_rev: None,
                post_rev,
            });
        }

        if !is_git_worktree(request.location) {
            return Err(RepoSyncBackendError::Failed {
                repo: request.repo.to_owned(),
                message: format!(
                    "repository location '{}' is not a git work tree",
                    request.location.display()
                ),
            });
        }

        let pre_rev = git_rev_parse_head(request.location).map_err(|message| {
            RepoSyncBackendError::Failed {
                repo: request.repo.to_owned(),
                message,
            }
        })?;

        if let Some(branch) = branch {
            sync_git_branch(request.repo, request.location, request.sync_uri, branch)?;
        } else {
            run_git(
                request.repo,
                [
                    "-C",
                    &path_str(request.repo, request.location)?,
                    "-c",
                    "protocol.ext.allow=never",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "fetch",
                    "--prune",
                    "--",
                    request.sync_uri,
                ],
            )?;

            let fetch_head = git_rev_parse_ref(request.location, "FETCH_HEAD")
                .ok()
                .flatten();
            if fetch_head.is_some() {
                run_git(
                    request.repo,
                    [
                        "-C",
                        &path_str(request.repo, request.location)?,
                        "-c",
                        "protocol.ext.allow=never",
                        "-c",
                        "core.hooksPath=/dev/null",
                        "merge",
                        "--ff-only",
                        "FETCH_HEAD",
                    ],
                )?;
            }
        }

        let post_rev = git_rev_parse_head(request.location).map_err(|message| {
            RepoSyncBackendError::Failed {
                repo: request.repo.to_owned(),
                message,
            }
        })?;
        let changed = pre_rev != post_rev;
        Ok(RepoSyncBackendOutcome {
            changed,
            pre_rev,
            post_rev,
        })
    }
}

/// Validates a git `sync-uri` against option injection, control characters,
/// `ext::` remote helpers, and unsupported non-git URL schemes.
pub fn validate_git_sync_uri(repo: &str, raw_uri: &str) -> Result<(), RepoSyncBackendError> {
    let err = |reason: &str| RepoSyncBackendError::UnsafeUri {
        repo: repo.to_owned(),
        reason: reason.to_owned(),
    };
    if raw_uri.is_empty() || raw_uri.trim().is_empty() {
        return Err(err("sync-uri must not be empty"));
    }
    if raw_uri != raw_uri.trim() {
        return Err(err("sync-uri must not have leading or trailing whitespace"));
    }
    if raw_uri
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(err(
            "sync-uri must not contain whitespace or control characters",
        ));
    }
    if raw_uri.starts_with('-') {
        return Err(err("sync-uri must not start with '-' (option injection)"));
    }
    let lower = raw_uri.to_ascii_lowercase();
    if lower.starts_with("ext::") {
        return Err(err("ext:: git remote helper URIs are rejected"));
    }

    if let Some(rest) = raw_uri.strip_prefix("file://") {
        if rest.is_empty() || !rest.starts_with('/') {
            return Err(err("file:// sync-uri must specify an absolute path"));
        }
        let file_path = Path::new(rest);
        if file_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(err("file:// sync-uri must not contain '..' traversal"));
        }
        return Ok(());
    }

    for allowed_scheme in ["https://", "http://", "ssh://", "git://"] {
        if let Some(rest) = lower.strip_prefix(allowed_scheme) {
            if rest.is_empty() || rest.starts_with('/') {
                return Err(err("git sync-uri must specify a host and repository path"));
            }
            return Ok(());
        }
    }

    if lower.contains("://") {
        return Err(err(
            "unsupported URL scheme; expected https://, http://, ssh://, git://, file://, or git scp-style URI",
        ));
    }

    // Permit scp-style SSH URIs (e.g. git@github.com:org/repo.git).
    if let Some((user_host, path)) = raw_uri.split_once(':') {
        let valid_user_host = !user_host.is_empty()
            && !user_host.starts_with('-')
            && !user_host.contains('/')
            && !user_host.contains('\\')
            && user_host.contains('@');
        let valid_path = !path.is_empty() && !path.starts_with(':') && !path.contains("..");
        if valid_user_host && valid_path {
            return Ok(());
        }
    }

    Err(err(
        "sync-uri is not a recognized git URI (use https://, http://, ssh://, git://, file://, or user@host:path)",
    ))
}

/// Resolves and validates a repository checkout location from `repos.conf`.
///
/// Defaults to `{data_dir}/repo/<alias>` when `configured_location` is unset.
/// Rejects NUL bytes, `..` traversal, invalid aliases, and symlinks on the
/// target directory (and `{data_dir}/repo` when using the default layout).
pub fn resolve_repo_location(
    data_dir: &Path,
    alias: &str,
    configured_location: Option<&str>,
) -> Result<PathBuf, RepoSyncBackendError> {
    if alias.parse::<RepositoryId>().is_err() {
        return Err(RepoSyncBackendError::UnsafeLocation {
            repo: alias.to_owned(),
            location: PathBuf::from(alias),
            reason: "invalid repository alias".to_owned(),
        });
    }

    let layout = TextStateLayout::new(data_dir);
    let Some(raw_loc) = configured_location.filter(|v| !v.is_empty()) else {
        let default_path = layout.repo_root.join(alias);
        validate_location_path(alias, &default_path, Some(data_dir))?;
        return Ok(default_path);
    };

    if raw_loc.trim().is_empty() {
        return Err(RepoSyncBackendError::UnsafeLocation {
            repo: alias.to_owned(),
            location: PathBuf::from(raw_loc),
            reason: "location must not be blank".to_owned(),
        });
    }
    if raw_loc.contains('\0') {
        return Err(RepoSyncBackendError::UnsafeLocation {
            repo: alias.to_owned(),
            location: PathBuf::from(raw_loc),
            reason: "location must not contain NUL bytes".to_owned(),
        });
    }

    let loc_path = Path::new(raw_loc);
    if loc_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RepoSyncBackendError::UnsafeLocation {
            repo: alias.to_owned(),
            location: loc_path.to_path_buf(),
            reason: "location must not contain '..' traversal".to_owned(),
        });
    }

    if loc_path.is_absolute() {
        validate_location_path(alias, loc_path, None)?;
        Ok(loc_path.to_path_buf())
    } else {
        let joined = data_dir.join(loc_path);
        validate_location_path(alias, &joined, Some(data_dir))?;
        Ok(joined)
    }
}

fn validate_location_path(
    repo: &str,
    location: &Path,
    symlink_check_root: Option<&Path>,
) -> Result<(), RepoSyncBackendError> {
    let raw = location.as_os_str().to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(RepoSyncBackendError::UnsafeLocation {
            repo: repo.to_owned(),
            location: location.to_path_buf(),
            reason: "location must be non-empty and contain no NUL bytes".to_owned(),
        });
    }
    if location
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RepoSyncBackendError::UnsafeLocation {
            repo: repo.to_owned(),
            location: location.to_path_buf(),
            reason: "location must not contain '..' traversal".to_owned(),
        });
    }

    if let Some(root) = symlink_check_root {
        if let Ok(rel) = location.strip_prefix(root) {
            let mut cur = root.to_path_buf();
            for comp in rel.components() {
                cur.push(comp);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(RepoSyncBackendError::UnsafeLocation {
                            repo: repo.to_owned(),
                            location: location.to_path_buf(),
                            reason: format!("symlink component rejected at '{}'", cur.display()),
                        });
                    }
                }
            }
        }
    } else if let Ok(meta) = fs::symlink_metadata(location) {
        if meta.file_type().is_symlink() {
            return Err(RepoSyncBackendError::UnsafeLocation {
                repo: repo.to_owned(),
                location: location.to_path_buf(),
                reason: "repository location must not be a symlink".to_owned(),
            });
        }
    }

    Ok(())
}

/// Syncs configured repositories using the default [`GitCliSyncBackend`] and
/// runs `repo.postsync.d` / `postsync.d` hooks (when compiled with `lua`).
pub fn sync_repositories(
    data_dir: &Path,
    repos: Option<&[String]>,
) -> Result<RepoSyncReport, RepoSyncError> {
    let backend = GitCliSyncBackend::new();
    sync_repositories_with_backend(data_dir, repos, &backend)
}

/// Syncs configured repositories using the provided [`RepoSyncBackend`].
///
/// Guarantees:
/// - Sections are processed in deterministic lexicographical order by alias.
/// - When `repos` is `None`, skips repos with `auto-sync = no` or unset `sync-type`/`sync-uri`.
/// - When `repos` is `Some`, explicitly requested repos sync even when `auto-sync = no`.
/// - Partial failures are recorded per repo without aborting remaining repos.
/// - Sync summary and failure lines are persisted best-effort to `PORTAGE_LOGDIR/sync/`.
/// - Under `#[cfg(feature = "lua")]`, invokes `hooks_lua::run_sync_hooks_from_repos_conf`.
///   Under `--no-default-features`, returns an explicit `executed: false` summary.
pub fn sync_repositories_with_backend(
    data_dir: &Path,
    repos: Option<&[String]>,
    backend: &dyn RepoSyncBackend,
) -> Result<RepoSyncReport, RepoSyncError> {
    sync_repositories_with_backend_and_branch(data_dir, repos, None, backend)
}

/// Like [`sync_repositories_with_backend`], with an optional per-call
/// `sync-git-branch` override that replaces the configured branch for every
/// repository synced by this call (the config file is not modified).
pub fn sync_repositories_with_backend_and_branch(
    data_dir: &Path,
    repos: Option<&[String]>,
    branch_override: Option<&str>,
    backend: &dyn RepoSyncBackend,
) -> Result<RepoSyncReport, RepoSyncError> {
    if let Some(branch) = branch_override {
        validate_git_branch_name(branch).map_err(|reason| {
            RepoSyncError::InvalidParams(format!("invalid branch '{branch}': {reason}"))
        })?;
    }
    let layout = TextStateLayout::new(data_dir);
    let repos_conf = ReposConfDocument::load(&layout.repos_conf)?;

    let mut sections_by_alias = BTreeMap::new();
    for section in repos_conf.repository_sections() {
        sections_by_alias.insert(section.name.clone(), section);
    }

    let explicit_filter: Option<BTreeSet<String>> = match repos {
        Some(list) => {
            let mut set = BTreeSet::new();
            for raw in list {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(RepoSyncError::InvalidParams(
                        "repository alias must not be empty".to_owned(),
                    ));
                }
                if trimmed.parse::<RepositoryId>().is_err() {
                    return Err(RepoSyncError::InvalidParams(format!(
                        "invalid repository alias '{trimmed}'"
                    )));
                }
                set.insert(trimmed.to_owned());
            }
            Some(set)
        }
        None => None,
    };

    let target_aliases: Vec<String> = match &explicit_filter {
        Some(filter) => filter.iter().cloned().collect(),
        None => sections_by_alias.keys().cloned().collect(),
    };

    let mut repo_results = Vec::with_capacity(target_aliases.len());
    let mut changed_repos = Vec::new();
    let mut events = Vec::new();
    let logdir = resolve_portage_logdir(data_dir);

    let mut synced_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;

    for alias in target_aliases {
        let Some(section) = sections_by_alias.get(&alias).copied() else {
            failed_count += 1;
            let error = format!("repository '{alias}' not found in repos.conf");
            append_runtime_log_line(
                &logdir,
                "sync",
                &format!("repo-{alias}"),
                &format!("[sync] failed code={CODE_SYNC_REPO_NOT_FOUND} error={error}"),
            );
            repo_results.push(RepoSyncEntryReport {
                repo: alias,
                sync_type: None,
                sync_uri: None,
                location: None,
                outcome: RepoSyncEntryStatus::Failed {
                    code: CODE_SYNC_REPO_NOT_FOUND.to_owned(),
                    error,
                },
            });
            continue;
        };

        let sync_type = section.sync_type().map(ToOwned::to_owned);
        let sync_uri = section.sync_uri().map(ToOwned::to_owned);
        let configured_location = section.location();

        if explicit_filter.is_none() && !section.auto_sync() {
            skipped_count += 1;
            repo_results.push(RepoSyncEntryReport {
                repo: alias,
                sync_type,
                sync_uri,
                location: configured_location.map(PathBuf::from),
                outcome: RepoSyncEntryStatus::Skipped {
                    reason: "auto-sync disabled".to_owned(),
                },
            });
            continue;
        }

        let Some(sync_type_str) = sync_type.as_deref() else {
            skipped_count += 1;
            repo_results.push(RepoSyncEntryReport {
                repo: alias,
                sync_type,
                sync_uri,
                location: configured_location.map(PathBuf::from),
                outcome: RepoSyncEntryStatus::Skipped {
                    reason: "no sync-type configured".to_owned(),
                },
            });
            continue;
        };

        let Some(sync_uri_str) = sync_uri.as_deref() else {
            skipped_count += 1;
            repo_results.push(RepoSyncEntryReport {
                repo: alias,
                sync_type,
                sync_uri,
                location: configured_location.map(PathBuf::from),
                outcome: RepoSyncEntryStatus::Skipped {
                    reason: "no sync-uri configured".to_owned(),
                },
            });
            continue;
        };

        let location = match resolve_repo_location(data_dir, &alias, configured_location) {
            Ok(path) => path,
            Err(err) => {
                failed_count += 1;
                let code = err.code().to_owned();
                let msg = err.to_string();
                append_runtime_log_line(
                    &logdir,
                    "sync",
                    &format!("repo-{alias}"),
                    &format!("[sync] failed code={code} error={msg} uri={sync_uri_str}"),
                );
                events.push(
                    RepoSyncEvent::new(alias.clone(), false)
                        .with_sync_uri(sync_uri.clone())
                        .with_location(configured_location.map(PathBuf::from))
                        .with_succeeded(false),
                );
                repo_results.push(RepoSyncEntryReport {
                    repo: alias,
                    sync_type,
                    sync_uri,
                    location: configured_location.map(PathBuf::from),
                    outcome: RepoSyncEntryStatus::Failed { code, error: msg },
                });
                continue;
            }
        };

        let request = RepoSyncRequest {
            repo: &alias,
            sync_type: sync_type_str,
            sync_uri: sync_uri_str,
            location: &location,
            sync_git_branch: branch_override.or_else(|| section.sync_git_branch()),
        };

        match backend.sync_repo(&request) {
            Ok(outcome) => {
                synced_count += 1;
                if outcome.changed {
                    changed_repos.push(alias.clone());
                }
                let pre_label = outcome.pre_rev.as_deref().unwrap_or("none");
                let post_label = outcome.post_rev.as_deref().unwrap_or("none");
                append_runtime_log_line(
                    &logdir,
                    "sync",
                    &format!("repo-{alias}"),
                    &format!(
                        "[sync] ok changed={} pre={pre_label} post={post_label} uri={sync_uri_str} location={}",
                        outcome.changed,
                        location.display()
                    ),
                );
                events.push(
                    RepoSyncEvent::new(alias.clone(), outcome.changed)
                        .with_sync_uri(sync_uri.clone())
                        .with_location(Some(location.clone()))
                        .with_succeeded(true)
                        .with_revisions(outcome.pre_rev.clone(), outcome.post_rev.clone()),
                );
                repo_results.push(RepoSyncEntryReport {
                    repo: alias,
                    sync_type,
                    sync_uri,
                    location: Some(location),
                    outcome: RepoSyncEntryStatus::Synced {
                        changed: outcome.changed,
                        pre_rev: outcome.pre_rev,
                        post_rev: outcome.post_rev,
                    },
                });
            }
            Err(err) => {
                failed_count += 1;
                let code = err.code().to_owned();
                let msg = err.to_string();
                append_runtime_log_line(
                    &logdir,
                    "sync",
                    &format!("repo-{alias}"),
                    &format!(
                        "[sync] failed code={code} error={msg} uri={sync_uri_str} location={}",
                        location.display()
                    ),
                );
                events.push(
                    RepoSyncEvent::new(alias.clone(), false)
                        .with_sync_uri(sync_uri.clone())
                        .with_location(Some(location.clone()))
                        .with_succeeded(false),
                );
                repo_results.push(RepoSyncEntryReport {
                    repo: alias,
                    sync_type,
                    sync_uri,
                    location: Some(location),
                    outcome: RepoSyncEntryStatus::Failed { code, error: msg },
                });
            }
        }
    }

    let sync_hooks = run_sync_hooks_step(data_dir, &events);

    append_runtime_log_line(
        &logdir,
        "sync",
        "summary",
        &format!(
            "[sync] repos={} synced={synced_count} changed={} skipped={skipped_count} failed={failed_count} hooks_executed={}",
            repo_results.len(),
            changed_repos.len(),
            sync_hooks.executed
        ),
    );

    Ok(RepoSyncReport {
        repo_results,
        changed_repos,
        sync_hooks,
    })
}

#[cfg(feature = "lua")]
fn run_sync_hooks_step(data_dir: &Path, events: &[RepoSyncEvent]) -> RepoSyncHooksSummary {
    match crate::hooks_lua::run_sync_hooks_from_repos_conf(data_dir, events) {
        Ok(outcome) => RepoSyncHooksSummary {
            executed: true,
            skipped_reason: None,
            outcome: Some(outcome),
        },
        Err(err) => {
            let reason = format!("failed to run sync hooks: {err}");
            let repo_outcomes = events
                .iter()
                .map(|event| RepoPostsyncOutcome {
                    repo: event.repo.clone(),
                    status: SyncHookPhaseStatus::NotRun,
                    hooks_ran: 0,
                    executed_files: Vec::new(),
                    logs: Vec::new(),
                    error: None,
                    skipped_reason: Some(reason.clone()),
                })
                .collect();
            let postsync = PostsyncOutcome {
                status: SyncHookPhaseStatus::NotRun,
                hooks_ran: 0,
                executed_files: Vec::new(),
                logs: Vec::new(),
                error: None,
                skipped_reason: Some(reason.clone()),
            };
            RepoSyncHooksSummary {
                executed: false,
                skipped_reason: Some(reason),
                outcome: Some(SyncHooksOutcome {
                    repo_outcomes,
                    postsync,
                }),
            }
        }
    }
}

#[cfg(not(feature = "lua"))]
fn run_sync_hooks_step(_data_dir: &Path, events: &[RepoSyncEvent]) -> RepoSyncHooksSummary {
    let reason = "sync hooks skipped: getter-operations built without 'lua' feature".to_owned();
    let repo_outcomes = events
        .iter()
        .map(|event| RepoPostsyncOutcome {
            repo: event.repo.clone(),
            status: SyncHookPhaseStatus::NotRun,
            hooks_ran: 0,
            executed_files: Vec::new(),
            logs: Vec::new(),
            error: None,
            skipped_reason: Some(reason.clone()),
        })
        .collect();
    let postsync = PostsyncOutcome {
        status: SyncHookPhaseStatus::NotRun,
        hooks_ran: 0,
        executed_files: Vec::new(),
        logs: Vec::new(),
        error: None,
        skipped_reason: Some(reason.clone()),
    };
    RepoSyncHooksSummary {
        executed: false,
        skipped_reason: Some(reason),
        outcome: Some(SyncHooksOutcome {
            repo_outcomes,
            postsync,
        }),
    }
}

/// Dispatches `repo.*` JSON-RPC requests (`repo.sync`, `repo.packages`).
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let parsed: Value = match serde_json::from_str(request) {
        Ok(value) => value,
        Err(err) => {
            return rpc_error(None, -32700, &format!("parse error: {err}"), None);
        }
    };
    let id = parsed.get("id").cloned();
    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
    let params = parsed.get("params");

    match method {
        "repo.sync" => {
            let repos = match parse_repos_param(params) {
                Ok(repos) => repos,
                Err(msg) => {
                    return rpc_error(
                        id,
                        INVALID_PARAMS_RPC_CODE,
                        &msg,
                        Some(json!({ "code": CODE_SYNC_INVALID_PARAMS })),
                    );
                }
            };
            let branch = match parse_branch_param(params) {
                Ok(branch) => branch,
                Err(msg) => {
                    return rpc_error(
                        id,
                        INVALID_PARAMS_RPC_CODE,
                        &msg,
                        Some(json!({ "code": CODE_SYNC_INVALID_PARAMS })),
                    );
                }
            };
            let backend = GitCliSyncBackend::new();
            match sync_repositories_with_backend_and_branch(
                data_dir,
                repos.as_deref(),
                branch.as_deref(),
                &backend,
            ) {
                Ok(report) => match serde_json::to_value(report) {
                    Ok(value) => rpc_result(id, value),
                    Err(err) => rpc_error(
                        id,
                        SYNC_ERROR_RPC_CODE,
                        &format!("failed to serialize repo sync report: {err}"),
                        Some(json!({ "code": CODE_SYNC_CONFIG_ERROR })),
                    ),
                },
                Err(RepoSyncError::InvalidParams(msg)) => rpc_error(
                    id,
                    INVALID_PARAMS_RPC_CODE,
                    &msg,
                    Some(json!({ "code": CODE_SYNC_INVALID_PARAMS })),
                ),
                Err(RepoSyncError::Config(err)) => rpc_error(
                    id,
                    SYNC_ERROR_RPC_CODE,
                    &err.to_string(),
                    Some(json!({ "code": CODE_SYNC_CONFIG_ERROR })),
                ),
            }
        }
        "repo.add" => handle_repo_add_rpc(data_dir, id, params),
        "repo.list" => match crate::read_model::repository_list_json(data_dir) {
            Ok(value) => rpc_result(id, value),
            Err(err) => rpc_error(
                id,
                SYNC_ERROR_RPC_CODE,
                &err.to_string(),
                Some(json!({ "code": err.code() })),
            ),
        },
        "repo.packages" => handle_repo_packages_rpc(data_dir, id, params),
        _ => rpc_error(id, METHOD_NOT_FOUND_RPC_CODE, "method not found", None),
    }
}

fn handle_repo_add_rpc(data_dir: &Path, id: Option<Value>, params: Option<&Value>) -> String {
    enum AddError {
        Invalid(String),
        Exists(String),
        Config(String),
    }
    let invalid = |msg: &str| AddError::Invalid(msg.to_owned());
    let config = |err: &dyn std::fmt::Display| AddError::Config(err.to_string());
    let unsafe_char = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');

    let result = (|| -> Result<Value, AddError> {
        let Some(obj) = params.and_then(Value::as_object) else {
            return Err(invalid("repo.add requires an object params payload"));
        };
        if obj.contains_key("path") || obj.contains_key("location") {
            return Err(invalid(
                "caller-supplied filesystem paths are not allowed over remote RPC",
            ));
        }
        for (key, value) in obj {
            if ![
                "id",
                "sync_uri",
                "priority",
                "sync_git_branch",
                "sync-git-branch",
                "branch",
                "packages_subdir",
            ]
            .contains(&key.as_str())
            {
                return Err(AddError::Invalid(format!(
                    "repo.add does not support parameter '{key}'"
                )));
            }
            if value.as_str().is_some_and(|v| v.chars().any(unsafe_char)) {
                return Err(AddError::Invalid(format!(
                    "'{key}' must not contain newline or control characters"
                )));
            }
        }

        let raw_id = obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("repo.add requires a non-empty string 'id'"))?;
        let repo_id = RepositoryId::new(raw_id)
            .map_err(|err| AddError::Invalid(format!("invalid repository id: {err}")))?;
        if raw_id.len() > 64 || raw_id.contains('.') || raw_id.eq_ignore_ascii_case("DEFAULT") {
            return Err(invalid(
                "invalid repository id: use 1-64 ASCII letters, digits, '-', or '_' (DEFAULT is reserved)",
            ));
        }

        let sync_uri = obj
            .get("sync_uri")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("repo.add requires a string 'sync_uri'"))?;
        validate_git_sync_uri(raw_id, sync_uri)
            .map_err(|err| AddError::Invalid(err.to_string()))?;
        if !(sync_uri.starts_with("https://") || sync_uri.starts_with("http://")) {
            return Err(invalid("sync_uri must be an http:// or https:// URL"));
        }
        let priority = match obj.get("priority") {
            None | Some(Value::Null) => 0i32,
            Some(v) => v
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| invalid("priority must be a 32-bit integer"))?,
        };
        let branch = parse_branch_param(params).map_err(AddError::Invalid)?;
        if let Some(b) = branch.as_deref() {
            validate_git_branch_name(b)
                .map_err(|err| AddError::Invalid(format!("invalid sync_git_branch: {err}")))?;
        }
        let packages_subdir = match obj.get("packages_subdir") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let subdir = v
                    .as_str()
                    .ok_or_else(|| invalid("packages_subdir must be a string"))?;
                if subdir.is_empty() {
                    return Err(invalid("packages_subdir must not be empty"));
                }
                getter_storage::text_state::repos_conf::validate_packages_subdir(subdir)
                    .map_err(|err| AddError::Invalid(format!("invalid packages_subdir: {err}")))?;
                Some(subdir)
            }
        };

        let layout = TextStateLayout::new(data_dir);
        let _lock = getter_storage::text_state::ConfigLock::acquire(&layout.config_lock)
            .map_err(|e| config(&e))?;
        let repo_dir = resolve_repo_location(data_dir, raw_id, None)
            .map_err(|e| AddError::Invalid(e.to_string()))?;
        let location = repo_dir
            .to_str()
            .ok_or_else(|| invalid("server repository location is not valid UTF-8"))?;
        let priority_text = priority.to_string();
        let mut attrs = vec![
            ("location", location),
            ("sync-type", "git"),
            ("sync-uri", sync_uri),
            ("priority", priority_text.as_str()),
        ];
        if let Some(b) = branch.as_deref() {
            attrs.push(("sync-git-branch", b));
        }
        if let Some(subdir) = packages_subdir {
            crate::text_state_store::check_packages_subdir_symlinks(&repo_dir, subdir)
                .map_err(AddError::Invalid)?;
            attrs.push(("packages-subdir", subdir));
        }
        for (key, value) in &attrs {
            if value.chars().any(unsafe_char) {
                return Err(AddError::Invalid(format!(
                    "'{key}' must not contain newline or control characters"
                )));
            }
        }

        let existing = ReposConfDocument::load(&layout.repos_conf).map_err(|e| config(&e))?;
        let single_file = layout.repos_conf.is_file();
        let conf_path = if single_file {
            layout.repos_conf.clone()
        } else {
            layout.repos_conf.join(format!("{raw_id}.conf"))
        };
        let target_exists = !single_file && fs::symlink_metadata(&conf_path).is_ok();
        if existing.section(raw_id).is_some()
            || target_exists
            || fs::symlink_metadata(&repo_dir).is_ok()
            || existing
                .repository_sections()
                .iter()
                .any(|section| section.location() == Some(location))
        {
            return Err(AddError::Exists(format!(
                "repository '{raw_id}' already exists or its location is in use"
            )));
        }

        let mut doc = if single_file {
            let content = fs::read_to_string(&conf_path).map_err(|e| config(&e))?;
            ReposConfDocument::parse(&conf_path, &content).map_err(|e| config(&e))?
        } else {
            fs::create_dir_all(&layout.repos_conf).map_err(|e| config(&e))?;
            ReposConfDocument::empty(&conf_path)
        };
        doc.ensure_section(repo_id.as_str())
            .map_err(|e| config(&e))?;
        for (key, value) in attrs {
            doc.set_attribute(repo_id.as_str(), key, value)
                .map_err(|e| AddError::Invalid(e.to_string()))?;
        }
        let text = doc.to_text();
        let verified = ReposConfDocument::parse(&conf_path, &text)
            .map_err(|e| AddError::Invalid(e.to_string()))?;
        let section = verified
            .section(raw_id)
            .ok_or_else(|| invalid("repository configuration did not parse"))?;
        if section.sync_uri() != Some(sync_uri)
            || section.location() != Some(location)
            || section.sync_git_branch() != branch.as_deref()
            || section.packages_subdir() != packages_subdir
        {
            return Err(invalid(
                "repository fields cannot be represented exactly in repos.conf",
            ));
        }
        getter_storage::text_state::atomic_write(&conf_path, &text).map_err(|e| config(&e))?;

        Ok(json!({
            "id": repo_id.as_str(),
            "sync_uri": sync_uri,
            "priority": priority,
            "branch": branch,
            "packages_subdir": packages_subdir,
        }))
    })();

    match result {
        Ok(value) => rpc_result(id, value),
        Err(AddError::Invalid(msg)) => rpc_error(
            id,
            INVALID_PARAMS_RPC_CODE,
            &msg,
            Some(json!({ "code": CODE_SYNC_INVALID_PARAMS })),
        ),
        Err(AddError::Exists(msg)) => rpc_error(
            id,
            INVALID_PARAMS_RPC_CODE,
            &msg,
            Some(json!({ "code": "repo.add.already_exists" })),
        ),
        Err(AddError::Config(msg)) => rpc_error(
            id,
            SYNC_ERROR_RPC_CODE,
            &format!("failed to add repository: {msg}"),
            Some(json!({ "code": CODE_SYNC_CONFIG_ERROR })),
        ),
    }
}

/// Parses the optional per-call branch override for `repo.sync`.
///
/// Accepts `sync_git_branch`, `sync-git-branch`, or `branch`. Supplying more
/// than one with different values is rejected.
fn parse_branch_param(params: Option<&Value>) -> Result<Option<String>, String> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Ok(None);
    };
    let mut chosen: Option<(&str, String)> = None;
    for key in ["sync_git_branch", "sync-git-branch", "branch"] {
        let Some(value) = obj.get(key) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let branch = value
            .as_str()
            .ok_or_else(|| format!("'{key}' must be a string"))?;
        let branch = branch.trim();
        if branch.is_empty() {
            return Err(format!("'{key}' must not be empty"));
        }
        if let Some((prev_key, prev)) = &chosen {
            if prev != branch {
                return Err(format!(
                    "'{prev_key}' and '{key}' specify different branches"
                ));
            }
        }
        chosen = Some((key, branch.to_owned()));
    }
    Ok(chosen.map(|(_, branch)| branch))
}

/// One package entry returned by `repo.packages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPackageEntry {
    pub repo: String,
    /// Package id, i.e. the package directory path relative to the repository root.
    pub id: String,
    /// First path segment of `id` (`android`, `magisk`, or `generic`).
    pub kind: String,
    /// Remaining path segments of `id`.
    pub name: String,
    /// `display_name` from `metadata.jsonc`, falling back to `id`.
    pub display_name: String,
    /// `type` from `metadata.jsonc` (`android:app`, `magisk:module`, `generic`).
    #[serde(rename = "type")]
    pub package_type: String,
    /// Platform identifier: `android.package_name`, `magisk.module_id`, or `generic.id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_id: Option<String>,
    /// Version script file names (`*.lua` in the package directory), sorted.
    pub version_scripts: Vec<String>,
}

/// A package directory whose `metadata.jsonc` could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoInvalidPackageEntry {
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Package directory path relative to the repository root.
    pub path: String,
    pub reason: String,
}

/// Per-repository status inside [`RepoPackagesReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPackagesRepoEntry {
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<PathBuf>,
    /// `true` when the repository location exists as a directory.
    pub synced: bool,
    pub package_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_git_branch: Option<String>,
    /// Optional `packages-subdir`; packages are scanned under
    /// `<location>/<packages_subdir>`. Omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages_subdir: Option<String>,
    /// Currently checked-out branch, when the location is a git work tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_out_branch: Option<String>,
    /// Current `HEAD` revision, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Structured report returned by [`list_repo_packages`] / `repo.packages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPackagesReport {
    pub repos: Vec<RepoPackagesRepoEntry>,
    pub packages: Vec<RepoPackageEntry>,
    pub invalid_packages: Vec<RepoInvalidPackageEntry>,
}

/// Top-level error for `repo.packages`.
#[derive(Debug, thiserror::Error)]
pub enum RepoPackagesError {
    #[error("invalid repo.packages parameters: {0}")]
    InvalidParams(String),
    #[error("failed to load repos.conf: {0}")]
    Config(#[from] TextStateError),
    #[error("repository '{0}' not found in repos.conf")]
    RepoNotFound(String),
}

impl RepoPackagesError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidParams(_) => CODE_PACKAGES_INVALID_PARAMS,
            Self::Config(_) => CODE_PACKAGES_CONFIG_ERROR,
            Self::RepoNotFound(_) => CODE_PACKAGES_REPO_NOT_FOUND,
        }
    }
}

fn handle_repo_packages_rpc(data_dir: &Path, id: Option<Value>, params: Option<&Value>) -> String {
    let repo = match parse_repo_filter_param(params) {
        Ok(repo) => repo,
        Err(msg) => {
            return rpc_error(
                id,
                INVALID_PARAMS_RPC_CODE,
                &msg,
                Some(json!({ "code": CODE_PACKAGES_INVALID_PARAMS })),
            );
        }
    };
    match list_repo_packages(data_dir, repo.as_deref()) {
        Ok(report) => match serde_json::to_value(report) {
            Ok(value) => rpc_result(id, value),
            Err(err) => rpc_error(
                id,
                PACKAGES_ERROR_RPC_CODE,
                &format!("failed to serialize repo packages report: {err}"),
                Some(json!({ "code": CODE_PACKAGES_READ_FAILED })),
            ),
        },
        Err(err @ RepoPackagesError::InvalidParams(_)) => rpc_error(
            id,
            INVALID_PARAMS_RPC_CODE,
            &err.to_string(),
            Some(json!({ "code": err.code() })),
        ),
        Err(err @ RepoPackagesError::RepoNotFound(_)) => rpc_error(
            id,
            PACKAGES_ERROR_RPC_CODE,
            &err.to_string(),
            Some(json!({ "code": err.code() })),
        ),
        Err(err @ RepoPackagesError::Config(_)) => rpc_error(
            id,
            PACKAGES_ERROR_RPC_CODE,
            &err.to_string(),
            Some(json!({ "code": err.code() })),
        ),
    }
}

fn parse_repo_filter_param(params: Option<&Value>) -> Result<Option<String>, String> {
    let Some(params) = params else {
        return Ok(None);
    };
    if params.is_null() {
        return Ok(None);
    }
    let obj = params
        .as_object()
        .ok_or_else(|| "params must be an object".to_owned())?;
    let Some(value) = obj.get("repo") else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let repo = value
        .as_str()
        .ok_or_else(|| "'repo' must be a repository alias string".to_owned())?
        .trim();
    if repo.is_empty() {
        return Err("'repo' must not be empty".to_owned());
    }
    Ok(Some(repo.to_owned()))
}

/// Lists packages found in synced repository checkouts. Strictly read-only.
///
/// - `repo = None` lists every repository section in `repos.conf`.
/// - `repo = Some(alias)` lists only that repository; an alias absent from
///   `repos.conf` returns [`RepoPackagesError::RepoNotFound`].
/// - A configured repository whose location does not exist yet is reported
///   with `synced: false` and no packages (not an error).
/// - Repositories and packages are sorted lexicographically by alias, then id.
///
/// Packages are discovered exactly like getter's repository loader: a
/// directory that directly contains `metadata.jsonc` is a package boundary,
/// and `.metadata/` and `luaclass/` are skipped. Symlinked directories and
/// symlinked `metadata.jsonc` files are not followed.
pub fn list_repo_packages(
    data_dir: &Path,
    repo: Option<&str>,
) -> Result<RepoPackagesReport, RepoPackagesError> {
    let layout = TextStateLayout::new(data_dir);
    let repos_conf = ReposConfDocument::load(&layout.repos_conf)?;

    let mut sections: BTreeMap<String, _> = BTreeMap::new();
    for section in repos_conf.repository_sections() {
        sections.insert(section.name.clone(), section);
    }

    let aliases: Vec<String> = match repo.map(str::trim) {
        Some(alias) => {
            if alias.is_empty() {
                return Err(RepoPackagesError::InvalidParams(
                    "repository alias must not be empty".to_owned(),
                ));
            }
            if alias.parse::<RepositoryId>().is_err() || alias == "." || alias == ".." {
                return Err(RepoPackagesError::InvalidParams(format!(
                    "invalid repository alias '{alias}'"
                )));
            }
            if !sections.contains_key(alias) {
                return Err(RepoPackagesError::RepoNotFound(alias.to_owned()));
            }
            vec![alias.to_owned()]
        }
        None => sections.keys().cloned().collect(),
    };

    let mut repos = Vec::new();
    let mut packages = Vec::new();
    let mut invalid_packages = Vec::new();

    for alias in aliases {
        let section = sections.get(&alias).copied().expect("alias present");
        let sync_git_branch = section.sync_git_branch().map(ToOwned::to_owned);
        let packages_subdir = section.packages_subdir().map(ToOwned::to_owned);
        let mut entry = RepoPackagesRepoEntry {
            repo: alias.clone(),
            location: None,
            synced: false,
            package_count: 0,
            sync_git_branch,
            packages_subdir: packages_subdir.clone(),
            checked_out_branch: None,
            revision: None,
            error: None,
        };

        if alias == "." || alias == ".." {
            entry.error = Some(format!(
                "{CODE_PACKAGES_UNSAFE_LOCATION}: invalid repository alias"
            ));
            repos.push(entry);
            continue;
        }

        let location = match resolve_repo_location(data_dir, &alias, section.location()) {
            Ok(path) => path,
            Err(err) => {
                entry.error = Some(format!("{CODE_PACKAGES_UNSAFE_LOCATION}: {err}"));
                repos.push(entry);
                continue;
            }
        };
        entry.location = Some(location.clone());

        match fs::symlink_metadata(&location) {
            Ok(meta) if meta.file_type().is_symlink() => {
                entry.error = Some(format!(
                    "{CODE_PACKAGES_UNSAFE_LOCATION}: repository location must not be a symlink"
                ));
                repos.push(entry);
                continue;
            }
            Ok(meta) if meta.is_dir() => {}
            _ => {
                repos.push(entry);
                continue;
            }
        }
        entry.synced = true;

        if is_git_worktree(&location) {
            entry.revision = git_rev_parse_head(&location).ok().flatten();
            entry.checked_out_branch = git_current_branch(&location);
        }

        // With `packages-subdir`, packages live under `<location>/<subdir>`.
        // The subdir is validated at parse time; re-validate defensively and
        // reject symlink escapes on the location or any subdir component.
        let mut package_root = location.clone();
        if let Some(subdir) = packages_subdir.as_deref() {
            if let Err(reason) =
                getter_storage::text_state::repos_conf::validate_packages_subdir(subdir)
            {
                entry.error = Some(format!(
                    "{CODE_PACKAGES_CONFIG_ERROR}: invalid packages-subdir '{subdir}': {reason}"
                ));
                repos.push(entry);
                continue;
            }
            if let Err(reason) =
                crate::text_state_store::check_packages_subdir_symlinks(&location, subdir)
            {
                entry.error = Some(format!("{CODE_PACKAGES_UNSAFE_LOCATION}: {reason}"));
                repos.push(entry);
                continue;
            }
            package_root = location.join(subdir);
            match fs::symlink_metadata(&package_root) {
                Ok(meta) if meta.is_dir() => {}
                _ => {
                    entry.error = Some(format!(
                        "{CODE_PACKAGES_READ_FAILED}: packages-subdir '{subdir}' is not a directory under '{}'",
                        location.display()
                    ));
                    repos.push(entry);
                    continue;
                }
            }
        }
        let location = package_root;

        match getter_core::repository::RepositoryPackageDirectoryLayout::load(&location) {
            Ok(loaded) => {
                for package in &loaded.packages {
                    let rel = relative_slash_path(&location, &package.path);
                    if fs::symlink_metadata(&package.metadata_path)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                    {
                        invalid_packages.push(RepoInvalidPackageEntry {
                            repo: alias.clone(),
                            id: Some(package.id.to_string()),
                            path: rel,
                            reason: "metadata.jsonc must not be a symlink".to_owned(),
                        });
                        continue;
                    }
                    let id = package.id.to_string();
                    let (kind, name) = id
                        .split_once('/')
                        .map(|(k, n)| (k.to_owned(), n.to_owned()))
                        .unwrap_or_else(|| (id.clone(), String::new()));
                    let metadata = loaded.package_metadata(package).ok();
                    let (display_name, package_type, platform_id) = match &metadata {
                        Some(metadata) => {
                            let (ty, platform) = match &metadata.package {
                                getter_core::repository::PackageTypeMetadata::AndroidApp {
                                    android,
                                } => ("android:app", Some(android.package_name.clone())),
                                getter_core::repository::PackageTypeMetadata::MagiskModule {
                                    magisk,
                                } => ("magisk:module", Some(magisk.module_id.clone())),
                                getter_core::repository::PackageTypeMetadata::Generic {
                                    generic,
                                } => ("generic", Some(generic.id.clone())),
                            };
                            (
                                metadata.display_name_for(&package.id),
                                ty.to_owned(),
                                platform,
                            )
                        }
                        None => (id.clone(), String::new(), None),
                    };
                    let mut version_scripts: Vec<String> = package
                        .version_scripts
                        .iter()
                        .filter_map(|script| {
                            script
                                .path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                        })
                        .collect();
                    version_scripts.sort();
                    packages.push(RepoPackageEntry {
                        repo: alias.clone(),
                        id,
                        kind,
                        name,
                        display_name,
                        package_type,
                        platform_id,
                        version_scripts,
                    });
                    entry.package_count += 1;
                }
                for invalid in &loaded.invalid_packages {
                    invalid_packages.push(RepoInvalidPackageEntry {
                        repo: alias.clone(),
                        id: invalid.id.as_ref().map(ToString::to_string),
                        path: relative_slash_path(&location, &invalid.path),
                        reason: invalid.reason.clone(),
                    });
                }
            }
            Err(err) => {
                entry.error = Some(format!("{CODE_PACKAGES_READ_FAILED}: {err}"));
            }
        }
        repos.push(entry);
    }

    packages.sort_by(|a, b| a.repo.cmp(&b.repo).then_with(|| a.id.cmp(&b.id)));
    invalid_packages.sort_by(|a, b| a.repo.cmp(&b.repo).then_with(|| a.path.cmp(&b.path)));

    Ok(RepoPackagesReport {
        repos,
        packages,
        invalid_packages,
    })
}

fn relative_slash_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn git_current_branch(location: &Path) -> Option<String> {
    let output = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-C"])
        .arg(location)
        .args(["symbolic-ref", "--quiet", "--short", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!branch.is_empty()).then_some(branch)
}

fn parse_repos_param(params: Option<&Value>) -> Result<Option<Vec<String>>, String> {
    let Some(params) = params else {
        return Ok(None);
    };
    if params.is_null() {
        return Ok(None);
    }
    let obj = params
        .as_object()
        .ok_or_else(|| "params must be an object".to_owned())?;
    let Some(repos_val) = obj.get("repos") else {
        return Ok(None);
    };
    if repos_val.is_null() {
        return Ok(None);
    }
    let arr = repos_val
        .as_array()
        .ok_or_else(|| "'repos' must be an array of repository alias strings".to_owned())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| "'repos' entries must be strings".to_owned())?;
        if s.trim().is_empty() {
            return Err("'repos' entries must not be empty".to_owned());
        }
        out.push(s.to_owned());
    }
    Ok(Some(out))
}

fn clone_git_repo(
    repo: &str,
    uri: &str,
    dest: &Path,
    branch: Option<&str>,
) -> Result<(), RepoSyncBackendError> {
    let dest_str = path_str(repo, dest)?;
    let mut args = vec![
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "core.hooksPath=/dev/null",
        "clone",
        "--depth",
        "1",
    ];
    if let Some(branch) = branch {
        args.extend(["--branch", branch]);
    }
    args.extend(["--", uri, &dest_str]);
    run_git(repo, args)?;
    Ok(())
}

/// Fetches `branch` from `uri` into `refs/remotes/getter-sync/<branch>` and
/// makes it the checked-out branch, fast-forwarding when already on it.
///
/// A shallow clone made with `--branch` only tracks that branch, and fetching
/// the bare URI updates `FETCH_HEAD` from the remote HEAD, so the branch is
/// fetched through an explicit refspec instead.
fn sync_git_branch(
    repo: &str,
    location: &Path,
    uri: &str,
    branch: &str,
) -> Result<(), RepoSyncBackendError> {
    let loc = path_str(repo, location)?;
    let tracking_ref = format!("refs/remotes/getter-sync/{branch}");
    let refspec = format!("+refs/heads/{branch}:{tracking_ref}");
    run_git(
        repo,
        [
            "-C",
            &loc,
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "core.hooksPath=/dev/null",
            "fetch",
            "--prune",
            "--",
            uri,
            &refspec,
        ],
    )?;
    let fetched = git_rev_parse_ref(location, &tracking_ref)
        .ok()
        .flatten()
        .ok_or_else(|| RepoSyncBackendError::Failed {
            repo: repo.to_owned(),
            message: format!("branch '{branch}' was not found on the remote"),
        })?;

    let current = run_git(
        repo,
        ["-C", &loc, "symbolic-ref", "--quiet", "--short", "HEAD"],
    )
    .ok();
    let local_ref = format!("refs/heads/{branch}");
    let local_exists = git_rev_parse_ref(location, &local_ref)
        .ok()
        .flatten()
        .is_some();

    if current.as_deref() == Some(branch) {
        run_git(
            repo,
            [
                "-C",
                &loc,
                "-c",
                "core.hooksPath=/dev/null",
                "merge",
                "--ff-only",
                &tracking_ref,
            ],
        )?;
    } else if local_exists {
        run_git(
            repo,
            [
                "-C",
                &loc,
                "-c",
                "core.hooksPath=/dev/null",
                "checkout",
                branch,
            ],
        )?;
        run_git(
            repo,
            [
                "-C",
                &loc,
                "-c",
                "core.hooksPath=/dev/null",
                "merge",
                "--ff-only",
                &tracking_ref,
            ],
        )?;
    } else {
        run_git(
            repo,
            [
                "-C",
                &loc,
                "-c",
                "core.hooksPath=/dev/null",
                "checkout",
                "-b",
                branch,
                &fetched,
            ],
        )?;
    }
    Ok(())
}

fn run_git<'a>(
    repo: &str,
    args: impl IntoIterator<Item = &'a str>,
) -> Result<String, RepoSyncBackendError> {
    let output = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()
        .map_err(|err| RepoSyncBackendError::Failed {
            repo: repo.to_owned(),
            message: format!("failed to spawn git: {err}"),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("git exited with status {}", output.status)
        };
        return Err(RepoSyncBackendError::Failed {
            repo: repo.to_owned(),
            message: detail,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn is_git_worktree(location: &Path) -> bool {
    let Ok(output) = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-C"])
        .arg(location)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
    else {
        return false;
    };
    output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "true"
}

fn git_rev_parse_head(location: &Path) -> Result<Option<String>, String> {
    git_rev_parse_ref(location, "HEAD")
}

fn git_rev_parse_ref(location: &Path, rev: &str) -> Result<Option<String>, String> {
    let output = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-C"])
        .arg(location)
        .args(["rev-parse", "--verify", rev])
        .output()
        .map_err(|err| format!("failed to spawn git rev-parse: {err}"))?;
    if !output.status.success() {
        return Ok(None);
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.is_empty() {
        Ok(None)
    } else {
        Ok(Some(sha))
    }
}

fn is_empty_dir(path: &Path) -> std::io::Result<bool> {
    let mut entries = fs::read_dir(path)?;
    Ok(entries.next().is_none())
}

fn path_str(repo: &str, path: &Path) -> Result<String, RepoSyncBackendError> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| RepoSyncBackendError::UnsafeLocation {
            repo: repo.to_owned(),
            location: path.to_path_buf(),
            reason: "path is not valid UTF-8".to_owned(),
        })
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
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": error,
    })
    .to_string()
}

#[cfg(test)]
mod repo_add_tests {
    use super::*;

    fn call(dir: &Path, params: Value) -> Value {
        let request = json!({"jsonrpc":"2.0","id":1,"method":"repo.add","params":params});
        serde_json::from_str(&handle_json_rpc_at(dir, &request.to_string())).unwrap()
    }

    fn valid(id: &str) -> Value {
        json!({
            "id": id,
            "sync_uri": "https://example.com/r.git",
            "priority": 5,
            "sync_git_branch": "main",
            "packages_subdir": "packages"
        })
    }

    #[test]
    fn rejects_control_characters_in_every_field() {
        for field in [
            "id",
            "sync_uri",
            "priority",
            "sync_git_branch",
            "sync-git-branch",
            "branch",
            "packages_subdir",
        ] {
            for bad in ["\n[evil]", "\r", "\t", "\0", "\u{7f}", "\u{85}", "\u{2028}"] {
                for prefix in [false, true] {
                    let temp = tempfile::tempdir().unwrap();
                    let mut params = json!({"id":"demo","sync_uri":"https://example.com/r.git"});
                    let base = match field {
                        "id" => "demo",
                        "sync_uri" => "https://example.com/r.git",
                        "priority" => "1",
                        _ => "main",
                    };
                    params[field] = Value::String(if prefix {
                        format!("{bad}{base}")
                    } else {
                        format!("{base}{bad}")
                    });
                    let response = call(temp.path(), params);
                    assert_eq!(response["error"]["code"], -32602, "{field}: {response}");
                    assert!(!temp.path().join("etc/portage/repos.conf").exists());
                }
            }
        }
    }

    #[test]
    fn adds_once_and_refuses_to_overwrite() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let response = call(dir, valid("demo"));
        assert_eq!(response["result"]["id"], "demo", "{response}");
        let path = dir.join("etc/portage/repos.conf/demo.conf");
        let before = fs::read_to_string(&path).unwrap();
        let doc = ReposConfDocument::load(dir.join("etc/portage/repos.conf")).unwrap();
        let section = doc.section("demo").unwrap();
        assert_eq!(section.sync_uri(), Some("https://example.com/r.git"));
        assert_eq!(section.sync_git_branch(), Some("main"));
        assert_eq!(section.packages_subdir(), Some("packages"));

        let duplicate = call(
            dir,
            json!({"id":"demo","sync_uri":"https://example.com/other.git"}),
        );
        assert_eq!(
            duplicate["error"]["data"]["code"], "repo.add.already_exists",
            "{duplicate}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), before);

        let other = dir.join("etc/portage/repos.conf/other.conf");
        fs::write(&other, "[configured]\nsync-type = git\n").unwrap();
        let duplicate = call(dir, valid("configured"));
        assert_eq!(
            duplicate["error"]["data"]["code"],
            "repo.add.already_exists"
        );

        fs::write(dir.join("etc/portage/repos.conf/occupied.conf"), "# keep\n").unwrap();
        let occupied = call(dir, valid("occupied"));
        assert_eq!(occupied["error"]["data"]["code"], "repo.add.already_exists");
        assert_eq!(
            fs::read_to_string(dir.join("etc/portage/repos.conf/occupied.conf")).unwrap(),
            "# keep\n"
        );
    }

    #[test]
    fn preserves_single_file_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        fs::create_dir_all(dir.join("etc/portage")).unwrap();
        let path = dir.join("etc/portage/repos.conf");
        fs::write(&path, "# operator comment\n[existing]\nsync-type = git\n").unwrap();
        assert_eq!(
            call(dir, valid("existing"))["error"]["data"]["code"],
            "repo.add.already_exists"
        );
        let added = call(dir, valid("demo"));
        assert_eq!(added["result"]["id"], "demo", "{added}");
        let content = fs::read_to_string(path).unwrap();
        assert!(content.contains("# operator comment"));
        assert!(content.contains("[existing]"));
        assert!(content.contains("[demo]"));
    }

    #[test]
    fn reuses_validation_and_rejects_server_paths() {
        let temp = tempfile::tempdir().unwrap();
        for (field, value) in [
            ("path", json!("/etc")),
            ("location", json!("/etc")),
            ("id", json!("..")),
            ("id", json!("DEFAULT")),
            ("sync_uri", json!("file:///etc")),
            ("sync_uri", json!("https:///missing-host")),
            ("sync_git_branch", json!("bad..branch")),
            ("packages_subdir", json!("../outside")),
            ("priority", json!("high")),
        ] {
            let mut params = valid("demo");
            params[field] = value;
            let response = call(temp.path(), params);
            assert_eq!(response["error"]["code"], -32602, "{field}: {response}");
        }
        assert!(!temp.path().join("etc/portage/repos.conf").exists());
    }
}
