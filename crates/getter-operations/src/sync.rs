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

/// Request passed to a [`RepoSyncBackend`] for a single repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoSyncRequest<'a> {
    pub repo: &'a str,
    pub sync_type: &'a str,
    pub sync_uri: &'a str,
    pub location: &'a Path,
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
}

impl RepoSyncBackendError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedSyncType { .. } => CODE_SYNC_UNSUPPORTED_TYPE,
            Self::UnsafeUri { .. } => CODE_SYNC_UNSAFE_URI,
            Self::UnsafeLocation { .. } => CODE_SYNC_UNSAFE_LOCATION,
            Self::Failed { .. } => CODE_SYNC_GIT_FAILED,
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
            clone_git_repo(request.repo, request.sync_uri, request.location)?;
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
            clone_git_repo(request.repo, request.sync_uri, request.location)?;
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

/// Dispatches `repo.*` JSON-RPC requests (`repo.sync`).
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
            match sync_repositories(data_dir, repos.as_deref()) {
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
        _ => rpc_error(id, METHOD_NOT_FOUND_RPC_CODE, "method not found", None),
    }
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

fn clone_git_repo(repo: &str, uri: &str, dest: &Path) -> Result<(), RepoSyncBackendError> {
    let dest_str = path_str(repo, dest)?;
    run_git(
        repo,
        [
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "core.hooksPath=/dev/null",
            "clone",
            "--depth",
            "1",
            "--",
            uri,
            &dest_str,
        ],
    )?;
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
