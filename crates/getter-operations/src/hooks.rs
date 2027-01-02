//! Portage-style Lua phase hook discovery, phase allowlist, and marker scanning.
//!
//! This module owns the non-Lua core rules from `docs/design/hooks.md`:
//! - Exact 10 exposed phases (`pkg_pretend`, `pkg_setup`, `pkg_nofetch`,
//!   `src_unpack`, `src_prepare`, `src_install`, `pkg_preinst`, `pkg_postinst`,
//!   `postsync`, `repo_postsync`) and rejection of bare or disallowed phase names.
//! - Late hook file discovery and ordering:
//!   - `etc/portage/bashrc.lua` (optional; no `bashrc.d/` directory)
//!   - `etc/portage/env/<package-id>.lua` (no slots)
//!   - `etc/portage/env/<package-id>-<version>.lua` (optional, no slots)
//!   - `etc/portage/repo.postsync.d/*.lua` and `etc/portage/postsync.d/*.lua`
//!     in POSIX lexical byte order of the file name.
//! - Leading `.`-prefixed file names are never discovered (U1).
//! - Single-function `-- getter-hook: disabled` comment marker scanning that
//!   respects Lua strings, long strings, comments, block nesting, and blank lines.
//!
//! Lua loading, registry construction, 8-phase package execution, and sync hook
//! execution (`postsync`/`repo.postsync.d`) live in [`crate::hooks_lua`] behind
//! the `lua` feature.

use crate::config::{BASHRC_REL_PATH, ENV_DIR_REL_PATH};
use getter_core::PackageId;
use getter_storage::text_state::ReposConfDocument;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

pub const POSTSYNC_DIR_REL_PATH: &str = "etc/portage/postsync.d";
pub const REPO_POSTSYNC_DIR_REL_PATH: &str = "etc/portage/repo.postsync.d";
pub const DISABLED_HOOK_MARKER: &str = "-- getter-hook: disabled";

/// Exact set of 10 phases exposed by `docs/design/hooks.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookPhase {
    PkgPretend,
    PkgSetup,
    PkgNofetch,
    SrcUnpack,
    SrcPrepare,
    SrcInstall,
    PkgPreinst,
    PkgPostinst,
    Postsync,
    RepoPostsync,
}

impl HookPhase {
    pub const ALL: [HookPhase; 10] = [
        HookPhase::PkgPretend,
        HookPhase::PkgSetup,
        HookPhase::PkgNofetch,
        HookPhase::SrcUnpack,
        HookPhase::SrcPrepare,
        HookPhase::SrcInstall,
        HookPhase::PkgPreinst,
        HookPhase::PkgPostinst,
        HookPhase::Postsync,
        HookPhase::RepoPostsync,
    ];

    pub const PACKAGE_PHASES: [HookPhase; 8] = [
        HookPhase::PkgPretend,
        HookPhase::PkgSetup,
        HookPhase::PkgNofetch,
        HookPhase::SrcUnpack,
        HookPhase::SrcPrepare,
        HookPhase::SrcInstall,
        HookPhase::PkgPreinst,
        HookPhase::PkgPostinst,
    ];

    pub const SYNC_PHASES: [HookPhase; 2] = [HookPhase::Postsync, HookPhase::RepoPostsync];

    /// Full Portage phase function name (e.g. `pkg_pretend`, `src_prepare`).
    pub const fn as_func_name(self) -> &'static str {
        match self {
            HookPhase::PkgPretend => "pkg_pretend",
            HookPhase::PkgSetup => "pkg_setup",
            HookPhase::PkgNofetch => "pkg_nofetch",
            HookPhase::SrcUnpack => "src_unpack",
            HookPhase::SrcPrepare => "src_prepare",
            HookPhase::SrcInstall => "src_install",
            HookPhase::PkgPreinst => "pkg_preinst",
            HookPhase::PkgPostinst => "pkg_postinst",
            HookPhase::Postsync => "postsync",
            HookPhase::RepoPostsync => "repo_postsync",
        }
    }

    /// Short `EBUILD_PHASE` name (e.g. `pretend`, `prepare`).
    pub const fn short_name(self) -> &'static str {
        match self {
            HookPhase::PkgPretend => "pretend",
            HookPhase::PkgSetup => "setup",
            HookPhase::PkgNofetch => "nofetch",
            HookPhase::SrcUnpack => "unpack",
            HookPhase::SrcPrepare => "prepare",
            HookPhase::SrcInstall => "install",
            HookPhase::PkgPreinst => "preinst",
            HookPhase::PkgPostinst => "postinst",
            HookPhase::Postsync => "postsync",
            HookPhase::RepoPostsync => "repo_postsync",
        }
    }

    pub fn from_func_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|phase| phase.as_func_name() == name)
    }

    pub const fn is_sync(self) -> bool {
        matches!(self, HookPhase::Postsync | HookPhase::RepoPostsync)
    }

    /// Whether hooks in this phase are permitted to abort (`ebuild(5)`: `pkg_nofetch` must not die).
    pub const fn may_abort(self) -> bool {
        !matches!(self, HookPhase::PkgNofetch)
    }
}

/// Whether a package hook runs immediately before or after a phase body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookTiming {
    Pre,
    Post,
}

impl HookTiming {
    pub const fn as_prefix(self) -> &'static str {
        match self {
            HookTiming::Pre => "pre_",
            HookTiming::Post => "post_",
        }
    }
}

/// A valid package hook function slot (`pre_<phase>` or `post_<phase>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PackageHookSlot {
    pub phase: HookPhase,
    pub timing: HookTiming,
}

impl PackageHookSlot {
    pub const fn new(phase: HookPhase, timing: HookTiming) -> Self {
        Self { phase, timing }
    }

    /// Canonical Lua function name (e.g. `pre_pkg_pretend`, `post_src_prepare`).
    pub fn function_name(self) -> String {
        format!("{}{}", self.timing.as_prefix(), self.phase.as_func_name())
    }

    /// Parses a `pre_<phase>` or `post_<phase>` name for one of the 8 exposed package phases.
    pub fn parse(name: &str) -> Option<Self> {
        let (timing, phase_name) = if let Some(rest) = name.strip_prefix("pre_") {
            (HookTiming::Pre, rest)
        } else {
            let rest = name.strip_prefix("post_")?;
            (HookTiming::Post, rest)
        };
        let phase = HookPhase::from_func_name(phase_name)?;
        if phase.is_sync() {
            return None;
        }
        Some(Self { phase, timing })
    }
}

/// Explicit list of Portage/unexposed phase names that must be rejected.
const DISALLOWED_PHASE_NAMES: &[&str] = &[
    "src_configure",
    "src_compile",
    "src_test",
    "pkg_prerm",
    "pkg_postrm",
    "pkg_config",
    "pkg_info",
    "pkg_autogen",
];

const DISALLOWED_HOOK_HELPERS: &[&str] = &["register_die_hook", "register_success_hook"];

/// Classification of a hook file in the late-hook loading order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookFileKind {
    Bashrc,
    PackageEnv,
    PackageVersionEnv,
    Postsync,
    RepoPostsync,
}

impl HookFileKind {
    pub const fn is_sync(self) -> bool {
        matches!(self, HookFileKind::Postsync | HookFileKind::RepoPostsync)
    }
}

/// A discovered late hook file in load order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookFileEntry {
    pub kind: HookFileKind,
    pub path: PathBuf,
}

/// Filesystem paths for late phase and sync hooks under a getter data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookLayout {
    pub bashrc: PathBuf,
    pub env_dir: PathBuf,
    pub postsync_dir: PathBuf,
    pub repo_postsync_dir: PathBuf,
}

impl HookLayout {
    pub fn new(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref();
        Self {
            bashrc: root.join(BASHRC_REL_PATH),
            env_dir: root.join(ENV_DIR_REL_PATH),
            postsync_dir: root.join(POSTSYNC_DIR_REL_PATH),
            repo_postsync_dir: root.join(REPO_POSTSYNC_DIR_REL_PATH),
        }
    }
}

/// Structured log line emitted by a hook via `ctx:log(message)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookLogEntry {
    pub phase: HookPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<HookTiming>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,
    pub message: String,
}

/// Read-only metadata exposed on `ctx` during package/install phase hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseHookMetadata {
    pub package_id: PackageId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub atom: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<serde_json::Value>,
}

impl PhaseHookMetadata {
    pub fn new(package_id: PackageId) -> Self {
        let atom = package_id.to_string();
        Self {
            package_id,
            version: None,
            repo: None,
            atom,
            image_dir: None,
            candidate: None,
        }
    }

    pub fn with_repo(mut self, repo: Option<String>) -> Self {
        if let Some(ref repo_id) = repo {
            self.atom = format!("{}::{}", self.package_id, repo_id);
        }
        self.repo = repo;
        self
    }

    pub fn with_version(mut self, version: Option<String>) -> Self {
        self.version = version;
        self
    }

    pub fn with_image_dir(mut self, image_dir: Option<PathBuf>) -> Self {
        self.image_dir = image_dir;
        self
    }

    pub fn with_candidate(mut self, candidate: Option<serde_json::Value>) -> Self {
        self.candidate = candidate;
        self
    }
}

/// Outcome of executing a single package phase (`pre_<phase>` -> body -> `post_<phase>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseExecutionReport {
    pub phase: HookPhase,
    pub pre_ran: bool,
    pub post_ran: bool,
    pub logs: Vec<HookLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_report: Option<crate::patches::UserPatchReport>,
}

/// Separate status of `pkg_postinst` hook execution after device installation succeeded (H7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostInstallHookStatus {
    NotRun,
    Succeeded,
    Failed,
}

/// Structured error captured when `pre_pkg_postinst` / `post_pkg_postinst` fails
/// after a successful device install (H7). Reported separately from device install failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostInstallHookError {
    pub code: String,
    pub phase_func: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
}

impl PostInstallHookError {
    pub fn from_hook_error(error: &HookError, fallback_phase_func: &str) -> Self {
        match error {
            HookError::Aborted {
                phase_func,
                source_path,
                message,
                ..
            } => Self {
                code: error.code().to_owned(),
                phase_func: phase_func.clone(),
                source_path: source_path.clone(),
                line: None,
                message: message.clone(),
            },
            HookError::Runtime {
                path,
                line,
                reason,
                phase,
                timing,
            } => Self {
                code: error.code().to_owned(),
                phase_func: match timing {
                    Some(t) => format!("{}{}", t.as_prefix(), phase.as_func_name()),
                    None => phase.as_func_name().to_owned(),
                },
                source_path: Some(path.clone()),
                line: *line,
                message: reason.clone(),
            },
            HookError::PermissionRequired { phase, missing } => Self {
                code: error.code().to_owned(),
                phase_func: phase.as_func_name().to_owned(),
                source_path: None,
                line: None,
                message: format!("permission required: {}", missing.join(", ")),
            },
            other => Self {
                code: other.code().to_owned(),
                phase_func: fallback_phase_func.to_owned(),
                source_path: None,
                line: None,
                message: other.to_string(),
            },
        }
    }
}

/// Separate result for `pkg_postinst` and installed manifest refresh after a
/// successful device install (H7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostInstallHookOutcome {
    pub status: PostInstallHookStatus,
    pub manifest_refreshed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_refresh_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<HookLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PostInstallHookError>,
}

/// Input describing a single repository sync outcome passed to the sync hook runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSyncEvent {
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<PathBuf>,
    pub changed: bool,
    pub succeeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_revision: Option<String>,
}

impl RepoSyncEvent {
    pub fn new(repo: impl Into<String>, changed: bool) -> Self {
        Self {
            repo: repo.into(),
            sync_uri: None,
            location: None,
            changed,
            succeeded: true,
            old_revision: None,
            new_revision: None,
        }
    }

    pub fn with_sync_uri(mut self, sync_uri: Option<String>) -> Self {
        self.sync_uri = sync_uri;
        self
    }

    pub fn with_location(mut self, location: Option<PathBuf>) -> Self {
        self.location = location;
        self
    }

    pub fn with_succeeded(mut self, succeeded: bool) -> Self {
        self.succeeded = succeeded;
        self
    }

    pub fn with_revisions(
        mut self,
        old_revision: Option<String>,
        new_revision: Option<String>,
    ) -> Self {
        self.old_revision = old_revision;
        self.new_revision = new_revision;
        self
    }
}

/// Read-only metadata exposed on `ctx` during `repo_postsync(ctx)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPostsyncMetadata {
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<PathBuf>,
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_revision: Option<String>,
}

impl RepoPostsyncMetadata {
    pub fn new(repo: impl Into<String>, changed: bool) -> Self {
        Self {
            repo: repo.into(),
            sync_uri: None,
            location: None,
            changed,
            old_revision: None,
            new_revision: None,
        }
    }

    pub fn from_event(event: &RepoSyncEvent, repos_conf: &ReposConfDocument) -> Self {
        Self::from_event_at(None, event, repos_conf)
    }

    /// Like [`Self::from_event`], but resolves a relative location from
    /// repos.conf against data_dir (portable locations such as repo/autogen
    /// are stored relative to the getter data directory).
    pub fn from_event_at(
        data_dir: Option<&Path>,
        event: &RepoSyncEvent,
        repos_conf: &ReposConfDocument,
    ) -> Self {
        let section = repos_conf.section(&event.repo);
        let sync_uri = event
            .sync_uri
            .clone()
            .or_else(|| section.and_then(|s| s.sync_uri().map(ToOwned::to_owned)));
        let location = event
            .location
            .clone()
            .map(|loc| match data_dir {
                // Failed syncs record the configured location verbatim, which
                // may be relative to the data directory.
                Some(data_dir) if loc.is_relative() && !loc.as_os_str().is_empty() => {
                    data_dir.join(loc)
                }
                _ => loc,
            })
            .or_else(|| {
                section
                    .and_then(|s| s.location())
                    .map(|raw| match data_dir {
                        Some(data_dir) => crate::text_state_store::resolve_repo_path(
                            data_dir,
                            &event.repo,
                            Some(raw),
                        ),
                        None => PathBuf::from(raw),
                    })
            });
        Self {
            repo: event.repo.clone(),
            sync_uri,
            location,
            changed: event.changed,
            old_revision: event.old_revision.clone(),
            new_revision: event.new_revision.clone(),
        }
    }
}

/// Outcome of executing a single sync hook phase (`repo_postsync` or `postsync`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPhaseExecutionReport {
    pub phase: HookPhase,
    pub hooks_ran: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<HookLogEntry>,
}

/// Status of a sync hook phase run inside [`SyncHooksOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncHookPhaseStatus {
    NotRun,
    SkippedNoChange,
    SkippedNoFiles,
    Succeeded,
    PermissionRequired,
    Failed,
}

/// Structured error captured when a sync hook fails, aborts, fails to load,
/// or lacks its required `hook:postsync` / `hook:repo-postsync` permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncHookError {
    pub code: String,
    pub phase_func: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
}

impl SyncHookError {
    pub fn from_hook_error(error: &HookError, fallback_phase_func: &str) -> Self {
        match error {
            HookError::PermissionRequired { phase, missing } => Self {
                code: error.code().to_owned(),
                phase_func: phase.as_func_name().to_owned(),
                source_path: None,
                line: None,
                message: format!("permission required: {}", missing.join(", ")),
                missing: missing.clone(),
            },
            HookError::Aborted {
                phase_func,
                source_path,
                message,
                ..
            } => Self {
                code: error.code().to_owned(),
                phase_func: phase_func.clone(),
                source_path: source_path.clone(),
                line: None,
                message: message.clone(),
                missing: Vec::new(),
            },
            HookError::Runtime {
                path,
                line,
                reason,
                phase,
                ..
            } => Self {
                code: error.code().to_owned(),
                phase_func: phase.as_func_name().to_owned(),
                source_path: Some(path.clone()),
                line: *line,
                message: reason.clone(),
                missing: Vec::new(),
            },
            HookError::Parse { path, line, reason } | HookError::Load { path, line, reason } => {
                Self {
                    code: error.code().to_owned(),
                    phase_func: fallback_phase_func.to_owned(),
                    source_path: Some(path.clone()),
                    line: *line,
                    message: reason.clone(),
                    missing: Vec::new(),
                }
            }
            HookError::InvalidHookName {
                path,
                line,
                name,
                reason,
            } => Self {
                code: error.code().to_owned(),
                phase_func: fallback_phase_func.to_owned(),
                source_path: Some(path.clone()),
                line: *line,
                message: format!("invalid hook function '{name}': {reason}"),
                missing: Vec::new(),
            },
            other => Self {
                code: other.code().to_owned(),
                phase_func: fallback_phase_func.to_owned(),
                source_path: None,
                line: None,
                message: other.to_string(),
                missing: Vec::new(),
            },
        }
    }
}

/// Structured outcome of `repo.postsync.d/*.lua` execution for a single repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPostsyncOutcome {
    pub repo: String,
    pub status: SyncHookPhaseStatus,
    pub hooks_ran: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<HookLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<SyncHookError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

/// Structured outcome of `postsync.d/*.lua` execution after all repositories finish syncing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostsyncOutcome {
    pub status: SyncHookPhaseStatus,
    pub hooks_ran: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<HookLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<SyncHookError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

/// Combined outcome of running `repo.postsync.d` and `postsync.d` for a sync pass.
/// Preserves all per-repo outcomes, logs emitted before errors, and structured
/// permission denials without losing the caller's repository sync results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncHooksOutcome {
    pub repo_outcomes: Vec<RepoPostsyncOutcome>,
    pub postsync: PostsyncOutcome,
}

/// Sanitizes a single log filename/subdirectory segment to prevent path traversal.
pub fn sanitize_log_segment(raw: &str) -> String {
    let sanitized: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "runtime".to_owned()
    } else {
        sanitized
    }
}

/// Resolves `PORTAGE_LOGDIR` from effective config, falling back to
/// `{data_dir}/var/log/portage` when config cannot be loaded.
pub fn resolve_portage_logdir(data_dir: &Path) -> PathBuf {
    crate::config::load_runtime_effective_config(data_dir)
        .map(|cfg| cfg.runtime_directories().portage_logdir)
        .unwrap_or_else(|_| crate::config::ConfigLayout::new(data_dir).default_logdir)
}

/// Resolves package-scoped `PORTAGE_LOGDIR`, falling back to
/// `{data_dir}/var/log/portage` when config cannot be loaded.
pub fn resolve_package_portage_logdir(
    data_dir: &Path,
    package_id: &PackageId,
    repository: Option<&getter_core::RepositoryId>,
) -> PathBuf {
    crate::config::load_runtime_effective_config_for_package(data_dir, package_id, None, repository)
        .map(|cfg| cfg.runtime_directories().portage_logdir)
        .unwrap_or_else(|_| crate::config::ConfigLayout::new(data_dir).default_logdir)
}

/// Formats a single [`HookLogEntry`] as a stable single-line log record.
pub fn format_hook_log_entry(entry: &HookLogEntry) -> String {
    let label = match entry.timing {
        Some(timing) => format!("{}{}", timing.as_prefix(), entry.phase.as_func_name()),
        None => entry.phase.as_func_name().to_owned(),
    };
    let message = entry.message.replace(['\r', '\n'], " ");
    if let Some(path) = entry.source_path.as_ref() {
        format!("[{label}] ({}) {message}", path.display())
    } else {
        format!("[{label}] {message}")
    }
}

/// Best-effort appends a single runtime log line under
/// `{portage_logdir}/{category}/{name}.log`.
///
/// Logging I/O failures never mask primary operation errors.
pub fn append_runtime_log_line(
    portage_logdir: &Path,
    category: &str,
    name: &str,
    line: &str,
) -> Option<PathBuf> {
    crate::runtime_logs::capture_runtime_log_line(category, name, line);
    let dir = portage_logdir.join(sanitize_log_segment(category));
    fs::create_dir_all(&dir).ok()?;
    let path = dir.join(format!("{}.log", sanitize_log_segment(name)));
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()?;
    use std::io::Write;
    writeln!(file, "{}", line.replace(['\r', '\n'], " ")).ok()?;
    Some(path)
}

/// Best-effort appends hook `ctx:log` entries (including entries emitted before
/// an error or `ctx:abort`) and an optional error line under
/// `{portage_logdir}/{category}/{name}.log`.
///
/// Writes nothing when both `logs` and `error_line` are empty.
pub fn append_hook_logs_to_logdir(
    portage_logdir: &Path,
    category: &str,
    name: &str,
    logs: &[HookLogEntry],
    error_line: Option<&str>,
) -> Option<PathBuf> {
    if logs.is_empty() && error_line.is_none() {
        return None;
    }
    for entry in logs {
        crate::runtime_logs::capture_runtime_log_line(
            category,
            name,
            &format_hook_log_entry(entry),
        );
    }
    if let Some(err) = error_line {
        crate::runtime_logs::capture_runtime_log_line(
            category,
            name,
            &format!("[error] {}", err.replace(['\r', '\n'], " ")),
        );
    }
    let dir = portage_logdir.join(sanitize_log_segment(category));
    fs::create_dir_all(&dir).ok()?;
    let path = dir.join(format!("{}.log", sanitize_log_segment(name)));
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()?;
    use std::io::Write;
    for entry in logs {
        writeln!(file, "{}", format_hook_log_entry(entry)).ok()?;
    }
    if let Some(err) = error_line {
        writeln!(file, "[error] {}", err.replace(['\r', '\n'], " ")).ok()?;
    }
    Some(path)
}

impl SyncHooksOutcome {
    pub fn has_error(&self) -> bool {
        self.repo_outcomes.iter().any(|r| r.error.is_some()) || self.postsync.error.is_some()
    }

    pub fn permission_denied(&self) -> bool {
        self.repo_outcomes
            .iter()
            .any(|r| r.status == SyncHookPhaseStatus::PermissionRequired)
            || self.postsync.status == SyncHookPhaseStatus::PermissionRequired
    }

    pub fn all_logs(&self) -> Vec<&HookLogEntry> {
        let mut logs = Vec::new();
        for repo in &self.repo_outcomes {
            logs.extend(repo.logs.iter());
        }
        logs.extend(self.postsync.logs.iter());
        logs
    }
}

/// Evaluates whether `repo.postsync.d` hooks should run for `repo` under
/// Portage `sync-hooks-only-on-change` semantics (`portage(5)` / `docs/design/hooks.md`):
/// - If effective `sync-hooks-only-on-change` is `false` (`no`, the default), always runs.
/// - Otherwise runs iff `repo` itself changed OR any transitive master in `masters` changed.
pub fn should_run_repo_postsync(
    repos_conf: &ReposConfDocument,
    repo: &str,
    changed_repos: &BTreeSet<String>,
) -> bool {
    if !repos_conf.effective_sync_hooks_only_on_change(repo) {
        return true;
    }
    if changed_repos.contains(repo) {
        return true;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(repo.to_owned());
    queue.push_back(repo.to_owned());
    while let Some(current) = queue.pop_front() {
        let Some(section) = repos_conf.section(&current) else {
            continue;
        };
        for master in section.masters() {
            if changed_repos.contains(master) {
                return true;
            }
            if visited.insert(master.to_owned()) {
                queue.push_back(master.to_owned());
            }
        }
    }
    false
}

/// Evaluates whether `postsync.d` hooks should run after syncing `events`.
/// - If any synced repository qualified to run `repo_postsync` (changed, master
///   changed, or `sync-hooks-only-on-change = no`), runs `postsync.d`.
/// - If `events` is empty, defers to `!repos_conf.default_sync_hooks_only_on_change()`.
pub fn should_run_postsync(
    repos_conf: &ReposConfDocument,
    events: &[RepoSyncEvent],
    repo_would_run: &[bool],
) -> bool {
    if events.is_empty() {
        return !repos_conf.default_sync_hooks_only_on_change();
    }
    repo_would_run.iter().copied().any(|run| run)
}

/// Errors produced when discovering, scanning, validating, loading, or executing late Lua hooks.
#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error("failed to read hook path {path}: {source}")]
    Read { path: PathBuf, source: io::Error },

    #[error("invalid hook path {path}: {reason}")]
    InvalidPath { path: PathBuf, reason: String },

    #[error("hook path conflict at {path}: {reason}")]
    Conflict { path: PathBuf, reason: String },

    #[error("{}: {reason}", format_path_line(.path, *.line))]
    Parse {
        path: PathBuf,
        line: Option<usize>,
        reason: String,
    },

    #[error("{}: invalid hook function '{name}': {reason}", format_path_line(.path, *.line))]
    InvalidHookName {
        path: PathBuf,
        line: Option<usize>,
        name: String,
        reason: String,
    },

    #[error("{}: failed to load hook: {reason}", format_path_line(.path, *.line))]
    Load {
        path: PathBuf,
        line: Option<usize>,
        reason: String,
    },

    #[error("{phase_func} aborted by hook: {message}")]
    Aborted {
        phase: HookPhase,
        phase_func: String,
        timing: Option<HookTiming>,
        source_path: Option<PathBuf>,
        message: String,
    },

    #[error("{phase_func} hook is forbidden from aborting: {message}")]
    AbortForbidden {
        phase: HookPhase,
        phase_func: String,
        source_path: Option<PathBuf>,
        message: String,
    },

    #[error("hook phase '{}' requires permission(s): {}", .phase.as_func_name(), .missing.join(", "))]
    PermissionRequired {
        phase: HookPhase,
        missing: Vec<String>,
    },

    #[error("{}: hook '{}' runtime error: {reason}", format_path_line(.path, *.line), .phase.as_func_name())]
    Runtime {
        path: PathBuf,
        phase: HookPhase,
        timing: Option<HookTiming>,
        line: Option<usize>,
        reason: String,
    },

    #[error("src_prepare user patch failed: {0}")]
    Patch(#[from] crate::patches::UserPatchError),

    #[error("work_dir is read-only outside src_prepare (phase '{}', operation '{operation}')", .phase.as_func_name())]
    WorkDirReadOnly { phase: HookPhase, operation: String },

    #[error("invalid work_dir path '{path}': {reason}")]
    WorkDirInvalidPath { path: String, reason: String },
}

impl HookError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Read { .. } => "hook.read_error",
            Self::InvalidPath { .. } => "hook.invalid_path",
            Self::Conflict { .. } => "hook.conflict",
            Self::Parse { .. } => "hook.parse_error",
            Self::InvalidHookName { .. } => "hook.invalid_name",
            Self::Load { .. } => "hook.load_error",
            Self::Aborted { .. } => "hook.aborted",
            Self::AbortForbidden { .. } => "hook.abort_forbidden",
            Self::PermissionRequired { .. } => crate::permissions::PERMISSION_REQUIRED_CODE,
            Self::Runtime { .. } => "hook.runtime_error",
            Self::Patch(_) => "hook.patch_error",
            Self::WorkDirReadOnly { .. } => "hook.work_dir_read_only",
            Self::WorkDirInvalidPath { .. } => "hook.work_dir_invalid_path",
        }
    }
}

fn format_path_line(path: &Path, line: Option<usize>) -> String {
    match line {
        Some(line) if line > 0 => format!("{}:{line}", path.display()),
        _ => path.display().to_string(),
    }
}

/// Discovers late package hook files for `package_id` and optional `version`
/// in exact `docs/design/hooks.md` order:
/// 1. `etc/portage/bashrc.lua` (if present)
/// 2. `etc/portage/env/<package-id>.lua` (if present, no slots)
/// 3. `etc/portage/env/<package-id>-<version>.lua` (if present, no slots)
///
/// Leading `.`-prefixed file names are never discovered (U1). No `bashrc.d/`
/// directory is read.
pub fn discover_package_hook_files(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
) -> Result<Vec<HookFileEntry>, HookError> {
    let layout = HookLayout::new(data_dir);
    let mut entries = Vec::new();

    if let Some(path) = optional_hook_file(&layout.bashrc)? {
        entries.push(HookFileEntry {
            kind: HookFileKind::Bashrc,
            path,
        });
    }

    let pkg_str = package_id.to_string();
    validate_no_slot_or_traversal(&layout.env_dir, &pkg_str, "package id")?;
    let pkg_file_name = format!("{pkg_str}.lua");
    if !has_dot_prefixed_basename(&pkg_file_name) {
        let pkg_path = layout.env_dir.join(&pkg_file_name);
        if let Some(path) = optional_hook_file(&pkg_path)? {
            entries.push(HookFileEntry {
                kind: HookFileKind::PackageEnv,
                path,
            });
        }
    }

    if let Some(version) = version {
        validate_version_segment(&layout.env_dir, version)?;
        let ver_file_name = format!("{pkg_str}-{version}.lua");
        if !has_dot_prefixed_basename(&ver_file_name) {
            let ver_path = layout.env_dir.join(&ver_file_name);
            if let Some(path) = optional_hook_file(&ver_path)? {
                entries.push(HookFileEntry {
                    kind: HookFileKind::PackageVersionEnv,
                    path,
                });
            }
        }
    }

    Ok(entries)
}

/// Discovers `etc/portage/postsync.d/*.lua` in POSIX lexical byte order of the file name.
/// Leading `.`-prefixed file names are never discovered (U1).
pub fn discover_postsync_hook_files(data_dir: &Path) -> Result<Vec<HookFileEntry>, HookError> {
    let layout = HookLayout::new(data_dir);
    discover_hook_dir(&layout.postsync_dir, HookFileKind::Postsync)
}

/// Discovers `etc/portage/repo.postsync.d/*.lua` in POSIX lexical byte order of the file name.
/// Leading `.`-prefixed file names are never discovered (U1).
pub fn discover_repo_postsync_hook_files(data_dir: &Path) -> Result<Vec<HookFileEntry>, HookError> {
    let layout = HookLayout::new(data_dir);
    discover_hook_dir(&layout.repo_postsync_dir, HookFileKind::RepoPostsync)
}

/// Returns `true` if any late package hook file (`bashrc.lua`, `env/<pkg>.lua`,
/// or optional `env/<pkg>-<version>.lua`) exists.
pub fn has_any_package_hook_files(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
) -> Result<bool, HookError> {
    Ok(!discover_package_hook_files(data_dir, package_id, version)?.is_empty())
}

/// Returns `true` if a version-specific late env hook file
/// (`etc/portage/env/<package-id>-<version>.lua`) exists.
pub fn has_version_specific_hook_file(
    data_dir: &Path,
    package_id: &PackageId,
    version: &str,
) -> Result<bool, HookError> {
    let entries = discover_package_hook_files(data_dir, package_id, Some(version))?;
    Ok(entries
        .iter()
        .any(|entry| entry.kind == HookFileKind::PackageVersionEnv))
}

/// Validates and resolves a relative path inside a `work_dir`, rejecting
/// absolute paths, traversal (`..`), current-dir segments (`.`), backslashes,
/// NUL bytes, Windows drive prefixes, and any symlink component along the path.
pub fn validate_work_dir_relative_path(work_dir: &Path, rel: &str) -> Result<PathBuf, HookError> {
    if rel.is_empty() {
        return Err(HookError::WorkDirInvalidPath {
            path: rel.to_owned(),
            reason: "path must not be empty".to_owned(),
        });
    }
    if rel.as_bytes().contains(&0) {
        return Err(HookError::WorkDirInvalidPath {
            path: rel.to_owned(),
            reason: "path must not contain NUL bytes".to_owned(),
        });
    }
    if rel.contains('\\') {
        return Err(HookError::WorkDirInvalidPath {
            path: rel.to_owned(),
            reason: "path must use '/' separators".to_owned(),
        });
    }
    if rel.starts_with('/') {
        return Err(HookError::WorkDirInvalidPath {
            path: rel.to_owned(),
            reason: "path must be relative".to_owned(),
        });
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(HookError::WorkDirInvalidPath {
            path: rel.to_owned(),
            reason: "drive-prefixed paths are not allowed".to_owned(),
        });
    }

    let mut target = work_dir.to_path_buf();
    let mut saw_normal = false;
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(part) => {
                saw_normal = true;
                target.push(part);
                match fs::symlink_metadata(&target) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(HookError::WorkDirInvalidPath {
                            path: rel.to_owned(),
                            reason: "symlinks inside work_dir are not allowed".to_owned(),
                        });
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(HookError::WorkDirInvalidPath {
                            path: rel.to_owned(),
                            reason: format!("failed to inspect path: {err}"),
                        });
                    }
                }
            }
            _ => {
                return Err(HookError::WorkDirInvalidPath {
                    path: rel.to_owned(),
                    reason: "path must contain only normal relative segments".to_owned(),
                });
            }
        }
    }

    if !saw_normal {
        return Err(HookError::WorkDirInvalidPath {
            path: rel.to_owned(),
            reason: "path must name a file inside work_dir".to_owned(),
        });
    }

    Ok(target)
}

fn optional_hook_file(path: &Path) -> Result<Option<PathBuf>, HookError> {
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::metadata(path).map_err(|source| HookError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(HookError::Conflict {
            path: path.to_path_buf(),
            reason: "expected a regular Lua hook file, found a non-file entry".to_owned(),
        });
    }
    Ok(Some(path.to_path_buf()))
}

fn discover_hook_dir(dir: &Path, kind: HookFileKind) -> Result<Vec<HookFileEntry>, HookError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let meta = fs::metadata(dir).map_err(|source| HookError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(HookError::Conflict {
            path: dir.to_path_buf(),
            reason: "expected a hook directory, found a non-directory entry".to_owned(),
        });
    }

    let read_dir = fs::read_dir(dir).map_err(|source| HookError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut files = Vec::new();
    for item in read_dir {
        let item = item.map_err(|source| HookError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = item.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if file_name.starts_with('.') {
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("lua") {
            continue;
        }
        files.push(path);
    }

    files.sort_by(|a, b| {
        let a_bytes = a
            .file_name()
            .map(|name| name.as_encoded_bytes())
            .unwrap_or_default();
        let b_bytes = b
            .file_name()
            .map(|name| name.as_encoded_bytes())
            .unwrap_or_default();
        a_bytes.cmp(b_bytes)
    });

    Ok(files
        .into_iter()
        .map(|path| HookFileEntry { kind, path })
        .collect())
}

fn validate_no_slot_or_traversal(dir: &Path, value: &str, label: &str) -> Result<(), HookError> {
    if value.is_empty() {
        return Err(HookError::InvalidPath {
            path: dir.to_path_buf(),
            reason: format!("{label} must not be empty"),
        });
    }
    if value.contains(':') {
        return Err(HookError::InvalidPath {
            path: dir.to_path_buf(),
            reason: format!(
                "{label} '{value}' must not contain ':' (slot env files are not supported)"
            ),
        });
    }
    if value.starts_with('/') || value.contains('\\') {
        return Err(HookError::InvalidPath {
            path: dir.to_path_buf(),
            reason: format!("{label} '{value}' contains an invalid path separator"),
        });
    }
    for segment in value.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(HookError::InvalidPath {
                path: dir.to_path_buf(),
                reason: format!("{label} '{value}' contains an invalid path segment"),
            });
        }
    }
    Ok(())
}

fn validate_version_segment(dir: &Path, version: &str) -> Result<(), HookError> {
    if version.is_empty() {
        return Err(HookError::InvalidPath {
            path: dir.to_path_buf(),
            reason: "version must not be empty".to_owned(),
        });
    }
    if version.contains(':') {
        return Err(HookError::InvalidPath {
            path: dir.to_path_buf(),
            reason: format!(
                "version '{version}' must not contain ':' (slot env files are not supported)"
            ),
        });
    }
    if version.contains('/') || version.contains('\\') || version == "." || version == ".." {
        return Err(HookError::InvalidPath {
            path: dir.to_path_buf(),
            reason: format!("version '{version}' is not a valid single path component"),
        });
    }
    Ok(())
}

fn has_dot_prefixed_basename(rel_path: &str) -> bool {
    rel_path
        .rsplit('/')
        .next()
        .is_some_and(|name| name.starts_with('.'))
}

/// Classification result for a global symbol in a late hook file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookNameClassification {
    ValidPackageSlot(PackageHookSlot),
    ValidSyncEntry(HookPhase),
    NotAHook,
    Invalid { reason: String },
}

/// Validates a global function name against the exact 10-phase allowlist and
/// file kind (`bashrc.lua` / `env/*.lua` vs `postsync.d` vs `repo.postsync.d`).
pub fn classify_global_hook_name(kind: HookFileKind, name: &str) -> HookNameClassification {
    if DISALLOWED_HOOK_HELPERS.contains(&name) {
        return HookNameClassification::Invalid {
            reason: format!(
                "'{name}' is not implemented; use ctx:abort(message) for hook failures"
            ),
        };
    }

    if let Some(phase) = HookPhase::from_func_name(name) {
        return match (kind, phase) {
            (HookFileKind::Postsync, HookPhase::Postsync)
            | (HookFileKind::RepoPostsync, HookPhase::RepoPostsync) => {
                HookNameClassification::ValidSyncEntry(phase)
            }
            (HookFileKind::Postsync, HookPhase::RepoPostsync) => HookNameClassification::Invalid {
                reason: "postsync.d scripts must define postsync(ctx), not repo_postsync(ctx)"
                    .to_owned(),
            },
            (HookFileKind::RepoPostsync, HookPhase::Postsync) => HookNameClassification::Invalid {
                reason: "repo.postsync.d scripts must define repo_postsync(ctx), not postsync(ctx)"
                    .to_owned(),
            },
            (_, sync) if sync.is_sync() => HookNameClassification::Invalid {
                reason: format!(
                    "'{name}' is only allowed in its sync hook directory, not in a package hook file"
                ),
            },
            _ => HookNameClassification::Invalid {
                reason: format!(
                    "bare phase function '{name}' is forbidden in hook files; define pre_{name} or post_{name}"
                ),
            },
        };
    }

    if DISALLOWED_PHASE_NAMES.contains(&name) {
        return HookNameClassification::Invalid {
            reason: format!("phase '{name}' is not exposed by getter"),
        };
    }

    if let Some(suffix) = name
        .strip_prefix("pre_")
        .or_else(|| name.strip_prefix("post_"))
    {
        if kind.is_sync() {
            return HookNameClassification::Invalid {
                reason: format!("sync hook files do not accept pre_/post_ wrappers (got '{name}')"),
            };
        }
        // Build-only hooks are loaded by the source worker, not the package hook registry.
        if matches!(
            suffix,
            "env_init"
                | "build_pkg_setup"
                | "build_src_unpack"
                | "build_src_prepare"
                | "build_src_configure"
                | "build_src_compile"
                | "build_src_test"
                | "build_src_install"
        ) {
            return HookNameClassification::NotAHook;
        }
        if let Some(slot) = PackageHookSlot::parse(name) {
            return HookNameClassification::ValidPackageSlot(slot);
        }
        if HookPhase::from_func_name(suffix).is_some_and(HookPhase::is_sync) {
            return HookNameClassification::Invalid {
                reason: format!(
                    "'{name}' is forbidden; sync scripts export {suffix}(ctx) directly without pre_/post_ wrappers"
                ),
            };
        }
        if DISALLOWED_PHASE_NAMES.contains(&suffix) {
            return HookNameClassification::Invalid {
                reason: format!("phase '{suffix}' is not exposed by getter"),
            };
        }
        if HookPhase::PACKAGE_PHASES
            .iter()
            .any(|p| p.short_name() == suffix)
        {
            let full = HookPhase::PACKAGE_PHASES
                .iter()
                .find(|p| p.short_name() == suffix)
                .map(|p| p.as_func_name())
                .unwrap_or(suffix);
            let prefix = if name.starts_with("pre_") {
                "pre_"
            } else {
                "post_"
            };
            return HookNameClassification::Invalid {
                reason: format!(
                    "short phase name '{suffix}' is not valid in hook function names; use '{prefix}{full}'"
                ),
            };
        }
        return HookNameClassification::Invalid {
            reason: format!("unknown phase hook function '{name}'"),
        };
    }

    if name.starts_with("pkg_") || name.starts_with("src_") {
        return HookNameClassification::Invalid {
            reason: format!("unknown or unexposed phase function '{name}'"),
        };
    }

    HookNameClassification::NotAHook
}

/// Top-level hook-relevant definition discovered by [`scan_hook_source`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedHookDef {
    pub name: String,
    /// 1-based line of the `function` keyword or assigned global identifier.
    pub def_line: usize,
    /// 1-based line of the `function` literal keyword, when statically visible.
    pub fn_line: Option<usize>,
    /// True when a contiguous comment block immediately above contains
    /// `-- getter-hook: disabled`.
    pub disabled: bool,
    /// True when defined via `function name(...)` or `name = function(...)`.
    pub is_function_literal: bool,
}

/// Static scan result for a Lua hook file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScannedHookSource {
    pub defs: Vec<ScannedHookDef>,
}

impl ScannedHookSource {
    /// Returns true if the definition identified by `name` and optional
    /// `function_line` (from Lua `Function::info().line_defined`) is marked
    /// `-- getter-hook: disabled`.
    pub fn is_disabled(&self, name: &str, function_line: Option<usize>) -> bool {
        if let Some(line) = function_line {
            if let Some(def) = self
                .defs
                .iter()
                .rev()
                .find(|d| d.name == name && d.fn_line == Some(line))
            {
                return def.disabled;
            }
        }
        if let Some(last) = self.defs.iter().rev().find(|d| d.name == name) {
            if last.fn_line.is_none() {
                return last.disabled;
            }
        }
        false
    }
}

/// Returns `true` if a comment body (without leading `--`) equals the
/// `getter-hook: disabled` directive, allowing surrounding whitespace.
pub fn is_disabled_marker_comment(comment_body: &str) -> bool {
    let trimmed = comment_body.trim();
    let Some((key, value)) = trimmed.split_once(':') else {
        return false;
    };
    key.trim() == "getter-hook" && value.trim() == "disabled"
}

/// Lexes a Lua hook source file and extracts top-level global hook/function
/// definitions together with any contiguous `-- getter-hook: disabled` marker
/// directly above each definition.
///
/// Correctly ignores markers inside single-quoted strings, double-quoted
/// strings, Lua long strings (`[[...]]`, `[=[...]=]`), blank-line-separated
/// comments, local declarations, and nested blocks.
pub fn scan_hook_source(source: &str) -> ScannedHookSource {
    let tokens = lex_lua(source);
    let mut defs = Vec::new();
    let mut stack: Vec<Block> = Vec::new();
    let mut pending_disabled = false;
    let mut pending_comment_end_line: Option<usize> = None;

    let mut i = 0usize;
    let mut prev_kind: Option<PrevToken> = None;
    let mut in_local_names = false;
    let mut local_saw_ident = false;

    while i < tokens.len() {
        let tok = &tokens[i];
        match &tok.kind {
            TokKind::Comment(body) => {
                if stack.is_empty() {
                    if let Some(prev_end) = pending_comment_end_line {
                        if tok.start_line > prev_end + 1 {
                            pending_disabled = false;
                        }
                    }
                    if is_disabled_marker_comment(body) {
                        pending_disabled = true;
                    }
                    pending_comment_end_line = Some(tok.end_line);
                }
                i += 1;
                continue;
            }
            _ => {
                let at_top = stack.is_empty();
                let attached_disabled = if at_top {
                    let contiguous = pending_comment_end_line
                        .is_some_and(|prev_end| tok.start_line <= prev_end + 1);
                    let flag = if contiguous { pending_disabled } else { false };
                    pending_disabled = false;
                    pending_comment_end_line = None;
                    flag
                } else {
                    false
                };

                // Update local-declaration tracking at top level.
                if at_top {
                    match &tok.kind {
                        TokKind::Ident(word) if word == "local" => {
                            in_local_names = true;
                            local_saw_ident = false;
                            prev_kind = Some(PrevToken::Local);
                            i += 1;
                            continue;
                        }
                        TokKind::Ident(word)
                            if word == "function" && prev_kind == Some(PrevToken::Local) =>
                        {
                            in_local_names = false;
                            local_saw_ident = false;
                            stack.push(Block::Function);
                            prev_kind = Some(PrevToken::Other);
                            i += 1;
                            continue;
                        }
                        TokKind::Ident(word) if in_local_names && !is_lua_keyword(word) => {
                            if !local_saw_ident {
                                local_saw_ident = true;
                                prev_kind = Some(PrevToken::LocalName);
                                i += 1;
                                continue;
                            } else {
                                // Two identifiers in a row terminates the local name list.
                                in_local_names = false;
                                local_saw_ident = false;
                            }
                        }
                        TokKind::Comma if in_local_names && local_saw_ident => {
                            local_saw_ident = false;
                            prev_kind = Some(PrevToken::Comma);
                            i += 1;
                            continue;
                        }
                        TokKind::Eq if in_local_names => {
                            in_local_names = false;
                            local_saw_ident = false;
                            prev_kind = Some(PrevToken::Eq);
                            i += 1;
                            continue;
                        }
                        _ if in_local_names => {
                            in_local_names = false;
                            local_saw_ident = false;
                        }
                        _ => {}
                    }
                }

                // Detect top-level global definitions before pushing block openers.
                if at_top {
                    match &tok.kind {
                        TokKind::Ident(word) if word == "function" => {
                            if let Some((name, consumed)) = parse_global_func_name(&tokens, i + 1) {
                                defs.push(ScannedHookDef {
                                    name,
                                    def_line: tok.start_line,
                                    fn_line: Some(tok.start_line),
                                    disabled: attached_disabled,
                                    is_function_literal: true,
                                });
                                stack.push(Block::Function);
                                prev_kind = Some(PrevToken::Other);
                                i = i + 1 + consumed;
                                continue;
                            }
                        }
                        TokKind::Ident(name)
                            if !is_lua_keyword(name)
                                && !matches!(
                                    prev_kind,
                                    Some(PrevToken::Dot | PrevToken::Colon | PrevToken::Local)
                                ) =>
                        {
                            if let Some((resolved_name, eq_idx)) =
                                parse_global_assign_lhs(&tokens, i)
                            {
                                let rhs_tok = tokens.get(eq_idx + 1);
                                let (fn_line, is_fn_lit) = match rhs_tok.map(|t| &t.kind) {
                                    Some(TokKind::Ident(w)) if w == "function" => {
                                        (rhs_tok.map(|t| t.start_line), true)
                                    }
                                    _ => (None, false),
                                };
                                defs.push(ScannedHookDef {
                                    name: resolved_name,
                                    def_line: tok.start_line,
                                    fn_line,
                                    disabled: attached_disabled,
                                    is_function_literal: is_fn_lit,
                                });
                                prev_kind = Some(PrevToken::Eq);
                                i = eq_idx + 1;
                                continue;
                            }
                        }
                        _ => {}
                    }
                }

                // Maintain Lua block nesting stack.
                update_block_stack(&mut stack, &tok.kind);
                prev_kind = Some(match &tok.kind {
                    TokKind::Dot => PrevToken::Dot,
                    TokKind::Colon => PrevToken::Colon,
                    TokKind::Comma => PrevToken::Comma,
                    TokKind::Eq => PrevToken::Eq,
                    TokKind::Ident(w) if w == "local" => PrevToken::Local,
                    _ => PrevToken::Other,
                });
                i += 1;
            }
        }
    }

    ScannedHookSource { defs }
}

/// Parses `<name> (` or `_ENV.<name> (` immediately after `function`.
/// Returns `(name, tokens_consumed_before_paren)`.
fn parse_global_func_name(tokens: &[Token], start: usize) -> Option<(String, usize)> {
    let first = tokens.get(start)?;
    let TokKind::Ident(first_name) = &first.kind else {
        return None;
    };
    if is_lua_keyword(first_name) {
        return None;
    }

    let next_idx = skip_comments(tokens, start + 1);
    let next = tokens.get(next_idx)?;
    match &next.kind {
        TokKind::LParen => Some((first_name.clone(), next_idx - start)),
        TokKind::Dot if first_name == "_ENV" => {
            let member_idx = skip_comments(tokens, next_idx + 1);
            let TokKind::Ident(member_name) = &tokens.get(member_idx)?.kind else {
                return None;
            };
            if is_lua_keyword(member_name) {
                return None;
            }
            let after_idx = skip_comments(tokens, member_idx + 1);
            if matches!(
                tokens.get(after_idx).map(|t| &t.kind),
                Some(TokKind::LParen)
            ) {
                Some((member_name.clone(), after_idx - start))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parses `<name> =` or `_ENV.<name> =` starting at `start`.
/// Returns `(name, index_of_eq)`.
fn parse_global_assign_lhs(tokens: &[Token], start: usize) -> Option<(String, usize)> {
    let first = tokens.get(start)?;
    let TokKind::Ident(first_name) = &first.kind else {
        return None;
    };
    let next_idx = skip_comments(tokens, start + 1);
    let next = tokens.get(next_idx)?;
    match &next.kind {
        TokKind::Eq => Some((first_name.clone(), next_idx)),
        TokKind::Dot if first_name == "_ENV" => {
            let member_idx = skip_comments(tokens, next_idx + 1);
            let TokKind::Ident(member_name) = &tokens.get(member_idx)?.kind else {
                return None;
            };
            if is_lua_keyword(member_name) {
                return None;
            }
            let eq_idx = skip_comments(tokens, member_idx + 1);
            if matches!(tokens.get(eq_idx).map(|t| &t.kind), Some(TokKind::Eq)) {
                Some((member_name.clone(), eq_idx))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn skip_comments(tokens: &[Token], mut idx: usize) -> usize {
    while matches!(tokens.get(idx).map(|t| &t.kind), Some(TokKind::Comment(_))) {
        idx += 1;
    }
    idx
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    Local,
    LocalName,
    Dot,
    Colon,
    Comma,
    Eq,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Function,
    If,
    Loop { waiting_do: bool },
    Do,
    Repeat,
    Brace,
    Paren,
}

fn update_block_stack(stack: &mut Vec<Block>, kind: &TokKind) {
    match kind {
        TokKind::Ident(word) => match word.as_str() {
            "function" => stack.push(Block::Function),
            "if" => stack.push(Block::If),
            "for" | "while" => stack.push(Block::Loop { waiting_do: true }),
            "do" => {
                if let Some(Block::Loop { waiting_do }) = stack.last_mut() {
                    if *waiting_do {
                        *waiting_do = false;
                        return;
                    }
                }
                stack.push(Block::Do);
            }
            "repeat" => stack.push(Block::Repeat),
            "until" => {
                if let Some(pos) = stack.iter().rposition(|b| matches!(b, Block::Repeat)) {
                    stack.truncate(pos);
                }
            }
            "end" => {
                if let Some(pos) = stack.iter().rposition(|b| {
                    matches!(
                        b,
                        Block::Function | Block::If | Block::Loop { .. } | Block::Do
                    )
                }) {
                    stack.truncate(pos);
                }
            }
            _ => {}
        },
        TokKind::LBrace => stack.push(Block::Brace),
        TokKind::RBrace => {
            if let Some(pos) = stack.iter().rposition(|b| matches!(b, Block::Brace)) {
                stack.truncate(pos);
            }
        }
        TokKind::LParen => stack.push(Block::Paren),
        TokKind::RParen => {
            if let Some(pos) = stack.iter().rposition(|b| matches!(b, Block::Paren)) {
                stack.truncate(pos);
            }
        }
        _ => {}
    }
}

fn is_lua_keyword(word: &str) -> bool {
    matches!(
        word,
        "and"
            | "break"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "false"
            | "for"
            | "function"
            | "goto"
            | "if"
            | "in"
            | "local"
            | "nil"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "then"
            | "true"
            | "until"
            | "while"
    )
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    start_line: usize,
    end_line: usize,
}

#[derive(Debug, Clone)]
enum TokKind {
    Comment(String),
    Ident(String),
    Str,
    Dot,
    Colon,
    Comma,
    Eq,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Other,
}

fn lex_lua(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }

        // Comment (-- ... or --[=*[ ... ]=*])
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start_line = line;
            i += 2;
            if let Some(level) = match_long_bracket_open(bytes, i) {
                let body_start = i + level + 2;
                let (body_end, next_i, end_line) =
                    consume_long_bracket(bytes, body_start, level, line);
                let body = String::from_utf8_lossy(&bytes[body_start..body_end]).into_owned();
                line = end_line;
                i = next_i;
                tokens.push(Token {
                    kind: TokKind::Comment(body),
                    start_line,
                    end_line,
                });
            } else {
                let body_start = i;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                let body = String::from_utf8_lossy(&bytes[body_start..i]).into_owned();
                tokens.push(Token {
                    kind: TokKind::Comment(body),
                    start_line,
                    end_line: start_line,
                });
            }
            continue;
        }

        // Long string ([=*[ ... ]=*])
        if b == b'[' {
            if let Some(level) = match_long_bracket_open(bytes, i) {
                let start_line = line;
                let body_start = i + level + 2;
                let (_, next_i, end_line) = consume_long_bracket(bytes, body_start, level, line);
                line = end_line;
                i = next_i;
                tokens.push(Token {
                    kind: TokKind::Str,
                    start_line,
                    end_line,
                });
                continue;
            }
        }

        // Short string ('...' or "...")
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start_line = line;
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        if bytes[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                    continue;
                }
                if c == b'\n' {
                    line += 1;
                    i += 1;
                    break;
                }
                if c == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(Token {
                kind: TokKind::Str,
                start_line,
                end_line: line,
            });
            continue;
        }

        // Identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            let start_line = line;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            tokens.push(Token {
                kind: TokKind::Ident(word),
                start_line,
                end_line: start_line,
            });
            continue;
        }

        // Multi-char operators to avoid misreading ==, ~=, <=, >=, ::, .., ...
        if matches!(
            (b, bytes.get(i + 1).copied()),
            (b'=', Some(b'='))
                | (b'~', Some(b'='))
                | (b'<', Some(b'='))
                | (b'>', Some(b'='))
                | (b':', Some(b':'))
                | (b'.', Some(b'.'))
        ) {
            let start_line = line;
            if b == b'.' && bytes.get(i + 2) == Some(&b'.') {
                i += 3;
            } else {
                i += 2;
            }
            tokens.push(Token {
                kind: TokKind::Other,
                start_line,
                end_line: start_line,
            });
            continue;
        }

        let start_line = line;
        let kind = match b {
            b'.' => TokKind::Dot,
            b':' => TokKind::Colon,
            b',' => TokKind::Comma,
            b'=' => TokKind::Eq,
            b'(' => TokKind::LParen,
            b')' => TokKind::RParen,
            b'{' => TokKind::LBrace,
            b'}' => TokKind::RBrace,
            _ => TokKind::Other,
        };
        i += 1;
        tokens.push(Token {
            kind,
            start_line,
            end_line: start_line,
        });
    }

    tokens
}

/// If `bytes[pos..]` begins a Lua long bracket `[=*[ `, returns the count of `=` signs.
fn match_long_bracket_open(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'[') {
        return None;
    }
    let mut level = 0usize;
    while bytes.get(pos + 1 + level) == Some(&b'=') {
        level += 1;
    }
    if bytes.get(pos + 1 + level) == Some(&b'[') {
        Some(level)
    } else {
        None
    }
}

/// Consumes until the matching `]=*]` (with `level` `=` signs) or EOF.
/// Returns `(body_end_idx, next_idx_after_closer, end_line)`.
fn consume_long_bracket(
    bytes: &[u8],
    start: usize,
    level: usize,
    mut line: usize,
) -> (usize, usize, usize) {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b']' {
            let mut eq = 0usize;
            while eq < level && bytes.get(i + 1 + eq) == Some(&b'=') {
                eq += 1;
            }
            if eq == level && bytes.get(i + 1 + level) == Some(&b']') {
                return (i, i + level + 2, line);
            }
        }
        if bytes[i] == b'\n' {
            line += 1;
        }
        i += 1;
    }
    (bytes.len(), bytes.len(), line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg_id(raw: &str) -> PackageId {
        raw.parse().unwrap()
    }

    #[test]
    fn exact_ten_exposed_phases() {
        assert_eq!(HookPhase::ALL.len(), 10);
        assert_eq!(HookPhase::PACKAGE_PHASES.len(), 8);
        assert_eq!(HookPhase::SYNC_PHASES.len(), 2);

        let names: Vec<&str> = HookPhase::ALL.iter().map(|p| p.as_func_name()).collect();
        assert_eq!(
            names,
            vec![
                "pkg_pretend",
                "pkg_setup",
                "pkg_nofetch",
                "src_unpack",
                "src_prepare",
                "src_install",
                "pkg_preinst",
                "pkg_postinst",
                "postsync",
                "repo_postsync",
            ]
        );
        assert!(!HookPhase::PkgNofetch.may_abort());
        assert!(HookPhase::PkgPretend.may_abort());
    }

    #[test]
    fn discovers_package_hooks_in_exact_order_without_bashrc_d_or_slots() {
        let dir = tempfile::tempdir().unwrap();
        let etc_portage = dir.path().join("etc/portage");
        let bashrc_d = etc_portage.join("bashrc.d");
        let env_pkg_dir = etc_portage.join("env/android/app");
        fs::create_dir_all(&bashrc_d).unwrap();
        fs::create_dir_all(&env_pkg_dir).unwrap();

        fs::write(etc_portage.join("bashrc.lua"), "").unwrap();
        fs::write(bashrc_d.join("10-ignored.lua"), "").unwrap();
        fs::write(env_pkg_dir.join("org.example.lua"), "").unwrap();
        fs::write(env_pkg_dir.join("org.example-1.2.3.lua"), "").unwrap();
        fs::write(env_pkg_dir.join("org.example:0.lua"), "").unwrap();

        let files = discover_package_hook_files(
            dir.path(),
            &pkg_id("android/app/org.example"),
            Some("1.2.3"),
        )
        .unwrap();

        assert_eq!(files.len(), 3);
        assert_eq!(files[0].kind, HookFileKind::Bashrc);
        assert_eq!(files[1].kind, HookFileKind::PackageEnv);
        assert_eq!(files[2].kind, HookFileKind::PackageVersionEnv);
    }

    #[test]
    fn rejects_slot_version_and_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let id = pkg_id("android/app/org.example");

        let slot_err = discover_package_hook_files(dir.path(), &id, Some("1.0:0")).unwrap_err();
        assert!(slot_err.to_string().contains("slot"));

        let traversal_err =
            discover_package_hook_files(dir.path(), &id, Some("../bad")).unwrap_err();
        assert!(matches!(traversal_err, HookError::InvalidPath { .. }));
    }

    #[test]
    fn ignores_leading_dot_files_in_env_and_sync_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let env_dir = dir.path().join("etc/portage/env/android/app");
        let postsync_dir = dir.path().join("etc/portage/postsync.d");
        let repo_postsync_dir = dir.path().join("etc/portage/repo.postsync.d");
        fs::create_dir_all(&env_dir).unwrap();
        fs::create_dir_all(&postsync_dir).unwrap();
        fs::create_dir_all(&repo_postsync_dir).unwrap();

        fs::write(env_dir.join(".hidden.lua"), "").unwrap();
        fs::write(postsync_dir.join(".00-skip.lua"), "").unwrap();
        fs::write(postsync_dir.join("b-second.lua"), "").unwrap();
        fs::write(postsync_dir.join("A-first.lua"), "").unwrap();
        fs::write(postsync_dir.join("note.txt"), "").unwrap();

        fs::write(repo_postsync_dir.join(".hidden.lua"), "").unwrap();
        fs::write(repo_postsync_dir.join("10-repo.lua"), "").unwrap();

        let env_files =
            discover_package_hook_files(dir.path(), &pkg_id("android/app/.hidden"), None).unwrap();
        assert!(env_files.is_empty());

        let postsync = discover_postsync_hook_files(dir.path()).unwrap();
        let names: Vec<_> = postsync
            .iter()
            .map(|e| e.path.file_name().unwrap().to_str().unwrap())
            .collect();
        // POSIX lexical byte order: 'A' (65) precedes 'b' (98).
        assert_eq!(names, vec!["A-first.lua", "b-second.lua"]);

        let repo_postsync = discover_repo_postsync_hook_files(dir.path()).unwrap();
        assert_eq!(repo_postsync.len(), 1);
        assert_eq!(repo_postsync[0].kind, HookFileKind::RepoPostsync);
    }

    #[test]
    fn rejects_directory_named_bashrc_lua() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc/portage/bashrc.lua")).unwrap();

        let err = discover_package_hook_files(dir.path(), &pkg_id("android/app/org.example"), None)
            .unwrap_err();
        assert!(matches!(err, HookError::Conflict { .. }));
    }

    #[test]
    fn classifies_allowed_bare_and_disallowed_hook_names() {
        assert_eq!(
            classify_global_hook_name(HookFileKind::Bashrc, "pre_pkg_pretend"),
            HookNameClassification::ValidPackageSlot(PackageHookSlot::new(
                HookPhase::PkgPretend,
                HookTiming::Pre
            ))
        );
        assert_eq!(
            classify_global_hook_name(HookFileKind::PackageEnv, "post_pkg_postinst"),
            HookNameClassification::ValidPackageSlot(PackageHookSlot::new(
                HookPhase::PkgPostinst,
                HookTiming::Post
            ))
        );
        assert_eq!(
            classify_global_hook_name(HookFileKind::Postsync, "postsync"),
            HookNameClassification::ValidSyncEntry(HookPhase::Postsync)
        );
        assert_eq!(
            classify_global_hook_name(HookFileKind::RepoPostsync, "repo_postsync"),
            HookNameClassification::ValidSyncEntry(HookPhase::RepoPostsync)
        );
        assert_eq!(
            classify_global_hook_name(HookFileKind::Bashrc, "format_message"),
            HookNameClassification::NotAHook
        );

        for bad in [
            "pkg_setup",
            "src_prepare",
            "postsync",
            "repo_postsync",
            "src_configure",
            "pre_src_compile",
            "post_src_test",
            "pre_pkg_prerm",
            "post_pkg_postrm",
            "pre_pkg_config",
            "pre_pkg_info",
            "pkg_autogen",
            "pre_pkg_autogen",
            "register_die_hook",
            "register_success_hook",
            "pre_postsync",
            "post_repo_postsync",
            "pre_setup",
            "post_prepare",
            "pre_unknown",
            "pkg_custom",
        ] {
            assert!(
                matches!(
                    classify_global_hook_name(HookFileKind::Bashrc, bad),
                    HookNameClassification::Invalid { .. }
                ),
                "expected '{bad}' to be rejected in bashrc.lua"
            );
        }

        assert!(matches!(
            classify_global_hook_name(HookFileKind::Postsync, "repo_postsync"),
            HookNameClassification::Invalid { .. }
        ));
        assert!(matches!(
            classify_global_hook_name(HookFileKind::RepoPostsync, "postsync"),
            HookNameClassification::Invalid { .. }
        ));
        assert!(matches!(
            classify_global_hook_name(HookFileKind::Postsync, "pre_pkg_pretend"),
            HookNameClassification::Invalid { .. }
        ));
    }

    #[test]
    fn scans_disabled_marker_single_function_and_comment_blocks() {
        let source = r#"
-- explanation above marker
-- getter-hook: disabled
-- explanation below marker
function pre_pkg_pretend(ctx)
  ctx:log("skip")
end

function post_pkg_postinst(ctx)
  ctx:log("keep")
end
"#;
        let scanned = scan_hook_source(source);
        assert_eq!(scanned.defs.len(), 2);
        assert_eq!(scanned.defs[0].name, "pre_pkg_pretend");
        assert!(scanned.defs[0].disabled);
        assert_eq!(scanned.defs[0].def_line, 5);
        assert_eq!(scanned.defs[0].fn_line, Some(5));
        assert!(scanned.is_disabled("pre_pkg_pretend", Some(5)));

        assert_eq!(scanned.defs[1].name, "post_pkg_postinst");
        assert!(!scanned.defs[1].disabled);
        assert!(!scanned.is_disabled("post_pkg_postinst", Some(9)));
    }

    #[test]
    fn ignores_disabled_marker_in_strings_blank_lines_and_nested_scopes() {
        let source = r#"
local note = [[
-- getter-hook: disabled
function pre_pkg_pretend(ctx) end
]]
local quoted = "-- getter-hook: disabled
"
-- getter-hook: disabled

function pre_pkg_pretend(ctx)
  if true then
    -- getter-hook: disabled
    local function helper()
      return 1
    end
    return helper()
  elseif false then
    return 2
  end
  for i = 1, 2 do
    do end
  end
end

-- getter-hook: disabled
pre_pkg_setup = function(ctx)
  ctx:log("disabled expr")
end

-- getter-hook: disabled
local pre_src_unpack = function(ctx)
  ctx:log("local ignored")
end

function post_src_unpack(ctx)
  ctx:log("active")
end
"#;
        let scanned = scan_hook_source(source);
        let names: Vec<(&str, bool)> = scanned
            .defs
            .iter()
            .map(|d| (d.name.as_str(), d.disabled))
            .collect();
        assert_eq!(
            names,
            vec![
                ("pre_pkg_pretend", false),
                ("pre_pkg_setup", true),
                ("post_src_unpack", false),
            ]
        );
    }

    #[test]
    fn handles_multiline_assignment_and_env_prefix() {
        let source = r#"
-- getter-hook: disabled
_ENV.pre_src_prepare =
  function(ctx)
    ctx:log("disabled")
  end

function _ENV.post_src_prepare(ctx)
  ctx:log("active")
end
"#;
        let scanned = scan_hook_source(source);
        assert_eq!(scanned.defs.len(), 2);
        assert_eq!(scanned.defs[0].name, "pre_src_prepare");
        assert_eq!(scanned.defs[0].def_line, 3);
        assert_eq!(scanned.defs[0].fn_line, Some(4));
        assert!(scanned.is_disabled("pre_src_prepare", Some(4)));

        assert_eq!(scanned.defs[1].name, "post_src_prepare");
        assert!(!scanned.is_disabled("post_src_prepare", Some(8)));
    }

    #[test]
    fn handles_marker_whitespace_long_brackets_and_crlf() {
        assert!(is_disabled_marker_comment(" getter-hook: disabled"));
        assert!(is_disabled_marker_comment("getter-hook:disabled"));
        assert!(is_disabled_marker_comment("  getter-hook :  disabled  \r"));
        assert!(!is_disabled_marker_comment(" getter-hook: enabled"));
        assert!(!is_disabled_marker_comment(" other: disabled"));

        let source = "local s = [=[\r\n[[-- getter-hook: disabled\r\nfunction pkg_setup() end]]\r\n]=]\r\n--[=[ getter-hook: disabled ]=]\r\nfunction pre_pkg_pretend(ctx)\r\nend\r\n";
        let scanned = scan_hook_source(source);
        assert_eq!(scanned.defs.len(), 1);
        assert_eq!(scanned.defs[0].name, "pre_pkg_pretend");
        assert!(scanned.defs[0].disabled);
        assert_eq!(scanned.defs[0].def_line, 6);
    }

    #[test]
    fn may_abort_matches_policy_and_error_codes_are_stable() {
        assert!(!HookPhase::PkgNofetch.may_abort());
        for phase in HookPhase::ALL {
            if phase != HookPhase::PkgNofetch {
                assert!(phase.may_abort(), "expected {phase:?} to allow abort");
            }
        }

        let aborted = HookError::Aborted {
            phase: HookPhase::PkgPretend,
            phase_func: "pre_pkg_pretend".to_owned(),
            timing: Some(HookTiming::Pre),
            source_path: None,
            message: "stop".to_owned(),
        };
        assert_eq!(aborted.code(), "hook.aborted");

        let forbidden = HookError::AbortForbidden {
            phase: HookPhase::PkgNofetch,
            phase_func: "pre_pkg_nofetch".to_owned(),
            source_path: None,
            message: "no".to_owned(),
        };
        assert_eq!(forbidden.code(), "hook.abort_forbidden");

        let perm = HookError::PermissionRequired {
            phase: HookPhase::SrcUnpack,
            missing: vec!["allow_free_network".to_owned()],
        };
        assert_eq!(perm.code(), "permission_required");
        assert_eq!(
            PostInstallHookError::from_hook_error(&aborted, "post_pkg_postinst").phase_func,
            "pre_pkg_pretend"
        );
    }

    #[test]
    fn validate_work_dir_relative_path_rejects_escapes_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let ok = validate_work_dir_relative_path(dir.path(), "sub/9999.lua").unwrap();
        assert_eq!(ok, dir.path().join("sub/9999.lua"));

        for bad in [
            "",
            "/etc/passwd",
            "../outside.lua",
            "a/../b.lua",
            "./9999.lua",
            "a\\b.lua",
            "C:/foo.lua",
            "bad\0name.lua",
        ] {
            let err = validate_work_dir_relative_path(dir.path(), bad).unwrap_err();
            assert_eq!(
                err.code(),
                "hook.work_dir_invalid_path",
                "expected invalid path for {bad:?}, got {err}"
            );
        }

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("secret.txt");
            fs::write(&outside_file, "secret").unwrap();
            std::os::unix::fs::symlink(&outside_file, dir.path().join("link.lua")).unwrap();
            let err = validate_work_dir_relative_path(dir.path(), "link.lua").unwrap_err();
            assert_eq!(err.code(), "hook.work_dir_invalid_path");
        }
    }

    #[test]
    fn sync_hooks_only_on_change_respects_default_override_and_transitive_masters() {
        let raw = "
[DEFAULT]
sync-hooks-only-on-change = yes

[base]
location = /r/base

[mid]
location = /r/mid
masters = base

[leaf]
location = /r/leaf
masters = mid

[always]
location = /r/always
sync-hooks-only-on-change = no

[cycle-a]
location = /r/a
masters = cycle-b

[cycle-b]
location = /r/b
masters = cycle-a
";
        let conf = ReposConfDocument::parse("etc/portage/repos.conf", raw).unwrap();
        let none_changed = BTreeSet::new();
        assert!(!should_run_repo_postsync(&conf, "base", &none_changed));
        assert!(!should_run_repo_postsync(&conf, "leaf", &none_changed));
        assert!(should_run_repo_postsync(&conf, "always", &none_changed));
        assert!(!should_run_repo_postsync(&conf, "cycle-a", &none_changed));

        let mut base_changed = BTreeSet::new();
        base_changed.insert("base".to_owned());
        assert!(should_run_repo_postsync(&conf, "base", &base_changed));
        assert!(should_run_repo_postsync(&conf, "mid", &base_changed));
        assert!(should_run_repo_postsync(&conf, "leaf", &base_changed));
        assert!(!should_run_repo_postsync(&conf, "cycle-a", &base_changed));

        // should_run_postsync follows per-repo eligibility and default when empty.
        assert!(!should_run_postsync(&conf, &[], &[]));
        let default_no = ReposConfDocument::parse("etc/portage/repos.conf", "").unwrap();
        assert!(should_run_postsync(&default_no, &[], &[]));
        let evs = vec![RepoSyncEvent::new("base", false)];
        assert!(!should_run_postsync(&conf, &evs, &[false]));
        assert!(should_run_postsync(&conf, &evs, &[true]));

        // SyncHookError preserves permission_required missing ids.
        let err = SyncHookError::from_hook_error(
            &HookError::PermissionRequired {
                phase: HookPhase::Postsync,
                missing: vec!["hook:postsync".to_owned()],
            },
            "postsync",
        );
        assert_eq!(err.code, "permission_required");
        assert_eq!(err.missing, vec!["hook:postsync".to_owned()]);
        assert_eq!(err.phase_func, "postsync");
    }

    #[test]
    fn repo_postsync_metadata_resolves_relative_locations_against_data_dir() {
        let data_dir = Path::new("/srv/getter-data");
        let repos_conf = ReposConfDocument::parse(
            Path::new("repos.conf"),
            "[autogen]\nlocation = repo/autogen\n\n[abs]\nlocation = /opt/repos/abs\n",
        )
        .unwrap();

        // Event without a location falls back to repos.conf.
        let event = RepoSyncEvent::new("autogen", true);
        let meta = RepoPostsyncMetadata::from_event_at(Some(data_dir), &event, &repos_conf);
        assert_eq!(meta.location, Some(data_dir.join("repo/autogen")));

        // Failed syncs record the configured relative location verbatim.
        let failed =
            RepoSyncEvent::new("autogen", false).with_location(Some(PathBuf::from("repo/autogen")));
        let meta = RepoPostsyncMetadata::from_event_at(Some(data_dir), &failed, &repos_conf);
        assert_eq!(meta.location, Some(data_dir.join("repo/autogen")));

        // Absolute locations are kept as written.
        let abs = RepoSyncEvent::new("abs", true);
        let meta = RepoPostsyncMetadata::from_event_at(Some(data_dir), &abs, &repos_conf);
        assert_eq!(meta.location, Some(PathBuf::from("/opt/repos/abs")));
    }
}
