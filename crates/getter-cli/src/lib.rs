//! User-facing getter CLI implementation.
//!
//! The CLI is intentionally thin: it owns command parsing and JSON envelopes,
//! while durable state is initialized through `getter-storage` so the command
//! surface exercises the same Rust-owned SQLite direction used by embedders.

mod core_cmd;
mod core_pairing;
#[cfg(target_os = "linux")]
mod linux_terminal;
mod remote_cli;

pub use core_pairing::run_with_core_input;

use getter_core::autogen::InstalledInventory;
use getter_core::diagnostics::validate_repository_path;
use getter_core::lua::evaluate_package_directory_script;
use getter_core::repository::{
    default_repository_priority, RepositoryMetadata, RepositoryPackageDirectoryLayout,
    REPO_API_VERSION_V1,
};
use getter_core::runtime::{GetterRuntime, SealedActionPlan};
use getter_core::task::{
    DownloadTaskRequest, InstallHandoffStatus, TaskEventPage, DOWNLOAD_REQUEST_FORMAT,
    DOWNLOAD_REQUEST_VERSION,
};
use getter_core::update::{run_offline_update_check, OfflineUpdateCheckFixture};
use getter_core::{PackageId, RepositoryId, RepositoryPriority};
use getter_downloader::{
    cancel_download_task, record_install_result, run_fake_download_task, submit_fake_download_task,
};
use getter_operations::autogen::{self, AutogenAcceptance, AutogenOperationError};
use getter_operations::fdroid_autogen;
use getter_operations::github_autogen;
use getter_operations::github_latest_commit::{self, GithubLatestCommitOperationError};
use getter_operations::github_releases::{self, GithubReleaseOperationError};
use getter_operations::legacy_room::{self, LegacyRoomOperationError};
use getter_operations::local_settings::{self, pairing, Request as LocalSetting};
use getter_operations::onboarding::{self, SetupAcceptance, SetupPreview};
use getter_operations::runtime as runtime_operations;
use getter_operations::startup as startup_operations;
use getter_operations::text_state_store;
pub use getter_rpc::pairing::PairingReply;
use getter_storage::legacy_room::{
    map_legacy_app, LegacyAppKind, LegacyAppRecord, LegacyExtraAppRecord, LegacyPackageResolution,
};
use getter_storage::{
    CacheDb, MainDb, StorageError, StoredPackageResolution, StoredRepository, StoredTrackedPackage,
    TrackedPackageUpsert,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::{io::AsyncBufRead, time::Instant};

const MAIN_DB_FILE: &str = "main.db";
const CACHE_DB_FILE: &str = "cache.db";
const MIGRATION_REPORTS_DIR: &str = "migration-reports";
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliInvocation {
    pub data_dir: PathBuf,
    pub command: CliCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Init,
    Startup {
        inventory: Option<PathBuf>,
    },
    StartupPeerSummary {
        inventory: Option<PathBuf>,
    },
    SetupPreview {
        inventory: PathBuf,
    },
    SetupApply {
        preview: PathBuf,
        acceptance: SetupAcceptance,
    },
    AppList,
    AppShow {
        package_id: PackageId,
        inventory: Option<PathBuf>,
    },
    AppCheck {
        package_id: PackageId,
        inventory: Option<PathBuf>,
    },
    AppBuild {
        overrides: Option<std::collections::BTreeMap<String, String>>,
        package_id: PackageId,
        host: Option<String>,
        confirm: bool,
        install: bool,
    },
    AppDownload {
        package_id: PackageId,
    },
    AppInstall {
        package_id: PackageId,
    },
    HubList,
    Remote {
        args: Vec<String>,
    },
    RepoList,
    RepoAdd {
        id: RepositoryId,
        path: PathBuf,
        priority: Option<RepositoryPriority>,
    },
    RepoEval {
        id: RepositoryId,
    },
    RepoValidate {
        path: PathBuf,
    },
    RepoSync {
        repos: Vec<String>,
    },
    PackageEval {
        package_id: PackageId,
        repo_id: Option<RepositoryId>,
    },
    StorageValidate,
    PermissionsList {
        source: Option<String>,
        pending: bool,
    },
    PermissionsGrant {
        id: String,
    },
    PermissionsRevoke {
        id: String,
    },
    PermissionsGrantAllPending,
    WorldList {
        tag: Option<String>,
        set: Option<String>,
    },
    WorldShow {
        atom: String,
    },
    Deps {
        package_id: String,
        candidate_version: Option<String>,
    },
    Depclean {
        execute: bool,
        force: bool,
        package_ids: Vec<String>,
    },
    WorldTag {
        atom: String,
        add: Vec<String>,
        remove: Vec<String>,
    },
    WorldNote {
        atom: String,
        text: Option<String>,
    },
    LocalSetting(LocalSetting),
    ConfigRestore {
        path: PathBuf,
        confirm: bool,
        restore_id: bool,
    },
    ConfigShow {
        package: Option<String>,
        version: Option<String>,
        repository: Option<String>,
        name: Option<String>,
    },
    ConfigSchema,
    ConfigClassify {
        paths: Vec<String>,
    },
    DaemonConfigGet {
        key: String,
    },
    DaemonConfigSet {
        key: String,
        value: String,
    },
    ConfigRead {
        path: String,
    },
    BackupExport {
        output: Option<PathBuf>,
    },
    BackupRestore {
        path: PathBuf,
        restore_permissions: bool,
    },
    JsonRpc {
        request: Option<String>,
    },
    VersionPin {
        package_id: PackageId,
        version: String,
    },
    VersionUnpin {
        package_id: PackageId,
    },
    UpdateCheck {
        fixture: PathBuf,
    },
    DebugFakeTaskSubmit {
        request: PathBuf,
    },
    DebugFakeTaskRun {
        task_id: String,
    },
    DebugFakeTaskList,
    DebugFakeTaskCancel {
        task_id: String,
    },
    DebugFakeTaskEvents {
        after: u64,
        limit: usize,
    },
    DebugFakeTaskInstallResult {
        handoff_id: String,
        status: InstallHandoffStatus,
    },
    RuntimeScript {
        script: PathBuf,
    },
    AutogenInstalledPreview {
        inventory: PathBuf,
    },
    AutogenInstalledApply {
        preview: PathBuf,
        acceptance: AutogenAcceptance,
    },
    AutogenCleanupPreview {
        inventory: PathBuf,
    },
    AutogenCleanupApply {
        preview: PathBuf,
        acceptance: AutogenAcceptance,
    },
    AutogenFdroidPreview {
        index: PathBuf,
        inventory: Option<PathBuf>,
        package_names: Vec<String>,
    },
    AutogenFdroidApply {
        preview: PathBuf,
        acceptance: AutogenAcceptance,
    },
    AutogenGithubPreview {
        owner: String,
        repo: String,
        android_package: String,
        display_name: Option<String>,
        releases: PathBuf,
        asset_include: Option<String>,
        asset_exclude: Option<String>,
        include_prereleases: bool,
    },
    AutogenGithubApply {
        preview: PathBuf,
        acceptance: AutogenAcceptance,
    },
    ProviderGithubReleases {
        owner: String,
        repo: String,
        releases: Option<PathBuf>,
        asset_include: Option<String>,
        asset_exclude: Option<String>,
        include_prereleases: bool,
        refresh: bool,
    },
    ProviderGithubLatestCommit {
        owner: String,
        repo: String,
        reference: Option<String>,
        commit: PathBuf,
        refresh: bool,
    },
    LegacyImportRoomBundle {
        bundle: PathBuf,
    },
    LegacyImportRoomDb {
        db: PathBuf,
    },
    LegacyReportList,
    Serve {
        options: ServerOptions,
    },
    ServerConfigShow,
    ServerConfigSet {
        options: ServerOptions,
    },
    Daemon {
        args: Vec<String>,
    },
    AppImage {
        action: String,
        args: Vec<String>,
    },
    Node {
        action: String,
        args: Vec<String>,
    },
    Python {
        action: String,
        args: Vec<String>,
    },
}

/// Command-line overrides for the JSON-RPC server expose settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerOptions {
    pub bind: Option<String>,
    pub expose: Option<bool>,
    pub allowlist_enabled: Option<bool>,
    pub allow_ips: Vec<String>,
    pub clear_allow_ips: bool,
    pub trusted_proxies: Vec<String>,
    pub clear_trusted_proxies: bool,
    pub web_dir: Option<Option<PathBuf>>,
    pub token: Option<Option<String>>,
    pub max_connections: Option<usize>,
    pub timeout_secs: Option<u64>,
    pub save: bool,
}

fn parse_server_options(args: &[String]) -> Result<ServerOptions, CliError> {
    let mut options = ServerOptions::default();
    let mut index = 0;
    let value = |index: usize, flag: &str| -> Result<String, CliError> {
        args.get(index + 1)
            .cloned()
            .ok_or_else(|| CliError::Usage(format!("{flag} requires a value")))
    };
    while index < args.len() {
        match args[index].as_str() {
            "--bind" => {
                options.bind = Some(value(index, "--bind")?);
                index += 1;
            }
            "--expose" => options.expose = Some(true),
            "--local" => options.expose = Some(false),
            "--allowlist" => options.allowlist_enabled = Some(true),
            "--no-allowlist" => options.allowlist_enabled = Some(false),
            "--allow-ip" => {
                let entry = value(index, "--allow-ip")?;
                getter_rpc::IpRule::parse(&entry)
                    .map_err(|error| CliError::Usage(error.to_string()))?;
                options.allow_ips.push(entry);
                index += 1;
            }
            "--clear-allow-ips" => options.clear_allow_ips = true,
            "--trusted-proxy" => {
                let entry = value(index, "--trusted-proxy")?;
                getter_rpc::IpRule::parse(&entry)
                    .map_err(|error| CliError::Usage(error.to_string()))?;
                options.trusted_proxies.push(entry);
                index += 1;
            }
            "--clear-trusted-proxies" => options.clear_trusted_proxies = true,
            "--web-dir" => {
                options.web_dir = Some(Some(PathBuf::from(value(index, "--web-dir")?)));
                index += 1;
            }
            "--no-web-dir" => options.web_dir = Some(None),
            "--token" => {
                options.token = Some(Some(value(index, "--token")?));
                index += 1;
            }
            "--no-token" => options.token = Some(None),
            "--max-connections" => {
                let raw = value(index, "--max-connections")?;
                options.max_connections = Some(raw.parse::<usize>().map_err(|_| {
                    CliError::Usage(format!("--max-connections must be an integer, got {raw:?}"))
                })?);
                index += 1;
            }
            "--timeout" => {
                let raw = value(index, "--timeout")?;
                let secs = parse_timeout_secs(&raw)?;
                options.timeout_secs = Some(secs);
                index += 1;
            }
            "--save" => options.save = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported server option: {other}"
                )))
            }
        }
        index += 1;
    }
    Ok(options)
}

fn apply_server_options(settings: &mut getter_rpc::RpcServerSettings, options: &ServerOptions) {
    if let Some(bind) = &options.bind {
        settings.bind = Some(bind.clone());
    }
    if let Some(expose) = options.expose {
        settings.expose = expose;
    }
    if options.clear_allow_ips {
        settings.allow_ips.clear();
    }
    if options.clear_trusted_proxies {
        settings.trusted_proxies.clear();
    }
    if !options.trusted_proxies.is_empty() {
        settings
            .trusted_proxies
            .extend(options.trusted_proxies.iter().cloned());
    }
    if let Some(web_dir) = &options.web_dir {
        settings.web_dir = web_dir.clone();
    }
    if !options.allow_ips.is_empty() {
        settings.allow_ips.extend(options.allow_ips.iter().cloned());
        if options.allowlist_enabled.is_none() {
            settings.allowlist_enabled = true;
        }
    }
    if let Some(enabled) = options.allowlist_enabled {
        settings.allowlist_enabled = enabled;
    }
    if let Some(token) = &options.token {
        settings.token = token.clone();
    }
    if let Some(max) = options.max_connections {
        settings.max_connections = Some(max);
    }
    if let Some(secs) = options.timeout_secs {
        let ms = secs * 1000;
        settings.read_timeout_ms = Some(ms);
        settings.write_timeout_ms = Some(ms);
    }
}

pub fn parse_timeout_secs(raw: &str) -> Result<u64, CliError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::Usage(format!(
            "--timeout must be an unsigned integer in seconds (>= 1), got {raw:?}"
        )));
    }
    let secs = raw.parse::<u64>().map_err(|_| {
        CliError::Usage(format!(
            "--timeout must be an unsigned integer in seconds (>= 1), got {raw:?}"
        ))
    })?;
    if secs < 1 || secs.checked_mul(1000).is_none() {
        return Err(CliError::Usage(format!(
            "--timeout must be an unsigned integer in seconds (>= 1), got {raw:?}"
        )));
    }
    Ok(secs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    Success = 0,
    GenericFailure = 1,
    Usage = 2,
    Storage = 10,
    Migration = 20,
    Provider = 30,
    Download = 40,
}

impl ExitCode {
    pub const fn code(self) -> i32 {
        self as i32
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("one or more backup files could not be restored")]
    RestoreFailed(Value),
    #[error("repository error: {0}")]
    Repository(String),
    #[error("package evaluation error: {0}")]
    PackageEval(String),
    #[error("update check error: {0}")]
    Update(String),
    #[error("download task error: {0}")]
    Download(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("autogen error: {0}")]
    Autogen(String),
    #[error("app is not tracked: {0}")]
    AppUntracked(String),
    #[error("app is disabled: {0}")]
    AppDisabled(String),
    #[error("{detail}")]
    AppOperation {
        code: &'static str,
        message: &'static str,
        detail: String,
    },
    #[error("provider error: {0}")]
    Provider(String),
    #[error("remote check error: {message}")]
    Remote { message: String },
    #[error("Legacy Room export bundle is invalid")]
    InvalidLegacyBundle { report_path: PathBuf },
    #[error("Legacy Room bundle import is not implemented yet")]
    UnsupportedLegacyBundle { report_path: PathBuf },
    #[error("Legacy Room database is invalid")]
    InvalidLegacyDb { report_path: PathBuf },
    #[error("Legacy Room database version is not supported")]
    UnsupportedLegacyDb { report_path: PathBuf },
    #[error("permission required: {detail}")]
    PermissionRequired {
        missing: Vec<String>,
        detail: String,
    },
}

impl CliError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Usage(_) => ExitCode::Usage,
            Self::Storage(_) | Self::RestoreFailed(_) => ExitCode::Storage,
            Self::Repository(_)
            | Self::PackageEval(_)
            | Self::Update(_)
            | Self::Runtime(_)
            | Self::Autogen(_) => ExitCode::GenericFailure,
            Self::AppUntracked(_) | Self::AppDisabled(_) | Self::AppOperation { .. } => {
                ExitCode::GenericFailure
            }
            Self::Provider(_) => ExitCode::Provider,
            Self::Remote { .. } => ExitCode::GenericFailure,
            Self::Download(_) => ExitCode::Download,
            Self::InvalidLegacyBundle { .. }
            | Self::UnsupportedLegacyBundle { .. }
            | Self::InvalidLegacyDb { .. }
            | Self::UnsupportedLegacyDb { .. } => ExitCode::Migration,
            Self::PermissionRequired { .. } => ExitCode::GenericFailure,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            Self::Usage(_) => "cli.usage",
            Self::Storage(_) => "storage.error",
            Self::RestoreFailed(_) => "config.restore_failed",
            Self::Repository(_) => "repository.error",
            Self::PackageEval(_) => "package.eval_error",
            Self::Update(_) => "update.check_error",
            Self::Download(_) => "download.task_error",
            Self::Runtime(_) => "runtime.error",
            Self::Autogen(_) => "autogen.error",
            Self::AppUntracked(_) => "app.untracked",
            Self::AppDisabled(_) => "app.disabled",
            Self::AppOperation { code, .. } => code,
            Self::Provider(_) => "provider.error",
            Self::Remote { .. } => "remote.error",
            Self::InvalidLegacyBundle { .. } => "migration.invalid_bundle",
            Self::UnsupportedLegacyBundle { .. } => "migration.unsupported_bundle",
            Self::InvalidLegacyDb { .. } => "migration.invalid_db",
            Self::UnsupportedLegacyDb { .. } => "migration.unsupported_db",
            Self::PermissionRequired { .. } => "permission_required",
        }
    }

    fn message(&self) -> &'static str {
        match self {
            Self::Usage(_) => "Invalid getter CLI usage",
            Self::Storage(_) => "Getter storage operation failed",
            Self::RestoreFailed(_) => "One or more backup files could not be restored",
            Self::Repository(_) => "Getter repository operation failed",
            Self::PackageEval(_) => "Getter package evaluation failed",
            Self::Update(_) => "Getter update check failed",
            Self::Download(_) => "Getter download task operation failed",
            Self::Runtime(_) => "Getter runtime operation failed",
            Self::Autogen(_) => "Getter autogen operation failed",
            Self::AppUntracked(_) => "Getter app is not tracked",
            Self::AppDisabled(_) => "Getter app is disabled",
            Self::AppOperation { message, .. } => message,
            Self::Provider(_) => "Getter provider operation failed",
            Self::Remote { .. } => "Remote SSH operation failed",
            Self::InvalidLegacyBundle { .. } => "Legacy Room export bundle is invalid",
            Self::UnsupportedLegacyBundle { .. } => {
                "Legacy Room bundle import is not implemented yet"
            }
            Self::InvalidLegacyDb { .. } => "Legacy Room database is invalid",
            Self::UnsupportedLegacyDb { .. } => "Legacy Room database version is not supported",
            Self::PermissionRequired { .. } => "permission required",
        }
    }

    fn detail(&self) -> Option<&str> {
        match self {
            Self::Usage(detail)
            | Self::Storage(detail)
            | Self::Repository(detail)
            | Self::PackageEval(detail)
            | Self::Update(detail)
            | Self::Download(detail)
            | Self::Runtime(detail)
            | Self::Autogen(detail)
            | Self::AppUntracked(detail)
            | Self::AppDisabled(detail)
            | Self::Provider(detail) => Some(detail.as_str()),
            Self::Remote { message, .. } => Some(message.as_str()),
            Self::AppOperation { detail, .. } => Some(detail.as_str()),
            Self::RestoreFailed(_)
            | Self::InvalidLegacyBundle { .. }
            | Self::UnsupportedLegacyBundle { .. }
            | Self::InvalidLegacyDb { .. }
            | Self::UnsupportedLegacyDb { .. } => None,
            Self::PermissionRequired { detail, .. } => Some(detail.as_str()),
        }
    }

    fn report_path(&self) -> Option<&Path> {
        match self {
            Self::InvalidLegacyBundle { report_path }
            | Self::UnsupportedLegacyBundle { report_path }
            | Self::InvalidLegacyDb { report_path }
            | Self::UnsupportedLegacyDb { report_path } => Some(report_path.as_path()),
            Self::Usage(_)
            | Self::RestoreFailed(_)
            | Self::Storage(_)
            | Self::Repository(_)
            | Self::PackageEval(_)
            | Self::Update(_)
            | Self::Download(_)
            | Self::Runtime(_)
            | Self::Autogen(_)
            | Self::AppUntracked(_)
            | Self::AppDisabled(_)
            | Self::AppOperation { .. }
            | Self::Remote { .. }
            | Self::Provider(_)
            | Self::PermissionRequired { .. } => None,
        }
    }
}

impl From<StorageError> for CliError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value.to_string())
    }
}

impl From<AutogenOperationError> for CliError {
    fn from(value: AutogenOperationError) -> Self {
        match value {
            AutogenOperationError::Storage(source) => Self::Storage(source.to_string()),
            AutogenOperationError::Repository(detail) => Self::Repository(detail),
            AutogenOperationError::MissingGeneratedRepository { .. } => {
                Self::Autogen(value.to_string())
            }
            AutogenOperationError::Autogen(detail) => Self::Autogen(detail),
            AutogenOperationError::Permission(error) => permission_cli_error(error),
        }
    }
}

impl From<LegacyRoomOperationError> for CliError {
    fn from(value: LegacyRoomOperationError) -> Self {
        match value {
            LegacyRoomOperationError::Storage(detail) => Self::Storage(detail),
            LegacyRoomOperationError::UnsupportedDb { report_path } => {
                Self::UnsupportedLegacyDb { report_path }
            }
            LegacyRoomOperationError::InvalidDb { report_path } => {
                Self::InvalidLegacyDb { report_path }
            }
        }
    }
}

impl From<GithubLatestCommitOperationError> for CliError {
    fn from(value: GithubLatestCommitOperationError) -> Self {
        match value {
            GithubLatestCommitOperationError::Storage(source) => Self::Storage(source.to_string()),
            GithubLatestCommitOperationError::InvalidRequest(detail) => Self::Usage(detail),
            other => Self::Provider(other.to_string()),
        }
    }
}

impl From<GithubReleaseOperationError> for CliError {
    fn from(value: GithubReleaseOperationError) -> Self {
        match value {
            GithubReleaseOperationError::Storage(source) => Self::Storage(source.to_string()),
            GithubReleaseOperationError::InvalidRequest(detail) => Self::Usage(detail),
            GithubReleaseOperationError::Permission(error) => permission_cli_error(error),
            other => Self::Provider(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    pub exit_code: ExitCode,
    pub stdout: String,
    pub stderr: String,
}

/// Parse and execute a getter CLI invocation, returning stdout/stderr and the
/// supported process exit code. This is used by the binary entrypoint and by
/// tests so command behavior stays consistent.
pub fn run<I, S>(args: I) -> CliOutput
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut captured = Vec::new();
    let mut output = run_with_command_sink(args, &mut captured);
    if !captured.is_empty() {
        output.stderr = String::from_utf8_lossy(&captured).into_owned();
    }
    output
}

/// Only a process entry point may read the operator's terminal, never the forwarded CLI handler.
pub fn run_process() -> CliOutput {
    let args: Vec<_> = std::env::args().collect();
    if let [_, flag, dir, id, host, fingerprint, action] = args.as_slice() {
        if flag == "--getter-build-worker" && matches!(action.as_str(), "build" | "install") {
            let (exit_code, reply) = match getter_operations::build::execute(
                Path::new(dir),
                id,
                (!host.is_empty()).then_some(host.as_str()),
                fingerprint,
                action == "install",
            ) {
                Ok(result) => (ExitCode::Success, json!({"result":result})),
                Err(error) => (ExitCode::GenericFailure, json!({"error":error})),
            };
            return CliOutput {
                exit_code,
                stdout: reply.to_string(),
                stderr: String::new(),
            };
        }
    }
    let mut sink = std::io::stderr();
    #[cfg(target_os = "linux")]
    if let Some(output) = linux_terminal::try_add(&args, &mut sink) {
        return output;
    }
    run_with_command_sink(args, &mut sink)
}

pub fn run_with_command_sink<I, S>(args: I, sink: &mut dyn Write) -> CliOutput
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    if let Some(output) = core_cmd::try_forward(&args, sink) {
        return output;
    }
    run_with_pairing(args, sink, None)
}

/// Only a trusted Rust caller can supply the transport. It retains the stream,
/// enforces the deadline and reports `Paired` only after local admission.
/// Supply a time-enabled Tokio runtime. Invoke the CLI from synchronous code,
/// outside any async runtime context. Use cancellable input, not a background
/// thread blocked on stdin.
pub struct PairingHost<'a> {
    pub runtime: &'a tokio::runtime::Runtime,
    pub input: &'a mut (dyn AsyncBufRead + Unpin),
    pub contact:
        &'a mut dyn FnMut(&Path, pairing::Action) -> Result<PairingReply, local_settings::Error>,
}

/// A short CLI owns the entire local host. Even a timeout or failed prompt ends the stream.
pub fn run_with_local_host<I, S>(
    args: I,
    sink: &mut dyn Write,
    input: &mut (dyn AsyncBufRead + Unpin),
    host: getter_rpc::pairing::LocalHost,
) -> CliOutput
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let output = run_with_pairing(
        args,
        sink,
        Some(PairingHost {
            runtime: host.runtime(),
            input,
            contact: &mut |dir, action| host.contact(dir, action),
        }),
    );
    host.stop();
    output
}

impl PairingHost<'_> {
    fn pair(
        self,
        dir: &Path,
        action: pairing::Action,
        sink: &mut dyn Write,
    ) -> Result<Value, local_settings::Error> {
        use pairing::{Action, Failure};
        let Action::Connect(target) = action else {
            return Err(Failure::Unconfirmed.into());
        };
        let address = target.address.clone();
        if let PairingReply::Review(prompt, deadline) =
            (self.contact)(dir, Action::Connect(target))?
        {
            if prompt.address != address {
                return Err(Failure::Unconfirmed.into());
            }
            let decision = self
                .runtime
                .block_on(read_decision(prompt, deadline, self.input, sink))?;
            let cancelled = decision.peer_fingerprint.is_none();
            let reply = (self.contact)(dir, Action::Decide(decision))?;
            if cancelled {
                return Err(Failure::Cancelled.into());
            }
            if !matches!(reply, PairingReply::Paired) {
                return Err(Failure::Unconfirmed.into());
            }
        }
        Ok(json!({"paired":true}))
    }
}

pub fn run_with_pairing<I, S>(
    args: I,
    sink: &mut dyn Write,
    host: Option<PairingHost<'_>>,
) -> CliOutput
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    command_output(run_inner(args, sink, host))
}

fn command_output(result: Result<String, (String, CliError)>) -> CliOutput {
    match result {
        Ok(stdout) => CliOutput {
            exit_code: ExitCode::Success,
            stdout,
            stderr: String::new(),
        },
        Err((command_name, error)) => {
            let exit_code = error.exit_code();
            let stderr = match error {
                CliError::Usage(_) => usage_text(),
                _ => String::new(),
            };
            CliOutput {
                exit_code,
                stdout: error_envelope(&command_name, &error),
                stderr,
            }
        }
    }
}

fn run_inner<I, S>(
    args: I,
    sink: &mut dyn Write,
    host: Option<PairingHost<'_>>,
) -> Result<String, (String, CliError)>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let invocation = parse_args(args).map_err(|error| ("unknown".to_owned(), error))?;
    let command_name = invocation.command.name();
    let backup = matches!(
        invocation.command,
        CliCommand::LocalSetting(LocalSetting::Backup) | CliCommand::BackupExport { output: None }
    );
    let data = execute(invocation, sink, host).map_err(|error| (command_name.to_owned(), error))?;
    let stdout = success_envelope(command_name, data);
    // A redirected CLI envelope must fit the same import limit as the raw bundle.
    if backup && stdout.len() > local_settings::MAX_BACKUP_BYTES {
        return Err((
            command_name.to_owned(),
            CliError::Storage("Backup output exceeds 8 MiB".into()),
        ));
    }
    Ok(stdout)
}

fn format_resolved_command(command: &Value) -> String {
    fn quote(value: &str) -> String {
        if !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        {
            value.to_owned()
        } else {
            format!("'{}'", value.replace('\'', "'\\''"))
        }
    }
    let executable = command
        .get("executable")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut words = vec![quote(executable)];
    words.extend(
        command
            .get("args")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(quote),
    );
    format!("installer command: {}\n", words.join(" "))
}

pub fn parse_args<I, S>(args: I) -> Result<CliInvocation, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args: Vec<String> = args.into_iter().map(Into::into).collect();
    if args
        .first()
        .is_some_and(|arg| arg != "--data-dir" && arg != "--json")
    {
        args.remove(0);
    }

    // `--json` is accepted as a global flag. Every command already writes a
    // JSON envelope to stdout (diagnostics go to stderr), so it only documents
    // the machine-readable contract used by remote checks.
    let mut separator = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let mut index = 0;
    while index < separator.min(args.len()) {
        if args[index] == "--json" {
            args.remove(index);
            separator = separator.saturating_sub(1);
            continue;
        }
        index += 1;
    }

    if args.first().map(String::as_str) != Some("--data-dir") {
        return Err(CliError::Usage(
            "missing required --data-dir <path> global option".to_owned(),
        ));
    }
    if args.len() < 3 {
        return Err(CliError::Usage(
            "missing command after --data-dir <path>".to_owned(),
        ));
    }

    let data_dir = PathBuf::from(args[1].clone());
    let command_args = &args[2..];
    let command = match command_args {
        [command] if command == "init" => CliCommand::Init,
        [command] if command == "startup" => CliCommand::Startup { inventory: None },
        [command, flag, inventory] if command == "startup" && flag == "--inventory" => {
            CliCommand::Startup {
                inventory: Some(PathBuf::from(inventory)),
            }
        }
        [command, flag] if command == "startup" && flag == "--peer-summary" => {
            CliCommand::StartupPeerSummary { inventory: None }
        }
        [command, summary, flag, inventory]
            if command == "startup" && summary == "--peer-summary" && flag == "--inventory" =>
        {
            CliCommand::StartupPeerSummary {
                inventory: Some(PathBuf::from(inventory)),
            }
        }
        [domain, command, flag, inventory]
            if domain == "setup" && command == "preview" && flag == "--inventory" =>
        {
            CliCommand::SetupPreview {
                inventory: PathBuf::from(inventory),
            }
        }
        [domain, command, flag, preview, rest @ ..]
            if domain == "setup" && command == "apply" && flag == "--preview" =>
        {
            CliCommand::SetupApply {
                preview: PathBuf::from(preview),
                acceptance: parse_setup_acceptance(rest)?,
            }
        }
        [domain, command] if domain == "app" && command == "list" => CliCommand::AppList,
        [domain, command, id, rest @ ..]
            if domain == "app"
                && (command == "build"
                    || (command == "install" && rest.iter().any(|arg| arg == "--source"))) =>
        {
            let install = command == "install";
            let mut overrides = None;
            let mut host = None;
            let mut confirm = None;
            let mut source = false;
            let mut args = rest.iter();
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--host" if host.is_none() => {
                        host = Some(
                            args.next()
                                .ok_or_else(|| CliError::Usage("expected --host OS-ARCH".into()))?
                                .clone(),
                        )
                    }
                    "--client-build-env" if overrides.is_none() => {
                        let map: std::collections::BTreeMap<String, String> = serde_json::from_str(
                            args.next().map_or("", String::as_str),
                        )
                        .map_err(|_| CliError::Usage("invalid client build settings".into()))?;
                        if map.keys().any(|key| {
                            !getter_operations::config::build_override_names().any(|k| k == key)
                        }) {
                            return Err(CliError::Usage("unsupported build setting".into()));
                        }
                        overrides = Some(map);
                    }
                    "--source" if install && !source => source = true,
                    "--pretend" | "--confirm" if confirm.is_none() => {
                        confirm = Some(arg == "--confirm")
                    }
                    _ => return Err(CliError::Usage(format!("invalid build option: {arg}"))),
                }
            }
            CliCommand::AppBuild {
                overrides,
                package_id: parse_package_id(id)?,
                host,
                confirm: confirm.unwrap_or(false),
                install,
            }
        }
        [domain, command, package_id]
            if domain == "app"
                && (command == "show"
                    || command == "check"
                    || command == "download"
                    || command == "install") =>
        {
            let package_id = parse_package_id(package_id)?;
            match command.as_str() {
                "show" => CliCommand::AppShow {
                    package_id,
                    inventory: None,
                },
                "check" => CliCommand::AppCheck {
                    package_id,
                    inventory: None,
                },
                "download" => CliCommand::AppDownload { package_id },
                _ => CliCommand::AppInstall { package_id },
            }
        }
        [domain, command, package_id, flag, inventory]
            if domain == "app"
                && (command == "show" || command == "check")
                && flag == "--inventory" =>
        {
            let package_id = parse_package_id(package_id)?;
            let inventory = Some(PathBuf::from(inventory));
            if command == "show" {
                CliCommand::AppShow {
                    package_id,
                    inventory,
                }
            } else {
                CliCommand::AppCheck {
                    package_id,
                    inventory,
                }
            }
        }
        [domain, command] if domain == "hub" && command == "list" => CliCommand::HubList,
        [domain, rest @ ..] if domain == "remote" => CliCommand::Remote {
            args: rest.to_vec(),
        },
        [domain, command] if domain == "repo" && command == "list" => CliCommand::RepoList,
        [domain, command, id, path] if domain == "repo" && command == "add" => {
            CliCommand::RepoAdd {
                id: parse_repository_id(id)?,
                path: PathBuf::from(path),
                priority: None,
            }
        }
        [domain, command, id, path, flag, priority]
            if domain == "repo" && command == "add" && flag == "--priority" =>
        {
            CliCommand::RepoAdd {
                id: parse_repository_id(id)?,
                path: PathBuf::from(path),
                priority: Some(parse_priority(priority)?),
            }
        }
        [domain, command, id] if domain == "repo" && command == "eval" => CliCommand::RepoEval {
            id: parse_repository_id(id)?,
        },
        [domain, command, path] if domain == "repo" && command == "validate" => {
            CliCommand::RepoValidate {
                path: PathBuf::from(path),
            }
        }
        [domain, command, rest @ ..] if domain == "repo" && command == "sync" => {
            let mut repos = Vec::with_capacity(rest.len());
            for raw in rest {
                if raw.starts_with('-') {
                    return Err(CliError::Usage(format!(
                        "unsupported repo sync argument: {raw}"
                    )));
                }
                repos.push(raw.to_owned());
            }
            CliCommand::RepoSync { repos }
        }
        [domain, command, package_id] if domain == "package" && command == "eval" => {
            CliCommand::PackageEval {
                package_id: parse_package_id(package_id)?,
                repo_id: None,
            }
        }
        [domain, command, package_id, flag, repo_id]
            if domain == "package" && command == "eval" && flag == "--repo" =>
        {
            CliCommand::PackageEval {
                package_id: parse_package_id(package_id)?,
                repo_id: Some(parse_repository_id(repo_id)?),
            }
        }
        [domain, command] if domain == "storage" && command == "validate" => {
            CliCommand::StorageValidate
        }
        [domain, command] if domain == "permissions" && command == "list" => {
            CliCommand::PermissionsList {
                source: None,
                pending: false,
            }
        }
        [domain, command, flag]
            if domain == "permissions" && command == "list" && flag == "--pending" =>
        {
            CliCommand::PermissionsList {
                source: None,
                pending: true,
            }
        }
        [domain, command, flag, source]
            if domain == "permissions" && command == "list" && flag == "--source" =>
        {
            CliCommand::PermissionsList {
                source: Some(source.clone()),
                pending: false,
            }
        }
        [domain, command, flag, source, pending]
            if domain == "permissions"
                && command == "list"
                && flag == "--source"
                && pending == "--pending" =>
        {
            CliCommand::PermissionsList {
                source: Some(source.clone()),
                pending: true,
            }
        }
        [domain, command, pending, flag, source]
            if domain == "permissions"
                && command == "list"
                && pending == "--pending"
                && flag == "--source" =>
        {
            CliCommand::PermissionsList {
                source: Some(source.clone()),
                pending: true,
            }
        }
        [domain, command, id] if domain == "permissions" && command == "grant" => {
            CliCommand::PermissionsGrant { id: id.clone() }
        }
        [domain, command, id] if domain == "permissions" && command == "revoke" => {
            CliCommand::PermissionsRevoke { id: id.clone() }
        }
        [domain, command] if domain == "permissions" && command == "grant-all-pending" => {
            CliCommand::PermissionsGrantAllPending
        }
        [domain, command, rest @ ..] if domain == "world" && command == "list" => {
            parse_world_list_args(rest)?
        }
        [domain, command, atom] if domain == "world" && command == "show" => {
            CliCommand::WorldShow { atom: atom.clone() }
        }
        [command, rest @ ..] if command == "deps" => parse_deps_args(rest)?,
        [command, rest @ ..] if command == "depclean" => parse_depclean_args(rest)?,
        [domain, command, atom, rest @ ..] if domain == "world" && command == "tag" => {
            parse_world_tag_args(atom, rest)?
        }
        [domain, command, atom, rest @ ..] if domain == "world" && command == "note" => {
            parse_world_note_args(atom, rest)?
        }
        [domain, rest @ ..] if domain == "peer" => CliCommand::LocalSetting(parse_peer(rest)?),
        [domain, command] if domain == "config" && command == "backup" => {
            CliCommand::LocalSetting(LocalSetting::Backup)
        }
        [domain, command, path, flags @ ..] if domain == "config" && command == "restore" => {
            let (confirm, restore_id) = match flags {
                [] => (false, false),
                [apply] if apply == "--confirm" => (true, false),
                [apply, id] if apply == "--confirm" && id == "--restore-id" => (true, true),
                _ => {
                    return Err(CliError::Usage(
                        "config restore <backup.json> [--confirm [--restore-id]]".into(),
                    ))
                }
            };
            CliCommand::ConfigRestore {
                path: path.into(),
                confirm,
                restore_id,
            }
        }
        [domain, command, rest @ ..] if domain == "config" && command == "peer-reconcile" => {
            let usage = || {
                CliError::Usage(
                    "config peer-reconcile [--seconds <n>] (0 disables the timer)".into(),
                )
            };
            CliCommand::LocalSetting(match rest {
                [] => LocalSetting::PeerReconcile {},
                [flag, value]
                    if flag == "--seconds" && value.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    LocalSetting::SetPeerReconcile {
                        seconds: value.parse().map_err(|_| usage())?,
                    }
                }
                _ => return Err(usage()),
            })
        }
        [domain, command, rest @ ..] if domain == "config" && command == "pairing-permissions" => {
            CliCommand::LocalSetting(match rest {
                [] => LocalSetting::PairingPermissions { permissions: None },
                [flag, value] if flag == "--permission" => LocalSetting::SetPairingPermissions {
                    permissions: pairing_permissions(value),
                },
                _ => {
                    return Err(CliError::Usage(
                        "config pairing-permissions [--permission <list|none>]".into(),
                    ))
                }
            })
        }
        [domain, command, rest @ ..] if domain == "config" && command == "node-id" => {
            CliCommand::LocalSetting(match rest {
                [] => LocalSetting::NodeId,
                [flag] if flag == "--random" => LocalSetting::RandomNodeId,
                [flag, id, confirm] if flag == "--set" && confirm == "--confirm" => {
                    LocalSetting::SetNodeId {
                        node_id: id.clone(),
                        confirm: true,
                    }
                }
                _ => {
                    return Err(CliError::Usage(
                        "config node-id [--random | --set <uuid> --confirm]".into(),
                    ))
                }
            })
        }
        [domain, command, key] if domain == "config" && command == "get" => {
            CliCommand::DaemonConfigGet { key: key.clone() }
        }
        [domain, command, key, value] if domain == "config" && command == "set" => {
            CliCommand::DaemonConfigSet {
                key: key.clone(),
                value: value.clone(),
            }
        }
        [domain, command, rest @ ..] if domain == "config" && command == "show" => {
            parse_config_show_args(rest)?
        }
        [domain, command] if domain == "config" && command == "schema" => CliCommand::ConfigSchema,
        [domain, command, rest @ ..] if domain == "config" && command == "classify" => {
            CliCommand::ConfigClassify {
                paths: rest.to_vec(),
            }
        }
        [domain, command, path] if domain == "config" && command == "read" => {
            CliCommand::ConfigRead { path: path.clone() }
        }
        [domain, command] if domain == "backup" && command == "export" => {
            CliCommand::BackupExport { output: None }
        }
        [domain, command, flag, output]
            if domain == "backup" && command == "export" && flag == "--output" =>
        {
            CliCommand::BackupExport {
                output: Some(PathBuf::from(output)),
            }
        }
        [domain, command, path] if domain == "backup" && command == "restore" => {
            CliCommand::BackupRestore {
                path: PathBuf::from(path),
                restore_permissions: false,
            }
        }
        [domain, command, path, flag]
            if domain == "backup" && command == "restore" && flag == "--restore-permissions" =>
        {
            CliCommand::BackupRestore {
                path: PathBuf::from(path),
                restore_permissions: true,
            }
        }
        [domain] if domain == "rpc" => CliCommand::JsonRpc { request: None },
        [domain, flag, request] if domain == "rpc" && flag == "--request" => CliCommand::JsonRpc {
            request: Some(request.clone()),
        },
        [domain, command, package_id, version] if domain == "version" && command == "pin" => {
            CliCommand::VersionPin {
                package_id: parse_package_id(package_id)?,
                version: version.clone(),
            }
        }
        [domain, command, package_id] if domain == "version" && command == "unpin" => {
            CliCommand::VersionUnpin {
                package_id: parse_package_id(package_id)?,
            }
        }
        [domain, command, flag, fixture]
            if domain == "update" && command == "check" && flag == "--fixture" =>
        {
            CliCommand::UpdateCheck {
                fixture: PathBuf::from(fixture),
            }
        }
        [domain, subject, command, flag, request]
            if domain == "debug"
                && subject == "fake-task"
                && command == "submit"
                && flag == "--request" =>
        {
            CliCommand::DebugFakeTaskSubmit {
                request: PathBuf::from(request),
            }
        }
        [domain, subject, command, task_id]
            if domain == "debug" && subject == "fake-task" && command == "run" =>
        {
            CliCommand::DebugFakeTaskRun {
                task_id: task_id.clone(),
            }
        }
        [domain, subject, command]
            if domain == "debug" && subject == "fake-task" && command == "list" =>
        {
            CliCommand::DebugFakeTaskList
        }
        [domain, subject, command, task_id]
            if domain == "debug" && subject == "fake-task" && command == "cancel" =>
        {
            CliCommand::DebugFakeTaskCancel {
                task_id: task_id.clone(),
            }
        }
        [domain, subject, command, after_flag, after, limit_flag, limit]
            if domain == "debug"
                && subject == "fake-task"
                && command == "events"
                && after_flag == "--after"
                && limit_flag == "--limit" =>
        {
            CliCommand::DebugFakeTaskEvents {
                after: parse_u64(after, "--after")?,
                limit: parse_positive_usize(limit, "--limit")?,
            }
        }
        [domain, subject, command, handoff_id, status_flag, status]
            if domain == "debug"
                && subject == "fake-task"
                && command == "install-result"
                && status_flag == "--status" =>
        {
            CliCommand::DebugFakeTaskInstallResult {
                handoff_id: handoff_id.clone(),
                status: parse_install_handoff_status(status)?,
            }
        }
        [domain, command, flag, script]
            if domain == "runtime" && command == "script" && flag == "--script" =>
        {
            CliCommand::RuntimeScript {
                script: PathBuf::from(script),
            }
        }
        [domain, subject, action, flag, inventory]
            if domain == "autogen"
                && subject == "installed"
                && action == "preview"
                && flag == "--inventory" =>
        {
            CliCommand::AutogenInstalledPreview {
                inventory: PathBuf::from(inventory),
            }
        }
        [domain, subject, action, flag, preview, rest @ ..]
            if domain == "autogen"
                && subject == "installed"
                && action == "apply"
                && flag == "--preview" =>
        {
            CliCommand::AutogenInstalledApply {
                preview: PathBuf::from(preview),
                acceptance: parse_autogen_acceptance(rest)?,
            }
        }
        [domain, subject, action, flag, inventory]
            if domain == "autogen"
                && subject == "cleanup"
                && action == "preview"
                && flag == "--inventory" =>
        {
            CliCommand::AutogenCleanupPreview {
                inventory: PathBuf::from(inventory),
            }
        }
        [domain, subject, action, rest @ ..]
            if domain == "autogen" && subject == "fdroid" && action == "preview" =>
        {
            let (index, inventory, package_names) = parse_fdroid_autogen_preview_args(rest)?;
            CliCommand::AutogenFdroidPreview {
                index,
                inventory,
                package_names,
            }
        }
        [domain, subject, action, flag, preview, rest @ ..]
            if domain == "autogen"
                && subject == "fdroid"
                && action == "apply"
                && flag == "--preview" =>
        {
            CliCommand::AutogenFdroidApply {
                preview: PathBuf::from(preview),
                acceptance: parse_autogen_acceptance(rest)?,
            }
        }
        [domain, subject, action, rest @ ..]
            if domain == "autogen" && subject == "github" && action == "preview" =>
        {
            let args = parse_autogen_github_preview_args(rest)?;
            CliCommand::AutogenGithubPreview {
                owner: args.owner,
                repo: args.repo,
                android_package: args.android_package,
                display_name: args.display_name,
                releases: args.releases,
                asset_include: args.asset_include,
                asset_exclude: args.asset_exclude,
                include_prereleases: args.include_prereleases,
            }
        }
        [domain, subject, action, flag, preview, rest @ ..]
            if domain == "autogen"
                && subject == "github"
                && action == "apply"
                && flag == "--preview" =>
        {
            CliCommand::AutogenGithubApply {
                preview: PathBuf::from(preview),
                acceptance: parse_autogen_acceptance(rest)?,
            }
        }
        [domain, provider, action, rest @ ..]
            if domain == "provider" && provider == "github" && action == "releases" =>
        {
            let args = parse_provider_github_releases_args(rest)?;
            CliCommand::ProviderGithubReleases {
                owner: args.owner,
                repo: args.repo,
                releases: args.releases,
                asset_include: args.asset_include,
                asset_exclude: args.asset_exclude,
                include_prereleases: args.include_prereleases,
                refresh: args.refresh,
            }
        }
        [domain, provider, action, rest @ ..]
            if domain == "provider" && provider == "github" && action == "latest-commit" =>
        {
            let args = parse_provider_github_latest_commit_args(rest)?;
            CliCommand::ProviderGithubLatestCommit {
                owner: args.owner,
                repo: args.repo,
                reference: args.reference,
                commit: args.commit,
                refresh: args.refresh,
            }
        }
        [domain, subject, action, flag, preview, rest @ ..]
            if domain == "autogen"
                && subject == "cleanup"
                && action == "apply"
                && flag == "--preview" =>
        {
            CliCommand::AutogenCleanupApply {
                preview: PathBuf::from(preview),
                acceptance: parse_autogen_acceptance(rest)?,
            }
        }
        [domain, command, bundle] if domain == "legacy" && command == "import-room-bundle" => {
            CliCommand::LegacyImportRoomBundle {
                bundle: PathBuf::from(bundle),
            }
        }
        [domain, command, db] if domain == "legacy" && command == "import-room-db" => {
            CliCommand::LegacyImportRoomDb {
                db: PathBuf::from(db),
            }
        }
        [domain, command] if domain == "legacy" && command == "report-list" => {
            CliCommand::LegacyReportList
        }
        [command, rest @ ..] if command == "daemon" => CliCommand::Daemon {
            args: rest.to_vec(),
        },
        [command, rest @ ..] if command == "serve" => CliCommand::Serve {
            options: parse_server_options(rest)?,
        },
        [domain, command] if domain == "server" && command == "status" => {
            CliCommand::ServerConfigShow
        }
        [domain, command] if domain == "server" && command == "config" => {
            CliCommand::ServerConfigShow
        }
        [domain, action, rest @ ..] if domain == "appimage" => CliCommand::AppImage {
            action: action.clone(),
            args: rest.to_vec(),
        },
        [domain, action, rest @ ..] if domain == "node" => CliCommand::Node {
            action: action.clone(),
            args: rest.to_vec(),
        },
        [domain, action, rest @ ..] if domain == "python" => CliCommand::Python {
            action: action.clone(),
            args: rest.to_vec(),
        },
        [domain, sub, command] if domain == "server" && sub == "config" && command == "show" => {
            CliCommand::ServerConfigShow
        }
        [domain, sub, command, rest @ ..]
            if domain == "server" && sub == "config" && command == "set" =>
        {
            CliCommand::ServerConfigSet {
                options: parse_server_options(rest)?,
            }
        }
        _ => {
            return Err(CliError::Usage(format!(
                "unsupported command: {}",
                command_args.join(" ")
            )))
        }
    };

    Ok(CliInvocation { data_dir, command })
}

fn map_app_error(error: getter_operations::app::AppOperationError) -> CliError {
    match error {
        getter_operations::app::AppOperationError::Untracked(id) => {
            CliError::AppUntracked(id.to_string())
        }
        getter_operations::app::AppOperationError::Disabled(id) => {
            CliError::AppDisabled(id.to_string())
        }
        getter_operations::app::AppOperationError::PermissionRequired { missing } => {
            CliError::PermissionRequired {
                detail: missing.join(", "),
                missing,
            }
        }
        other => CliError::AppOperation {
            code: other.code(),
            message: other.message(),
            detail: other.detail(),
        },
    }
}

fn version_pin_cli_error(
    package_id: &PackageId,
    error: getter_operations::world::WorldOperationError,
) -> CliError {
    match error {
        getter_operations::world::WorldOperationError::NotFound(_) => {
            CliError::AppUntracked(package_id.to_string())
        }
        other => world_cli_error(other),
    }
}

fn world_cli_error(error: getter_operations::world::WorldOperationError) -> CliError {
    match error {
        getter_operations::world::WorldOperationError::InvalidAtom(_)
        | getter_operations::world::WorldOperationError::InvalidTag(_)
        | getter_operations::world::WorldOperationError::InvalidSet(_)
        | getter_operations::world::WorldOperationError::InvalidPinVersion(_) => {
            CliError::Usage(error.to_string())
        }
        getter_operations::world::WorldOperationError::NotFound(detail) => CliError::AppOperation {
            code: "world.not_found",
            message: "Getter world entry was not found",
            detail,
        },
        getter_operations::world::WorldOperationError::Config(detail) => CliError::AppOperation {
            code: "config.error",
            message: "Getter configuration could not be loaded",
            detail,
        },
        getter_operations::world::WorldOperationError::TextState(source) => {
            CliError::Storage(source.to_string())
        }
    }
}

fn permission_cli_error(error: getter_operations::permissions::PermissionError) -> CliError {
    match error {
        getter_operations::permissions::PermissionError::Required(required) => {
            CliError::PermissionRequired {
                detail: required.missing.join(", "),
                missing: required.missing,
            }
        }
        other => CliError::Storage(other.to_string()),
    }
}

fn config_ui_cli_error(error: getter_operations::config_ui_rpc::ConfigUiRpcError) -> CliError {
    match error {
        getter_operations::config_ui_rpc::ConfigUiRpcError::InvalidParams(_)
        | getter_operations::config_ui_rpc::ConfigUiRpcError::InvalidPath { .. }
        | getter_operations::config_ui_rpc::ConfigUiRpcError::SymlinkRejected { .. }
        | getter_operations::config_ui_rpc::ConfigUiRpcError::UnsupportedPath { .. } => {
            CliError::Usage(error.message())
        }
        other => CliError::AppOperation {
            code: other.string_code(),
            message: "Getter configuration UI operation failed",
            detail: other.message(),
        },
    }
}

fn pairing_permissions(raw: &str) -> Vec<String> {
    if raw == "none" {
        Vec::new()
    } else {
        raw.split(',').map(|part| part.trim().to_owned()).collect()
    }
}

trait PromptOutput {
    async fn show(&mut self, bytes: &[u8]) -> std::io::Result<()>;
}

impl<W: Write + ?Sized> PromptOutput for W {
    async fn show(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.write_all(bytes)?;
        self.flush()
    }
}

async fn read_decision(
    prompt: pairing::Prompt,
    deadline: Instant,
    input: &mut (dyn AsyncBufRead + Unpin),
    sink: &mut (impl PromptOutput + ?Sized),
) -> Result<pairing::Decision, pairing::Failure> {
    use pairing::Failure;
    if Instant::now() >= deadline {
        return Err(Failure::Unconfirmed);
    }
    let input = tokio::time::timeout_at(deadline, prompt_pairing_to(&prompt, input, sink))
        .await
        .map_err(|_| Failure::Unconfirmed)?;
    if Instant::now() >= deadline {
        return Err(Failure::Unconfirmed);
    }
    Ok(input.unwrap_or(pairing::Decision {
        pairing_id: prompt.pairing_id,
        peer_fingerprint: None,
        permissions: None,
    }))
}

/// Read one local decision. Keep the CLI's JSON stdout separate from the prompt.
pub async fn prompt_pairing(
    review: &pairing::Prompt,
    input: impl AsyncBufRead + Unpin,
    output: &mut dyn Write,
) -> std::io::Result<pairing::Decision> {
    prompt_pairing_to(review, input, output).await
}

async fn prompt_pairing_to(
    review: &pairing::Prompt,
    mut input: impl AsyncBufRead + Unpin,
    sink: &mut (impl PromptOutput + ?Sized),
) -> std::io::Result<pairing::Decision> {
    async fn line(input: &mut (impl AsyncBufRead + Unpin)) -> std::io::Result<String> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};
        let mut text = String::new();
        input.take(129).read_line(&mut text).await?;
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        Ok(text.trim().to_string())
    }
    let qr = qrcode::QrCode::new(&review.local_fingerprint)
        .map_err(|_| std::io::ErrorKind::InvalidData)?;
    let mut output = Vec::new();
    if review.recheck {
        writeln!(
            output,
            "Pairing records differ. Check both fingerprints again before granting access."
        )?;
    }
    writeln!(output, "Pair with {} at {}", review.peer_id, review.address)?;
    writeln!(
        output,
        "Scan on the other device to check this device's fingerprint:"
    )?;
    // Keep dark modules on a light background regardless of the terminal theme.
    for row in qr
        .render::<qrcode::render::unicode::Dense1x2>()
        .build()
        .lines()
    {
        writeln!(output, "\x1b[30;107m{row}\x1b[0m")?;
    }
    writeln!(output, "Local SHA-256: {}", review.local_fingerprint)?;
    writeln!(output, "Peer SHA-256:  {}", review.peer_fingerprint)?;
    let selected = if review.permissions.is_empty() {
        "none".to_owned()
    } else {
        review.permissions.join(",")
    };
    writeln!(
        output,
        "Permissions ({} or none). Enter to keep [{selected}]:",
        review.available.join(",")
    )?;
    sink.show(&output).await?;
    let change = line(&mut input).await?;
    sink.show(
        b"Enter the fingerprint shown on the other device to confirm, or press Enter to cancel:\n",
    )
    .await?;
    let checked = line(&mut input).await?;
    let confirm = !checked.is_empty();
    Ok(pairing::Decision {
        pairing_id: review.pairing_id.clone(),
        peer_fingerprint: confirm.then(|| checked.to_ascii_lowercase()),
        permissions: confirm.then(|| {
            if change.is_empty() {
                review.permissions.clone()
            } else {
                pairing_permissions(&change)
            }
        }),
    })
}

fn parse_peer(args: &[String]) -> Result<LocalSetting, CliError> {
    let usage = || {
        CliError::Usage("peer list | add <host:port> [--name <name>] [--permission <list|none> | --force] | edit <key> <host:port> [--name <name>] | remove <key> | unpair <uuid> [--base-hash <hash> --confirm [--keep-addresses]] | permissions <uuid> [--base-hash <hash> --permission <list|none>] | inventory <uuid> | subscription <uuid> [--base-hash <hash> --inventory on|off]".into())
    };
    let (key, address, mut rest) = match args {
        [cmd] if cmd == "list" => return Ok(LocalSetting::PeerList { legacy: None }),
        [cmd, id, flags @ ..] if cmd == "permissions" => {
            let peer_id = id.clone();
            return Ok(match flags {
                [] => LocalSetting::PeerPermissions { peer_id },
                [base, hash, flag, value] if base == "--base-hash" && flag == "--permission" => {
                    LocalSetting::SetPeerPermissions {
                        peer_id,
                        base_hash: hash.clone(),
                        permissions: pairing_permissions(value),
                    }
                }
                _ => return Err(usage()),
            });
        }
        [cmd, id] if cmd == "inventory" => {
            return Ok(LocalSetting::PeerInventory {
                peer_id: id.clone(),
            });
        }
        [cmd, id, flags @ ..] if cmd == "subscription" => {
            let peer_id = id.clone();
            return Ok(match flags {
                [] => LocalSetting::PeerSubscription { peer_id },
                [base, hash, flag, value] if base == "--base-hash" && flag == "--inventory" => {
                    LocalSetting::SetPeerSubscription {
                        peer_id,
                        base_hash: hash.clone(),
                        inventory: match value.as_str() {
                            "on" => true,
                            "off" => false,
                            _ => return Err(usage()),
                        },
                    }
                }
                _ => return Err(usage()),
            });
        }
        [cmd, id, flags @ ..] if cmd == "unpair" => {
            let (base_hash, keep_addresses) = match flags {
                [] => (None, false),
                [base, hash, confirm, rest @ ..]
                    if base == "--base-hash" && confirm == "--confirm" =>
                {
                    let keep = match rest {
                        [] => false,
                        [flag] if flag == "--keep-addresses" => true,
                        _ => return Err(usage()),
                    };
                    (Some(hash.clone()), keep)
                }
                _ => return Err(usage()),
            };
            return Ok(LocalSetting::PeerUnpair {
                peer_id: id.clone(),
                confirm: base_hash.is_some(),
                base_hash,
                keep_addresses,
            });
        }
        [cmd, key] if cmd == "remove" => return Ok(LocalSetting::PeerRemove { key: key.clone() }),
        [cmd, address, rest @ ..] if cmd == "add" => (None, address, rest),
        [cmd, key, address, rest @ ..] if cmd == "edit" => (Some(key.clone()), address, rest),
        _ => return Err(usage()),
    };
    let mut force = key.is_some();
    let mut name = None;
    let mut permissions = None;
    while !rest.is_empty() {
        match rest {
            [flag, value, tail @ ..] if flag == "--permission" && permissions.is_none() => {
                permissions = Some(pairing_permissions(value));
                rest = tail;
            }
            [flag, tail @ ..] if flag == "--force" && !force => {
                force = true;
                rest = tail;
            }
            [flag, value, tail @ ..]
                if flag == "--name" && name.is_none() && !value.starts_with("--") =>
            {
                name = Some(value.clone());
                rest = tail;
            }
            _ => return Err(usage()),
        }
    }
    Ok(LocalSetting::PeerSave {
        key,
        address: address.clone(),
        name,
        permissions,
        force,
    })
}

fn read_backup(path: &Path) -> Result<String, CliError> {
    use std::io::Read;
    let mut content = String::new();
    fs::File::open(path)
        .and_then(|file| {
            file.take(local_settings::MAX_BACKUP_BYTES as u64 + 1)
                .read_to_string(&mut content)
        })
        .map_err(|e| CliError::Storage(format!("{}: {e}", path.display())))?;
    Ok(content)
}

fn local_setting_error(error: local_settings::Error) -> CliError {
    match error {
        local_settings::Error::Invalid(message) => CliError::Usage(message),
        local_settings::Error::Storage(message) => CliError::Storage(message),
        local_settings::Error::Pairing(failure) => CliError::AppOperation {
            code: failure.codes().0,
            message: "Getter could not complete pairing",
            detail: failure.to_string(),
        },
    }
}

fn config_cli_error(error: getter_operations::config_rpc::ConfigOperationError) -> CliError {
    match error {
        getter_operations::config_rpc::ConfigOperationError::InvalidParams(_) => {
            CliError::Usage(error.to_string())
        }
        getter_operations::config_rpc::ConfigOperationError::Config(source) => {
            CliError::AppOperation {
                code: "config.error",
                message: "Getter configuration could not be loaded",
                detail: source.to_string(),
            }
        }
    }
}

fn parse_config_show_args(args: &[String]) -> Result<CliCommand, CliError> {
    let mut package = None;
    let mut version = None;
    let mut repository = None;
    let mut name = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--package" | "--atom" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --package".to_owned()))?;
                if package.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate --package option".to_owned()));
                }
                idx += 2;
            }
            "--version" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --version".to_owned()))?;
                if version.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate --version option".to_owned()));
                }
                idx += 2;
            }
            "--repo" | "--repository" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --repo".to_owned()))?;
                if repository.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate --repo option".to_owned()));
                }
                idx += 2;
            }
            "--name" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --name".to_owned()))?;
                if name.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate --name option".to_owned()));
                }
                idx += 2;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported config show argument: {other}"
                )));
            }
        }
    }
    Ok(CliCommand::ConfigShow {
        package,
        version,
        repository,
        name,
    })
}

fn parse_deps_args(args: &[String]) -> Result<CliCommand, CliError> {
    let mut package_id: Option<String> = None;
    let mut candidate_version: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--candidate" => {
                let value = args.get(idx + 1).ok_or_else(|| {
                    CliError::Usage("deps --candidate requires a version argument".to_owned())
                })?;
                candidate_version = Some(value.clone());
                idx += 2;
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unsupported deps argument: {other}"
                )));
            }
            other => {
                if package_id.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra deps argument: {other}"
                    )));
                }
                package_id = Some(other.to_owned());
                idx += 1;
            }
        }
    }
    let package_id = package_id.ok_or_else(|| {
        CliError::Usage("usage: getter deps <package-id> [--candidate <version>]".to_owned())
    })?;
    Ok(CliCommand::Deps {
        package_id,
        candidate_version,
    })
}

fn parse_depclean_args(args: &[String]) -> Result<CliCommand, CliError> {
    let mut execute = false;
    let mut force = false;
    let mut package_ids = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--execute" => execute = true,
            "--force" => force = true,
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unsupported depclean argument: {other}"
                )));
            }
            other => package_ids.push(other.to_owned()),
        }
    }
    Ok(CliCommand::Depclean {
        execute,
        force,
        package_ids,
    })
}

fn parse_world_list_args(args: &[String]) -> Result<CliCommand, CliError> {
    let mut tag = None;
    let mut set = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--tag" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --tag".to_owned()))?;
                if tag.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate --tag option".to_owned()));
                }
                idx += 2;
            }
            "--set" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --set".to_owned()))?;
                if set.replace(value.clone()).is_some() {
                    return Err(CliError::Usage("duplicate --set option".to_owned()));
                }
                idx += 2;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported world list argument: {other}"
                )));
            }
        }
    }
    Ok(CliCommand::WorldList { tag, set })
}

fn parse_world_tag_args(atom: &str, args: &[String]) -> Result<CliCommand, CliError> {
    let mut add = Vec::new();
    let mut remove = Vec::new();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--add" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --add".to_owned()))?;
                add.push(value.clone());
                idx += 2;
            }
            "--remove" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| CliError::Usage("missing value for --remove".to_owned()))?;
                remove.push(value.clone());
                idx += 2;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported world tag argument: {other}"
                )));
            }
        }
    }
    if add.is_empty() && remove.is_empty() {
        return Err(CliError::Usage(
            "world tag requires at least one --add or --remove flag".to_owned(),
        ));
    }
    Ok(CliCommand::WorldTag {
        atom: atom.to_owned(),
        add,
        remove,
    })
}

fn parse_world_note_args(atom: &str, args: &[String]) -> Result<CliCommand, CliError> {
    match args {
        [flag] if flag == "--clear" => Ok(CliCommand::WorldNote {
            atom: atom.to_owned(),
            text: None,
        }),
        [text] if text.starts_with("--") => Err(CliError::Usage(format!(
            "unsupported world note argument: {text}"
        ))),
        [text] => Ok(CliCommand::WorldNote {
            atom: atom.to_owned(),
            text: Some(text.clone()),
        }),
        _ => Err(CliError::Usage(
            "world note requires either <text> or --clear".to_owned(),
        )),
    }
}

fn execute(
    invocation: CliInvocation,
    command_sink: &mut dyn Write,
    host: Option<PairingHost<'_>>,
) -> Result<Value, CliError> {
    // Every CLI command knows the data dir; apply its TLS settings even when
    // the command does not bootstrap (for example `repo sync`).
    getter_operations::tls_policy::set_config_data_dir(&invocation.data_dir);
    match invocation.command {
        CliCommand::Startup { ref inventory }
        | CliCommand::StartupPeerSummary { ref inventory } => {
            let inventory = match inventory {
                Some(path) => read_installed_inventory(path)?,
                None => InstalledInventory::new(Vec::new()),
            };
            let snapshot = startup_operations::startup(&invocation.data_dir, inventory)
                .map_err(|error| CliError::Storage(error.to_string()))?;
            if matches!(invocation.command, CliCommand::StartupPeerSummary { .. }) {
                serde_json::to_value(snapshot.peer_summary())
            } else {
                serde_json::to_value(snapshot)
            }
            .map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::Init => {
            let bootstrap = startup_operations::bootstrap_data_dir(&invocation.data_dir)
                .map_err(|error| CliError::Storage(error.to_string()))?;
            Ok(json!({
                "data_dir": bootstrap.data_dir,
                "main_db": bootstrap.main_db.path,
                "cache_db": bootstrap.cache_db.path,
                "repo": bootstrap.repo,
                "rc": bootstrap.rc,
                "repo_metadata": bootstrap.repo_metadata,
                "distdir": bootstrap.distdir,
                "portage_tmpdir": bootstrap.portage_tmpdir,
                "portage_logdir": bootstrap.portage_logdir,
            }))
        }
        CliCommand::AppList => {
            open_initialized_storage(&invocation.data_dir)?;
            let records = text_state_store::list_tracked_packages(&invocation.data_dir)
                .map_err(|error| CliError::Storage(error.to_string()))?;
            Ok(json!({ "apps": tracked_packages_json(records) }))
        }
        CliCommand::AppShow {
            package_id,
            inventory,
        } => {
            let inventory = match inventory {
                Some(path) => read_installed_inventory(&path)?,
                None => InstalledInventory::new(Vec::new()),
            };
            serde_json::to_value(
                getter_operations::app::inspect_app(&invocation.data_dir, inventory, &package_id)
                    .map_err(map_app_error)?,
            )
            .map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::AppBuild {
            overrides,
            package_id,
            host,
            confirm,
            install,
        } => {
            let id = package_id.to_string();
            let fail = |detail| CliError::AppOperation {
                code: "build.failed",
                message: "Source build failed",
                detail,
            };
            let plan = getter_operations::build::preview_with_env(
                &invocation.data_dir,
                &id,
                host.as_deref(),
                overrides.as_ref(),
            )
            .map_err(fail)?;
            if !confirm {
                return Ok(plan);
            }
            let fingerprint = plan["fingerprint"]
                .as_str()
                .ok_or_else(|| fail("missing build fingerprint".into()))?;
            getter_rpc::build::run(
                &invocation.data_dir,
                &id,
                host.as_deref(),
                fingerprint,
                install,
                overrides.as_ref(),
            )
            .map_err(fail)
        }
        CliCommand::AppDownload { package_id } => {
            let result = getter_operations::app::download_app(&invocation.data_dir, &package_id)
                .map_err(map_app_error)?;
            serde_json::to_value(result).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::AppInstall { package_id } => {
            struct StreamingObserver<'a>(std::cell::RefCell<&'a mut dyn Write>);
            impl getter_operations::app::CommandObserver for StreamingObserver<'_> {
                fn before_execute(
                    &self,
                    command: &getter_operations::app::ResolvedInstallerCommand,
                ) -> std::io::Result<()> {
                    let value = serde_json::to_value(command).expect("command serializes");
                    let mut sink = self.0.borrow_mut();
                    sink.write_all(format_resolved_command(&value).as_bytes())?;
                    sink.flush()
                }
            }
            let result = getter_operations::app::install_app_with_observer(
                &invocation.data_dir,
                &package_id,
                &StreamingObserver(std::cell::RefCell::new(command_sink)),
            )
            .map_err(map_app_error)?;
            serde_json::to_value(result).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::AppCheck {
            package_id,
            inventory,
        } => {
            let inventory = match inventory {
                Some(path) => read_installed_inventory(&path)?,
                None => InstalledInventory::new(Vec::new()),
            };
            let mut runtime = GetterRuntime::new();
            serde_json::to_value(
                getter_operations::app::check_app(
                    &mut runtime,
                    &invocation.data_dir,
                    inventory,
                    &package_id,
                )
                .map_err(map_app_error)?,
            )
            .map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::HubList => {
            open_initialized_storage(&invocation.data_dir)?;
            Ok(json!({ "hubs": [] }))
        }
        CliCommand::Remote { args } => {
            remote_cli::run_remote_command(&invocation.data_dir, args.as_slice()).map_err(|error| {
                CliError::Remote {
                    message: match error.detail {
                        Some(detail) => format!("{}: {} ({detail})", error.code, error.message),
                        None => format!("{}: {}", error.code, error.message),
                    },
                }
            })
        }
        CliCommand::RepoList => {
            open_initialized_storage(&invocation.data_dir)?;
            Ok(json!({ "repositories": list_repositories(&invocation.data_dir)? }))
        }
        CliCommand::RepoAdd { id, path, priority } => {
            open_initialized_storage(&invocation.data_dir)?;
            let metadata = load_repository_metadata(&id, &path, priority)?;
            text_state_store::upsert_repository(
                &invocation.data_dir,
                &metadata.id,
                Some(&path),
                Some(metadata.priority),
                None,
                false,
            )
            .map_err(|error| CliError::Repository(error.to_string()))?;
            Ok(json!({ "repository": repository_metadata_json(&metadata, Some(&path), None) }))
        }
        CliCommand::RepoEval { id } => {
            open_initialized_storage(&invocation.data_dir)?;
            let repo = find_repository(&invocation.data_dir, &id)?;
            let packages = evaluate_repository_packages(&repo)?
                .into_iter()
                .map(package_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!({
                "repository": repository_json(repo),
                "packages": packages,
            }))
        }
        CliCommand::RepoValidate { path } => {
            open_initialized_storage(&invocation.data_dir)?;
            serde_json::to_value(validate_repository_path(path)).map_err(|source| {
                CliError::Repository(format!("failed to serialize validation report: {source}"))
            })
        }
        CliCommand::RepoSync { repos } => {
            open_initialized_storage(&invocation.data_dir)?;
            let filter = (!repos.is_empty()).then_some(repos.as_slice());
            let report = getter_operations::sync::sync_repositories(&invocation.data_dir, filter)
                .map_err(|error| CliError::Repository(error.to_string()))?;
            serde_json::to_value(report).map_err(|source| {
                CliError::Repository(format!("failed to serialize repo sync report: {source}"))
            })
        }
        CliCommand::PackageEval {
            package_id,
            repo_id,
        } => {
            open_initialized_storage(&invocation.data_dir)?;
            let package = match repo_id {
                Some(repo_id) => {
                    evaluate_package_from_repo(&invocation.data_dir, &repo_id, &package_id)?
                }
                None => evaluate_highest_priority_package(&invocation.data_dir, &package_id)?,
            };
            Ok(json!({ "package": package_json(package)? }))
        }
        CliCommand::StorageValidate => {
            initialize_storage(&invocation.data_dir)?;
            Ok(json!({
                "valid": true,
                "main_db": main_db_path(&invocation.data_dir),
                "cache_db": cache_db_path(&invocation.data_dir),
            }))
        }
        CliCommand::PermissionsList { source, pending } => {
            let listed = getter_operations::permissions::list(
                &invocation.data_dir,
                source.as_deref(),
                pending,
            )
            .map_err(permission_cli_error)?;
            let mut value = getter_operations::permissions::permission_list_json(&listed);
            value["path"] = json!(getter_operations::permissions::permissions_path(
                &invocation.data_dir
            ));
            Ok(value)
        }
        CliCommand::PermissionsGrant { id } => {
            let status = getter_operations::permissions::grant(&invocation.data_dir, &id)
                .map_err(permission_cli_error)?;
            Ok(getter_operations::permissions::permission_status_json(
                &status,
            ))
        }
        CliCommand::PermissionsRevoke { id } => {
            let status = getter_operations::permissions::revoke(&invocation.data_dir, &id)
                .map_err(permission_cli_error)?;
            Ok(getter_operations::permissions::permission_status_json(
                &status,
            ))
        }
        CliCommand::PermissionsGrantAllPending => {
            let listed = getter_operations::permissions::grant_all_pending(&invocation.data_dir)
                .map_err(permission_cli_error)?;
            let mut value = getter_operations::permissions::permission_list_json(&listed);
            value["path"] = json!(getter_operations::permissions::permissions_path(
                &invocation.data_dir
            ));
            Ok(value)
        }
        CliCommand::WorldList { tag, set } => {
            let listed = getter_operations::world::list(
                &invocation.data_dir,
                tag.as_deref(),
                set.as_deref(),
            )
            .map_err(world_cli_error)?;
            serde_json::to_value(listed).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::WorldShow { atom } => {
            let detail = getter_operations::world::show(&invocation.data_dir, &atom)
                .map_err(world_cli_error)?;
            serde_json::to_value(detail).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::Deps {
            package_id,
            candidate_version,
        } => {
            let result = getter_operations::dependencies::package_dependencies(
                &invocation.data_dir,
                &package_id,
                candidate_version.as_deref(),
            )
            .map_err(|err| CliError::Usage(err.to_string()))?;
            serde_json::to_value(result).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::Depclean {
            execute,
            force,
            package_ids,
        } => {
            if execute {
                let ids = if package_ids.is_empty() {
                    None
                } else {
                    Some(package_ids.as_slice())
                };
                let result = getter_operations::dependencies::autoremove_execute(
                    &invocation.data_dir,
                    ids,
                    force,
                )
                .map_err(|err| CliError::Storage(err.to_string()))?;
                serde_json::to_value(result).map_err(|error| CliError::Storage(error.to_string()))
            } else {
                let plan = getter_operations::dependencies::autoremove_plan(&invocation.data_dir)
                    .map_err(|err| CliError::Storage(err.to_string()))?;
                serde_json::to_value(plan).map_err(|error| CliError::Storage(error.to_string()))
            }
        }
        CliCommand::WorldTag { atom, add, remove } => {
            let detail = getter_operations::world::tag(&invocation.data_dir, &atom, &add, &remove)
                .map_err(world_cli_error)?;
            serde_json::to_value(detail).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::WorldNote { atom, text } => {
            let detail =
                getter_operations::world::note(&invocation.data_dir, &atom, text.as_deref())
                    .map_err(world_cli_error)?;
            serde_json::to_value(detail).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::LocalSetting(request) => match host {
            Some(host) => {
                local_settings::execute_with_pairing(&invocation.data_dir, request, |action| {
                    host.pair(&invocation.data_dir, action, command_sink)
                })
            }
            None => local_settings::execute(&invocation.data_dir, request),
        }
        .map_err(local_setting_error),
        CliCommand::ConfigRestore {
            path,
            confirm,
            restore_id,
        } => {
            let report = local_settings::execute(
                &invocation.data_dir,
                LocalSetting::Restore {
                    content: read_backup(&path)?,
                    confirm,
                    restore_id,
                },
            )
            .map_err(local_setting_error)?;
            if report["failed"]
                .as_object()
                .is_some_and(|files| !files.is_empty())
            {
                return Err(CliError::RestoreFailed(report));
            }
            Ok(report)
        }
        CliCommand::DaemonConfigGet { key } => {
            core_cmd::config_get(&invocation.data_dir, key.as_str())
        }
        CliCommand::DaemonConfigSet { key, value } => {
            core_cmd::config_set(&invocation.data_dir, key.as_str(), value.as_str())
        }
        CliCommand::ConfigShow {
            package,
            version,
            repository,
            name,
        } => {
            let req = getter_operations::config_rpc::ConfigShowRequest {
                atom: package,
                package_id: None,
                version,
                repository,
                name,
            };
            let snapshot = getter_operations::config_rpc::show_config(&invocation.data_dir, &req)
                .map_err(config_cli_error)?;
            serde_json::to_value(snapshot).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::ConfigSchema => Ok(getter_operations::config_ui_rpc::build_config_schema()),
        CliCommand::ConfigClassify { paths } => {
            let arg = (!paths.is_empty()).then_some(paths.as_slice());
            let result =
                getter_operations::config_ui_rpc::config_classify(&invocation.data_dir, arg)
                    .map_err(config_ui_cli_error)?;
            serde_json::to_value(result).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::ConfigRead { path } => {
            let result = getter_operations::config_ui_rpc::file_read(&invocation.data_dir, &path)
                .map_err(config_ui_cli_error)?;
            serde_json::to_value(result).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::BackupExport { output } => {
            let mut bundle = local_settings::execute(&invocation.data_dir, LocalSetting::Backup)
                .map_err(local_setting_error)?;
            let warnings = bundle
                .as_object_mut()
                .and_then(|b| b.remove("warnings"))
                .unwrap_or_else(|| json!([]));
            if let Some(out_path) = output {
                let encoded = serde_json::to_string_pretty(&bundle)
                    .map_err(|error| CliError::Storage(error.to_string()))?;
                fs::write(&out_path, encoded)
                    .map_err(|error| CliError::Storage(error.to_string()))?;
            }
            Ok(json!({"bundle": bundle, "warnings": warnings}))
        }
        CliCommand::BackupRestore {
            path,
            restore_permissions,
        } => local_settings::execute(
            &invocation.data_dir,
            LocalSetting::RestoreBackup {
                content: read_backup(&path)?,
                confirm: true,
                restore_id: false,
                restore_permissions,
                replace: false,
            },
        )
        .map_err(local_setting_error),
        CliCommand::AppImage { action, args } => {
            run_appimage_command(&invocation.data_dir, action.as_str(), args.as_slice())
        }
        CliCommand::Node { action, args } => {
            run_node_command(&invocation.data_dir, action.as_str(), args.as_slice())
        }
        CliCommand::Python { action, args } => {
            run_python_command(&invocation.data_dir, action.as_str(), args.as_slice())
        }
        CliCommand::JsonRpc { request } => {
            let payload = match request {
                Some(req) => req,
                None => {
                    let mut buf = String::new();
                    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                        return Err(CliError::Usage(
                            "rpc reads a JSON-RPC request from stdin or --request <json>"
                                .to_owned(),
                        ));
                    }
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
                        .map_err(|error| CliError::Storage(error.to_string()))?;
                    buf
                }
            };
            let response =
                getter_rpc::handle_server_control_json_rpc(&invocation.data_dir, &payload)
                    .unwrap_or_else(|| {
                        getter_operations::handle_json_rpc_at(&invocation.data_dir, &payload)
                    });
            serde_json::from_str(&response).map_err(|error| CliError::Storage(error.to_string()))
        }
        CliCommand::VersionPin {
            package_id,
            version,
        } => {
            let detail = getter_operations::world::set_pin_version(
                &invocation.data_dir,
                &package_id.to_string(),
                Some(&version),
            )
            .map_err(|error| version_pin_cli_error(&package_id, error))?;
            Ok(json!({ "package": tracked_package_json_from_detail(detail) }))
        }
        CliCommand::VersionUnpin { package_id } => {
            let detail = getter_operations::world::set_pin_version(
                &invocation.data_dir,
                &package_id.to_string(),
                None,
            )
            .map_err(|error| version_pin_cli_error(&package_id, error))?;
            Ok(json!({ "package": tracked_package_json_from_detail(detail) }))
        }
        CliCommand::UpdateCheck { fixture } => {
            open_initialized_storage(&invocation.data_dir)?;
            let fixture = read_update_check_fixture(&fixture)?;
            serde_json::to_value(run_offline_update_check(fixture).map_err(|source| {
                CliError::Update(format!("offline update check failed: {source}"))
            })?)
            .map_err(|source| {
                CliError::Update(format!("failed to serialize update check: {source}"))
            })
        }
        CliCommand::DebugFakeTaskSubmit { request } => {
            let db = open_main_db(&invocation.data_dir)?;
            let request = read_download_task_request(&request)?;
            serde_json::to_value(submit_fake_download_task(&db, request).map_err(|source| {
                CliError::Download(format!("offline fake task submit failed: {source}"))
            })?)
            .map_err(|source| CliError::Download(format!("failed to serialize task: {source}")))
        }
        CliCommand::DebugFakeTaskRun { task_id } => {
            let db = open_main_db(&invocation.data_dir)?;
            serde_json::to_value(run_fake_download_task(&db, &task_id).map_err(|source| {
                CliError::Download(format!("offline fake task run failed: {source}"))
            })?)
            .map_err(|source| CliError::Download(format!("failed to serialize task: {source}")))
        }
        CliCommand::DebugFakeTaskList => {
            let db = open_main_db(&invocation.data_dir)?;
            Ok(json!({ "tasks": db.download_tasks()? }))
        }
        CliCommand::DebugFakeTaskCancel { task_id } => {
            let db = open_main_db(&invocation.data_dir)?;
            serde_json::to_value(cancel_download_task(&db, &task_id).map_err(|source| {
                CliError::Download(format!("offline fake task cancel failed: {source}"))
            })?)
            .map_err(|source| CliError::Download(format!("failed to serialize task: {source}")))
        }
        CliCommand::DebugFakeTaskEvents { after, limit } => {
            let db = open_main_db(&invocation.data_dir)?;
            let events: TaskEventPage = db.task_events_after(after, limit)?;
            serde_json::to_value(events).map_err(|source| {
                CliError::Download(format!("failed to serialize fake task events: {source}"))
            })
        }
        CliCommand::DebugFakeTaskInstallResult { handoff_id, status } => {
            let db = open_main_db(&invocation.data_dir)?;
            serde_json::to_value(record_install_result(&db, &handoff_id, status).map_err(
                |source| {
                    CliError::Download(format!("offline fake install result failed: {source}"))
                },
            )?)
            .map_err(|source| CliError::Download(format!("failed to serialize handoff: {source}")))
        }
        CliCommand::RuntimeScript { script } => run_runtime_script(&invocation.data_dir, &script),
        CliCommand::SetupPreview { inventory } => {
            let db = open_main_db(&invocation.data_dir)?;
            let cache = open_cache_db(&invocation.data_dir)?;
            let inventory = read_installed_inventory(&inventory)?;
            serde_json::to_value(onboarding::preview_setup_with_transport(
                &invocation.data_dir,
                &db,
                &cache,
                inventory,
                &FixturelessSetupTransport,
            )?)
            .map_err(|error| CliError::Autogen(error.to_string()))
        }
        CliCommand::SetupApply {
            preview,
            acceptance,
        } => {
            let db = open_main_db(&invocation.data_dir)?;
            let preview = read_setup_preview(&preview)?;
            serde_json::to_value(onboarding::apply_setup_preview(
                &invocation.data_dir,
                &db,
                &preview,
                &acceptance,
            )?)
            .map_err(|error| CliError::Autogen(error.to_string()))
        }
        CliCommand::AutogenInstalledPreview { inventory } => {
            let db = open_main_db(&invocation.data_dir)?;
            let inventory = read_installed_inventory(&inventory)?;
            let plan =
                autogen::build_installed_autogen_plan(&invocation.data_dir, &db, &inventory)?;
            autogen::installed_preview_json(&invocation.data_dir, &plan).map_err(CliError::from)
        }
        CliCommand::AutogenInstalledApply {
            preview,
            acceptance,
        } => {
            let db = open_main_db(&invocation.data_dir)?;
            let preview = read_autogen_preview(&preview, "installed.preview")?;
            autogen::apply_installed_preview(&invocation.data_dir, &db, &preview, &acceptance)
                .map_err(CliError::from)
        }
        CliCommand::AutogenCleanupPreview { inventory } => {
            let db = open_main_db(&invocation.data_dir)?;
            let inventory = read_installed_inventory(&inventory)?;
            autogen::cleanup_preview_json(&invocation.data_dir, &db, &inventory)
                .map_err(CliError::from)
        }
        CliCommand::AutogenCleanupApply {
            preview,
            acceptance,
        } => {
            let db = open_main_db(&invocation.data_dir)?;
            let preview = read_autogen_preview(&preview, "cleanup.preview")?;
            autogen::apply_cleanup_preview(&invocation.data_dir, &db, &preview, &acceptance)
                .map_err(CliError::from)
        }
        CliCommand::AutogenFdroidPreview {
            index,
            inventory,
            package_names,
        } => {
            let db = open_main_db(&invocation.data_dir)?;
            let cache_db = open_cache_db(&invocation.data_dir)?;
            let index_xml = read_fdroid_index(&index)?;
            let installed_inventory = inventory
                .as_deref()
                .map(read_installed_inventory)
                .transpose()?;
            let request = json!({
                "index_xml": index_xml,
                "package_names": package_names,
                "installed_inventory": installed_inventory,
            });
            fdroid_autogen::preview_fdroid_packages_json(
                &invocation.data_dir,
                &db,
                &cache_db,
                &request.to_string(),
            )
            .map_err(CliError::from)
        }
        CliCommand::AutogenFdroidApply {
            preview,
            acceptance,
        } => {
            let db = open_main_db(&invocation.data_dir)?;
            let preview = read_autogen_preview(&preview, "fdroid.autogen.preview")?;
            fdroid_autogen::apply_fdroid_preview_json(
                &invocation.data_dir,
                &db,
                &preview,
                &acceptance,
            )
            .map_err(CliError::from)
        }
        CliCommand::AutogenGithubPreview {
            owner,
            repo,
            android_package,
            display_name,
            releases,
            asset_include,
            asset_exclude,
            include_prereleases,
        } => {
            let db = open_main_db(&invocation.data_dir)?;
            let cache_db = open_cache_db(&invocation.data_dir)?;
            let releases_json = read_github_releases_fixture(&releases)?;
            let request = json!({
                "owner": owner,
                "repo": repo,
                "android_package": android_package,
                "display_name": display_name,
                "releases_json": releases_json,
                "include_prereleases": include_prereleases,
                "asset": {
                    "include": asset_include,
                    "exclude": asset_exclude,
                },
            });
            github_autogen::preview_github_android_package_json(
                &invocation.data_dir,
                &db,
                &cache_db,
                &request.to_string(),
            )
            .map_err(CliError::from)
        }
        CliCommand::AutogenGithubApply {
            preview,
            acceptance,
        } => {
            let db = open_main_db(&invocation.data_dir)?;
            let preview = read_autogen_preview(&preview, "github.autogen.preview")?;
            github_autogen::apply_github_preview_json(
                &invocation.data_dir,
                &db,
                &preview,
                &acceptance,
            )
            .map_err(CliError::from)
        }
        CliCommand::ProviderGithubReleases {
            owner,
            repo,
            releases,
            asset_include,
            asset_exclude,
            include_prereleases,
            refresh,
        } => {
            let db = open_cache_db(&invocation.data_dir)?;
            let releases_json = releases
                .as_deref()
                .map(read_github_releases_fixture)
                .transpose()?;
            let request = json!({
                "owner": owner,
                "repo": repo,
                "mode": if refresh { "force_refresh" } else { "use_cached" },
                "releases_json": releases_json,
                "include_prereleases": include_prereleases,
                "asset": {
                    "include": asset_include,
                    "exclude": asset_exclude,
                },
            });
            github_releases::github_releases_json(&db, &request.to_string()).map_err(CliError::from)
        }
        CliCommand::ProviderGithubLatestCommit {
            owner,
            repo,
            reference,
            commit,
            refresh,
        } => {
            let db = open_cache_db(&invocation.data_dir)?;
            let commit_json = read_github_commit_fixture(&commit)?;
            let request = json!({
                "owner": owner,
                "repo": repo,
                "ref": reference,
                "mode": if refresh { "force_refresh" } else { "use_cached" },
                "commit_json": commit_json,
            });
            github_latest_commit::github_latest_commit_json(&db, &request.to_string())
                .map_err(CliError::from)
        }
        CliCommand::LegacyImportRoomBundle { bundle } => {
            let db = open_main_db(&invocation.data_dir)?;
            if legacy_room::is_legacy_room_imported(&invocation.data_dir, &db)
                .map_err(CliError::from)?
            {
                let records = text_state_store::list_tracked_packages(&invocation.data_dir)
                    .map_err(|error| CliError::Storage(error.to_string()))?;
                return Ok(json!({
                    "already_imported": true,
                    "imported_records": 0,
                    "apps": tracked_packages_json(records),
                }));
            }
            let bytes = fs::read(&bundle).map_err(|source| {
                match create_migration_report(
                    &invocation.data_dir,
                    &bundle,
                    "migration.invalid_bundle",
                    &format!("failed to read bundle: {source}"),
                    0,
                    0,
                    &[],
                ) {
                    Ok(report_path) => CliError::InvalidLegacyBundle { report_path },
                    Err(error) => error,
                }
            })?;
            let parsed: LegacyRoomBundle = serde_json::from_slice(&bytes).map_err(|source| {
                match create_migration_report(
                    &invocation.data_dir,
                    &bundle,
                    "migration.invalid_bundle",
                    &format!("failed to parse JSON bundle: {source}"),
                    0,
                    0,
                    &[],
                ) {
                    Ok(report_path) => CliError::InvalidLegacyBundle { report_path },
                    Err(error) => error,
                }
            })?;
            if parsed.format != "upgradeall-legacy-room-bundle" || parsed.version != 17 {
                let report_path = create_migration_report(
                    &invocation.data_dir,
                    &bundle,
                    "migration.unsupported_bundle",
                    &format!(
                        "unsupported legacy bundle format '{}' version {}",
                        parsed.format, parsed.version
                    ),
                    0,
                    0,
                    &[],
                )?;
                return Err(CliError::UnsupportedLegacyBundle { report_path });
            }
            import_legacy_room_bundle(&invocation.data_dir, &parsed)?;
            let report_path = create_migration_report(
                &invocation.data_dir,
                &bundle,
                "migration.imported",
                "Legacy Room bundle imported",
                parsed.apps.len() as u64,
                parsed.apps.len() as u64,
                &[],
            )?;
            let records = text_state_store::list_tracked_packages(&invocation.data_dir)
                .map_err(|error| CliError::Storage(error.to_string()))?;
            Ok(json!({
                "report_path": report_path,
                "imported_records": parsed.apps.len(),
                "apps": tracked_packages_json(records),
            }))
        }
        CliCommand::LegacyImportRoomDb { db: legacy_db } => {
            legacy_room::import_room_db_json(&invocation.data_dir, &legacy_db)
                .map_err(CliError::from)
        }
        CliCommand::LegacyReportList => {
            legacy_room::report_list_json(&invocation.data_dir).map_err(CliError::from)
        }
        CliCommand::ServerConfigShow => {
            let settings = getter_rpc::load_rpc_server_settings(&invocation.data_dir)
                .map_err(|error| CliError::Runtime(error.to_string()))?;
            let mut out = settings.to_json();
            out["path"] =
                serde_json::json!(getter_rpc::rpc_server_settings_path(&invocation.data_dir));
            Ok(out)
        }
        CliCommand::ServerConfigSet { options } => {
            let mut settings = getter_rpc::load_rpc_server_settings(&invocation.data_dir)
                .map_err(|error| CliError::Runtime(error.to_string()))?;
            apply_server_options(&mut settings, &options);
            getter_rpc::save_rpc_server_settings(&invocation.data_dir, &settings)
                .map_err(|error| CliError::Usage(error.to_string()))?;
            let mut out = settings.to_json();
            out["path"] =
                serde_json::json!(getter_rpc::rpc_server_settings_path(&invocation.data_dir));
            Ok(out)
        }
        CliCommand::Daemon { args } => {
            core_cmd::run_daemon(&invocation.data_dir, args.as_slice(), command_sink)
        }
        CliCommand::Serve { options } => {
            let mut settings = getter_rpc::load_rpc_server_settings(&invocation.data_dir)
                .map_err(|error| CliError::Runtime(error.to_string()))?;
            apply_server_options(&mut settings, &options);
            if settings.token.is_none() {
                if let Ok(env_token) = std::env::var("GETTER_RPC_TOKEN") {
                    if !env_token.is_empty() {
                        settings.token = Some(env_token);
                    }
                }
            }
            if options.save {
                getter_rpc::save_rpc_server_settings(&invocation.data_dir, &settings)
                    .map_err(|error| CliError::Usage(error.to_string()))?;
            }
            let config = settings
                .to_config()
                .map_err(|error| CliError::Usage(error.to_string()))?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|error| CliError::Runtime(error.to_string()))?;
            runtime.block_on(async {
                let handle = getter_rpc::RpcServerHandle::start(
                    config,
                    invocation.data_dir.clone(),
                )
                .await
                .map_err(|error| CliError::Runtime(error.to_string()))?;
                let addr = handle.local_addr();
                let _ = writeln!(
                    command_sink,
                    "getter JSON-RPC server listening on {addr} (expose={}, allowlist={}, token={})",
                    settings.expose,
                    settings.allowlist_enabled,
                    settings.token.as_deref().is_some_and(|t| !t.is_empty()),
                );
                let _ = command_sink.flush();
                wait_for_shutdown_signal().await;
                handle.shutdown().await;
                Ok(serde_json::json!({
                    "stopped": true,
                    "local_addr": addr.to_string(),
                }))
            })
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn initialize_storage(data_dir: &Path) -> Result<(), CliError> {
    fs::create_dir_all(data_dir).map_err(|source| {
        CliError::Storage(format!("failed to create data directory: {source}"))
    })?;
    MainDb::open(main_db_path(data_dir))?;
    CacheDb::open(cache_db_path(data_dir))?;
    Ok(())
}

fn open_initialized_storage(data_dir: &Path) -> Result<(), CliError> {
    initialize_storage(data_dir)
}

fn open_main_db(data_dir: &Path) -> Result<MainDb, CliError> {
    initialize_storage(data_dir)?;
    Ok(MainDb::open(main_db_path(data_dir))?)
}

fn open_cache_db(data_dir: &Path) -> Result<CacheDb, CliError> {
    initialize_storage(data_dir)?;
    Ok(CacheDb::open(cache_db_path(data_dir))?)
}

fn parse_repository_id(value: &str) -> Result<RepositoryId, CliError> {
    RepositoryId::new(value).map_err(|source| CliError::Usage(source.to_string()))
}

fn parse_package_id(value: &str) -> Result<PackageId, CliError> {
    value
        .parse()
        .map_err(|source: getter_core::PackageIdError| CliError::Usage(source.to_string()))
}

fn parse_u64(value: &str, flag: &str) -> Result<u64, CliError> {
    value
        .parse()
        .map_err(|source| CliError::Usage(format!("invalid {flag} value '{value}': {source}")))
}

fn parse_usize(value: &str, flag: &str) -> Result<usize, CliError> {
    value
        .parse()
        .map_err(|source| CliError::Usage(format!("invalid {flag} value '{value}': {source}")))
}

fn parse_positive_usize(value: &str, flag: &str) -> Result<usize, CliError> {
    let parsed = parse_usize(value, flag)?;
    if parsed == 0 {
        return Err(CliError::Usage(format!("{flag} must be greater than zero")));
    }
    Ok(parsed)
}

fn parse_install_handoff_status(value: &str) -> Result<InstallHandoffStatus, CliError> {
    match value {
        "accepted" => Ok(InstallHandoffStatus::Accepted),
        "succeeded" => Ok(InstallHandoffStatus::Succeeded),
        "failed" => Ok(InstallHandoffStatus::Failed),
        "canceled" => Ok(InstallHandoffStatus::Canceled),
        _ => Err(CliError::Usage(format!(
            "invalid install result status '{value}'; expected accepted, succeeded, failed, or canceled"
        ))),
    }
}

fn parse_priority(value: &str) -> Result<RepositoryPriority, CliError> {
    value
        .parse::<i32>()
        .map(RepositoryPriority::new)
        .map_err(|source| CliError::Usage(format!("invalid repository priority: {source}")))
}

fn parse_fdroid_autogen_preview_args(
    args: &[String],
) -> Result<(PathBuf, Option<PathBuf>, Vec<String>), CliError> {
    let mut index = None;
    let mut inventory = None;
    let mut package_names = Vec::new();
    let mut position = 0;
    while position < args.len() {
        match args[position].as_str() {
            "--index" => {
                let path = args.get(position + 1).ok_or_else(|| {
                    CliError::Usage("autogen fdroid preview --index requires a path".to_owned())
                })?;
                index = Some(PathBuf::from(path));
                position += 2;
            }
            "--inventory" => {
                let path = args.get(position + 1).ok_or_else(|| {
                    CliError::Usage(
                        "autogen fdroid preview --inventory requires an inventory path".to_owned(),
                    )
                })?;
                inventory = Some(PathBuf::from(path));
                position += 2;
            }
            "--package" => {
                let package_name = args.get(position + 1).ok_or_else(|| {
                    CliError::Usage(
                        "autogen fdroid preview --package requires a package name".to_owned(),
                    )
                })?;
                package_names.push(package_name.clone());
                position += 2;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported autogen fdroid preview argument '{other}'"
                )))
            }
        }
    }
    let index = index.ok_or_else(|| {
        CliError::Usage("autogen fdroid preview requires --index <index.xml>".to_owned())
    })?;
    if package_names.is_empty() && inventory.is_none() {
        return Err(CliError::Usage(
            "autogen fdroid preview requires --package <package-name> or --inventory <installed.json>"
                .to_owned(),
        ));
    }
    Ok((index, inventory, package_names))
}

#[derive(Debug, Default, PartialEq, Eq)]
struct AutogenGithubPreviewArgs {
    owner: String,
    repo: String,
    android_package: String,
    display_name: Option<String>,
    releases: PathBuf,
    asset_include: Option<String>,
    asset_exclude: Option<String>,
    include_prereleases: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ProviderGithubReleasesArgs {
    owner: String,
    repo: String,
    releases: Option<PathBuf>,
    asset_include: Option<String>,
    asset_exclude: Option<String>,
    include_prereleases: bool,
    refresh: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ProviderGithubLatestCommitArgs {
    owner: String,
    repo: String,
    reference: Option<String>,
    commit: PathBuf,
    refresh: bool,
}

fn parse_autogen_github_preview_args(
    args: &[String],
) -> Result<AutogenGithubPreviewArgs, CliError> {
    let mut parsed = AutogenGithubPreviewArgs::default();
    let mut position = 0;
    while position < args.len() {
        match args[position].as_str() {
            "--owner" => {
                parsed.owner = args
                    .get(position + 1)
                    .ok_or_else(|| {
                        CliError::Usage(
                            "autogen github preview --owner requires an owner".to_owned(),
                        )
                    })?
                    .clone();
                position += 2;
            }
            "--repo" => {
                parsed.repo = args
                    .get(position + 1)
                    .ok_or_else(|| {
                        CliError::Usage("autogen github preview --repo requires a repo".to_owned())
                    })?
                    .clone();
                position += 2;
            }
            "--android-package" => {
                parsed.android_package = args
                    .get(position + 1)
                    .ok_or_else(|| {
                        CliError::Usage(
                            "autogen github preview --android-package requires a package name"
                                .to_owned(),
                        )
                    })?
                    .clone();
                position += 2;
            }
            "--display-name" => {
                parsed.display_name = Some(
                    args.get(position + 1)
                        .ok_or_else(|| {
                            CliError::Usage(
                                "autogen github preview --display-name requires a name".to_owned(),
                            )
                        })?
                        .clone(),
                );
                position += 2;
            }
            "--releases" => {
                let path = args.get(position + 1).ok_or_else(|| {
                    CliError::Usage(
                        "autogen github preview --releases requires a fixture path".to_owned(),
                    )
                })?;
                parsed.releases = PathBuf::from(path);
                position += 2;
            }
            "--asset-include" => {
                parsed.asset_include = Some(
                    args.get(position + 1)
                        .ok_or_else(|| {
                            CliError::Usage(
                                "autogen github preview --asset-include requires a regex"
                                    .to_owned(),
                            )
                        })?
                        .clone(),
                );
                position += 2;
            }
            "--asset-exclude" => {
                parsed.asset_exclude = Some(
                    args.get(position + 1)
                        .ok_or_else(|| {
                            CliError::Usage(
                                "autogen github preview --asset-exclude requires a regex"
                                    .to_owned(),
                            )
                        })?
                        .clone(),
                );
                position += 2;
            }
            "--include-prereleases" => {
                parsed.include_prereleases = true;
                position += 1;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported autogen github preview argument '{other}'"
                )))
            }
        }
    }

    if parsed.owner.trim().is_empty() {
        return Err(CliError::Usage(
            "autogen github preview requires --owner <owner>".to_owned(),
        ));
    }
    if parsed.repo.trim().is_empty() {
        return Err(CliError::Usage(
            "autogen github preview requires --repo <repo>".to_owned(),
        ));
    }
    if parsed.android_package.trim().is_empty() {
        return Err(CliError::Usage(
            "autogen github preview requires --android-package <package-name>".to_owned(),
        ));
    }
    if parsed.releases.as_os_str().is_empty() {
        return Err(CliError::Usage(
            "autogen github preview requires --releases <fixture.json>".to_owned(),
        ));
    }

    Ok(parsed)
}

fn parse_provider_github_releases_args(
    args: &[String],
) -> Result<ProviderGithubReleasesArgs, CliError> {
    let mut parsed = ProviderGithubReleasesArgs::default();
    let mut position = 0;
    while position < args.len() {
        match args[position].as_str() {
            "--owner" => {
                parsed.owner = args
                    .get(position + 1)
                    .ok_or_else(|| {
                        CliError::Usage(
                            "provider github releases --owner requires an owner".to_owned(),
                        )
                    })?
                    .clone();
                position += 2;
            }
            "--repo" => {
                parsed.repo = args
                    .get(position + 1)
                    .ok_or_else(|| {
                        CliError::Usage(
                            "provider github releases --repo requires a repo".to_owned(),
                        )
                    })?
                    .clone();
                position += 2;
            }
            "--releases" => {
                let path = args.get(position + 1).ok_or_else(|| {
                    CliError::Usage(
                        "provider github releases --releases requires a fixture path".to_owned(),
                    )
                })?;
                parsed.releases = Some(PathBuf::from(path));
                position += 2;
            }
            "--asset-include" => {
                parsed.asset_include = Some(
                    args.get(position + 1)
                        .ok_or_else(|| {
                            CliError::Usage(
                                "provider github releases --asset-include requires a regex"
                                    .to_owned(),
                            )
                        })?
                        .clone(),
                );
                position += 2;
            }
            "--asset-exclude" => {
                parsed.asset_exclude = Some(
                    args.get(position + 1)
                        .ok_or_else(|| {
                            CliError::Usage(
                                "provider github releases --asset-exclude requires a regex"
                                    .to_owned(),
                            )
                        })?
                        .clone(),
                );
                position += 2;
            }
            "--include-prereleases" => {
                parsed.include_prereleases = true;
                position += 1;
            }
            "--refresh" => {
                parsed.refresh = true;
                position += 1;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported provider github releases argument '{other}'"
                )))
            }
        }
    }

    if parsed.owner.trim().is_empty() {
        return Err(CliError::Usage(
            "provider github releases requires --owner <owner>".to_owned(),
        ));
    }
    if parsed.repo.trim().is_empty() {
        return Err(CliError::Usage(
            "provider github releases requires --repo <repo>".to_owned(),
        ));
    }
    Ok(parsed)
}

fn parse_provider_github_latest_commit_args(
    args: &[String],
) -> Result<ProviderGithubLatestCommitArgs, CliError> {
    let mut parsed = ProviderGithubLatestCommitArgs::default();
    let mut position = 0;
    while position < args.len() {
        match args[position].as_str() {
            "--owner" => {
                parsed.owner = args
                    .get(position + 1)
                    .ok_or_else(|| {
                        CliError::Usage(
                            "provider github latest-commit --owner requires an owner".to_owned(),
                        )
                    })?
                    .clone();
                position += 2;
            }
            "--repo" => {
                parsed.repo = args
                    .get(position + 1)
                    .ok_or_else(|| {
                        CliError::Usage(
                            "provider github latest-commit --repo requires a repo".to_owned(),
                        )
                    })?
                    .clone();
                position += 2;
            }
            "--commit" => {
                let path = args.get(position + 1).ok_or_else(|| {
                    CliError::Usage(
                        "provider github latest-commit --commit requires a fixture path".to_owned(),
                    )
                })?;
                parsed.commit = PathBuf::from(path);
                position += 2;
            }
            "--ref" => {
                parsed.reference = Some(
                    args.get(position + 1)
                        .ok_or_else(|| {
                            CliError::Usage(
                                "provider github latest-commit --ref requires a ref".to_owned(),
                            )
                        })?
                        .clone(),
                );
                position += 2;
            }
            "--refresh" => {
                parsed.refresh = true;
                position += 1;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported provider github latest-commit argument '{other}'"
                )))
            }
        }
    }

    if parsed.owner.trim().is_empty() {
        return Err(CliError::Usage(
            "provider github latest-commit requires --owner <owner>".to_owned(),
        ));
    }
    if parsed.repo.trim().is_empty() {
        return Err(CliError::Usage(
            "provider github latest-commit requires --repo <repo>".to_owned(),
        ));
    }
    if parsed.commit.as_os_str().is_empty() {
        return Err(CliError::Usage(
            "provider github latest-commit requires --commit <fixture.json>".to_owned(),
        ));
    }

    Ok(parsed)
}

fn parse_setup_acceptance(args: &[String]) -> Result<SetupAcceptance, CliError> {
    match parse_autogen_acceptance(args)? {
        AutogenAcceptance::AcceptAll => Ok(SetupAcceptance::AcceptAll),
        AutogenAcceptance::Accept(ids) => Ok(SetupAcceptance::Accept(ids)),
    }
}

fn parse_autogen_acceptance(args: &[String]) -> Result<AutogenAcceptance, CliError> {
    match args {
        [flag] if flag == "--accept-all" => Ok(AutogenAcceptance::AcceptAll),
        rest if !rest.is_empty() => {
            let mut ids = Vec::new();
            let mut index = 0;
            while index < rest.len() {
                if rest[index] != "--accept" {
                    return Err(CliError::Usage(
                        "autogen apply requires --accept-all or repeated --accept <package-id>"
                            .to_owned(),
                    ));
                }
                let package_id = rest
                    .get(index + 1)
                    .ok_or_else(|| CliError::Usage("--accept requires a package id".to_owned()))?;
                ids.push(parse_package_id(package_id)?);
                index += 2;
            }
            Ok(AutogenAcceptance::Accept(ids))
        }
        _ => Err(CliError::Usage(
            "autogen apply requires --accept-all or --accept <package-id>".to_owned(),
        )),
    }
}

fn load_package_directory_layout(
    path: &Path,
) -> Result<RepositoryPackageDirectoryLayout, CliError> {
    RepositoryPackageDirectoryLayout::load(path)
        .map_err(|source| CliError::Repository(source.to_string()))
}

fn load_repository_metadata(
    id: &RepositoryId,
    path: &Path,
    priority: Option<RepositoryPriority>,
) -> Result<RepositoryMetadata, CliError> {
    RepositoryPackageDirectoryLayout::load(path)
        .map_err(|source| CliError::Repository(source.to_string()))?;
    Ok(RepositoryMetadata {
        id: id.clone(),
        name: id.to_string(),
        priority: priority.unwrap_or_else(|| default_repository_priority(id.as_str())),
        api_version: REPO_API_VERSION_V1.to_owned(),
    })
}

fn list_repositories(data_dir: &Path) -> Result<Vec<Value>, CliError> {
    Ok(text_state_store::list_repositories(data_dir)
        .map_err(|error| CliError::Repository(error.to_string()))?
        .into_iter()
        .map(Into::into)
        .map(repository_json)
        .collect())
}

fn find_repository(data_dir: &Path, id: &RepositoryId) -> Result<StoredRepository, CliError> {
    text_state_store::list_repositories(data_dir)
        .map_err(|error| CliError::Repository(error.to_string()))?
        .into_iter()
        .map(Into::into)
        .find(|repo: &StoredRepository| &repo.id == id)
        .ok_or_else(|| CliError::Repository(format!("repository '{id}' is not registered")))
}

fn evaluate_package_from_repo(
    data_dir: &Path,
    repo_id: &RepositoryId,
    package_id: &PackageId,
) -> Result<getter_core::ResolvedPackage, CliError> {
    let repo = find_repository(data_dir, repo_id)?;
    evaluate_package_in_repository(&repo, package_id)?.ok_or_else(|| {
        CliError::PackageEval(format!(
            "package '{}' was not found in repository '{}'",
            package_id, repo_id
        ))
    })
}

fn evaluate_highest_priority_package(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<getter_core::ResolvedPackage, CliError> {
    let repos: Vec<StoredRepository> = text_state_store::list_repositories(data_dir)
        .map_err(|error| CliError::Repository(error.to_string()))?
        .into_iter()
        .map(Into::into)
        .collect();
    for repo in repos {
        if let Some(package) = evaluate_package_in_repository(&repo, package_id)? {
            return Ok(package);
        }
    }
    Err(CliError::PackageEval(format!(
        "package '{package_id}' was not found in any registered repository"
    )))
}

fn evaluate_repository_packages(
    repo: &StoredRepository,
) -> Result<Vec<getter_core::ResolvedPackage>, CliError> {
    let path = repo_path(repo)?;
    let layout = load_package_directory_layout(&path)?;
    layout
        .packages
        .iter()
        .map(|package| evaluate_package_directory(&repo.id, &layout, package))
        .collect()
}

fn evaluate_package_in_repository(
    repo: &StoredRepository,
    package_id: &PackageId,
) -> Result<Option<getter_core::ResolvedPackage>, CliError> {
    let path = repo_path(repo)?;
    let layout = RepositoryPackageDirectoryLayout::load_configured(&path)
        .map_err(|source| CliError::Repository(source.to_string()))?;
    let Some(package) = layout.package(package_id) else {
        return Ok(None);
    };
    evaluate_package_directory(&repo.id, &layout, package).map(Some)
}

fn evaluate_package_directory(
    repo_id: &RepositoryId,
    layout: &RepositoryPackageDirectoryLayout,
    package: &getter_core::repository::PackageDirectory,
) -> Result<getter_core::ResolvedPackage, CliError> {
    let metadata = layout
        .package_metadata(package)
        .map_err(|error| CliError::PackageEval(error.to_string()))?;
    let script = layout
        .unambiguous_version_script(package)
        .map_err(|error| CliError::PackageEval(error.to_string()))?;
    evaluate_package_directory_script(repo_id, package, &metadata, script)
        .map_err(|error| CliError::PackageEval(error.to_string()))
}

fn read_fdroid_index(path: &Path) -> Result<String, CliError> {
    fs::read_to_string(path)
        .map_err(|source| CliError::Autogen(format!("failed to read F-Droid index: {source}")))
}

fn read_github_releases_fixture(path: &Path) -> Result<String, CliError> {
    fs::read_to_string(path).map_err(|source| {
        CliError::Provider(format!("failed to read GitHub releases fixture: {source}"))
    })
}

fn read_github_commit_fixture(path: &Path) -> Result<String, CliError> {
    fs::read_to_string(path).map_err(|source| {
        CliError::Provider(format!("failed to read GitHub commit fixture: {source}"))
    })
}

struct FixturelessSetupTransport;

impl onboarding::FdroidCatalogTransport for FixturelessSetupTransport {
    fn fetch_official_index_xml(&self) -> Result<String, String> {
        Err("CLI setup preview does not perform live network access".to_owned())
    }
}

fn read_setup_preview(path: &Path) -> Result<SetupPreview, CliError> {
    let bytes = fs::read(path)
        .map_err(|error| CliError::Autogen(format!("failed to read setup preview: {error}")))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| CliError::Autogen(format!("invalid setup preview: {error}")))?;
    let payload = value
        .get("data")
        .filter(|_| value.get("ok").and_then(Value::as_bool) == Some(true))
        .unwrap_or(&value);
    serde_json::from_value(payload.clone())
        .map_err(|error| CliError::Autogen(format!("invalid setup preview: {error}")))
}

fn read_installed_inventory(path: &Path) -> Result<InstalledInventory, CliError> {
    let bytes = fs::read(path)
        .map_err(|source| CliError::Autogen(format!("failed to read inventory: {source}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|source| CliError::Autogen(format!("failed to parse inventory JSON: {source}")))
}

fn read_autogen_preview(path: &Path, expected_operation: &str) -> Result<Value, CliError> {
    let bytes = fs::read(path)
        .map_err(|source| CliError::Autogen(format!("failed to read autogen preview: {source}")))?;
    let raw: Value = serde_json::from_slice(&bytes).map_err(|source| {
        CliError::Autogen(format!("failed to parse autogen preview JSON: {source}"))
    })?;
    autogen::unwrap_preview_payload(raw, expected_operation).map_err(CliError::from)
}

fn read_update_check_fixture(path: &Path) -> Result<OfflineUpdateCheckFixture, CliError> {
    let bytes = fs::read(path).map_err(|source| {
        CliError::Update(format!("failed to read update check fixture: {source}"))
    })?;
    serde_json::from_slice(&bytes).map_err(|source| {
        CliError::Update(format!(
            "failed to parse update check fixture JSON: {source}"
        ))
    })
}

fn read_download_task_request(path: &Path) -> Result<DownloadTaskRequest, CliError> {
    let bytes = fs::read(path)
        .map_err(|source| CliError::Download(format!("failed to read task request: {source}")))?;
    let request: DownloadTaskRequest = serde_json::from_slice(&bytes).map_err(|source| {
        CliError::Download(format!("failed to parse task request JSON: {source}"))
    })?;
    if request.format != DOWNLOAD_REQUEST_FORMAT {
        return Err(CliError::Download(format!(
            "unsupported download request format '{}'",
            request.format
        )));
    }
    if request.version != DOWNLOAD_REQUEST_VERSION {
        return Err(CliError::Download(format!(
            "unsupported download request version {}; expected {}",
            request.version, DOWNLOAD_REQUEST_VERSION
        )));
    }
    Ok(request)
}

#[derive(Debug, Deserialize)]
struct RuntimeScript {
    steps: Vec<RuntimeScriptStep>,
}

#[derive(Debug, Deserialize)]
struct RuntimeScriptStep {
    operation: String,
    #[serde(default)]
    payload: Value,
    #[serde(default)]
    plan: Option<SealedActionPlan>,
}

fn run_runtime_script(data_dir: &Path, path: &Path) -> Result<Value, CliError> {
    let bytes = fs::read(path)
        .map_err(|source| CliError::Runtime(format!("failed to read runtime script: {source}")))?;
    let script: RuntimeScript = serde_json::from_slice(&bytes).map_err(|source| {
        CliError::Runtime(format!("failed to parse runtime script JSON: {source}"))
    })?;
    let mut runtime = GetterRuntime::new();
    let mut context = RuntimeScriptContext::default();
    let mut outputs = Vec::new();
    for step in script.steps {
        let data = execute_runtime_script_step(data_dir, &mut runtime, &mut context, step)?;
        outputs.push(data);
    }
    Ok(json!({ "steps": outputs }))
}

#[derive(Default)]
struct RuntimeScriptContext {
    last_action_id: Option<String>,
    last_task_id: Option<String>,
}

fn execute_runtime_script_step(
    data_dir: &Path,
    runtime: &mut GetterRuntime,
    context: &mut RuntimeScriptContext,
    step: RuntimeScriptStep,
) -> Result<Value, CliError> {
    let operation = step.operation.as_str();
    let data = match operation {
        "issue_action" => {
            let plan = match step.plan {
                Some(plan) => plan,
                None => serde_json::from_value(step.payload).map_err(|source| {
                    CliError::Runtime(format!("failed to parse issue_action plan: {source}"))
                })?,
            };
            runtime_operations::issue_action(runtime, plan)
        }
        "update_check_package_issue_action" => {
            let db = open_main_db(data_dir)?;
            let payload =
                replace_runtime_script_tokens(context, empty_object_payload(step.payload))?;
            let payload = serde_json::to_string(&payload).map_err(|source| {
                CliError::Runtime(format!("failed to serialize runtime request: {source}"))
            })?;
            runtime_operations::issue_action_from_registered_package_json(
                runtime, data_dir, &db, &payload,
            )
            .map_err(|source| CliError::Runtime(source.to_string()))?
        }
        "submit_action" => runtime_json_operation(
            runtime,
            runtime_operations::submit_action_json,
            default_action_payload(context, step.payload)?,
        )?,
        "task_get" => runtime_json_query_operation(
            runtime,
            runtime_operations::task_get_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_list" => runtime_json_query_operation(
            runtime,
            runtime_operations::task_list_json,
            empty_object_payload(step.payload),
        )?,
        "task_start" => runtime_json_operation(
            runtime,
            runtime_operations::task_start_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_download_progress" => runtime_json_operation(
            runtime,
            runtime_operations::task_download_progress_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_complete_download" => runtime_json_operation(
            runtime,
            runtime_operations::task_complete_download_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_pause" => runtime_json_operation(
            runtime,
            runtime_operations::task_pause_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_resume" => runtime_json_operation(
            runtime,
            runtime_operations::task_resume_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_user_result" => runtime_json_operation(
            runtime,
            runtime_operations::task_user_result_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_cancel" => runtime_json_operation(
            runtime,
            runtime_operations::task_cancel_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_retry" => runtime_json_operation(
            runtime,
            runtime_operations::task_retry_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_remove" => runtime_json_operation(
            runtime,
            runtime_operations::task_remove_json,
            default_task_payload(context, step.payload)?,
        )?,
        "task_clean" => runtime_json_operation(
            runtime,
            runtime_operations::task_clean_json,
            empty_object_payload(step.payload),
        )?,
        other => {
            return Err(CliError::Runtime(format!(
                "unsupported runtime script operation '{other}'"
            )))
        }
    };
    remember_runtime_script_ids(context, &data);
    Ok(json!({ "operation": operation, "data": data }))
}

fn runtime_json_operation(
    runtime: &mut GetterRuntime,
    operation: fn(
        &mut GetterRuntime,
        &str,
    ) -> Result<Value, runtime_operations::RuntimeOperationError>,
    payload: Value,
) -> Result<Value, CliError> {
    let payload = serde_json::to_string(&payload).map_err(|source| {
        CliError::Runtime(format!("failed to serialize runtime request: {source}"))
    })?;
    operation(runtime, &payload).map_err(|source| CliError::Runtime(source.to_string()))
}

fn runtime_json_query_operation(
    runtime: &GetterRuntime,
    operation: fn(&GetterRuntime, &str) -> Result<Value, runtime_operations::RuntimeOperationError>,
    payload: Value,
) -> Result<Value, CliError> {
    let payload = serde_json::to_string(&payload).map_err(|source| {
        CliError::Runtime(format!("failed to serialize runtime request: {source}"))
    })?;
    operation(runtime, &payload).map_err(|source| CliError::Runtime(source.to_string()))
}

fn empty_object_payload(payload: Value) -> Value {
    if payload.is_null() {
        json!({})
    } else {
        payload
    }
}

fn default_action_payload(
    context: &RuntimeScriptContext,
    payload: Value,
) -> Result<Value, CliError> {
    if payload.is_null() {
        let action_id = context.last_action_id.as_ref().ok_or_else(|| {
            CliError::Runtime("runtime script has no previous action_id".to_owned())
        })?;
        return Ok(json!({ "action_id": action_id }));
    }
    replace_runtime_script_tokens(context, payload)
}

fn default_task_payload(context: &RuntimeScriptContext, payload: Value) -> Result<Value, CliError> {
    if payload.is_null() {
        let task_id = context.last_task_id.as_ref().ok_or_else(|| {
            CliError::Runtime("runtime script has no previous task_id".to_owned())
        })?;
        return Ok(json!({ "task_id": task_id }));
    }
    replace_runtime_script_tokens(context, payload)
}

fn replace_runtime_script_tokens(
    context: &RuntimeScriptContext,
    payload: Value,
) -> Result<Value, CliError> {
    match payload {
        Value::String(value) if value == "$last_action_id" => {
            Ok(Value::String(context.last_action_id.clone().ok_or_else(
                || CliError::Runtime("runtime script has no previous action_id".to_owned()),
            )?))
        }
        Value::String(value) if value == "$last_task_id" => {
            Ok(Value::String(context.last_task_id.clone().ok_or_else(
                || CliError::Runtime("runtime script has no previous task_id".to_owned()),
            )?))
        }
        Value::Array(values) => values
            .into_iter()
            .map(|value| replace_runtime_script_tokens(context, value))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(values) => values
            .into_iter()
            .map(|(key, value)| Ok((key, replace_runtime_script_tokens(context, value)?)))
            .collect::<Result<serde_json::Map<_, _>, CliError>>()
            .map(Value::Object),
        other => Ok(other),
    }
}

fn remember_runtime_script_ids(context: &mut RuntimeScriptContext, data: &Value) {
    if let Some(action_id) = data.get("action_id").and_then(Value::as_str) {
        context.last_action_id = Some(action_id.to_owned());
    }
    if let Some(task_id) = data.get("task_id").and_then(Value::as_str) {
        context.last_task_id = Some(task_id.to_owned());
    }
}

fn repo_path(repo: &StoredRepository) -> Result<PathBuf, CliError> {
    repo.path
        .as_ref()
        .map(PathBuf::from)
        .ok_or_else(|| CliError::Repository(format!("repository '{}' has no path", repo.id)))
}

fn repository_json(repo: StoredRepository) -> Value {
    json!({
        "id": repo.id.as_str(),
        "name": repo.name,
        "priority": repo.priority.value(),
        "api_version": repo.api_version,
        "path": repo.path,
        "revision": repo.revision,
    })
}

fn repository_metadata_json(
    metadata: &RepositoryMetadata,
    path: Option<&Path>,
    revision: Option<&str>,
) -> Value {
    json!({
        "id": metadata.id.as_str(),
        "name": metadata.name,
        "priority": metadata.priority.value(),
        "api_version": metadata.api_version,
        "path": path.map(|path| path.to_string_lossy().to_string()),
        "revision": revision,
    })
}

fn package_json(package: getter_core::ResolvedPackage) -> Result<Value, CliError> {
    serde_json::to_value(package)
        .map_err(|source| CliError::PackageEval(format!("failed to serialize package: {source}")))
}

fn tracked_packages_json(packages: Vec<StoredTrackedPackage>) -> Vec<Value> {
    packages.into_iter().map(tracked_package_json).collect()
}

fn tracked_package_json(package: StoredTrackedPackage) -> Value {
    json!({
        "id": package.package_id.to_string(),
        "enabled": package.enabled,
        "favorite": package.favorite,
        "pin_version": package.pin_version,
        "repository_id": package.repository_id.map(|id| id.to_string()),
        "package_resolution": package.package_resolution.as_str(),
    })
}

fn tracked_package_json_from_detail(detail: getter_operations::world::WorldEntryDetail) -> Value {
    let favorite = detail.tags.iter().any(|tag| tag == "favorite");
    json!({
        "id": detail.package_id,
        "enabled": detail.enabled,
        "favorite": favorite,
        "pin_version": detail.pin_version,
        "repository_id": detail.repository,
        "package_resolution": detail.package_resolution,
    })
}

fn import_legacy_room_bundle(data_dir: &Path, bundle: &LegacyRoomBundle) -> Result<(), CliError> {
    let mut packages = Vec::new();
    for app in &bundle.apps {
        let mapping = map_legacy_app(
            &LegacyAppRecord {
                kind: app.kind.to_legacy_kind(),
                installed_id: app.installed_id.clone(),
                official_package_available: app.official_package_available,
                common_conversion_available: app.common_conversion_available,
            },
            Some(&LegacyExtraAppRecord {
                ignored_version: app.pin_version.clone(),
                favorite: app.favorite,
            }),
        )
        .map_err(|source| CliError::Storage(source.to_string()))?;
        packages.push(tracked_package_upsert(mapping));
    }

    let report_json = json!({
        "ok": true,
        "source": "legacy-room-bundle",
        "imported_records": bundle.apps.len(),
        "notices": [migration_pin_version_notice()],
    })
    .to_string();
    text_state_store::import_tracked_packages(data_dir, &packages)
        .map_err(|error| CliError::Storage(error.to_string()))?;
    legacy_room::write_legacy_room_stamp(data_dir, "legacy-room-bundle", &report_json)
        .map_err(CliError::from)?;
    Ok(())
}

fn migration_pin_version_notice() -> Value {
    json!({
        "code": "migration.renamed_ignored_version_to_pin_version",
        "message": "Legacy ignored version state was preserved as pin_version",
    })
}

fn tracked_package_upsert(
    mapping: getter_storage::legacy_room::LegacyAppMapping,
) -> TrackedPackageUpsert {
    TrackedPackageUpsert {
        package_id: mapping.package_id,
        enabled: true,
        favorite: mapping.user_state.favorite,
        pin_version: mapping.user_state.pin_version,
        repository_id: None,
        package_resolution: stored_resolution(mapping.package_resolution),
    }
}

fn stored_resolution(resolution: LegacyPackageResolution) -> StoredPackageResolution {
    match resolution {
        LegacyPackageResolution::OfficialRepositoryPackage => {
            StoredPackageResolution::OfficialRepositoryPackage
        }
        LegacyPackageResolution::GenerateLocalPackage => {
            StoredPackageResolution::GenerateLocalPackage
        }
        LegacyPackageResolution::MissingPackageDefinition => {
            StoredPackageResolution::MissingPackageDefinition
        }
    }
}

fn main_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join(MAIN_DB_FILE)
}

fn cache_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CACHE_DB_FILE)
}

fn create_migration_report(
    data_dir: &Path,
    source_file: &Path,
    code: &str,
    detail: &str,
    imported_records: u64,
    tracked_records: u64,
    warnings: &[Value],
) -> Result<PathBuf, CliError> {
    create_migration_report_with_source_counts(
        data_dir,
        source_file,
        code,
        detail,
        imported_records,
        tracked_records,
        warnings,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn create_migration_report_with_source_counts(
    data_dir: &Path,
    source_file: &Path,
    code: &str,
    detail: &str,
    imported_records: u64,
    tracked_records: u64,
    warnings: &[Value],
    source_counts: Option<&Value>,
) -> Result<PathBuf, CliError> {
    let reports_dir = data_dir.join(MIGRATION_REPORTS_DIR);
    fs::create_dir_all(&reports_dir).map_err(|source| {
        CliError::Storage(format!(
            "failed to create migration report directory: {source}"
        ))
    })?;
    let report_path = reports_dir.join(report_file_name(code));
    let report = MigrationReport {
        ok: code == "migration.imported",
        code,
        message: match code {
            "migration.invalid_bundle" => "Legacy Room export bundle is invalid",
            "migration.unsupported_bundle" => "Legacy Room bundle import is not implemented yet",
            "migration.invalid_db" => "Legacy Room database is invalid",
            "migration.unsupported_db" => "Legacy Room database version is not supported",
            "migration.imported" => "Legacy Room data imported",
            _ => "Legacy migration failed",
        },
        source_file_name: source_file.file_name().and_then(|name| name.to_str()),
        detail,
        imported_records,
        tracked_records,
        warnings,
        notices: migration_report_notices(code),
        source_counts,
    };
    let bytes = serde_json::to_vec_pretty(&report)
        .map_err(|source| CliError::Storage(format!("failed to serialize report: {source}")))?;
    fs::write(&report_path, bytes)
        .map_err(|source| CliError::Storage(format!("failed to write report: {source}")))?;
    Ok(report_path)
}

fn report_file_name(code: &str) -> String {
    format!("{}.json", code.replace('.', "-"))
}

fn migration_report_notices(code: &str) -> Vec<Value> {
    if code == "migration.imported" {
        vec![migration_pin_version_notice()]
    } else {
        Vec::new()
    }
}

#[derive(Debug, Serialize)]
struct MigrationReport<'a> {
    ok: bool,
    code: &'a str,
    message: &'a str,
    source_file_name: Option<&'a str>,
    detail: &'a str,
    imported_records: u64,
    tracked_records: u64,
    warnings: &'a [Value],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notices: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_counts: Option<&'a Value>,
}

fn success_envelope(command: &str, data: Value) -> String {
    envelope_to_string(json!({
        "ok": true,
        "command": command,
        "data": data,
        "warnings": []
    }))
}

fn error_envelope(command: &str, error: &CliError) -> String {
    let mut error_value = json!({
        "code": error.code(),
        "message": error.message(),
    });
    if let Some(detail) = error.detail() {
        error_value["detail"] = json!(detail);
    }
    if let Some(report_path) = error.report_path() {
        error_value["report_path"] = json!(report_path);
    }
    if let CliError::RestoreFailed(report) = error {
        error_value["report"] = report.clone();
    }
    if let CliError::PermissionRequired { missing, .. } = error {
        error_value["missing"] = json!(missing);
    }

    envelope_to_string(json!({
        "ok": false,
        "command": command,
        "error": error_value,
    }))
}

fn envelope_to_string(value: Value) -> String {
    let mut rendered = serde_json::to_string_pretty(&value).expect("JSON envelope is serializable");
    rendered.push('\n');
    rendered
}

fn usage_text() -> String {
    "Usage: getter [--json] --data-dir <path> [--json] <init|startup [--peer-summary] [--inventory <installed.json>]|setup preview --inventory <installed.json>|setup apply --preview <preview.json> (--accept-all|--accept <package-id>...)|app list|app build <package-id> [--host OS-ARCH] [--pretend|--confirm]|app install <package-id> --source [--pretend|--confirm]|repo list|repo add <repo-id> <path> [--priority <n>]|repo eval <repo-id>|repo validate <path>|repo sync [<repo-id>...]|package eval <package-id> [--repo <repo-id>]|storage validate|permissions list [--source <source-id>] [--pending]|permissions grant <permission-id>|permissions revoke <permission-id>|permissions grant-all-pending|world list [--tag <tag>] [--set <set>]|world show <package-or-atom>|world tag <package-or-atom> [--add <tag>]... [--remove <tag>]...|world note <package-or-atom> (<text>|--clear)|peer list|peer add <host:port> [--name <name>] [--permission <list|none> | --force]|peer edit <key> <host:port> [--name <name>]|peer remove <key>|peer unpair <uuid> [--base-hash <hash> --confirm [--keep-addresses]]|peer permissions <uuid> [--base-hash <hash> --permission <list|none>]|peer inventory <uuid>|peer subscription <uuid> [--base-hash <hash> --inventory on|off]|config peer-reconcile [--seconds <n>]|config pairing-permissions [--permission <list|none>]|config backup|config restore <backup.json> [--confirm [--restore-id]]|config node-id [--random | --set <uuid> --confirm]|config show [--package <atom-or-id>] [--version <version>] [--repo <repo-id>] [--name <variable>]|version pin <package-id> <version>|version unpin <package-id>|hub list|update check --fixture <fixture.json>|runtime script --script <script.json>|debug fake-task submit --request <request.json>|debug fake-task run <task-id>|debug fake-task list|debug fake-task cancel <task-id>|debug fake-task events --after <cursor> --limit <n>|debug fake-task install-result <handoff-id> --status <accepted|succeeded|failed|canceled>|autogen installed preview --inventory <installed.json>|autogen installed apply --preview <preview.json> (--accept-all|--accept <package-id>...)|autogen fdroid preview --index <index.xml> [--package <package-name>...] [--inventory <installed.json>]|autogen fdroid apply --preview <preview.json> (--accept-all|--accept <package-id>...)|autogen github preview --owner <owner> --repo <repo> --android-package <package-name> --releases <fixture.json> [--display-name <name>] [--asset-include <regex>] [--asset-exclude <regex>] [--include-prereleases]|autogen github apply --preview <preview.json> (--accept-all|--accept <package-id>...)|provider github releases --owner <owner> --repo <repo> [--releases <fixture.json>] [--asset-include <regex>] [--asset-exclude <regex>] [--include-prereleases] [--refresh]|provider github latest-commit --owner <owner> --repo <repo> --commit <fixture.json> [--ref <ref>] [--refresh]|autogen cleanup preview --inventory <installed.json>|autogen cleanup apply --preview <preview.json> (--accept-all|--accept <package-id>...)|legacy import-room-bundle <bundle.json>|legacy import-room-db <db.sqlite>|legacy report-list|backup export [--output <path>]|backup restore <path> [--restore-permissions]|daemon [--detach] [--idle-exit]|config get daemon.auto_start|config set daemon.auto_start <true|false>|serve [--bind <ip:port>] [--expose|--local] [--allowlist|--no-allowlist] [--allow-ip <ip-or-cidr>]... [--clear-allow-ips] [--token <token>|--no-token] [--max-connections <n>] [--save]|server config show|server config set [same options as serve]> [--json]\n`--json` may appear anywhere before `--` and selects the JSON envelope that every command already writes to stdout (diagnostics go to stderr).\nNote: `debug fake-task` commands are persisted fake-download scaffolding. ADR-0011 runtime task debugging uses `runtime script` and does not preserve task state across CLI invocations.\n".to_owned()
}

#[derive(Debug, Deserialize)]
struct LegacyRoomBundle {
    format: String,
    version: u32,
    #[serde(default)]
    apps: Vec<LegacyBundleApp>,
}

#[derive(Debug, Deserialize)]
struct LegacyBundleApp {
    kind: LegacyBundleAppKind,
    installed_id: String,
    #[serde(default)]
    official_package_available: bool,
    #[serde(default)]
    common_conversion_available: bool,
    #[serde(default, alias = "ignored_version")]
    pin_version: Option<String>,
    #[serde(default)]
    favorite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LegacyBundleAppKind {
    Android,
    Magisk,
}

impl LegacyBundleAppKind {
    const fn to_legacy_kind(&self) -> LegacyAppKind {
        match self {
            Self::Android => LegacyAppKind::Android,
            Self::Magisk => LegacyAppKind::Magisk,
        }
    }
}

impl CliCommand {
    fn name(&self) -> &'static str {
        match self {
            Self::Daemon { .. } => "daemon",
            Self::AppImage { .. } => "appimage",
            Self::Node { .. } => "node",
            Self::Python { .. } => "python",
            Self::Init => "init",
            Self::Startup { .. } | Self::StartupPeerSummary { .. } => "startup",
            Self::SetupPreview { .. } => "setup preview",
            Self::SetupApply { .. } => "setup apply",
            Self::AppList => "app list",
            Self::AppShow { .. } => "app show",
            Self::AppCheck { .. } => "app check",
            Self::AppBuild { install: true, .. } => "app install",
            Self::AppBuild { .. } => "app build",
            Self::AppDownload { .. } => "app download",
            Self::AppInstall { .. } => "app install",
            Self::HubList => "hub list",
            Self::Remote { .. } => "remote",
            Self::RepoList => "repo list",
            Self::RepoAdd { .. } => "repo add",
            Self::RepoEval { .. } => "repo eval",
            Self::RepoValidate { .. } => "repo validate",
            Self::RepoSync { .. } => "repo sync",
            Self::PackageEval { .. } => "package eval",
            Self::StorageValidate => "storage validate",
            Self::PermissionsList { .. } => "permissions list",
            Self::PermissionsGrant { .. } => "permissions grant",
            Self::PermissionsRevoke { .. } => "permissions revoke",
            Self::PermissionsGrantAllPending => "permissions grant-all-pending",
            Self::WorldList { .. } => "world list",
            Self::WorldShow { .. } => "world show",
            Self::Deps { .. } => "deps",
            Self::Depclean { .. } => "depclean",
            Self::WorldTag { .. } => "world tag",
            Self::WorldNote { .. } => "world note",
            Self::LocalSetting(LocalSetting::PeerList { .. }) => "peer list",
            Self::LocalSetting(
                LocalSetting::PeerSave { key: None, .. } | LocalSetting::PeerDecide(_),
            ) => "peer add",
            Self::LocalSetting(LocalSetting::PeerSave { key: Some(_), .. }) => "peer edit",
            Self::LocalSetting(LocalSetting::PeerUnpair { .. }) => "peer unpair",
            Self::LocalSetting(LocalSetting::PeerRemove { .. }) => "peer remove",
            Self::LocalSetting(
                LocalSetting::PeerPermissions { .. } | LocalSetting::SetPeerPermissions { .. },
            ) => "peer permissions",
            Self::LocalSetting(LocalSetting::PeerInventory { .. }) => "peer inventory",
            Self::LocalSetting(
                LocalSetting::PeerSubscription { .. } | LocalSetting::SetPeerSubscription { .. },
            ) => "peer subscription",
            Self::LocalSetting(
                LocalSetting::PairingPermissions { .. }
                | LocalSetting::SetPairingPermissions { .. },
            ) => "config pairing-permissions",
            Self::LocalSetting(
                LocalSetting::PeerReconcile {} | LocalSetting::SetPeerReconcile { .. },
            ) => "config peer-reconcile",
            Self::LocalSetting(LocalSetting::Backup) => "config backup",
            Self::ConfigRestore { .. } => "config restore",
            Self::LocalSetting(_) => "config node-id",
            Self::DaemonConfigGet { .. } => "config get",
            Self::DaemonConfigSet { .. } => "config set",
            Self::ConfigShow { .. } => "config show",
            Self::ConfigSchema => "config schema",
            Self::ConfigClassify { .. } => "config classify",
            Self::ConfigRead { .. } => "config read",
            Self::BackupExport { .. } => "backup export",
            Self::BackupRestore { .. } => "backup restore",
            Self::JsonRpc { .. } => "rpc",
            Self::VersionPin { .. } => "version pin",
            Self::VersionUnpin { .. } => "version unpin",
            Self::UpdateCheck { .. } => "update check",
            Self::DebugFakeTaskSubmit { .. } => "debug fake-task submit",
            Self::DebugFakeTaskRun { .. } => "debug fake-task run",
            Self::DebugFakeTaskList => "debug fake-task list",
            Self::DebugFakeTaskCancel { .. } => "debug fake-task cancel",
            Self::DebugFakeTaskEvents { .. } => "debug fake-task events",
            Self::DebugFakeTaskInstallResult { .. } => "debug fake-task install-result",
            Self::RuntimeScript { .. } => "runtime script",
            Self::AutogenInstalledPreview { .. } => "autogen installed preview",
            Self::AutogenInstalledApply { .. } => "autogen installed apply",
            Self::AutogenCleanupPreview { .. } => "autogen cleanup preview",
            Self::AutogenCleanupApply { .. } => "autogen cleanup apply",
            Self::AutogenFdroidPreview { .. } => "autogen fdroid preview",
            Self::AutogenFdroidApply { .. } => "autogen fdroid apply",
            Self::AutogenGithubPreview { .. } => "autogen github preview",
            Self::AutogenGithubApply { .. } => "autogen github apply",
            Self::ProviderGithubReleases { .. } => "provider github releases",
            Self::ProviderGithubLatestCommit { .. } => "provider github latest-commit",
            Self::LegacyImportRoomBundle { .. } => "legacy import-room-bundle",
            Self::LegacyImportRoomDb { .. } => "legacy import-room-db",
            Self::LegacyReportList => "legacy report-list",
            Self::Serve { .. } => "serve",
            Self::ServerConfigShow => "server config show",
            Self::ServerConfigSet { .. } => "server config set",
        }
    }
}

/// `appimage inspect <path>`, `appimage scan [dir...]`, `appimage list`,
/// `appimage add <path> [--binding <json>]`, `appimage remove <path>`,
/// `appimage bind <path> <json|none>`, `appimage check [path]`,
/// `appimage update [path] [--force]`.
fn run_appimage_command(data_dir: &Path, action: &str, args: &[String]) -> Result<Value, CliError> {
    use getter_operations::appimage as ai;
    let usage = |msg: &str| CliError::Usage(msg.to_owned());
    let fail = |msg: String| CliError::Storage(msg);
    let positional: Vec<&String> = {
        let mut out = Vec::new();
        let mut skip = false;
        for arg in args {
            if skip {
                skip = false;
                continue;
            }
            if arg == "--binding" {
                skip = true;
                continue;
            }
            if arg.starts_with("--") {
                continue;
            }
            out.push(arg);
        }
        out
    };
    let flag_value = |flag: &str| -> Option<String> {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let parse_binding = |raw: &str| -> Result<Option<ai::AppImageBinding>, CliError> {
        if raw == "none" {
            return Ok(None);
        }
        serde_json::from_str::<ai::AppImageBinding>(raw)
            .map(Some)
            .map_err(|e| CliError::Usage(format!("invalid binding JSON: {e}")))
    };
    match action {
        "inspect" => {
            let [path] = positional.as_slice() else {
                return Err(usage("usage: appimage inspect <path>"));
            };
            let response = ai::handle_json_rpc_at(
                data_dir,
                &json!({ "method": "appimage.inspect", "params": { "path": path } }).to_string(),
            );
            let parsed: Value =
                serde_json::from_str(&response).map_err(|e| fail(e.to_string()))?;
            if let Some(error) = parsed.get("error") {
                return Err(fail(
                    error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("inspect failed")
                        .to_owned(),
                ));
            }
            Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
        }
        "scan" => {
            let mut params = json!({});
            if !positional.is_empty() {
                params["dirs"] = json!(positional);
            }
            appimage_rpc(data_dir, "appimage.scan", params)
        }
        "list" => ai::list_appimages(data_dir).map_err(fail),
        "add" => {
            let [path] = positional.as_slice() else {
                return Err(usage("usage: appimage add <path> [--binding <json>]"));
            };
            let mut params = json!({ "path": path });
            if let Some(raw) = flag_value("--binding") {
                params["binding"] = json!(parse_binding(&raw)?);
            }
            appimage_rpc(data_dir, "appimage.add", params)
        }
        "remove" => {
            let [path] = positional.as_slice() else {
                return Err(usage("usage: appimage remove <path>"));
            };
            ai::remove_appimage(data_dir, path).map_err(fail)
        }
        "bind" => {
            let [path, binding] = positional.as_slice() else {
                return Err(usage("usage: appimage bind <path> <binding-json|none>"));
            };
            let binding = parse_binding(binding)?;
            ai::bind_appimage(data_dir, path, binding).map_err(fail)
        }
        "check" => {
            let mut params = json!({});
            if let Some(path) = positional.first() {
                params["path"] = json!(path);
            }
            appimage_rpc(data_dir, "appimage.check", params)
        }
        "update" => {
            let mut params = json!({ "force": args.iter().any(|a| a == "--force") });
            if let Some(path) = positional.first() {
                params["path"] = json!(path);
            }
            appimage_rpc(data_dir, "appimage.update", params)
        }
        other => Err(usage(&format!(
            "unknown appimage action '{other}' (expected inspect|scan|list|add|remove|bind|check|update)"
        ))),
    }
}

fn env_rpc_call(response: String) -> Result<Value, CliError> {
    let parsed: Value =
        serde_json::from_str(&response).map_err(|e| CliError::Storage(e.to_string()))?;
    if let Some(err) = parsed.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("environment RPC error");
        return Err(CliError::Storage(msg.to_owned()));
    }
    Ok(parsed.get("result").cloned().unwrap_or_else(|| json!({})))
}

fn run_node_command(data_dir: &Path, action: &str, args: &[String]) -> Result<Value, CliError> {
    let call = |method: &str, params: Value| {
        let resp = getter_operations::node_env::handle_json_rpc_at(
            data_dir,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
        );
        env_rpc_call(resp)
    };
    match (action, args) {
        ("env" | "envs" | "environments", [sub]) if sub == "list" => {
            call("node.environments.list", json!({}))
        }
        ("env" | "envs" | "environments", [sub, val]) if sub == "set-default" => {
            let env_id = if val == "--clear" { Value::Null } else { json!(val) };
            call("node.environments.set_default", json!({ "env_id": env_id }))
        }
        ("env" | "envs" | "environments", [sub, app, val]) if sub == "set-app" => {
            let env_id = if val == "--clear" { Value::Null } else { json!(val) };
            call(
                "node.environments.set_app_override",
                json!({ "app": app, "env_id": env_id }),
            )
        }
        ("packages" | "pkg", [sub, rest @ ..]) if sub == "list" => {
            let mut env_id: Option<&str> = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--env" && i + 1 < rest.len() {
                    env_id = Some(rest[i + 1].as_str());
                    i += 2;
                } else {
                    return Err(CliError::Usage("usage: node packages list [--env <env-id>]".to_owned()));
                }
            }
            call("node.packages.list", json!({ "env_id": env_id }))
        }
        ("packages" | "pkg", [sub, pkg, rest @ ..])
            if matches!(sub.as_str(), "plan" | "install" | "upgrade") =>
        {
            let mut env_id: Option<&str> = None;
            let mut manager: Option<&str> = None;
            let mut upgrade = sub == "upgrade";
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--env" if i + 1 < rest.len() => {
                        env_id = Some(rest[i + 1].as_str());
                        i += 2;
                    }
                    "--manager" if i + 1 < rest.len() => {
                        manager = Some(rest[i + 1].as_str());
                        i += 2;
                    }
                    "--upgrade" => {
                        upgrade = true;
                        i += 1;
                    }
                    _ => {
                        return Err(CliError::Usage("usage: node packages <plan|install|upgrade> <package> [--env <env-id>] [--manager <npm|pnpm|yarn|bun>] [--upgrade]".to_owned()));
                    }
                }
            }
            let method = format!("node.packages.{sub}");
            call(
                &method,
                json!({ "package": pkg, "env_id": env_id, "manager": manager, "upgrade": upgrade }),
            )
        }
        _ => Err(CliError::Usage("usage: node <env <list|set-default <env-id|--clear>|set-app <app> <env-id|--clear>>|packages <list|plan|install|upgrade> ...>".to_owned())),
    }
}

fn run_python_command(data_dir: &Path, action: &str, args: &[String]) -> Result<Value, CliError> {
    let call = |method: &str, params: Value| {
        let resp = getter_operations::python_env::handle_json_rpc_at(
            data_dir,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
        );
        env_rpc_call(resp)
    };
    match (action, args) {
        ("env" | "envs" | "environments", [sub]) if sub == "list" => {
            call("python.environments.list", json!({}))
        }
        ("env" | "envs" | "environments", [sub, val]) if sub == "set-default" => {
            let env_id = if val == "--clear" { Value::Null } else { json!(val) };
            call("python.environments.set_default", json!({ "env_id": env_id }))
        }
        ("env" | "envs" | "environments", [sub, app, val]) if sub == "set-app" => {
            let env_id = if val == "--clear" { Value::Null } else { json!(val) };
            call(
                "python.environments.set_app_override",
                json!({ "app": app, "env_id": env_id }),
            )
        }
        ("requirements", [sub, path]) if sub == "parse" => {
            call("python.requirements.parse", json!({ "path": path }))
        }
        ("packages" | "pkg", [sub, rest @ ..]) if sub == "list" => {
            let mut env_id: Option<&str> = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--env" && i + 1 < rest.len() {
                    env_id = Some(rest[i + 1].as_str());
                    i += 2;
                } else {
                    return Err(CliError::Usage("usage: python packages list [--env <env-id>]".to_owned()));
                }
            }
            call("python.packages.list", json!({ "env_id": env_id }))
        }
        ("packages" | "pkg", [sub, pkg, rest @ ..])
            if matches!(sub.as_str(), "plan" | "install" | "upgrade") =>
        {
            let mut env_id: Option<&str> = None;
            let mut manager: Option<&str> = None;
            let mut project_dir: Option<&str> = None;
            let mut upgrade = sub == "upgrade";
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--env" if i + 1 < rest.len() => {
                        env_id = Some(rest[i + 1].as_str());
                        i += 2;
                    }
                    "--manager" if i + 1 < rest.len() => {
                        manager = Some(rest[i + 1].as_str());
                        i += 2;
                    }
                    "--project-dir" if i + 1 < rest.len() => {
                        project_dir = Some(rest[i + 1].as_str());
                        i += 2;
                    }
                    "--upgrade" => {
                        upgrade = true;
                        i += 1;
                    }
                    _ => {
                        return Err(CliError::Usage("usage: python packages <plan|install|upgrade> <package> [--env <env-id>] [--manager <pip|uv_tool|pipx|uv|poetry>] [--project-dir <dir>] [--upgrade]".to_owned()));
                    }
                }
            }
            let method = format!("python.packages.{sub}");
            call(
                &method,
                json!({
                    "package": pkg,
                    "env_id": env_id,
                    "manager": manager,
                    "project_dir": project_dir,
                    "upgrade": upgrade
                }),
            )
        }
        _ => Err(CliError::Usage("usage: python <env <list|set-default <env-id|--clear>|set-app <app> <env-id|--clear>>|packages <list|plan|install|upgrade> ...|requirements parse <path>>".to_owned())),
    }
}

fn appimage_rpc(data_dir: &Path, method: &str, params: Value) -> Result<Value, CliError> {
    let response = getter_operations::appimage::handle_json_rpc_at(
        data_dir,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
    );
    let parsed: Value =
        serde_json::from_str(&response).map_err(|e| CliError::Storage(e.to_string()))?;
    if let Some(error) = parsed.get("error") {
        return Err(CliError::Storage(
            error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("appimage command failed")
                .to_owned(),
        ));
    }
    Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_data_dir_and_app_list_command() {
        let invocation =
            parse_args(["getter", "--data-dir", "/tmp/ua-getter", "app", "list"]).unwrap();

        assert_eq!(invocation.data_dir, PathBuf::from("/tmp/ua-getter"));
        assert_eq!(invocation.command, CliCommand::AppList);
    }

    #[test]
    fn permissions_grant_and_pending_list_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().to_str().unwrap();
        let granted = run([
            "getter",
            "--data-dir",
            data_dir,
            "permissions",
            "grant",
            "source:github",
        ]);
        assert_eq!(granted.exit_code, ExitCode::Success);
        assert!(granted.stdout.contains("source:github"));
        let pending = run([
            "getter",
            "--data-dir",
            data_dir,
            "permissions",
            "list",
            "--source",
            "github",
            "--pending",
        ]);
        assert_eq!(pending.exit_code, ExitCode::Success);
        let value: serde_json::Value = serde_json::from_str(&pending.stdout).unwrap();
        assert_eq!(value["ok"], true);
        assert!(value["data"]["pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "network:host:api.github.com"));
        assert!(!value["data"]["pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "source:github"));
        let text = std::fs::read_to_string(temp.path().join("etc/permissions")).unwrap();
        assert!(text.contains("source:github"));
        assert!(text.contains("# getter permission grants"));
    }

    #[test]
    fn parses_version_pin_and_unpin_commands() {
        let pin = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "version",
            "pin",
            "android/org.fdroid.fdroid",
            "1.2.3",
        ])
        .unwrap();
        assert_eq!(
            pin.command,
            CliCommand::VersionPin {
                package_id: "android/org.fdroid.fdroid".parse().unwrap(),
                version: "1.2.3".to_owned(),
            }
        );

        let unpin = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "version",
            "unpin",
            "android/org.fdroid.fdroid",
        ])
        .unwrap();
        assert_eq!(
            unpin.command,
            CliCommand::VersionUnpin {
                package_id: "android/org.fdroid.fdroid".parse().unwrap(),
            }
        );
    }

    #[test]
    fn parses_provider_github_releases_command_with_optional_fixture() {
        let parsed = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "provider",
            "github",
            "releases",
            "--owner",
            "DUpdateSystem",
            "--repo",
            "UpgradeAll",
            "--releases",
            "/tmp/releases.json",
            "--asset-include",
            "UpgradeAll_.*[.]apk$",
            "--asset-exclude",
            "debug",
            "--include-prereleases",
            "--refresh",
        ])
        .unwrap();
        assert_eq!(
            parsed.command,
            CliCommand::ProviderGithubReleases {
                owner: "DUpdateSystem".to_owned(),
                repo: "UpgradeAll".to_owned(),
                releases: Some(PathBuf::from("/tmp/releases.json")),
                asset_include: Some("UpgradeAll_.*[.]apk$".to_owned()),
                asset_exclude: Some("debug".to_owned()),
                include_prereleases: true,
                refresh: true,
            }
        );

        let live = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "provider",
            "github",
            "releases",
            "--owner",
            "DUpdateSystem",
            "--repo",
            "UpgradeAll",
        ])
        .unwrap();
        assert_eq!(
            live.command,
            CliCommand::ProviderGithubReleases {
                owner: "DUpdateSystem".to_owned(),
                repo: "UpgradeAll".to_owned(),
                releases: None,
                asset_include: None,
                asset_exclude: None,
                include_prereleases: false,
                refresh: false,
            }
        );
    }

    #[test]
    fn parses_provider_github_latest_commit_command() {
        let parsed = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "provider",
            "github",
            "latest-commit",
            "--owner",
            "DUpdateSystem",
            "--repo",
            "UpgradeAll",
            "--commit",
            "/tmp/commit.json",
            "--ref",
            "main",
            "--refresh",
        ])
        .unwrap();

        assert_eq!(
            parsed.command,
            CliCommand::ProviderGithubLatestCommit {
                owner: "DUpdateSystem".to_owned(),
                repo: "UpgradeAll".to_owned(),
                reference: Some("main".to_owned()),
                commit: PathBuf::from("/tmp/commit.json"),
                refresh: true,
            }
        );
    }

    #[test]
    fn parses_autogen_github_preview_and_apply_commands() {
        let preview = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "autogen",
            "github",
            "preview",
            "--owner",
            "DUpdateSystem",
            "--repo",
            "UpgradeAll",
            "--android-package",
            "net.xzos.upgradeall",
            "--display-name",
            "UpgradeAll",
            "--releases",
            "/tmp/releases.json",
            "--asset-include",
            "UpgradeAll_.*[.]apk$",
            "--asset-exclude",
            "debug",
            "--include-prereleases",
        ])
        .unwrap();
        assert_eq!(
            preview.command,
            CliCommand::AutogenGithubPreview {
                owner: "DUpdateSystem".to_owned(),
                repo: "UpgradeAll".to_owned(),
                android_package: "net.xzos.upgradeall".to_owned(),
                display_name: Some("UpgradeAll".to_owned()),
                releases: PathBuf::from("/tmp/releases.json"),
                asset_include: Some("UpgradeAll_.*[.]apk$".to_owned()),
                asset_exclude: Some("debug".to_owned()),
                include_prereleases: true,
            }
        );

        let apply = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "autogen",
            "github",
            "apply",
            "--preview",
            "/tmp/preview.json",
            "--accept",
            "android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall",
        ])
        .unwrap();
        assert_eq!(
            apply.command,
            CliCommand::AutogenGithubApply {
                preview: PathBuf::from("/tmp/preview.json"),
                acceptance: AutogenAcceptance::Accept(vec![
                    "android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall"
                        .parse()
                        .unwrap(),
                ]),
            }
        );
    }

    #[test]
    fn provider_github_latest_commit_missing_cli_flags_is_usage_error() {
        let output = run([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "provider",
            "github",
            "latest-commit",
            "--owner",
            "DUpdateSystem",
        ]);

        assert_eq!(output.exit_code, ExitCode::Usage);
        let json: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(json["error"]["code"], "cli.usage");
    }

    #[test]
    fn provider_github_latest_commit_malformed_fixture_is_provider_error() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let commit = temp.path().join("commit.json");
        fs::write(&commit, "not json").unwrap();

        let output = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "provider".to_owned(),
            "github".to_owned(),
            "latest-commit".to_owned(),
            "--owner".to_owned(),
            "DUpdateSystem".to_owned(),
            "--repo".to_owned(),
            "UpgradeAll".to_owned(),
            "--commit".to_owned(),
            commit.to_string_lossy().to_string(),
        ]);

        assert_eq!(output.exit_code, ExitCode::Provider);
        let json: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(json["error"]["code"], "provider.error");
    }

    #[test]
    fn old_task_namespace_is_not_public_cli_surface() {
        let output = run(["getter", "--data-dir", "/tmp/ua-getter", "task", "list"]);
        assert_eq!(output.exit_code, ExitCode::Usage);
        let json: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(json["error"]["code"], "cli.usage");
    }

    #[test]
    fn parses_runtime_script_command() {
        let parsed = parse_args([
            "getter",
            "--data-dir",
            "/tmp/ua-getter",
            "runtime",
            "script",
            "--script",
            "/tmp/runtime-script.json",
        ])
        .unwrap();
        assert_eq!(
            parsed.command,
            CliCommand::RuntimeScript {
                script: PathBuf::from("/tmp/runtime-script.json"),
            }
        );
    }

    #[test]
    fn run_runtime_script_exercises_in_memory_task_remove_and_clean() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let script = temp.path().join("runtime-script.json");
        fs::write(
            &script,
            serde_json::to_vec_pretty(&json!({
                "steps": [
                    {
                        "operation": "issue_action",
                        "plan": {
                            "package_id": "android/org.fdroid.fdroid",
                            "actions": [
                                {
                                    "type": "download",
                                    "url": "https://example.invalid/app.apk",
                                    "file_name": "app.apk"
                                }
                            ],
                            "lua_object": {
                                "object_id": "debug:android/org.fdroid.fdroid",
                                "dependency_digest": "debug-digest"
                            }
                        }
                    },
                    { "operation": "submit_action" },
                    { "operation": "task_start" },
                    {
                        "operation": "task_download_progress",
                        "payload": {
                            "task_id": "$last_task_id",
                            "current_bits": 10,
                            "total_bits": 20
                        }
                    },
                    { "operation": "task_complete_download" },
                    { "operation": "task_remove" },
                    { "operation": "task_clean", "payload": { "mode": "all_inactive" } }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let output = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "runtime".to_owned(),
            "script".to_owned(),
            "--script".to_owned(),
            script.to_string_lossy().to_string(),
        ]);

        assert_eq!(output.exit_code, ExitCode::Success);
        let json: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(json["command"], "runtime script");
        let steps = json["data"]["steps"].as_array().unwrap();
        assert_eq!(steps[0]["data"]["action_id"], "action-1");
        assert_eq!(steps[1]["data"]["task_id"], "task-1");
        assert_eq!(steps[4]["data"]["status"], "completed");
        assert_eq!(steps[5]["data"]["task_id"], "task-1");
        assert_eq!(steps[6]["data"]["tasks"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn runtime_script_does_not_preserve_tasks_across_cli_invocations() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let create_script = temp.path().join("create-runtime-task.json");
        fs::write(
            &create_script,
            serde_json::to_vec_pretty(&json!({
                "steps": [
                    {
                        "operation": "issue_action",
                        "plan": {
                            "package_id": "android/org.fdroid.fdroid",
                            "actions": [],
                            "lua_object": {
                                "object_id": "debug:android/org.fdroid.fdroid",
                                "dependency_digest": "debug-digest"
                            }
                        }
                    },
                    { "operation": "submit_action" }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let list_script = temp.path().join("list-runtime-tasks.json");
        fs::write(
            &list_script,
            serde_json::to_vec_pretty(&json!({
                "steps": [{ "operation": "task_list" }]
            }))
            .unwrap(),
        )
        .unwrap();

        let create = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "runtime".to_owned(),
            "script".to_owned(),
            "--script".to_owned(),
            create_script.to_string_lossy().to_string(),
        ]);
        assert_eq!(create.exit_code, ExitCode::Success);

        let list = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "runtime".to_owned(),
            "script".to_owned(),
            "--script".to_owned(),
            list_script.to_string_lossy().to_string(),
        ]);
        assert_eq!(list.exit_code, ExitCode::Success);
        let json: Value = serde_json::from_str(&list.stdout).unwrap();
        assert_eq!(
            json["data"]["steps"][0]["data"]["tasks"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn run_init_creates_sqlite_database_files_and_json_envelope() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");

        let output = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "init".to_owned(),
        ]);

        assert_eq!(output.exit_code, ExitCode::Success);
        assert!(data_dir.join(MAIN_DB_FILE).is_file());
        assert!(data_dir.join(CACHE_DB_FILE).is_file());
        let json: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["command"], "init");
    }

    #[test]
    fn run_version_pin_and_unpin_mutates_tracked_package_pin_version() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let world_path = data_dir.join("var/lib/portage/world");
        fs::create_dir_all(world_path.parent().unwrap()).unwrap();
        fs::write(&world_path, "android/org.fdroid.fdroid\n").unwrap();

        let pin = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "version".to_owned(),
            "pin".to_owned(),
            "android/org.fdroid.fdroid".to_owned(),
            "1.2.3".to_owned(),
        ]);
        assert_eq!(pin.exit_code, ExitCode::Success);
        let pin_json: Value = serde_json::from_str(&pin.stdout).unwrap();
        assert_eq!(pin_json["data"]["package"]["pin_version"], "1.2.3");

        let unpin = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "version".to_owned(),
            "unpin".to_owned(),
            "android/org.fdroid.fdroid".to_owned(),
        ]);
        assert_eq!(unpin.exit_code, ExitCode::Success);
        let unpin_json: Value = serde_json::from_str(&unpin.stdout).unwrap();
        assert!(unpin_json["data"]["package"]["pin_version"].is_null());
    }

    #[test]
    fn malformed_bundle_report_does_not_create_imported_state() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let bundle = temp.path().join("bad.json");
        fs::write(&bundle, "not-json").unwrap();

        let init = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "init".to_owned(),
        ]);
        assert_eq!(init.exit_code, ExitCode::Success);

        let output = run([
            "getter".to_owned(),
            "--data-dir".to_owned(),
            data_dir.to_string_lossy().to_string(),
            "legacy".to_owned(),
            "import-room-bundle".to_owned(),
            bundle.to_string_lossy().to_string(),
        ]);

        assert_eq!(output.exit_code, ExitCode::Migration);
        let json: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "migration.invalid_bundle");
        let report_path = json["error"]["report_path"].as_str().unwrap();
        assert!(Path::new(report_path).is_file());
    }

    #[test]
    fn world_cli_list_show_tag_and_note_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let data_dir_str = data_dir.to_string_lossy().to_string();
        let world_path = data_dir.join("var/lib/portage/world");
        let sets_dir = data_dir.join("etc/portage/sets");
        fs::create_dir_all(world_path.parent().unwrap()).unwrap();
        fs::create_dir_all(&sets_dir).unwrap();
        fs::write(
            &world_path,
            "# keep me\n\n# tags: favorite\n# pin-version: 1.2\nandroid/app/org.fdroid.fdroid\n",
        )
        .unwrap();
        fs::write(data_dir.join("var/lib/portage/world_sets"), "@work\n").unwrap();
        fs::write(
            sets_dir.join("work"),
            "# tags: office\nandroid/com.example.work\n",
        )
        .unwrap();
        fs::write(sets_dir.join("disabled"), "android/com.example.disabled\n").unwrap();

        let listed = run(["getter", "--data-dir", &data_dir_str, "world", "list"]);
        assert_eq!(listed.exit_code, ExitCode::Success);
        let listed_json: Value = serde_json::from_str(&listed.stdout).unwrap();
        assert_eq!(listed_json["command"], "world list");
        assert_eq!(listed_json["data"]["entries"].as_array().unwrap().len(), 2);

        let by_tag = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "list",
            "--tag",
            "favorite",
        ]);
        assert_eq!(by_tag.exit_code, ExitCode::Success);
        let by_tag_json: Value = serde_json::from_str(&by_tag.stdout).unwrap();
        assert_eq!(by_tag_json["data"]["entries"].as_array().unwrap().len(), 1);

        let by_set = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "list",
            "--set",
            "disabled",
        ]);
        assert_eq!(by_set.exit_code, ExitCode::Success);
        let by_set_json: Value = serde_json::from_str(&by_set.stdout).unwrap();
        assert_eq!(
            by_set_json["data"]["entries"][0]["package_id"],
            "android/com.example.disabled"
        );

        let tagged = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "tag",
            "android/app/org.fdroid.fdroid",
            "--add",
            "daily",
            "--remove",
            "favorite",
        ]);
        assert_eq!(tagged.exit_code, ExitCode::Success);
        let tagged_json: Value = serde_json::from_str(&tagged.stdout).unwrap();
        assert_eq!(tagged_json["data"]["tags"], json!(["daily"]));
        assert_eq!(tagged_json["data"]["pin_version"], "1.2");

        let bad_tag = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "tag",
            "android/app/org.fdroid.fdroid",
            "--add",
            "bad_tag",
        ]);
        assert_eq!(bad_tag.exit_code, ExitCode::Usage);

        let noted = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "note",
            "android/app/org.fdroid.fdroid",
            "store client",
        ]);
        assert_eq!(noted.exit_code, ExitCode::Success);
        let noted_json: Value = serde_json::from_str(&noted.stdout).unwrap();
        assert_eq!(noted_json["data"]["note"], "store client");

        let shown = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "show",
            "android/app/org.fdroid.fdroid",
        ]);
        assert_eq!(shown.exit_code, ExitCode::Success);
        let shown_json: Value = serde_json::from_str(&shown.stdout).unwrap();
        assert_eq!(shown_json["data"]["note"], "store client");
        assert_eq!(shown_json["data"]["tags"], json!(["daily"]));
        assert_eq!(shown_json["data"]["pin_version"], "1.2");

        let cleared = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "note",
            "android/app/org.fdroid.fdroid",
            "--clear",
        ]);
        assert_eq!(cleared.exit_code, ExitCode::Success);
        let cleared_json: Value = serde_json::from_str(&cleared.stdout).unwrap();
        assert!(cleared_json["data"]["note"].is_null());
        assert_eq!(cleared_json["data"]["pin_version"], "1.2");
        assert!(fs::read_to_string(&world_path)
            .unwrap()
            .starts_with("# keep me\n\n"));

        let missing = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "world",
            "show",
            "android/com.example.missing",
        ]);
        assert_eq!(missing.exit_code, ExitCode::GenericFailure);
        let missing_json: Value = serde_json::from_str(&missing.stdout).unwrap();
        assert_eq!(missing_json["error"]["code"], "world.not_found");
    }

    #[test]
    fn legacy_import_room_bundle_writes_stamp_without_dual_writing_tracked_packages() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let data_dir_str = data_dir.to_string_lossy().to_string();
        let bundle = temp.path().join("bundle.json");
        fs::write(
            &bundle,
            serde_json::to_string(&json!({
                "format": "upgradeall-legacy-room-bundle",
                "version": 17,
                "apps": [
                    {
                        "kind": "android",
                        "installed_id": "org.fdroid.fdroid",
                        "official_package_available": true,
                        "pin_version": "1.19.0",
                        "favorite": true
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let init = run(["getter", "--data-dir", &data_dir_str, "init"]);
        assert_eq!(init.exit_code, ExitCode::Success);

        let first = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "legacy",
            "import-room-bundle",
            bundle.to_str().unwrap(),
        ]);
        assert_eq!(first.exit_code, ExitCode::Success);
        let first_json: Value = serde_json::from_str(&first.stdout).unwrap();
        assert_eq!(first_json["data"]["imported_records"], 1);

        let layout = getter_storage::text_state::TextStateLayout::new(&data_dir);
        assert!(getter_storage::text_state::has_migration_stamp(
            &layout,
            legacy_room::LEGACY_ROOM_MIGRATION_ID
        ));
        assert!(layout
            .migrations_dir
            .join(format!("{}.report", legacy_room::LEGACY_ROOM_MIGRATION_ID))
            .is_file());

        let db = MainDb::open(data_dir.join(MAIN_DB_FILE)).unwrap();
        assert!(db.tracked_packages().unwrap().is_empty());

        let second = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "legacy",
            "import-room-bundle",
            bundle.to_str().unwrap(),
        ]);
        assert_eq!(second.exit_code, ExitCode::Success);
        let second_json: Value = serde_json::from_str(&second.stdout).unwrap();
        assert_eq!(second_json["data"]["already_imported"], true);
        assert_eq!(second_json["data"]["imported_records"], 0);
    }

    #[test]
    fn version_pin_and_unpin_use_text_state_without_writing_main_db() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("getter-data");
        let data_dir_str = data_dir.to_string_lossy().to_string();
        let init = run(["getter", "--data-dir", &data_dir_str, "init"]);
        assert_eq!(init.exit_code, ExitCode::Success);

        let world_path = data_dir.join("var/lib/portage/world");
        let mask_path = data_dir.join("etc/portage/package.mask");
        fs::create_dir_all(world_path.parent().unwrap()).unwrap();
        fs::create_dir_all(mask_path.parent().unwrap()).unwrap();
        fs::write(
            &world_path,
            "# keep header\n\n# tags: favorite\n# note: keep note\nandroid/org.fdroid.fdroid\n",
        )
        .unwrap();
        fs::write(&mask_path, ">=android/org.fdroid.fdroid-9.0.0\n").unwrap();

        let pinned = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "version",
            "pin",
            "android/org.fdroid.fdroid",
            "1.2.3",
        ]);
        assert_eq!(pinned.exit_code, ExitCode::Success);
        let pinned_json: Value = serde_json::from_str(&pinned.stdout).unwrap();
        assert_eq!(pinned_json["data"]["package"]["pin_version"], "1.2.3");
        assert_eq!(pinned_json["data"]["package"]["favorite"], true);

        let world_text = fs::read_to_string(&world_path).unwrap();
        assert!(world_text.contains(
            "# keep header\n\n# tags: favorite\n# note: keep note\n# pin-version: 1.2.3\nandroid/org.fdroid.fdroid"
        ));
        assert_eq!(
            fs::read_to_string(&mask_path).unwrap(),
            ">=android/org.fdroid.fdroid-9.0.0\n"
        );
        let db = MainDb::open(data_dir.join(MAIN_DB_FILE)).unwrap();
        assert!(db.tracked_packages().unwrap().is_empty());

        let bad_pin = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "version",
            "pin",
            "android/org.fdroid.fdroid",
            "1.2 3",
        ]);
        assert_eq!(bad_pin.exit_code, ExitCode::Usage);

        let untracked = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "version",
            "pin",
            "android/com.example.untracked",
            "1.0.0",
        ]);
        assert_eq!(untracked.exit_code, ExitCode::GenericFailure);
        let untracked_json: Value = serde_json::from_str(&untracked.stdout).unwrap();
        assert_eq!(untracked_json["error"]["code"], "app.untracked");

        let unpinned = run([
            "getter",
            "--data-dir",
            &data_dir_str,
            "version",
            "unpin",
            "android/org.fdroid.fdroid",
        ]);
        assert_eq!(unpinned.exit_code, ExitCode::Success);
        let unpinned_json: Value = serde_json::from_str(&unpinned.stdout).unwrap();
        assert!(unpinned_json["data"]["package"]["pin_version"].is_null());
        assert_eq!(unpinned_json["data"]["package"]["favorite"], true);
        let after_world = fs::read_to_string(&world_path).unwrap();
        assert!(
            after_world.contains("# tags: favorite\n# note: keep note\nandroid/org.fdroid.fdroid")
        );
        assert!(!after_world.contains("# pin-version:"));
        assert!(db.tracked_packages().unwrap().is_empty());
    }

    #[test]
    fn timeout_flag_validates_unsigned_integer_seconds() {
        assert_eq!(parse_timeout_secs("1").unwrap(), 1);
        assert_eq!(parse_timeout_secs("15").unwrap(), 15);
        assert_eq!(parse_timeout_secs("30").unwrap(), 30);
        assert_eq!(parse_timeout_secs("60").unwrap(), 60);
        assert!(parse_timeout_secs("0").is_err());
        assert!(parse_timeout_secs("-5").is_err());
        assert!(parse_timeout_secs("1.5").is_err());
        assert!(parse_timeout_secs("60.0").is_err());
        assert!(parse_timeout_secs("+30").is_err());
        assert!(parse_timeout_secs("abc").is_err());
        assert!(parse_timeout_secs("").is_err());
    }
}
