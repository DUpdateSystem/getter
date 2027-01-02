//! Shared app inspection and explicit update-check operations.

#[cfg(feature = "lua")]
use crate::github_releases::GithubReleaseTransport;
use crate::startup::{self, StartupAppSummary};
use getter_core::autogen::{validate_installed_inventory, InstalledInventory};
#[cfg(feature = "lua")]
use getter_core::manifest::{ManifestError, PackageManifest};
#[cfg(feature = "lua")]
use getter_core::repository::PACKAGE_MANIFEST_FILE;
use getter_core::runtime::IssuedAction;
#[cfg(feature = "lua")]
use getter_core::runtime::{
    DownloadTransportSecurity, GetterRuntime, RuntimeError, RuntimeTaskStatus,
    SealedAndroidApkInstallPlan, SealedMagiskModuleInstallPlan, TaskPhase, TaskPhaseCategory,
    TaskPhaseReason,
};
#[cfg(feature = "lua")]
use getter_core::update::compare_versions;
use getter_core::PackageId;
#[cfg(feature = "lua")]
use getter_core::{
    InstalledTarget, Installer, InstallerArg, InstallerCommand, ResolvedPackage, SelectedUpdate,
    UpdateArtifact,
};
#[cfg(feature = "lua")]
use getter_storage::MainDb;
use getter_storage::{StorageError, StoredRepository, StoredTrackedPackage};
use serde::{Deserialize, Serialize};
#[cfg(feature = "lua")]
use sha2::{Digest, Sha256};
use std::path::Path;
#[cfg(feature = "lua")]
use std::path::PathBuf;
#[cfg(feature = "lua")]
use std::{fs, io::Write, rc::Rc};

#[derive(Debug, thiserror::Error)]
pub enum AppOperationError {
    #[error("app is not tracked: {0}")]
    Untracked(PackageId),
    #[error("app is disabled: {0}")]
    Disabled(PackageId),
    #[error("invalid installed inventory: {0}")]
    Inventory(String),
    #[error("app storage failed: {0}")]
    Storage(#[from] StorageError),
    #[error("app startup model failed: {0}")]
    Startup(#[from] startup::StartupError),
    #[error("app text-state failed: {0}")]
    TextState(#[from] getter_storage::text_state::TextStateError),
    #[cfg(feature = "lua")]
    #[error("app update check failed: {0}")]
    Runtime(#[from] crate::runtime::RuntimeOperationError),
    #[cfg(feature = "lua")]
    #[error("selected package has no download candidates")]
    NoCandidates,
    #[cfg(feature = "lua")]
    #[error("package Manifest is missing")]
    ManifestMissing,
    #[cfg(feature = "lua")]
    #[error("package Manifest is invalid: {0}")]
    ManifestInvalid(ManifestError),
    #[cfg(feature = "lua")]
    #[error("artifact '{artifact}' filename '{file_name}' has no matching SHA-256 Manifest entry")]
    ManifestArtifactMissing { artifact: String, file_name: String },
    #[cfg(feature = "lua")]
    #[error("artifact '{artifact}' filename '{file_name}' has multiple SHA-256 Manifest entries and no digest hint")]
    ManifestArtifactAmbiguous { artifact: String, file_name: String },
    #[cfg(feature = "lua")]
    #[error("artifact '{artifact}' carries an invalid SHA-256 digest")]
    ArtifactSha256Invalid { artifact: String },
    #[cfg(feature = "lua")]
    #[error("artifact filenames '{first}' and '{second}' resolve to the same staging path")]
    ArtifactPathCollision { first: String, second: String },
    #[cfg(feature = "lua")]
    #[error("artifact '{artifact}' SHA-256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch {
        artifact: String,
        expected: String,
        actual: String,
    },
    #[cfg(feature = "lua")]
    #[error("artifact staging I/O failed: {0}")]
    ArtifactIo(#[from] std::io::Error),
    #[cfg(feature = "lua")]
    #[error("artifact download failed: {0}")]
    ArtifactTransport(#[from] crate::download::RuntimeDownloadTransportError),
    #[cfg(feature = "lua")]
    #[error("selected candidate has no installer command")]
    InstallerMissing,
    #[cfg(feature = "lua")]
    #[error("installer declaration schema is invalid: {0}")]
    InstallerSchema(String),
    #[cfg(feature = "lua")]
    #[error("installer artifact reference '{0}' is unknown")]
    InstallerArtifactUnknown(String),
    #[cfg(feature = "lua")]
    #[error("installer artifact name '{0}' is duplicated")]
    InstallerArtifactDuplicate(String),
    #[cfg(feature = "lua")]
    #[error("installer target is unsupported")]
    InstallerTargetUnsupported,
    #[cfg(feature = "lua")]
    #[error("installer artifact '{0}' is unsupported")]
    InstallerArtifactUnsupported(String),
    #[cfg(feature = "lua")]
    #[error("runtime task '{task_id}' has no sealed Android APK install plan")]
    TaskInstallPlanMissing { task_id: String },
    #[cfg(feature = "lua")]
    #[error("runtime task '{task_id}' has no expected checksum and was not verified as HTTPS; explicit user confirmation is required")]
    TaskInstallUnverifiedNonHttpsConfirmationRequired { task_id: String },
    #[cfg(feature = "lua")]
    #[error("runtime task '{task_id}' has no staged install artifact")]
    TaskInstallArtifactMissing { task_id: String },
    #[cfg(feature = "lua")]
    #[error(
        "runtime task '{task_id}' staged artifact does not match its sealed install plan: {detail}"
    )]
    TaskInstallArtifactMismatch { task_id: String, detail: String },
    #[cfg(feature = "lua")]
    #[error("installer executable '{0}' was not found")]
    InstallerCommandNotFound(String),
    #[cfg(feature = "lua")]
    #[error("installer command could not be spawned: {0}")]
    InstallerCommandSpawnFailed(std::io::Error),
    #[cfg(feature = "lua")]
    #[error("installer command failed with exit code {0}")]
    InstallerCommandFailed(i32),
    #[cfg(feature = "lua")]
    #[error("installation at '{path}' is managed by {manager}; upgrade it via {manager} instead")]
    ManagedByPackageManager { manager: String, path: String },
    #[cfg(feature = "lua")]
    #[error("portable archive installation failed: {0}")]
    PortableInstall(String),
    #[cfg(feature = "lua")]
    #[error("permission required: {}", missing.join(", "))]
    PermissionRequired { missing: Vec<String> },
    #[cfg(feature = "lua")]
    #[error("package hook failed: {0}")]
    Hook(crate::hooks::HookError),
    #[cfg(feature = "lua")]
    #[error("package user patch failed: {0}")]
    Patch(#[from] crate::patches::UserPatchError),
}

impl AppOperationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Untracked(_) => "app.untracked",
            Self::Disabled(_) => "app.disabled",
            Self::Inventory(_) => "inventory.invalid",
            Self::Storage(_) => "storage.error",
            Self::Startup(error) => match error {
                startup::StartupError::Io(_) => "startup.io_error",
                startup::StartupError::Storage(_) => "storage.error",
                startup::StartupError::Inventory(_) => "inventory.invalid",
                startup::StartupError::Migration(_) => "storage.migration_failed",
                startup::StartupError::Config(_) => "config.error",
            },
            Self::TextState(_) => "storage.error",
            #[cfg(feature = "lua")]
            Self::Runtime(error) => error.code(),
            #[cfg(feature = "lua")]
            Self::NoCandidates => "app.no_candidates",
            #[cfg(feature = "lua")]
            Self::ManifestMissing => "artifact.manifest_missing",
            #[cfg(feature = "lua")]
            Self::ManifestInvalid(source) => match source {
                ManifestError::Malformed { .. } => "artifact.manifest_malformed",
                ManifestError::Duplicate { .. } => "artifact.manifest_duplicate",
            },
            #[cfg(feature = "lua")]
            Self::ManifestArtifactMissing { .. } => "artifact.manifest_missing",
            #[cfg(feature = "lua")]
            Self::ManifestArtifactAmbiguous { .. } => "artifact.manifest_ambiguous",
            #[cfg(feature = "lua")]
            Self::ArtifactSha256Invalid { .. } => "artifact.sha256_invalid",
            #[cfg(feature = "lua")]
            Self::ArtifactPathCollision { .. } => "artifact.path_collision",
            #[cfg(feature = "lua")]
            Self::Sha256Mismatch { .. } => "artifact.sha256_mismatch",
            #[cfg(feature = "lua")]
            Self::ArtifactIo(_) => "artifact.io_error",
            #[cfg(feature = "lua")]
            Self::ArtifactTransport(_) => "artifact.transport_error",
            #[cfg(feature = "lua")]
            Self::InstallerMissing => "installer.missing",
            #[cfg(feature = "lua")]
            Self::InstallerSchema(_) => "installer.schema_invalid",
            #[cfg(feature = "lua")]
            Self::InstallerArtifactUnknown(_) => "installer.artifact_unknown",
            #[cfg(feature = "lua")]
            Self::InstallerArtifactDuplicate(_) => "installer.artifact_duplicate",
            #[cfg(feature = "lua")]
            Self::InstallerTargetUnsupported => "installer.target_unsupported",
            #[cfg(feature = "lua")]
            Self::InstallerArtifactUnsupported(_) => "installer.artifact_unsupported",
            #[cfg(feature = "lua")]
            Self::TaskInstallPlanMissing { .. } => "installer.task_plan_missing",
            #[cfg(feature = "lua")]
            Self::TaskInstallUnverifiedNonHttpsConfirmationRequired { .. } => {
                "installer.unverified_non_https_confirmation_required"
            }
            #[cfg(feature = "lua")]
            Self::TaskInstallArtifactMissing { .. } => "installer.task_artifact_missing",
            #[cfg(feature = "lua")]
            Self::TaskInstallArtifactMismatch { .. } => "installer.task_artifact_mismatch",
            #[cfg(feature = "lua")]
            Self::InstallerCommandNotFound(_) => "installer.command_not_found",
            #[cfg(feature = "lua")]
            Self::InstallerCommandSpawnFailed(_) => "installer.command_spawn_failed",
            #[cfg(feature = "lua")]
            Self::InstallerCommandFailed(_) => "installer.command_failed",
            #[cfg(feature = "lua")]
            Self::ManagedByPackageManager { .. } => "installer.managed_by_package_manager",
            #[cfg(feature = "lua")]
            Self::PortableInstall(_) => "installer.portable_failed",
            #[cfg(feature = "lua")]
            Self::PermissionRequired { .. } => crate::permissions::PERMISSION_REQUIRED_CODE,
            #[cfg(feature = "lua")]
            Self::Hook(error) => error.code(),
            #[cfg(feature = "lua")]
            Self::Patch(_) => "hook.patch_error",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::Untracked(_) => "Getter app is not tracked",
            Self::Disabled(_) => "Getter app is disabled",
            Self::Inventory(_) => "Installed inventory is invalid",
            Self::Storage(_) => "Getter storage operation failed",
            Self::Startup(_) => "Getter startup operation failed",
            Self::TextState(_) => "Getter text-state operation failed",
            #[cfg(feature = "lua")]
            Self::Runtime(error) => error.message(),
            #[cfg(feature = "lua")]
            Self::NoCandidates => "Getter app has no download candidate",
            #[cfg(feature = "lua")]
            Self::ManifestMissing => "Getter package Manifest is missing",
            #[cfg(feature = "lua")]
            Self::ManifestInvalid(_) => "Getter package Manifest is invalid",
            #[cfg(feature = "lua")]
            Self::ManifestArtifactMissing { .. } => "Getter artifact is missing from Manifest",
            #[cfg(feature = "lua")]
            Self::ManifestArtifactAmbiguous { .. } => "Getter artifact Manifest entry is ambiguous",
            #[cfg(feature = "lua")]
            Self::ArtifactSha256Invalid { .. } => "Getter artifact SHA-256 is invalid",
            #[cfg(feature = "lua")]
            Self::ArtifactPathCollision { .. } => "Getter artifact staging paths collide",
            #[cfg(feature = "lua")]
            Self::Sha256Mismatch { .. } => "Getter artifact SHA-256 did not match",
            #[cfg(feature = "lua")]
            Self::ArtifactIo(_) => "Getter artifact staging failed",
            #[cfg(feature = "lua")]
            Self::ArtifactTransport(_) => "Getter artifact download failed",
            #[cfg(feature = "lua")]
            Self::InstallerMissing => "Getter package installer is missing",
            #[cfg(feature = "lua")]
            Self::InstallerSchema(_) => "Getter package installer schema is invalid",
            #[cfg(feature = "lua")]
            Self::InstallerArtifactUnknown(_) => "Getter installer references an unknown artifact",
            #[cfg(feature = "lua")]
            Self::InstallerArtifactDuplicate(_) => "Getter installer artifact name is duplicated",
            #[cfg(feature = "lua")]
            Self::InstallerTargetUnsupported => "Getter installer target is unsupported",
            #[cfg(feature = "lua")]
            Self::InstallerArtifactUnsupported(_) => "Getter installer artifact is unsupported",
            #[cfg(feature = "lua")]
            Self::TaskInstallPlanMissing { .. } => {
                "Getter runtime task has no sealed Android install plan"
            }
            #[cfg(feature = "lua")]
            Self::TaskInstallUnverifiedNonHttpsConfirmationRequired { .. } => {
                "Downloaded APK has no expected checksum and was not verified over HTTPS; user confirmation is required"
            }
            #[cfg(feature = "lua")]
            Self::TaskInstallArtifactMissing { .. } => {
                "Getter runtime task has no staged install artifact"
            }
            #[cfg(feature = "lua")]
            Self::TaskInstallArtifactMismatch { .. } => {
                "Getter runtime task artifact does not match its sealed install plan"
            }
            #[cfg(feature = "lua")]
            Self::InstallerCommandNotFound(_) => "Getter installer command was not found",
            #[cfg(feature = "lua")]
            Self::InstallerCommandSpawnFailed(_) => "Getter installer command could not be started",
            #[cfg(feature = "lua")]
            Self::InstallerCommandFailed(_) => "Getter installer command failed",
            #[cfg(feature = "lua")]
            Self::ManagedByPackageManager { .. } => {
                "Installation is managed by an external package manager"
            }
            #[cfg(feature = "lua")]
            Self::PortableInstall(_) => "Getter portable archive installation failed",
            #[cfg(feature = "lua")]
            Self::PermissionRequired { .. } => "permission required",
            #[cfg(feature = "lua")]
            Self::Hook(_) => "Getter package hook failed",
            #[cfg(feature = "lua")]
            Self::Patch(_) => "Getter package user patch failed",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::Untracked(id) | Self::Disabled(id) => id.to_string(),
            Self::Inventory(detail) => detail.clone(),
            Self::Storage(error) => error.to_string(),
            Self::Startup(error) => error.to_string(),
            Self::TextState(error) => error.to_string(),
            #[cfg(feature = "lua")]
            Self::Runtime(error) => error.to_string(),
            #[cfg(feature = "lua")]
            Self::NoCandidates => self.to_string(),
            #[cfg(feature = "lua")]
            Self::ManifestMissing
            | Self::ManifestInvalid(_)
            | Self::ManifestArtifactMissing { .. }
            | Self::ManifestArtifactAmbiguous { .. }
            | Self::ArtifactSha256Invalid { .. }
            | Self::ArtifactPathCollision { .. }
            | Self::Sha256Mismatch { .. }
            | Self::ArtifactIo(_)
            | Self::ArtifactTransport(_)
            | Self::InstallerMissing
            | Self::InstallerSchema(_)
            | Self::InstallerArtifactUnknown(_)
            | Self::InstallerArtifactDuplicate(_)
            | Self::InstallerTargetUnsupported
            | Self::InstallerArtifactUnsupported(_)
            | Self::TaskInstallPlanMissing { .. }
            | Self::TaskInstallUnverifiedNonHttpsConfirmationRequired { .. }
            | Self::TaskInstallArtifactMissing { .. }
            | Self::TaskInstallArtifactMismatch { .. }
            | Self::InstallerCommandNotFound(_)
            | Self::InstallerCommandSpawnFailed(_)
            | Self::InstallerCommandFailed(_)
            | Self::ManagedByPackageManager { .. }
            | Self::PortableInstall(_) => self.to_string(),
            #[cfg(feature = "lua")]
            Self::PermissionRequired { .. } => self.to_string(),
            #[cfg(feature = "lua")]
            Self::Hook(_) | Self::Patch(_) => self.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppCheckResult {
    pub app: StartupAppSummary,
    /// Getter-issued action valid only in the runtime that performed this check.
    pub action: Option<IssuedAction>,
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDownloadResult {
    pub package_id: PackageId,
    pub repository_id: String,
    pub version: String,
    pub artifacts: Vec<StagedArtifact>,
}

#[cfg(feature = "lua")]
pub const PLATFORM_INSTALL_HANDOFF_FORMAT: &str = "getter-platform-install-handoff";
#[cfg(feature = "lua")]
pub const PLATFORM_INSTALL_HANDOFF_VERSION: u32 = 1;

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInstallHandoff {
    pub format: String,
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub package_id: PackageId,
    pub repository_id: String,
    pub package_version: String,
    pub request: PlatformInstallRequest,
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlatformInstallRequest {
    AndroidApk {
        target: AndroidInstallTarget,
        artifact: StagedArtifact,
    },
    /// Install a staged Magisk/KernelSU/APatch module zip through the host
    /// root module installer.
    MagiskModule {
        target: MagiskModuleInstallTarget,
        artifact: StagedArtifact,
    },
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagiskModuleInstallTarget {
    pub kind: String,
    pub module_id: String,
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidInstallTarget {
    pub kind: String,
    pub package_name: String,
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedInstallerCommand {
    pub executable: PathBuf,
    pub args: Vec<String>,
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[cfg(feature = "lua")]
pub trait CommandResolver {
    fn resolve(&self, executable: &str) -> Option<PathBuf>;
}
#[cfg(feature = "lua")]
pub trait CommandRunner {
    fn run(&self, command: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput>;
}

#[cfg(feature = "lua")]
pub trait CommandObserver {
    fn before_execute(&self, command: &ResolvedInstallerCommand) -> std::io::Result<()>;
}

#[cfg(feature = "lua")]
pub struct NoopCommandObserver;
#[cfg(feature = "lua")]
impl CommandObserver for NoopCommandObserver {
    fn before_execute(&self, _: &ResolvedInstallerCommand) -> std::io::Result<()> {
        Ok(())
    }
}

/// Callback invoked after device installation succeeds (and regardless of
/// `post_pkg_postinst` outcome) to refresh the installed package manifest (H7).
#[cfg(feature = "lua")]
pub trait InstalledManifestRefresher {
    fn refresh(
        &self,
        package_id: &PackageId,
        repository_id: &str,
        version: &str,
    ) -> Result<(), String>;

    /// Extended refresh carrying staged artifacts (filenames and SHA-256
    /// checksums) when known. Defaults to delegating to [`Self::refresh`] so
    /// existing implementors remain source-compatible.
    fn refresh_with_artifacts(
        &self,
        package_id: &PackageId,
        repository_id: &str,
        version: &str,
        artifacts: &[StagedArtifact],
    ) -> Result<(), String> {
        let _ = artifacts;
        self.refresh(package_id, repository_id, version)
    }
}

#[cfg(feature = "lua")]
pub struct NoopInstalledManifestRefresher;
#[cfg(feature = "lua")]
impl InstalledManifestRefresher for NoopInstalledManifestRefresher {
    fn refresh(&self, _: &PackageId, _: &str, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Default Portage-style plain-text VDB refresher writing
/// `{data-dir}/var/db/pkg/<package-id>/CURRENT` atomically under `ConfigLock`.
#[cfg(feature = "lua")]
#[derive(Debug, Clone)]
pub struct FileInstalledManifestRefresher {
    data_dir: PathBuf,
}

#[cfg(feature = "lua")]
impl FileInstalledManifestRefresher {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

#[cfg(feature = "lua")]
impl InstalledManifestRefresher for FileInstalledManifestRefresher {
    fn refresh(
        &self,
        package_id: &PackageId,
        repository_id: &str,
        version: &str,
    ) -> Result<(), String> {
        let repo = (!repository_id.is_empty()).then(|| repository_id.to_owned());
        let record = getter_storage::text_state::VdbRecord::with_now(
            package_id.to_string(),
            repo,
            version,
            Vec::new(),
        );
        getter_storage::text_state::upsert_vdb_entry(&self.data_dir, &record)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    fn refresh_with_artifacts(
        &self,
        package_id: &PackageId,
        repository_id: &str,
        version: &str,
        artifacts: &[StagedArtifact],
    ) -> Result<(), String> {
        let repo = (!repository_id.is_empty()).then(|| repository_id.to_owned());
        let mut vdb_artifacts = Vec::with_capacity(artifacts.len());
        for artifact in artifacts {
            let Some(file_name) = artifact.path.file_name().and_then(|name| name.to_str()) else {
                return Err(format!(
                    "staged artifact path has no valid UTF-8 file name: {}",
                    artifact.path.display()
                ));
            };
            let sha256 = (!artifact.sha256.is_empty()).then(|| artifact.sha256.clone());
            vdb_artifacts.push(getter_storage::text_state::VdbArtifact::new(
                file_name, sha256,
            ));
        }
        let record = getter_storage::text_state::VdbRecord::with_now(
            package_id.to_string(),
            repo,
            version,
            vdb_artifacts,
        );
        getter_storage::text_state::upsert_vdb_entry(&self.data_dir, &record)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

#[cfg(feature = "lua")]
pub struct PathCommandResolver;
#[cfg(feature = "lua")]
impl CommandResolver for PathCommandResolver {
    fn resolve(&self, executable: &str) -> Option<PathBuf> {
        which::which(executable).ok()
    }
}

#[cfg(feature = "lua")]
pub struct ProcessCommandRunner;
#[cfg(feature = "lua")]
impl CommandRunner for ProcessCommandRunner {
    fn run(&self, command: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput> {
        let mut child = std::process::Command::new(&command.executable)
            .args(&command.args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().ok_or_else(|| {
            std::io::Error::other("installer runner failed to capture child stdout")
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            std::io::Error::other("installer runner failed to capture child stderr")
        })?;

        let stdout_reader = std::thread::spawn(move || drain_bounded(stdout));
        let stderr_reader = std::thread::spawn(move || drain_bounded(stderr));
        let status = child.wait();
        let stdout = join_output_reader(stdout_reader, "stdout")?;
        let stderr = join_output_reader(stderr_reader, "stderr")?;
        let status = status?;

        Ok(RunnerOutput {
            status: status.code().unwrap_or(-1),
            stdout,
            stderr,
        })
    }
}

#[cfg(feature = "lua")]
fn drain_bounded(mut stream: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    const LIMIT: usize = 64 * 1024;
    let mut captured = Vec::with_capacity(LIMIT);
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Ok(captured);
        }
        let remaining = LIMIT.saturating_sub(captured.len());
        captured.extend_from_slice(&buffer[..read.min(remaining)]);
    }
}

#[cfg(feature = "lua")]
fn join_output_reader(
    reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    stream: &str,
) -> std::io::Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| std::io::Error::other(format!("installer runner {stream} reader panicked")))?
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInstallResult {
    pub package_id: PackageId,
    pub repository_id: String,
    pub version: String,
    pub artifacts: Vec<StagedArtifact>,
    pub command: ResolvedInstallerCommand,
    pub status: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_logs: Vec<crate::hooks::HookLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_install_hook_error: Option<crate::hooks::PostInstallHookError>,
    #[serde(default)]
    pub installed_manifest_refreshed: bool,
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedArtifact {
    pub name: String,
    pub path: PathBuf,
    pub sha256: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_security: Option<DownloadTransportSecurity>,
}

#[cfg(feature = "lua")]
struct PreparedArtifact {
    artifact: UpdateArtifact,
    digest: String,
    final_path: PathBuf,
    temporary_path: PathBuf,
}

fn tracked_package(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<(StoredTrackedPackage, crate::legacy_room::UnresolvedBindings), AppOperationError> {
    let (packages, unresolved) =
        crate::text_state_store::list_tracked_packages_with_bindings(data_dir)?;
    let tracked = packages
        .into_iter()
        .find(|pkg| &pkg.package_id == package_id)
        .ok_or_else(|| AppOperationError::Untracked(package_id.clone()))?;
    if !tracked.enabled {
        return Err(AppOperationError::Disabled(package_id.clone()));
    }
    Ok((tracked, unresolved))
}

#[cfg(feature = "lua")]
pub(crate) fn actionable_package(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<StoredTrackedPackage, AppOperationError> {
    let (tracked, unresolved) = tracked_package(data_dir, package_id)?;
    if let Some(repo) = &tracked.repository_id {
        if unresolved.contains(package_id, repo) {
            return Err(crate::runtime::RuntimeOperationError::PackageEval(
                format!("No verified source for '{package_id}'; rebind the world entry before checking or installing"),
            ).into());
        }
    }
    Ok(tracked)
}

pub fn inspect_app(
    data_dir: &Path,
    inventory: InstalledInventory,
    package_id: &PackageId,
) -> Result<StartupAppSummary, AppOperationError> {
    validate_installed_inventory(&inventory)
        .map_err(|error| AppOperationError::Inventory(error.to_string()))?;
    startup::bootstrap_data_dir(data_dir)?;
    let (tracked, unresolved) = tracked_package(data_dir, package_id)?;
    let repositories: Vec<StoredRepository> = crate::text_state_store::list_repositories(data_dir)?
        .into_iter()
        .map(Into::into)
        .collect();
    Ok(startup::app_summary(
        data_dir,
        &repositories,
        &inventory,
        tracked,
        &unresolved,
    ))
}

#[cfg(feature = "lua")]
pub fn download_app(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<AppDownloadResult, AppOperationError> {
    download_app_with_transports(
        data_dir,
        package_id,
        Some(Rc::new(
            crate::github_releases::UreqGithubReleaseTransport::with_data_dir(data_dir),
        )),
        Rc::new(crate::download::UreqRuntimeDownloadTransport::with_data_dir(data_dir)),
    )
}

#[cfg(feature = "lua")]
pub fn download_app_with_transports(
    data_dir: &Path,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    download_transport: Rc<dyn crate::download::RuntimeDownloadTransport>,
) -> Result<AppDownloadResult, AppOperationError> {
    prepare_app_with_transports(
        data_dir,
        package_id,
        github_release_transport,
        download_transport,
    )
    .map(|(result, _, _)| result)
}

#[cfg(feature = "lua")]
struct PreparedAppContext {
    download: AppDownloadResult,
    candidate: getter_core::UpdateCandidate,
    installed_targets: Vec<InstalledTarget>,
    loaded_hooks: Option<crate::hooks_lua::LoadedHooks>,
    hook_meta: crate::hooks::PhaseHookMetadata,
    hook_logs: Vec<crate::hooks::HookLogEntry>,
    portage_logdir: PathBuf,
    #[allow(dead_code)]
    download_concurrency: usize,
    pre_detected_route: Option<crate::desktop_install::DetectedUpgradeRoute>,
}

#[cfg(feature = "lua")]
fn map_hook_error(error: crate::hooks::HookError) -> AppOperationError {
    match error {
        crate::hooks::HookError::PermissionRequired { missing, .. } => {
            AppOperationError::PermissionRequired { missing }
        }
        other => AppOperationError::Hook(other),
    }
}

#[cfg(feature = "lua")]
fn resolve_portage_tmpdir(
    data_dir: &Path,
    package_id: &PackageId,
    repo: Option<&getter_core::RepositoryId>,
) -> PathBuf {
    crate::config_lua::load_effective_config_for_package(data_dir, package_id, None, repo)
        .map(|cfg| cfg.runtime_directories().portage_tmpdir)
        .unwrap_or_else(|_| crate::config::ConfigLayout::new(data_dir).default_tmpdir)
}

#[cfg(feature = "lua")]
fn flush_package_hook_logs(
    portage_logdir: &Path,
    package_id: &PackageId,
    logs: &[crate::hooks::HookLogEntry],
    error_line: Option<&str>,
) {
    let name = package_id.to_string();
    crate::hooks::append_hook_logs_to_logdir(portage_logdir, "hooks", &name, logs, error_line);
}

#[cfg(feature = "lua")]
fn run_nofetch_hooks_if_any(
    hooks: Option<&crate::hooks_lua::LoadedHooks>,
    data_dir: &Path,
    portage_logdir: &Path,
    meta: &crate::hooks::PhaseHookMetadata,
    logs: &mut Vec<crate::hooks::HookLogEntry>,
) -> Result<(), AppOperationError> {
    let Some(hooks) = hooks else {
        return Ok(());
    };
    let opts = crate::hooks_lua::PhaseRunOptions::new(data_dir, meta);
    if let Err(err) =
        hooks.run_package_phase_with_logs(crate::hooks::HookPhase::PkgNofetch, &opts, logs, |_| {
            Ok(())
        })
    {
        flush_package_hook_logs(
            portage_logdir,
            &meta.package_id,
            logs,
            Some(&err.to_string()),
        );
        return Err(map_hook_error(err));
    }
    Ok(())
}

#[cfg(feature = "lua")]
fn prepare_app_with_transports(
    data_dir: &Path,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    download_transport: Rc<dyn crate::download::RuntimeDownloadTransport>,
) -> Result<
    (
        AppDownloadResult,
        getter_core::UpdateCandidate,
        Vec<InstalledTarget>,
    ),
    AppOperationError,
> {
    let ctx = prepare_app_with_transports_and_hooks(
        data_dir,
        package_id,
        github_release_transport,
        download_transport,
        false,
    )?;
    Ok((ctx.download, ctx.candidate, ctx.installed_targets))
}

#[cfg(feature = "lua")]
fn prepare_app_with_transports_and_hooks(
    data_dir: &Path,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    download_transport: Rc<dyn crate::download::RuntimeDownloadTransport>,
    allow_route_skip_download: bool,
) -> Result<PreparedAppContext, AppOperationError> {
    startup::bootstrap_data_dir(data_dir)?;
    let db = MainDb::open(data_dir.join("main.db"))?;
    let tracked = actionable_package(data_dir, package_id)?;
    let initial_logdir = crate::hooks::resolve_package_portage_logdir(
        data_dir,
        package_id,
        tracked.repository_id.as_ref(),
    );
    let mut hook_logs = Vec::new();
    let mut hook_meta = crate::hooks::PhaseHookMetadata::new(package_id.clone())
        .with_repo(tracked.repository_id.as_ref().map(ToString::to_string));
    let mut loaded_hooks = if crate::hooks::has_any_package_hook_files(data_dir, package_id, None)
        .map_err(map_hook_error)?
    {
        Some(
            crate::hooks_lua::load_package_hooks(data_dir, package_id, None)
                .map_err(map_hook_error)?,
        )
    } else {
        None
    };

    if let Some(ref hooks) = loaded_hooks {
        let opts = crate::hooks_lua::PhaseRunOptions::new(data_dir, &hook_meta);
        for phase in [
            crate::hooks::HookPhase::PkgPretend,
            crate::hooks::HookPhase::PkgSetup,
            crate::hooks::HookPhase::SrcUnpack,
        ] {
            if let Err(err) =
                hooks.run_package_phase_with_logs(phase, &opts, &mut hook_logs, |_| Ok(()))
            {
                flush_package_hook_logs(
                    &initial_logdir,
                    package_id,
                    &hook_logs,
                    Some(&err.to_string()),
                );
                return Err(map_hook_error(err));
            }
        }
    }

    let generic_patches = crate::patches::discover_user_patch_files(data_dir, package_id, None)?;
    let needs_initial_src_prepare = !generic_patches.is_empty()
        || loaded_hooks.as_ref().is_some_and(|h| {
            h.get_package_hook(
                crate::hooks::HookPhase::SrcPrepare,
                crate::hooks::HookTiming::Pre,
            )
            .is_some()
                || h.get_package_hook(
                    crate::hooks::HookPhase::SrcPrepare,
                    crate::hooks::HookTiming::Post,
                )
                .is_some()
        });

    let mut work_copy: Option<crate::patches::WorkCopy> = None;
    let mut package_location: Option<crate::runtime::RegisteredPackageLocation> = None;
    let evaluation = if needs_initial_src_prepare {
        let location = crate::runtime::find_registered_package_location(
            data_dir,
            package_id,
            tracked.repository_id.as_ref(),
        )?;
        let portage_tmpdir =
            resolve_portage_tmpdir(data_dir, package_id, tracked.repository_id.as_ref());
        let prep_hooks = match loaded_hooks.as_ref() {
            Some(h) => h,
            None => {
                // Only user patches exist; create an empty LoadedHooks registry to run eapply_user.
                loaded_hooks = Some(
                    crate::hooks_lua::load_package_hooks(data_dir, package_id, None)
                        .map_err(map_hook_error)?,
                );
                loaded_hooks.as_ref().expect("just initialized")
            }
        };
        let opts = crate::hooks_lua::PhaseRunOptions::new(data_dir, &hook_meta);
        let (wc, _report) = match prep_hooks.run_src_prepare_with_logs(
            &opts,
            &location.package_directory.path,
            &portage_tmpdir,
            &mut hook_logs,
        ) {
            Ok(out) => out,
            Err(err) => {
                flush_package_hook_logs(
                    &initial_logdir,
                    package_id,
                    &hook_logs,
                    Some(&err.to_string()),
                );
                return Err(map_hook_error(err));
            }
        };
        let eval = crate::runtime::evaluate_registered_package_at_dir(
            data_dir,
            &location,
            wc.path(),
            crate::provider_cache::ProviderCacheMode::ForceRefresh,
            github_release_transport.clone(),
        )?;
        work_copy = Some(wc);
        package_location = Some(location);
        eval
    } else {
        crate::runtime::evaluate_registered_package(
            data_dir,
            &db,
            &crate::runtime::RegisteredPackageUpdateActionRequest {
                package_id: package_id.clone(),
                repository_id: tracked.repository_id.clone(),
                installed_version: None,
                pin_version: None,
                preferred_abis: Vec::new(),
                version: None,
                artifact_name: None,
            },
            crate::provider_cache::ProviderCacheMode::ForceRefresh,
            github_release_transport.clone(),
        )?
    };

    let candidate = match evaluation
        .package
        .updates
        .iter()
        .max_by(|left, right| compare_versions(&left.version, &right.version))
        .cloned()
    {
        Some(candidate) => candidate,
        None => {
            run_nofetch_hooks_if_any(
                loaded_hooks.as_ref(),
                data_dir,
                &initial_logdir,
                &hook_meta,
                &mut hook_logs,
            )?;
            flush_package_hook_logs(
                &initial_logdir,
                package_id,
                &hook_logs,
                Some("no update candidates"),
            );
            return Err(AppOperationError::NoCandidates);
        }
    };

    hook_meta = hook_meta
        .with_version(Some(candidate.version.clone()))
        .with_repo(Some(evaluation.package.repository.to_string()))
        .with_candidate(serde_json::to_value(&candidate).ok());

    if crate::hooks::has_version_specific_hook_file(data_dir, package_id, &candidate.version)
        .map_err(map_hook_error)?
    {
        loaded_hooks = Some(
            crate::hooks_lua::load_package_hooks(data_dir, package_id, Some(&candidate.version))
                .map_err(map_hook_error)?,
        );
    }

    let version_patches =
        crate::patches::discover_user_patch_files(data_dir, package_id, Some(&candidate.version))?;
    let has_version_specific_patch = version_patches
        .iter()
        .any(|p| p.source == crate::patches::UserPatchSource::VersionSpecific);
    let mut effective_package_dir = evaluation.package_path.clone();
    if has_version_specific_patch {
        let location = match package_location.take() {
            Some(loc) => loc,
            None => crate::runtime::find_registered_package_location(
                data_dir,
                package_id,
                tracked.repository_id.as_ref(),
            )?,
        };
        let portage_tmpdir =
            resolve_portage_tmpdir(data_dir, package_id, tracked.repository_id.as_ref());
        // Drop any earlier WorkCopy before creating the version-specific one.
        drop(work_copy);
        let prep_hooks = match loaded_hooks.as_ref() {
            Some(h) => h,
            None => {
                loaded_hooks = Some(
                    crate::hooks_lua::load_package_hooks(
                        data_dir,
                        package_id,
                        Some(&candidate.version),
                    )
                    .map_err(map_hook_error)?,
                );
                loaded_hooks.as_ref().expect("just initialized")
            }
        };
        let opts = crate::hooks_lua::PhaseRunOptions::new(data_dir, &hook_meta);
        let (wc, _report) = match prep_hooks.run_src_prepare_with_logs(
            &opts,
            &location.package_directory.path,
            &portage_tmpdir,
            &mut hook_logs,
        ) {
            Ok(out) => out,
            Err(err) => {
                flush_package_hook_logs(
                    &initial_logdir,
                    package_id,
                    &hook_logs,
                    Some(&err.to_string()),
                );
                return Err(map_hook_error(err));
            }
        };
        effective_package_dir = wc.path().to_path_buf();
        work_copy = Some(wc);
    }

    let (skip_artifact_download, pre_detected_route) = if allow_route_skip_download {
        match candidate
            .install
            .as_ref()
            .and_then(|decl| decl.parse().ok())
        {
            Some(Installer::NodePackage(_)) | Some(Installer::PythonPackage(_)) => (true, None),
            Some(Installer::PortableArchive(ref portable)) => {
                let route = crate::desktop_install::detect_upgrade_route(
                    data_dir, package_id, portable, None,
                );
                let skip = match &route {
                    crate::desktop_install::DetectedUpgradeRoute::ExternalPackageManager {
                        ..
                    }
                    | crate::desktop_install::DetectedUpgradeRoute::NodePackageManager { .. }
                    | crate::desktop_install::DetectedUpgradeRoute::PythonPackageManager {
                        ..
                    } => true,
                    crate::desktop_install::DetectedUpgradeRoute::PortableArchive => {
                        candidate.artifacts.is_empty()
                            && portable_has_node_or_python_package(portable)
                    }
                };
                (skip, Some(route))
            }
            _ => (false, None),
        }
    } else {
        (false, None)
    };

    let effective_cfg = crate::config::load_runtime_effective_config_for_package(
        data_dir,
        package_id,
        Some(&candidate.version),
        Some(&evaluation.package.repository),
    )
    .map_err(|err| AppOperationError::ArtifactIo(std::io::Error::other(err.to_string())))?;
    let portage_logdir = if effective_cfg.portage_logdir.is_absolute() {
        effective_cfg.portage_logdir.clone()
    } else {
        data_dir.join(&effective_cfg.portage_logdir)
    };
    let download_concurrency = effective_cfg.makeopts.effective_jobs();
    let distdir = canonical_distdir_path(data_dir, &effective_cfg.distdir)?;
    hook_meta = hook_meta.with_image_dir(Some(distdir.clone()));

    let installed_targets = evaluation.package.installed.clone();
    let artifacts = if skip_artifact_download {
        drop(work_copy);
        Vec::new()
    } else {
        let manifest_path = effective_package_dir.join(PACKAGE_MANIFEST_FILE);
        let manifest_content = fs::read_to_string(&manifest_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                AppOperationError::ManifestMissing
            } else {
                AppOperationError::ArtifactIo(error)
            }
        })?;
        // Work copy has served evaluation and Manifest reading; drop cleanly via RAII now.
        drop(work_copy);

        let manifest = PackageManifest::parse(&manifest_content)
            .map_err(AppOperationError::ManifestInvalid)?;

        let prepared = candidate
            .artifacts
            .iter()
            .map(|artifact| prepare_artifact(&distdir, &manifest, artifact))
            .collect::<Result<Vec<_>, _>>()?;
        let mut staging_paths = std::collections::HashMap::new();
        for artifact in &prepared {
            let file_name = artifact
                .artifact
                .file_name
                .clone()
                .unwrap_or_else(|| artifact.artifact.name.clone());
            for path in [&artifact.final_path, &artifact.temporary_path] {
                if let Some(first) = staging_paths.insert(path.clone(), file_name.clone()) {
                    return Err(AppOperationError::ArtifactPathCollision {
                        first,
                        second: file_name,
                    });
                }
            }
        }
        if prepared
            .iter()
            .any(|artifact| !artifact.final_path.exists())
        {
            fs::create_dir_all(&distdir)?;
        }

        let stage_all = || -> Result<Vec<StagedArtifact>, AppOperationError> {
            prepared
                .into_iter()
                .map(|artifact| {
                    stage_artifact(
                        artifact,
                        download_transport.as_ref(),
                        &effective_cfg,
                        data_dir,
                    )
                })
                .collect()
        };

        if let Some(ref hooks) = loaded_hooks {
            let opts = crate::hooks_lua::PhaseRunOptions::new(data_dir, &hook_meta);
            let mut staged_err: Option<AppOperationError> = None;
            let mut staged_out: Option<Vec<StagedArtifact>> = None;
            let outcome = hooks.run_package_phase_with_logs(
                crate::hooks::HookPhase::SrcInstall,
                &opts,
                &mut hook_logs,
                |_| match stage_all() {
                    Ok(artifacts) => {
                        staged_out = Some(artifacts);
                        Ok(())
                    }
                    Err(err) => {
                        let sentinel = crate::hooks::HookError::Runtime {
                            path: PathBuf::new(),
                            phase: crate::hooks::HookPhase::SrcInstall,
                            timing: None,
                            line: None,
                            reason: err.to_string(),
                        };
                        staged_err = Some(err);
                        Err(sentinel)
                    }
                },
            );
            if let Some(err) = staged_err {
                if matches!(err, AppOperationError::ArtifactTransport(_)) {
                    run_nofetch_hooks_if_any(
                        loaded_hooks.as_ref(),
                        data_dir,
                        &portage_logdir,
                        &hook_meta,
                        &mut hook_logs,
                    )?;
                }
                flush_package_hook_logs(
                    &portage_logdir,
                    package_id,
                    &hook_logs,
                    Some(&err.to_string()),
                );
                return Err(err);
            }
            if let Err(err) = outcome {
                flush_package_hook_logs(
                    &portage_logdir,
                    package_id,
                    &hook_logs,
                    Some(&err.to_string()),
                );
                return Err(map_hook_error(err));
            }
            staged_out.expect("staged artifacts must be present")
        } else {
            stage_all()?
        }
    };

    flush_package_hook_logs(&portage_logdir, package_id, &hook_logs, None);
    Ok(PreparedAppContext {
        download: AppDownloadResult {
            package_id: package_id.clone(),
            repository_id: evaluation.package.repository.to_string(),
            version: candidate.version.clone(),
            artifacts,
        },
        candidate,
        installed_targets,
        loaded_hooks,
        hook_meta,
        hook_logs,
        portage_logdir,
        download_concurrency,
        pre_detected_route,
    })
}

#[cfg(feature = "lua")]
fn resolve_task_android_apk_sha256(
    package_path: &Path,
    artifact: &UpdateArtifact,
) -> Result<(Option<String>, &'static str), AppOperationError> {
    match fs::read_to_string(package_path.join(PACKAGE_MANIFEST_FILE)) {
        Ok(manifest_content) => {
            let manifest = PackageManifest::parse(&manifest_content)
                .map_err(AppOperationError::ManifestInvalid)?;
            match manifest_artifact_digest(&manifest, artifact) {
                Ok(digest) => return Ok((Some(digest), "manifest")),
                Err(err @ AppOperationError::ManifestArtifactMissing { .. }) => {
                    // Only fall through an existing Manifest when it is a
                    // getter-generated autogen Manifest (.autogen.jsonc present)
                    // or holds only SHA-512 provider-response provenance lines
                    // (zero SHA-256 artifact lines). Author-written Manifests
                    // with SHA-256 entries keep failing on missing digests.
                    let is_autogen = package_path
                        .join(getter_core::autogen::AUTOGEN_RECORD_FILE)
                        .is_file();
                    let provenance_only = !manifest.has_artifact_sha256_entries();
                    if !is_autogen && !provenance_only {
                        return Err(err);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(AppOperationError::ArtifactIo(error)),
    }
    if let Some(hint) = artifact.sha256.as_deref() {
        if hint.len() != 64 || !hint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AppOperationError::ArtifactSha256Invalid {
                artifact: artifact.name.clone(),
            });
        }
        return Ok((Some(hint.to_ascii_lowercase()), "provider_digest"));
    }
    Ok((None, "download_bound"))
}

#[cfg(feature = "lua")]
pub(crate) fn seal_android_apk_install_plan(
    package_path: &Path,
    package: &ResolvedPackage,
    selected: Option<&SelectedUpdate>,
) -> Result<Option<SealedAndroidApkInstallPlan>, AppOperationError> {
    let Some(selected) = selected else {
        return Ok(None);
    };
    let (package_name, declared_artifact, declared_file_name) =
        if let Some(declaration) = selected.candidate.install.clone() {
            let installer = declaration
                .parse()
                .map_err(|error| AppOperationError::InstallerSchema(error.to_string()))?;
            let Installer::AndroidApk(installer) = installer else {
                return Ok(None);
            };
            let [InstalledTarget::AndroidPackage { package_name }] = package.installed.as_slice()
            else {
                return Err(AppOperationError::InstallerTargetUnsupported);
            };
            if package_name.trim().is_empty() {
                return Err(AppOperationError::InstallerTargetUnsupported);
            }
            let declared_artifact = selected
                .candidate
                .artifacts
                .iter()
                .find(|artifact| artifact.name == installer.artifact.artifact)
                .ok_or_else(|| {
                    AppOperationError::InstallerArtifactUnknown(installer.artifact.artifact.clone())
                })?;
            if selected
                .artifact
                .as_ref()
                .map(|artifact| artifact.name.as_str())
                != Some(declared_artifact.name.as_str())
            {
                return Err(AppOperationError::InstallerArtifactUnsupported(
                    declared_artifact.name.clone(),
                ));
            }
            let declared_file_name = declared_artifact
                .file_name
                .as_deref()
                .unwrap_or(declared_artifact.name.as_str());
            (package_name, declared_artifact, declared_file_name)
        } else {
            // Official and autogen Android APK rules do not declare an explicit
            // `install` block. Seal a Getter-owned Android APK plan whenever
            // the package unambiguously targets one Android package and the
            // selected artifact is an `.apk`.
            let [InstalledTarget::AndroidPackage { package_name }] = package.installed.as_slice()
            else {
                return Ok(None);
            };
            if package_name.trim().is_empty() {
                return Ok(None);
            }
            let Some(declared_artifact) = selected.artifact.as_ref() else {
                return Ok(None);
            };
            let declared_file_name = declared_artifact
                .file_name
                .as_deref()
                .unwrap_or(declared_artifact.name.as_str());
            // A name without any extension may still be an APK by content; the
            // download step appends .apk when the content is a valid APK.
            (package_name, declared_artifact, declared_file_name)
        };

    let (artifact_sha256, integrity_source) =
        resolve_task_android_apk_sha256(package_path, declared_artifact)?;

    Ok(Some(SealedAndroidApkInstallPlan {
        repository_id: package.repository.to_string(),
        package_version: selected.candidate.version.clone(),
        package_name: package_name.clone(),
        artifact_name: declared_artifact.name.clone(),
        artifact_file_name: crate::download::safe_download_file_name(declared_file_name),
        artifact_sha256,
        integrity_source: Some(integrity_source.to_owned()),
    }))
}

#[cfg(feature = "lua")]
pub(crate) fn seal_magisk_module_install_plan(
    package_path: &Path,
    package: &ResolvedPackage,
    selected: Option<&SelectedUpdate>,
) -> Result<Option<SealedMagiskModuleInstallPlan>, AppOperationError> {
    let Some(selected) = selected else {
        return Ok(None);
    };
    let Some(declaration) = selected.candidate.install.clone() else {
        return Ok(None);
    };
    let installer = declaration
        .parse()
        .map_err(|error| AppOperationError::InstallerSchema(error.to_string()))?;
    let Installer::MagiskModule(installer) = installer else {
        return Ok(None);
    };
    let module_id = magisk_module_install_target(&package.installed)?;
    let declared_artifact =
        magisk_module_declared_artifact(selected, &installer.artifact.artifact)?;
    if selected
        .artifact
        .as_ref()
        .map(|artifact| artifact.name.as_str())
        != Some(declared_artifact.name.as_str())
    {
        return Err(AppOperationError::InstallerArtifactUnsupported(
            declared_artifact.name.clone(),
        ));
    }
    let declared_file_name = declared_artifact
        .file_name
        .as_deref()
        .unwrap_or(declared_artifact.name.as_str());
    let manifest_content =
        fs::read_to_string(package_path.join(PACKAGE_MANIFEST_FILE)).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                AppOperationError::ManifestMissing
            } else {
                AppOperationError::ArtifactIo(error)
            }
        })?;
    let manifest =
        PackageManifest::parse(&manifest_content).map_err(AppOperationError::ManifestInvalid)?;
    let artifact_sha256 = manifest_artifact_digest(&manifest, declared_artifact)?;

    Ok(Some(SealedMagiskModuleInstallPlan {
        repository_id: package.repository.to_string(),
        package_version: selected.candidate.version.clone(),
        module_id,
        artifact_name: declared_artifact.name.clone(),
        artifact_file_name: crate::download::safe_download_file_name(declared_file_name),
        artifact_sha256,
    }))
}

#[cfg(feature = "lua")]
fn magisk_module_install_target(
    installed: &[InstalledTarget],
) -> Result<String, AppOperationError> {
    let [InstalledTarget::MagiskModule { module_id }] = installed else {
        return Err(AppOperationError::InstallerTargetUnsupported);
    };
    if module_id.trim().is_empty() {
        return Err(AppOperationError::InstallerTargetUnsupported);
    }
    Ok(module_id.clone())
}

/// Resolves the declared module zip. Module zips must be .zip files.
#[cfg(feature = "lua")]
fn magisk_module_declared_artifact<'a>(
    selected: &'a SelectedUpdate,
    artifact_name: &str,
) -> Result<&'a getter_core::UpdateArtifact, AppOperationError> {
    let declared_artifact = selected
        .candidate
        .artifacts
        .iter()
        .find(|artifact| artifact.name == artifact_name)
        .ok_or_else(|| AppOperationError::InstallerArtifactUnknown(artifact_name.to_owned()))?;
    let declared_file_name = declared_artifact
        .file_name
        .as_deref()
        .unwrap_or(declared_artifact.name.as_str());
    // A module may be saved under another extension; content decides later.
    let _ = declared_file_name;
    Ok(declared_artifact)
}

#[cfg(feature = "lua")]
fn magisk_module_handoff_request(
    module_id: String,
    artifact: StagedArtifact,
) -> PlatformInstallRequest {
    PlatformInstallRequest::MagiskModule {
        target: MagiskModuleInstallTarget {
            kind: "magisk_module".into(),
            module_id,
        },
        artifact,
    }
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskInstallPrepareOptions {
    /// Explicit per-task user confirmation to proceed when an Android APK has
    /// no expected checksum and was not verified as downloaded over HTTPS.
    pub confirm_unverified_non_https: bool,
}

#[cfg(feature = "lua")]
pub fn prepare_platform_install_for_task(
    runtime: &GetterRuntime,
    data_dir: &Path,
    task_id: &str,
) -> Result<PlatformInstallHandoff, AppOperationError> {
    prepare_platform_install_for_task_with_options(
        runtime,
        data_dir,
        task_id,
        TaskInstallPrepareOptions::default(),
    )
}

#[cfg(feature = "lua")]
pub fn prepare_platform_install_for_task_with_options(
    runtime: &GetterRuntime,
    data_dir: &Path,
    task_id: &str,
    options: TaskInstallPrepareOptions,
) -> Result<PlatformInstallHandoff, AppOperationError> {
    let task = runtime
        .task(task_id)
        .map_err(crate::runtime::RuntimeOperationError::from)?;
    if task.status != RuntimeTaskStatus::Running
        || task.phase
            != TaskPhase::with_reason(
                TaskPhaseCategory::WaitingUser,
                TaskPhaseReason::InstallHandoff,
            )
    {
        return Err(crate::runtime::RuntimeOperationError::from(
            RuntimeError::TaskNotWaitingForUser(task_id.to_owned()),
        )
        .into());
    }
    let android_plan = runtime
        .android_apk_install_plan(task_id)
        .map_err(crate::runtime::RuntimeOperationError::from)?;
    let magisk_plan = runtime
        .magisk_module_install_plan(task_id)
        .map_err(crate::runtime::RuntimeOperationError::from)?;
    let (plan_artifact_name, plan_artifact_file_name, plan_artifact_sha256, plan_integrity_source) =
        match (&android_plan, &magisk_plan) {
            (Some(plan), _) => (
                plan.artifact_name.clone(),
                plan.artifact_file_name.clone(),
                plan.artifact_sha256.clone(),
                plan.integrity_source.clone().or_else(|| {
                    Some(
                        if plan.artifact_sha256.is_some() {
                            "manifest"
                        } else {
                            "download_bound"
                        }
                        .to_owned(),
                    )
                }),
            ),
            (None, Some(plan)) => (
                plan.artifact_name.clone(),
                plan.artifact_file_name.clone(),
                Some(plan.artifact_sha256.clone()),
                Some("manifest".to_owned()),
            ),
            (None, None) => {
                return Err(AppOperationError::TaskInstallPlanMissing {
                    task_id: task_id.to_owned(),
                })
            }
        };
    let plan = TaskStagedInstallPlan {
        artifact_name: plan_artifact_name,
        artifact_file_name: plan_artifact_file_name,
        artifact_sha256: plan_artifact_sha256,
        integrity_source: plan_integrity_source,
    };
    let downloaded =
        task.downloaded_file
            .ok_or_else(|| AppOperationError::TaskInstallArtifactMissing {
                task_id: task_id.to_owned(),
            })?;
    let safe_name = crate::download::safe_download_file_name(&plan.artifact_file_name);
    let distdir = crate::download::resolve_distdir(data_dir)
        .map_err(|err| AppOperationError::ArtifactIo(std::io::Error::other(err.to_string())))?;
    let expected_distdir_path = distdir.join(task_id).join(&safe_name);
    let legacy_downloads_path = data_dir.join("downloads").join(task_id).join(&safe_name);
    let actual_path = PathBuf::from(&downloaded.local_path);
    let matches_expected = actual_path == expected_distdir_path
        || (actual_path == legacy_downloads_path && legacy_downloads_path.is_file());
    // The download step appends .apk when an Android download whose name does
    // not end in .apk turns out to be an APK by content.
    let renamed_apk_name = format!("{}.apk", plan.artifact_file_name);
    let renamed_apk = !plan
        .artifact_file_name
        .trim()
        .to_ascii_lowercase()
        .ends_with(".apk")
        && downloaded.file_name == renamed_apk_name
        && actual_path.file_name().and_then(|name| name.to_str())
            == Some(renamed_apk_name.as_str())
        && actual_path.parent() == expected_distdir_path.parent()
        && crate::download_integrity::file_content_is_android_apk(&actual_path);
    if !renamed_apk && (downloaded.file_name != plan.artifact_file_name || !matches_expected) {
        return Err(AppOperationError::TaskInstallArtifactMismatch {
            task_id: task_id.to_owned(),
            detail: "file name or Getter-owned task path changed".to_owned(),
        });
    }
    // An Android plan whose declared name is not .apk is only installable when
    // the downloaded content is an APK (saved with an appended .apk).
    if android_plan.is_some()
        && !plan
            .artifact_file_name
            .trim()
            .to_ascii_lowercase()
            .ends_with(".apk")
        && !crate::download_integrity::file_content_is_android_apk(&actual_path)
    {
        return Err(AppOperationError::TaskInstallPlanMissing {
            task_id: task_id.to_owned(),
        });
    }
    // A Magisk module saved without a .zip name must be a module by content.
    if android_plan.is_none()
        && magisk_plan.is_some()
        && !plan
            .artifact_file_name
            .trim()
            .to_ascii_lowercase()
            .ends_with(".zip")
        && !crate::download_integrity::file_content_is_magisk_module(&actual_path)
    {
        return Err(AppOperationError::TaskInstallPlanMissing {
            task_id: task_id.to_owned(),
        });
    }
    let expected_sha256 = match plan.artifact_sha256 {
        Some(expected) => {
            if downloaded.sha256 != expected {
                return Err(AppOperationError::Sha256Mismatch {
                    artifact: plan.artifact_name,
                    expected,
                    actual: downloaded.sha256,
                });
            }
            expected
        }
        None => {
            if downloaded.transport_security != DownloadTransportSecurity::Https
                && !options.confirm_unverified_non_https
            {
                return Err(
                    AppOperationError::TaskInstallUnverifiedNonHttpsConfirmationRequired {
                        task_id: task_id.to_owned(),
                    },
                );
            }
            if downloaded.sha256.len() != 64
                || !downloaded
                    .sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(AppOperationError::TaskInstallArtifactMismatch {
                    task_id: task_id.to_owned(),
                    detail: "downloaded file SHA-256 is missing or invalid".to_owned(),
                });
            }
            downloaded.sha256.to_ascii_lowercase()
        }
    };
    let metadata = fs::metadata(&actual_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            AppOperationError::TaskInstallArtifactMissing {
                task_id: task_id.to_owned(),
            }
        } else {
            AppOperationError::ArtifactIo(error)
        }
    })?;
    if metadata.len() != downloaded.size_bytes {
        return Err(AppOperationError::TaskInstallArtifactMismatch {
            task_id: task_id.to_owned(),
            detail: "file size changed after Getter staging".to_owned(),
        });
    }
    let current_sha256 = sha256_file(&actual_path)?;
    if current_sha256 != expected_sha256 {
        return Err(AppOperationError::Sha256Mismatch {
            artifact: plan.artifact_name,
            expected: expected_sha256,
            actual: current_sha256,
        });
    }

    let staged = StagedArtifact {
        name: plan.artifact_name,
        path: actual_path,
        sha256: expected_sha256,
        status: "downloaded".to_owned(),
        integrity_source: plan.integrity_source,
        transport_security: Some(downloaded.transport_security),
    };
    let (repository_id, package_version, request) = match (android_plan, magisk_plan) {
        (Some(plan), _) => (
            plan.repository_id,
            plan.package_version,
            PlatformInstallRequest::AndroidApk {
                target: AndroidInstallTarget {
                    kind: "android".into(),
                    package_name: plan.package_name,
                },
                artifact: staged,
            },
        ),
        (None, Some(plan)) => (
            plan.repository_id,
            plan.package_version,
            magisk_module_handoff_request(plan.module_id, staged),
        ),
        (None, None) => unreachable!("missing plan returned earlier"),
    };
    Ok(PlatformInstallHandoff {
        format: PLATFORM_INSTALL_HANDOFF_FORMAT.into(),
        version: PLATFORM_INSTALL_HANDOFF_VERSION,
        task_id: Some(task.task_id),
        package_id: task.package_id,
        repository_id,
        package_version,
        request,
    })
}

#[cfg(feature = "lua")]
struct TaskStagedInstallPlan {
    artifact_name: String,
    artifact_file_name: String,
    artifact_sha256: Option<String>,
    integrity_source: Option<String>,
}

#[cfg(feature = "lua")]
pub fn prepare_platform_install(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<PlatformInstallHandoff, AppOperationError> {
    prepare_platform_install_with_transports(
        data_dir,
        package_id,
        Some(Rc::new(
            crate::github_releases::UreqGithubReleaseTransport::with_data_dir(data_dir),
        )),
        Rc::new(crate::download::UreqRuntimeDownloadTransport::with_data_dir(data_dir)),
    )
}

#[cfg(feature = "lua")]
pub fn prepare_platform_install_with_transports(
    data_dir: &Path,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    download_transport: Rc<dyn crate::download::RuntimeDownloadTransport>,
) -> Result<PlatformInstallHandoff, AppOperationError> {
    let (download, candidate, installed_targets) = prepare_app_with_transports(
        data_dir,
        package_id,
        github_release_transport,
        download_transport,
    )?;
    let installer = candidate
        .install
        .ok_or(AppOperationError::InstallerMissing)?
        .parse()
        .map_err(|error| AppOperationError::InstallerSchema(error.to_string()))?;
    let installer = match installer {
        Installer::AndroidApk(installer) => installer,
        Installer::MagiskModule(installer) => {
            let module_id = magisk_module_install_target(&installed_targets)?;
            let declared_artifact = candidate
                .artifacts
                .iter()
                .find(|artifact| artifact.name == installer.artifact.artifact)
                .ok_or_else(|| {
                    AppOperationError::InstallerArtifactUnknown(installer.artifact.artifact.clone())
                })?;
            let declared_file_name = declared_artifact
                .file_name
                .as_deref()
                .unwrap_or(&declared_artifact.name);
            if !declared_file_name.to_ascii_lowercase().ends_with(".zip") {
                return Err(AppOperationError::InstallerArtifactUnsupported(
                    installer.artifact.artifact,
                ));
            }
            let artifact = unique_staged_artifact(&download.artifacts, &declared_artifact.name)?;
            return Ok(PlatformInstallHandoff {
                format: PLATFORM_INSTALL_HANDOFF_FORMAT.into(),
                version: PLATFORM_INSTALL_HANDOFF_VERSION,
                task_id: None,
                package_id: download.package_id,
                repository_id: download.repository_id,
                package_version: download.version,
                request: magisk_module_handoff_request(module_id, artifact.clone()),
            });
        }
        Installer::Command(_)
        | Installer::PortableArchive(_)
        | Installer::NodePackage(_)
        | Installer::PythonPackage(_) => return Err(AppOperationError::InstallerTargetUnsupported),
    };
    let [InstalledTarget::AndroidPackage { package_name }] = installed_targets.as_slice() else {
        return Err(AppOperationError::InstallerTargetUnsupported);
    };
    if package_name.trim().is_empty() {
        return Err(AppOperationError::InstallerTargetUnsupported);
    }
    let declared_artifact = candidate
        .artifacts
        .iter()
        .find(|artifact| artifact.name == installer.artifact.artifact)
        .ok_or_else(|| {
            AppOperationError::InstallerArtifactUnknown(installer.artifact.artifact.clone())
        })?;
    let declared_file_name = declared_artifact
        .file_name
        .as_deref()
        .unwrap_or(&declared_artifact.name);
    if !declared_file_name.to_ascii_lowercase().ends_with(".apk") {
        return Err(AppOperationError::InstallerArtifactUnsupported(
            installer.artifact.artifact,
        ));
    }
    let artifact = unique_staged_artifact(&download.artifacts, &declared_artifact.name)?;

    Ok(PlatformInstallHandoff {
        format: PLATFORM_INSTALL_HANDOFF_FORMAT.into(),
        version: PLATFORM_INSTALL_HANDOFF_VERSION,
        task_id: None,
        package_id: download.package_id,
        repository_id: download.repository_id,
        package_version: download.version,
        request: PlatformInstallRequest::AndroidApk {
            target: AndroidInstallTarget {
                kind: "android".into(),
                package_name: package_name.clone(),
            },
            artifact: artifact.clone(),
        },
    })
}

#[cfg(feature = "lua")]
pub fn install_app(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<AppInstallResult, AppOperationError> {
    install_app_with_observer(data_dir, package_id, &NoopCommandObserver)
}

#[cfg(feature = "lua")]
pub fn install_app_with_observer(
    data_dir: &Path,
    package_id: &PackageId,
    observer: &dyn CommandObserver,
) -> Result<AppInstallResult, AppOperationError> {
    install_app_with_dependencies_and_observer(
        data_dir,
        package_id,
        Some(Rc::new(
            crate::github_releases::UreqGithubReleaseTransport::with_data_dir(data_dir),
        )),
        Rc::new(crate::download::UreqRuntimeDownloadTransport::with_data_dir(data_dir)),
        &PathCommandResolver,
        &ProcessCommandRunner,
        observer,
    )
}

#[cfg(feature = "lua")]
pub fn install_app_with_dependencies(
    data_dir: &Path,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    download_transport: Rc<dyn crate::download::RuntimeDownloadTransport>,
    resolver: &dyn CommandResolver,
    runner: &dyn CommandRunner,
) -> Result<AppInstallResult, AppOperationError> {
    install_app_with_dependencies_and_observer(
        data_dir,
        package_id,
        github_release_transport,
        download_transport,
        resolver,
        runner,
        &NoopCommandObserver,
    )
}

#[cfg(feature = "lua")]
pub fn install_app_with_dependencies_and_observer(
    data_dir: &Path,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    download_transport: Rc<dyn crate::download::RuntimeDownloadTransport>,
    resolver: &dyn CommandResolver,
    runner: &dyn CommandRunner,
    observer: &dyn CommandObserver,
) -> Result<AppInstallResult, AppOperationError> {
    install_app_with_dependencies_observer_and_manifest_refresh(
        data_dir,
        package_id,
        github_release_transport,
        download_transport,
        resolver,
        runner,
        observer,
        &FileInstalledManifestRefresher::new(data_dir),
    )
}

#[cfg(feature = "lua")]
#[allow(clippy::too_many_arguments)]
pub fn install_app_with_dependencies_observer_and_manifest_refresh(
    data_dir: &Path,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    download_transport: Rc<dyn crate::download::RuntimeDownloadTransport>,
    resolver: &dyn CommandResolver,
    runner: &dyn CommandRunner,
    observer: &dyn CommandObserver,
    manifest_refresher: &dyn InstalledManifestRefresher,
) -> Result<AppInstallResult, AppOperationError> {
    let prepared = prepare_app_with_transports_and_hooks(
        data_dir,
        package_id,
        github_release_transport,
        download_transport,
        true,
    )?;
    install_prepared(
        data_dir,
        prepared,
        resolver,
        runner,
        observer,
        manifest_refresher,
    )
}

#[cfg(feature = "lua")]
pub(crate) fn install_built(
    data_dir: &Path,
    download: AppDownloadResult,
    install: getter_core::InstallerDeclaration,
    observer: &dyn CommandObserver,
) -> Result<AppInstallResult, AppOperationError> {
    let package_id = &download.package_id;
    let hooks = crate::hooks_lua::load_package_hooks(data_dir, package_id, Some(&download.version))
        .map_err(map_hook_error)?;
    let meta = crate::hooks::PhaseHookMetadata::new(package_id.clone())
        .with_version(Some(download.version.clone()))
        .with_repo(Some(download.repository_id.clone()));
    let prepared = PreparedAppContext {
        portage_logdir: crate::hooks::resolve_package_portage_logdir(data_dir, package_id, None),
        candidate: getter_core::UpdateCandidate {
            version: download.version.clone(),
            install: Some(install),
            artifacts: Vec::new(),
            version_code: None,
            channel: None,
            changelog: None,
            source: None,
            depends: Vec::new(),
        },
        download,
        installed_targets: Vec::new(),
        loaded_hooks: Some(hooks),
        hook_meta: meta,
        hook_logs: Vec::new(),
        download_concurrency: 1,
        pre_detected_route: None,
    };
    install_prepared(
        data_dir,
        prepared,
        &PathCommandResolver,
        &ProcessCommandRunner,
        observer,
        &FileInstalledManifestRefresher::new(data_dir),
    )
}

#[cfg(feature = "lua")]
fn install_prepared(
    data_dir: &Path,
    mut prepared: PreparedAppContext,
    resolver: &dyn CommandResolver,
    runner: &dyn CommandRunner,
    observer: &dyn CommandObserver,
    manifest_refresher: &dyn InstalledManifestRefresher,
) -> Result<AppInstallResult, AppOperationError> {
    let package_id = &prepared.download.package_id;
    let installer = prepared
        .candidate
        .install
        .ok_or(AppOperationError::InstallerMissing)?
        .parse()
        .map_err(|error| AppOperationError::InstallerSchema(error.to_string()))?;
    let resolved_command = match &installer {
        Installer::Command(cmd) => {
            validate_installer_command(cmd)?;
            Some(resolve_installer(
                cmd,
                &prepared.download.artifacts,
                resolver,
            )?)
        }
        Installer::PortableArchive(_) | Installer::NodePackage(_) | Installer::PythonPackage(_) => {
            None
        }
        Installer::AndroidApk(_) | Installer::MagiskModule(_) => {
            return Err(AppOperationError::InstallerTargetUnsupported);
        }
    };
    if let Err(error) = crate::permissions::require_install(data_dir, package_id) {
        return Err(match error {
            crate::permissions::PermissionError::Required(required) => {
                AppOperationError::PermissionRequired {
                    missing: required.missing,
                }
            }
            crate::permissions::PermissionError::Read { source, .. }
            | crate::permissions::PermissionError::Write { source, .. } => {
                AppOperationError::ArtifactIo(source)
            }
            other => AppOperationError::InstallerSchema(other.to_string()),
        });
    }

    if let Some(ref hooks) = prepared.loaded_hooks {
        let opts = crate::hooks_lua::PhaseRunOptions::new(data_dir, &prepared.hook_meta);
        if let Err(err) = hooks.run_package_phase_with_logs(
            crate::hooks::HookPhase::PkgPreinst,
            &opts,
            &mut prepared.hook_logs,
            |_| Ok(()),
        ) {
            flush_package_hook_logs(
                &prepared.portage_logdir,
                &prepared.download.package_id,
                &prepared.hook_logs,
                Some(&err.to_string()),
            );
            return Err(map_hook_error(err));
        }
    }

    let (command, exit_code, stdout, stderr) = match installer {
        Installer::Command(_) => {
            let command = resolved_command.expect("command validated above");
            observer
                .before_execute(&command)
                .map_err(AppOperationError::InstallerCommandSpawnFailed)?;
            let output = runner
                .run(&command)
                .map_err(AppOperationError::InstallerCommandSpawnFailed)?;
            let stdout = bounded_output(&output.stdout);
            let stderr = bounded_output(&output.stderr);
            if output.status != 0 {
                return Err(AppOperationError::InstallerCommandFailed(output.status));
            }
            (command, output.status, stdout, stderr)
        }
        Installer::NodePackage(node_inst) => execute_node_package_install(
            data_dir,
            &prepared.download.package_id,
            &node_inst.package,
            node_inst.manager.as_deref(),
            node_inst.env_id.as_deref(),
        )?,
        Installer::PythonPackage(py_inst) => execute_python_package_install(
            data_dir,
            &prepared.download.package_id,
            &py_inst.package,
            py_inst.manager.as_deref(),
            py_inst.env_id.as_deref(),
        )?,
        Installer::PortableArchive(portable) => {
            let route = prepared.pre_detected_route.take().unwrap_or_else(|| {
                crate::desktop_install::detect_upgrade_route(
                    data_dir,
                    &prepared.download.package_id,
                    &portable,
                    None,
                )
            });
            match route {
                crate::desktop_install::DetectedUpgradeRoute::ExternalPackageManager {
                    owner,
                    path: managed_path,
                } => {
                    if let Some(outcome) = crate::desktop_install::try_upgrade_managed_install(
                        owner,
                        &portable,
                        &prepared.download.package_id,
                    ) {
                        let result = outcome
                            .map_err(|err| AppOperationError::PortableInstall(err.to_string()))?;
                        let command = ResolvedInstallerCommand {
                            executable: PathBuf::from(format!("getter:managed:{}", result.manager)),
                            args: vec![result.command.clone()],
                        };
                        (command, result.exit_code, result.stdout, result.stderr)
                    } else {
                        return Err(AppOperationError::ManagedByPackageManager {
                            manager: owner.as_str().to_owned(),
                            path: managed_path.display().to_string(),
                        });
                    }
                }
                crate::desktop_install::DetectedUpgradeRoute::NodePackageManager {
                    env_id,
                    manager,
                    package_name,
                    ..
                } => {
                    let envs = crate::node_env::discover_node_environments();
                    let env = envs.iter().find(|e| e.env_id == env_id).ok_or_else(|| {
                        AppOperationError::PortableInstall(format!(
                            "detected node environment '{env_id}' disappeared"
                        ))
                    })?;
                    let result = crate::node_env::install_or_upgrade_node_package(
                        data_dir,
                        env,
                        manager,
                        &package_name,
                        true,
                    )
                    .map_err(|err| AppOperationError::PortableInstall(err.to_string()))?;
                    let command = ResolvedInstallerCommand {
                        executable: PathBuf::from(format!(
                            "getter:node:{}",
                            result.manager.as_str()
                        )),
                        args: result.args.clone(),
                    };
                    (command, result.exit_code, result.stdout, result.stderr)
                }
                crate::desktop_install::DetectedUpgradeRoute::PythonPackageManager {
                    env_id,
                    manager,
                    package_name,
                    ..
                } => {
                    let py_prefs =
                        crate::python_env::PythonEnvPreferences::load(data_dir).unwrap_or_default();
                    let envs =
                        crate::python_env::discover_python_environments(&py_prefs.registered_venvs);
                    let env = envs.iter().find(|e| e.env_id == env_id).ok_or_else(|| {
                        AppOperationError::PortableInstall(format!(
                            "detected python environment '{env_id}' disappeared"
                        ))
                    })?;
                    let plan = crate::python_env::plan_python_manager_command(
                        env,
                        manager,
                        &package_name,
                        true,
                        None,
                    )
                    .map_err(|err| AppOperationError::PortableInstall(err.to_string()))?;
                    let result = crate::python_env::execute_python_command_plan(data_dir, &plan)
                        .map_err(|err| AppOperationError::PortableInstall(err.to_string()))?;
                    let command = ResolvedInstallerCommand {
                        executable: PathBuf::from(format!(
                            "getter:python:{}",
                            result.manager.as_str()
                        )),
                        args: result.args.clone(),
                    };
                    (command, result.exit_code, result.stdout, result.stderr)
                }
                crate::desktop_install::DetectedUpgradeRoute::PortableArchive
                    if prepared.download.artifacts.is_empty()
                        && portable.artifact.is_none()
                        && portable_has_node_or_python_package(&portable) =>
                {
                    if let Some((mgr, pkg_name)) = first_portable_node_package(&portable) {
                        execute_node_package_install(
                            data_dir,
                            &prepared.download.package_id,
                            pkg_name,
                            Some(mgr),
                            None,
                        )?
                    } else if let Some((mgr, pkg_name)) = first_portable_python_package(&portable) {
                        execute_python_package_install(
                            data_dir,
                            &prepared.download.package_id,
                            pkg_name,
                            Some(mgr),
                            None,
                        )?
                    } else {
                        unreachable!("portable_has_node_or_python_package returned true")
                    }
                }
                crate::desktop_install::DetectedUpgradeRoute::PortableArchive => {
                    let artifact = match portable.artifact.as_ref() {
                        Some(reference) => unique_staged_artifact(
                            &prepared.download.artifacts,
                            &reference.artifact,
                        )?,
                        None if prepared.download.artifacts.len() == 1 => {
                            &prepared.download.artifacts[0]
                        }
                        None => {
                            return Err(AppOperationError::PortableInstall(format!(
                            "expected 1 staged artifact when portable_archive.artifact is omitted, found {}",
                            prepared.download.artifacts.len()
                        )));
                        }
                    };
                    let receipt = crate::desktop_install::install_portable_archive(
                        data_dir,
                        &prepared.download.package_id,
                        &prepared.download.version,
                        &portable,
                        &artifact.path,
                        artifact
                            .path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&artifact.name),
                        None,
                    )
                    .map_err(|err| match err {
                        crate::desktop_install::DesktopInstallError::ManagedByPackageManager {
                            manager,
                            path,
                        } => AppOperationError::ManagedByPackageManager {
                            manager: manager.as_str().to_owned(),
                            path,
                        },
                        other => AppOperationError::PortableInstall(other.to_string()),
                    })?;
                    let command = ResolvedInstallerCommand {
                        executable: PathBuf::from("getter:portable_archive"),
                        args: vec![receipt.install_dir.clone()],
                    };
                    let stdout = serde_json::to_string(&receipt).unwrap_or_default();
                    (command, 0, stdout, String::new())
                }
            }
        }
        Installer::AndroidApk(_) | Installer::MagiskModule(_) => unreachable!(),
    };

    // Device install succeeded: refresh installed manifest and run pkg_postinst
    // with H7 failure separation (never fail or roll back the install).
    let (installed_manifest_refreshed, post_install_hook_error) =
        if let Some(ref hooks) = prepared.loaded_hooks {
            let opts = crate::hooks_lua::PhaseRunOptions::new(data_dir, &prepared.hook_meta);
            let outcome = hooks.run_pkg_postinst_separated(&opts, || {
                manifest_refresher.refresh_with_artifacts(
                    &prepared.download.package_id,
                    &prepared.download.repository_id,
                    &prepared.download.version,
                    &prepared.download.artifacts,
                )
            });
            prepared.hook_logs.extend(outcome.logs);
            (outcome.manifest_refreshed, outcome.error)
        } else {
            let refreshed = manifest_refresher
                .refresh_with_artifacts(
                    &prepared.download.package_id,
                    &prepared.download.repository_id,
                    &prepared.download.version,
                    &prepared.download.artifacts,
                )
                .is_ok();
            (refreshed, None)
        };

    let post_error_line = post_install_hook_error.as_ref().map(|e| e.message.as_str());
    flush_package_hook_logs(
        &prepared.portage_logdir,
        &prepared.download.package_id,
        &prepared.hook_logs,
        post_error_line,
    );

    Ok(AppInstallResult {
        package_id: prepared.download.package_id,
        repository_id: prepared.download.repository_id,
        version: prepared.download.version,
        artifacts: prepared.download.artifacts,
        command,
        status: "succeeded".into(),
        exit_code,
        stdout,
        stderr,
        hook_logs: prepared.hook_logs,
        post_install_hook_error,
        installed_manifest_refreshed,
    })
}

#[cfg(feature = "lua")]
fn unique_staged_artifact<'a>(
    artifacts: &'a [StagedArtifact],
    name: &str,
) -> Result<&'a StagedArtifact, AppOperationError> {
    let mut matches = artifacts.iter().filter(|artifact| artifact.name == name);
    let artifact = matches
        .next()
        .ok_or_else(|| AppOperationError::InstallerArtifactUnknown(name.to_owned()))?;
    if matches.next().is_some() {
        return Err(AppOperationError::InstallerArtifactDuplicate(
            name.to_owned(),
        ));
    }
    Ok(artifact)
}

#[cfg(feature = "lua")]
fn resolve_installer(
    installer: &InstallerCommand,
    artifacts: &[StagedArtifact],
    resolver: &dyn CommandResolver,
) -> Result<ResolvedInstallerCommand, AppOperationError> {
    let executable = resolver
        .resolve(&installer.executable)
        .ok_or_else(|| AppOperationError::InstallerCommandNotFound(installer.executable.clone()))?;
    let mut by_name = std::collections::HashMap::new();
    for artifact in artifacts {
        if by_name
            .insert(artifact.name.as_str(), &artifact.path)
            .is_some()
        {
            return Err(AppOperationError::InstallerArtifactDuplicate(
                artifact.name.clone(),
            ));
        }
    }
    let args = installer
        .args
        .iter()
        .map(|arg| match arg {
            InstallerArg::Literal(value) => Ok(value.clone()),
            InstallerArg::Artifact(reference) => by_name
                .get(reference.artifact.as_str())
                .map(|path| path.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    AppOperationError::InstallerArtifactUnknown(reference.artifact.clone())
                }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ResolvedInstallerCommand { executable, args })
}

#[cfg(feature = "lua")]
fn validate_installer_command(installer: &InstallerCommand) -> Result<(), AppOperationError> {
    if installer.executable.is_empty() {
        return Err(AppOperationError::InstallerSchema(
            "installer executable must not be empty".to_owned(),
        ));
    }
    if installer.args.iter().any(
        |arg| matches!(arg, InstallerArg::Artifact(reference) if reference.artifact.is_empty()),
    ) {
        return Err(AppOperationError::InstallerSchema(
            "installer artifact reference must not be empty".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(feature = "lua")]
fn bounded_output(bytes: &[u8]) -> String {
    const LIMIT: usize = 64 * 1024;
    String::from_utf8_lossy(&bytes[..bytes.len().min(LIMIT)]).into_owned()
}

#[cfg(all(test, feature = "lua"))]
mod installer_staging_tests {
    use super::absolute_staging_root;

    #[test]
    fn relative_nonexistent_data_dir_produces_absolute_canonical_staging_root() {
        let name = format!("target/relative-staging-test-{}", std::process::id());
        let data_dir = std::path::Path::new(&name);
        let _ = std::fs::remove_dir_all(data_dir);
        let root = absolute_staging_root(data_dir).unwrap();
        assert!(root.is_absolute());
        assert!(root.ends_with("var/cache/distfiles"));
        assert!(!data_dir.join("downloads").exists());
        std::fs::remove_dir_all(data_dir).unwrap();
    }
}

#[cfg(feature = "lua")]
fn canonical_distdir_path(
    data_dir: &Path,
    raw_distdir: &Path,
) -> Result<PathBuf, AppOperationError> {
    let absolute_data_dir = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(AppOperationError::ArtifactIo)?
            .join(data_dir)
    };
    fs::create_dir_all(&absolute_data_dir)?;
    let canonical_data = fs::canonicalize(&absolute_data_dir)?;
    if raw_distdir.is_absolute() {
        Ok(raw_distdir.to_path_buf())
    } else {
        let rel = raw_distdir.strip_prefix(data_dir).unwrap_or(raw_distdir);
        Ok(canonical_data.join(rel))
    }
}

#[cfg(feature = "lua")]
fn absolute_staging_root(data_dir: &Path) -> Result<PathBuf, AppOperationError> {
    let cfg = crate::config::load_runtime_effective_config(data_dir)
        .map_err(|err| AppOperationError::ArtifactIo(std::io::Error::other(err.to_string())))?;
    canonical_distdir_path(data_dir, &cfg.distdir)
}

#[cfg(feature = "lua")]
fn manifest_artifact_digest(
    manifest: &PackageManifest,
    artifact: &UpdateArtifact,
) -> Result<String, AppOperationError> {
    let file_name = artifact
        .file_name
        .as_deref()
        .unwrap_or(artifact.name.as_str());
    let members = manifest.artifact_sha256_members(file_name);
    if let Some(hint) = artifact.sha256.as_deref() {
        if hint.len() != 64 || !hint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AppOperationError::ArtifactSha256Invalid {
                artifact: artifact.name.clone(),
            });
        }
        let hint = hint.to_ascii_lowercase();
        if !members.iter().any(|member| member == &hint) {
            return Err(AppOperationError::ManifestArtifactMissing {
                artifact: artifact.name.clone(),
                file_name: file_name.to_owned(),
            });
        }
        return Ok(hint);
    }
    match members {
        [] => Err(AppOperationError::ManifestArtifactMissing {
            artifact: artifact.name.clone(),
            file_name: file_name.to_owned(),
        }),
        [digest] => Ok(digest.clone()),
        _ => Err(AppOperationError::ManifestArtifactAmbiguous {
            artifact: artifact.name.clone(),
            file_name: file_name.to_owned(),
        }),
    }
}

#[cfg(feature = "lua")]
fn prepare_artifact(
    downloads: &Path,
    manifest: &PackageManifest,
    artifact: &UpdateArtifact,
) -> Result<PreparedArtifact, AppOperationError> {
    let file_name = artifact
        .file_name
        .as_deref()
        .unwrap_or(artifact.name.as_str());
    let digest = manifest_artifact_digest(manifest, artifact)?;
    let name = sanitized_artifact_file_name(file_name);
    let final_path = downloads.join(format!("{digest}-{name}"));
    let temporary_path = PathBuf::from(format!(
        "{}.download",
        final_path.as_os_str().to_string_lossy()
    ));
    Ok(PreparedArtifact {
        artifact: artifact.clone(),
        final_path,
        temporary_path,
        digest,
    })
}

#[cfg(feature = "lua")]
pub(crate) fn sha256_file(path: &Path) -> Result<String, std::io::Error> {
    use std::io::Read;

    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(getter_core::hex_lower(hasher.finalize()))
}

#[cfg(feature = "lua")]
pub(crate) fn build_source(
    data_dir: &Path,
    config: &crate::config::EffectiveConfig,
    manifest: &PackageManifest,
    artifact: &UpdateArtifact,
    pretend: bool,
) -> Result<StagedArtifact, AppOperationError> {
    let distdir = canonical_distdir_path(data_dir, &config.distdir)?;
    let prepared = prepare_artifact(&distdir, manifest, artifact)?;
    if pretend {
        return Ok(staged_artifact(&prepared, "planned"));
    }
    fs::create_dir_all(&distdir)?;
    let transport = crate::download::UreqRuntimeDownloadTransport::with_data_dir(data_dir);
    let staged = stage_artifact(prepared, &transport, config, data_dir)?;
    // Cached downloads must be verified before using them as executable build inputs.
    let actual = sha256_file(&staged.path)?;
    if actual != staged.sha256 {
        return Err(AppOperationError::Sha256Mismatch {
            artifact: staged.name,
            expected: staged.sha256,
            actual,
        });
    }
    Ok(staged)
}

#[cfg(feature = "lua")]
fn stage_artifact(
    prepared: PreparedArtifact,
    transport: &dyn crate::download::RuntimeDownloadTransport,
    effective_cfg: &crate::config::EffectiveConfig,
    data_dir: &Path,
) -> Result<StagedArtifact, AppOperationError> {
    if prepared.final_path.exists() {
        return Ok(staged_artifact(&prepared, "reused"));
    }
    let file_name = prepared
        .artifact
        .file_name
        .as_deref()
        .unwrap_or(prepared.artifact.name.as_str());
    let candidates = if crate::download_direct_only(data_dir, &prepared.artifact.url) {
        crate::runtime_logs::record_runtime_log(
            "info",
            "getter::download",
            "skipping mirror/URL rewrite for direct-only download",
            None,
        );
        vec![prepared.artifact.url.trim().to_owned()]
    } else {
        crate::download::expand_download_urls_for_artifact(
            &prepared.artifact.url,
            Some(file_name),
            effective_cfg,
        )
    };
    // Never contact a GitHub mirror host without `network:host:<mirror_host>`.
    let (candidates, _skipped_mirrors) =
        crate::download::filter_github_mirror_candidates_by_permission(
            data_dir,
            &prepared.artifact.url,
            candidates,
        );
    let mut last_err: Option<crate::download::RuntimeDownloadTransportError> = None;
    let mut actual_sha256: Option<String> = None;
    for candidate_url in &candidates {
        let mut sink = StagingSink::new(&prepared.temporary_path)?;
        match transport.fetch(
            &crate::download::RuntimeDownloadTransportRequest { url: candidate_url },
            &mut sink,
        ) {
            Ok(()) => {
                actual_sha256 = Some(sink.finish()?);
                break;
            }
            Err(err) => {
                let _ = fs::remove_file(&prepared.temporary_path);
                last_err = Some(err);
            }
        }
    }
    let Some(actual) = actual_sha256 else {
        return Err(AppOperationError::ArtifactTransport(
            last_err.expect("candidates always contains original_url"),
        ));
    };
    // Strictly preserve C7: Manifest SHA-256 verification always fails hard on mismatch.
    if actual != prepared.digest {
        return Err(AppOperationError::Sha256Mismatch {
            artifact: prepared.artifact.name,
            expected: prepared.digest,
            actual,
        });
    }
    fs::rename(&prepared.temporary_path, &prepared.final_path)?;
    Ok(staged_artifact(&prepared, "downloaded"))
}

#[cfg(feature = "lua")]
fn staged_artifact(prepared: &PreparedArtifact, status: &str) -> StagedArtifact {
    StagedArtifact {
        name: prepared.artifact.name.clone(),
        path: prepared.final_path.clone(),
        sha256: prepared.digest.clone(),
        status: status.to_owned(),
        integrity_source: None,
        transport_security: None,
    }
}

#[cfg(feature = "lua")]
struct StagingSink {
    file: fs::File,
    hasher: Sha256,
}

#[cfg(feature = "lua")]
impl StagingSink {
    fn new(path: &Path) -> Result<Self, std::io::Error> {
        Ok(Self {
            file: fs::File::create(path)?,
            hasher: Sha256::new(),
        })
    }

    fn finish(mut self) -> Result<String, std::io::Error> {
        self.file.flush()?;
        self.file.sync_all()?;
        Ok(getter_core::hex_lower(self.hasher.finalize()))
    }
}

#[cfg(feature = "lua")]
impl crate::download::RuntimeDownloadSink for StagingSink {
    fn set_total_bytes(&mut self, _total_bytes: Option<u64>) -> Result<(), String> {
        Ok(())
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.file
            .write_all(chunk)
            .map_err(|error| error.to_string())?;
        self.hasher.update(chunk);
        Ok(())
    }
}

#[cfg(feature = "lua")]
fn sanitized_artifact_file_name(raw: &str) -> String {
    let sanitized = raw
        .trim()
        .chars()
        .map(|character| {
            if character.is_control() || matches!(character, '/' | '\\') {
                '_'
            } else {
                character
            }
        })
        .collect::<String>();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "artifact.bin".to_owned()
    } else {
        sanitized
    }
}

#[cfg(feature = "lua")]
pub fn check_app(
    runtime: &mut GetterRuntime,
    data_dir: &Path,
    inventory: InstalledInventory,
    package_id: &PackageId,
) -> Result<AppCheckResult, AppOperationError> {
    check_app_with_github_transport(
        runtime,
        data_dir,
        inventory,
        package_id,
        Some(Rc::new(
            crate::github_releases::UreqGithubReleaseTransport::with_data_dir(data_dir),
        )),
    )
}

#[cfg(feature = "lua")]
pub fn check_app_with_github_transport(
    runtime: &mut GetterRuntime,
    data_dir: &Path,
    inventory: InstalledInventory,
    package_id: &PackageId,
    github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
) -> Result<AppCheckResult, AppOperationError> {
    validate_installed_inventory(&inventory)
        .map_err(|error| AppOperationError::Inventory(error.to_string()))?;
    let db = MainDb::open(data_dir.join("main.db"))?;
    let tracked = actionable_package(data_dir, package_id)?;
    let repository_id = tracked.repository_id.clone();
    let mut request = crate::runtime::RegisteredPackageUpdateActionRequest {
        package_id: package_id.clone(),
        repository_id,
        installed_version: None,
        pin_version: tracked.pin_version.clone(),
        preferred_abis: Vec::new(),
        version: None,
        artifact_name: None,
    };
    let evaluated = crate::runtime::evaluate_registered_package(
        data_dir,
        &db,
        &request,
        crate::provider_cache::ProviderCacheMode::ForceRefresh,
        github_release_transport,
    )?;
    let mut app = startup::app_summary_from_resolved(
        data_dir,
        tracked,
        Some(evaluated.package.repository.to_string()),
        &inventory,
        evaluated.package.clone(),
        evaluated.platforms.clone(),
    );
    app.diagnostics
        .extend(
            evaluated
                .diagnostics
                .iter()
                .map(|diagnostic| startup::StartupDiagnostic {
                    code: diagnostic.code.clone(),
                    message: diagnostic.message.clone(),
                    details: None,
                    severity: None,
                }),
        );
    let installed_version = app.installed_version.clone().ok_or_else(|| {
        AppOperationError::Inventory(format!("package {package_id} is not installed"))
    })?;
    request.installed_version = Some(installed_version);
    let checked =
        crate::runtime::issue_action_from_registered_evaluation(runtime, request, evaluated)?;
    Ok(AppCheckResult {
        app,
        action: checked.action,
    })
}

#[cfg(feature = "lua")]
fn first_portable_node_package(
    portable: &getter_core::PortableArchiveInstaller,
) -> Option<(&'static str, &str)> {
    for key in ["npm", "pnpm", "yarn", "bun"] {
        if let Some(pkg) = portable.manager_packages.get(key) {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() {
                return Some((key, trimmed));
            }
        }
    }
    None
}

#[cfg(feature = "lua")]
fn first_portable_python_package(
    portable: &getter_core::PortableArchiveInstaller,
) -> Option<(&'static str, &str)> {
    for key in ["uv_tool", "pipx", "pip", "uv", "poetry"] {
        if let Some(pkg) = portable.manager_packages.get(key) {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() {
                return Some((key, trimmed));
            }
        }
    }
    None
}

#[cfg(feature = "lua")]
fn portable_has_node_or_python_package(portable: &getter_core::PortableArchiveInstaller) -> bool {
    first_portable_node_package(portable).is_some()
        || first_portable_python_package(portable).is_some()
}

#[cfg(feature = "lua")]
fn execute_node_package_install(
    data_dir: &Path,
    package_id: &PackageId,
    package_spec: &str,
    preferred_manager: Option<&str>,
    explicit_env_id: Option<&str>,
) -> Result<(ResolvedInstallerCommand, i32, String, String), AppOperationError> {
    crate::node_env::validate_npm_package_spec(package_spec)
        .map_err(|err| AppOperationError::PortableInstall(err.to_string()))?;
    let prefs = crate::node_env::NodeEnvPreferences::load(data_dir).unwrap_or_default();
    let envs = crate::node_env::discover_node_environments();
    let detected = crate::node_env::detect_installed_node_package(&envs, package_spec);

    let (env, manager, upgrade) = if let Some(found) = detected {
        let env = envs
            .iter()
            .find(|e| e.env_id == found.env_id)
            .ok_or_else(|| {
                AppOperationError::PortableInstall(format!(
                    "detected node environment '{}' disappeared",
                    found.env_id
                ))
            })?;
        (env, found.manager, true)
    } else {
        let pkg_key = package_id.to_string();
        let env = explicit_env_id
            .and_then(|id| envs.iter().find(|e| e.env_id == id))
            .or_else(|| prefs.resolve_env(&envs, Some(&pkg_key)))
            .or_else(|| prefs.resolve_env(&envs, Some(package_spec)))
            .ok_or_else(|| {
                AppOperationError::PortableInstall(
                    "no Node.js environment discovered on this host".to_owned(),
                )
            })?;
        let manager = if let Some(raw) = preferred_manager {
            let parsed = crate::node_env::NodeManagerKind::parse(raw).ok_or_else(|| {
                AppOperationError::PortableInstall(format!(
                    "unsupported Node.js package manager '{raw}'"
                ))
            })?;
            if env.managers.iter().any(|m| m.kind == parsed) {
                parsed
            } else {
                env.managers.first().map(|m| m.kind).ok_or_else(|| {
                    AppOperationError::PortableInstall(format!(
                        "node environment '{}' has no available package manager",
                        env.env_id
                    ))
                })?
            }
        } else if env
            .managers
            .iter()
            .any(|m| m.kind == crate::node_env::NodeManagerKind::Npm)
        {
            crate::node_env::NodeManagerKind::Npm
        } else {
            env.managers.first().map(|m| m.kind).ok_or_else(|| {
                AppOperationError::PortableInstall(format!(
                    "node environment '{}' has no available package manager",
                    env.env_id
                ))
            })?
        };
        (env, manager, false)
    };

    let result = crate::node_env::install_or_upgrade_node_package(
        data_dir,
        env,
        manager,
        package_spec,
        upgrade,
    )
    .map_err(|err| match err {
        crate::node_env::NodeEnvError::Permission(
            crate::permissions::PermissionError::Required(required),
        ) => AppOperationError::PermissionRequired {
            missing: required.missing,
        },
        other => AppOperationError::PortableInstall(other.to_string()),
    })?;
    let command = ResolvedInstallerCommand {
        executable: PathBuf::from(format!("getter:node:{}", result.manager.as_str())),
        args: result.args.clone(),
    };
    Ok((command, result.exit_code, result.stdout, result.stderr))
}

#[cfg(feature = "lua")]
fn execute_python_package_install(
    data_dir: &Path,
    package_id: &PackageId,
    package_spec: &str,
    preferred_manager: Option<&str>,
    explicit_env_id: Option<&str>,
) -> Result<(ResolvedInstallerCommand, i32, String, String), AppOperationError> {
    crate::python_env::validate_python_package_spec(package_spec)
        .map_err(|err| AppOperationError::PortableInstall(err.to_string()))?;
    let py_prefs = crate::python_env::PythonEnvPreferences::load(data_dir).unwrap_or_default();
    let envs = crate::python_env::discover_python_environments(&py_prefs.registered_venvs);
    let detected = crate::python_env::detect_installed_python_package(&envs, package_spec);

    let (env, manager, upgrade) = if let Some(found) = detected {
        let env = envs
            .iter()
            .find(|e| e.env_id == found.env_id)
            .ok_or_else(|| {
                AppOperationError::PortableInstall(format!(
                    "detected python environment '{}' disappeared",
                    found.env_id
                ))
            })?;
        (env, found.manager, true)
    } else {
        let pkg_key = package_id.to_string();
        let env = explicit_env_id
            .and_then(|id| envs.iter().find(|e| e.env_id == id))
            .or_else(|| py_prefs.resolve_env(&envs, Some(&pkg_key)))
            .or_else(|| py_prefs.resolve_env(&envs, Some(package_spec)))
            .ok_or_else(|| {
                AppOperationError::PortableInstall(
                    "no Python environment discovered on this host".to_owned(),
                )
            })?;
        let manager = if let Some(raw) = preferred_manager {
            let parsed = crate::python_env::PythonManagerKind::parse(raw).ok_or_else(|| {
                AppOperationError::PortableInstall(format!(
                    "unsupported Python package manager '{raw}'"
                ))
            })?;
            if env.managers.iter().any(|m| m.kind == parsed) {
                parsed
            } else {
                env.managers.first().map(|m| m.kind).ok_or_else(|| {
                    AppOperationError::PortableInstall(format!(
                        "python environment '{}' has no available package manager",
                        env.env_id
                    ))
                })?
            }
        } else {
            let preferred_order = [
                crate::python_env::PythonManagerKind::UvTool,
                crate::python_env::PythonManagerKind::Pipx,
                crate::python_env::PythonManagerKind::Uv,
                crate::python_env::PythonManagerKind::Pip,
                crate::python_env::PythonManagerKind::Poetry,
            ];
            preferred_order
                .into_iter()
                .find(|k| env.managers.iter().any(|m| m.kind == *k))
                .ok_or_else(|| {
                    AppOperationError::PortableInstall(format!(
                        "python environment '{}' has no available package manager",
                        env.env_id
                    ))
                })?
        };
        (env, manager, false)
    };

    let plan =
        crate::python_env::plan_python_manager_command(env, manager, package_spec, upgrade, None)
            .map_err(|err| AppOperationError::PortableInstall(err.to_string()))?;
    let result = crate::python_env::execute_python_command_plan(data_dir, &plan).map_err(
        |err| match err {
            crate::python_env::PythonEnvError::Permission(
                crate::permissions::PermissionError::Required(required),
            ) => AppOperationError::PermissionRequired {
                missing: required.missing,
            },
            other => AppOperationError::PortableInstall(other.to_string()),
        },
    )?;
    let command = ResolvedInstallerCommand {
        executable: PathBuf::from(format!("getter:python:{}", result.manager.as_str())),
        args: result.args.clone(),
    };
    Ok((command, result.exit_code, result.stdout, result.stderr))
}
