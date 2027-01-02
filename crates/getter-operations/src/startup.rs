//! Idempotent getter startup and unified app/update read model.

#[cfg(feature = "lua")]
use crate::lua_provider_host::{evaluate_provider_backed_package, ProviderBackedPackageEvalConfig};
use crate::onboarding::{derive_setup_status_cache_only, SetupStatus};
#[cfg(feature = "lua")]
use crate::provider_cache::{ProviderCacheMode, CACHE_ONLY_MISS};
use getter_core::autogen::{
    validate_installed_inventory, InstalledInventory, InstalledInventoryItem,
};
use getter_core::peer::PeerApp;
pub use getter_core::peer::UpdateStatus;
#[cfg(feature = "lua")]
use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::repository::{GetterDataDirLayout, REPOSITORY_ROOT_METADATA_FILE};
use getter_core::update::{check_updates_offline, UpdateCheckStatus, UpdateSelectionPolicy};
#[cfg(feature = "lua")]
use getter_core::InstalledTarget;
use getter_storage::text_state::{AcceptKeywordsDocument, KeywordSet, TextStateLayout};
#[cfg(feature = "lua")]
use getter_storage::StoredPackageResolution;
use getter_storage::{
    CacheDb, MainDb, StorageError, StoredRepository, StoredTrackedPackage,
    CACHE_STORAGE_CONTRACT_VERSION, MAIN_STORAGE_CONTRACT_VERSION,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const REPOSITORY_ROOT_METADATA_STARTER: &str = r#"{
  "version": 1,
  // Autogen writes to "autogen" by default. Uncomment and change this
  // if generated packages should target another existing repository alias.
  // "generated_repository": "autogen",
  "priority": {
    "local": 100,
    "official": 0,
    "autogen": -1
  }
}
"#;
pub const STARTUP_SNAPSHOT_FORMAT: &str = "getter-startup-snapshot";
pub const STARTUP_SNAPSHOT_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("startup I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("startup storage failed: {0}")]
    Storage(#[from] StorageError),
    #[error("startup text-state migration failed: {0}")]
    Migration(String),
    #[error("startup config failed: {0}")]
    Config(String),
    #[error("invalid installed inventory: {0}")]
    Inventory(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupSnapshot {
    pub format: String,
    pub version: u32,
    pub bootstrap: BootstrapStatus,
    pub setup: SetupStatus,
    pub repositories: Vec<StartupRepository>,
    pub apps: Vec<StartupAppSummary>,
    pub update_count: usize,
    pub diagnostics: Vec<StartupDiagnostic>,
}

impl StartupSnapshot {
    /// Project the completed snapshot without exposing new startup fields by default.
    pub fn peer_summary(&self) -> PeerSummary<'_> {
        PeerSummary {
            format: "getter-peer-summary",
            version: 1,
            apps: self
                .apps
                .iter()
                .map(|app| PeerApp {
                    package_id: app.package_id.as_str(),
                    name: app.name.as_deref(),
                    installed_version: app.installed_version.as_deref(),
                    effective_installed_version: app.effective_installed_version.as_deref(),
                    latest_version: app.latest_version.as_deref(),
                    update_status: app.update_status,
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
pub struct PeerSummary<'a> {
    format: &'static str,
    version: u32,
    pub(crate) apps: Vec<PeerApp<&'a str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStatus {
    pub lifecycle: BootstrapLifecycle,
    pub data_dir: PathBuf,
    pub main_db: DatabaseStatus,
    pub cache_db: DatabaseStatus,
    pub repo: PathBuf,
    pub rc: PathBuf,
    pub repo_metadata: PathBuf,
    pub distdir: PathBuf,
    pub portage_tmpdir: PathBuf,
    pub portage_logdir: PathBuf,
    pub diagnostics: Vec<StartupDiagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapLifecycle {
    Initialized,
    AlreadyInitialized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseStatus {
    pub path: PathBuf,
    pub contract_version: u32,
    pub created_this_call: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupRepository {
    pub id: String,
    pub name: String,
    pub priority: i32,
    pub api_version: String,
    pub path: Option<String>,
    pub revision: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupAppSummary {
    pub package_id: String,
    pub repository_id: Option<String>,
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<String>,
    pub favorite: bool,
    pub pin_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_version_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_version_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_version_spans: Vec<getter_core::version::VersionDisplaySpan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub latest_version_spans: Vec<getter_core::version::VersionDisplaySpan>,
    pub installed_target: Option<StartupInstalledTarget>,
    pub installed_version: Option<String>,
    pub effective_installed_version: Option<String>,
    pub latest_version: Option<String>,
    pub update_status: UpdateStatus,
    pub warning: StartupWarning,
    pub diagnostics: Vec<StartupDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupInstalledTarget {
    pub kind: String,
    pub id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupWarning {
    pub free_network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupDiagnostic {
    pub code: String,
    pub message: String,
    /// Original error when the displayed message summarizes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Informational diagnostics do not need the user's attention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
}

pub fn bootstrap_data_dir(data_dir: &Path) -> Result<BootstrapStatus, StartupError> {
    let layout = GetterDataDirLayout::new(data_dir);
    let main_created = !layout.main_db.exists();
    let cache_created = !layout.cache_db.exists();
    let repo_created = !layout.repository_root.is_dir();
    let rc_created = !layout.runtime_config_root.is_dir();
    fs::create_dir_all(&layout.repository_root)?;
    fs::create_dir_all(&layout.runtime_config_root)?;
    crate::permissions::ensure_permissions_file(data_dir).map_err(|error| match error {
        crate::permissions::PermissionError::Read { source, .. }
        | crate::permissions::PermissionError::Write { source, .. } => StartupError::Io(source),
        other => StartupError::Inventory(other.to_string()),
    })?;
    let repo_metadata = layout.repository_root.join(REPOSITORY_ROOT_METADATA_FILE);
    let metadata_created = !repo_metadata.is_file();
    if metadata_created {
        fs::write(&repo_metadata, REPOSITORY_ROOT_METADATA_STARTER)?;
    }
    let (main_db, main_migrated) = MainDb::open_with_migration_status(&layout.main_db)?;
    let (_, cache_migrated) = CacheDb::open_with_migration_status(&layout.cache_db)?;
    let migration =
        crate::text_state_store::run_startup_migration(data_dir, &main_db, !metadata_created)
            .map_err(|error| StartupError::Migration(error.to_string()))?;
    let legacy_catalog_error = crate::legacy_catalog::remove_legacy_catalog(data_dir).err();
    let effective_config = crate::config::load_runtime_effective_config(data_dir)
        .map_err(|error| StartupError::Config(error.to_string()))?;
    // Record the data dir and reload its TLS settings in one step. Reapplying
    // the snapshot loaded above could overwrite a newer reload from another
    // entry point and drop extra CAs or an invalid-CA error.
    crate::tls_policy::set_config_data_dir(data_dir);
    let tls_error = crate::tls_policy::extra_ca_error();
    let distdir_migration =
        crate::config::migrate_downloads_to_distdir(data_dir, &effective_config)
            .map_err(|error| StartupError::Config(error.to_string()))?;
    let runtime_dirs = effective_config.runtime_directories();
    fs::create_dir_all(&runtime_dirs.distdir)?;
    fs::create_dir_all(&runtime_dirs.portage_tmpdir)?;
    fs::create_dir_all(&runtime_dirs.portage_logdir)?;
    let mut diagnostics = Vec::new();
    if let Err(error) = crate::local_settings::local_node_id(data_dir) {
        diagnostics.push(diagnostic("peer.identity_unavailable", error.to_string()));
    }
    if let Some(message) = tls_error {
        // Keep startup usable so the configuration can be repaired; HTTPS
        // connections fail with the same message until then.
        diagnostics.push(diagnostic("config.tls_extra_ca_certs_invalid", message));
    }
    if !distdir_migration.skipped {
        diagnostics.push(diagnostic(
            "storage.distdir_migrated",
            format!(
                "Migrated {} file(s) from downloads/ to {} ({} existing skipped)",
                distdir_migration.migrated_files.len(),
                distdir_migration.destination.display(),
                distdir_migration.skipped_existing.len()
            ),
        ));
    }
    if let Some(message) = legacy_catalog_error {
        diagnostics.push(diagnostic(
            "repository.legacy_catalog_cleanup_failed",
            message,
        ));
    }
    if main_migrated {
        diagnostics.push(diagnostic(
            "storage.main_migrations_applied",
            "Main storage schema migrations were applied",
        ));
    }
    if cache_migrated {
        diagnostics.push(diagnostic(
            "storage.cache_migrations_applied",
            "Cache storage schema migrations were applied",
        ));
    }
    if !migration.skipped {
        diagnostics.push(diagnostic(
            "storage.text_state_migrated",
            "Migrated user state from main.db to Portage-style text state",
        ));
    }
    Ok(BootstrapStatus {
        lifecycle: if !main_created
            && !cache_created
            && !repo_created
            && !rc_created
            && !metadata_created
            && !main_migrated
            && !cache_migrated
        {
            BootstrapLifecycle::AlreadyInitialized
        } else {
            BootstrapLifecycle::Initialized
        },
        data_dir: layout.root,
        main_db: DatabaseStatus {
            path: layout.main_db,
            contract_version: MAIN_STORAGE_CONTRACT_VERSION,
            created_this_call: main_created,
        },
        cache_db: DatabaseStatus {
            path: layout.cache_db,
            contract_version: CACHE_STORAGE_CONTRACT_VERSION,
            created_this_call: cache_created,
        },
        repo: layout.repository_root,
        rc: layout.runtime_config_root,
        repo_metadata,
        distdir: runtime_dirs.distdir,
        portage_tmpdir: runtime_dirs.portage_tmpdir,
        portage_logdir: runtime_dirs.portage_logdir,
        diagnostics,
    })
}

pub fn startup(
    data_dir: &Path,
    inventory: InstalledInventory,
) -> Result<StartupSnapshot, StartupError> {
    validate_installed_inventory(&inventory)
        .map_err(|error| StartupError::Inventory(error.to_string()))?;
    let bootstrap = bootstrap_data_dir(data_dir)?;
    if !inventory.items.is_empty() {
        let _ = crate::device_inventory::save_installed_inventory(data_dir, &inventory);
    }
    let db = MainDb::open(&bootstrap.main_db.path)?;
    crate::autogen::recover_autogen_transactions(data_dir, &db)
        .map_err(|error| StartupError::Inventory(error.to_string()))?;
    let cache_db = CacheDb::open(&bootstrap.cache_db.path)?;
    let stored_repositories: Vec<StoredRepository> =
        crate::text_state_store::list_repositories(data_dir)
            .map_err(|error| StartupError::Migration(error.to_string()))?
            .into_iter()
            .map(Into::into)
            .collect();
    let repositories = stored_repositories.iter().map(repository_dto).collect();
    let (tracked_packages, unresolved) =
        crate::text_state_store::list_tracked_packages_with_bindings(data_dir)
            .map_err(|error| StartupError::Migration(error.to_string()))?;
    let setup = derive_setup_status_cache_only(data_dir, &db, &cache_db, &inventory)
        .map_err(|error| StartupError::Inventory(error.to_string()))?;
    let apps: Vec<_> = tracked_packages
        .into_iter()
        .filter(|p| p.enabled)
        .map(|package| {
            app_summary(
                data_dir,
                &stored_repositories,
                &inventory,
                package,
                &unresolved,
            )
        })
        .collect();
    let update_count = apps
        .iter()
        .filter(|app| app.update_status == UpdateStatus::Available)
        .count();
    Ok(StartupSnapshot {
        format: STARTUP_SNAPSHOT_FORMAT.to_owned(),
        version: STARTUP_SNAPSHOT_VERSION,
        bootstrap,
        setup,
        repositories,
        apps,
        update_count,
        diagnostics: vec![],
    })
}

fn repository_dto(repo: &StoredRepository) -> StartupRepository {
    StartupRepository {
        id: repo.id.to_string(),
        name: repo.name.clone(),
        priority: repo.priority.value(),
        api_version: repo.api_version.clone(),
        path: repo.path.clone(),
        revision: repo.revision.clone(),
    }
}

fn diagnostic(code: &str, message: impl Into<String>) -> StartupDiagnostic {
    StartupDiagnostic {
        code: code.into(),
        message: message.into(),
        details: None,
        severity: None,
    }
}

#[cfg_attr(not(feature = "lua"), allow(unused_mut, unused_variables))]
pub(crate) fn app_summary(
    data_dir: &Path,
    repositories: &[StoredRepository],
    inventory: &InstalledInventory,
    tracked: StoredTrackedPackage,
    unresolved: &crate::legacy_room::UnresolvedBindings,
) -> StartupAppSummary {
    let mut diagnostics = Vec::new();
    let bound = tracked
        .repository_id
        .as_ref()
        .filter(|id| !unresolved.contains(&tracked.package_id, id));
    #[cfg(feature = "lua")]
    let repository = match bound {
        Some(id) => repositories.iter().find(|repo| &repo.id == id),
        None if tracked.package_resolution
            == StoredPackageResolution::OfficialRepositoryPackage =>
        {
            repositories
                .iter()
                .filter(|repository| {
                    let root = repository
                        .path
                        .as_ref()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| data_dir.join("repo").join(repository.id.as_str()));
                    RepositoryPackageDirectoryLayout::load(&root)
                        .ok()
                        .is_some_and(|layout| layout.package(&tracked.package_id).is_some())
                })
                .max_by(|left, right| {
                    left.priority
                        .cmp(&right.priority)
                        .then_with(|| right.id.as_str().cmp(left.id.as_str()))
                })
        }
        None => None,
    };
    #[cfg(not(feature = "lua"))]
    let repository = bound.and_then(|id| repositories.iter().find(|repo| &repo.id == id));
    let resolved_repository_id = repository.map(|repository| repository.id.to_string());
    let mut name = None;
    let mut platforms = Vec::new();
    let mut installed_target = None;
    let mut warning = StartupWarning::default();
    let mut candidates = Vec::new();
    let mut builtin_version = true;
    let mut source_priority = Vec::new();

    #[cfg(feature = "lua")]
    if tracked.package_resolution == StoredPackageResolution::OfficialRepositoryPackage {
        if let Some(repository) = repository {
            let root = repository
                .path
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join("repo").join(repository.id.as_str()));
            let evaluated = (|| {
                let layout = RepositoryPackageDirectoryLayout::load_configured(&root)
                    .map_err(|e| e.to_string())?;
                let package = layout.package(&tracked.package_id).ok_or_else(|| {
                    format!("package {} is absent from repository", tracked.package_id)
                })?;
                let metadata = layout
                    .package_metadata(package)
                    .map_err(|e| e.to_string())?;
                // Identity and labels are static metadata, not permission-gated Lua results.
                name = metadata.display_name.clone();
                platforms = metadata.platforms.clone();
                installed_target = Some(target_dto(&getter_core::lua::metadata_installed_target(
                    &metadata,
                )));
                let script = layout
                    .unambiguous_version_script(package)
                    .map_err(|e| e.to_string())?;
                warning.free_network = metadata
                    .permissions_for(&script.file_name)
                    .contains(&getter_core::repository::PackageLuaPermission::AllowFreeNetwork);
                evaluate_provider_backed_package(
                    data_dir,
                    &repository.id,
                    package,
                    &metadata,
                    script,
                    ProviderBackedPackageEvalConfig {
                        mode: ProviderCacheMode::CacheOnly,
                        fdroid_endpoint_id: None,
                        fdroid_endpoint_url: None,
                        fdroid_index_xml: None,
                        fdroid_catalog_transport: None,
                        github_endpoint_id: None,
                        github_api_base_url: None,
                        github_releases_json: None,
                        github_release_transport: None,
                        github_include_prereleases: false,
                        gitlab_releases_json: None,
                        gitlab_release_transport: None,
                        coolapk_detail_json: None,
                        coolapk_detail_transport: None,
                        coolapk_history_json: None,
                        coolapk_offline_fixtures: false,
                        google_play_bridge: None,
                        lsposed_modules_json: None,
                        lsposed_catalog_transport: None,
                    },
                )
                .map(|result| result.package)
                .map_err(|e| e.to_string())
            })();
            match evaluated {
                Ok(resolved) => {
                    name = Some(resolved.name);
                    warning.free_network = resolved.permissions.free_network;
                    installed_target = resolved.installed.first().map(target_dto);
                    candidates = resolved.updates;
                    builtin_version = resolved.builtin_version;
                    source_priority = resolved.source_priority;
                }
                Err(message) => {
                    let cache_only_miss = !message
                        .contains(crate::permissions::PERMISSION_REQUIRED_PREFIX)
                        && (message.contains(CACHE_ONLY_MISS)
                            || message.contains("cache-only miss"));
                    if cache_only_miss {
                        // Nothing is cached yet because the package has not been
                        // checked online. This is a normal informational state.
                        // Keep the original error separately for debugging.
                        diagnostics.push(StartupDiagnostic {
                            code: "startup.provider_cache_miss".into(),
                            message: "Not checked yet".into(),
                            details: Some(message),
                            severity: Some("info".into()),
                        });
                    } else {
                        // Preserve the full error, including Lua tracebacks.
                        // Hiding technical details in the summary is the UI's job.
                        diagnostics.push(diagnostic(
                            if message.contains(crate::permissions::PERMISSION_REQUIRED_PREFIX) {
                                crate::permissions::PERMISSION_REQUIRED_CODE
                            } else {
                                "startup.package_eval_failed"
                            },
                            message,
                        ));
                    }
                }
            }
        } else {
            diagnostics.push(diagnostic(
                "startup.repository_missing",
                "Tracked official package has no resolvable repository",
            ));
        }
    } else {
        diagnostics.push(diagnostic(
            match tracked.package_resolution {
                StoredPackageResolution::GenerateLocalPackage => {
                    "startup.package_generation_required"
                }
                StoredPackageResolution::MissingPackageDefinition => "startup.package_missing",
                StoredPackageResolution::OfficialRepositoryPackage => unreachable!(),
            },
            format!(
                "Tracked package resolution is {}",
                tracked.package_resolution.as_str()
            ),
        ));
    }

    finish_app_summary(
        data_dir,
        tracked,
        resolved_repository_id,
        name,
        platforms,
        warning,
        installed_target,
        candidates,
        builtin_version,
        source_priority,
        diagnostics,
        inventory,
    )
}

#[cfg(feature = "lua")]
pub(crate) fn app_summary_from_resolved(
    data_dir: &Path,
    tracked: StoredTrackedPackage,
    repository_id: Option<String>,
    inventory: &InstalledInventory,
    resolved: getter_core::ResolvedPackage,
    platforms: Vec<String>,
) -> StartupAppSummary {
    let warning = StartupWarning {
        free_network: resolved.permissions.free_network,
    };
    finish_app_summary(
        data_dir,
        tracked,
        repository_id,
        Some(resolved.name),
        platforms,
        warning,
        resolved.installed.first().map(target_dto),
        resolved.updates,
        resolved.builtin_version,
        resolved.source_priority,
        Vec::new(),
        inventory,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_app_summary(
    data_dir: &Path,
    tracked: StoredTrackedPackage,
    resolved_repository_id: Option<String>,
    name: Option<String>,
    platforms: Vec<String>,
    warning: StartupWarning,
    installed_target: Option<StartupInstalledTarget>,
    candidates: Vec<getter_core::UpdateCandidate>,
    builtin_version: bool,
    source_priority: Vec<String>,
    mut diagnostics: Vec<StartupDiagnostic>,
    inventory: &InstalledInventory,
) -> StartupAppSummary {
    let candidates = filter_candidates_by_accept_keywords(
        data_dir,
        &tracked.package_id,
        resolved_repository_id.as_deref(),
        candidates,
        &mut diagnostics,
    );
    let installed_version = installed_target
        .as_ref()
        .and_then(|target| inventory_version(inventory, target));
    let installed_version_code = installed_target
        .as_ref()
        .and_then(|target| inventory_version_code(inventory, target));
    if installed_target.is_none() {
        diagnostics.push(diagnostic(
            "startup.installed_target_missing",
            "Package evaluation returned no installed target",
        ));
        diagnostics.push(diagnostic(
            "startup.installed_inventory_missing",
            "No installed target was available to match against inventory",
        ));
    }
    // A known installed target that is absent from the supplied inventory
    // simply means the app is not installed. That is a normal installable
    // state (`not_installed`), not a problem worth a diagnostic.

    let policy = UpdateSelectionPolicy {
        pin_version: tracked.pin_version.clone(),
        installed_version_code,
        invalid_version_regex: tracked.invalid_version_regex.clone(),
        include_version_regex: tracked.include_version_regex.clone(),
        builtin_version,
        source_priority: source_priority.clone(),
        ..Default::default()
    };
    let filter = policy.version_filter();
    let (merged_candidates, _) = getter_core::update::merge_and_sort_candidates(
        &candidates,
        &source_priority,
        &filter,
        builtin_version,
    );
    let result = check_updates_offline(
        tracked.package_id.clone(),
        installed_version.clone(),
        candidates,
        policy,
    )
    .ok();
    if let Some(ref r) = result {
        for msg in &r.version_diagnostics {
            diagnostics.push(diagnostic("startup.version_regex_invalid", msg.clone()));
        }
    }
    let latest_version = merged_candidates.first().map(|c| c.version.clone());
    let effective_installed_version = tracked
        .pin_version
        .clone()
        .or_else(|| installed_version.clone());
    let installed_version_spans = result
        .as_ref()
        .map(|r| r.installed_version_spans.clone())
        .unwrap_or_default();
    let latest_version_spans = result
        .as_ref()
        .map(|r| r.latest_version_spans.clone())
        .unwrap_or_default();
    // Mark-current-version semantics: when not installed, a marked version
    // (`pin_version`) acts as the local baseline instead of staying NotInstalled.
    let has_baseline = (installed_version.is_some() && installed_target.is_some())
        || tracked.pin_version.is_some();
    let update_status = if !has_baseline {
        UpdateStatus::NotInstalled
    } else {
        match result.as_ref().map(|r| r.status) {
            Some(UpdateCheckStatus::UpdateAvailable) => UpdateStatus::Available,
            Some(UpdateCheckStatus::UpToDate) => UpdateStatus::UpToDate,
            Some(UpdateCheckStatus::NoCandidates) | None => UpdateStatus::NoCandidates,
        }
    };
    StartupAppSummary {
        package_id: tracked.package_id.to_string(),
        repository_id: resolved_repository_id,
        name,
        platforms,
        favorite: tracked.favorite,
        pin_version: tracked.pin_version,
        invalid_version_regex: tracked.invalid_version_regex,
        include_version_regex: tracked.include_version_regex,
        installed_version_spans,
        latest_version_spans,
        installed_target,
        installed_version,
        effective_installed_version,
        latest_version,
        update_status,
        warning,
        diagnostics,
    }
}

#[cfg(feature = "lua")]
fn target_dto(target: &InstalledTarget) -> StartupInstalledTarget {
    match target {
        InstalledTarget::AndroidPackage { package_name } => StartupInstalledTarget {
            kind: "android_package".into(),
            id: package_name.clone(),
        },
        InstalledTarget::MagiskModule { module_id } => StartupInstalledTarget {
            kind: "magisk_module".into(),
            id: module_id.clone(),
        },
        InstalledTarget::Generic { id } => StartupInstalledTarget {
            kind: "generic".into(),
            id: id.clone(),
        },
    }
}

/// Filters update candidates according to `ACCEPT_KEYWORDS` (layered across
/// profile, `make.globals.lua`, `make.conf.lua`, `package.env`, and env)
/// plus `package.accept_keywords`.
///
/// Strictly preserves **C5**: `~beta`, `~prerelease`, and `live` stay distinct
/// (`live` is not gated by keyword aliases). On config/load failure, records a
/// `startup.accept_keywords_failed` diagnostic and fails closed to `stable`.
fn filter_candidates_by_accept_keywords(
    data_dir: &Path,
    package_id: &getter_core::PackageId,
    repository_id: Option<&str>,
    candidates: Vec<getter_core::UpdateCandidate>,
    diagnostics: &mut Vec<StartupDiagnostic>,
) -> Vec<getter_core::UpdateCandidate> {
    if candidates.is_empty() {
        return candidates;
    }
    let state_layout = TextStateLayout::new(data_dir);
    let accept_keywords = match AcceptKeywordsDocument::load_stack(
        &state_layout.package_keywords,
        &state_layout.package_accept_keywords,
    ) {
        Ok(doc) => Some(doc),
        Err(err) => {
            diagnostics.push(diagnostic(
                "startup.accept_keywords_failed",
                format!("Failed to load package.accept_keywords: {err}"),
            ));
            None
        }
    };
    let repo_id = repository_id.and_then(|id| getter_core::RepositoryId::new(id).ok());
    let mut config_error_reported = false;

    candidates
        .into_iter()
        .filter(|candidate| {
            let Some(keyword) = crate::world::keyword_for_channel_or_version(
                candidate.channel.as_deref(),
                &candidate.version,
            ) else {
                // `live` is its own independent channel per C5.
                return true;
            };
            let base_keywords = match crate::config::load_runtime_effective_config_for_package(
                data_dir,
                package_id,
                Some(&candidate.version),
                repo_id.as_ref(),
            ) {
                Ok(cfg) => cfg.accept_keywords,
                Err(err) => {
                    if !config_error_reported {
                        diagnostics.push(diagnostic(
                            "startup.accept_keywords_failed",
                            format!("Failed to load effective config for ACCEPT_KEYWORDS: {err}"),
                        ));
                        config_error_reported = true;
                    }
                    KeywordSet::default()
                }
            };
            let effective = match accept_keywords.as_ref() {
                Some(doc) => doc.evaluate(
                    base_keywords,
                    package_id,
                    Some(&candidate.version),
                    repo_id.as_ref(),
                ),
                None => base_keywords,
            };
            effective.accepts(keyword)
        })
        .collect()
}

fn inventory_version_code(
    inventory: &InstalledInventory,
    target: &StartupInstalledTarget,
) -> Option<i64> {
    inventory
        .items
        .iter()
        .find_map(|item| match (item, target.kind.as_str()) {
            (
                InstalledInventoryItem::AndroidPackage {
                    package_name,
                    version_code,
                    ..
                },
                "android_package",
            ) if package_name == &target.id => *version_code,
            _ => None,
        })
}

fn inventory_version(
    inventory: &InstalledInventory,
    target: &StartupInstalledTarget,
) -> Option<String> {
    inventory
        .items
        .iter()
        .find_map(|item| match (item, target.kind.as_str()) {
            (
                InstalledInventoryItem::AndroidPackage {
                    package_name,
                    version_name,
                    ..
                },
                "android_package",
            ) if package_name == &target.id => version_name.clone(),
            (
                InstalledInventoryItem::MagiskModule {
                    module_id,
                    version_name,
                    ..
                },
                "magisk_module",
            ) if module_id == &target.id => version_name.clone(),
            _ => None,
        })
}
