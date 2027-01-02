//! Operation-installed Lua provider host bindings.
//!
//! This module is an implementation bridge toward ADR-0012 provider-backed Lua
//! modules. It lets higher-level getter operations install host functions for
//! package evaluation without making `getter-core` depend on provider
//! cache/storage crates. The stable `getter.provider.*` bindings are now shared
//! by product runtime update checks and internal fixture-backed harness tests.

use crate::coolapk::{
    coolapk_detail_json, read_or_refresh_coolapk_detail, read_or_refresh_coolapk_history,
    CoolapkDetailTransport, CoolapkOperationError, UreqCoolapkTransport,
};
use crate::fdroid_catalog::{
    known_fdroid_endpoint_for_config, read_or_refresh_fdroid_catalog,
    read_or_refresh_fdroid_package_via_lua_conditional, resolve_fdroid_endpoint,
    FdroidCatalogOperationError, FdroidEndpointConfig, FDROID_PROVIDER_ID,
};
#[cfg(feature = "lua-provider-host-dev")]
use crate::github_releases::UreqGithubReleaseTransport;
use crate::github_releases::{
    read_or_refresh_github_releases, read_or_refresh_github_releases_from_transport_checked,
    GithubReleaseConfig, GithubReleaseOperationError, GithubReleaseTransport,
    DEFAULT_GITHUB_API_BASE_URL, GITHUB_ASSET_NOT_FOUND, GITHUB_PROVIDER_ID,
};
use crate::gitlab_releases::{
    read_or_refresh_gitlab_releases, GitlabReleaseConfig, GitlabReleaseOperationError,
    GitlabReleaseTransport, UreqGitlabReleaseTransport, DEFAULT_GITLAB_API_BASE_URL,
};
use crate::google_play::{
    google_play_status_diagnostic, google_play_update_candidates, registered_google_play_bridge,
    GooglePlayBridgeRequest, GooglePlayBridgeTransport, DEFAULT_GOOGLE_PLAY_ENDPOINT_ID,
    GOOGLE_PLAY_BRIDGE_FAILED, GOOGLE_PLAY_BRIDGE_UNAVAILABLE, GOOGLE_PLAY_PROVIDER_ID,
};
use crate::lsposed_repo::{
    fetch_lsposed_catalog, lsposed_permission_ids, read_or_refresh_lsposed_catalog,
    LsposedCatalogTransport, UreqLsposedCatalogTransport,
};
use crate::lua_runtime_hooks::load_runtime_hooks;
use crate::onboarding::FdroidCatalogTransport;
use crate::provider_cache::{
    ProviderCacheDiagnostic, ProviderCacheMode, ProviderCacheOperationError, ProviderCacheSource,
    PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1,
};
#[cfg(any(test, feature = "lua-provider-host-dev"))]
use getter_core::lua::evaluate_package_directory_script_with_host_bindings;
use getter_core::lua::{
    evaluate_package_directory_script_with_luaclass_and_host_bindings, LuaPackageError,
};
use getter_core::remediation::{SourceErrorInput, SourceRemediation};
#[cfg(feature = "lua-provider-host-dev")]
use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::repository::{
    PackageDirectory, PackageDirectoryMetadata, PackageLuaPermission, PackageVersionScript,
    RepositoryLoadError, PACKAGE_MANIFEST_FILE,
};
#[cfg(feature = "lua-provider-host-dev")]
use getter_core::PackageId;
use getter_core::UpdateCandidate;
use getter_core::{RepositoryId, ResolvedPackage};
use getter_providers::{
    github_release_update_candidates, gitlab_release_update_candidates, lsposed_module,
    lsposed_update_candidates_with_options, resolve_lsposed_endpoint, FdroidEndpoint,
    GithubAssetFilter, GithubProviderError, GithubRelease, GithubReleaseCandidateOptions,
    LsposedCandidateOptions, COOLAPK_API_BASE, COOLAPK_PROVIDER_ID, DEFAULT_GITLAB_WEB_BASE_URL,
    GITLAB_PROVIDER_ID, LSPOSED_BACKUP_MODULES_URL, LSPOSED_PROVIDER_ID,
};
use getter_storage::{CacheDb, StorageError};
#[cfg(feature = "lua-provider-host-dev")]
use getter_storage::{MainDb, StoredRepository};
use mlua::{Lua, Table, Value as LuaValue};
#[cfg(feature = "lua-provider-host-dev")]
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha512};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

#[derive(Debug, thiserror::Error)]
pub enum LuaProviderHostOperationError {
    #[error("invalid Lua provider-host request: {0}")]
    InvalidRequest(String),
    #[error("storage operation failed: {0}")]
    Storage(#[from] StorageError),
    #[error("repository operation failed: {0}")]
    Repository(#[from] RepositoryLoadError),
    #[error("package evaluation failed: {0}")]
    PackageEval(#[from] LuaPackageError),
    #[error("package evaluation failed: {source}")]
    PackageEvalWithRemediation {
        #[source]
        source: LuaPackageError,
        remediation: Box<SourceRemediation>,
    },
    #[error("F-Droid provider operation failed: {0}")]
    Fdroid(#[from] FdroidCatalogOperationError),
    #[error("GitHub provider operation failed: {0}")]
    Github(#[from] GithubReleaseOperationError),
    #[error("GitHub provider normalization failed: {0}")]
    GithubProvider(#[from] GithubProviderError),
    #[error("GitLab provider operation failed: {0}")]
    Gitlab(#[from] GitlabReleaseOperationError),
    #[error("CoolApk provider operation failed: {0}")]
    Coolapk(#[from] CoolapkOperationError),
    #[error("Lua provider-host response serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("failed to read package Manifest at {path}: {source}")]
    ReadManifest {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid package Manifest at {path}: {reason}")]
    InvalidManifest { path: PathBuf, reason: String },
    #[error("{}", crate::permissions::format_permission_required(&.0.missing))]
    Permission(crate::permissions::PermissionRequired),
}

impl LuaProviderHostOperationError {
    pub fn remediation(&self) -> Option<&SourceRemediation> {
        match self {
            Self::PackageEvalWithRemediation { remediation, .. } => Some(remediation.as_ref()),
            _ => None,
        }
    }
}

const FDROID_PACKAGE_NOT_FOUND: &str = "provider.fdroid.package_not_found";
const PROVIDER_RESPONSE_NOT_IN_MANIFEST: &str = "package.provider.response_not_in_manifest";
const PROVIDER_CACHE_PROVENANCE_MISSING: &str = "package.provider.cache_provenance_missing";
const DEFAULT_GITHUB_ENDPOINT_ID: &str = "github";

/// Evaluates a package with a fixture-backed F-Droid catalog host binding.
///
/// This is a development/provider-host tracer, not the stable package-eval or
/// product update-check API. Repository packages can exercise repository-local
/// or built-in `luaclass/` modules while catalog parsing/cache behavior stays
/// in `getter-operations`.
#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
pub fn fdroid_package_eval_json(
    data_dir: &Path,
    request_json: &str,
) -> Result<Value, LuaProviderHostOperationError> {
    let request: FdroidPackageEvalRequest = serde_json::from_str(request_json)
        .map_err(|source| LuaProviderHostOperationError::InvalidRequest(source.to_string()))?;
    let mode = provider_cache_mode(request.mode.as_deref())?;
    let endpoint = resolve_fdroid_endpoint(
        request.endpoint_id.as_deref(),
        request.endpoint_url.as_deref(),
    )
    .map_err(LuaProviderHostOperationError::InvalidRequest)?;
    let main_db = MainDb::open(data_dir.join("main.db"))?;
    let repository = find_repository(data_dir, &request.repository_id)?;
    let repository_path = repo_path(&repository)?;
    let layout = RepositoryPackageDirectoryLayout::load(&repository_path)?;
    let package_directory = layout.package(&request.package_id).ok_or_else(|| {
        LuaProviderHostOperationError::InvalidRequest(format!(
            "package '{}' was not found in repository '{}'",
            request.package_id, request.repository_id
        ))
    })?;
    let metadata = layout.package_metadata(package_directory)?;
    let script = layout.unambiguous_version_script(package_directory)?;
    enforce_script_permissions(data_dir, metadata.permissions_for(&script.file_name))?;
    let provider_calls = Rc::new(RefCell::new(Vec::new()));
    let cache_db_path = data_dir.join("cache.db");
    let index_xml = request.index_xml;
    let package = map_package_eval(evaluate_package_directory_script_with_host_bindings(
        &repository.id,
        package_directory,
        &metadata,
        script,
        {
            let provider_calls = Rc::clone(&provider_calls);
            move |lua| {
                install_fdroid_dev_host(
                    lua,
                    FdroidDevHostConfig {
                        cache_db_path,
                        endpoint,
                        mode,
                        index_xml,
                        provider_calls,
                    },
                )
            }
        },
    ))?;
    let package = serde_json::to_value(package)?;

    Ok(json!({
        "operation": "fdroid.package_eval.fixture",
        "package": package,
        "provider_calls": provider_calls.borrow().clone(),
    }))
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct FdroidPackageEvalRequest {
    repository_id: RepositoryId,
    package_id: PackageId,
    #[serde(default)]
    endpoint_id: Option<String>,
    #[serde(default)]
    endpoint_url: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    index_xml: Option<String>,
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
struct FdroidDevHostConfig {
    cache_db_path: PathBuf,
    endpoint: FdroidEndpointConfig,
    mode: ProviderCacheMode,
    index_xml: Option<String>,
    provider_calls: Rc<RefCell<Vec<Value>>>,
}

#[derive(Clone)]
struct FdroidProviderHostConfig {
    cache_db_path: PathBuf,
    endpoint: FdroidEndpointConfig,
    mode: ProviderCacheMode,
    index_xml: Option<String>,
    /// Live signed-index transport used on cache miss when no fixture body is
    /// installed. `None` keeps the host fixture/cache only.
    catalog_transport: Option<Rc<dyn FdroidCatalogTransport>>,
    manifest: Option<PackageManifest>,
}

/// Evaluates a package with a fixture-backed GitHub release host binding.
///
/// This is a development/provider-host tracer, not the stable package-eval or
/// product update-check API. Repository packages can exercise repository-local
/// or built-in `luaclass/` modules while release parsing/cache behavior stays
/// in `getter-operations`.
#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
pub fn github_package_eval_json(
    data_dir: &Path,
    request_json: &str,
) -> Result<Value, LuaProviderHostOperationError> {
    let request: GithubPackageEvalRequest = serde_json::from_str(request_json)
        .map_err(|source| LuaProviderHostOperationError::InvalidRequest(source.to_string()))?;
    let mode = provider_cache_mode(request.mode.as_deref())?;
    let endpoint_id = request
        .endpoint_id
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_ENDPOINT_ID.to_owned());
    let api_base_url = request
        .api_base_url
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE_URL.to_owned());
    let main_db = MainDb::open(data_dir.join("main.db"))?;
    let repository = find_repository(data_dir, &request.repository_id)?;
    let repository_path = repo_path(&repository)?;
    let layout = RepositoryPackageDirectoryLayout::load(&repository_path)?;
    let package_directory = layout.package(&request.package_id).ok_or_else(|| {
        LuaProviderHostOperationError::InvalidRequest(format!(
            "package '{}' was not found in repository '{}'",
            request.package_id, request.repository_id
        ))
    })?;
    let metadata = layout.package_metadata(package_directory)?;
    let script = layout.unambiguous_version_script(package_directory)?;
    enforce_script_permissions(data_dir, metadata.permissions_for(&script.file_name))?;
    let provider_calls = Rc::new(RefCell::new(Vec::new()));
    let cache_db_path = data_dir.join("cache.db");
    let default_include_prereleases = request.include_prereleases;
    let releases_json = request.releases_json;
    let package = map_package_eval(evaluate_package_directory_script_with_host_bindings(
        &repository.id,
        package_directory,
        &metadata,
        script,
        {
            let provider_calls = Rc::clone(&provider_calls);
            move |lua| {
                install_github_dev_host(
                    lua,
                    GithubDevHostConfig {
                        cache_db_path,
                        endpoint_id,
                        api_base_url,
                        mode,
                        releases_json,
                        default_include_prereleases,
                        provider_calls,
                    },
                )
            }
        },
    ))?;
    let package = serde_json::to_value(package)?;

    Ok(json!({
        "operation": "github.package_eval.fixture",
        "package": package,
        "provider_calls": provider_calls.borrow().clone(),
    }))
}

/// Evaluates a package with the fixture-backed stable `getter.provider.*` host.
///
/// This is an internal Slice 1 harness for ADR-0012 provider host API v1. It
/// installs the stable namespace and runtime hooks, but still uses fixture data
/// and remains hidden from CLI/native/Flutter product APIs.
#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
pub fn stable_provider_package_eval_json(
    data_dir: &Path,
    request_json: &str,
) -> Result<Value, LuaProviderHostOperationError> {
    let request: StableProviderPackageEvalRequest = serde_json::from_str(request_json)
        .map_err(|source| LuaProviderHostOperationError::InvalidRequest(source.to_string()))?;
    let mode = provider_cache_mode(request.mode.as_deref())?;
    let main_db = MainDb::open(data_dir.join("main.db"))?;
    let repository = find_repository(data_dir, &request.repository_id)?;
    let repository_path = repo_path(&repository)?;
    let layout = RepositoryPackageDirectoryLayout::load(&repository_path)?;
    let package_directory = layout.package(&request.package_id).ok_or_else(|| {
        LuaProviderHostOperationError::InvalidRequest(format!(
            "package '{}' was not found in repository '{}'",
            request.package_id, request.repository_id
        ))
    })?;
    let metadata = layout.package_metadata(package_directory)?;
    let script = layout.unambiguous_version_script(package_directory)?;
    let result = evaluate_provider_backed_package(
        data_dir,
        &repository.id,
        package_directory,
        &metadata,
        script,
        ProviderBackedPackageEvalConfig {
            mode,
            fdroid_endpoint_id: request.fdroid_endpoint_id,
            fdroid_endpoint_url: request.fdroid_endpoint_url,
            fdroid_index_xml: request.fdroid_index_xml,
            github_endpoint_id: request.github_endpoint_id,
            github_api_base_url: request.github_api_base_url,
            github_releases_json: request.github_releases_json,
            github_include_prereleases: request.github_include_prereleases,
            gitlab_releases_json: request.gitlab_releases_json,
            gitlab_release_transport: None,
            coolapk_detail_json: request.coolapk_detail_json,
            coolapk_detail_transport: None,
            coolapk_history_json: request.coolapk_history_json,
            coolapk_offline_fixtures: true,
            lsposed_modules_json: request.lsposed_modules_json,
            lsposed_catalog_transport: None,
            google_play_bridge: None,
            github_release_transport: Some(Rc::new(UreqGithubReleaseTransport::with_data_dir(
                data_dir,
            ))),
            fdroid_catalog_transport: None,
        },
    )?;
    let package = serde_json::to_value(result.package)?;

    Ok(json!({
        "operation": "provider.package_eval.fixture",
        "package": package,
        "provider_calls": result.provider_calls,
        "runtime_hooks": result.runtime_hooks,
    }))
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct StableProviderPackageEvalRequest {
    repository_id: RepositoryId,
    package_id: PackageId,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    fdroid_endpoint_id: Option<String>,
    #[serde(default)]
    fdroid_endpoint_url: Option<String>,
    #[serde(default)]
    fdroid_index_xml: Option<String>,
    #[serde(default)]
    github_endpoint_id: Option<String>,
    #[serde(default)]
    github_api_base_url: Option<String>,
    #[serde(default)]
    github_releases_json: Option<String>,
    #[serde(default)]
    github_include_prereleases: bool,
    #[serde(default)]
    gitlab_releases_json: Option<String>,
    #[serde(default)]
    coolapk_detail_json: Option<String>,
    #[serde(default)]
    coolapk_history_json: Option<String>,
    #[serde(default)]
    lsposed_modules_json: Option<String>,
}

struct StableProviderHostEvalConfig {
    fdroid: FdroidProviderHostConfig,
    github: GithubProviderHostConfig,
    gitlab: GitlabProviderHostConfig,
    coolapk: CoolapkProviderHostConfig,
    google_play: GooglePlayProviderHostConfig,
    lsposed: LsposedProviderHostConfig,
    lua_http: crate::lua_http_host::LuaHttpHostConfig,
    github_prefer_host_provider: bool,
    gitlab_prefer_host_provider: bool,
    provider_calls: Rc<RefCell<Vec<Value>>>,
    runtime_hooks: Rc<RefCell<Vec<PathBuf>>>,
}

fn evaluate_with_stable_provider_host(
    data_dir: &Path,
    repository_id: &RepositoryId,
    package: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    luaclass_dir_override: Option<&Path>,
    config: StableProviderHostEvalConfig,
) -> Result<ResolvedPackage, LuaProviderHostOperationError> {
    map_package_eval(
        evaluate_package_directory_script_with_luaclass_and_host_bindings(
            repository_id,
            package,
            metadata,
            script,
            luaclass_dir_override,
            move |lua| {
                let lua_trace_state = Rc::clone(&config.lua_http.state);
                install_stable_provider_host(
                    lua,
                    config.fdroid,
                    config.github,
                    config.gitlab,
                    config.coolapk,
                    config.google_play,
                    config.lsposed,
                    config.lua_http,
                    config.github_prefer_host_provider,
                    config.gitlab_prefer_host_provider,
                )?;
                *config.runtime_hooks.borrow_mut() = load_runtime_hooks(lua, data_dir)?;
                install_provider_call_trace(
                    lua,
                    Rc::clone(&config.provider_calls),
                    Rc::clone(&lua_trace_state),
                )?;
                Ok(())
            },
        ),
    )
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct GithubPackageEvalRequest {
    repository_id: RepositoryId,
    package_id: PackageId,
    #[serde(default)]
    endpoint_id: Option<String>,
    #[serde(default)]
    api_base_url: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    releases_json: Option<String>,
    #[serde(default)]
    include_prereleases: bool,
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
struct GithubDevHostConfig {
    cache_db_path: PathBuf,
    endpoint_id: String,
    api_base_url: String,
    mode: ProviderCacheMode,
    releases_json: Option<String>,
    default_include_prereleases: bool,
    provider_calls: Rc<RefCell<Vec<Value>>>,
}

#[derive(Clone)]
struct GithubProviderHostConfig {
    cache_db_path: PathBuf,
    endpoint_id: String,
    api_base_url: String,
    mode: ProviderCacheMode,
    releases_json: Option<String>,
    release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    default_include_prereleases: bool,
    manifest: Option<PackageManifest>,
    remediation: Rc<RefCell<Option<SourceRemediation>>>,
}

#[derive(Clone)]
pub(crate) struct ProviderBackedPackageEvalConfig {
    pub(crate) mode: ProviderCacheMode,
    pub(crate) fdroid_endpoint_id: Option<String>,
    pub(crate) fdroid_endpoint_url: Option<String>,
    pub(crate) fdroid_index_xml: Option<String>,
    /// Live F-Droid signed-index transport for cache misses. `None` disables
    /// live refresh (fixture/cache only).
    pub(crate) fdroid_catalog_transport: Option<Rc<dyn FdroidCatalogTransport>>,
    pub(crate) github_endpoint_id: Option<String>,
    pub(crate) github_api_base_url: Option<String>,
    pub(crate) github_releases_json: Option<String>,
    pub(crate) github_release_transport: Option<Rc<dyn GithubReleaseTransport>>,
    pub(crate) github_include_prereleases: bool,
    pub(crate) gitlab_releases_json: Option<String>,
    pub(crate) gitlab_release_transport: Option<Rc<dyn GitlabReleaseTransport>>,
    pub(crate) coolapk_detail_json: Option<String>,
    pub(crate) coolapk_detail_transport: Option<Rc<dyn CoolapkDetailTransport>>,
    /// Fixture history body for the offline fixture harness.
    pub(crate) coolapk_history_json: Option<String>,
    /// Set by the offline fixture harness: never contact CoolApk for history
    /// through the default live transport (cached or fixture history only).
    pub(crate) coolapk_offline_fixtures: bool,
    /// Test override for the Google Play host bridge. `None` uses the bridge
    /// registered with `register_google_play_bridge`, if any.
    pub(crate) google_play_bridge: Option<std::sync::Arc<dyn GooglePlayBridgeTransport>>,
    /// Fixture modules.json body for the offline fixture harness.
    pub(crate) lsposed_modules_json: Option<String>,
    /// LSPosed modules.json transport for cache misses. None uses the default
    /// live transport.
    pub(crate) lsposed_catalog_transport: Option<Rc<dyn LsposedCatalogTransport>>,
}

#[derive(Clone)]
struct CoolapkProviderHostConfig {
    cache_db_path: PathBuf,
    mode: ProviderCacheMode,
    detail_json: Option<String>,
    detail_transport: Option<Rc<dyn CoolapkDetailTransport>>,
    history_json: Option<String>,
    offline_fixtures: bool,
    manifest: Option<PackageManifest>,
}

#[derive(Clone)]
struct GooglePlayProviderHostConfig {
    data_dir: PathBuf,
    bridge: Option<std::sync::Arc<dyn GooglePlayBridgeTransport>>,
}

impl GooglePlayProviderHostConfig {
    fn available_bridge(&self) -> Option<std::sync::Arc<dyn GooglePlayBridgeTransport>> {
        self.bridge
            .clone()
            .or_else(registered_google_play_bridge)
            .filter(|bridge| bridge.is_available())
    }
}

#[derive(Clone)]
struct LsposedProviderHostConfig {
    cache_db_path: PathBuf,
    mode: ProviderCacheMode,
    modules_json: Option<String>,
    catalog_transport: Option<Rc<dyn LsposedCatalogTransport>>,
    manifest: Option<PackageManifest>,
}

#[derive(Clone)]
struct GitlabProviderHostConfig {
    cache_db_path: PathBuf,
    mode: ProviderCacheMode,
    releases_json: Option<String>,
    release_transport: Option<Rc<dyn GitlabReleaseTransport>>,
    manifest: Option<PackageManifest>,
    remediation: Rc<RefCell<Option<SourceRemediation>>>,
}

pub(crate) struct ProviderBackedPackageEvalResult {
    pub(crate) package: ResolvedPackage,
    pub(crate) provider_calls: Vec<Value>,
    pub(crate) runtime_hooks: Vec<PathBuf>,
    pub(crate) remediation: Option<SourceRemediation>,
}

pub(crate) fn evaluate_provider_backed_package(
    data_dir: &Path,
    repository_id: &RepositoryId,
    package_directory: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    config: ProviderBackedPackageEvalConfig,
) -> Result<ProviderBackedPackageEvalResult, LuaProviderHostOperationError> {
    evaluate_provider_backed_package_with_luaclass(
        data_dir,
        repository_id,
        package_directory,
        metadata,
        script,
        None,
        config,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_provider_backed_package_with_luaclass(
    data_dir: &Path,
    repository_id: &RepositoryId,
    package_directory: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    luaclass_dir_override: Option<&Path>,
    config: ProviderBackedPackageEvalConfig,
) -> Result<ProviderBackedPackageEvalResult, LuaProviderHostOperationError> {
    evaluate_provider_backed_package_with_luaclass_and_http(
        data_dir,
        repository_id,
        package_directory,
        metadata,
        script,
        luaclass_dir_override,
        config,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_provider_backed_package_with_luaclass_and_http(
    data_dir: &Path,
    repository_id: &RepositoryId,
    package_directory: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    luaclass_dir_override: Option<&Path>,
    config: ProviderBackedPackageEvalConfig,
    lua_http_transport: Option<Rc<dyn crate::lua_http_host::LuaHttpTransport>>,
) -> Result<ProviderBackedPackageEvalResult, LuaProviderHostOperationError> {
    let fdroid_endpoint = resolve_fdroid_endpoint(
        config.fdroid_endpoint_id.as_deref(),
        config.fdroid_endpoint_url.as_deref(),
    )
    .map_err(LuaProviderHostOperationError::InvalidRequest)?;
    let github_endpoint_id = config
        .github_endpoint_id
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_ENDPOINT_ID.to_owned());
    let github_api_base_url = config
        .github_api_base_url
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE_URL.to_owned());
    enforce_script_permissions(data_dir, metadata.permissions_for(&script.file_name))?;
    let allow_free_network = metadata
        .permissions_for(&script.file_name)
        .contains(&PackageLuaPermission::AllowFreeNetwork);
    let manifest = if allow_free_network {
        None
    } else {
        Some(PackageManifest::load(
            package_directory.path.join(PACKAGE_MANIFEST_FILE),
        )?)
    };
    let github_has_live_default = config
        .github_release_transport
        .as_ref()
        .is_some_and(|t| t.is_live_default_transport());
    let gitlab_has_live_default = config
        .gitlab_release_transport
        .as_ref()
        .is_some_and(|t| t.is_live_default_transport());
    let effective_lua_http_transport = lua_http_transport.or_else(|| {
        if github_has_live_default || gitlab_has_live_default {
            Some(
                Rc::new(crate::lua_http_host::UreqLuaHttpTransport::with_data_dir(
                    data_dir,
                )) as Rc<dyn crate::lua_http_host::LuaHttpTransport>,
            )
        } else {
            None
        }
    });
    let cache_only = config.mode == ProviderCacheMode::CacheOnly;
    let lua_available = effective_lua_http_transport.is_some() || cache_only;
    let github_prefer_host_provider = !lua_available
        || config.github_releases_json.is_some()
        || (config.github_release_transport.is_some() && !github_has_live_default);
    let gitlab_prefer_host_provider = !lua_available
        || config.gitlab_releases_json.is_some()
        || (config.gitlab_release_transport.is_some() && !gitlab_has_live_default);
    let remediation: Rc<RefCell<Option<SourceRemediation>>> = Rc::new(RefCell::new(None));
    let lua_http_state = Rc::new(crate::lua_http_host::LuaHttpHostState::default());
    *lua_http_state.remediation.borrow_mut() = Some(Rc::clone(&remediation));
    let lua_http_config = crate::lua_http_host::LuaHttpHostConfig {
        cache_db_path: data_dir.join("cache.db"),
        mode: config.mode,
        transport: effective_lua_http_transport,
        allow_free_network,
        github_endpoint_id: github_endpoint_id.clone(),
        github_api_base_url: github_api_base_url.clone(),
        manifest: manifest.as_ref().map(|m| m.0.clone()),
        cache_scope: format!(
            "{:?}:{}:{}",
            repository_id, package_directory.id, script.file_name
        ),
        state: lua_http_state,
    };
    let provider_calls = Rc::new(RefCell::new(Vec::new()));
    let runtime_hooks = Rc::new(RefCell::new(Vec::new()));
    let eval_outcome = evaluate_with_stable_provider_host(
        data_dir,
        repository_id,
        package_directory,
        metadata,
        script,
        luaclass_dir_override,
        StableProviderHostEvalConfig {
            fdroid: FdroidProviderHostConfig {
                cache_db_path: data_dir.join("cache.db"),
                endpoint: fdroid_endpoint,
                mode: config.mode,
                index_xml: config.fdroid_index_xml,
                catalog_transport: config.fdroid_catalog_transport,
                manifest: manifest.clone(),
            },
            github: GithubProviderHostConfig {
                cache_db_path: data_dir.join("cache.db"),
                endpoint_id: github_endpoint_id,
                api_base_url: github_api_base_url,
                mode: config.mode,
                releases_json: config.github_releases_json,
                release_transport: config.github_release_transport,
                default_include_prereleases: config.github_include_prereleases,
                manifest: manifest.clone(),
                remediation: Rc::clone(&remediation),
            },
            gitlab: GitlabProviderHostConfig {
                cache_db_path: data_dir.join("cache.db"),
                mode: config.mode,
                releases_json: config.gitlab_releases_json,
                release_transport: config.gitlab_release_transport,
                manifest: manifest.clone(),
                remediation: Rc::clone(&remediation),
            },
            google_play: GooglePlayProviderHostConfig {
                data_dir: data_dir.to_path_buf(),
                bridge: config.google_play_bridge,
            },
            coolapk: CoolapkProviderHostConfig {
                cache_db_path: data_dir.join("cache.db"),
                mode: config.mode,
                detail_json: config.coolapk_detail_json,
                detail_transport: config.coolapk_detail_transport,
                history_json: config.coolapk_history_json,
                offline_fixtures: config.coolapk_offline_fixtures,
                manifest: manifest.clone(),
            },
            lsposed: LsposedProviderHostConfig {
                cache_db_path: data_dir.join("cache.db"),
                mode: config.mode,
                modules_json: config.lsposed_modules_json,
                catalog_transport: config.lsposed_catalog_transport,
                manifest,
            },
            lua_http: lua_http_config,
            github_prefer_host_provider,
            gitlab_prefer_host_provider,
            provider_calls: Rc::clone(&provider_calls),
            runtime_hooks: Rc::clone(&runtime_hooks),
        },
    );
    let captured_remediation = remediation.borrow().clone();
    let package = match eval_outcome {
        Ok(package) => package,
        Err(LuaProviderHostOperationError::PackageEval(source)) => {
            if let Some(rem) = captured_remediation {
                return Err(LuaProviderHostOperationError::PackageEvalWithRemediation {
                    source,
                    remediation: Box::new(rem),
                });
            }
            return Err(LuaProviderHostOperationError::PackageEval(source));
        }
        Err(other) => return Err(other),
    };

    let provider_calls = provider_calls.borrow().clone();
    let runtime_hooks = runtime_hooks.borrow().clone();
    Ok(ProviderBackedPackageEvalResult {
        package,
        provider_calls,
        runtime_hooks,
        remediation: captured_remediation,
    })
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
fn install_fdroid_dev_host(lua: &Lua, config: FdroidDevHostConfig) -> mlua::Result<()> {
    let provider_config = FdroidProviderHostConfig {
        cache_db_path: config.cache_db_path.clone(),
        endpoint: config.endpoint.clone(),
        mode: config.mode,
        index_xml: config.index_xml.clone(),
        catalog_transport: None,
        manifest: None,
    };
    let provider_calls = Rc::clone(&config.provider_calls);
    let update_candidates = lua.create_function(move |lua, spec: Table| {
        let result = fdroid_update_candidates_envelope(lua, spec, provider_config.clone())?;
        provider_calls
            .borrow_mut()
            .push(provider_call_from_envelope(&result)?);
        Ok(result)
    })?;

    let globals = lua.globals();
    let getter = nested_table(lua, globals.clone(), "getter")?;
    let provider = nested_table(lua, getter, "provider")?;
    let fdroid_table = nested_table(lua, provider, "fdroid")?;
    fdroid_table.set("update_candidates", update_candidates.clone())?;

    let getter_builtin = nested_table(lua, globals.clone(), "getter_builtin")?;
    let builtin_provider = nested_table(lua, getter_builtin, "provider")?;
    let builtin_fdroid = nested_table(lua, builtin_provider, "fdroid")?;
    builtin_fdroid.set("update_candidates", update_candidates.clone())?;

    let host = lua.create_table()?;
    host.set(
        "fdroid_update_candidates",
        lua.create_function(move |_, spec: Table| {
            let result: Table = update_candidates.call(spec)?;
            envelope_candidates(result)
        })?,
    )?;
    globals.set("getter_dev", host)
}

struct FdroidUpdateHostRequest {
    package_name: String,
    endpoint_id: Option<String>,
}

impl FdroidUpdateHostRequest {
    fn from_lua_table(table: &Table) -> mlua::Result<Self> {
        let package_name: Option<String> = table.get("package_name")?;
        Ok(Self {
            package_name: package_name
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    mlua::Error::external("F-Droid provider host missing package_name")
                })?,
            endpoint_id: optional_lua_string_field(table, "endpoint_id", "F-Droid provider host")?,
        })
    }
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
fn install_github_dev_host(lua: &Lua, config: GithubDevHostConfig) -> mlua::Result<()> {
    let provider_config = GithubProviderHostConfig {
        cache_db_path: config.cache_db_path.clone(),
        endpoint_id: config.endpoint_id.clone(),
        api_base_url: config.api_base_url.clone(),
        mode: config.mode,
        releases_json: config.releases_json.clone(),
        release_transport: None,
        default_include_prereleases: config.default_include_prereleases,
        manifest: None,
        remediation: Rc::new(RefCell::new(None)),
    };
    let provider_calls = Rc::clone(&config.provider_calls);
    let release_candidates = lua.create_function(move |lua, spec: Table| {
        let result = github_release_candidates_envelope(lua, spec, provider_config.clone())?;
        provider_calls
            .borrow_mut()
            .push(provider_call_from_envelope(&result)?);
        Ok(result)
    })?;

    let globals = lua.globals();
    let getter = nested_table(lua, globals.clone(), "getter")?;
    let provider = nested_table(lua, getter, "provider")?;
    let github_table = nested_table(lua, provider, "github")?;
    github_table.set("release_candidates", release_candidates.clone())?;

    let getter_builtin = nested_table(lua, globals.clone(), "getter_builtin")?;
    let builtin_provider = nested_table(lua, getter_builtin, "provider")?;
    let builtin_github = nested_table(lua, builtin_provider, "github")?;
    builtin_github.set("release_candidates", release_candidates.clone())?;

    let host = lua.create_table()?;
    host.set(
        "github_release_candidates",
        lua.create_function(move |_, spec: Table| {
            let result: Table = release_candidates.call(spec)?;
            envelope_candidates(result)
        })?,
    )?;
    globals.set("getter_dev", host)
}

fn enforce_script_permissions(
    data_dir: &Path,
    permissions: &[PackageLuaPermission],
) -> Result<(), LuaProviderHostOperationError> {
    crate::permissions::require_script_permissions(data_dir, permissions).map_err(permission_error)
}

fn permission_error(error: crate::permissions::PermissionError) -> LuaProviderHostOperationError {
    match error {
        crate::permissions::PermissionError::Required(required) => {
            LuaProviderHostOperationError::Permission(required)
        }
        crate::permissions::PermissionError::InvalidId(detail) => {
            LuaProviderHostOperationError::InvalidRequest(detail)
        }
        other => LuaProviderHostOperationError::InvalidRequest(other.to_string()),
    }
}

fn deny_lua(error: crate::permissions::PermissionError) -> mlua::Error {
    match error {
        crate::permissions::PermissionError::Required(required) => mlua::Error::external(
            crate::permissions::format_permission_required(&required.missing),
        ),
        other => mlua::Error::external(other.to_string()),
    }
}

fn map_package_eval<T>(
    result: Result<T, LuaPackageError>,
) -> Result<T, LuaProviderHostOperationError> {
    result.map_err(|error| {
        if let Some(missing) = crate::permissions::missing_from_message(&error.to_string()) {
            LuaProviderHostOperationError::Permission(crate::permissions::PermissionRequired {
                missing,
            })
        } else {
            LuaProviderHostOperationError::PackageEval(error)
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn install_stable_provider_host(
    lua: &Lua,
    fdroid: FdroidProviderHostConfig,
    github: GithubProviderHostConfig,
    gitlab: GitlabProviderHostConfig,
    coolapk: CoolapkProviderHostConfig,
    google_play: GooglePlayProviderHostConfig,
    lsposed: LsposedProviderHostConfig,
    lua_http: crate::lua_http_host::LuaHttpHostConfig,
    github_prefer_host_provider: bool,
    gitlab_prefer_host_provider: bool,
) -> mlua::Result<()> {
    let lua_http_scope = lua_http.clone();
    let lua_http_for_git = lua_http.clone();
    crate::lua_http_host::install_generic_lua_host_bindings(lua, lua_http)?;
    let github_api_base_url = github.api_base_url.clone();
    let github_endpoint_id = github.endpoint_id.clone();
    let github_default_include_prereleases = github.default_include_prereleases;
    let play_probe = google_play.clone();
    let secret_data_dir = google_play.data_dir.clone();
    let has_bridge = lua.create_function(move |_, name: String| {
        Ok(name == GOOGLE_PLAY_PROVIDER_ID && play_probe.available_bridge().is_some())
    })?;
    let has_secret = lua.create_function(move |_, secret_ref: String| {
        Ok(crate::provider_secrets::has_secret(
            Some(secret_data_dir.as_path()),
            &secret_ref,
        ))
    })?;
    let google_play_update_candidates = lua.create_function(move |lua, spec: Table| {
        google_play_update_candidates_envelope(lua, spec, google_play.clone())
    })?;
    let fdroid_update_candidates = lua.create_function(move |lua, spec: Table| {
        fdroid_update_candidates_envelope(lua, spec, fdroid.clone())
    })?;
    let github_scope = lua_http_scope.clone();
    let github_release_candidates = lua.create_function(move |lua, spec: Table| {
        if github_prefer_host_provider {
            github_release_candidates_envelope(lua, spec, github.clone())
        } else {
            lua_release_candidates(lua, spec, "github", &github_scope)
        }
    })?;
    let gitlab_scope = lua_http_scope.clone();
    let gitlab_release_candidates = lua.create_function(move |lua, spec: Table| {
        if gitlab_prefer_host_provider {
            gitlab_release_candidates_envelope(lua, spec, gitlab.clone())
        } else {
            lua_release_candidates(lua, spec, "gitlab", &gitlab_scope)
        }
    })?;
    let coolapk_update_candidates = lua.create_function(move |lua, spec: Table| {
        coolapk_update_candidates_envelope(lua, spec, coolapk.clone())
    })?;
    let lsposed_update_candidates = lua.create_function(move |lua, spec: Table| {
        lsposed_update_candidates_envelope(lua, spec, lsposed.clone())
    })?;

    let globals = lua.globals();
    let getter = nested_table(lua, globals.clone(), "getter")?;
    getter.set("has_bridge", has_bridge.clone())?;
    let provider = nested_table(lua, getter, "provider")?;
    provider.set("has_secret", has_secret.clone())?;
    let fdroid_table = nested_table(lua, provider.clone(), "fdroid")?;
    fdroid_table.set("update_candidates", fdroid_update_candidates.clone())?;
    let github_table = nested_table(lua, provider.clone(), "github")?;
    github_table.set("release_candidates", github_release_candidates.clone())?;
    github_table.set("api_base_url", github_api_base_url.clone())?;
    github_table.set("endpoint_id", github_endpoint_id.clone())?;
    github_table.set(
        "default_include_prereleases",
        github_default_include_prereleases,
    )?;
    github_table.set("prefer_host_provider", github_prefer_host_provider)?;
    let gitlab_table = nested_table(lua, provider.clone(), "gitlab")?;
    gitlab_table.set("release_candidates", gitlab_release_candidates.clone())?;
    gitlab_table.set("prefer_host_provider", gitlab_prefer_host_provider)?;
    let coolapk_table = nested_table(lua, provider.clone(), "coolapk")?;
    coolapk_table.set("update_candidates", coolapk_update_candidates.clone())?;
    let google_play_table = nested_table(lua, provider.clone(), "google_play")?;
    google_play_table.set("update_candidates", google_play_update_candidates.clone())?;
    let lsposed_table = nested_table(lua, provider.clone(), "lsposed")?;
    lsposed_table.set("update_candidates", lsposed_update_candidates.clone())?;
    let git_tag_candidates = build_git_tag_candidates_fn(lua, lua_http_for_git.clone())?;
    let git_table = nested_table(lua, provider.clone(), "git")?;
    git_table.set("tag_candidates", git_tag_candidates.clone())?;
    let perforce_candidates = build_perforce_candidates_fn(lua, lua_http_for_git.clone())?;
    let perforce_table = nested_table(lua, provider.clone(), "perforce")?;
    perforce_table.set("candidates", perforce_candidates.clone())?;
    let telegram_channel_candidates =
        build_telegram_channel_candidates_fn(lua, lua_http_for_git.clone())?;
    let telegram_table = nested_table(lua, provider.clone(), "telegram")?;
    telegram_table.set("channel_candidates", telegram_channel_candidates.clone())?;
    let platform_list_installed = build_platform_list_installed_fn(lua)?;
    let platform_check_candidates = build_platform_check_candidates_fn(lua)?;
    let platform_table = nested_table(lua, provider, "platform")?;
    platform_table.set("list_installed", platform_list_installed.clone())?;
    platform_table.set("check_candidates", platform_check_candidates.clone())?;

    let getter_builtin = nested_table(lua, globals, "getter_builtin")?;
    getter_builtin.set("has_bridge", has_bridge)?;
    let builtin_provider = nested_table(lua, getter_builtin, "provider")?;
    builtin_provider.set("has_secret", has_secret)?;
    let builtin_fdroid_table = nested_table(lua, builtin_provider.clone(), "fdroid")?;
    builtin_fdroid_table.set("update_candidates", fdroid_update_candidates)?;
    let builtin_github_table = nested_table(lua, builtin_provider.clone(), "github")?;
    builtin_github_table.set("release_candidates", github_release_candidates)?;
    builtin_github_table.set("api_base_url", github_api_base_url)?;
    builtin_github_table.set("endpoint_id", github_endpoint_id)?;
    builtin_github_table.set(
        "default_include_prereleases",
        github_default_include_prereleases,
    )?;
    builtin_github_table.set("prefer_host_provider", github_prefer_host_provider)?;
    let builtin_gitlab_table = nested_table(lua, builtin_provider.clone(), "gitlab")?;
    builtin_gitlab_table.set("release_candidates", gitlab_release_candidates)?;
    builtin_gitlab_table.set("prefer_host_provider", gitlab_prefer_host_provider)?;
    let builtin_coolapk_table = nested_table(lua, builtin_provider.clone(), "coolapk")?;
    builtin_coolapk_table.set("update_candidates", coolapk_update_candidates)?;
    let builtin_google_play_table = nested_table(lua, builtin_provider.clone(), "google_play")?;
    builtin_google_play_table.set("update_candidates", google_play_update_candidates)?;
    let builtin_lsposed_table = nested_table(lua, builtin_provider.clone(), "lsposed")?;
    builtin_lsposed_table.set("update_candidates", lsposed_update_candidates)?;
    let builtin_git_table = nested_table(lua, builtin_provider.clone(), "git")?;
    builtin_git_table.set("tag_candidates", git_tag_candidates)?;
    let builtin_perforce_table = nested_table(lua, builtin_provider.clone(), "perforce")?;
    builtin_perforce_table.set("candidates", perforce_candidates)?;
    let builtin_telegram_table = nested_table(lua, builtin_provider.clone(), "telegram")?;
    builtin_telegram_table.set("channel_candidates", telegram_channel_candidates)?;
    let builtin_platform_table = nested_table(lua, builtin_provider, "platform")?;
    builtin_platform_table.set("list_installed", platform_list_installed)?;
    builtin_platform_table.set("check_candidates", platform_check_candidates)?;
    install_lua_remediation(lua, lua_http_scope)
}

fn is_prerelease_git_tag(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    lower.contains("-alpha")
        || lower.contains("-beta")
        || lower.contains("-rc")
        || lower.contains("-dev")
        || lower.contains("-pre")
        || lower.contains(".alpha")
        || lower.contains(".beta")
        || lower.contains(".rc")
}

fn git_remote_host(url: &str) -> Option<String> {
    let normalized = crate::git::normalize_git_remote_uri(url).ok()?;
    let lower = normalized.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("git://"))
        .or_else(|| lower.strip_prefix("ssh://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn is_loopback_git_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn build_platform_list_installed_fn(lua: &Lua) -> mlua::Result<mlua::Function> {
    lua.create_function(move |lua, spec: Table| {
        let provider_raw: String = spec
            .get::<Option<String>>("provider")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                mlua::Error::external(
                    "platform.list_installed requires non-empty string field 'provider'",
                )
            })?;
        let kind = crate::platform_packages::PackageManagerKind::parse(&provider_raw).ok_or_else(
            || {
                mlua::Error::external(format!(
                    "unknown platform package provider '{provider_raw}'"
                ))
            },
        )?;
        let root: Option<std::path::PathBuf> = spec
            .get::<Option<String>>("root")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from);

        let pkgs =
            crate::platform_packages::list_installed(kind, root.as_deref()).map_err(|err| {
                mlua::Error::external(format!("platform list_installed failed: {err}"))
            })?;

        let out = lua.create_table()?;
        for (idx, pkg) in pkgs.into_iter().enumerate() {
            let item = lua.create_table()?;
            item.set("provider", pkg.provider.as_str())?;
            item.set("id", pkg.id)?;
            item.set("name", pkg.name)?;
            item.set("version", pkg.version)?;
            if let Some(arch) = pkg.architecture {
                item.set("architecture", arch)?;
            }
            if let Some(hp) = pkg.homepage {
                item.set("homepage", hp)?;
            }
            if let Some(p) = pkg.install_path {
                item.set("install_path", p.to_string_lossy().into_owned())?;
            }
            out.set(idx + 1, item)?;
        }
        Ok(out)
    })
}

fn build_platform_check_candidates_fn(lua: &Lua) -> mlua::Result<mlua::Function> {
    lua.create_function(move |lua, spec: Table| {
        let provider_raw: String = spec
            .get::<Option<String>>("provider")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                mlua::Error::external(
                    "platform.check_candidates requires non-empty string field 'provider'",
                )
            })?;
        let kind = crate::platform_packages::PackageManagerKind::parse(&provider_raw).ok_or_else(
            || {
                mlua::Error::external(format!(
                    "unknown platform package provider '{provider_raw}'"
                ))
            },
        )?;
        let package_id: String = spec
            .get::<Option<String>>("package_id")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                mlua::Error::external(
                    "platform.check_candidates requires non-empty string field 'package_id'",
                )
            })?;
        let options = crate::platform_packages::CheckOptions {
            root_override: spec
                .get::<Option<String>>("root")?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from),
            api_base_url: spec
                .get::<Option<String>>("api_base_url")?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            is_cask: spec.get::<Option<bool>>("cask")?,
        };

        let candidates = crate::platform_packages::check_candidates(kind, &package_id, &options)
            .map_err(|err| {
                mlua::Error::external(format!("platform check_candidates failed: {err}"))
            })?;

        let out = lua.create_table()?;
        for (idx, c) in candidates.into_iter().enumerate() {
            let item = lua.create_table()?;
            item.set("provider", c.provider.as_str())?;
            item.set("id", c.id)?;
            item.set("name", c.name)?;
            item.set("version", c.version)?;
            if let Some(url) = c.download_url {
                item.set("download_url", url)?;
            }
            if let Some(sha) = c.sha256 {
                item.set("sha256", sha)?;
            }
            if let Some(hp) = c.homepage {
                item.set("homepage", hp)?;
            }
            if let Some(desc) = c.description {
                item.set("description", desc)?;
            }
            out.set(idx + 1, item)?;
        }
        Ok(out)
    })
}

fn build_telegram_channel_candidates_fn(
    lua: &Lua,
    config: crate::lua_http_host::LuaHttpHostConfig,
) -> mlua::Result<mlua::Function> {
    lua.create_function(move |lua, spec: Table| {
        let channel: String = spec
            .get::<Option<String>>("channel")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                mlua::Error::external(
                    "telegram.channel_candidates requires non-empty string field 'channel'",
                )
            })?;
        let mode_raw: Option<String> = spec
            .get::<Option<String>>("mode")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let file_regex: Option<String> = spec
            .get::<Option<String>>("file_regex")?
            .filter(|s| !s.is_empty());
        let version_regex: Option<String> = spec
            .get::<Option<String>>("version_regex")?
            .filter(|s| !s.is_empty());
        let name: Option<String> = spec
            .get::<Option<String>>("name")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let web_base_url: Option<String> = spec
            .get::<Option<String>>("web_base_url")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let data_dir = config.cache_db_path.parent();
        if let Some(dir) = data_dir {
            let map_perm_err = |err: crate::permissions::PermissionError| -> mlua::Error {
                match err {
                    crate::permissions::PermissionError::Required(req) => {
                        mlua::Error::external(format!(
                            "{}{}",
                            crate::permissions::PERMISSION_REQUIRED_PREFIX,
                            req.missing.join(",")
                        ))
                    }
                    other => mlua::Error::external(other.to_string()),
                }
            };
            crate::permissions::require_ids(dir, &["source:telegram".to_owned()])
                .map_err(map_perm_err)?;
            if !config.allow_free_network && web_base_url.is_none() {
                crate::permissions::require_ids(dir, &["network:host:t.me".to_owned()])
                    .map_err(map_perm_err)?;
            }
        }

        let tg_spec = crate::telegram::TelegramChannelSpec {
            channel,
            mode: crate::telegram::TelegramChannelMode::parse(mode_raw.as_deref()),
            file_regex,
            version_regex,
            name,
            web_base_url,
        };
        let query =
            crate::telegram::fetch_channel_candidates(data_dir, &tg_spec).map_err(|err| {
                mlua::Error::external(format!("telegram channel fetch failed: {err}"))
            })?;

        let out = lua.create_table()?;
        out.set("channel_key", query.channel_key)?;
        out.set("channel_display", query.channel_display)?;
        out.set("active_mode", query.active_mode)?;

        let candidates_tbl = lua.create_table()?;
        for (idx, c) in query.candidates.into_iter().enumerate() {
            let item = lua.create_table()?;
            item.set("version", c.version)?;
            item.set("url", c.url)?;
            item.set("filename", c.filename)?;
            item.set("post_url", c.post_url)?;
            item.set("message_id", c.message_id)?;
            item.set("source", c.source)?;
            item.set("telegram_mode", c.telegram_mode)?;
            item.set("telegram_track_only", c.telegram_track_only)?;
            item.set("download_available", c.download_available)?;
            if let Some(sz) = c.size_bytes {
                item.set("size_bytes", sz as f64)?;
            }
            if let Some(ref sd) = c.size_display {
                item.set("size_display", sd.as_str())?;
            }
            if let Some(ref ts) = c.timestamp {
                item.set("timestamp", ts.as_str())?;
            }
            if let Some(ref cl) = c.changelog {
                item.set("changelog", cl.as_str())?;
            }
            if let Some(ref hint) = c.remediation_hint {
                item.set("remediation_hint", hint.as_str())?;
            }
            candidates_tbl.set(idx + 1, item)?;
        }
        out.set("candidates", candidates_tbl)?;
        Ok(out)
    })
}

fn build_perforce_candidates_fn(
    lua: &Lua,
    config: crate::lua_http_host::LuaHttpHostConfig,
) -> mlua::Result<mlua::Function> {
    lua.create_function(move |lua, spec: Table| {
        let opt_str = |key: &str| -> mlua::Result<Option<String>> {
            Ok(spec
                .get::<Option<String>>(key)?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()))
        };
        let transport =
            crate::perforce::PerforceTransportMode::parse(opt_str("transport")?.as_deref())
                .map_err(|e| mlua::Error::external(e.to_string()))?;
        let mode = crate::perforce::PerforceTrackMode::parse(opt_str("mode")?.as_deref())
            .map_err(|e| mlua::Error::external(e.to_string()))?;

        let inline_conn = crate::perforce::PerforceConnectionConfig {
            source_id: opt_str("source_id")?,
            p4port: opt_str("p4port")?,
            swarm_url: opt_str("swarm_url")?,
            username: opt_str("username")?,
            unicode_server: spec.get::<Option<bool>>("unicode_server")?.unwrap_or(false),
            client: opt_str("client")?,
            ssl_fingerprint: opt_str("ssl_fingerprint")?,
            p4_path: opt_str("p4_path")?,
            transport,
        };
        let data_dir = config.cache_db_path.parent();
        let resolved_conn = crate::perforce::resolve_connection_config(data_dir, &inline_conn)
            .map_err(|e| mlua::Error::external(e.to_string()))?;

        if let Some(dir) = data_dir {
            let map_perm_err = |err: crate::permissions::PermissionError| -> mlua::Error {
                match err {
                    crate::permissions::PermissionError::Required(req) => {
                        mlua::Error::external(format!(
                            "{}{}",
                            crate::permissions::PERMISSION_REQUIRED_PREFIX,
                            req.missing.join(",")
                        ))
                    }
                    other => mlua::Error::external(other.to_string()),
                }
            };
            crate::permissions::require_builtin_source(dir, "perforce").map_err(map_perm_err)?;
            if !config.allow_free_network {
                let mut hosts = Vec::new();
                if let Some(ref p4p) = resolved_conn.p4port {
                    if let Some(h) = crate::perforce::p4port_host(p4p) {
                        if !is_loopback_git_host(&h) {
                            hosts.push(format!("network:host:{h}"));
                        }
                    }
                }
                if let Some(ref su) = resolved_conn.swarm_url {
                    if let Some(h) = crate::download::http_url_host(su) {
                        if !is_loopback_git_host(&h) {
                            let perm = format!("network:host:{h}");
                            if !hosts.contains(&perm) {
                                hosts.push(perm);
                            }
                        }
                    }
                }
                if !hosts.is_empty() {
                    crate::permissions::require_ids(dir, &hosts).map_err(map_perm_err)?;
                }
            }
        }

        let query = crate::perforce::PerforceQuerySpec {
            mode,
            depot_path: opt_str("depot_path")?,
            artifact_path: opt_str("artifact_path")?,
            version_file: opt_str("version_file")?,
            label_pattern: opt_str("label_pattern")?,
            archive_zip: spec.get::<Option<bool>>("archive_zip")?.unwrap_or(false),
            limit: spec
                .get::<Option<usize>>("limit")?
                .unwrap_or(20)
                .clamp(1, 100),
            name: opt_str("name")?,
        };

        let backend = crate::perforce::build_backend(data_dir, &resolved_conn)
            .map_err(|e| mlua::Error::external(format!("perforce backend error: {e}")))?;
        let transport_used = backend.transport_name().to_owned();
        let candidates = backend
            .list_candidates(&query)
            .map_err(|e| mlua::Error::external(format!("perforce query failed: {e}")))?;

        let candidates_tbl = lua.create_table()?;
        for (idx, cand) in candidates.into_iter().enumerate() {
            let artifact = lua.create_table()?;
            artifact.set("name", cand.file_name.clone())?;
            artifact.set("file_name", cand.file_name)?;
            artifact.set("url", cand.download_url)?;
            if let Some(sz) = cand.size {
                artifact.set("size", sz)?;
            }
            let artifacts = lua.create_table()?;
            artifacts.set(1, artifact)?;

            let row = lua.create_table()?;
            row.set("version", cand.version)?;
            row.set("source", "perforce")?;
            if let Some(cl) = cand.changelog {
                row.set("changelog", cl)?;
            }
            row.set("artifacts", artifacts)?;
            candidates_tbl.set(idx + 1, row)?;
        }

        let diagnostics = lua.create_table()?;
        let envelope = lua.create_table()?;
        envelope.set("provider", "perforce")?;
        envelope.set("transport", transport_used)?;
        if let Some(name) = query.name {
            envelope.set("name", name)?;
        }
        envelope.set("candidates", candidates_tbl)?;
        envelope.set("diagnostics", diagnostics)?;
        Ok(envelope)
    })
}

fn build_git_tag_candidates_fn(
    lua: &Lua,
    config: crate::lua_http_host::LuaHttpHostConfig,
) -> mlua::Result<mlua::Function> {
    lua.create_function(move |lua, spec: Table| {
        let url: String = spec
            .get::<Option<String>>("url")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                mlua::Error::external("git.tag_candidates requires non-empty string field 'url'")
            })?;
        let explicit_name: Option<String> = spec
            .get::<Option<String>>("name")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let tag_prefix: Option<String> = spec
            .get::<Option<String>>("tag_prefix")?
            .filter(|s| !s.is_empty());
        let tag_include: Option<String> = spec
            .get::<Option<String>>("tag_include")?
            .filter(|s| !s.is_empty());
        let tag_exclude: Option<String> = spec
            .get::<Option<String>>("tag_exclude")?
            .filter(|s| !s.is_empty());
        let include_prerelease = spec
            .get::<Option<bool>>("include_prerelease")?
            .unwrap_or(false);
        let source_id: Option<String> = spec
            .get::<Option<String>>("source_id")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let ssh_key_ref: Option<String> = spec
            .get::<Option<String>>("ssh_key_ref")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let isolated_ssh_keys = spec
            .get::<Option<bool>>("isolated_ssh_keys")?
            .unwrap_or(false);

        if let Some(data_dir) = config.cache_db_path.parent() {
            let map_perm_err = |err: crate::permissions::PermissionError| -> mlua::Error {
                match err {
                    crate::permissions::PermissionError::Required(req) => {
                        mlua::Error::external(format!(
                            "{}{}",
                            crate::permissions::PERMISSION_REQUIRED_PREFIX,
                            req.missing.join(",")
                        ))
                    }
                    other => mlua::Error::external(other.to_string()),
                }
            };
            crate::permissions::require_builtin_source(data_dir, "git").map_err(map_perm_err)?;
            if !config.allow_free_network {
                if let Some(host) = git_remote_host(&url) {
                    if !is_loopback_git_host(&host) {
                        crate::permissions::require_ids(
                            data_dir,
                            &[format!("network:host:{host}")],
                        )
                        .map_err(map_perm_err)?;
                    }
                }
            }
        }

        let include_re = match tag_include.as_deref() {
            Some(pat) => Some(regex::Regex::new(pat).map_err(|err| {
                mlua::Error::external(format!("invalid tag_include regex '{pat}': {err}"))
            })?),
            None => None,
        };
        let exclude_re = match tag_exclude.as_deref() {
            Some(pat) => Some(regex::Regex::new(pat).map_err(|err| {
                mlua::Error::external(format!("invalid tag_exclude regex '{pat}': {err}"))
            })?),
            None => None,
        };

        let auth = crate::git::resolve_git_auth_options_for_source(
            config.cache_db_path.parent(),
            &url,
            source_id.as_deref(),
            ssh_key_ref.as_deref(),
            isolated_ssh_keys,
        )
        .map_err(|err| mlua::Error::external(format!("git auth resolution failed: {err}")))?;
        let remote_tags = crate::git::list_remote_tags_with_auth(&url, &auth)
            .map_err(|err| mlua::Error::external(format!("git tag listing failed: {err}")))?;
        let repo_name = explicit_name.unwrap_or_else(|| crate::git::repo_name_from_git_uri(&url));

        let mut filtered: Vec<(String, String)> = Vec::new();
        for t in remote_tags {
            if let Some(ref re) = include_re {
                if !re.is_match(&t.name) {
                    continue;
                }
            }
            if let Some(ref re) = exclude_re {
                if re.is_match(&t.name) {
                    continue;
                }
            }
            if !include_prerelease && is_prerelease_git_tag(&t.name) {
                continue;
            }
            let version = match tag_prefix.as_deref() {
                Some(prefix) => match t.name.strip_prefix(prefix) {
                    Some(rest) if !rest.is_empty() => rest.to_owned(),
                    _ => continue,
                },
                None => t.name.clone(),
            };
            filtered.push((version, t.name));
        }

        // Prefer version-like tags (containing at least one digit); fall back to all tags if none look numeric.
        let has_version_like = filtered
            .iter()
            .any(|(ver, _)| ver.bytes().any(|b| b.is_ascii_digit()));
        if has_version_like {
            filtered.retain(|(ver, _)| ver.bytes().any(|b| b.is_ascii_digit()));
            filtered.sort_by(|a, b| {
                getter_core::update::compare_versions(&b.0, &a.0).then_with(|| b.1.cmp(&a.1))
            });
        } else {
            filtered.sort_by(|a, b| b.1.cmp(&a.1));
        }

        let candidates_tbl = lua.create_table()?;
        for (idx, (version, raw_tag)) in filtered.into_iter().enumerate() {
            let safe_tag: String = raw_tag
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let prefix = format!("{repo_name}-{safe_tag}");
            let file_name = format!("{prefix}.zip");
            let archive_url = crate::git::build_git_archive_url_with_source(
                &url,
                &raw_tag,
                Some(&prefix),
                source_id.as_deref(),
                ssh_key_ref.as_deref(),
                isolated_ssh_keys,
            );

            let artifact = lua.create_table()?;
            artifact.set("name", file_name.clone())?;
            artifact.set("file_name", file_name)?;
            artifact.set("url", archive_url)?;

            let artifacts = lua.create_table()?;
            artifacts.set(1, artifact)?;

            let candidate = lua.create_table()?;
            candidate.set("version", version)?;
            candidate.set("source", "git")?;
            candidate.set("artifacts", artifacts)?;
            candidates_tbl.set(idx + 1, candidate)?;
        }

        let diagnostics = lua.create_table()?;
        let envelope = lua.create_table()?;
        envelope.set("provider", "git")?;
        envelope.set("request", "tags")?;
        envelope.set("url", url)?;
        envelope.set("repo_name", repo_name)?;
        envelope.set("candidates", candidates_tbl)?;
        envelope.set("diagnostics", diagnostics)?;
        Ok(envelope)
    })
}

fn lua_release_candidates(
    lua: &Lua,
    spec: Table,
    provider: &'static str,
    config: &crate::lua_http_host::LuaHttpHostConfig,
) -> mlua::Result<Table> {
    // GitHub endpoint selection belongs to the evaluating operation.
    let request = lua.create_table()?;
    for pair in spec.pairs::<LuaValue, LuaValue>() {
        let (key, value) = pair?;
        request.raw_set(key, value)?;
    }
    if provider == "github" {
        let request_check = GithubReleaseHostRequest::from_lua_table(&spec)?;
        request.set("owner", request_check.owner)?;
        request.set("repo", request_check.repo)?;
        request.set("api_base_url", config.github_api_base_url.clone())?;
        request.set("web_base_url", LuaValue::Nil)?;
    } else {
        let request_check = GitlabReleaseHostRequest::from_lua_table(&spec)?;
        request.set("owner", request_check.owner)?;
        request.set("repo", request_check.repo)?;
    }

    let require: mlua::Function = lua.globals().get("require")?;
    let module_name = format!("luaclass.{provider}_releases");
    let module: Table = require.call(module_name.as_str())?;
    let release_candidates: mlua::Function = module.get("release_candidates")?;

    struct DepthGuard(Rc<crate::lua_http_host::LuaHttpHostState>);
    impl Drop for DepthGuard {
        fn drop(&mut self) {
            self.0
                .provider_depth
                .set(self.0.provider_depth.get().saturating_sub(1));
        }
    }
    config
        .state
        .provider_depth
        .set(config.state.provider_depth.get() + 1);
    let _guard = DepthGuard(Rc::clone(&config.state));
    release_candidates.call(request)
}

fn install_lua_remediation(
    lua: &Lua,
    config: crate::lua_http_host::LuaHttpHostConfig,
) -> mlua::Result<()> {
    let report = lua.create_function(
        move |lua,
              (provider, url, status, message, stale, retry_after): (
            String,
            String,
            Option<u16>,
            String,
            bool,
            Option<u64>,
        )| {
            let input = match provider.as_str() {
                GITHUB_PROVIDER_ID
                    if matches!(status, Some(403) | Some(429))
                        || message.to_ascii_lowercase().contains("rate limit") =>
                {
                    // The Lua source reports GitHub errors here only for rate limits.
                    Some(SourceErrorInput {
                        kind: "rate_limited".to_owned(),
                        status,
                        host: extract_url_host(&url),
                        message: message.clone(),
                        retry_after_sec: retry_after,
                        has_stale_cache: stale,
                    })
                }
                GITLAB_PROVIDER_ID => classify_gitlab_source_error(&url, &message, stale),
                _ => None,
            };
            let Some(input) = input else {
                return Ok(LuaValue::Nil);
            };
            let data_dir = config.cache_db_path.parent();
            let remediation = if stale {
                crate::provider_setup_host::evaluate_source_on_error_for_data_dir(
                    data_dir, &provider, &input, None,
                )
            } else {
                crate::provider_setup_host::resolve_remediation_with_package_lua(
                    lua, data_dir, &provider, &input, None,
                )
            };
            let Some(remediation) = remediation else {
                return Ok(LuaValue::Nil);
            };
            if let Some(slot) = config.state.remediation.borrow().as_ref() {
                *slot.borrow_mut() = Some(remediation.clone());
            }
            serde_json::to_value(remediation)
                .map_err(mlua::Error::external)
                .and_then(|value| json_value_to_lua(lua, value))
        },
    )?;
    let getter: Table = lua.globals().get("getter")?;
    let provider = nested_table(lua, getter, "provider")?;
    provider.set("report_error", report)?;
    Ok(())
}

fn nested_table(lua: &Lua, parent: Table, key: &str) -> mlua::Result<Table> {
    match parent.get::<LuaValue>(key)? {
        LuaValue::Table(table) => Ok(table),
        LuaValue::Nil => {
            let table = lua.create_table()?;
            parent.set(key, table.clone())?;
            Ok(table)
        }
        _ => Err(mlua::Error::external(format!("{key} must be a table"))),
    }
}

fn install_provider_call_trace(
    lua: &Lua,
    provider_calls: Rc<RefCell<Vec<Value>>>,
    _lua_state: Rc<crate::lua_http_host::LuaHttpHostState>,
) -> mlua::Result<()> {
    let globals = lua.globals();
    let getter: Table = globals.get("getter")?;
    let provider: Table = getter.get("provider")?;
    provider.set(
        "record_call",
        lua.create_function({
            let provider_calls = Rc::clone(&provider_calls);
            move |_, envelope: Table| {
                provider_calls
                    .borrow_mut()
                    .push(provider_call_from_envelope(&envelope)?);
                Ok(())
            }
        })?,
    )?;
    let fdroid_table: Table = provider.get("fdroid")?;
    let original_fdroid: mlua::Function = fdroid_table.get("update_candidates")?;
    fdroid_table.set(
        "update_candidates",
        lua.create_function({
            let provider_calls = Rc::clone(&provider_calls);
            move |_, spec: Table| {
                let result: Table = original_fdroid.call(spec)?;
                provider_calls
                    .borrow_mut()
                    .push(provider_call_from_envelope(&result)?);
                Ok(result)
            }
        })?,
    )?;

    let github_table: Table = provider.get("github")?;
    let original_github: mlua::Function = github_table.get("release_candidates")?;
    github_table.set(
        "release_candidates",
        lua.create_function({
            let provider_calls = Rc::clone(&provider_calls);
            move |_, spec: Table| {
                let before = provider_calls.borrow().len();
                let result: Table = original_github.call(spec)?;
                // Lua providers record their own calls.
                if provider_calls.borrow().len() == before {
                    provider_calls
                        .borrow_mut()
                        .push(provider_call_from_envelope(&result)?);
                }
                Ok(result)
            }
        })?,
    )?;

    let gitlab_table: Table = provider.get("gitlab")?;
    let original_gitlab: mlua::Function = gitlab_table.get("release_candidates")?;
    gitlab_table.set(
        "release_candidates",
        lua.create_function({
            let provider_calls = Rc::clone(&provider_calls);
            move |_, spec: Table| {
                let before = provider_calls.borrow().len();
                let result: Table = original_gitlab.call(spec)?;
                // Lua providers record their own calls.
                if provider_calls.borrow().len() == before {
                    provider_calls
                        .borrow_mut()
                        .push(provider_call_from_envelope(&result)?);
                }
                Ok(result)
            }
        })?,
    )?;

    let coolapk_table: Table = provider.get("coolapk")?;
    let original_coolapk: mlua::Function = coolapk_table.get("update_candidates")?;
    coolapk_table.set(
        "update_candidates",
        lua.create_function({
            let provider_calls = Rc::clone(&provider_calls);
            move |_, spec: Table| {
                let result: Table = original_coolapk.call(spec)?;
                provider_calls
                    .borrow_mut()
                    .push(provider_call_from_envelope(&result)?);
                Ok(result)
            }
        })?,
    )?;

    let google_play_table: Table = provider.get("google_play")?;
    let original_google_play: mlua::Function = google_play_table.get("update_candidates")?;
    google_play_table.set(
        "update_candidates",
        lua.create_function({
            let provider_calls = Rc::clone(&provider_calls);
            move |_, spec: Table| {
                let result: Table = original_google_play.call(spec)?;
                provider_calls
                    .borrow_mut()
                    .push(provider_call_from_envelope(&result)?);
                Ok(result)
            }
        })?,
    )?;

    let lsposed_table: Table = provider.get("lsposed")?;
    let original_lsposed: mlua::Function = lsposed_table.get("update_candidates")?;
    lsposed_table.set(
        "update_candidates",
        lua.create_function(move |_, spec: Table| {
            let result: Table = original_lsposed.call(spec)?;
            provider_calls
                .borrow_mut()
                .push(provider_call_from_envelope(&result)?);
            Ok(result)
        })?,
    )
}

struct GithubReleaseHostRequest {
    owner: String,
    repo: String,
    asset_filter: GithubAssetFilter,
    include_prereleases: Option<bool>,
    endpoint_id: Option<String>,
}

impl GithubReleaseHostRequest {
    fn from_lua_table(table: &Table) -> mlua::Result<Self> {
        let mut asset_filter = asset_filter_from_lua(table.get("asset")?)?;
        if let Some(apk_only) = optional_lua_bool(table, "apk_only")? {
            asset_filter.apk_only = asset_filter.apk_only || apk_only;
        }
        Ok(Self {
            owner: required_lua_string(table, "owner")?,
            repo: required_lua_string(table, "repo")?,
            asset_filter,
            include_prereleases: optional_lua_bool(table, "include_prereleases")?,
            endpoint_id: optional_lua_string_field(
                table,
                "endpoint_id",
                "GitHub release provider host",
            )?,
        })
    }
}

fn fdroid_update_candidates_envelope(
    lua: &Lua,
    spec: Table,
    config: FdroidProviderHostConfig,
) -> mlua::Result<Table> {
    let request = FdroidUpdateHostRequest::from_lua_table(&spec)?;
    // A script-selected endpoint (`endpoint_id = "izzyondroid"`) picks that
    // built-in repository; otherwise the host's configured endpoint is used.
    let endpoint = match request.endpoint_id.as_deref() {
        Some(endpoint_id) => {
            let requested =
                resolve_fdroid_endpoint(Some(endpoint_id), None).map_err(mlua::Error::external)?;
            let configured = resolve_fdroid_endpoint(
                Some(&config.endpoint.endpoint_id),
                Some(&config.endpoint.endpoint_url),
            )
            .unwrap_or_else(|_| config.endpoint.clone());
            if requested == configured {
                configured
            } else if known_fdroid_endpoint_for_config(&requested).is_some() {
                requested
            } else {
                return Err(mlua::Error::external(format!(
                    "F-Droid provider host endpoint_id '{endpoint_id}' is not installed"
                )));
            }
        }
        None => config.endpoint.clone(),
    };
    if let Some(data_dir) = config.cache_db_path.parent() {
        let ids = crate::permissions::fdroid_permission_ids(
            &endpoint.endpoint_id,
            &endpoint.endpoint_url,
        );
        crate::permissions::require_ids(data_dir, &ids).map_err(deny_lua)?;
    }
    let db = CacheDb::open(&config.cache_db_path).map_err(mlua::Error::external)?;
    let refresh_fixture = config.index_xml.clone();
    let manifest = config.manifest.clone();
    let known = known_fdroid_endpoint_for_config(&endpoint);
    let transport = config.catalog_transport.clone();
    // Use the lazy Lua path (XmlView for v1 XML, JsonView for v2 JSON) whenever we have
    // a data_dir and no pre-populated legacy full-catalog entry is being targeted directly.
    let has_raw_entry = db
        .provider_response(&endpoint.raw_index_cache_key())
        .ok()
        .flatten()
        .is_some();
    let has_legacy_entry = db
        .provider_response(&endpoint.cache_key())
        .ok()
        .flatten()
        .is_some();
    let has_refresh_source = refresh_fixture.is_some() || (known.is_some() && transport.is_some());
    let has_legacy_only = !has_raw_entry
        && has_legacy_entry
        && (config.mode != ProviderCacheMode::ForceRefresh || !has_refresh_source);
    if !has_legacy_only {
        if let Some(data_dir) = config.cache_db_path.parent() {
            let v2_attempt = read_or_refresh_fdroid_package_via_lua_conditional(
                &db,
                data_dir,
                endpoint.clone(),
                &request.package_name,
                config.mode,
                |cond| {
                    if let Some(ref xml) = refresh_fixture {
                        require_manifest_body(&manifest, FDROID_PROVIDER_ID, xml)
                            .map_err(|source| source.to_string())?;
                        return Ok(crate::onboarding::FdroidConditionalFetch::Fresh {
                            body: xml.clone(),
                            etag: None,
                            last_modified: None,
                        });
                    }
                    if let (Some(known), Some(transport)) = (known, transport.as_deref()) {
                        let fetched =
                            transport.fetch_known_endpoint_index_conditional(known, cond)?;
                        if let crate::onboarding::FdroidConditionalFetch::Fresh {
                            ref body, ..
                        } = fetched
                        {
                            require_manifest_body(&manifest, FDROID_PROVIDER_ID, body)
                                .map_err(|source| source.to_string())?;
                        }
                        return Ok(fetched);
                    }
                    Err(
                        "F-Droid provider host has no cached catalog and no refresh source installed"
                            .to_owned(),
                    )
                },
            );
            // If a ForceRefresh failed while offline and we only have a legacy
            // catalog row from before migration, fall through to the legacy
            // path so ADR-0010/0012 stale-cache fallback still applies.
            let v2_res = match v2_attempt {
                Ok(res) => Some(res),
                Err(_) if !has_raw_entry && has_legacy_entry => None,
                Err(err) => return Err(mlua::Error::external(err)),
            };
            if let Some(v2_res) = v2_res {
                reject_unproven_manifest_cache(
                    &manifest,
                    FDROID_PROVIDER_ID,
                    v2_res.source,
                    &v2_res.source_response_sha512,
                    v2_res.provenance_schema_version.as_deref(),
                )?;
                let mut diagnostics = v2_res
                    .diagnostics
                    .iter()
                    .map(provider_diagnostic_json)
                    .collect::<Vec<_>>();
                if !v2_res.found {
                    diagnostics.push(json!({
                        "code": FDROID_PACKAGE_NOT_FOUND,
                        "message": format!(
                            "F-Droid package '{}' was not found in endpoint '{}'",
                            request.package_name, v2_res.endpoint.endpoint_id
                        ),
                        "provider": FDROID_PROVIDER_ID,
                        "endpoint_id": v2_res.endpoint.endpoint_id,
                        "package_name": request.package_name,
                        "cache_key": v2_res.cache_key,
                    }));
                }
                return provider_envelope_to_lua(
                    lua,
                    json!({
                        "provider": FDROID_PROVIDER_ID,
                        "request": "catalog",
                        "endpoint_id": v2_res.endpoint.endpoint_id,
                        "endpoint_url": v2_res.endpoint.endpoint_url,
                        "package_name": request.package_name,
                        "cache_key": v2_res.cache_key,
                        "source": provider_source_json(v2_res.source),
                        "candidates": v2_res.candidates,
                        "diagnostics": diagnostics,
                    }),
                );
            }
        }
    }
    let result = read_or_refresh_fdroid_catalog(&db, endpoint, config.mode, || {
        let xml = if let Some(xml) = refresh_fixture {
            xml
        } else if let (Some(known), Some(transport)) = (known, transport.as_deref()) {
            // Cache miss (or forced refresh): fetch and verify the signed index
            // of the built-in endpoint. Network failures are returned as
            // refresh errors, which fall back to stale cache when present.
            transport.fetch_known_endpoint_index_xml(known)?
        } else {
            return Err(
                "F-Droid provider host has no cached catalog and no refresh source installed"
                    .to_owned(),
            );
        };
        require_manifest_body(&manifest, FDROID_PROVIDER_ID, &xml)
            .map_err(|source| source.to_string())?;
        Ok(xml)
    })
    .map_err(mlua::Error::external)?;
    reject_unproven_manifest_cache(
        &manifest,
        FDROID_PROVIDER_ID,
        result.source,
        &result.source_response_sha512,
        result.provenance_schema_version.as_deref(),
    )?;
    let mut diagnostics = result
        .diagnostics
        .iter()
        .map(provider_diagnostic_json)
        .collect::<Vec<_>>();
    let candidates = result
        .app(&request.package_name)
        .map(|app| {
            let endpoint = FdroidEndpoint {
                name: result.catalog.endpoint.name.clone(),
                url: Some(result.endpoint.endpoint_url.clone()),
                timestamp: result.catalog.endpoint.timestamp.clone(),
            };
            app.update_candidates(&endpoint)
        })
        .unwrap_or_else(|| {
            diagnostics.push(json!({
                "code": FDROID_PACKAGE_NOT_FOUND,
                "message": format!("F-Droid package '{}' was not found in endpoint '{}'", request.package_name, result.endpoint.endpoint_id),
                "provider": FDROID_PROVIDER_ID,
                "endpoint_id": result.endpoint.endpoint_id,
                "package_name": request.package_name,
                "cache_key": result.cache_key,
            }));
            Vec::new()
        });
    let envelope = provider_envelope_to_lua(
        lua,
        json!({
            "provider": FDROID_PROVIDER_ID,
            "request": "catalog",
            "endpoint_id": result.endpoint.endpoint_id,
            "endpoint_url": result.endpoint.endpoint_url,
            "package_name": request.package_name,
            "cache_key": result.cache_key,
            "source": provider_source_json(result.source),
            "candidates": candidates,
            "diagnostics": diagnostics,
        }),
    )?;
    Ok(envelope)
}

fn github_release_candidates_envelope(
    lua: &Lua,
    spec: Table,
    config: GithubProviderHostConfig,
) -> mlua::Result<Table> {
    let request = GithubReleaseHostRequest::from_lua_table(&spec)?;
    if let Some(data_dir) = config.cache_db_path.parent() {
        let ids =
            crate::permissions::github_permission_ids(&config.endpoint_id, &config.api_base_url);
        crate::permissions::require_ids(data_dir, &ids).map_err(deny_lua)?;
    }
    if let Some(endpoint_id) = &request.endpoint_id {
        if endpoint_id != &config.endpoint_id {
            return Err(mlua::Error::external(format!(
                "GitHub release provider host endpoint_id '{endpoint_id}' is not installed"
            )));
        }
    }
    let endpoint_id = config.endpoint_id.clone();
    let db = CacheDb::open(&config.cache_db_path).map_err(mlua::Error::external)?;
    let api_base_url = config.api_base_url.clone();
    let provider_config = GithubReleaseConfig {
        api_base_url: config.api_base_url,
        owner: request.owner,
        repo: request.repo,
    };
    let refresh_fixture = config.releases_json;
    let refresh_transport = config.release_transport;
    let manifest = config.manifest.clone();
    let result = if let Some(releases) = refresh_fixture {
        read_or_refresh_github_releases(&db, provider_config, config.mode, || {
            require_manifest_body(&manifest, GITHUB_PROVIDER_ID, &releases)
                .map_err(|source| source.to_string())?;
            Ok(releases)
        })
    } else if let Some(transport) = refresh_transport {
        read_or_refresh_github_releases_from_transport_checked(
            &db,
            provider_config,
            config.mode,
            transport.as_ref(),
            |body| require_manifest_body(&manifest, GITHUB_PROVIDER_ID, body).map_err(|source| source.to_string()),
        )
    } else {
        read_or_refresh_github_releases(&db, provider_config, config.mode, || {
            Err("GitHub release provider host has no cached releases and no refresh source installed".to_owned())
        })
    }
    .map_err(|err| {
        if let Some(info) = err.rate_limit() {
            let err_input = SourceErrorInput {
                kind: "rate_limited".to_owned(),
                status: Some(info.status),
                host: extract_url_host(&api_base_url),
                message: info.to_string(),
                retry_after_sec: info.retry_after_seconds,
                has_stale_cache: false,
            };
            if let Some(rem) = crate::provider_setup_host::resolve_remediation_with_package_lua(
                lua,
                config.cache_db_path.parent(),
                GITHUB_PROVIDER_ID,
                &err_input,
                None,
            ) {
                *config.remediation.borrow_mut() = Some(rem);
            }
        }
        mlua::Error::external(err)
    })?;
    reject_unproven_manifest_cache(
        &manifest,
        GITHUB_PROVIDER_ID,
        result.source,
        &result.source_response_sha512,
        result.provenance_schema_version.as_deref(),
    )?;
    let options = GithubReleaseCandidateOptions {
        include_prereleases: request
            .include_prereleases
            .unwrap_or(config.default_include_prereleases),
        asset_filter: request.asset_filter,
    };
    let candidates = github_release_update_candidates(&result.releases, &options)
        .map_err(mlua::Error::external)?;
    let mut diagnostics = result
        .diagnostics
        .iter()
        .map(|diagnostic| {
            if diagnostic.code == crate::github_releases::GITHUB_RATE_LIMITED {
                if let Some(info) = &result.rate_limit {
                    let mut value = info.diagnostic_json();
                    value["cache_key"] = json!(diagnostic.cache_key);
                    value["stale_cache"] = json!(true);
                    let err_input = SourceErrorInput {
                        kind: "rate_limited".to_owned(),
                        status: Some(info.status),
                        host: extract_url_host(&api_base_url),
                        message: info.to_string(),
                        retry_after_sec: info.retry_after_seconds,
                        has_stale_cache: true,
                    };
                    if let Some(rem) =
                        crate::provider_setup_host::evaluate_source_on_error_for_data_dir(
                            config.cache_db_path.parent(),
                            GITHUB_PROVIDER_ID,
                            &err_input,
                            None,
                        )
                    {
                        *config.remediation.borrow_mut() = Some(rem.clone());
                        if let Ok(rem_json) = serde_json::to_value(&rem) {
                            value["remediation"] = rem_json;
                        }
                    }
                    return value;
                }
            }
            provider_diagnostic_json(diagnostic)
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() && github_eligible_release_count(&result.releases, &options) > 0 {
        let message = if options.asset_filter.apk_only {
            "no installable Android APK assets matched the requested GitHub release filters"
        } else {
            "no GitHub release assets matched the requested filters"
        };
        diagnostics.push(json!({
            "code": GITHUB_ASSET_NOT_FOUND,
            "message": message,
            "provider": GITHUB_PROVIDER_ID,
            "owner": result.config.owner,
            "repo": result.config.repo,
            "cache_key": result.cache_key,
        }));
    }
    let envelope = provider_envelope_to_lua(
        lua,
        json!({
            "provider": GITHUB_PROVIDER_ID,
            "request": "releases",
            "endpoint_id": endpoint_id,
            "owner": result.config.owner,
            "repo": result.config.repo,
            "cache_key": result.cache_key,
            "source": provider_source_json(result.source),
            "candidates": candidates,
            "diagnostics": diagnostics,
        }),
    )?;
    Ok(envelope)
}

struct GitlabReleaseHostRequest {
    owner: String,
    repo: String,
    asset_filter: GitlabAssetFilter,
    api_base_url: Option<String>,
    web_base_url: Option<String>,
    endpoint_id: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct GitlabAssetFilter {
    include: Option<String>,
    exclude: Option<String>,
    apk_only: bool,
}

impl GitlabReleaseHostRequest {
    fn from_lua_table(table: &Table) -> mlua::Result<Self> {
        const CONTEXT: &str = "GitLab release provider host";
        let mut asset_filter = gitlab_asset_filter_from_lua(table.get("asset")?)?;
        if let Some(apk_only) = optional_lua_bool(table, "apk_only")? {
            asset_filter.apk_only = asset_filter.apk_only || apk_only;
        }
        Ok(Self {
            owner: required_gitlab_lua_string(table, "owner")?,
            repo: required_gitlab_lua_string(table, "repo")?,
            asset_filter,
            api_base_url: optional_lua_string_field(table, "api_base_url", CONTEXT)?,
            web_base_url: optional_lua_string_field(table, "web_base_url", CONTEXT)?,
            endpoint_id: optional_lua_string_field(table, "endpoint_id", CONTEXT)?,
        })
    }
}

const DEFAULT_GITLAB_ENDPOINT_ID: &str = "gitlab";
const GITLAB_ASSET_NOT_FOUND: &str = "provider.gitlab.asset_not_found";

fn gitlab_release_candidates_envelope(
    lua: &Lua,
    spec: Table,
    config: GitlabProviderHostConfig,
) -> mlua::Result<Table> {
    let request = GitlabReleaseHostRequest::from_lua_table(&spec)?;
    let (api_base_url, web_base_url) = gitlab_base_urls(&request)?;
    if let Some(data_dir) = config.cache_db_path.parent() {
        let ids = crate::permissions::gitlab_permission_ids(&api_base_url);
        crate::permissions::require_ids(data_dir, &ids).map_err(deny_lua)?;
    }
    if let Some(endpoint_id) = &request.endpoint_id {
        if endpoint_id != DEFAULT_GITLAB_ENDPOINT_ID {
            return Err(mlua::Error::external(format!(
                "GitLab release provider host endpoint_id '{endpoint_id}' is not installed"
            )));
        }
    }
    let db = CacheDb::open(&config.cache_db_path).map_err(mlua::Error::external)?;
    let provider_config = GitlabReleaseConfig {
        api_base_url: api_base_url.clone(),
        web_base_url: web_base_url.clone(),
        owner: request.owner,
        repo: request.repo,
    };
    let manifest = config.manifest.clone();
    let default_transport;
    let result = if let Some(releases) = config.releases_json {
        read_or_refresh_gitlab_releases(&db, provider_config, config.mode, || {
            require_manifest_body(&manifest, GITLAB_PROVIDER_ID, &releases)
                .map_err(|source| source.to_string())?;
            Ok(releases)
        })
    } else {
        let transport: &dyn GitlabReleaseTransport = match config.release_transport.as_deref() {
            Some(transport) => transport,
            None => {
                default_transport = match config.cache_db_path.parent() {
                    Some(data_dir) => UreqGitlabReleaseTransport::with_data_dir(data_dir),
                    None => UreqGitlabReleaseTransport::default(),
                };
                &default_transport
            }
        };
        let releases_url = provider_config.releases_url();
        read_or_refresh_gitlab_releases(&db, provider_config, config.mode, || {
            crate::permissions::enforce_builtin_before_live_fetch(&db, GITLAB_PROVIDER_ID)
                .map_err(|source| source.to_string())?;
            let body = transport.fetch_releases(&releases_url)?;
            require_manifest_body(&manifest, GITLAB_PROVIDER_ID, &body)
                .map_err(|source| source.to_string())?;
            Ok(body)
        })
    }
    .map_err(|err| {
        if let Some(err_input) =
            classify_gitlab_source_error(&api_base_url, &err.to_string(), false)
        {
            if let Some(rem) = crate::provider_setup_host::resolve_remediation_with_package_lua(
                lua,
                config.cache_db_path.parent(),
                GITLAB_PROVIDER_ID,
                &err_input,
                None,
            ) {
                *config.remediation.borrow_mut() = Some(rem);
            }
        }
        mlua::Error::external(err)
    })?;
    reject_unproven_manifest_cache(
        &manifest,
        GITLAB_PROVIDER_ID,
        result.source,
        &result.source_response_sha512,
        result.provenance_schema_version.as_deref(),
    )?;
    let mut candidates = gitlab_release_update_candidates(&result.releases, &web_base_url);
    let unfiltered = candidates.len();
    filter_gitlab_candidate_artifacts(&mut candidates, &request.asset_filter)?;
    let mut diagnostics =
        result
            .diagnostics
            .iter()
            .map(|diagnostic| {
                let mut value = provider_diagnostic_json(diagnostic);
                if let Some(err_input) =
                    classify_gitlab_source_error(&api_base_url, &diagnostic.message, true)
                {
                    if let Some(rem) =
                        crate::provider_setup_host::evaluate_source_on_error_for_data_dir(
                            config.cache_db_path.parent(),
                            GITLAB_PROVIDER_ID,
                            &err_input,
                            None,
                        )
                    {
                        *config.remediation.borrow_mut() = Some(rem.clone());
                        if let Ok(rem_json) = serde_json::to_value(&rem) {
                            value["remediation"] = rem_json;
                        }
                    }
                }
                value
            })
            .collect::<Vec<_>>();
    if candidates.is_empty() && unfiltered > 0 {
        let message = if request.asset_filter.apk_only {
            "no installable Android APK assets matched the requested GitLab release filters"
        } else {
            "no GitLab release assets matched the requested filters"
        };
        diagnostics.push(json!({
            "code": GITLAB_ASSET_NOT_FOUND,
            "message": message,
            "provider": GITLAB_PROVIDER_ID,
            "owner": result.config.owner,
            "repo": result.config.repo,
            "cache_key": result.cache_key,
        }));
    }
    provider_envelope_to_lua(
        lua,
        json!({
            "provider": GITLAB_PROVIDER_ID,
            "request": "releases",
            "endpoint_id": DEFAULT_GITLAB_ENDPOINT_ID,
            "api_base_url": api_base_url,
            "web_base_url": web_base_url,
            "owner": result.config.owner,
            "repo": result.config.repo,
            "cache_key": result.cache_key,
            "source": provider_source_json(result.source),
            "candidates": candidates,
            "diagnostics": diagnostics,
        }),
    )
}

fn extract_url_host(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port.strip_prefix('[')?.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn classify_gitlab_source_error(
    api_base_url: &str,
    message: &str,
    has_stale_cache: bool,
) -> Option<SourceErrorInput> {
    let lower = message.to_ascii_lowercase();
    let status = if lower.contains("http status: 429")
        || lower.contains("status 429")
        || lower.contains(" 429")
    {
        Some(429u16)
    } else if lower.contains("http status: 401")
        || lower.contains("status 401")
        || lower.contains(" 401")
    {
        Some(401u16)
    } else if lower.contains("http status: 403")
        || lower.contains("status 403")
        || lower.contains(" 403")
    {
        Some(403u16)
    } else {
        None
    };
    let is_rate_limit = status == Some(429) || lower.contains("rate limit");
    let is_auth = matches!(status, Some(401 | 403));
    if !is_rate_limit && !is_auth {
        return None;
    }
    Some(SourceErrorInput {
        kind: if is_rate_limit {
            "rate_limited".to_owned()
        } else {
            "auth_required".to_owned()
        },
        status,
        host: extract_url_host(api_base_url),
        message: message.to_owned(),
        retry_after_sec: None,
        has_stale_cache,
    })
}

/// Resolves the GitLab API and web base URLs, deriving the missing one for
/// self-hosted instances where the API lives at `<web>/api/v4`.
fn gitlab_base_urls(request: &GitlabReleaseHostRequest) -> mlua::Result<(String, String)> {
    match (&request.api_base_url, &request.web_base_url) {
        (None, None) => Ok((
            DEFAULT_GITLAB_API_BASE_URL.to_owned(),
            DEFAULT_GITLAB_WEB_BASE_URL.to_owned(),
        )),
        (Some(api), Some(web)) => Ok((api.clone(), web.trim_end_matches('/').to_owned())),
        (Some(api), None) => {
            let api = api.trim_end_matches('/').to_owned();
            let web = api
                .strip_suffix("/api/v4")
                .map(str::to_owned)
                .unwrap_or_else(|| api.clone());
            Ok((api, web))
        }
        (None, Some(web)) => {
            let web = web.trim_end_matches('/').to_owned();
            Ok((format!("{web}/api/v4"), web))
        }
    }
}

fn filter_gitlab_candidate_artifacts(
    candidates: &mut Vec<UpdateCandidate>,
    filter: &GitlabAssetFilter,
) -> mlua::Result<()> {
    if filter.include.is_none() && filter.exclude.is_none() && !filter.apk_only {
        return Ok(());
    }
    let include = filter
        .include
        .as_deref()
        .map(regex::Regex::new)
        .transpose()
        .map_err(|source| {
            mlua::Error::external(format!(
                "GitLab release provider host asset.include is not a valid regex: {source}"
            ))
        })?;
    let exclude = filter
        .exclude
        .as_deref()
        .map(regex::Regex::new)
        .transpose()
        .map_err(|source| {
            mlua::Error::external(format!(
                "GitLab release provider host asset.exclude is not a valid regex: {source}"
            ))
        })?;
    for candidate in candidates.iter_mut() {
        candidate.artifacts.retain(|artifact| {
            include
                .as_ref()
                .is_none_or(|include| include.is_match(&artifact.name))
                && !exclude
                    .as_ref()
                    .is_some_and(|exclude| exclude.is_match(&artifact.name))
        });
    }
    if filter.apk_only {
        // Keep non-APK assets but flag them manual-only, like the Lua provider.
        for candidate in candidates.iter_mut() {
            for artifact in candidate.artifacts.iter_mut() {
                artifact.manual_only = !getter_core::update::is_android_apk_artifact(artifact);
            }
            candidate
                .artifacts
                .sort_by_key(|artifact| artifact.manual_only);
        }
    }
    candidates.retain(|candidate| !candidate.artifacts.is_empty());
    Ok(())
}

fn required_gitlab_lua_string(table: &Table, field: &'static str) -> mlua::Result<String> {
    match table.get::<LuaValue>(field)? {
        LuaValue::String(value) => {
            let value = value.to_str()?.trim().to_owned();
            if value.is_empty() {
                Err(mlua::Error::external(format!(
                    "GitLab release provider host missing {field}"
                )))
            } else {
                Ok(value)
            }
        }
        LuaValue::Nil => Err(mlua::Error::external(format!(
            "GitLab release provider host missing {field}"
        ))),
        other => Err(mlua::Error::external(format!(
            "GitLab release provider host {field} must be a string, got {}",
            other.type_name()
        ))),
    }
}

fn gitlab_asset_filter_from_lua(value: LuaValue) -> mlua::Result<GitlabAssetFilter> {
    match value {
        LuaValue::Nil => Ok(GitlabAssetFilter::default()),
        LuaValue::Table(table) => Ok(GitlabAssetFilter {
            include: gitlab_asset_filter_string(&table, "include")?,
            exclude: gitlab_asset_filter_string(&table, "exclude")?,
            apk_only: optional_lua_bool(&table, "apk_only")?.unwrap_or(false),
        }),
        _ => Err(mlua::Error::external(
            "GitLab release provider host asset must be a table",
        )),
    }
}

fn gitlab_asset_filter_string(table: &Table, field: &'static str) -> mlua::Result<Option<String>> {
    match table.get::<LuaValue>(field)? {
        LuaValue::Nil => Ok(None),
        LuaValue::String(value) => Ok(Some(value.to_str()?.to_owned())),
        _ => Err(mlua::Error::external(format!(
            "GitLab release provider host asset.{field} must be a string"
        ))),
    }
}

const DEFAULT_COOLAPK_ENDPOINT_ID: &str = "coolapk";
const COOLAPK_PACKAGE_NOT_FOUND: &str = "provider.coolapk.package_not_found";
const COOLAPK_HISTORY_UNAVAILABLE: &str = "provider.coolapk.history_unavailable";

/// Serves `getter.provider.coolapk.update_candidates { package_name, endpoint_id? }`.
///
/// The detail body comes from the provider cache, a fixture body, or the
/// token-signing `UreqCoolapkTransport` in `coolapk.rs`; normalization reuses
/// `coolapk_detail_json`, so the host adds no HTTP or parsing of its own.
fn coolapk_update_candidates_envelope(
    lua: &Lua,
    spec: Table,
    config: CoolapkProviderHostConfig,
) -> mlua::Result<Table> {
    const CONTEXT: &str = "CoolApk provider host";
    let package_name = required_provider_lua_string(&spec, "package_name", CONTEXT)?;
    let endpoint_id = optional_lua_string_field(&spec, "endpoint_id", CONTEXT)?;
    if let Some(data_dir) = config.cache_db_path.parent() {
        crate::permissions::require_builtin_source(data_dir, COOLAPK_PROVIDER_ID)
            .map_err(deny_lua)?;
    }
    if let Some(endpoint_id) = &endpoint_id {
        if endpoint_id != DEFAULT_COOLAPK_ENDPOINT_ID {
            return Err(mlua::Error::external(format!(
                "{CONTEXT} endpoint_id '{endpoint_id}' is not installed"
            )));
        }
    }
    let db = CacheDb::open(&config.cache_db_path).map_err(mlua::Error::external)?;
    let manifest = config.manifest.clone();
    let mut default_transport: Option<UreqCoolapkTransport> = None;
    let fixture_detail = config.detail_json.is_some();
    let result = if let Some(detail) = config.detail_json {
        read_or_refresh_coolapk_detail(&db, &package_name, config.mode, || {
            require_manifest_body(&manifest, COOLAPK_PROVIDER_ID, &detail)
                .map_err(|source| source.to_string())?;
            Ok(detail)
        })
    } else {
        let transport: &dyn CoolapkDetailTransport = match config.detail_transport.as_deref() {
            Some(transport) => transport,
            None => {
                default_transport = Some(UreqCoolapkTransport::new(config.cache_db_path.parent()));
                default_transport.as_ref().expect("default transport")
            }
        };
        read_or_refresh_coolapk_detail(&db, &package_name, config.mode, || {
            crate::permissions::enforce_builtin_before_live_fetch(&db, COOLAPK_PROVIDER_ID)
                .map_err(|source| source.to_string())?;
            let body = transport.fetch_detail(&package_name)?;
            require_manifest_body(&manifest, COOLAPK_PROVIDER_ID, &body)
                .map_err(|source| source.to_string())?;
            Ok(body)
        })
    }
    .map_err(mlua::Error::external)?;
    reject_unproven_manifest_cache(
        &manifest,
        COOLAPK_PROVIDER_ID,
        result.source,
        &result.source_response_sha512,
        result.provenance_schema_version.as_deref(),
    )?;
    let latest = getter_providers::parse_coolapk_detail(&package_name, &result.detail_json)
        .map_err(mlua::Error::external)?;
    let mut history_diagnostics = Vec::new();
    // History sources, in order:
    // - a fixture history body (offline fixture harness),
    // - an injected transport that supports history,
    // - the default live transport, except in the offline fixture harness,
    //   which only reuses history already in the provider cache.
    let history_json = match &latest {
        Some(latest) if config.history_json.is_some() => {
            let fixture = config.history_json.clone().unwrap_or_default();
            coolapk_history_from_cache_or_refresh(
                &db,
                &package_name,
                &latest.aid,
                config.mode,
                &manifest,
                Some(&fixture),
                None,
                &mut history_diagnostics,
            )
        }
        Some(latest) => {
            let injected = config
                .detail_transport
                .as_deref()
                .filter(|transport| transport.supports_history());
            if let Some(transport) = injected {
                coolapk_history_from_cache_or_refresh(
                    &db,
                    &package_name,
                    &latest.aid,
                    config.mode,
                    &manifest,
                    None,
                    Some(transport),
                    &mut history_diagnostics,
                )
            } else if config.detail_transport.is_some() || fixture_detail {
                None
            } else if config.offline_fixtures {
                coolapk_history_from_cache_or_refresh(
                    &db,
                    &package_name,
                    &latest.aid,
                    ProviderCacheMode::CacheOnly,
                    &manifest,
                    None,
                    None,
                    &mut history_diagnostics,
                )
            } else {
                let transport = default_transport.get_or_insert_with(|| {
                    UreqCoolapkTransport::new(config.cache_db_path.parent())
                });
                coolapk_history_from_cache_or_refresh(
                    &db,
                    &package_name,
                    &latest.aid,
                    config.mode,
                    &manifest,
                    None,
                    Some(transport),
                    &mut history_diagnostics,
                )
            }
        }
        None => None,
    };
    let detail = coolapk_detail_json(&package_name, &result.detail_json, history_json.as_deref())
        .map_err(mlua::Error::external)?;
    let available = detail["available"].as_bool().unwrap_or(false);
    let candidates = detail["candidates"].clone();
    let mut diagnostics = result
        .diagnostics
        .iter()
        .map(provider_diagnostic_json)
        .collect::<Vec<_>>();
    diagnostics.extend(history_diagnostics);
    if !available {
        diagnostics.push(json!({
            "code": COOLAPK_PACKAGE_NOT_FOUND,
            "message": format!("CoolApk has no app for package '{package_name}'"),
            "provider": COOLAPK_PROVIDER_ID,
            "package_name": package_name,
            "cache_key": result.cache_key,
        }));
    }
    provider_envelope_to_lua(
        lua,
        json!({
            "provider": COOLAPK_PROVIDER_ID,
            "request": "detail",
            "endpoint_id": DEFAULT_COOLAPK_ENDPOINT_ID,
            "endpoint_url": COOLAPK_API_BASE,
            "package_name": package_name,
            "available": available,
            "cache_key": result.cache_key,
            "source": provider_source_json(result.source),
            "candidates": candidates,
            "diagnostics": diagnostics,
        }),
    )
}

/// Loads the cached, fixture, or live `downloadVersionList` body for an
/// available app.
///
/// History is optional: any failure (network, cache-only miss, Manifest or
/// provenance rejection, malformed body) is reported as a non-fatal
/// `provider.coolapk.history_unavailable` diagnostic and the latest release is
/// still returned. In the offline fixture harness a plain cache miss is silent.
#[allow(clippy::too_many_arguments)]
fn coolapk_history_from_cache_or_refresh(
    db: &CacheDb,
    package_name: &str,
    aid: &str,
    mode: ProviderCacheMode,
    manifest: &Option<PackageManifest>,
    fixture: Option<&str>,
    transport: Option<&dyn CoolapkDetailTransport>,
    diagnostics: &mut Vec<Value>,
) -> Option<String> {
    let unavailable = |message: String| {
        json!({
            "code": COOLAPK_HISTORY_UNAVAILABLE,
            "message": message,
            "provider": COOLAPK_PROVIDER_ID,
            "package_name": package_name,
            "aid": aid,
        })
    };
    let history = read_or_refresh_coolapk_history(db, package_name, aid, mode, || {
        if let Some(fixture) = fixture {
            require_manifest_body(manifest, COOLAPK_PROVIDER_ID, fixture)
                .map_err(|source| source.to_string())?;
            return Ok(fixture.to_owned());
        }
        let Some(transport) = transport else {
            return Err("no CoolApk history source is available".to_owned());
        };
        crate::permissions::enforce_builtin_before_live_fetch(db, COOLAPK_PROVIDER_ID)
            .map_err(|source| source.to_string())?;
        let body = transport.fetch_history(aid)?;
        require_manifest_body(manifest, COOLAPK_PROVIDER_ID, &body)
            .map_err(|source| source.to_string())?;
        Ok(body)
    });
    let history = match history {
        Ok(history) => history,
        Err(CoolapkOperationError::Cache(ProviderCacheOperationError::CacheOnlyMiss {
            ..
        })) if fixture.is_none() && transport.is_none() => {
            return None;
        }
        Err(error) => {
            diagnostics.push(unavailable(format!(
                "CoolApk version history unavailable: {error}"
            )));
            return None;
        }
    };
    if let Err(error) = reject_unproven_manifest_cache(
        manifest,
        COOLAPK_PROVIDER_ID,
        history.source,
        &history.source_response_sha512,
        history.provenance_schema_version.as_deref(),
    ) {
        diagnostics.push(unavailable(format!(
            "CoolApk version history unavailable: {error}"
        )));
        return None;
    }
    diagnostics.extend(history.diagnostics.iter().map(provider_diagnostic_json));
    Some(history.history_json)
}

/// Serves `getter.provider.google_play.update_candidates` through the host
/// bridge registered by the embedder.
///
/// getter never contacts Google Play itself. Without an available bridge the
/// envelope is returned with `available = false` and a
/// `provider.google_play.bridge_unavailable` diagnostic, never fake data.
fn google_play_update_candidates_envelope(
    lua: &Lua,
    spec: Table,
    config: GooglePlayProviderHostConfig,
) -> mlua::Result<Table> {
    const CONTEXT: &str = "Google Play provider host";
    let package_name = required_provider_lua_string(&spec, "package_name", CONTEXT)?;
    let endpoint_id = optional_lua_string_field(&spec, "endpoint_id", CONTEXT)?;
    let locale = optional_lua_string_field(&spec, "locale", CONTEXT)?;
    let device_profile = optional_lua_string_field(&spec, "device_profile", CONTEXT)?;
    crate::permissions::require_builtin_source(&config.data_dir, GOOGLE_PLAY_PROVIDER_ID)
        .map_err(deny_lua)?;
    if let Some(endpoint_id) = &endpoint_id {
        if endpoint_id != DEFAULT_GOOGLE_PLAY_ENDPOINT_ID {
            return Err(mlua::Error::external(format!(
                "{CONTEXT} endpoint_id '{endpoint_id}' is not installed"
            )));
        }
    }
    let mut envelope = json!({
        "provider": GOOGLE_PLAY_PROVIDER_ID,
        "request": "details",
        "endpoint_id": DEFAULT_GOOGLE_PLAY_ENDPOINT_ID,
        "package_name": package_name,
        "available": false,
        "source": "host_bridge",
        "candidates": [],
        "diagnostics": [],
    });
    let Some(bridge) = config.available_bridge() else {
        envelope["diagnostics"] = json!([{
            "code": GOOGLE_PLAY_BRIDGE_UNAVAILABLE,
            "message": format!(
                "Google Play host bridge is unavailable; cannot look up '{package_name}'"
            ),
            "provider": GOOGLE_PLAY_PROVIDER_ID,
            "package_name": package_name,
        }]);
        return provider_envelope_to_lua(lua, envelope);
    };
    let request = GooglePlayBridgeRequest {
        package_name: package_name.clone(),
        endpoint_id: DEFAULT_GOOGLE_PLAY_ENDPOINT_ID.to_owned(),
        locale,
        device_profile,
    };
    match bridge.fetch_release(&request) {
        Ok(response) => {
            let candidates = google_play_update_candidates(&package_name, &response);
            if let Some(diagnostic) =
                google_play_status_diagnostic(&package_name, &response, candidates.len())
            {
                envelope["diagnostics"] = json!([diagnostic]);
            }
            envelope["available"] = json!(!candidates.is_empty());
            if let Some(title) = response.title {
                envelope["title"] = json!(title);
            }
            envelope["candidates"] =
                serde_json::to_value(candidates).map_err(mlua::Error::external)?;
        }
        Err(error) => {
            envelope["diagnostics"] = json!([{
                "code": GOOGLE_PLAY_BRIDGE_FAILED,
                "message": format!("Google Play host bridge failed: {error}"),
                "provider": GOOGLE_PLAY_PROVIDER_ID,
                "package_name": package_name,
            }]);
        }
    }
    provider_envelope_to_lua(lua, envelope)
}

const LSPOSED_PACKAGE_NOT_FOUND: &str = "provider.lsposed.package_not_found";

/// Serves getter.provider.lsposed.update_candidates.
///
/// Spec: { package_name, endpoint_id? ("official" | "backup"), modules_url?,
/// include_prereleases? }. The catalog comes from the provider cache, a fixture
/// body, an injected transport, or the default live transport. A failed fetch of
/// the canonical catalog falls back to the official backup mirror when that
/// mirror host is granted.
fn lsposed_update_candidates_envelope(
    lua: &Lua,
    spec: Table,
    config: LsposedProviderHostConfig,
) -> mlua::Result<Table> {
    const CONTEXT: &str = "LSPosed provider host";
    let package_name = required_provider_lua_string(&spec, "package_name", CONTEXT)?;
    let endpoint_id = optional_lua_string_field(&spec, "endpoint_id", CONTEXT)?;
    let modules_url = optional_lua_string_field(&spec, "modules_url", CONTEXT)?;
    let include_prereleases = match spec.get::<LuaValue>("include_prereleases")? {
        LuaValue::Nil => false,
        LuaValue::Boolean(value) => value,
        _ => {
            return Err(mlua::Error::external(format!(
                "{CONTEXT} include_prereleases must be a boolean"
            )))
        }
    };
    let endpoint = resolve_lsposed_endpoint(endpoint_id.as_deref(), modules_url.as_deref())
        .map_err(|reason| mlua::Error::external(format!("{CONTEXT} {reason}")))?;
    let data_dir = config.cache_db_path.parent().map(Path::to_path_buf);
    if let Some(data_dir) = &data_dir {
        crate::permissions::require_ids(data_dir, &lsposed_permission_ids(&endpoint.modules_url))
            .map_err(deny_lua)?;
    }
    let allow_backup_fallback = match &data_dir {
        Some(data_dir) => crate::permissions::require_ids(
            data_dir,
            &lsposed_permission_ids(LSPOSED_BACKUP_MODULES_URL),
        )
        .is_ok(),
        None => true,
    };
    let db = CacheDb::open(&config.cache_db_path).map_err(mlua::Error::external)?;
    let manifest = config.manifest.clone();
    let fixture = config.modules_json.clone();
    let injected = config.catalog_transport.clone();
    let fetch_endpoint = endpoint.clone();
    let result = read_or_refresh_lsposed_catalog(&db, endpoint.clone(), config.mode, || {
        if let Some(body) = fixture {
            require_manifest_body(&manifest, LSPOSED_PROVIDER_ID, &body)
                .map_err(|source| source.to_string())?;
            return Ok((body, fetch_endpoint.modules_url.clone()));
        }
        crate::permissions::enforce_builtin_before_live_fetch(&db, LSPOSED_PROVIDER_ID)
            .map_err(|source| source.to_string())?;
        let default_transport;
        let transport: &dyn LsposedCatalogTransport = match injected.as_deref() {
            Some(transport) => transport,
            None => {
                default_transport = UreqLsposedCatalogTransport::default();
                &default_transport
            }
        };
        let fetched = fetch_lsposed_catalog(transport, &fetch_endpoint, allow_backup_fallback)?;
        require_manifest_body(&manifest, LSPOSED_PROVIDER_ID, &fetched.body)
            .map_err(|source| source.to_string())?;
        Ok((fetched.body, fetched.served_url))
    })
    .map_err(mlua::Error::external)?;
    reject_unproven_manifest_cache(
        &manifest,
        LSPOSED_PROVIDER_ID,
        result.source,
        &result.source_response_sha512,
        result.provenance_schema_version.as_deref(),
    )?;
    let module = lsposed_module(&result.modules, &package_name);
    let candidates = module
        .map(|module| {
            lsposed_update_candidates_with_options(
                module,
                LsposedCandidateOptions {
                    include_prereleases,
                },
            )
        })
        .unwrap_or_default();
    let mut diagnostics = result
        .diagnostics
        .iter()
        .map(provider_diagnostic_json)
        .collect::<Vec<_>>();
    if let Some(served) = &result.served_url {
        if served != &result.endpoint.modules_url {
            diagnostics.push(json!({
                "code": crate::lsposed_repo::LSPOSED_MIRROR_FALLBACK_CODE,
                "message": format!(
                    "LSPosed catalog {} was unavailable; served from mirror {served}",
                    result.endpoint.modules_url
                ),
                "provider": LSPOSED_PROVIDER_ID,
                "served_url": served,
                "cache_key": result.cache_key,
            }));
        }
    }
    if module.is_none() {
        diagnostics.push(json!({
            "code": LSPOSED_PACKAGE_NOT_FOUND,
            "message": format!("LSPosed repository has no listed module '{package_name}'"),
            "provider": LSPOSED_PROVIDER_ID,
            "package_name": package_name,
            "cache_key": result.cache_key,
        }));
    }
    provider_envelope_to_lua(
        lua,
        json!({
            "provider": LSPOSED_PROVIDER_ID,
            "request": "modules",
            "endpoint_id": result.endpoint.endpoint_id,
            "endpoint_url": result.endpoint.modules_url,
            "served_url": result.served_url,
            "package_name": package_name,
            "available": module.is_some(),
            "cache_key": result.cache_key,
            "source": provider_source_json(result.source),
            "candidates": candidates,
            "diagnostics": diagnostics,
        }),
    )
}

fn required_provider_lua_string(
    table: &Table,
    field: &'static str,
    context: &str,
) -> mlua::Result<String> {
    match table.get::<LuaValue>(field)? {
        LuaValue::String(value) => {
            let value = value.to_str()?.trim().to_owned();
            if value.is_empty() {
                Err(mlua::Error::external(format!("{context} missing {field}")))
            } else {
                Ok(value)
            }
        }
        LuaValue::Nil => Err(mlua::Error::external(format!("{context} missing {field}"))),
        other => Err(mlua::Error::external(format!(
            "{context} {field} must be a string, got {}",
            other.type_name()
        ))),
    }
}

fn provider_envelope_to_lua(lua: &Lua, mut value: Value) -> mlua::Result<Table> {
    if value
        .get("candidates")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        if let Some(object) = value.as_object_mut() {
            object.remove("candidates");
        }
    }
    json_object_to_lua(lua, value)
}

fn provider_call_from_envelope(envelope: &Table) -> mlua::Result<Value> {
    let mut object = Map::new();
    for key in [
        "provider",
        "request",
        "endpoint_id",
        "endpoint_url",
        "served_url",
        "package_name",
        "owner",
        "repo",
        "cache_key",
        "source",
        "diagnostics",
    ] {
        let value: LuaValue = envelope.get(key)?;
        if !matches!(value, LuaValue::Nil) {
            object.insert(key.to_owned(), lua_value_to_json(value)?);
        }
    }
    Ok(Value::Object(object))
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
fn envelope_candidates(envelope: Table) -> mlua::Result<LuaValue> {
    envelope.get("candidates")
}

fn json_object_to_lua(lua: &Lua, value: Value) -> mlua::Result<Table> {
    match json_value_to_lua(lua, value)? {
        LuaValue::Table(table) => Ok(table),
        _ => Err(mlua::Error::external(
            "provider host envelope must be an object",
        )),
    }
}

fn lua_integer(value: i64, original: &serde_json::Number) -> mlua::Result<LuaValue> {
    mlua::Integer::try_from(value)
        .map(LuaValue::Integer)
        .map_err(|_| {
            mlua::Error::external(format!(
                "provider host integer {original} cannot be represented"
            ))
        })
}

fn json_value_to_lua(lua: &Lua, value: Value) -> mlua::Result<LuaValue> {
    match value {
        Value::Null => Ok(LuaValue::Nil),
        Value::Bool(value) => Ok(LuaValue::Boolean(value)),
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                return lua_integer(value, &number);
            }
            if let Some(value) = number.as_u64() {
                if let Ok(value) = i64::try_from(value) {
                    return lua_integer(value, &number);
                }
            }
            Ok(LuaValue::Number(number.as_f64().ok_or_else(|| {
                mlua::Error::external(format!(
                    "provider host number {number} cannot be represented"
                ))
            })?))
        }
        Value::String(value) => lua.create_string(value).map(LuaValue::String),
        Value::Array(values) => {
            let table = lua.create_table()?;
            for (index, value) in values.into_iter().enumerate() {
                table.raw_set(index + 1, json_value_to_lua(lua, value)?)?;
            }
            Ok(LuaValue::Table(table))
        }
        Value::Object(values) => {
            let table = lua.create_table()?;
            for (key, value) in values {
                if !value.is_null() {
                    table.set(key, json_value_to_lua(lua, value)?)?;
                }
            }
            Ok(LuaValue::Table(table))
        }
    }
}

fn lua_value_to_json(value: LuaValue) -> mlua::Result<Value> {
    match value {
        LuaValue::Nil => Ok(Value::Null),
        LuaValue::Boolean(value) => Ok(Value::Bool(value)),
        LuaValue::Integer(value) => Ok(json!(value)),
        LuaValue::Number(value) => Ok(json!(value)),
        LuaValue::String(value) => Ok(Value::String(value.to_str()?.to_owned())),
        LuaValue::Table(table) => lua_table_to_json_value(table),
        _ => Err(mlua::Error::external(
            "provider host trace contains unsupported Lua value",
        )),
    }
}

fn lua_table_to_json_value(table: Table) -> mlua::Result<Value> {
    let mut len = 0;
    for pair in table.clone().pairs::<LuaValue, LuaValue>() {
        let (key, _) = pair?;
        if let LuaValue::Integer(index) = key {
            if index > 0 {
                len = len.max(index as usize);
                continue;
            }
        }
        let mut object = Map::new();
        for pair in table.pairs::<LuaValue, LuaValue>() {
            let (key, value) = pair?;
            let key = match key {
                LuaValue::String(value) => value.to_str()?.to_owned(),
                LuaValue::Integer(value) => value.to_string(),
                _ => {
                    return Err(mlua::Error::external(
                        "provider host trace table keys must be strings or positive integers",
                    ))
                }
            };
            object.insert(key, lua_value_to_json(value)?);
        }
        return Ok(Value::Object(object));
    }
    let mut array = Vec::with_capacity(len);
    for index in 1..=len {
        array.push(lua_value_to_json(table.raw_get(index)?)?);
    }
    Ok(Value::Array(array))
}

#[derive(Debug, Clone)]
struct PackageManifest(getter_core::manifest::PackageManifest);

impl PackageManifest {
    fn load(path: impl AsRef<Path>) -> Result<Self, LuaProviderHostOperationError> {
        let path = path.as_ref();
        let source = match std::fs::read_to_string(path) {
            Ok(source) => source,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(source) => {
                return Err(LuaProviderHostOperationError::ReadManifest {
                    path: path.to_path_buf(),
                    source,
                })
            }
        };
        getter_core::manifest::PackageManifest::parse(&source)
            .map(Self)
            .map_err(|source| LuaProviderHostOperationError::InvalidManifest {
                path: path.to_path_buf(),
                reason: source.to_string(),
            })
    }

    fn allows_body(&self, body: &str) -> bool {
        self.allows_sha512(&sha512_hex(body.as_bytes()))
    }

    fn allows_sha512(&self, digest: &str) -> bool {
        self.0.contains_sha512(digest)
    }
}

fn sha512_hex(body: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(body);
    getter_core::hex_lower(hasher.finalize())
}

fn require_manifest_body(
    manifest: &Option<PackageManifest>,
    provider: &str,
    body: &str,
) -> mlua::Result<()> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    if manifest.allows_body(body) {
        return Ok(());
    }
    Err(mlua::Error::external(format!(
        "{PROVIDER_RESPONSE_NOT_IN_MANIFEST}: {provider} provider response body is not listed in package Manifest"
    )))
}

fn reject_unproven_manifest_cache(
    manifest: &Option<PackageManifest>,
    provider: &str,
    source: ProviderCacheSource,
    source_response_sha512: &[String],
    provenance_schema_version: Option<&str>,
) -> mlua::Result<()> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    if source == ProviderCacheSource::Refreshed {
        return Ok(());
    }
    if provenance_schema_version != Some(PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1)
        || source_response_sha512.is_empty()
    {
        return Err(mlua::Error::external(format!(
            "{PROVIDER_CACHE_PROVENANCE_MISSING}: {provider} provider cache lacks Manifest-compatible source response provenance"
        )));
    }
    if source_response_sha512
        .iter()
        .all(|digest| manifest.allows_sha512(digest))
    {
        return Ok(());
    }
    Err(mlua::Error::external(format!(
        "{PROVIDER_RESPONSE_NOT_IN_MANIFEST}: {provider} provider cache source response digest is not listed in package Manifest"
    )))
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
pub(crate) fn provider_cache_mode(
    mode: Option<&str>,
) -> Result<ProviderCacheMode, LuaProviderHostOperationError> {
    match mode {
        Some("force_refresh") => Ok(ProviderCacheMode::ForceRefresh),
        Some("use_cached") | None => Ok(ProviderCacheMode::UseCached),
        Some(other) => Err(LuaProviderHostOperationError::InvalidRequest(format!(
            "unknown mode '{other}'"
        ))),
    }
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
fn find_repository(
    data_dir: &Path,
    repository_id: &RepositoryId,
) -> Result<StoredRepository, LuaProviderHostOperationError> {
    crate::text_state_store::list_repositories(data_dir)
        .map_err(|error| LuaProviderHostOperationError::InvalidRequest(error.to_string()))?
        .into_iter()
        .map(Into::into)
        .find(|repository: &StoredRepository| &repository.id == repository_id)
        .ok_or_else(|| {
            LuaProviderHostOperationError::InvalidRequest(format!(
                "repository '{repository_id}' is not registered"
            ))
        })
}

#[cfg(feature = "lua-provider-host-dev")]
#[allow(dead_code)]
fn repo_path(repository: &StoredRepository) -> Result<PathBuf, LuaProviderHostOperationError> {
    repository.path.as_ref().map(PathBuf::from).ok_or_else(|| {
        LuaProviderHostOperationError::InvalidRequest(format!(
            "repository '{}' has no path",
            repository.id
        ))
    })
}

fn required_lua_string(table: &Table, field: &'static str) -> mlua::Result<String> {
    let value: Option<String> = table.get(field)?;
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            mlua::Error::external(format!("GitHub release provider host missing {field}"))
        })
}

fn optional_lua_bool(table: &Table, field: &'static str) -> mlua::Result<Option<bool>> {
    match table.get::<LuaValue>(field)? {
        LuaValue::Nil => Ok(None),
        LuaValue::Boolean(value) => Ok(Some(value)),
        _ => Err(mlua::Error::external(format!(
            "GitHub release provider host {field} must be a boolean"
        ))),
    }
}

fn optional_lua_string_field(
    table: &Table,
    field: &'static str,
    context: &'static str,
) -> mlua::Result<Option<String>> {
    match table.get::<LuaValue>(field)? {
        LuaValue::Nil => Ok(None),
        LuaValue::String(value) => {
            let value = value.to_str()?;
            let value = value.trim();
            Ok((!value.is_empty()).then(|| value.to_owned()))
        }
        _ => Err(mlua::Error::external(format!(
            "{context} {field} must be a string"
        ))),
    }
}

fn asset_filter_from_lua(value: LuaValue) -> mlua::Result<GithubAssetFilter> {
    match value {
        LuaValue::Nil => Ok(GithubAssetFilter::default()),
        LuaValue::Table(table) => Ok(GithubAssetFilter {
            include: optional_lua_string(&table, "include")?,
            exclude: optional_lua_string(&table, "exclude")?,
            apk_only: optional_lua_bool(&table, "apk_only")?.unwrap_or(false),
        }),
        _ => Err(mlua::Error::external(
            "GitHub release provider host asset must be a table",
        )),
    }
}

fn optional_lua_string(table: &Table, field: &'static str) -> mlua::Result<Option<String>> {
    match table.get::<LuaValue>(field)? {
        LuaValue::Nil => Ok(None),
        LuaValue::String(value) => Ok(Some(value.to_str()?.to_owned())),
        _ => Err(mlua::Error::external(format!(
            "GitHub release provider host asset.{field} must be a string"
        ))),
    }
}

fn github_eligible_release_count(
    releases: &[GithubRelease],
    options: &GithubReleaseCandidateOptions,
) -> usize {
    releases
        .iter()
        .filter(|release| !release.draft)
        .filter(|release| options.include_prereleases || !release.prerelease)
        .count()
}

fn provider_source_json(source: ProviderCacheSource) -> &'static str {
    match source {
        ProviderCacheSource::Cache => "cache",
        ProviderCacheSource::Refreshed => "refreshed",
        ProviderCacheSource::Stale => "stale",
    }
}

fn provider_diagnostic_json(diagnostic: &ProviderCacheDiagnostic) -> Value {
    json!({
        "code": diagnostic.code,
        "message": diagnostic.message,
        "cache_key": diagnostic.cache_key,
        "provider": diagnostic.provider,
        "stale_fetched_at_unix": diagnostic.stale_fetched_at_unix,
    })
}

#[cfg(all(test, feature = "lua-provider-host-dev"))]
mod tests {
    use super::*;
    use getter_core::{RepositoryId, RepositoryPriority};
    use getter_storage::{CacheDb, ProviderResponseUpsert};
    use serde_json::json;
    use std::fs;

    const FDROID_INDEX_FIXTURE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<fdroid>
  <repo name="F-Droid" timestamp="1700000000" url="https://f-droid.org/repo" />
  <application id="org.fdroid.fdroid">
    <name>F-Droid</name>
    <summary>App repository client</summary>
    <package>
      <version>1.20.0</version>
      <versioncode>1020000</versioncode>
      <apkname>org.fdroid.fdroid_1020000.apk</apkname>
      <hash type="sha256">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</hash>
      <size>1234567</size>
    </package>
  </application>
</fdroid>
"#;

    const GITHUB_RELEASES_FIXTURE: &str = r#"[
  {
    "tag_name": "v1.20.0",
    "name": "F-Droid 1.20.0",
    "draft": false,
    "prerelease": false,
    "published_at": "2026-06-01T00:00:00Z",
    "assets": [
      {
        "name": "F-Droid.apk",
        "browser_download_url": "https://github.com/f-droid/fdroidclient/releases/download/v1.20.0/F-Droid.apk",
        "content_type": "application/vnd.android.package-archive",
        "size": 12345,
        "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      }
    ]
  }
]"#;

    #[test]
    fn fdroid_package_eval_uses_builtin_luaclass_and_provider_cache() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_fdroid_package_fixture(data_dir, "org.fdroid.fdroid");

        let first = fdroid_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(first["operation"], "fdroid.package_eval.fixture");
        assert_eq!(first["provider_calls"][0]["source"], "refreshed");
        assert_eq!(first["provider_calls"][0]["endpoint_id"], "official");
        assert_eq!(
            first["provider_calls"][0]["package_name"],
            "org.fdroid.fdroid"
        );
        assert_eq!(first["package"]["name"], "F-Droid");
        assert_eq!(first["package"]["source_priority"], json!(["fdroid"]));
        assert_eq!(first["package"]["updates"][0]["version"], "1.20.0");
        assert_eq!(first["package"]["updates"][0]["version_code"], 1020000);
        assert_eq!(first["package"]["updates"][0]["source"], "fdroid");
        assert_eq!(
            first["package"]["updates"][0]["artifacts"][0]["url"],
            "https://f-droid.org/repo/org.fdroid.fdroid_1020000.apk"
        );
        assert_eq!(
            first["package"]["updates"][0]["artifacts"][0]["sha256"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        let cache_key = first["provider_calls"][0]["cache_key"].as_str().unwrap();
        assert!(CacheDb::open(data_dir.join("cache.db"))
            .unwrap()
            .provider_response(cache_key)
            .unwrap()
            .is_some());

        let second = fdroid_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(second["provider_calls"][0]["source"], "cache");
        assert_eq!(second["package"]["updates"][0]["version"], "1.20.0");
    }

    #[test]
    fn fdroid_package_eval_reports_package_not_found_diagnostics() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_fdroid_package_fixture(data_dir, "missing.package");

        let result = fdroid_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["package"]["updates"], json!([]));
        assert_eq!(
            result["provider_calls"][0]["diagnostics"][0]["code"],
            FDROID_PACKAGE_NOT_FOUND
        );
        assert_eq!(
            result["provider_calls"][0]["diagnostics"][0]["provider"],
            FDROID_PROVIDER_ID
        );
        assert_eq!(
            result["provider_calls"][0]["diagnostics"][0]["package_name"],
            "missing.package"
        );
    }

    #[test]
    fn github_package_eval_uses_builtin_luaclass_and_provider_cache() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_github_package_fixture(data_dir, "[.]apk$");

        let first = github_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "releases_json": GITHUB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(first["operation"], "github.package_eval.fixture");
        assert_eq!(first["provider_calls"][0]["source"], "refreshed");
        assert_eq!(first["provider_calls"][0]["endpoint_id"], "github");
        assert_eq!(first["package"]["name"], "F-Droid");
        assert_eq!(first["package"]["source_priority"], json!(["github"]));
        assert_eq!(first["package"]["updates"][0]["version"], "v1.20.0");
        assert_eq!(first["package"]["updates"][0]["source"], "github");
        assert_eq!(
            first["package"]["updates"][0]["artifacts"][0]["sha256"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        let cache_key = first["provider_calls"][0]["cache_key"].as_str().unwrap();
        assert!(CacheDb::open(data_dir.join("cache.db"))
            .unwrap()
            .provider_response(cache_key)
            .unwrap()
            .is_some());

        let second = github_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(second["provider_calls"][0]["source"], "cache");
        assert_eq!(second["package"]["updates"][0]["version"], "v1.20.0");
    }

    #[test]
    fn github_package_eval_uses_configured_endpoint_id() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_github_package_fixture_with_endpoint_id(data_dir, "[.]apk$", Some("mirror"));

        let result = github_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "endpoint_id": "mirror",
                "releases_json": GITHUB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["endpoint_id"], "mirror");
        assert_eq!(result["package"]["updates"][0]["source"], "github");
    }

    #[test]
    fn github_package_eval_reports_asset_filter_diagnostics() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_github_package_fixture(data_dir, "[.]zip$");

        let result = github_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "releases_json": GITHUB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["package"]["updates"], json!([]));
        assert_eq!(
            result["provider_calls"][0]["diagnostics"][0]["code"],
            GITHUB_ASSET_NOT_FOUND
        );
        assert_eq!(
            result["provider_calls"][0]["diagnostics"][0]["provider"],
            GITHUB_PROVIDER_ID
        );
    }

    #[test]
    fn stable_provider_host_exists_only_in_provider_backed_operation() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local provider_type = type(getter and getter.provider)
local builtin_provider_type = type(getter_builtin and getter_builtin.provider)
return package_version {
  name = provider_type .. ":" .. builtin_provider_type,
  updates = {
    {
      version = "1.0.0",
      artifacts = {
        { name = "placeholder", url = "https://example.invalid/placeholder.apk" },
      },
    },
  },
}
"#,
        )
        .unwrap();
        register_official_repository(data_dir, &repo_root);
        let layout = RepositoryPackageDirectoryLayout::load(&repo_root).unwrap();
        let package = layout
            .package(&"android/app/org.fdroid.fdroid".parse().unwrap())
            .unwrap();
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();
        let plain = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("official").unwrap(),
            package,
            &metadata,
            script,
            |_| Ok(()),
        )
        .unwrap();

        assert_eq!(plain.name, "nil:nil");

        let stable = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(stable["package"]["name"], "table:table");
    }

    #[test]
    fn stable_provider_host_evaluates_fdroid_release_envelope() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("org.fdroid.fdroid"),
            Some(FDROID_INDEX_FIXTURE),
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["operation"], "provider.package_eval.fixture");
        assert_eq!(result["provider_calls"][0]["provider"], FDROID_PROVIDER_ID);
        assert_eq!(result["provider_calls"][0]["request"], "catalog");
        assert_eq!(result["provider_calls"][0]["source"], "refreshed");
        assert_eq!(result["package"]["updates"][0]["version"], "1.20.0");
        assert_eq!(result["package"]["updates"][0]["version_code"], 1020000);
        assert_eq!(
            result["package"]["updates"][0]["artifacts"][0]["sha256"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(result["package"]["updates"].is_array());
        assert_eq!(result["runtime_hooks"], json!([]));
        assert!(CacheDb::open(data_dir.join("cache.db"))
            .unwrap()
            .provider_response(result["provider_calls"][0]["cache_key"].as_str().unwrap())
            .unwrap()
            .is_some());
    }

    #[test]
    fn stable_provider_host_evaluates_github_release_envelope() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/app/org.fdroid.fdroid",
            stable_github_script("[.]apk$"),
            Some(GITHUB_RELEASES_FIXTURE),
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "github_releases_json": GITHUB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], GITHUB_PROVIDER_ID);
        assert_eq!(result["provider_calls"][0]["request"], "releases");
        assert_eq!(result["package"]["updates"][0]["version"], "v1.20.0");
        assert_eq!(result["package"]["updates"][0]["source"], "github");
        assert_eq!(
            result["package"]["updates"][0]["artifacts"][0]["file_name"],
            "F-Droid.apk"
        );
    }

    #[test]
    fn stable_provider_host_omits_no_candidate_updates() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("missing.package"),
            Some(FDROID_INDEX_FIXTURE),
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["package"]["updates"], json!([]));
        assert_eq!(
            result["provider_calls"][0]["diagnostics"][0]["code"],
            FDROID_PACKAGE_NOT_FOUND
        );
    }

    #[test]
    fn stable_provider_builtin_fdroid_luaclass_calls_stable_host() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package {
  package_name = "org.fdroid.fdroid",
}
"#,
            Some(FDROID_INDEX_FIXTURE),
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], FDROID_PROVIDER_ID);
        assert_eq!(result["provider_calls"][0]["request"], "catalog");
        assert_eq!(result["provider_calls"][0]["endpoint_id"], "official");
        assert_eq!(result["package"]["source_priority"], json!(["fdroid"]));
        assert_eq!(result["package"]["updates"][0]["version"], "1.20.0");
        assert_eq!(result["package"]["updates"][0]["source"], "fdroid");
    }

    #[test]
    fn stable_provider_builtin_fdroid_accepts_configured_endpoint_id() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package {
  package_name = "org.fdroid.fdroid",
  endpoint_id = "mirror",
}
"#,
            Some(FDROID_INDEX_FIXTURE),
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_endpoint_id": "mirror",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["endpoint_id"], "mirror");
        assert_eq!(result["package"]["updates"][0]["source"], "fdroid");
    }

    #[test]
    fn stable_provider_builtin_fdroid_rejects_uninstalled_endpoint_id() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package {
  package_name = "org.fdroid.fdroid",
  endpoint_id = "mirror",
}
"#,
            Some(FDROID_INDEX_FIXTURE),
            false,
        );

        let err = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap_err();

        assert!(err
            .to_string()
            .contains("F-Droid provider host endpoint_id 'mirror' is not installed"));
    }

    #[test]
    fn stable_provider_builtin_github_luaclass_calls_stable_host() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/app/org.fdroid.fdroid",
            r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "F-Droid",
  android_package = "org.fdroid.fdroid",
  owner = "f-droid",
  repo = "fdroidclient",
  asset = { include = "[.]apk$" },
}
"#,
            Some(GITHUB_RELEASES_FIXTURE),
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "github_releases_json": GITHUB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], GITHUB_PROVIDER_ID);
        assert_eq!(result["provider_calls"][0]["request"], "releases");
        assert_eq!(result["provider_calls"][0]["endpoint_id"], "github");
        assert_eq!(result["package"]["name"], "F-Droid");
        assert_eq!(
            result["package"]["installed"][0]["package_name"],
            "org.fdroid.fdroid"
        );
        assert_eq!(result["package"]["source_priority"], json!(["github"]));
        assert_eq!(result["package"]["updates"][0]["version"], "v1.20.0");
        assert_eq!(result["package"]["updates"][0]["source"], "github");
    }

    #[test]
    fn android_apk_luaclasses_respect_explicit_asset_filters_selecting_non_apk_bundles() {
        let releases = r#"[
          {
            "tag_name": "1.0.0",
            "draft": false,
            "prerelease": false,
            "assets": [
              {
                "name": "app-1.0.0.apks",
                "content_type": "application/octet-stream",
                "browser_download_url": "https://github.com/example/app/releases/download/1.0.0/app-1.0.0.apks"
              },
              {
                "name": "app-1.0.0-arm64-v8a.apk",
                "content_type": "application/vnd.android.package-archive",
                "browser_download_url": "https://github.com/example/app/releases/download/1.0.0/app-1.0.0-arm64-v8a.apk"
              }
            ]
          }
        ]"#;
        let script = r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")

return github_android.package {
  name = "Example",
  android_package = "org.fdroid.fdroid",
  owner = "example",
  repo = "app",
  asset = { include = "[.]apks$" },
}
"#;
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/app/org.fdroid.fdroid",
            script,
            Some(releases),
            false,
        );
        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "github_releases_json": releases
            })
            .to_string(),
        )
        .unwrap();
        let names = result["package"]["updates"][0]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|artifact| artifact["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec!["app-1.0.0.apks"],
            "an explicit asset filter must not be overridden by apk_only"
        );

        // GitLab: a markdown link labelled "Release 1.2" whose URL ends in .apk.
        let gitlab_releases = r#"[
          {
            "name": "1.2",
            "tag_name": "1.2",
            "description": "[Release 1.2](https://gitlab.com/group/app/-/releases/1.2/downloads/app-1.2.apk) [notes.txt](/uploads/aabb/notes.txt)",
            "upcoming_release": false,
            "project_id": 42,
            "assets": {"links": []}
          }
        ]"#;
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_gitlab_package_fixture(
            data_dir,
            r#"#!/bin/upa-lua v1
local gitlab_android = require("luaclass.gitlab_android_apk")
return gitlab_android.package {
  name = "Aurora Store",
  android_package = "com.aurora.store",
  owner = "group",
  repo = "app",
}
"#,
        );
        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/gitlab/AuroraOSS/AuroraStore/com.aurora.store",
                "gitlab_releases_json": gitlab_releases
            })
            .to_string(),
        )
        .unwrap();
        let names = result["package"]["updates"][0]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|artifact| artifact["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        // Non-APK links stay listed for manual selection, flagged manual_only.
        assert_eq!(names, vec!["Release 1.2", "notes.txt"]);
        let artifacts = result["package"]["updates"][0]["artifacts"]
            .as_array()
            .unwrap();
        assert_ne!(artifacts[0]["manual_only"], json!(true));
        assert_eq!(artifacts[1]["manual_only"], json!(true));
    }

    fn github_android_apk_luaclass_filters_out_non_apk_assets_like_public_keys_and_sigs() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        let v2ray_releases = r#"[
          {
            "tag_name": "2.3.15",
            "draft": false,
            "prerelease": false,
            "assets": [
              {
                "name": "v2rayN-public-key.asc",
                "content_type": "binary/octet-stream",
                "size": 547,
                "browser_download_url": "https://github.com/2dust/v2rayNG/releases/download/2.3.15/v2rayN-public-key.asc"
              },
              {
                "name": "v2rayNG_2.3.15_arm64-v8a.apk",
                "content_type": "application/vnd.android.package-archive",
                "size": 32462468,
                "browser_download_url": "https://github.com/2dust/v2rayNG/releases/download/2.3.15/v2rayNG_2.3.15_arm64-v8a.apk"
              },
              {
                "name": "v2rayNG_2.3.15_arm64-v8a.apk.sig",
                "content_type": "binary/octet-stream",
                "size": 171,
                "browser_download_url": "https://github.com/2dust/v2rayNG/releases/download/2.3.15/v2rayNG_2.3.15_arm64-v8a.apk.sig"
              },
              {
                "name": "v2rayNG_2.3.15_x86_64.apk",
                "content_type": "application/vnd.android.package-archive",
                "size": 33514283,
                "browser_download_url": "https://github.com/2dust/v2rayNG/releases/download/2.3.15/v2rayNG_2.3.15_x86_64.apk"
              }
            ]
          }
        ]"#;
        let script = r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")

return github_android.package {
  name = "V2rayNG",
  android_package = "org.fdroid.fdroid",
  owner = "2dust",
  repo = "v2rayNG",
}
"#;
        write_stable_provider_package_fixture(
            data_dir,
            "android/app/org.fdroid.fdroid",
            script,
            Some(v2ray_releases),
            false,
        );
        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "github_releases_json": v2ray_releases
            })
            .to_string(),
        )
        .unwrap();
        let updates = result["package"]["updates"].as_array().unwrap();
        assert_eq!(updates.len(), 1);
        let artifacts = updates[0]["artifacts"].as_array().unwrap();
        let names: Vec<&str> = artifacts
            .iter()
            .map(|a| a["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["v2rayNG_2.3.15_arm64-v8a.apk", "v2rayNG_2.3.15_x86_64.apk"],
            "luaclass.github_android_apk must exclude .asc and .apk.sig assets"
        );
    }

    #[test]
    fn stable_provider_builtin_github_accepts_configured_endpoint_id() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/app/org.fdroid.fdroid",
            r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "F-Droid",
  android_package = "org.fdroid.fdroid",
  owner = "f-droid",
  repo = "fdroidclient",
  asset = { include = "[.]apk$" },
  endpoint_id = "github-mirror",
}
"#,
            Some(GITHUB_RELEASES_FIXTURE),
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "github_endpoint_id": "github-mirror",
                "github_releases_json": GITHUB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["endpoint_id"], "github-mirror");
        assert_eq!(result["package"]["updates"][0]["source"], "github");
    }

    #[test]
    fn stable_provider_builtin_github_rejects_uninstalled_endpoint_id() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/app/org.fdroid.fdroid",
            r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "F-Droid",
  android_package = "org.fdroid.fdroid",
  owner = "f-droid",
  repo = "fdroidclient",
  asset = { include = "[.]apk$" },
  endpoint_id = "github-mirror",
}
"#,
            Some(GITHUB_RELEASES_FIXTURE),
            false,
        );

        let err = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid",
                "github_releases_json": GITHUB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap_err();

        assert!(err
            .to_string()
            .contains("GitHub release provider host endpoint_id 'github-mirror' is not installed"));
    }

    #[test]
    fn stable_provider_host_does_not_install_latest_commit_shape() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/app/org.fdroid.fdroid",
            r#"#!/bin/upa-lua v1
local latest_commit = getter.provider.github.latest_commit
return package_version {
  name = type(latest_commit),
  updates = {
    {
      version = "1.0.0",
      artifacts = {
        { name = "placeholder", url = "https://example.invalid/placeholder.apk" },
      },
    },
  },
}
"#,
            None,
            false,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["package"]["name"], "nil");
    }

    #[test]
    fn stable_provider_hook_wraps_provider_function_and_calls_builtin_original() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("org.fdroid.fdroid"),
            Some(FDROID_INDEX_FIXTURE),
            false,
        );
        write_hook(
            data_dir,
            "10-provider-tag.lua",
            r#"
local original = getter_builtin.provider.fdroid.update_candidates
function getter.provider.fdroid.update_candidates(spec)
  local result = original(spec)
  result.source = "hooked-" .. result.source
  return result
end
"#,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["source"], "hooked-refreshed");
        assert_eq!(result["package"]["updates"][0]["version"], "1.20.0");
        assert_eq!(result["runtime_hooks"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn stable_provider_host_requires_manifest_listed_fixture_body() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("org.fdroid.fdroid"),
            None,
            false,
        );

        let err = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap_err();

        assert!(err.to_string().contains(PROVIDER_RESPONSE_NOT_IN_MANIFEST));
    }

    #[test]
    fn stable_provider_host_uses_manifest_compatible_cache_provenance() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("org.fdroid.fdroid"),
            Some(FDROID_INDEX_FIXTURE),
            false,
        );
        stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["source"], "cache");
        assert_eq!(result["package"]["updates"][0]["version"], "1.20.0");
    }

    #[test]
    fn stable_provider_host_rejects_non_free_cache_hit_without_provenance() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("org.fdroid.fdroid"),
            Some(FDROID_INDEX_FIXTURE),
            false,
        );
        write_fdroid_cache_response(data_dir, Vec::new(), None);

        let err = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap_err();

        assert!(err.to_string().contains(PROVIDER_CACHE_PROVENANCE_MISSING));
    }

    #[test]
    fn stable_provider_host_rejects_cache_provenance_digest_not_in_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("org.fdroid.fdroid"),
            Some(FDROID_INDEX_FIXTURE),
            false,
        );
        write_fdroid_cache_response(
            data_dir,
            vec![sha512_hex(b"different provider body")],
            Some(PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1.to_owned()),
        );

        let err = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap_err();

        assert!(err.to_string().contains(PROVIDER_RESPONSE_NOT_IN_MANIFEST));
    }

    #[test]
    fn stable_provider_host_manifest_check_does_not_apply_to_free_network_script() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_stable_provider_package_fixture(
            data_dir,
            "android/f-droid/app/org.fdroid.fdroid",
            stable_fdroid_script("org.fdroid.fdroid"),
            None,
            true,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "fdroid_index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["package"]["updates"][0]["version"], "1.20.0");
    }

    #[test]
    fn provider_package_eval_prefers_repository_luaclass_over_builtin() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_fdroid_package_fixture(data_dir, "org.fdroid.fdroid");
        let repo_luaclass = data_dir.join("repo/official/luaclass");
        fs::create_dir_all(&repo_luaclass).unwrap();
        fs::write(
            repo_luaclass.join("fdroid_android.lua"),
            r#"
local fdroid = {}

function fdroid.package(spec)
  if spec.package_name ~= "org.fdroid.fdroid" then
    error("repository override package_name mismatch")
  end
  return package_version {
    name = "repository override",
    source_priority = { "repository-override" },
    updates = {
      {
        version = "9.9.9",
        source = "repository-override",
        artifacts = {
          { name = "override.apk", url = "https://example.invalid/override.apk" },
        },
      },
    },
  }
end

return fdroid
"#,
        )
        .unwrap();

        let result = fdroid_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid"
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"], json!([]));
        assert_eq!(result["package"]["name"], "repository override");
        assert_eq!(
            result["package"]["source_priority"],
            json!(["repository-override"])
        );
        assert_eq!(result["package"]["updates"][0]["version"], "9.9.9");
        assert_eq!(
            result["package"]["updates"][0]["source"],
            "repository-override"
        );
    }

    #[test]
    fn fdroid_package_eval_fails_without_source_grants() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_fdroid_package_fixture(data_dir, "org.fdroid.fdroid");
        crate::permissions::revoke(data_dir, "source:fdroid").unwrap();
        crate::permissions::revoke(data_dir, "network:host:f-droid.org").unwrap();

        let error = fdroid_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/f-droid/app/org.fdroid.fdroid",
                "index_xml": FDROID_INDEX_FIXTURE
            })
            .to_string(),
        )
        .unwrap_err();

        let LuaProviderHostOperationError::Permission(required) = error else {
            panic!("expected permission required, got {error}");
        };
        assert!(required.missing.iter().any(|id| id == "source:fdroid"));
        assert!(required
            .missing
            .iter()
            .any(|id| id == "network:host:f-droid.org"));
    }

    fn write_fdroid_package_fixture(data_dir: &std::path::Path, package_name: &str) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join("android/f-droid/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "display_name": "F-Droid",
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        let version_script = r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package {
  package_name = "__PACKAGE_NAME__",
}
"#
        .replace("__PACKAGE_NAME__", package_name);
        fs::write(package_dir.join("9999.lua"), version_script).unwrap();
        register_official_repository(data_dir, &repo_root);
    }

    fn write_github_package_fixture(data_dir: &std::path::Path, asset_include: &str) {
        write_github_package_fixture_with_endpoint_id(data_dir, asset_include, None);
    }

    fn write_github_package_fixture_with_endpoint_id(
        data_dir: &std::path::Path,
        asset_include: &str,
        endpoint_id: Option<&str>,
    ) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        let endpoint_line = endpoint_id
            .map(|endpoint_id| format!("  endpoint_id = \"{endpoint_id}\",\n"))
            .unwrap_or_default();
        let version_script = r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "F-Droid",
  owner = "f-droid",
  repo = "fdroidclient",
  asset = { include = "__ASSET_INCLUDE__" },
__ENDPOINT_LINE__}
"#
        .replace("__ASSET_INCLUDE__", asset_include)
        .replace("__ENDPOINT_LINE__", &endpoint_line);
        fs::write(package_dir.join("9999.lua"), version_script).unwrap();
        register_official_repository(data_dir, &repo_root);
    }

    fn write_stable_provider_package_fixture(
        data_dir: &std::path::Path,
        package_id: &str,
        version_script: impl AsRef<str>,
        manifest_body: Option<&str>,
        allow_free_network: bool,
    ) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join(package_id);
        fs::create_dir_all(&package_dir).unwrap();
        let mut metadata = json!({
            "type": "android:app",
            "android": { "package_name": "org.fdroid.fdroid" }
        });
        if allow_free_network {
            metadata["lua"] = json!({
                "9999.lua": { "permission": ["allow_free_network"] }
            });
        }
        fs::write(
            package_dir.join("metadata.jsonc"),
            serde_json::to_string_pretty(&metadata).unwrap(),
        )
        .unwrap();
        if let Some(manifest_body) = manifest_body {
            fs::write(
                package_dir.join(PACKAGE_MANIFEST_FILE),
                format!("{} fixture-body\n", sha512_hex(manifest_body.as_bytes())),
            )
            .unwrap();
        }
        fs::write(package_dir.join("9999.lua"), version_script.as_ref()).unwrap();
        register_official_repository(data_dir, &repo_root);
    }

    fn stable_fdroid_script(package_name: &str) -> String {
        format!(
            r#"#!/bin/upa-lua v1
local result = getter.provider.fdroid.update_candidates {{
  package_name = "{package_name}",
}}
return package_version {{
  source_priority = {{ "fdroid" }},
  updates = result.candidates,
}}
"#
        )
    }

    fn stable_github_script(asset_include: &str) -> String {
        format!(
            r#"#!/bin/upa-lua v1
local result = getter.provider.github.release_candidates {{
  owner = "f-droid",
  repo = "fdroidclient",
  asset = {{ include = "{asset_include}" }},
}}
return package_version {{
  name = "F-Droid",
  source_priority = {{ "github" }},
  updates = result.candidates,
}}
"#
        )
    }

    fn write_fdroid_cache_response(
        data_dir: &std::path::Path,
        source_response_sha512: Vec<String>,
        provenance_schema_version: Option<String>,
    ) {
        let endpoint = FdroidEndpointConfig::default();
        let catalog = getter_providers::parse_fdroid_index_xml(FDROID_INDEX_FIXTURE).unwrap();
        CacheDb::open(data_dir.join("cache.db"))
            .unwrap()
            .upsert_provider_response(&ProviderResponseUpsert {
                cache_key: endpoint.cache_key(),
                provider: FDROID_PROVIDER_ID.to_owned(),
                response_json: serde_json::to_value(catalog).unwrap(),
                source_response_sha512,
                provenance_schema_version,
                freshness_json: json!({}),
            })
            .unwrap();
    }

    fn write_hook(data_dir: &std::path::Path, file_name: &str, source: &str) {
        let hook_dir = data_dir.join("rc/hook");
        fs::create_dir_all(&hook_dir).unwrap();
        fs::write(hook_dir.join(file_name), source).unwrap();
    }

    fn register_official_repository(data_dir: &std::path::Path, repo_root: &std::path::Path) {
        crate::text_state_store::upsert_repository(
            data_dir,
            &RepositoryId::new("official").unwrap(),
            Some(repo_root),
            Some(RepositoryPriority::DEFAULT),
            None,
            false,
        )
        .unwrap();
        crate::permissions::grant_all_pending(data_dir).unwrap();
    }

    const GITLAB_RELEASES_FIXTURE: &str = r#"[
      {
        "name": "1.3",
        "tag_name": "1.3",
        "description": "See [notes.txt](/uploads/aabb/notes.txt)",
        "upcoming_release": false,
        "project_id": 42,
        "assets": {"links": [
          {"name": "app-release.apk", "url": "https://gitlab.com/AuroraOSS/AuroraStore/-/releases/1.3/downloads/app-release.apk", "link_type": "other"},
          {"name": "app-release.apk.sha256", "url": "https://gitlab.com/AuroraOSS/AuroraStore/-/releases/1.3/downloads/app-release.apk.sha256", "link_type": "other"}
        ]}
      },
      {"name": "soon", "tag_name": "9.9", "upcoming_release": true, "assets": {"links": [{"name": "nope.apk", "url": "https://example.invalid/nope.apk"}]}}
    ]"#;

    fn write_gitlab_package_fixture(data_dir: &std::path::Path, script: &str) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join("android/gitlab/AuroraOSS/AuroraStore/com.aurora.store");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "com.aurora.store" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#,
        )
        .unwrap();
        fs::write(package_dir.join("9999.lua"), script).unwrap();
        register_official_repository(data_dir, &repo_root);
    }

    const GITLAB_LUACLASS_SCRIPT: &str = r#"#!/bin/upa-lua v1
local gitlab_android = require("luaclass.gitlab_android_apk")
return gitlab_android.package {
  name = "Aurora Store",
  android_package = "com.aurora.store",
  owner = "AuroraOSS",
  repo = "AuroraStore",
}
"#;

    #[test]
    fn stable_provider_builtin_gitlab_luaclass_calls_stable_host() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_gitlab_package_fixture(data_dir, GITLAB_LUACLASS_SCRIPT);

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/gitlab/AuroraOSS/AuroraStore/com.aurora.store",
                "gitlab_releases_json": GITLAB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], GITLAB_PROVIDER_ID);
        assert_eq!(result["provider_calls"][0]["request"], "releases");
        assert_eq!(result["provider_calls"][0]["endpoint_id"], "gitlab");
        assert_eq!(result["provider_calls"][0]["owner"], "AuroraOSS");
        assert_eq!(result["provider_calls"][0]["repo"], "AuroraStore");
        assert_eq!(result["package"]["name"], "Aurora Store");
        assert_eq!(
            result["package"]["installed"][0]["package_name"],
            "com.aurora.store"
        );
        assert_eq!(result["package"]["source_priority"], json!(["gitlab"]));
        assert_eq!(result["package"]["updates"].as_array().unwrap().len(), 1);
        assert_eq!(result["package"]["updates"][0]["version"], "1.3");
        assert_eq!(result["package"]["updates"][0]["source"], "gitlab");
        // luaclass.gitlab_android_apk lists the APK first; the `.apk.sha256`
        // link and the `notes.txt` description link stay for manual selection.
        let artifact_urls = result["package"]["updates"][0]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|artifact| artifact["url"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            artifact_urls,
            vec![
                "https://gitlab.com/AuroraOSS/AuroraStore/-/releases/1.3/downloads/app-release.apk",
                "https://gitlab.com/AuroraOSS/AuroraStore/-/releases/1.3/downloads/app-release.apk.sha256",
                "https://gitlab.com/-/project/42/uploads/aabb/notes.txt"
            ]
        );
        let artifacts = result["package"]["updates"][0]["artifacts"]
            .as_array()
            .unwrap();
        assert_ne!(artifacts[0]["manual_only"], json!(true));
        assert!(artifacts[1..]
            .iter()
            .all(|artifact| artifact["manual_only"] == json!(true)));

        // Second evaluation is served from the provider cache.
        let cached = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/gitlab/AuroraOSS/AuroraStore/com.aurora.store"
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(cached["provider_calls"][0]["source"], "cache");
        assert_eq!(cached["package"]["updates"][0]["version"], "1.3");
    }

    #[test]
    fn stable_provider_gitlab_host_filters_assets_and_supports_custom_host() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_gitlab_package_fixture(
            data_dir,
            r#"#!/bin/upa-lua v1
local result = getter_builtin.provider.gitlab.release_candidates {
  owner = "AuroraOSS",
  repo = "AuroraStore",
  asset = { include = "[.]apk$" },
  web_base_url = "https://gitlab.com/",
}
assert(result.provider == "gitlab")
assert(result.api_base_url == "https://gitlab.com/api/v4")
assert(result.web_base_url == "https://gitlab.com")
assert(#result.candidates == 1)
assert(#result.candidates[1].artifacts == 1)
assert(result.candidates[1].artifacts[1].name == "app-release.apk")
local gitlab_android = require("luaclass.gitlab_android_apk")
return gitlab_android.package {
  android_package = "com.aurora.store",
  owner = "AuroraOSS",
  repo = "AuroraStore",
  asset = { exclude = "sha256$" },
}
"#,
        );

        let result = stable_provider_package_eval_json(
            data_dir,
            &json!({
                "repository_id": "official",
                "package_id": "android/gitlab/AuroraOSS/AuroraStore/com.aurora.store",
                "gitlab_releases_json": GITLAB_RELEASES_FIXTURE
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(
            result["package"]["updates"][0]["artifacts"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn stable_provider_gitlab_host_rejects_invalid_arguments() {
        for (call, expected) in [
            (
                r#"getter.provider.gitlab.release_candidates { owner = "AuroraOSS" }"#,
                "GitLab release provider host missing repo",
            ),
            (
                r#"getter.provider.gitlab.release_candidates { owner = " ", repo = "r" }"#,
                "GitLab release provider host missing owner",
            ),
            (
                r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", asset = "%.apk$" }"#,
                "GitLab release provider host asset must be a table",
            ),
            (
                r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", api_base_url = 3 }"#,
                "GitLab release provider host api_base_url must be a string",
            ),
            (
                r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", endpoint_id = "mirror" }"#,
                "GitLab release provider host endpoint_id 'mirror' is not installed",
            ),
            (
                r#"local gitlab_android = require("luaclass.gitlab_android_apk"); gitlab_android.package { owner = "o", repo = "r", api_base_url = 1 }"#,
                "gitlab_android.package field 'api_base_url' must be a string",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let data_dir = temp.path();
            write_gitlab_package_fixture(
                data_dir,
                &format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n")
                    .replace("\n", "\n"),
            );
            let err = stable_provider_package_eval_json(
                data_dir,
                &json!({
                    "repository_id": "official",
                    "package_id": "android/gitlab/AuroraOSS/AuroraStore/com.aurora.store",
                    "gitlab_releases_json": GITLAB_RELEASES_FIXTURE
                })
                .to_string(),
            )
            .unwrap_err();
            assert!(err.to_string().contains(expected), "{call}: {err}");
        }
    }

    const COOLAPK_DETAIL_FIXTURE: &str = r#"{"status":1,"data":{"id":4321,"apkversionname":"6.3.1","apkversioncode":631,"changelog":"fix"}}"#;
    const COOLAPK_MISSING_FIXTURE: &str = r#"{"status":-2}"#;
    const COOLAPK_PACKAGE_ID: &str = "android/coolapk/mark.via";

    fn write_coolapk_package_fixture(
        data_dir: &std::path::Path,
        script: &str,
        manifest_body: Option<&str>,
        allow_free_network: bool,
    ) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join(COOLAPK_PACKAGE_ID);
        fs::create_dir_all(&package_dir).unwrap();
        let mut metadata = json!({
            "type": "android:app",
            "android": { "package_name": "mark.via" }
        });
        if allow_free_network {
            metadata["lua"] = json!({
                "9999.lua": { "permission": ["allow_free_network"] }
            });
        }
        fs::write(
            package_dir.join("metadata.jsonc"),
            serde_json::to_string_pretty(&metadata).unwrap(),
        )
        .unwrap();
        if let Some(manifest_body) = manifest_body {
            fs::write(
                package_dir.join(PACKAGE_MANIFEST_FILE),
                format!("{} fixture-body\n", sha512_hex(manifest_body.as_bytes())),
            )
            .unwrap();
        }
        fs::write(package_dir.join("9999.lua"), script).unwrap();
        register_official_repository(data_dir, &repo_root);
    }

    const COOLAPK_LUACLASS_SCRIPT: &str = r#"#!/bin/upa-lua v1
local coolapk_android = require("luaclass.coolapk_android_apk")
return coolapk_android.package {
  name = "Via浏览器",
  package_name = "mark.via",
}
"#;

    fn eval_coolapk_fixture(
        data_dir: &std::path::Path,
        detail_json: Option<&str>,
    ) -> Result<Value, LuaProviderHostOperationError> {
        let mut request = json!({
            "repository_id": "official",
            "package_id": COOLAPK_PACKAGE_ID,
        });
        if let Some(detail_json) = detail_json {
            request["coolapk_detail_json"] = json!(detail_json);
        }
        stable_provider_package_eval_json(data_dir, &request.to_string())
    }

    struct RecordingCoolapkTransport {
        body: String,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl CoolapkDetailTransport for RecordingCoolapkTransport {
        fn fetch_detail(&self, package_name: &str) -> Result<String, String> {
            assert_eq!(package_name, "mark.via");
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.body.clone())
        }
    }

    #[test]
    fn stable_provider_builtin_coolapk_luaclass_calls_stable_host() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(data_dir, COOLAPK_LUACLASS_SCRIPT, None, true);

        let result = eval_coolapk_fixture(data_dir, Some(COOLAPK_DETAIL_FIXTURE)).unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], COOLAPK_PROVIDER_ID);
        assert_eq!(result["provider_calls"][0]["request"], "detail");
        assert_eq!(result["provider_calls"][0]["endpoint_id"], "coolapk");
        assert_eq!(result["provider_calls"][0]["package_name"], "mark.via");
        assert_eq!(result["provider_calls"][0]["source"], "refreshed");
        assert_eq!(result["package"]["name"], "Via浏览器");
        assert_eq!(
            result["package"]["installed"][0]["package_name"],
            "mark.via"
        );
        assert_eq!(result["package"]["source_priority"], json!(["coolapk"]));
        assert_eq!(result["package"]["updates"].as_array().unwrap().len(), 1);
        assert_eq!(result["package"]["updates"][0]["version"], "6.3.1");
        assert_eq!(result["package"]["updates"][0]["version_code"], 631);
        assert_eq!(result["package"]["updates"][0]["source"], "coolapk");
        assert_eq!(
            result["package"]["updates"][0]["artifacts"][0]["url"],
            "https://api2.coolapk.com/v6/apk/download?pn=mark.via&aid=4321"
        );

        // Second evaluation is served from the provider cache.
        let cached = eval_coolapk_fixture(data_dir, None).unwrap();
        assert_eq!(cached["provider_calls"][0]["source"], "cache");
        assert_eq!(cached["package"]["updates"][0]["version"], "6.3.1");
    }

    #[test]
    fn stable_provider_coolapk_luaclass_exposes_direct_apkfile_url_and_size() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(data_dir, COOLAPK_LUACLASS_SCRIPT, None, true);

        let detail = r#"{"data":{"id":14736,"apkversionname":"7.7.0","apkversioncode":20261222,"apkfile":"http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e","apkmd5":"d2cad5fcd25cb5f0475e0f2369302bcd","apklength":2707796}}"#;
        let result = eval_coolapk_fixture(data_dir, Some(detail)).unwrap();

        let artifact = &result["package"]["updates"][0]["artifacts"][0];
        assert_eq!(
            artifact["url"],
            "http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e"
        );
        assert_eq!(artifact["size"], 2_707_796);
    }

    #[test]
    fn stable_provider_coolapk_host_uses_injected_transport_and_builtin_alias() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(
            data_dir,
            r#"#!/bin/upa-lua v1
assert(getter_builtin.provider.coolapk.update_candidates ~= nil)
local result = getter.provider.coolapk.update_candidates { package_name = "mark.via" }
assert(result.provider == "coolapk" and result.available)
assert(result.endpoint_url == "https://api2.coolapk.com")
return package_version {
  source_priority = { "coolapk" },
  updates = result.candidates,
}
"#,
            None,
            true,
        );
        let transport = Rc::new(RecordingCoolapkTransport {
            body: COOLAPK_DETAIL_FIXTURE.to_owned(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let main_db_repository =
            find_repository(data_dir, &RepositoryId::new("official").unwrap()).unwrap();
        let repository_path = repo_path(&main_db_repository).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(&repository_path).unwrap();
        let package_directory = layout
            .package(&COOLAPK_PACKAGE_ID.parse::<PackageId>().unwrap())
            .unwrap();
        let metadata = layout.package_metadata(package_directory).unwrap();
        let script = layout
            .unambiguous_version_script(package_directory)
            .unwrap();
        let eval = |detail_transport| {
            evaluate_provider_backed_package(
                data_dir,
                &main_db_repository.id,
                package_directory,
                &metadata,
                script,
                ProviderBackedPackageEvalConfig {
                    mode: ProviderCacheMode::UseCached,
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
                    coolapk_detail_transport: detail_transport,
                    coolapk_history_json: None,
                    coolapk_offline_fixtures: false,
                    google_play_bridge: None,
                    lsposed_modules_json: None,
                    lsposed_catalog_transport: None,
                },
            )
            .unwrap()
        };
        let first = eval(Some(transport.clone() as Rc<dyn CoolapkDetailTransport>));
        assert_eq!(first.package.updates[0].version, "6.3.1");
        assert_eq!(first.provider_calls[0]["source"], "refreshed");
        let second = eval(Some(transport.clone() as Rc<dyn CoolapkDetailTransport>));
        assert_eq!(second.provider_calls[0]["source"], "cache");
        assert_eq!(transport.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn stable_provider_coolapk_host_reports_missing_app() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(
            data_dir,
            r#"#!/bin/upa-lua v1
local result = getter.provider.coolapk.update_candidates { package_name = "mark.via" }
assert(result.available == false)
assert(result.candidates == nil)
assert(result.diagnostics[1].code == "provider.coolapk.package_not_found")
return package_version { source_priority = { "coolapk" } }
"#,
            None,
            true,
        );

        let result = eval_coolapk_fixture(data_dir, Some(COOLAPK_MISSING_FIXTURE)).unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], "coolapk");
        assert!(result["package"]["updates"].as_array().unwrap().is_empty());
    }

    #[test]
    fn stable_provider_coolapk_host_rejects_invalid_arguments() {
        for (call, expected) in [
            (
                r#"getter.provider.coolapk.update_candidates {}"#,
                "CoolApk provider host missing package_name",
            ),
            (
                r#"getter.provider.coolapk.update_candidates { package_name = " " }"#,
                "CoolApk provider host missing package_name",
            ),
            (
                r#"getter.provider.coolapk.update_candidates { package_name = 3 }"#,
                "CoolApk provider host package_name must be a string, got integer",
            ),
            (
                r#"getter.provider.coolapk.update_candidates { package_name = "mark.via", endpoint_id = 3 }"#,
                "CoolApk provider host endpoint_id must be a string",
            ),
            (
                r#"getter.provider.coolapk.update_candidates { package_name = "mark.via", endpoint_id = "mirror" }"#,
                "CoolApk provider host endpoint_id 'mirror' is not installed",
            ),
            (
                r#"local coolapk_android = require("luaclass.coolapk_android_apk"); coolapk_android.package { package_name = "mark.via", endpoint_id = 1 }"#,
                "coolapk_android.package field 'endpoint_id' must be a string",
            ),
            (
                r#"local coolapk_android = require("luaclass.coolapk_android_apk"); coolapk_android.package { name = "Via" }"#,
                "coolapk_android.package requires string field 'package_name'",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let data_dir = temp.path();
            write_coolapk_package_fixture(
                data_dir,
                &format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n"),
                None,
                true,
            );
            let err = eval_coolapk_fixture(data_dir, Some(COOLAPK_DETAIL_FIXTURE)).unwrap_err();
            assert!(err.to_string().contains(expected), "{call}: {err}");
        }
    }

    #[test]
    fn stable_provider_coolapk_host_requires_source_grants() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(data_dir, COOLAPK_LUACLASS_SCRIPT, None, true);
        crate::permissions::revoke(data_dir, "source:coolapk").unwrap();
        crate::permissions::revoke(data_dir, "network:host:api2.coolapk.com").unwrap();

        let err = eval_coolapk_fixture(data_dir, Some(COOLAPK_DETAIL_FIXTURE)).unwrap_err();

        let message = err.to_string();
        assert!(message.contains("source:coolapk"), "{message}");
        assert!(
            message.contains("network:host:api2.coolapk.com"),
            "{message}"
        );
    }

    #[test]
    fn stable_provider_coolapk_host_enforces_manifest_provenance() {
        // Without allow_free_network the fixture body must be listed in Manifest.
        let temp = tempfile::tempdir().unwrap();
        write_coolapk_package_fixture(temp.path(), COOLAPK_LUACLASS_SCRIPT, None, false);
        let err = eval_coolapk_fixture(temp.path(), Some(COOLAPK_DETAIL_FIXTURE)).unwrap_err();
        assert!(
            err.to_string().contains(PROVIDER_RESPONSE_NOT_IN_MANIFEST),
            "{err}"
        );

        // A listed body is accepted, and the cached copy keeps provenance.
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(
            data_dir,
            COOLAPK_LUACLASS_SCRIPT,
            Some(COOLAPK_DETAIL_FIXTURE),
            false,
        );
        let first = eval_coolapk_fixture(data_dir, Some(COOLAPK_DETAIL_FIXTURE)).unwrap();
        assert_eq!(first["package"]["updates"][0]["version"], "6.3.1");
        let cached = eval_coolapk_fixture(data_dir, None).unwrap();
        assert_eq!(cached["provider_calls"][0]["source"], "cache");
        assert_eq!(cached["package"]["updates"][0]["version"], "6.3.1");

        // A cache entry without provenance is rejected for non-free scripts.
        CacheDb::open(data_dir.join("cache.db"))
            .unwrap()
            .upsert_provider_response(&ProviderResponseUpsert {
                cache_key: crate::coolapk::coolapk_detail_cache_key("mark.via"),
                provider: COOLAPK_PROVIDER_ID.to_owned(),
                response_json: json!(COOLAPK_DETAIL_FIXTURE),
                source_response_sha512: Vec::new(),
                provenance_schema_version: None,
                freshness_json: json!({}),
            })
            .unwrap();
        let err = eval_coolapk_fixture(data_dir, None).unwrap_err();
        assert!(
            err.to_string().contains(PROVIDER_CACHE_PROVENANCE_MISSING),
            "{err}"
        );

        // A cache entry whose digest is not listed in Manifest is rejected.
        CacheDb::open(data_dir.join("cache.db"))
            .unwrap()
            .upsert_provider_response(&ProviderResponseUpsert {
                cache_key: crate::coolapk::coolapk_detail_cache_key("mark.via"),
                provider: COOLAPK_PROVIDER_ID.to_owned(),
                response_json: json!(COOLAPK_DETAIL_FIXTURE),
                source_response_sha512: vec![sha512_hex(b"different provider body")],
                provenance_schema_version: Some(PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1.to_owned()),
                freshness_json: json!({}),
            })
            .unwrap();
        let err = eval_coolapk_fixture(data_dir, None).unwrap_err();
        assert!(
            err.to_string().contains(PROVIDER_RESPONSE_NOT_IN_MANIFEST),
            "{err}"
        );
    }

    const COOLAPK_HISTORY_FIXTURE: &str = r#"{"data":[{"packageName":"mark.via","title":"Via","versionId":1815631,"versionName":"7.3.3","versionCode":20260823,"versionLength":2628334},{"packageName":"mark.via","title":"Via","versionId":1815585,"versionName":"7.3.2","versionCode":20260822}]}"#;

    fn eval_coolapk_fixture_with_history(
        data_dir: &std::path::Path,
        detail_json: Option<&str>,
        history_json: Option<&str>,
    ) -> Result<Value, LuaProviderHostOperationError> {
        let mut request = json!({
            "repository_id": "official",
            "package_id": COOLAPK_PACKAGE_ID,
        });
        if let Some(detail_json) = detail_json {
            request["coolapk_detail_json"] = json!(detail_json);
        }
        if let Some(history_json) = history_json {
            request["coolapk_history_json"] = json!(history_json);
        }
        stable_provider_package_eval_json(data_dir, &request.to_string())
    }

    struct HistoryCoolapkTransport {
        detail: String,
        history: Result<String, String>,
        history_calls: std::sync::atomic::AtomicUsize,
    }

    impl CoolapkDetailTransport for HistoryCoolapkTransport {
        fn fetch_detail(&self, _package_name: &str) -> Result<String, String> {
            Ok(self.detail.clone())
        }

        fn supports_history(&self) -> bool {
            true
        }

        fn fetch_history(&self, aid: &str) -> Result<String, String> {
            assert_eq!(aid, "4321");
            self.history_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.history.clone()
        }
    }

    fn eval_coolapk_with_transport(
        data_dir: &std::path::Path,
        transport: Rc<dyn CoolapkDetailTransport>,
    ) -> Result<ProviderBackedPackageEvalResult, LuaProviderHostOperationError> {
        let main_db_repository =
            find_repository(data_dir, &RepositoryId::new("official").unwrap()).unwrap();
        let repository_path = repo_path(&main_db_repository).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(&repository_path).unwrap();
        let package_directory = layout
            .package(&COOLAPK_PACKAGE_ID.parse::<PackageId>().unwrap())
            .unwrap();
        let metadata = layout.package_metadata(package_directory).unwrap();
        let script = layout
            .unambiguous_version_script(package_directory)
            .unwrap();
        evaluate_provider_backed_package(
            data_dir,
            &main_db_repository.id,
            package_directory,
            &metadata,
            script,
            ProviderBackedPackageEvalConfig {
                mode: ProviderCacheMode::UseCached,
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
                coolapk_detail_transport: Some(transport),
                coolapk_history_json: None,
                coolapk_offline_fixtures: false,
                google_play_bridge: None,
                lsposed_modules_json: None,
                lsposed_catalog_transport: None,
            },
        )
    }

    #[test]
    fn stable_provider_coolapk_host_returns_history_fixture_candidates() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(data_dir, COOLAPK_LUACLASS_SCRIPT, None, true);
        let result = eval_coolapk_fixture_with_history(
            data_dir,
            Some(COOLAPK_DETAIL_FIXTURE),
            Some(COOLAPK_HISTORY_FIXTURE),
        )
        .unwrap();
        let updates = result["package"]["updates"].as_array().unwrap();
        assert_eq!(updates.len(), 3);
        assert_eq!(updates[0]["version"], "6.3.1");
        assert_eq!(updates[1]["version"], "7.3.3");
        assert_eq!(
            updates[1]["artifacts"][0]["url"],
            "https://api2.coolapk.com/v6/apk/downloadHistory?pn=mark.via&aid=4321&versionId=1815631&downloadFrom=coolapk"
        );
        assert_eq!(updates[2]["version"], "7.3.2");

        // Cached detail plus cached history on the next offline evaluation.
        let cached = eval_coolapk_fixture(data_dir, None).unwrap();
        assert_eq!(cached["package"]["updates"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn stable_provider_coolapk_transport_history_is_fetched_cached_and_degrades() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(data_dir, COOLAPK_LUACLASS_SCRIPT, None, true);
        let transport = Rc::new(HistoryCoolapkTransport {
            detail: COOLAPK_DETAIL_FIXTURE.to_owned(),
            history: Ok(COOLAPK_HISTORY_FIXTURE.to_owned()),
            history_calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let first = eval_coolapk_with_transport(data_dir, transport.clone()).unwrap();
        assert_eq!(first.package.updates.len(), 3);
        assert_eq!(first.package.updates[1].version, "7.3.3");
        let second = eval_coolapk_with_transport(data_dir, transport.clone()).unwrap();
        assert_eq!(second.package.updates.len(), 3);
        assert_eq!(
            transport
                .history_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        // History failure keeps the latest release and reports a diagnostic.
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(data_dir, COOLAPK_LUACLASS_SCRIPT, None, true);
        let failing = Rc::new(HistoryCoolapkTransport {
            detail: COOLAPK_DETAIL_FIXTURE.to_owned(),
            history: Err("CoolApk history request failed: timeout".to_owned()),
            history_calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let degraded = eval_coolapk_with_transport(data_dir, failing).unwrap();
        assert_eq!(degraded.package.updates.len(), 1);
        assert_eq!(degraded.package.updates[0].version, "6.3.1");
    }

    #[test]
    fn stable_provider_coolapk_history_respects_manifest_listing() {
        // Non-free script: detail listed, history not listed -> latest only.
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(
            data_dir,
            COOLAPK_LUACLASS_SCRIPT,
            Some(COOLAPK_DETAIL_FIXTURE),
            false,
        );
        let result = eval_coolapk_fixture_with_history(
            data_dir,
            Some(COOLAPK_DETAIL_FIXTURE),
            Some(COOLAPK_HISTORY_FIXTURE),
        )
        .unwrap();
        assert_eq!(result["package"]["updates"].as_array().unwrap().len(), 1);

        // Both bodies listed -> history is returned.
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(
            data_dir,
            COOLAPK_LUACLASS_SCRIPT,
            Some(COOLAPK_DETAIL_FIXTURE),
            false,
        );
        let manifest_path = data_dir
            .join("repo/official")
            .join(COOLAPK_PACKAGE_ID)
            .join(PACKAGE_MANIFEST_FILE);
        let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
        manifest.push_str(&format!(
            "{} history\n",
            sha512_hex(COOLAPK_HISTORY_FIXTURE.as_bytes())
        ));
        std::fs::write(&manifest_path, manifest).unwrap();
        let result = eval_coolapk_fixture_with_history(
            data_dir,
            Some(COOLAPK_DETAIL_FIXTURE),
            Some(COOLAPK_HISTORY_FIXTURE),
        )
        .unwrap();
        assert_eq!(result["package"]["updates"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn stable_provider_coolapk_history_requires_source_grant_for_live_fetch() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_coolapk_package_fixture(data_dir, COOLAPK_LUACLASS_SCRIPT, None, true);
        // Seed the detail cache through the fixture path.
        eval_coolapk_fixture(data_dir, Some(COOLAPK_DETAIL_FIXTURE)).unwrap();
        crate::permissions::revoke(data_dir, "source:coolapk").unwrap();
        let transport = Rc::new(HistoryCoolapkTransport {
            detail: COOLAPK_DETAIL_FIXTURE.to_owned(),
            history: Ok(COOLAPK_HISTORY_FIXTURE.to_owned()),
            history_calls: std::sync::atomic::AtomicUsize::new(0),
        });
        // The envelope checks the source grant before any provider work.
        let Err(err) = eval_coolapk_with_transport(data_dir, transport.clone()) else {
            panic!("revoked CoolApk source grant must fail evaluation");
        };
        assert!(err.to_string().contains("source:coolapk"), "{err}");
        assert_eq!(
            transport
                .history_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    // ----- Google Play host bridge and Magisk module luaclass -----

    static GOOGLE_PLAY_BRIDGE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct GooglePlayBridgeGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl GooglePlayBridgeGuard {
        fn install(bridge: Option<std::sync::Arc<dyn GooglePlayBridgeTransport>>) -> Self {
            let lock = GOOGLE_PLAY_BRIDGE_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            crate::google_play::register_google_play_bridge(bridge);
            Self { _lock: lock }
        }
    }

    impl Drop for GooglePlayBridgeGuard {
        fn drop(&mut self) {
            crate::google_play::register_google_play_bridge(None);
        }
    }

    const GOOGLE_PLAY_PACKAGE_ID: &str = "android/google-play/com.example.app";
    const GOOGLE_PLAY_LUACLASS_SCRIPT: &str = r#"#!/bin/upa-lua v1
local google_play_android = require("luaclass.google_play_android_apk")
return google_play_android.package {
  name = "Example",
  package_name = "com.example.app",
}
"#;

    fn write_provider_package_fixture(
        data_dir: &std::path::Path,
        package_id: &str,
        metadata: Value,
        script: &str,
    ) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join(package_id);
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            serde_json::to_string_pretty(&metadata).unwrap(),
        )
        .unwrap();
        fs::write(package_dir.join("9999.lua"), script).unwrap();
        register_official_repository(data_dir, &repo_root);
    }

    fn google_play_metadata() -> Value {
        json!({
            "type": "android:app",
            "android": { "package_name": "com.example.app" },
            "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
        })
    }

    fn eval_provider_package(
        data_dir: &std::path::Path,
        package_id: &str,
        extra: Value,
    ) -> Result<Value, LuaProviderHostOperationError> {
        let mut request = json!({
            "repository_id": "official",
            "package_id": package_id,
        });
        if let Some(extra) = extra.as_object() {
            for (key, value) in extra {
                request[key] = value.clone();
            }
        }
        stable_provider_package_eval_json(data_dir, &request.to_string())
    }

    fn split_play_bridge() -> std::sync::Arc<crate::google_play::InMemoryGooglePlayBridge> {
        use crate::google_play::{
            GooglePlayBridgeFile, GooglePlayBridgeResponse, GooglePlayFileKind,
            InMemoryGooglePlayBridge,
        };
        let file = |name: &str, kind: GooglePlayFileKind| GooglePlayBridgeFile {
            name: name.to_owned(),
            url: format!("https://play.example.invalid/{name}"),
            kind,
            file_name: None,
            size: Some(42),
            sha256: None,
        };
        std::sync::Arc::new(InMemoryGooglePlayBridge::new().with_response(
            "com.example.app",
            GooglePlayBridgeResponse {
                title: Some("Example".into()),
                version_name: Some("3.2.1".into()),
                version_code: Some(321),
                changelog: Some("notes".into()),
                files: vec![
                    file("config.arm64_v8a", GooglePlayFileKind::Split),
                    file("main.obb", GooglePlayFileKind::Obb),
                    file("base", GooglePlayFileKind::Base),
                ],
                ..GooglePlayBridgeResponse::default()
            },
        ))
    }

    #[test]
    fn stable_provider_builtin_google_play_luaclass_maps_split_apk_candidates() {
        let bridge = split_play_bridge();
        let _guard = GooglePlayBridgeGuard::install(Some(bridge.clone()));
        let temp = tempfile::tempdir().unwrap();
        write_provider_package_fixture(
            temp.path(),
            GOOGLE_PLAY_PACKAGE_ID,
            google_play_metadata(),
            GOOGLE_PLAY_LUACLASS_SCRIPT,
        );

        let result = eval_provider_package(temp.path(), GOOGLE_PLAY_PACKAGE_ID, json!({})).unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], "google_play");
        assert_eq!(result["provider_calls"][0]["request"], "details");
        assert_eq!(result["provider_calls"][0]["source"], "host_bridge");
        assert_eq!(result["package"]["name"], "Example");
        assert_eq!(
            result["package"]["installed"][0]["package_name"],
            "com.example.app"
        );
        assert_eq!(result["package"]["source_priority"], json!(["google_play"]));
        let update = &result["package"]["updates"][0];
        assert_eq!(update["version"], "3.2.1");
        assert_eq!(update["version_code"], 321);
        assert_eq!(update["source"], "google_play");
        let names = update["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|artifact| artifact["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, ["base", "config.arm64_v8a", "main.obb"]);
        let requests = bridge.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].package_name, "com.example.app");
    }

    #[test]
    fn stable_provider_google_play_host_passes_locale_and_builtin_alias() {
        let bridge = split_play_bridge();
        let _guard = GooglePlayBridgeGuard::install(Some(bridge.clone()));
        let temp = tempfile::tempdir().unwrap();
        write_provider_package_fixture(
            temp.path(),
            GOOGLE_PLAY_PACKAGE_ID,
            google_play_metadata(),
            r#"#!/bin/upa-lua v1
local result = getter_builtin.provider.google_play.update_candidates {
  package_name = "com.example.app",
  locale = "zh-CN",
  device_profile = "px_9a",
}
assert(result.available == true and result.title == "Example")
return package_version { updates = result.candidates }
"#,
        );

        let result = eval_provider_package(temp.path(), GOOGLE_PLAY_PACKAGE_ID, json!({})).unwrap();

        assert_eq!(result["package"]["updates"][0]["version"], "3.2.1");
        let requests = bridge.requests();
        assert_eq!(requests[0].locale.as_deref(), Some("zh-CN"));
        assert_eq!(requests[0].device_profile.as_deref(), Some("px_9a"));
        assert_eq!(requests[0].endpoint_id, "google_play");
    }

    #[test]
    fn stable_provider_google_play_bridge_selects_generic_package_branch() {
        let _guard = GooglePlayBridgeGuard::install(None);
        let temp = tempfile::tempdir().unwrap();
        let id = "generic/example";
        write_provider_package_fixture(
            temp.path(),
            id,
            json!({
                "type": "generic", "generic": {"id": "example"}, "platforms": ["other-os"]
            }),
            r#"#!/bin/upa-lua v1
assert(not getter.has_bridge("unknown"))
if getter.has_bridge("google_play") then
  return package_version { name = "play" }
end
return package_version { name = getter.platform .. "/" .. getter.arch }
"#,
        );
        fs::write(
            temp.path().join("repo/official").join(id).join("Manifest"),
            "",
        )
        .unwrap();
        crate::permissions::revoke(temp.path(), "bridge:google_play").unwrap();
        let evaluate = || eval_provider_package(temp.path(), id, json!({})).unwrap();
        let plain = evaluate();
        assert_eq!(plain["package"]["id"], id);
        assert_eq!(
            plain["package"]["name"],
            format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
        );
        crate::google_play::register_google_play_bridge(Some(split_play_bridge()));
        let bridged = evaluate();
        assert_eq!(bridged["package"]["id"], id);
        assert_eq!(bridged["package"]["name"], "play");
        assert_eq!(bridged["provider_calls"], json!([]));
    }

    #[test]
    fn stable_provider_google_play_rechecks_bridge_without_fetching() {
        use crate::google_play::{GooglePlayBridgeError, GooglePlayBridgeResponse};
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Default)]
        struct TogglingBridge(AtomicBool);

        impl GooglePlayBridgeTransport for TogglingBridge {
            fn is_available(&self) -> bool {
                self.0.fetch_xor(true, Ordering::Relaxed)
            }

            fn fetch_release(
                &self,
                _: &GooglePlayBridgeRequest,
            ) -> Result<GooglePlayBridgeResponse, GooglePlayBridgeError> {
                panic!("a probe or unavailable bridge must not fetch")
            }
        }

        let _guard =
            GooglePlayBridgeGuard::install(Some(std::sync::Arc::new(TogglingBridge::default())));
        let temp = tempfile::tempdir().unwrap();
        write_provider_package_fixture(
            temp.path(),
            GOOGLE_PLAY_PACKAGE_ID,
            google_play_metadata(),
            r#"#!/bin/upa-lua v1
assert(not getter.has_bridge("google_play"))
assert(getter.has_bridge("google_play"))
local result = getter.provider.google_play.update_candidates { package_name = "com.example.app" }
assert(result.available == false)
assert(result.diagnostics[1].code == "provider.google_play.bridge_unavailable")
return package_version { name = "fallback" }
"#,
        );
        eval_provider_package(temp.path(), GOOGLE_PLAY_PACKAGE_ID, json!({})).unwrap();
    }

    #[test]
    fn stable_provider_google_play_host_reports_missing_bridge_honestly() {
        let _guard = GooglePlayBridgeGuard::install(None);
        let temp = tempfile::tempdir().unwrap();
        write_provider_package_fixture(
            temp.path(),
            GOOGLE_PLAY_PACKAGE_ID,
            google_play_metadata(),
            r#"#!/bin/upa-lua v1
local google_play_android = require("luaclass.google_play_android_apk")
local installer = require("luaclass.installer")
local result = getter.provider.google_play.update_candidates { package_name = "com.example.app" }
assert(result.available == false)
assert(result.candidates == nil)
assert(result.diagnostics[1].code == "provider.google_play.bridge_unavailable")
return google_play_android.package {
  package_name = "com.example.app",
  install = installer.android_apk { artifact = "base" },
}
"#,
        );

        let result = eval_provider_package(temp.path(), GOOGLE_PLAY_PACKAGE_ID, json!({})).unwrap();

        assert_eq!(
            result["provider_calls"][0]["diagnostics"][0]["code"],
            "provider.google_play.bridge_unavailable"
        );
        assert!(result["package"]["updates"]
            .as_array()
            .map(|updates| updates.is_empty())
            .unwrap_or(true));
    }

    #[test]
    fn stable_provider_google_play_host_reports_bridge_errors_and_statuses() {
        use crate::google_play::{
            GooglePlayBridgeResponse, GooglePlayBridgeStatus, InMemoryGooglePlayBridge,
        };
        let bridge = std::sync::Arc::new(
            InMemoryGooglePlayBridge::new()
                .with_error("com.example.app", "binder died")
                .with_response(
                    "com.paid.app",
                    GooglePlayBridgeResponse {
                        status: GooglePlayBridgeStatus::RequiresAccount,
                        ..GooglePlayBridgeResponse::default()
                    },
                ),
        );
        let _guard = GooglePlayBridgeGuard::install(Some(bridge));
        for (package_name, code) in [
            ("com.example.app", "provider.google_play.bridge_failed"),
            ("com.paid.app", "provider.google_play.requires_account"),
            ("com.unknown.app", "provider.google_play.package_not_found"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package_fixture(
                temp.path(),
                GOOGLE_PLAY_PACKAGE_ID,
                google_play_metadata(),
                &format!(
                    r#"#!/bin/upa-lua v1
local result = getter.provider.google_play.update_candidates {{ package_name = "{package_name}" }}
assert(result.available == false, "expected unavailable")
assert(result.diagnostics[1].code == "{code}", tostring(result.diagnostics[1].code))
return package_version {{}}
"#
                ),
            );
            eval_provider_package(temp.path(), GOOGLE_PLAY_PACKAGE_ID, json!({}))
                .unwrap_or_else(|error| panic!("{package_name}: {error}"));
        }
    }

    #[test]
    fn stable_provider_google_play_host_rejects_invalid_arguments() {
        let _guard = GooglePlayBridgeGuard::install(None);
        for (call, expected) in [
            (
                r#"getter.provider.google_play.update_candidates {}"#,
                "Google Play provider host missing package_name",
            ),
            (
                r#"getter.provider.google_play.update_candidates { package_name = " " }"#,
                "Google Play provider host missing package_name",
            ),
            (
                r#"getter.provider.google_play.update_candidates { package_name = 3 }"#,
                "Google Play provider host package_name must be a string, got integer",
            ),
            (
                r#"getter.provider.google_play.update_candidates { package_name = "com.example.app", locale = 3 }"#,
                "Google Play provider host locale must be a string",
            ),
            (
                r#"getter.provider.google_play.update_candidates { package_name = "com.example.app", endpoint_id = "mirror" }"#,
                "Google Play provider host endpoint_id 'mirror' is not installed",
            ),
            (
                r#"local g = require("luaclass.google_play_android_apk"); g.package { name = "Example" }"#,
                "google_play_android.package requires string field 'package_name'",
            ),
            (
                r#"local g = require("luaclass.google_play_android_apk"); g.package { package_name = "com.example.app", android_package = 1 }"#,
                "google_play_android.package field 'android_package' must be a string",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package_fixture(
                temp.path(),
                GOOGLE_PLAY_PACKAGE_ID,
                google_play_metadata(),
                &format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n"),
            );
            let err =
                eval_provider_package(temp.path(), GOOGLE_PLAY_PACKAGE_ID, json!({})).unwrap_err();
            assert!(err.to_string().contains(expected), "{call}: {err}");
        }
    }

    #[test]
    fn stable_provider_google_play_host_requires_source_and_bridge_grants() {
        let bridge = split_play_bridge();
        let _guard = GooglePlayBridgeGuard::install(Some(bridge.clone()));
        let temp = tempfile::tempdir().unwrap();
        write_provider_package_fixture(
            temp.path(),
            GOOGLE_PLAY_PACKAGE_ID,
            google_play_metadata(),
            GOOGLE_PLAY_LUACLASS_SCRIPT,
        );
        crate::permissions::revoke(temp.path(), "source:google_play").unwrap();
        crate::permissions::revoke(temp.path(), "bridge:google_play").unwrap();

        let err =
            eval_provider_package(temp.path(), GOOGLE_PLAY_PACKAGE_ID, json!({})).unwrap_err();

        let message = err.to_string();
        assert!(message.contains("source:google_play"), "{message}");
        assert!(message.contains("bridge:google_play"), "{message}");
        assert!(bridge.requests().is_empty());
    }

    const MAGISK_PACKAGE_ID: &str = "android/github/RikkaApps/Sui/magisk/zygisk-sui";
    const MAGISK_RELEASES_FIXTURE: &str = r#"[
  {
    "tag_name": "v13.6.0",
    "name": "Sui v13.6.0",
    "draft": false,
    "prerelease": false,
    "assets": [
      { "name": "sui-riru-v13.6.0-release.zip", "browser_download_url": "https://github.com/RikkaApps/Sui/releases/download/v13.6.0/sui-riru-v13.6.0-release.zip", "size": 10 },
      { "name": "sui-zygisk-v13.6.0-release.zip", "browser_download_url": "https://github.com/RikkaApps/Sui/releases/download/v13.6.0/sui-zygisk-v13.6.0-release.zip", "size": 11 }
    ]
  }
]"#;
    const UPERF_RELEASES_FIXTURE: &str = r#"[
  {
    "tag_name": "v1.4.0-dev",
    "name": "uperf dev",
    "draft": false,
    "prerelease": true,
    "assets": [
      { "name": "sfanalysis-v1.4.0.zip", "browser_download_url": "https://github.com/yc9559/uperf/releases/download/v1.4.0-dev/sfanalysis-v1.4.0.zip", "size": 5 },
      { "name": "uperf-dev-v1.4.0.zip", "browser_download_url": "https://github.com/yc9559/uperf/releases/download/v1.4.0-dev/uperf-dev-v1.4.0.zip", "size": 6 }
    ]
  },
  {
    "tag_name": "v1.3.0",
    "name": "uperf stable",
    "draft": false,
    "prerelease": false,
    "assets": [
      { "name": "uperf-v1.3.0.zip", "browser_download_url": "https://github.com/yc9559/uperf/releases/download/v1.3.0/uperf-v1.3.0.zip", "size": 6 }
    ]
  }
]"#;

    fn magisk_metadata(module_id: &str) -> Value {
        json!({
            "type": "magisk:module",
            "magisk": { "module_id": module_id },
            "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
        })
    }

    #[test]
    fn stable_provider_builtin_github_magisk_luaclass_filters_zygisk_assets() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package_fixture(
            temp.path(),
            MAGISK_PACKAGE_ID,
            magisk_metadata("zygisk-sui"),
            r#"#!/bin/upa-lua v1
local github_magisk = require("luaclass.github_magisk_module")
local installer = require("luaclass.installer")
return github_magisk.package {
  name = "[Magisk]Sui",
  owner = "RikkaApps",
  repo = "Sui",
  module_id = "zygisk-sui",
  asset = { include = "sui-zygisk", exclude = "riru" },
  install = installer.magisk_module { artifact = installer.artifact("sui-zygisk-v13.6.0-release.zip") },
}
"#,
        );

        let result = eval_provider_package(
            temp.path(),
            MAGISK_PACKAGE_ID,
            json!({ "github_releases_json": MAGISK_RELEASES_FIXTURE }),
        )
        .unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], "github");
        assert_eq!(result["package"]["installed"][0]["kind"], "magisk_module");
        assert_eq!(result["package"]["installed"][0]["module_id"], "zygisk-sui");
        let update = &result["package"]["updates"][0];
        assert_eq!(update["version"], "v13.6.0");
        assert_eq!(update["artifacts"].as_array().unwrap().len(), 1);
        assert_eq!(
            update["artifacts"][0]["name"],
            "sui-zygisk-v13.6.0-release.zip"
        );
        assert_eq!(update["install"]["kind"], "magisk_module");
    }

    #[test]
    fn stable_provider_builtin_github_magisk_luaclass_supports_prereleases() {
        let package_id = "android/github/yc9559/uperf/magisk/uperf";
        for (include_prereleases, expected) in [("true", "v1.4.0-dev"), ("false", "v1.3.0")] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package_fixture(
                temp.path(),
                package_id,
                magisk_metadata("uperf"),
                &format!(
                    r#"#!/bin/upa-lua v1
local github_magisk = require("luaclass.github_magisk_module")
return github_magisk.package {{
  owner = "yc9559",
  repo = "uperf",
  module_id = "uperf",
  asset = {{ include = "^uperf" }},
  include_prereleases = {include_prereleases},
}}
"#
                ),
            );
            let result = eval_provider_package(
                temp.path(),
                package_id,
                json!({ "github_releases_json": UPERF_RELEASES_FIXTURE }),
            )
            .unwrap();
            let versions = result["package"]["updates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|update| update["version"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(versions[0], expected, "{include_prereleases}");
            for update in result["package"]["updates"].as_array().unwrap() {
                for artifact in update["artifacts"].as_array().unwrap() {
                    assert!(artifact["name"].as_str().unwrap().starts_with("uperf"));
                }
            }
        }
    }

    #[test]
    fn stable_provider_github_magisk_luaclass_rejects_invalid_arguments_and_metadata() {
        for (script, expected) in [
            (
                r#"local m = require("luaclass.github_magisk_module"); return m.package { owner = "RikkaApps", repo = "Sui" }"#,
                "github_magisk.package requires string field 'module_id'",
            ),
            (
                r#"local m = require("luaclass.github_magisk_module"); return m.package { owner = "RikkaApps", repo = "Sui", module_id = "zygisk-sui", include_prereleases = "yes" }"#,
                "github_magisk.package field 'include_prereleases' must be a boolean",
            ),
            (
                r#"local m = require("luaclass.github_magisk_module"); return m.package { owner = "RikkaApps", repo = "Sui", module_id = "zygisk-sui", asset = "zip" }"#,
                "github_magisk.package field 'asset' must be a table",
            ),
            (
                r#"local m = require("luaclass.github_magisk_module"); return m.package { owner = "RikkaApps", repo = "Sui", module_id = "other-module" }"#,
                "field 'installed' must match package metadata identity",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package_fixture(
                temp.path(),
                MAGISK_PACKAGE_ID,
                magisk_metadata("zygisk-sui"),
                &format!("#!/bin/upa-lua v1\n{script}\n"),
            );
            let err = eval_provider_package(
                temp.path(),
                MAGISK_PACKAGE_ID,
                json!({ "github_releases_json": MAGISK_RELEASES_FIXTURE }),
            )
            .unwrap_err();
            assert!(err.to_string().contains(expected), "{script}: {err}");
        }
    }
}

#[cfg(all(test, feature = "lua"))]
mod fdroid_known_endpoint_tests {
    use super::*;
    use crate::fdroid_catalog::{known_fdroid_endpoint, KnownFdroidEndpoint};
    use getter_core::repository::RepositoryPackageDirectoryLayout;
    use getter_core::{RepositoryId, RepositoryPriority};
    use std::cell::RefCell;
    use std::fs;

    const OFFICIAL_INDEX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<fdroid>
  <repo name="F-Droid" timestamp="1700000000" url="https://f-droid.org/repo" />
  <application id="org.fdroid.fdroid">
    <name>F-Droid</name>
    <package>
      <version>1.20.0</version>
      <versioncode>1020000</versioncode>
      <apkname>org.fdroid.fdroid_1020000.apk</apkname>
      <hash type="sha256">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</hash>
      <size>1234567</size>
    </package>
  </application>
</fdroid>
"#;

    const IZZY_INDEX_V2: &str = r#"{"repo": {"address": "https://apt.izzysoft.de/fdroid/repo", "timestamp": 1},
        "packages": {"app.example": {"metadata": {"name": {"en-US": "Example"}},
        "versions": {"x": {"file": {"name": "/app.example_3.apk", "sha256": "3333333333333333333333333333333333333333333333333333333333333333", "size": 3},
        "manifest": {"versionName": "3.0", "versionCode": 3}}}}}}
"#;

    /// Injected fetcher standing in for the live signed-index transport.
    struct MockFdroidTransport {
        responses: Vec<(&'static str, Result<String, String>)>,
        calls: RefCell<Vec<String>>,
    }

    impl MockFdroidTransport {
        fn new(responses: Vec<(&'static str, Result<String, String>)>) -> Self {
            Self {
                responses,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl FdroidCatalogTransport for MockFdroidTransport {
        fn fetch_official_index_xml(&self) -> Result<String, String> {
            self.fetch_known_endpoint_index_xml(known_fdroid_endpoint("official").unwrap())
        }

        fn fetch_known_endpoint_index_xml(
            &self,
            endpoint: &KnownFdroidEndpoint,
        ) -> Result<String, String> {
            self.calls
                .borrow_mut()
                .push(endpoint.endpoint_id.to_owned());
            self.responses
                .iter()
                .find(|(id, _)| *id == endpoint.endpoint_id)
                .map(|(_, response)| response.clone())
                .unwrap_or_else(|| Err(format!("no mock for {}", endpoint.endpoint_id)))
        }
    }

    fn write_package(data_dir: &Path, package_name: &str, endpoint_id: Option<&str>) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join(format!("android/f-droid/app/{package_name}"));
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            format!(
                r#"{{
  "type": "android:app",
  "android": {{ "package_name": "{package_name}" }},
  "lua": {{ "9999.lua": {{ "permission": ["allow_free_network"] }} }}
}}"#
            ),
        )
        .unwrap();
        let endpoint_field = endpoint_id
            .map(|id| format!("\n  endpoint_id = \"{id}\","))
            .unwrap_or_default();
        fs::write(
            package_dir.join("9999.lua"),
            format!(
                "#!/bin/upa-lua v1\nlocal fdroid = require(\"luaclass.fdroid_android\")\nreturn fdroid.package {{\n  package_name = \"{package_name}\",{endpoint_field}\n}}\n"
            ),
        )
        .unwrap();
        crate::text_state_store::upsert_repository(
            data_dir,
            &RepositoryId::new("official").unwrap(),
            Some(&repo_root),
            Some(RepositoryPriority::DEFAULT),
            None,
            false,
        )
        .unwrap();
        crate::permissions::grant_all_pending(data_dir).unwrap();
    }

    fn eval(
        data_dir: &Path,
        package_name: &str,
        mode: ProviderCacheMode,
        transport: Option<Rc<dyn FdroidCatalogTransport>>,
    ) -> Result<ProviderBackedPackageEvalResult, LuaProviderHostOperationError> {
        let repository_id = RepositoryId::new("official").unwrap();
        let repo_root = data_dir.join("repo/official");
        let layout = RepositoryPackageDirectoryLayout::load(&repo_root).unwrap();
        let package_id = format!("android/f-droid/app/{package_name}")
            .parse()
            .unwrap();
        let package_directory = layout.package(&package_id).unwrap();
        let metadata = layout.package_metadata(package_directory).unwrap();
        let script = layout
            .unambiguous_version_script(package_directory)
            .unwrap();
        evaluate_provider_backed_package(
            data_dir,
            &repository_id,
            package_directory,
            &metadata,
            script,
            ProviderBackedPackageEvalConfig {
                mode,
                fdroid_endpoint_id: None,
                fdroid_endpoint_url: None,
                fdroid_index_xml: None,
                fdroid_catalog_transport: transport,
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
                coolapk_offline_fixtures: true,
                google_play_bridge: None,
                lsposed_modules_json: None,
                lsposed_catalog_transport: None,
            },
        )
    }

    fn package_json(result: &ProviderBackedPackageEvalResult) -> Value {
        serde_json::to_value(&result.package).unwrap()
    }

    #[test]
    fn fdroid_host_cache_miss_live_refreshes_then_hits_cache() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_package(data_dir, "org.fdroid.fdroid", None);
        let transport = Rc::new(MockFdroidTransport::new(vec![(
            "official",
            Ok(OFFICIAL_INDEX.to_owned()),
        )]));
        let dyn_transport: Rc<dyn FdroidCatalogTransport> = transport.clone();

        let first = eval(
            data_dir,
            "org.fdroid.fdroid",
            ProviderCacheMode::UseCached,
            Some(dyn_transport.clone()),
        )
        .unwrap();
        assert_eq!(first.provider_calls[0]["source"], "refreshed");
        assert_eq!(first.provider_calls[0]["endpoint_id"], "official");
        assert_eq!(package_json(&first)["updates"][0]["version"], "1.20.0");
        assert_eq!(transport.calls(), vec!["official"]);

        let second = eval(
            data_dir,
            "org.fdroid.fdroid",
            ProviderCacheMode::UseCached,
            Some(dyn_transport),
        )
        .unwrap();
        assert_eq!(second.provider_calls[0]["source"], "cache");
        assert_eq!(package_json(&second)["updates"][0]["version"], "1.20.0");
        assert_eq!(transport.calls(), vec!["official"]);
    }

    #[test]
    fn fdroid_host_izzyondroid_endpoint_uses_v2_index_and_own_cache() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_package(data_dir, "app.example", Some("izzyondroid"));
        let transport = Rc::new(MockFdroidTransport::new(vec![(
            "izzyondroid",
            Ok(IZZY_INDEX_V2.to_owned()),
        )]));
        let dyn_transport: Rc<dyn FdroidCatalogTransport> = transport.clone();

        let first = eval(
            data_dir,
            "app.example",
            ProviderCacheMode::UseCached,
            Some(dyn_transport.clone()),
        )
        .unwrap();
        let call = &first.provider_calls[0];
        assert_eq!(call["endpoint_id"], "izzyondroid");
        assert_eq!(call["endpoint_url"], "https://apt.izzysoft.de/fdroid/repo");
        assert_eq!(call["source"], "refreshed");
        assert_eq!(
            package_json(&first)["updates"][0]["artifacts"][0]["url"],
            "https://apt.izzysoft.de/fdroid/repo/app.example_3.apk"
        );
        assert_eq!(transport.calls(), vec!["izzyondroid"]);

        let second = eval(
            data_dir,
            "app.example",
            ProviderCacheMode::UseCached,
            Some(dyn_transport),
        )
        .unwrap();
        assert_eq!(second.provider_calls[0]["source"], "cache");
        assert_eq!(transport.calls(), vec!["izzyondroid"]);

        // The official endpoint cache is untouched by the IzzyOnDroid lookup.
        let official = known_fdroid_endpoint("official").unwrap().config();
        assert!(CacheDb::open(data_dir.join("cache.db"))
            .unwrap()
            .provider_response(&official.cache_key())
            .unwrap()
            .is_none());
    }

    #[test]
    fn fdroid_host_offline_cache_miss_errors_without_panic_and_stale_cache_is_kept() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_package(data_dir, "org.fdroid.fdroid", None);
        let offline: Rc<dyn FdroidCatalogTransport> = Rc::new(MockFdroidTransport::new(vec![(
            "official",
            Err("connection refused".to_owned()),
        )]));

        let err = eval(
            data_dir,
            "org.fdroid.fdroid",
            ProviderCacheMode::UseCached,
            Some(offline.clone()),
        )
        .err()
        .expect("evaluation should fail");
        assert!(err.to_string().contains("connection refused"), "{err}");

        let online: Rc<dyn FdroidCatalogTransport> = Rc::new(MockFdroidTransport::new(vec![(
            "official",
            Ok(OFFICIAL_INDEX.to_owned()),
        )]));
        eval(
            data_dir,
            "org.fdroid.fdroid",
            ProviderCacheMode::UseCached,
            Some(online),
        )
        .unwrap();

        let stale = eval(
            data_dir,
            "org.fdroid.fdroid",
            ProviderCacheMode::ForceRefresh,
            Some(offline),
        )
        .unwrap();
        assert_eq!(stale.provider_calls[0]["source"], "stale");
        assert_eq!(package_json(&stale)["updates"][0]["version"], "1.20.0");
    }

    #[test]
    fn fdroid_host_cache_only_miss_does_not_fetch_live() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_package(data_dir, "org.fdroid.fdroid", None);
        let transport = Rc::new(MockFdroidTransport::new(vec![(
            "official",
            Ok(OFFICIAL_INDEX.to_owned()),
        )]));
        let dyn_transport: Rc<dyn FdroidCatalogTransport> = transport.clone();
        assert!(eval(
            data_dir,
            "org.fdroid.fdroid",
            ProviderCacheMode::CacheOnly,
            Some(dyn_transport),
        )
        .is_err());
        assert!(transport.calls().is_empty());
    }

    #[test]
    fn fdroid_host_live_refresh_requires_endpoint_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_package(data_dir, "app.example", Some("izzyondroid"));
        for id in ["source:fdroid:izzyondroid", "network:host:apt.izzysoft.de"] {
            crate::permissions::revoke(data_dir, id).unwrap();
        }
        let transport = Rc::new(MockFdroidTransport::new(vec![(
            "izzyondroid",
            Ok(IZZY_INDEX_V2.to_owned()),
        )]));
        let dyn_transport: Rc<dyn FdroidCatalogTransport> = transport.clone();
        let err = eval(
            data_dir,
            "app.example",
            ProviderCacheMode::UseCached,
            Some(dyn_transport),
        )
        .err()
        .expect("missing IzzyOnDroid permissions should deny the lookup");
        assert!(err.to_string().contains("permission_required"), "{err}");
        assert!(transport.calls().is_empty());
    }

    fn fdroid_host_rejects_unknown_endpoint_id() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_package(data_dir, "app.example", Some("not-a-repo"));
        let transport: Rc<dyn FdroidCatalogTransport> =
            Rc::new(MockFdroidTransport::new(Vec::new()));
        let err = eval(
            data_dir,
            "app.example",
            ProviderCacheMode::UseCached,
            Some(transport),
        )
        .err()
        .expect("evaluation should fail");
        assert!(err.to_string().contains("not installed"), "{err}");
    }

    const LSPOSED_MODULES_FIXTURE: &str = r#"[
  {
    "name": "io.github.vahuaer.bosshelper",
    "description": "BOSS Auto",
    "homepageUrl": "https://github.com/VAHua/BossAuto",
    "hide": false,
    "releases": [
      {
        "name": "1.2.0",
        "tagName": "12-1.2.0",
        "descriptionHTML": "<p>Fix login</p>",
        "publishedAt": "2026-12-01T00:00:00Z",
        "isPrerelease": false,
        "isDraft": false,
        "releaseAssets": [
          {
            "name": "bosshelper-1.2.0.apk",
            "contentType": "application/vnd.android.package-archive",
            "downloadUrl": "https://github.com/Xposed-Modules-Repo/io.github.vahuaer.bosshelper/releases/download/12-1.2.0/bosshelper-1.2.0.apk",
            "downloadCount": 12,
            "size": 345678
          },
          {
            "name": "bosshelper-1.2.0.apk.sha256",
            "contentType": "text/plain",
            "downloadUrl": "https://github.com/Xposed-Modules-Repo/io.github.vahuaer.bosshelper/releases/download/12-1.2.0/bosshelper-1.2.0.apk.sha256",
            "size": 64
          }
        ]
      },
      {
        "name": "1.3.0-beta.1",
        "tagName": "13-1.3.0-beta.1",
        "publishedAt": "2026-12-10T00:00:00Z",
        "isPrerelease": true,
        "isDraft": false,
        "releaseAssets": [
          {
            "name": "bosshelper-beta.apk",
            "contentType": "application/vnd.android.package-archive",
            "downloadUrl": "https://example.invalid/bosshelper-beta.apk",
            "size": 345700
          }
        ]
      }
    ]
  },
  {
    "name": "com.example.hidden",
    "hide": true,
    "releases": [
      {
        "name": "1.0",
        "releaseAssets": [{ "name": "h.apk", "downloadUrl": "https://example.invalid/h.apk" }]
      }
    ]
  }
]"#;
    const LSPOSED_PACKAGE_ID: &str = "android/lsposed/io.github.vahuaer.bosshelper";
    const LSPOSED_LUACLASS_SCRIPT: &str = r#"#!/bin/upa-lua v1
local lsposed_android = require("luaclass.lsposed_android_apk")
return lsposed_android.package {
  name = "BOSS Auto",
  package_name = "io.github.vahuaer.bosshelper",
}
"#;

    fn register_lsposed_repository(data_dir: &std::path::Path, repo_root: &std::path::Path) {
        crate::text_state_store::upsert_repository(
            data_dir,
            &RepositoryId::new("official").unwrap(),
            Some(repo_root),
            Some(RepositoryPriority::DEFAULT),
            None,
            false,
        )
        .unwrap();
        crate::permissions::grant_all_pending(data_dir).unwrap();
    }

    fn write_lsposed_package_fixture(
        data_dir: &std::path::Path,
        script: &str,
        manifest_body: Option<&str>,
        allow_free_network: bool,
    ) {
        let repo_root = data_dir.join("repo/official");
        let package_dir = repo_root.join(LSPOSED_PACKAGE_ID);
        fs::create_dir_all(&package_dir).unwrap();
        let mut metadata = json!({
            "type": "android:app",
            "android": { "package_name": "io.github.vahuaer.bosshelper" }
        });
        if allow_free_network {
            metadata["lua"] = json!({
                "9999.lua": { "permission": ["allow_free_network"] }
            });
        }
        fs::write(
            package_dir.join("metadata.jsonc"),
            serde_json::to_string_pretty(&metadata).unwrap(),
        )
        .unwrap();
        if let Some(manifest_body) = manifest_body {
            fs::write(
                package_dir.join(PACKAGE_MANIFEST_FILE),
                format!("{} fixture-body\n", sha512_hex(manifest_body.as_bytes())),
            )
            .unwrap();
        }
        fs::write(package_dir.join("9999.lua"), script).unwrap();
        register_lsposed_repository(data_dir, &repo_root);
    }

    fn eval_lsposed_fixture(
        data_dir: &std::path::Path,
        modules_json: Option<&str>,
    ) -> Result<Value, LuaProviderHostOperationError> {
        let repository_id = RepositoryId::new("official").unwrap();
        let repo_root = data_dir.join("repo/official");
        let layout = RepositoryPackageDirectoryLayout::load(&repo_root).unwrap();
        let package_directory = layout
            .package(&LSPOSED_PACKAGE_ID.parse().unwrap())
            .unwrap();
        let metadata = layout.package_metadata(package_directory).unwrap();
        let script = layout
            .unambiguous_version_script(package_directory)
            .unwrap();
        let result = evaluate_provider_backed_package(
            data_dir,
            &repository_id,
            package_directory,
            &metadata,
            script,
            ProviderBackedPackageEvalConfig {
                mode: ProviderCacheMode::UseCached,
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
                coolapk_offline_fixtures: true,
                google_play_bridge: None,
                lsposed_modules_json: modules_json.map(str::to_owned),
                lsposed_catalog_transport: None,
            },
        )?;
        Ok(json!({
            "package": result.package,
            "provider_calls": result.provider_calls,
        }))
    }

    struct MapLsposedTransport {
        responses: std::collections::BTreeMap<String, Result<String, String>>,
        calls: std::sync::Mutex<Vec<String>>,
    }

    impl MapLsposedTransport {
        fn new(entries: &[(&str, Result<&str, &str>)]) -> Self {
            Self {
                responses: entries
                    .iter()
                    .map(|(url, result)| {
                        (
                            (*url).to_owned(),
                            result.map(str::to_owned).map_err(str::to_owned),
                        )
                    })
                    .collect(),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl crate::lsposed_repo::LsposedCatalogTransport for MapLsposedTransport {
        fn fetch_modules(&self, url: &str) -> Result<String, String> {
            self.calls.lock().unwrap().push(url.to_owned());
            self.responses
                .get(url)
                .cloned()
                .unwrap_or_else(|| Err(format!("unexpected url {url}")))
        }
    }

    fn eval_lsposed_with_transport(
        data_dir: &std::path::Path,
        transport: Rc<dyn crate::lsposed_repo::LsposedCatalogTransport>,
    ) -> Result<ProviderBackedPackageEvalResult, LuaProviderHostOperationError> {
        let repository_id = RepositoryId::new("official").unwrap();
        let repo_root = data_dir.join("repo/official");
        let layout = RepositoryPackageDirectoryLayout::load(&repo_root).unwrap();
        let package_directory = layout
            .package(&LSPOSED_PACKAGE_ID.parse().unwrap())
            .unwrap();
        let metadata = layout.package_metadata(package_directory).unwrap();
        let script = layout
            .unambiguous_version_script(package_directory)
            .unwrap();
        evaluate_provider_backed_package(
            data_dir,
            &repository_id,
            package_directory,
            &metadata,
            script,
            ProviderBackedPackageEvalConfig {
                mode: ProviderCacheMode::UseCached,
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
                lsposed_catalog_transport: Some(transport),
            },
        )
    }

    #[test]
    fn stable_provider_builtin_lsposed_luaclass_calls_stable_host() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_lsposed_package_fixture(data_dir, LSPOSED_LUACLASS_SCRIPT, None, true);

        let result = eval_lsposed_fixture(data_dir, Some(LSPOSED_MODULES_FIXTURE)).unwrap();

        assert_eq!(result["provider_calls"][0]["provider"], "lsposed");
        assert_eq!(result["provider_calls"][0]["request"], "modules");
        assert_eq!(result["provider_calls"][0]["endpoint_id"], "official");
        assert_eq!(
            result["provider_calls"][0]["endpoint_url"],
            "https://modules.lsposed.org/modules.json"
        );
        assert_eq!(
            result["provider_calls"][0]["package_name"],
            "io.github.vahuaer.bosshelper"
        );
        assert_eq!(result["provider_calls"][0]["source"], "refreshed");
        assert_eq!(result["package"]["name"], "BOSS Auto");
        assert_eq!(
            result["package"]["installed"][0]["package_name"],
            "io.github.vahuaer.bosshelper"
        );
        assert_eq!(result["package"]["source_priority"], json!(["lsposed"]));
        let updates = result["package"]["updates"].as_array().unwrap();
        assert_eq!(updates.len(), 1, "prereleases are excluded by default");
        assert_eq!(updates[0]["version"], "1.2.0");
        assert_eq!(updates[0]["changelog"], "<p>Fix login</p>");
        let artifacts = updates[0]["artifacts"].as_array().unwrap();
        assert_eq!(artifacts.len(), 1, "checksum assets are not APKs");
        assert_eq!(artifacts[0]["size"], 345678);
        assert_eq!(
            artifacts[0]["url"],
            "https://github.com/Xposed-Modules-Repo/io.github.vahuaer.bosshelper/releases/download/12-1.2.0/bosshelper-1.2.0.apk"
        );

        let cached = eval_lsposed_fixture(data_dir, Some(LSPOSED_MODULES_FIXTURE)).unwrap();
        assert_eq!(cached["provider_calls"][0]["source"], "cache");
    }

    #[test]
    fn stable_provider_lsposed_host_supports_options_alias_and_diagnostics() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        crate::permissions::grant(data_dir, "network:host:backup.modules.lsposed.org").unwrap();
        write_lsposed_package_fixture(
            data_dir,
            r#"#!/bin/upa-lua v1
assert(getter_builtin.provider.lsposed.update_candidates ~= nil)
local result = getter.provider.lsposed.update_candidates {
  package_name = "io.github.vahuaer.bosshelper",
  include_prereleases = true,
}
assert(result.available)
assert(#result.candidates == 2)
assert(result.candidates[1].version == "1.3.0-beta.1" or result.candidates[2].version == "1.3.0-beta.1")
local hidden = getter.provider.lsposed.update_candidates { package_name = "com.example.hidden" }
assert(not hidden.available and hidden.candidates == nil)
assert(hidden.diagnostics[1].code == "provider.lsposed.package_not_found")
local backup = getter.provider.lsposed.update_candidates {
  package_name = "io.github.vahuaer.bosshelper",
  endpoint_id = "backup",
}
assert(backup.endpoint_id == "backup")
assert(backup.endpoint_url == "https://backup.modules.lsposed.org/modules.json")
local missing = getter.provider.lsposed.update_candidates { package_name = "com.example.absent" }
assert(missing.diagnostics[1].code == "provider.lsposed.package_not_found")
return package_version {
  source_priority = { "lsposed" },
  updates = result.candidates,
}
"#,
            None,
            true,
        );
        let result = eval_lsposed_fixture(data_dir, Some(LSPOSED_MODULES_FIXTURE)).unwrap();
        assert_eq!(result["provider_calls"].as_array().unwrap().len(), 4);
        assert_eq!(result["provider_calls"][2]["endpoint_id"], "backup");
        let updates = result["package"]["updates"].as_array().unwrap();
        assert_eq!(updates.len(), 2);
        assert!(updates
            .iter()
            .any(|candidate| candidate["channel"] == "prerelease"));
    }

    #[test]
    fn stable_provider_lsposed_host_rejects_malformed_arguments() {
        for (call, expected) in [
            (
                r#"getter.provider.lsposed.update_candidates {}"#,
                "LSPosed provider host missing package_name",
            ),
            (
                r#"getter.provider.lsposed.update_candidates { package_name = " " }"#,
                "LSPosed provider host missing package_name",
            ),
            (
                r#"getter.provider.lsposed.update_candidates { package_name = 3 }"#,
                "LSPosed provider host package_name must be a string",
            ),
            (
                r#"getter.provider.lsposed.update_candidates { package_name = "a.b", endpoint_id = "mirror" }"#,
                "LSPosed endpoint_id 'mirror' is not installed",
            ),
            (
                r#"getter.provider.lsposed.update_candidates { package_name = "a.b", include_prereleases = 1 }"#,
                "LSPosed provider host include_prereleases must be a boolean",
            ),
            (
                r#"local l = require("luaclass.lsposed_android_apk"); l.package { name = "x" }"#,
                "lsposed_android.package requires string field 'package_name'",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let data_dir = temp.path();
            write_lsposed_package_fixture(
                data_dir,
                &format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n"),
                None,
                true,
            );
            let err = eval_lsposed_fixture(data_dir, Some(LSPOSED_MODULES_FIXTURE)).unwrap_err();
            assert!(err.to_string().contains(expected), "{call}: {err}");
        }
    }

    #[test]
    fn stable_provider_lsposed_host_requires_source_grants() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_lsposed_package_fixture(data_dir, LSPOSED_LUACLASS_SCRIPT, None, true);
        crate::permissions::revoke(data_dir, "source:lsposed").unwrap();
        crate::permissions::revoke(data_dir, "network:host:modules.lsposed.org").unwrap();

        let err = eval_lsposed_fixture(data_dir, Some(LSPOSED_MODULES_FIXTURE)).unwrap_err();

        let message = err.to_string();
        assert!(message.contains("source:lsposed"), "{message}");
        assert!(
            message.contains("network:host:modules.lsposed.org"),
            "{message}"
        );
    }

    #[test]
    fn stable_provider_lsposed_host_enforces_manifest_provenance() {
        let temp = tempfile::tempdir().unwrap();
        write_lsposed_package_fixture(temp.path(), LSPOSED_LUACLASS_SCRIPT, None, false);
        let err = eval_lsposed_fixture(temp.path(), Some(LSPOSED_MODULES_FIXTURE)).unwrap_err();
        assert!(
            err.to_string().contains(PROVIDER_RESPONSE_NOT_IN_MANIFEST),
            "{err}"
        );

        let temp = tempfile::tempdir().unwrap();
        write_lsposed_package_fixture(
            temp.path(),
            LSPOSED_LUACLASS_SCRIPT,
            Some(LSPOSED_MODULES_FIXTURE),
            false,
        );
        let ok = eval_lsposed_fixture(temp.path(), Some(LSPOSED_MODULES_FIXTURE)).unwrap();
        assert_eq!(ok["package"]["updates"][0]["version"], "1.2.0");
        let cached = eval_lsposed_fixture(temp.path(), Some(LSPOSED_MODULES_FIXTURE)).unwrap();
        assert_eq!(cached["provider_calls"][0]["source"], "cache");
    }

    #[test]
    fn stable_provider_lsposed_host_falls_back_to_granted_backup_mirror() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        write_lsposed_package_fixture(
            data_dir,
            r#"#!/bin/upa-lua v1
local lsposed_android = require("luaclass.lsposed_android_apk")
local result = getter.provider.lsposed.update_candidates { package_name = "io.github.vahuaer.bosshelper" }
assert(result.served_url == "https://backup.modules.lsposed.org/modules.json")
local fallback = false
for _, diagnostic in ipairs(result.diagnostics) do
  if diagnostic.code == "provider.lsposed.mirror_fallback" then
    fallback = true
  end
end
assert(fallback, "expected mirror fallback diagnostic")
return lsposed_android.package { package_name = "io.github.vahuaer.bosshelper" }
"#,
            None,
            true,
        );
        let transport = Rc::new(MapLsposedTransport::new(&[
            (
                "https://modules.lsposed.org/modules.json",
                Err("http status: 403"),
            ),
            (
                "https://backup.modules.lsposed.org/modules.json",
                Ok(LSPOSED_MODULES_FIXTURE),
            ),
        ]));

        // Mirror host not granted: the canonical failure is reported and the
        // mirror is never contacted.
        crate::permissions::revoke(data_dir, "network:host:backup.modules.lsposed.org").unwrap();
        let err = match eval_lsposed_with_transport(
            data_dir,
            transport.clone() as Rc<dyn crate::lsposed_repo::LsposedCatalogTransport>,
        ) {
            Ok(_) => panic!("expected canonical 403 without mirror grant to fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("403"), "{err}");
        assert_eq!(
            transport.calls(),
            vec!["https://modules.lsposed.org/modules.json".to_owned()]
        );

        crate::permissions::grant(data_dir, "network:host:backup.modules.lsposed.org").unwrap();
        let ok = eval_lsposed_with_transport(
            data_dir,
            transport.clone() as Rc<dyn crate::lsposed_repo::LsposedCatalogTransport>,
        )
        .unwrap();
        assert_eq!(ok.package.updates[0].version, "1.2.0");
        assert_eq!(
            ok.provider_calls[0]["served_url"],
            "https://backup.modules.lsposed.org/modules.json"
        );
        assert_eq!(transport.calls().len(), 3);

        let cached = eval_lsposed_with_transport(
            data_dir,
            transport.clone() as Rc<dyn crate::lsposed_repo::LsposedCatalogTransport>,
        )
        .unwrap();
        assert_eq!(cached.provider_calls[0]["source"], "cache");
        assert_eq!(transport.calls().len(), 3);
    }
}
