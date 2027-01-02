//! Getter-owned read-model JSON operations for product UI snapshots.
//!
//! Flutter and Android bridge code should request these operations instead of
//! fabricating app/repository state in the UI layer. The operations read the
//! getter storage/repository/Lua model and return DTO-shaped JSON for adapters
//! to parse and render.

#[cfg(feature = "lua")]
use getter_core::lua::evaluate_package_directory_script;
#[cfg(feature = "lua")]
use getter_core::repository::{RepositoryLoadError, RepositoryPackageDirectoryLayout};
#[cfg(feature = "lua")]
use getter_core::{PackageId, RepositoryId};
use getter_storage::{StorageError, StoredRepository, StoredTrackedPackage};
#[cfg(feature = "lua")]
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;
#[cfg(feature = "lua")]
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum ReadModelOperationError {
    #[error("invalid read-model request: {0}")]
    InvalidRequest(String),
    #[error("storage operation failed: {0}")]
    Storage(#[from] StorageError),
    #[error("text-state operation failed: {0}")]
    TextState(#[from] getter_storage::text_state::TextStateError),
    #[cfg(feature = "lua")]
    #[error("repository operation failed: {0}")]
    Repository(#[from] RepositoryLoadError),
    #[cfg(feature = "lua")]
    #[error("package evaluation failed: {0}")]
    PackageEval(String),
    #[error("read-model response serialization failed: {0}")]
    Serialize(String),
}

impl ReadModelOperationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "read_model.invalid_request",
            Self::Storage(_) | Self::TextState(_) => "storage.error",
            #[cfg(feature = "lua")]
            Self::Repository(_) => "repository.error",
            #[cfg(feature = "lua")]
            Self::PackageEval(_) => "package.eval_error",
            Self::Serialize(_) => "read_model.serialize_error",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "Getter read-model request is invalid",
            Self::Storage(_) | Self::TextState(_) => "Getter storage operation failed",
            #[cfg(feature = "lua")]
            Self::Repository(_) => "Getter repository operation failed",
            #[cfg(feature = "lua")]
            Self::PackageEval(_) => "Getter package evaluation failed",
            Self::Serialize(_) => "Getter read-model response serialization failed",
        }
    }

    pub fn detail(&self) -> Option<String> {
        match self {
            Self::InvalidRequest(detail) | Self::Serialize(detail) => Some(detail.clone()),
            Self::Storage(error) => Some(error.to_string()),
            Self::TextState(error) => Some(error.to_string()),
            #[cfg(feature = "lua")]
            Self::Repository(error) => Some(error.to_string()),
            #[cfg(feature = "lua")]
            Self::PackageEval(detail) => Some(detail.clone()),
        }
    }
}

pub fn repository_list_json(data_dir: &Path) -> Result<Value, ReadModelOperationError> {
    Ok(json!({
        "repositories": crate::text_state_store::list_repositories(data_dir)?
            .into_iter()
            .map(Into::into)
            .map(repository_json)
            .collect::<Vec<_>>(),
    }))
}

pub fn tracked_package_list_json(data_dir: &Path) -> Result<Value, ReadModelOperationError> {
    Ok(json!({
        "packages": crate::text_state_store::list_tracked_packages(data_dir)?
            .into_iter()
            .map(tracked_package_json)
            .collect::<Vec<_>>(),
    }))
}

#[cfg(feature = "lua")]
pub fn package_eval_json(
    data_dir: &Path,
    request_json: &str,
) -> Result<Value, ReadModelOperationError> {
    let request: PackageEvalRequest = parse_request(request_json)?;
    let repos: Vec<StoredRepository> = crate::text_state_store::list_repositories(data_dir)?
        .into_iter()
        .map(Into::into)
        .collect();
    let package = match request.repository_id {
        Some(repository_id) => {
            evaluate_package_from_repo(&repos, &repository_id, &request.package_id)?
        }
        None => evaluate_highest_priority_package(&repos, &request.package_id)?,
    };
    let package = serde_json::to_value(package)
        .map_err(|source| ReadModelOperationError::Serialize(source.to_string()))?;
    Ok(json!({ "package": package }))
}

#[cfg(feature = "lua")]
#[derive(Debug, Deserialize)]
struct PackageEvalRequest {
    package_id: PackageId,
    #[serde(default)]
    repository_id: Option<RepositoryId>,
}

#[cfg(feature = "lua")]
fn parse_request<T>(request_json: &str) -> Result<T, ReadModelOperationError>
where
    T: for<'de> Deserialize<'de>,
{
    serde_json::from_str(request_json)
        .map_err(|source| ReadModelOperationError::InvalidRequest(source.to_string()))
}

#[cfg(feature = "lua")]
fn evaluate_package_from_repo(
    repos: &[StoredRepository],
    repo_id: &RepositoryId,
    package_id: &PackageId,
) -> Result<getter_core::ResolvedPackage, ReadModelOperationError> {
    let repo = find_repository(repos, repo_id)?;
    evaluate_package_in_repository(repo, package_id)?.ok_or_else(|| {
        ReadModelOperationError::PackageEval(format!(
            "package '{}' was not found in repository '{}'",
            package_id, repo_id
        ))
    })
}

#[cfg(feature = "lua")]
fn evaluate_highest_priority_package(
    repos: &[StoredRepository],
    package_id: &PackageId,
) -> Result<getter_core::ResolvedPackage, ReadModelOperationError> {
    for repo in repos {
        if let Some(package) = evaluate_package_in_repository(repo, package_id)? {
            return Ok(package);
        }
    }
    Err(ReadModelOperationError::PackageEval(format!(
        "package '{package_id}' was not found in any registered repository"
    )))
}

#[cfg(feature = "lua")]
fn evaluate_package_in_repository(
    repo: &StoredRepository,
    package_id: &PackageId,
) -> Result<Option<getter_core::ResolvedPackage>, ReadModelOperationError> {
    let path = repo_path(repo)?;
    let layout = RepositoryPackageDirectoryLayout::load_configured(&path)?;
    let Some(package) = layout.package(package_id) else {
        return Ok(None);
    };
    let metadata = layout.package_metadata(package)?;
    let script = layout.unambiguous_version_script(package)?;
    evaluate_package_directory_script(&repo.id, package, &metadata, script)
        .map(Some)
        .map_err(|source| ReadModelOperationError::PackageEval(source.to_string()))
}

#[cfg(feature = "lua")]
fn find_repository<'a>(
    repos: &'a [StoredRepository],
    id: &RepositoryId,
) -> Result<&'a StoredRepository, ReadModelOperationError> {
    repos.iter().find(|repo| &repo.id == id).ok_or_else(|| {
        ReadModelOperationError::PackageEval(format!("repository '{id}' is not registered"))
    })
}

#[cfg(feature = "lua")]
fn repo_path(repo: &StoredRepository) -> Result<PathBuf, ReadModelOperationError> {
    repo.path.as_ref().map(PathBuf::from).ok_or_else(|| {
        ReadModelOperationError::PackageEval(format!("repository '{}' has no path", repo.id))
    })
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

/// Handles read-only `package.*` JSON-RPC methods (`package.check_update`, `package.eval`).
///
/// `package.check_update` evaluates the package and checks for updates without
/// issuing a server-side download/install action (`"action": null`), keeping
/// remote update checks safe and side-effect-free on the host.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let parsed: Value = match serde_json::from_str(request) {
        Ok(value) => value,
        Err(_) => {
            return json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "parse error" }
            })
            .to_string();
        }
    };
    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
    let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "package.check_update" => handle_package_check_update_rpc(data_dir, id, params),
        "package.eval" => handle_package_eval_rpc(data_dir, id, params),
        "package.dependencies" => {
            crate::dependencies::handle_package_dependencies_rpc(data_dir, id, params)
        }
        "package.autoremove_plan" => {
            crate::dependencies::handle_autoremove_plan_rpc(data_dir, id, params)
        }
        "package.autoremove" => crate::dependencies::handle_autoremove_rpc(data_dir, id, params),
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": "method not found" }
        })
        .to_string(),
    }
}

#[cfg(feature = "lua")]
fn handle_package_eval_rpc(data_dir: &Path, id: Value, params: Value) -> String {
    let params_json = params.to_string();
    match package_eval_json(data_dir, &params_json) {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string(),
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32000,
                "message": err.to_string(),
                "data": { "code": err.code(), "detail": err.detail() }
            }
        })
        .to_string(),
    }
}

#[cfg(not(feature = "lua"))]
fn handle_package_eval_rpc(_data_dir: &Path, id: Value, _params: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32601, "message": "package.eval requires lua support" }
    })
    .to_string()
}

#[cfg(feature = "lua")]
fn handle_package_check_update_rpc(data_dir: &Path, id: Value, params: Value) -> String {
    use crate::github_releases::{GithubReleaseTransport, UreqGithubReleaseTransport};
    use crate::provider_cache::ProviderCacheMode;
    use crate::runtime::{evaluate_registered_package, RegisteredPackageUpdateActionRequest};
    use getter_core::update::{check_updates_offline, UpdateSelectionPolicy};
    use getter_providers::StaticPackageUpdatesProvider;
    use getter_storage::MainDb;
    use std::rc::Rc;

    let req: RegisteredPackageUpdateActionRequest = match serde_json::from_value(params) {
        Ok(req) => req,
        Err(err) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": format!("invalid params: {err}") }
            })
            .to_string();
        }
    };

    let db = match MainDb::open(data_dir.join("main.db")) {
        Ok(db) => db,
        Err(err) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": format!("failed to open main db: {err}") }
            })
            .to_string();
        }
    };

    let transport = Some(Rc::new(UreqGithubReleaseTransport::with_data_dir(data_dir))
        as Rc<dyn GithubReleaseTransport>);
    let evaluated = match evaluate_registered_package(
        data_dir,
        &db,
        &req,
        ProviderCacheMode::UseCached,
        transport,
    ) {
        Ok(ev) => ev,
        Err(err) => {
            let mut data = json!({ "code": err.code(), "detail": err.detail() });
            if let Some(remediation) = err.remediation() {
                if let Ok(rem_json) = serde_json::to_value(remediation) {
                    data["remediation"] = rem_json;
                }
            }
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32000,
                    "message": err.to_string(),
                    "data": data
                }
            })
            .to_string();
        }
    };

    let tracked_rules = crate::text_state_store::list_tracked_packages(data_dir)
        .ok()
        .and_then(|items| {
            items
                .into_iter()
                .find(|t| t.package_id == evaluated.package.id)
        });
    let invalid_version_regex = req.invalid_version_regex.clone().or_else(|| {
        tracked_rules
            .as_ref()
            .and_then(|t| t.invalid_version_regex.clone())
    });
    let include_version_regex = req.include_version_regex.clone().or_else(|| {
        tracked_rules
            .as_ref()
            .and_then(|t| t.include_version_regex.clone())
    });

    let candidates = StaticPackageUpdatesProvider.check_updates(&evaluated.package);
    let update = match check_updates_offline(
        evaluated.package.id.clone(),
        req.installed_version.clone(),
        candidates,
        UpdateSelectionPolicy {
            pin_version: req.pin_version.clone(),
            preferred_abis: req.preferred_abis.clone(),
            installed_version_code: req.installed_version_code,
            invalid_version_regex,
            include_version_regex,
            builtin_version: evaluated.package.builtin_version,
            source_priority: evaluated.package.source_priority.clone(),
        },
    ) {
        Ok(update) => update,
        Err(err) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": err.to_string() }
            })
            .to_string();
        }
    };

    let mut update = update;
    if req.artifact_name.is_some() || req.version.is_some() {
        if let Err(err) = crate::runtime::apply_manual_artifact_selection(
            &mut update,
            &evaluated.package.updates,
            &req,
        ) {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": err.to_string() }
            })
            .to_string();
        }
    }
    let mut result_json = json!({
        "package": evaluated.package,
        "update": update,
        "action": Value::Null,
        "provider_calls": evaluated.provider_calls,
        "runtime_hooks": evaluated.runtime_hooks,
    });
    if let Some(remediation) = evaluated.remediation {
        if let Ok(rem_json) = serde_json::to_value(remediation) {
            result_json["remediation"] = rem_json;
        }
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result_json
    })
    .to_string()
}

#[cfg(not(feature = "lua"))]
fn handle_package_check_update_rpc(_data_dir: &Path, id: Value, _params: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32601, "message": "package.check_update requires lua support" }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_core::{RepositoryId, RepositoryPriority};
    use getter_storage::{StoredPackageResolution, TrackedPackageUpsert};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn repository_and_tracked_package_lists_use_getter_storage_shapes() {
        let temp = tempdir().unwrap();
        let repo_path = temp.path().join("repo/official");
        let pkg_dir = repo_path.join("android/org.fdroid.fdroid");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(pkg_dir.join("metadata.jsonc"), "{}").unwrap();
        let repo_id: RepositoryId = "official".parse().unwrap();
        crate::text_state_store::upsert_repository(
            temp.path(),
            &repo_id,
            Some(&repo_path),
            Some(RepositoryPriority::new(10)),
            None,
            false,
        )
        .unwrap();
        crate::text_state_store::upsert_tracked_package(
            temp.path(),
            &TrackedPackageUpsert {
                package_id: "android/org.fdroid.fdroid".parse().unwrap(),
                enabled: true,
                favorite: true,
                pin_version: Some("1.2.3".to_owned()),
                invalid_version_regex: None,
                include_version_regex: None,
                repository_id: Some(repo_id),
                package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
            },
        )
        .unwrap();

        let repositories = repository_list_json(temp.path()).unwrap();
        assert_eq!(repositories["repositories"][0]["id"], "official");
        assert_eq!(repositories["repositories"][0]["name"], "official");
        assert_eq!(repositories["repositories"][0]["priority"], 10);
        assert!(repositories["repositories"][0]["revision"].is_null());

        let packages = tracked_package_list_json(temp.path()).unwrap();
        assert_eq!(packages["packages"][0]["id"], "android/org.fdroid.fdroid");
        assert_eq!(packages["packages"][0]["favorite"], true);
        assert_eq!(packages["packages"][0]["pin_version"], "1.2.3");
        assert_eq!(packages["packages"][0]["repository_id"], "official");
        assert_eq!(
            packages["packages"][0]["package_resolution"],
            "official_repository_package"
        );
    }

    #[cfg(feature = "lua")]
    #[test]
    fn package_eval_reads_registered_package_directory_repository() {
        let temp = tempdir().unwrap();
        let repo_path = temp.path().join("repo");
        write_package_directory_repo(&repo_path);

        let repo_id: RepositoryId = "autogen".parse().unwrap();
        crate::text_state_store::upsert_repository(
            temp.path(),
            &repo_id,
            Some(&repo_path),
            Some(RepositoryPriority::new(-1)),
            Some(false),
            false,
        )
        .unwrap();

        let result = package_eval_json(
            temp.path(),
            r#"{"package_id":"android/app/com.example.autogen","repository_id":"autogen"}"#,
        )
        .unwrap();

        assert_eq!(result["package"]["id"], "android/app/com.example.autogen");
        assert_eq!(result["package"]["repository"], "autogen");
        assert_eq!(result["package"]["name"], "Example Autogen");
        assert_eq!(
            result["package"]["installed"][0]["package_name"],
            "com.example.autogen"
        );
    }

    #[cfg(feature = "lua")]
    fn write_package_directory_repo(repo_path: &Path) {
        let package_dir = repo_path.join("android/app/com.example.autogen");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(package_dir.join("Manifest"), "").unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
return package_version {
  installed = {
    { kind = "android_package", package_name = "com.example.autogen" },
  },
}
"#,
        )
        .unwrap();
    }
}
