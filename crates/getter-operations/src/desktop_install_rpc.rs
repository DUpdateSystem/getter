//! Read-only JSON-RPC for desktop installation status and recommendations.

use std::path::{Path, PathBuf};

use getter_core::{Installer, PackageId, PortableArchiveInstaller};
use serde_json::{json, Value};

use crate::desktop_install::{self, DetectedUpgradeRoute};

fn error(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({"jsonrpc":"2.0", "id":id, "error":{"code":code,"message":message.into()}}).to_string()
}

/// Handles desktop.install.status with the package_id parameter.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return error(Value::Null, -32700, "invalid JSON");
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method != "desktop.install.status" {
        return error(id, -32601, format!("unknown desktop method '{method}'"));
    }
    let params = req.get("params").unwrap_or(&Value::Null);
    let parsed = params
        .get("package_id")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<PackageId>().ok());
    let Some(package_id) = parsed else {
        return error(id, -32602, "missing or invalid 'package_id' parameter");
    };
    match package_status(data_dir, &package_id) {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
        Err((code, message)) => error(id, code, message),
    }
}

type StatusError = (i64, String);

fn internal(err: impl std::fmt::Display) -> StatusError {
    (-32000, err.to_string())
}

#[cfg(feature = "lua")]
fn package_installer(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<Option<Installer>, StatusError> {
    use getter_core::repository::RepositoryPackageDirectoryLayout;

    let binding =
        crate::text_state_store::tracked_package_binding(data_dir, package_id).map_err(internal)?;
    let bound = if let Some((repo, unresolved)) = &binding {
        if unresolved.contains(package_id, repo) {
            return Err((-32000, format!("No verified source for '{package_id}'")));
        }
        Some(repo)
    } else {
        None
    };
    for repository in crate::text_state_store::list_repositories(data_dir).map_err(internal)? {
        if bound.is_some_and(|id| id != &repository.id) {
            continue;
        }
        let root = match repository.path.as_ref() {
            Some(path) => PathBuf::from(path),
            None => {
                let alias = repository.id.as_str();
                if matches!(alias, "." | "..") {
                    continue;
                }
                crate::text_state_store::layout(data_dir)
                    .repo_root
                    .join(alias)
            }
        };
        let layout = RepositoryPackageDirectoryLayout::load_configured(&root).map_err(internal)?;
        let Some(package) = layout.package(package_id) else {
            continue;
        };
        let script = layout
            .unambiguous_version_script(package)
            .map_err(internal)?;
        let offline = getter_core::lua::inspect_package_installer_offline(package, script);
        let declaration = match offline {
            Ok(Some(declaration)) => Some(declaration),
            other => {
                // Scripts that choose an installer from live release data can
                // still be inspected using previously cached provider responses.
                let cached = if data_dir.join("cache.db").is_file() {
                    cached_installer(data_dir, package_id)
                } else {
                    None
                };
                match (cached, other) {
                    (Some(declaration), _) => Some(declaration),
                    (None, Err(err)) => {
                        let dir =
                            desktop_install::default_portable_install_dir(data_dir, package_id);
                        if desktop_install::read_portable_install_receipt(&dir)
                            .is_some_and(|r| r.package_id == package_id.to_string())
                        {
                            None
                        } else {
                            return Err(internal(err));
                        }
                    }
                    (None, Ok(_)) => None,
                }
            }
        };
        return declaration
            .map(|decl| decl.parse().map_err(internal))
            .transpose();
    }
    Ok(None)
}

#[cfg(feature = "lua")]
fn cached_installer(
    data_dir: &Path,
    package_id: &PackageId,
) -> Option<getter_core::InstallerDeclaration> {
    use crate::provider_cache::ProviderCacheMode;
    use crate::runtime::{evaluate_registered_package, RegisteredPackageUpdateActionRequest};

    let db = getter_storage::MainDb::open_in_memory().ok()?;
    let request: RegisteredPackageUpdateActionRequest =
        serde_json::from_value(json!({"package_id": package_id})).ok()?;
    let evaluated =
        evaluate_registered_package(data_dir, &db, &request, ProviderCacheMode::CacheOnly, None)
            .ok()?;
    evaluated
        .package
        .updates
        .into_iter()
        .find_map(|candidate| candidate.install)
}

#[cfg(not(feature = "lua"))]
fn package_installer(
    _data_dir: &Path,
    _package_id: &PackageId,
) -> Result<Option<Installer>, StatusError> {
    Ok(None)
}

fn recommendation(
    manager: &str,
    package_name: &str,
    install_command: &str,
    available: bool,
) -> Value {
    json!({
        "manager": manager,
        "package_name": package_name,
        "install_command": install_command,
        "available": available,
        "available_on_host": available,
    })
}

fn package_status(data_dir: &Path, package_id: &PackageId) -> Result<Value, StatusError> {
    let installer = package_installer(data_dir, package_id)?;
    Ok(status_for_installer(
        data_dir,
        package_id,
        installer.as_ref(),
    ))
}

fn status_for_installer(
    data_dir: &Path,
    package_id: &PackageId,
    installer: Option<&Installer>,
) -> Value {
    let mut managed_owner: Option<String> = None;
    let mut managed_path: Option<PathBuf> = None;
    let mut upgrade_route: Option<&str> = None;
    let mut recommendations: Vec<Value> = Vec::new();

    match installer {
        Some(Installer::PortableArchive(portable)) => {
            let route = desktop_install::detect_upgrade_route(data_dir, package_id, portable, None);
            match route {
                DetectedUpgradeRoute::ExternalPackageManager { owner, path } => {
                    managed_owner = Some(owner.as_str().to_owned());
                    managed_path = Some(path);
                    upgrade_route = Some("external_package_manager");
                }
                DetectedUpgradeRoute::NodePackageManager {
                    manager,
                    package_name,
                    ..
                } => {
                    managed_owner = Some(manager.as_str().to_owned());
                    managed_path = crate::node_env::detect_installed_node_package(
                        &crate::node_env::discover_node_environments(),
                        &package_name,
                    )
                    .map(|p| p.install_path);
                    upgrade_route = Some("node_package_manager");
                }
                DetectedUpgradeRoute::PythonPackageManager {
                    manager,
                    package_name,
                    ..
                } => {
                    managed_owner = Some(manager.as_str().to_owned());
                    let prefs =
                        crate::python_env::PythonEnvPreferences::load(data_dir).unwrap_or_default();
                    managed_path = crate::python_env::detect_installed_python_package(
                        &crate::python_env::discover_python_environments(&prefs.registered_venvs),
                        &package_name,
                    )
                    .map(|p| p.dist_info_path);
                    upgrade_route = Some("python_package_manager");
                }
                DetectedUpgradeRoute::PortableArchive => {
                    upgrade_route = Some("portable_archive");
                    let dir = portable
                        .install_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| {
                            desktop_install::default_portable_install_dir(data_dir, package_id)
                        });
                    let installed = desktop_install::read_portable_install_receipt(&dir)
                        .is_some_and(|r| r.package_id == package_id.to_string());
                    if !installed {
                        recommendations = portable_recommendations(portable, package_id);
                    }
                }
            }
        }
        Some(Installer::NodePackage(node)) => {
            upgrade_route = Some("node_package_manager");
            let envs = crate::node_env::discover_node_environments();
            if let Some(found) =
                crate::node_env::detect_installed_node_package(&envs, &node.package)
            {
                managed_owner = Some(found.manager.as_str().to_owned());
                managed_path = Some(found.install_path);
            } else {
                let prefs = crate::node_env::NodeEnvPreferences::load(data_dir).unwrap_or_default();
                let key = package_id.to_string();
                let selected = node
                    .env_id
                    .as_deref()
                    .and_then(|id| envs.iter().find(|e| e.env_id == id))
                    .or_else(|| prefs.resolve_env(&envs, Some(&key)))
                    .or_else(|| prefs.resolve_env(&envs, Some(&node.package)));
                if let Some(env) = selected {
                    for manager in &env.managers {
                        let name = manager.kind.as_str();
                        if node.manager.as_deref().is_some_and(|m| m != name) {
                            continue;
                        }
                        let command = match name {
                            "npm" => format!("npm install -g {}", node.package),
                            "pnpm" => format!("pnpm add -g {}", node.package),
                            "yarn" => format!("yarn global add {}", node.package),
                            "bun" => format!("bun add -g {}", node.package),
                            _ => continue,
                        };
                        recommendations.push(recommendation(name, &node.package, &command, true));
                    }
                }
            }
        }
        Some(Installer::PythonPackage(python)) => {
            upgrade_route = Some("python_package_manager");
            let prefs = crate::python_env::PythonEnvPreferences::load(data_dir).unwrap_or_default();
            let envs = crate::python_env::discover_python_environments(&prefs.registered_venvs);
            if let Some(found) =
                crate::python_env::detect_installed_python_package(&envs, &python.package)
            {
                managed_owner = Some(found.manager.as_str().to_owned());
                managed_path = Some(found.dist_info_path);
            } else {
                let key = package_id.to_string();
                let selected = python
                    .env_id
                    .as_deref()
                    .and_then(|id| envs.iter().find(|e| e.env_id == id))
                    .or_else(|| prefs.resolve_env(&envs, Some(&key)))
                    .or_else(|| prefs.resolve_env(&envs, Some(&python.package)));
                if let Some(env) = selected {
                    for manager in &env.managers {
                        let name = manager.kind.as_str();
                        if python.manager.as_deref().is_some_and(|m| m != name) {
                            continue;
                        }
                        if env.pep668_externally_managed && matches!(name, "pip" | "uv") {
                            continue;
                        }
                        let command = match name {
                            "pip" => format!("python -m pip install {}", python.package),
                            "uv_tool" => format!("uv tool install {}", python.package),
                            "pipx" => format!("pipx install {}", python.package),
                            "uv" => format!("uv pip install {}", python.package),
                            "poetry" => format!("poetry add {}", python.package),
                            _ => continue,
                        };
                        recommendations.push(recommendation(name, &python.package, &command, true));
                    }
                }
            }
        }
        Some(Installer::AndroidApk(_) | Installer::MagiskModule(_) | Installer::Command(_)) => {}
        None => {
            let dir = desktop_install::default_portable_install_dir(data_dir, package_id);
            if let Some(owner) = desktop_install::detect_managed_install(&dir) {
                if dir.exists() {
                    managed_owner = Some(owner.as_str().to_owned());
                    managed_path = Some(dir);
                    upgrade_route = Some("external_package_manager");
                }
            } else if desktop_install::read_portable_install_receipt(&dir)
                .is_some_and(|r| r.package_id == package_id.to_string())
            {
                upgrade_route = Some("portable_archive");
            }
        }
    }

    json!({
        "package_id": package_id.to_string(),
        "managed_owner": managed_owner,
        "managed_path": managed_path.map(|p| p.to_string_lossy().into_owned()),
        "upgrade_route": upgrade_route,
        "recommended_managers": recommendations,
    })
}

fn portable_recommendations(
    portable: &PortableArchiveInstaller,
    package_id: &PackageId,
) -> Vec<Value> {
    desktop_install::recommend_fresh_install_managers(portable, package_id)
        .into_iter()
        .map(|r| {
            recommendation(
                &r.manager,
                &r.package_name,
                &r.install_command,
                r.available_on_host,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(data_dir: &Path, method: &str, params: Value) -> Value {
        let request = json!({"jsonrpc":"2.0","id":7,"method":method,"params":params}).to_string();
        serde_json::from_str(&crate::handle_json_rpc_at(data_dir, &request)).unwrap()
    }

    #[test]
    fn desktop_install_status_validates_requests() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = call(tmp.path(), "desktop.install.status", json!({}));
        assert_eq!(missing["id"], 7);
        assert_eq!(missing["error"]["code"], -32602);
        let unknown = call(tmp.path(), "desktop.install.unknown", json!({}));
        assert_eq!(unknown["error"]["code"], -32601);
        let empty = call(
            tmp.path(),
            "desktop.install.status",
            json!({"package_id":"generic/unknown"}),
        );
        assert!(empty.get("error").is_none(), "{empty}");
        assert_eq!(empty["result"]["recommended_managers"], json!([]));
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[cfg(feature = "lua")]
    #[test]
    fn desktop_install_status_reads_uncached_package_without_writing() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let repo = tmp.path().join("repo");
        let package = repo.join("generic/status-test");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            package.join("metadata.jsonc"),
            r#"{"type":"generic","display_name":"Status test","generic":{"id":"status-test"},"lua":{"9999.lua":{"permission":["allow_free_network"]}}}"#,
        ).unwrap();
        std::fs::write(
            package.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local github_releases = require("luaclass.github_releases")
local installer = require("luaclass.installer")
return github_releases.package {
  name = "Status test",
  owner = "example",
  repo = "status-test",
  apk_only = false,
  tag_prefix = "test-v",
  tag_include = "^test-v[0-9]",
  asset = { include = ".*" },
  install = installer.portable_archive {
    recommended_managers = { "nix", "scoop" },
    manager_packages = { nix = "nixpkgs#status-test", scoop = "status-test" },
  },
}
"#,
        )
        .unwrap();
        crate::text_state_store::upsert_repository(
            &data,
            &"official".parse().unwrap(),
            Some(&repo),
            Some(getter_core::RepositoryPriority::new(10)),
            None,
            false,
        )
        .unwrap();

        let result = call(
            &data,
            "desktop.install.status",
            json!({"package_id":"generic/status-test"}),
        );
        assert!(result.get("error").is_none(), "{result}");
        assert_eq!(
            result["result"]["upgrade_route"], "portable_archive",
            "{result}"
        );
        let recs = result["result"]["recommended_managers"].as_array().unwrap();
        assert_eq!(recs.len(), 2, "{result}");
        assert!(recs.iter().any(|r| r["manager"] == "nix"
            && r["install_command"] == "nix profile add nixpkgs#status-test"
            && r["available"].is_boolean()));
        assert!(!data.join("cache.db").exists());
        assert!(!data.join("main.db").exists());

        let id: PackageId = "generic/status-test".parse().unwrap();
        let dir = desktop_install::default_portable_install_dir(&data, &id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".scoop.managed.lock"), "").unwrap();
        let managed = call(
            &data,
            "desktop.install.status",
            json!({"package_id":"generic/status-test"}),
        );
        assert_eq!(managed["result"]["managed_owner"], "scoop", "{managed}");
        assert_eq!(
            managed["result"]["managed_path"],
            dir.to_string_lossy().as_ref()
        );
        assert_eq!(managed["result"]["recommended_managers"], json!([]));
    }
}
