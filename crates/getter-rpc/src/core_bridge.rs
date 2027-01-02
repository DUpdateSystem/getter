//! `core.bridge`: the desktop native bridge methods (`startup`,
//! `readOperation`, `runtimeOperation`, ...) executed inside the per-device
//! core so every UI shares one runtime and one data directory.
//!
//! Request: `{"method":"core.bridge","params":{"method":<bridge method>,"args":{...}}}`
//! Result: the bridge envelope string the in-process bridge would return.

use crate::pairing::Contacts;
use getter_core::autogen::InstalledInventory;
use getter_core::repository::{RepositoryPackageDirectoryLayout, REPOSITORY_ROOT_DIR};
use getter_core::runtime::GetterRuntime;
use getter_operations::autogen::{self, AutogenAcceptance};
use getter_operations::read_model::{self, ReadModelOperationError};
use getter_operations::runtime as runtime_operations;
use getter_operations::startup as startup_operations;
use getter_operations::{github_autogen, startup};
use getter_storage::{CacheDb, MainDb};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAIN_DB_FILE: &str = "main.db";
const CACHE_DB_FILE: &str = "cache.db";
const MAX_RUNTIME_NOTIFICATION_QUEUE: usize = 1024;

static RUNTIME: OnceLock<Mutex<GetterRuntime>> = OnceLock::new();
static NOTIFICATIONS: OnceLock<Mutex<VecDeque<Value>>> = OnceLock::new();

fn notifications() -> &'static Mutex<VecDeque<Value>> {
    NOTIFICATIONS.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn runtime() -> &'static Mutex<GetterRuntime> {
    RUNTIME.get_or_init(|| {
        let mut runtime = GetterRuntime::new();
        runtime.set_notification_sink(|notification| {
            if let Ok(value) = serde_json::to_value(notification) {
                if let Ok(mut queue) = notifications().lock() {
                    if queue.len() >= MAX_RUNTIME_NOTIFICATION_QUEUE {
                        queue.pop_front();
                    }
                    queue.push_back(value);
                }
            }
        });
        Mutex::new(runtime)
    })
}

struct BridgeError {
    code: &'static str,
    message: &'static str,
    detail: Option<String>,
}

impl BridgeError {
    fn invalid(detail: impl Into<String>) -> Self {
        Self {
            code: "bridge.invalid_request",
            message: "Getter native bridge request is invalid",
            detail: Some(detail.into()),
        }
    }
    fn storage(detail: impl Into<String>) -> Self {
        Self {
            code: "storage.error",
            message: "Getter storage operation failed",
            detail: Some(detail.into()),
        }
    }
    fn coded(code: &'static str, message: &'static str, detail: impl ToString) -> Self {
        Self {
            code,
            message,
            detail: Some(detail.to_string()),
        }
    }
}

type BridgeResult = Result<Value, BridgeError>;

fn open_main_db(data_dir: &Path) -> Result<MainDb, BridgeError> {
    std::fs::create_dir_all(data_dir).map_err(|e| BridgeError::storage(e.to_string()))?;
    CacheDb::open(data_dir.join(CACHE_DB_FILE)).map_err(|e| BridgeError::storage(e.to_string()))?;
    MainDb::open(data_dir.join(MAIN_DB_FILE)).map_err(|e| BridgeError::storage(e.to_string()))
}

fn success(command: &str, data: Value) -> String {
    json!({"ok": true, "command": command, "data": data, "warnings": []}).to_string()
}

fn failure(command: &str, error: BridgeError) -> String {
    json!({"ok": false, "command": command, "error": {"code": error.code, "message": error.message, "detail": error.detail}}).to_string()
}

/// Returns `Some(response)` when `line` is a `core.bridge` request.
pub fn handle(data_dir: &Path, line: &str) -> Option<String> {
    handle_with_contacts(data_dir, line, None)
}

pub(crate) fn handle_with_contacts(
    data_dir: &Path,
    line: &str,
    contacts: Option<&Contacts>,
) -> Option<String> {
    let value: Value = serde_json::from_str(line).ok()?;
    if value.get("method").and_then(Value::as_str) != Some("core.bridge") {
        return None;
    }
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
    let method = params.get("method").and_then(Value::as_str).unwrap_or("");
    let mut args = params
        .get("args")
        .cloned()
        .unwrap_or_else(|| json!({}))
        .as_object()
        .cloned()
        .unwrap_or_default();
    args.remove("data_dir");
    let envelope = dispatch(data_dir, method, args, contacts);
    Some(json!({"jsonrpc": "2.0", "id": id, "result": envelope}).to_string())
}

fn dispatch(
    data_dir: &Path,
    method: &str,
    mut args: serde_json::Map<String, Value>,
    contacts: Option<&Contacts>,
) -> String {
    if method == "jsonRpc" {
        return match args.get("request").and_then(Value::as_str) {
            Some(request) => {
                if let Ok(envelope) = serde_json::from_str::<Value>(request) {
                    if let Some(method @ ("build.preview" | "build.start")) = envelope["method"].as_str() {
                        return crate::build::handle(data_dir, method, &envelope);
                    }
                    if envelope["method"] == "local.settings" {
                        use getter_operations::local_settings;
                        let id = envelope.get("id").cloned().unwrap_or(Value::Null);
                        let action = envelope
                            .get("params")
                            .and_then(|p| p.get("action"))
                            .and_then(Value::as_str);
                        if action == Some("peer_network_recovered") {
                            let notified = contacts.is_some_and(Contacts::notify_network_recovered);
                            return json!({"jsonrpc":"2.0","id":id,"result":{"notified":notified}}).to_string();
                        }
                        if action == Some("peer_remote_permissions") {
                            let Some(peer_id) = envelope
                                .get("params")
                                .and_then(|p| p.get("peer_id"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                            else {
                                return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"peer_id is required"}}).to_string();
                            };
                            if !is_uuid(peer_id) {
                                return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"invalid peer_id"}}).to_string();
                            }
                            let peer_id = peer_id.to_ascii_lowercase();
                            let snapshot = match contacts {
                                Some(contacts) => match contacts.remote_permissions_for_peer(&peer_id) {
                                    Ok(snap) => snap,
                                    Err(err) => {
                                        return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":err.to_string()}}).to_string();
                                    }
                                },
                                None => None,
                            };
                            return json!({"jsonrpc":"2.0","id":id,"result":{"peer_id":peer_id,"remote_permissions":snapshot}}).to_string();
                        }
                        if action == Some("peer_discovered_addresses") {
                            let Some(peer_id) = envelope
                                .get("params")
                                .and_then(|p| p.get("peer_id"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                            else {
                                return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"peer_id is required"}}).to_string();
                            };
                            if !is_uuid(peer_id) {
                                return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"invalid peer_id"}}).to_string();
                            }
                            let peer_id = peer_id.to_ascii_lowercase();
                            let discovered = match contacts {
                                Some(contacts) => match contacts.discovered_addresses_for_peer(&peer_id) {
                                    Ok(found) => found,
                                    Err(err) => {
                                        return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":err.to_string()}}).to_string();
                                    }
                                },
                                None => None,
                            };
                            return json!({"jsonrpc":"2.0","id":id,"result":{"peer_id":peer_id,"discovered_addresses":discovered}}).to_string();
                        }
                        if action == Some("peer_inventory_capture") {
                            let Some(contacts) = contacts else {
                                return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":"peer host not running"}}).to_string();
                            };
                            return match contacts.capture_inventory() {
                                Ok(published) => json!({
                                    "jsonrpc":"2.0",
                                    "id":id,
                                    "result":{
                                        "captured":true,
                                        "root":published.root(),
                                        "apps":published.apps().len()
                                    }
                                })
                                .to_string(),
                                Err(err) => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":err.to_string()}}).to_string(),
                            };
                        }
                        let Some(contacts) = contacts else {
                            return local_settings::handle_json_rpc(data_dir, &envelope);
                        };
                        // Only the core IPC blocking worker receives this profile's contacts.
                        return local_settings::handle_json_rpc_with_pairing(data_dir, &envelope, |action| {
                            tokio::runtime::Handle::current()
                                .block_on(contacts.contact(data_dir, action))
                                .map(crate::pairing::PairingReply::into_json)
                        });
                    }
                }
                let out = crate::handle_server_control_json_rpc(data_dir, request)
                    .unwrap_or_else(|| crate::handle_json_rpc_at(data_dir, request));
                if let Some(cleared) = crate::pairing::device_inventory_set_outcome(request, &out) {
                    if let Some(contacts) = contacts {
                        contacts.record_device_inventory_set(cleared);
                    } else {
                        crate::pairing::record_device_inventory_set(data_dir, cleared);
                    }
                }
                out
            }
            None => json!({"jsonrpc":"2.0","id":null,"error":{"code":-32602,"message":"request must be a JSON-RPC string"}}).to_string(),
        };
    }
    if method == "applyGithubAutogen" {
        if let Some(Value::String(preview)) = args.remove("preview_json") {
            match serde_json::from_str::<Value>(&preview) {
                Ok(preview) => {
                    args.insert("preview".into(), preview);
                }
                Err(_) => return failure(method, BridgeError::invalid("invalid preview_json")),
            }
        } else {
            return failure(method, BridgeError::invalid("preview_json is required"));
        }
    }
    args.insert("data_dir".into(), json!(data_dir.to_string_lossy()));
    let request = Value::Object(args).to_string();
    let (command, result): (&str, BridgeResult) = match method {
        "startup" => ("startup", startup_bridge(data_dir, &request, contacts)),
        "readOperation" => ("read operation", read_bridge(&request)),
        "runtimeOperation" => ("runtime operation", runtime_bridge(&request)),
        "drainRuntimeNotifications" => ("runtime notifications drain", drain_notifications()),
        "previewGithubAutogen" => ("autogen github preview", preview_github(&request)),
        "applyGithubAutogen" => ("autogen github apply", apply_github(&request)),
        _ => {
            return json!({"ok": false, "command": method, "error": {"code": "bridge.unavailable", "message": "Getter method unavailable on Linux", "detail": null}}).to_string()
        }
    };
    match result {
        Ok(data) => success(command, data),
        Err(error) => failure(command, error),
    }
}

fn startup_bridge(data_dir: &Path, _request: &str, contacts: Option<&Contacts>) -> BridgeResult {
    let snapshot = startup::startup(data_dir, InstalledInventory::new(vec![]))
        .map_err(|e| BridgeError::coded("startup.error", "Getter startup failed", e))?;
    // Publish desktop startup snapshot through the peer-only path without touching
    // installed-inventory.json or changing ordinary startup; never clobbers a real
    // device.inventory.set or scanned platform snapshot.
    if let Some(contacts) = contacts {
        contacts.record_desktop_startup_snapshot(snapshot.clone());
    } else {
        crate::pairing::record_desktop_startup_snapshot(snapshot.clone());
    }
    let mut value =
        serde_json::to_value(snapshot).map_err(|e| BridgeError::invalid(e.to_string()))?;
    value["platform"] = json!({
        "inventory_scan": {
            "stats": {"total_seen": 0, "returned": 0, "filtered_system": 0, "filtered_self": 0},
        }
    });
    let _ = startup_operations::bootstrap_data_dir;
    Ok(value)
}

fn read_bridge(request: &str) -> BridgeResult {
    #[derive(serde::Deserialize)]
    struct Req {
        data_dir: PathBuf,
        operation: String,
        #[serde(default)]
        payload: Value,
    }
    let request: Req =
        serde_json::from_str(request).map_err(|e| BridgeError::invalid(e.to_string()))?;
    let payload = if request.payload.is_null() {
        "{}".to_owned()
    } else {
        request.payload.to_string()
    };
    let result: Result<Value, ReadModelOperationError> = match request.operation.as_str() {
        "repository_list" => read_model::repository_list_json(&request.data_dir),
        "tracked_package_list" => read_model::tracked_package_list_json(&request.data_dir),
        "package_eval" => read_model::package_eval_json(&request.data_dir, &payload),
        "repository_package_list" => repository_package_list_json(&request.data_dir),
        other => Err(ReadModelOperationError::InvalidRequest(format!(
            "unsupported read operation '{other}'"
        ))),
    };
    result.map_err(|e| BridgeError::coded(e.code(), "Getter read operation failed", e))
}

fn repository_package_list_json(data_dir: &Path) -> Result<Value, ReadModelOperationError> {
    let repos = read_model::repository_list_json(data_dir)?;
    let mut repositories = Vec::new();
    let mut packages = Vec::new();
    for repo in repos["repositories"].as_array().into_iter().flatten() {
        let Some(id) = repo["id"].as_str() else {
            continue;
        };
        let configured = repo["path"].as_str().filter(|p| !p.trim().is_empty());
        let root = match configured {
            Some(path) if Path::new(path).is_absolute() => PathBuf::from(path),
            Some(path) => data_dir.join(path),
            None => data_dir.join(REPOSITORY_ROOT_DIR).join(id),
        };
        let synced = root.is_dir();
        let mut count = 0usize;
        let mut package_root = root.clone();
        if synced {
            let mut layout = RepositoryPackageDirectoryLayout::load(&root)
                .map_err(ReadModelOperationError::Repository)?;
            let nested = root.join("packages");
            if layout.packages.is_empty() && nested.is_dir() {
                layout = RepositoryPackageDirectoryLayout::load(&nested)
                    .map_err(ReadModelOperationError::Repository)?;
                package_root = nested;
            }
            for package in &layout.packages {
                let metadata = layout.package_metadata(package).ok();
                let display_name = metadata
                    .as_ref()
                    .map(|m| m.display_name_for(&package.id))
                    .unwrap_or_else(|| package.id.to_string());
                let package_type = metadata.as_ref().map(|m| match &m.package {
                    getter_core::repository::PackageTypeMetadata::AndroidApp { .. } => {
                        "android:app"
                    }
                    getter_core::repository::PackageTypeMetadata::MagiskModule { .. } => {
                        "magisk:module"
                    }
                    getter_core::repository::PackageTypeMetadata::Generic { .. } => "generic",
                });
                packages.push(json!({
                    "repository_id": id,
                    "package_id": package.id.to_string(),
                    "display_name": display_name,
                    "type": package_type,
                }));
                count += 1;
            }
        }
        repositories.push(json!({
            "id": id,
            "priority": repo["priority"],
            "path": root.to_string_lossy(),
            "package_root": package_root.to_string_lossy(),
            "synced": synced,
            "package_count": count,
        }));
    }
    Ok(json!({ "repositories": repositories, "packages": packages }))
}

fn runtime_bridge(request: &str) -> BridgeResult {
    #[derive(serde::Deserialize)]
    struct Req {
        operation: String,
        #[serde(default)]
        payload: Value,
        #[serde(default)]
        data_dir: Option<PathBuf>,
    }
    let request: Req =
        serde_json::from_str(request).map_err(|e| BridgeError::invalid(e.to_string()))?;
    let payload = if request.payload.is_null() {
        "{}".to_owned()
    } else {
        request.payload.to_string()
    };
    let mut runtime = runtime()
        .lock()
        .map_err(|_| BridgeError::invalid("runtime poisoned"))?;
    let runtime = &mut *runtime;
    let map = |r: Result<Value, runtime_operations::RuntimeOperationError>| {
        r.map_err(|e| BridgeError::coded("runtime.error", "Getter runtime operation failed", e))
    };
    match request.operation.as_str() {
        "task_prepare_install" => {
            #[derive(serde::Deserialize)]
            struct P {
                task_id: String,
                #[serde(default)]
                confirm_unverified_non_https: bool,
            }
            let p: P =
                serde_json::from_str(&payload).map_err(|e| BridgeError::invalid(e.to_string()))?;
            let data_dir = request.data_dir.as_ref().ok_or_else(|| {
                BridgeError::invalid("data_dir is required for task install preparation")
            })?;
            let handoff = getter_operations::app::prepare_platform_install_for_task_with_options(
                runtime,
                data_dir,
                &p.task_id,
                getter_operations::app::TaskInstallPrepareOptions {
                    confirm_unverified_non_https: p.confirm_unverified_non_https,
                },
            )
            .map_err(|e| BridgeError::coded("app.error", "Install preparation failed", e))?;
            serde_json::to_value(handoff).map_err(|e| BridgeError::invalid(e.to_string()))
        }
        "task_install_result" => {
            #[derive(serde::Deserialize)]
            struct P {
                task_id: String,
                status: String,
                #[serde(default)]
                message: Option<String>,
            }
            let p: P =
                serde_json::from_str(&payload).map_err(|e| BridgeError::invalid(e.to_string()))?;
            let (result, default_reason) = match p.status.as_str() {
                "succeeded" | "success" => ("accepted", None),
                "canceled" | "cancelled" | "aborted" => ("rejected", Some("Install was cancelled")),
                "failed" | "failure" => ("rejected", Some("Install failed")),
                other => {
                    return Err(BridgeError::invalid(format!(
                        "unsupported install result status '{other}'"
                    )))
                }
            };
            let reason = p
                .message
                .as_deref()
                .filter(|m| !m.trim().is_empty())
                .or(default_reason);
            let user_payload =
                json!({"task_id": p.task_id, "result": result, "reason": reason}).to_string();
            map(runtime_operations::task_user_result_json(
                runtime,
                &user_payload,
            ))
        }
        "update_check_offline_issue_action" => {
            map(runtime_operations::issue_action_from_offline_update_check_json(runtime, &payload))
        }
        "update_check_package_issue_action" => {
            let data_dir = request.data_dir.as_ref().ok_or_else(|| {
                BridgeError::invalid("data_dir is required for package update checks")
            })?;
            let db = open_main_db(data_dir)?;
            map(
                runtime_operations::issue_action_from_registered_package_json(
                    runtime, data_dir, &db, &payload,
                ),
            )
        }
        "task_submit" => match request.data_dir.as_ref() {
            Some(data_dir) => map(runtime_operations::submit_action_and_download_json(
                runtime, data_dir, &payload,
            )),
            None => map(runtime_operations::submit_action_json(runtime, &payload)),
        },
        "task_get" => map(runtime_operations::task_get_json(runtime, &payload)),
        "task_list" => map(runtime_operations::task_list_json(runtime, &payload)),
        "task_start" => map(runtime_operations::task_start_json(runtime, &payload)),
        "task_download_progress" => map(runtime_operations::task_download_progress_json(
            runtime, &payload,
        )),
        "task_complete_download" => map(runtime_operations::task_complete_download_json(
            runtime, &payload,
        )),
        "task_pause" => map(runtime_operations::task_pause_json(runtime, &payload)),
        "task_resume" => map(runtime_operations::task_resume_json(runtime, &payload)),
        "task_user_result" => map(runtime_operations::task_user_result_json(runtime, &payload)),
        "task_cancel" => map(runtime_operations::task_cancel_json(runtime, &payload)),
        "task_retry" => match request.data_dir.as_ref() {
            Some(data_dir) => map(runtime_operations::task_retry_download_json(
                runtime, data_dir, &payload,
            )),
            None => map(runtime_operations::task_retry_json(runtime, &payload)),
        },
        "task_remove" => map(runtime_operations::task_remove_json(runtime, &payload)),
        "task_clean" => map(runtime_operations::task_clean_json(runtime, &payload)),
        other => Err(BridgeError::invalid(format!(
            "unsupported runtime operation '{other}'"
        ))),
    }
}

fn drain_notifications() -> BridgeResult {
    let mut queue = notifications()
        .lock()
        .map_err(|_| BridgeError::invalid("notification queue poisoned"))?;
    let items: Vec<Value> = queue.drain(..).collect();
    Ok(json!({ "notifications": items }))
}

fn preview_github(request: &str) -> BridgeResult {
    #[derive(serde::Deserialize)]
    struct Req {
        data_dir: PathBuf,
        owner: String,
        repo: String,
        android_package: String,
        #[serde(default)]
        display_name: Option<String>,
    }
    let request: Req =
        serde_json::from_str(request).map_err(|e| BridgeError::invalid(e.to_string()))?;
    let db = open_main_db(&request.data_dir)?;
    let cache = CacheDb::open(request.data_dir.join(CACHE_DB_FILE))
        .map_err(|e| BridgeError::storage(e.to_string()))?;
    let payload = json!({
        "owner": request.owner,
        "repo": request.repo,
        "android_package": request.android_package,
        "display_name": request.display_name,
    });
    github_autogen::preview_github_android_package_json(
        &request.data_dir,
        &db,
        &cache,
        &payload.to_string(),
    )
    .map_err(|e| BridgeError::coded("autogen.error", "GitHub autogen preview failed", e))
}

fn apply_github(request: &str) -> BridgeResult {
    #[derive(serde::Deserialize, Default)]
    struct Acceptance {
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        package_ids: Vec<getter_core::PackageId>,
    }
    #[derive(serde::Deserialize)]
    struct Req {
        data_dir: PathBuf,
        preview: Value,
        #[serde(default)]
        acceptance: Acceptance,
    }
    let request: Req =
        serde_json::from_str(request).map_err(|e| BridgeError::invalid(e.to_string()))?;
    let db = open_main_db(&request.data_dir)?;
    let preview = autogen::unwrap_preview_payload(request.preview, "github.autogen.preview")
        .map_err(|e| BridgeError::coded("autogen.error", "GitHub autogen apply failed", e))?;
    let acceptance = match request.acceptance.mode.as_deref().unwrap_or("all") {
        "all" => AutogenAcceptance::AcceptAll,
        "packages" => AutogenAcceptance::Accept(request.acceptance.package_ids),
        other => {
            return Err(BridgeError::invalid(format!(
                "unsupported autogen acceptance mode '{other}'"
            )))
        }
    };
    github_autogen::apply_github_preview_json(&request.data_dir, &db, &preview, &acceptance)
        .map_err(|e| BridgeError::coded("autogen.error", "GitHub autogen apply failed", e))
}

fn is_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => *b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::pairing::{Contact, LocalHost};
    use getter_core::autogen::InstalledInventory;
    use getter_core::autogen::InstalledInventoryItem;
    use getter_operations::device_inventory;
    use getter_operations::local_settings::{grants::PeerSession, pairing::Failure, Error};
    use std::num::NonZeroUsize;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn core_bridge_startup_is_unchanged_and_device_inventory_set_publishes_to_host() {
        let dir = tempfile::tempdir().unwrap();
        startup_operations::bootstrap_data_dir(dir.path()).unwrap();
        {
            use sha2::{Digest, Sha256};
            let peer_dir = tempfile::tempdir().unwrap();
            let id_self = getter_operations::local_settings::local_node_id(dir.path())
                .unwrap()
                .to_string();
            let id_peer = getter_operations::local_settings::local_node_id(peer_dir.path())
                .unwrap()
                .to_string();
            let k_self: [u8; 32] = Sha256::digest(
                getter_operations::local_settings::local_node_key(dir.path())
                    .unwrap()
                    .key
                    .public_key()
                    .unwrap()
                    .as_ref(),
            )
            .into();
            let k_peer: [u8; 32] = Sha256::digest(
                getter_operations::local_settings::local_node_key(peer_dir.path())
                    .unwrap()
                    .key
                    .public_key()
                    .unwrap()
                    .as_ref(),
            )
            .into();
            let sess = getter_operations::local_settings::grants::PeerSession::from_transport(
                dir.path(),
                &id_self,
                k_self,
                &id_peer,
                k_peer,
            )
            .unwrap();
            sess.commit_confirmed(vec!["inventory".into(), "cache".into()])
                .unwrap();
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let host = LocalHost::new(
            dir.path(),
            rt,
            NonZeroUsize::new(2).unwrap(),
            Duration::from_secs(2),
            |_dir, _target| async move {
                Err::<
                    Contact<
                        (tokio::io::DuplexStream, Arc<PeerSession>),
                        std::future::Ready<
                            Result<(tokio::io::DuplexStream, Arc<PeerSession>), Error>,
                        >,
                    >,
                    _,
                >(Error::from(Failure::Unreachable))
            },
            |_stream, _peer| async {},
        );

        // Register a tiny local repo + tracked package so startup() resolves android package versions.
        let repo_root = dir.path().join("test-repo");
        let pkg_dir = repo_root.join("android/com.example.persisted");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"android:app","display_name":"Persisted","android":{"package_name":"com.example.persisted"}}"#,
        )
        .unwrap();
        std::fs::write(pkg_dir.join("Manifest"), "").unwrap();
        let repository_id: getter_core::RepositoryId = "official".parse().unwrap();
        getter_operations::text_state_store::upsert_repository(
            dir.path(),
            &repository_id,
            Some(&repo_root),
            Some(getter_core::RepositoryPriority::DEFAULT),
            None,
            false,
        )
        .unwrap();
        getter_operations::text_state_store::upsert_tracked_package(
            dir.path(),
            &getter_storage::TrackedPackageUpsert {
                package_id: "android/com.example.persisted".parse().unwrap(),
                enabled: true,
                favorite: false,
                pin_version: None,
                invalid_version_regex: None,
                include_version_regex: None,
                repository_id: Some(repository_id),
                package_resolution:
                    getter_storage::StoredPackageResolution::OfficialRepositoryPackage,
            },
        )
        .unwrap();

        // 1. Pure Linux desktop: core.bridge startup passes empty inventory, does NOT create
        // installed-inventory.json, AND publishes the desktop startup snapshot through the peer-only path.
        let startup_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "core.bridge",
            "params": { "method": "startup", "args": {} }
        })
        .to_string();
        let resp_raw =
            handle_with_contacts(dir.path(), &startup_req, Some(host.contacts())).unwrap();
        let resp: Value = serde_json::from_str(&resp_raw).unwrap();
        let env: Value = serde_json::from_str(resp["result"].as_str().unwrap()).unwrap();
        assert_eq!(env["ok"], true);
        assert_eq!(env["data"]["apps"].as_array().unwrap().len(), 1);
        assert!(env["data"]["apps"][0]["installed_version"].is_null());
        assert_eq!(
            env["data"]["platform"]["inventory_scan"]["stats"]["returned"],
            0
        );
        assert!(device_inventory::load_installed_inventory(dir.path()).is_none());

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while host.inventory_runtime().latest().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        let desktop_pub = host
            .inventory_runtime()
            .latest()
            .expect("desktop core_bridge startup must publish through the peer-only path");
        assert_eq!(desktop_pub.apps().len(), 1);
        assert!(desktop_pub.apps()[0]["installed_version"].is_null());
        assert!(device_inventory::load_installed_inventory(dir.path()).is_none());

        // 2. Real device.inventory.set through core.bridge publishes version 2.0.0 and
        // invalidates the older desktop startup snapshot.
        let set_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "core.bridge",
            "params": {
                "method": "jsonRpc",
                "args": {
                    "request": json!({
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "device.inventory.set",
                        "params": {
                            "inventory": serde_json::to_value(InstalledInventory::new(vec![
                                InstalledInventoryItem::AndroidPackage {
                                    package_name: "com.example.persisted".to_owned(),
                                    label: Some("Persisted".to_owned()),
                                    version_name: Some("2.0.0".to_owned()),
                                    version_code: Some(2),
                                },
                            ])).unwrap()
                        }
                    }).to_string()
                }
            }
        })
        .to_string();
        let set_resp = handle_with_contacts(dir.path(), &set_req, Some(host.contacts())).unwrap();
        let set_val: Value = serde_json::from_str(&set_resp).unwrap();
        assert!(set_val["result"].is_string());

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(cur) = host.inventory_runtime().latest() {
                if cur
                    .apps()
                    .first()
                    .and_then(|a| a["installed_version"].as_str())
                    == Some("2.0.0")
                {
                    break;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "device.inventory.set through core_bridge should publish 2.0.0; set_resp={set_resp}; latest={:?}", host.inventory_runtime().latest().map(|p| p.apps().to_vec())
            );
            std::thread::sleep(Duration::from_millis(15));
        }

        // 3. Subsequent inventory-less core.bridge startup must NOT rewrite installed-inventory.json,
        // must still return ordinary inventory-less startup, and must NOT clobber 2.0.0!
        let original_updated_at = device_inventory::load_installed_inventory(dir.path())
            .unwrap()
            .updated_at;
        std::thread::sleep(Duration::from_millis(10));

        let resp_raw2 =
            handle_with_contacts(dir.path(), &startup_req, Some(host.contacts())).unwrap();
        let resp2: Value = serde_json::from_str(&resp_raw2).unwrap();
        let env2: Value = serde_json::from_str(resp2["result"].as_str().unwrap()).unwrap();
        assert_eq!(env2["ok"], true);
        assert!(
            env2["data"]["apps"][0]["installed_version"].is_null(),
            "core_bridge startup must still pass empty inventory to startup()"
        );
        let reloaded = device_inventory::load_installed_inventory(dir.path()).unwrap();
        assert_eq!(
            reloaded.updated_at, original_updated_at,
            "core_bridge startup must not rewrite installed-inventory.json"
        );
        std::thread::sleep(Duration::from_millis(80));
        let still_set = host.inventory_runtime().latest().unwrap();
        assert_eq!(
            still_set.apps()[0]["installed_version"].as_str(),
            Some("2.0.0"),
            "inventory-less desktop startup must not clobber real device.inventory.set"
        );
        host.stop();

        // 4. Restarting LocalHost after device.inventory.set + desktop startup still publishes 2.0.0.
        let rt2 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let host2 = LocalHost::new(
            dir.path(),
            rt2,
            NonZeroUsize::new(2).unwrap(),
            Duration::from_secs(2),
            |_dir, _target| async move {
                Err::<
                    Contact<
                        (tokio::io::DuplexStream, Arc<PeerSession>),
                        std::future::Ready<
                            Result<(tokio::io::DuplexStream, Arc<PeerSession>), Error>,
                        >,
                    >,
                    _,
                >(Error::from(Failure::Unreachable))
            },
            |_stream, _peer| async {},
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while host2.inventory_runtime().latest().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        let restarted = host2.inventory_runtime().latest().unwrap();
        assert_eq!(
            restarted.apps()[0]["installed_version"].as_str(),
            Some("2.0.0"),
            "restarted LocalHost must publish real device.inventory.set, not stale desktop snapshot"
        );
        host2.stop();
    }
}
