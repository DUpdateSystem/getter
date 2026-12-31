//! JSON-RPC dispatcher for `provider.setup.*`.

use serde_json::{json, Value};
use std::path::Path;

/// Returned when `getter-operations` is built without the `lua` feature.
pub const SETUP_FEATURE_UNAVAILABLE_CODE: i64 = -32010;
/// Returned when the requested setup provider does not exist.
pub const SETUP_UNKNOWN_PROVIDER_CODE: i64 = -32011;
/// Returned when the requested setup session does not exist or has expired.
pub const SETUP_UNKNOWN_SESSION_CODE: i64 = -32012;
/// Returned when a Lua setup script fails validation, sandbox, or runtime checks.
pub const SETUP_SCRIPT_ERROR_CODE: i64 = -32013;

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": { "code": code, "message": message },
    })
    .to_string()
}

#[cfg(feature = "lua")]
mod lua_impl {
    use super::*;
    use crate::provider_setup_host::{ProviderSetupError, ProviderSetupHost};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock, RwLock};

    static HOSTS_BY_DATA_DIR: OnceLock<RwLock<BTreeMap<PathBuf, Arc<ProviderSetupHost>>>> =
        OnceLock::new();

    pub(super) fn host_for_data_dir(data_dir: &Path) -> Arc<ProviderSetupHost> {
        let key = data_dir
            .canonicalize()
            .unwrap_or_else(|_| data_dir.to_path_buf());
        let map = HOSTS_BY_DATA_DIR.get_or_init(|| RwLock::new(BTreeMap::new()));
        if let Ok(read) = map.read() {
            if let Some(host) = read.get(&key) {
                return Arc::clone(host);
            }
        }
        let created = Arc::new(ProviderSetupHost::new(Some(data_dir.to_path_buf())));
        if let Ok(mut write) = map.write() {
            return Arc::clone(write.entry(key).or_insert(created));
        }
        created
    }

    fn map_err(id: Option<Value>, err: ProviderSetupError) -> String {
        if matches!(
            err,
            ProviderSetupError::Validation(_)
                | ProviderSetupError::Lua { .. }
                | ProviderSetupError::Host(_)
        ) {
            crate::runtime_logs::record_runtime_log(
                "error",
                "getter::provider::setup",
                &format!("[setup_failed] {err}"),
                None,
            );
        }
        let code = match err {
            ProviderSetupError::UnknownProvider(_) => SETUP_UNKNOWN_PROVIDER_CODE,
            ProviderSetupError::UnknownSession(_) => SETUP_UNKNOWN_SESSION_CODE,
            ProviderSetupError::InvalidInput(_) => -32602,
            ProviderSetupError::Validation(_)
            | ProviderSetupError::Lua { .. }
            | ProviderSetupError::Host(_) => SETUP_SCRIPT_ERROR_CODE,
        };
        rpc_error(id, code, &err.to_string())
    }

    fn require_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
        params
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("missing or invalid string param '{key}'"))
    }

    pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
        let host = host_for_data_dir(data_dir);
        handle_json_rpc_with_host(&host, request)
    }

    pub fn handle_json_rpc_with_host(host: &ProviderSetupHost, request: &str) -> String {
        // Embedders such as UpgradeAll dispatch `provider.setup.*` here with
        // their own host, bypassing `handle_json_rpc_at`. Record the host's
        // data dir so its TLS and proxy settings apply without relying on an
        // earlier request.
        if let Some(data_dir) = host.data_dir() {
            crate::tls_policy::set_config_data_dir(data_dir);
        }
        let Ok(req) = serde_json::from_str::<Value>(request) else {
            return rpc_error(None, -32700, "invalid JSON-RPC request");
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "provider.setup.list" => match host.list() {
                Ok(providers) => rpc_result(id, json!({ "providers": providers })),
                Err(err) => map_err(id, err),
            },
            "provider.setup.describe" => {
                let provider_id = match require_str(&params, "provider_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                match host.describe(provider_id) {
                    Ok(desc) => rpc_result(id, serde_json::to_value(desc).unwrap_or(Value::Null)),
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.status" => {
                let provider_id = match require_str(&params, "provider_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                match host.status(provider_id) {
                    Ok(status) => {
                        rpc_result(id, serde_json::to_value(status).unwrap_or(Value::Null))
                    }
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.start" => {
                let provider_id = match require_str(&params, "provider_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                let mode = params.get("mode").and_then(Value::as_str);
                match host.start(provider_id, mode) {
                    Ok(outcome) => {
                        rpc_result(id, serde_json::to_value(outcome).unwrap_or(Value::Null))
                    }
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.submit" => {
                let session_id = match require_str(&params, "session_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                let input = params.get("input").cloned().unwrap_or_else(|| json!({}));
                match host.submit(session_id, &input) {
                    Ok(outcome) => {
                        rpc_result(id, serde_json::to_value(outcome).unwrap_or(Value::Null))
                    }
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.cancel" => {
                let session_id = match require_str(&params, "session_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                match host.cancel(session_id) {
                    Ok(cancelled) => rpc_result(id, json!({ "cancelled": cancelled })),
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.put_secret" => {
                let provider_id = match require_str(&params, "provider_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                let secret_ref = match require_str(&params, "secret_ref") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                let value = match require_str(&params, "value") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                match host.put_secret(provider_id, secret_ref, value) {
                    Ok(()) => rpc_result(
                        id,
                        json!({
                            "stored": true,
                            "provider_id": provider_id,
                            "secret_ref": secret_ref,
                        }),
                    ),
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.has_secret" => {
                let provider_id = match require_str(&params, "provider_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                let secret_ref = match require_str(&params, "secret_ref") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                match host.has_secret(provider_id, secret_ref) {
                    Ok(present) => rpc_result(
                        id,
                        json!({
                            "present": present,
                            "provider_id": provider_id,
                            "secret_ref": secret_ref,
                        }),
                    ),
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.delete_secret" => {
                let provider_id = match require_str(&params, "provider_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                let secret_ref = match require_str(&params, "secret_ref") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                match host.delete_secret(provider_id, secret_ref) {
                    Ok(deleted) => rpc_result(
                        id,
                        json!({
                            "deleted": deleted,
                            "provider_id": provider_id,
                            "secret_ref": secret_ref,
                        }),
                    ),
                    Err(err) => map_err(id, err),
                }
            }
            "provider.setup.reset" => {
                let provider_id = match require_str(&params, "provider_id") {
                    Ok(v) => v,
                    Err(msg) => return rpc_error(id, -32602, &msg),
                };
                match host.reset(provider_id) {
                    Ok(outcome) => {
                        rpc_result(id, serde_json::to_value(outcome).unwrap_or(Value::Null))
                    }
                    Err(err) => map_err(id, err),
                }
            }
            _ => rpc_error(id, -32601, &format!("method not found: {method}")),
        }
    }
}

/// Dispatches `provider.setup.*` JSON-RPC requests using the per-`data_dir` setup host.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    #[cfg(feature = "lua")]
    {
        lua_impl::handle_json_rpc_at(data_dir, request)
    }
    #[cfg(not(feature = "lua"))]
    {
        let _ = data_dir;
        let id = serde_json::from_str::<Value>(request)
            .ok()
            .and_then(|v| v.get("id").cloned());
        rpc_error(
            id,
            SETUP_FEATURE_UNAVAILABLE_CODE,
            "provider.setup.* requires getter-operations compiled with the 'lua' feature",
        )
    }
}

/// Dispatches `provider.setup.*` JSON-RPC requests against a caller-supplied host.
#[cfg(feature = "lua")]
pub fn handle_json_rpc_with_host(
    host: &crate::provider_setup_host::ProviderSetupHost,
    request: &str,
) -> String {
    lua_impl::handle_json_rpc_with_host(host, request)
}

/// Ensures a default `SecretStore` is registered for `data_dir` if an embedder
/// has not already registered one (e.g. Android Keystore-backed store).
pub(crate) fn ensure_secret_store_registered(data_dir: &Path) {
    if crate::provider_secrets::secret_store_for_data_dir(Some(data_dir)).is_some() {
        return;
    }
    #[cfg(feature = "lua")]
    {
        let _ = lua_impl::host_for_data_dir(data_dir);
    }
    #[cfg(not(feature = "lua"))]
    {
        let _ = data_dir;
    }
}
