//! Persisted local device installed-package inventory and JSON-RPC surface.
//!
//! When a host with local device access (such as Android or desktop UpgradeAll)
//! runs `startup()` with an `InstalledInventory` or calls `device.inventory.set`,
//! getter persists a cache snapshot under `var/cache/getter/installed-inventory.json`.
//!
//! Remote clients can then query `device.installed` to obtain real installed
//! package versions. Headless or web-only getter servers that have never
//! received local device inventory return `available: false` with empty maps,
//! never fabricating installed status.

use getter_core::autogen::{
    validate_installed_inventory, InstalledInventory, InstalledInventoryItem,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const INVENTORY_REL_PATH: &str = "var/cache/getter/installed-inventory.json";
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedInstalledInventory {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub inventory: InstalledInventory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInstalledPackage {
    pub package_id: String,
    pub installed_version: String,
    pub target_kind: String,
    pub target_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInstalledResponse {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub packages: Vec<DeviceInstalledPackage>,
    pub installed_versions: BTreeMap<String, String>,
}

pub fn inventory_cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join(INVENTORY_REL_PATH)
}

fn now_unix_secs_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_owned())
}

/// Atomically persists the local device's installed inventory snapshot under
/// `{data_dir}/var/cache/getter/installed-inventory.json`.
pub fn save_installed_inventory(
    data_dir: &Path,
    inventory: &InstalledInventory,
) -> Result<(), String> {
    validate_installed_inventory(inventory).map_err(|err| err.to_string())?;
    let path = inventory_cache_path(data_dir);
    let parent = path
        .parent()
        .ok_or_else(|| "invalid inventory cache path".to_owned())?;
    getter_core::private_dirs::create_dir_all(parent).map_err(|err| err.to_string())?;

    let payload = PersistedInstalledInventory {
        version: 1,
        updated_at: Some(now_unix_secs_string()),
        inventory: inventory.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&payload).map_err(|err| err.to_string())?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".installed-inventory.{}.{}.tmp",
        std::process::id(),
        seq
    ));
    fs::write(&tmp, &bytes).map_err(|err| err.to_string())?;
    if let Err(err) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

/// Removes any cached installed inventory snapshot.
pub fn clear_installed_inventory(data_dir: &Path) -> Result<(), String> {
    let path = inventory_cache_path(data_dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

/// Loads the persisted installed inventory snapshot, or `None` if this getter
/// instance has no local device inventory.
pub fn load_installed_inventory(data_dir: &Path) -> Option<PersistedInstalledInventory> {
    let path = inventory_cache_path(data_dir);
    let raw = fs::read_to_string(&path).ok()?;
    let persisted: PersistedInstalledInventory = serde_json::from_str(&raw).ok()?;
    validate_installed_inventory(&persisted.inventory).ok()?;
    Some(persisted)
}

/// Builds the `device.installed` response for `data_dir`.
pub fn device_installed(data_dir: &Path) -> DeviceInstalledResponse {
    let Some(persisted) = load_installed_inventory(data_dir) else {
        return DeviceInstalledResponse {
            available: false,
            updated_at: None,
            packages: Vec::new(),
            installed_versions: BTreeMap::new(),
        };
    };

    let mut packages = Vec::new();
    let mut installed_versions = BTreeMap::new();

    for item in &persisted.inventory.items {
        match item {
            InstalledInventoryItem::AndroidPackage {
                package_name,
                version_name,
                ..
            } => {
                let Some(ver) = version_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                else {
                    continue;
                };
                let package_id = format!("android/{package_name}");
                installed_versions.insert(package_id.clone(), ver.to_owned());
                installed_versions
                    .entry(package_name.clone())
                    .or_insert_with(|| ver.to_owned());
                packages.push(DeviceInstalledPackage {
                    package_id,
                    installed_version: ver.to_owned(),
                    target_kind: "android_package".to_owned(),
                    target_id: package_name.clone(),
                });
            }
            InstalledInventoryItem::MagiskModule {
                module_id,
                version_name,
                ..
            } => {
                let Some(ver) = version_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                else {
                    continue;
                };
                let package_id = format!("magisk/{module_id}");
                installed_versions.insert(package_id.clone(), ver.to_owned());
                installed_versions
                    .entry(module_id.clone())
                    .or_insert_with(|| ver.to_owned());
                packages.push(DeviceInstalledPackage {
                    package_id,
                    installed_version: ver.to_owned(),
                    target_kind: "magisk_module".to_owned(),
                    target_id: module_id.clone(),
                });
            }
        }
    }

    packages.sort_by(|a, b| a.package_id.cmp(&b.package_id));

    DeviceInstalledResponse {
        available: true,
        updated_at: persisted.updated_at,
        packages,
        installed_versions,
    }
}

fn rpc_result(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
    .to_string()
}

/// Handles `device.installed` and `device.inventory.set` JSON-RPC 2.0 requests.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(v) => v,
        Err(err) => return rpc_error(Value::Null, -32700, &format!("invalid JSON: {err}")),
    };
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = value.get("method").and_then(Value::as_str) else {
        return rpc_error(id, -32600, "missing method");
    };
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "device.installed" => {
            let response = device_installed(data_dir);
            match serde_json::to_value(response) {
                Ok(v) => rpc_result(id, v),
                Err(err) => rpc_error(id, -32603, &err.to_string()),
            }
        }
        "device.inventory.set" => {
            let Some(obj) = params.as_object() else {
                return rpc_error(id, -32602, "invalid params: expected object");
            };
            if obj.get("clear").and_then(Value::as_bool) == Some(true) {
                return match clear_installed_inventory(data_dir) {
                    Ok(()) => rpc_result(id, json!({ "available": false, "item_count": 0 })),
                    Err(err) => rpc_error(id, -32000, &err),
                };
            }
            let raw_inv = obj
                .get("inventory")
                .cloned()
                .unwrap_or_else(|| params.clone());
            let inventory: InstalledInventory = match serde_json::from_value(raw_inv.clone()) {
                Ok(inv) => inv,
                Err(_) => match raw_inv
                    .get("items")
                    .cloned()
                    .ok_or_else(|| "missing 'items' array".to_owned())
                    .and_then(|items| {
                        serde_json::from_value::<Vec<InstalledInventoryItem>>(items)
                            .map(InstalledInventory::new)
                            .map_err(|err| err.to_string())
                    }) {
                    Ok(inv) => inv,
                    Err(err) => {
                        return rpc_error(
                            id,
                            -32602,
                            &format!("invalid installed inventory params: {err}"),
                        )
                    }
                },
            };
            let count = inventory.items.len();
            match save_installed_inventory(data_dir, &inventory) {
                Ok(()) => rpc_result(id, json!({ "available": true, "item_count": count })),
                Err(err) => rpc_error(id, -32602, &err),
            }
        }
        _ => rpc_error(id, -32601, "method not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_installed_reports_unavailable_without_local_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let resp = device_installed(dir.path());
        assert!(!resp.available);
        assert!(resp.packages.is_empty());
        assert!(resp.installed_versions.is_empty());
    }

    #[test]
    fn device_installed_roundtrips_real_versions_and_clears() {
        let dir = tempfile::tempdir().unwrap();
        let set_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "device.inventory.set",
            "params": {
                "inventory": {
                    "items": [
                        {
                            "kind": "android_package",
                            "package_name": "com.example.app",
                            "version_name": "2.1.0",
                            "version_code": 21
                        },
                        {
                            "kind": "magisk_module",
                            "module_id": "zygisk_mod",
                            "version_name": "1.0.4",
                            "version_code": 104
                        }
                    ]
                }
            }
        });
        let set_resp: Value =
            serde_json::from_str(&handle_json_rpc_at(dir.path(), &set_req.to_string())).unwrap();
        assert_eq!(set_resp["result"]["available"], true);
        assert_eq!(set_resp["result"]["item_count"], 2);

        let get_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "device.installed",
            "params": {}
        });
        let get_resp: Value =
            serde_json::from_str(&handle_json_rpc_at(dir.path(), &get_req.to_string())).unwrap();
        assert_eq!(get_resp["result"]["available"], true);
        assert_eq!(
            get_resp["result"]["installed_versions"]["android/com.example.app"],
            "2.1.0"
        );
        assert_eq!(
            get_resp["result"]["installed_versions"]["magisk/zygisk_mod"],
            "1.0.4"
        );

        let clear_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "device.inventory.set",
            "params": { "clear": true }
        });
        let clear_resp: Value =
            serde_json::from_str(&handle_json_rpc_at(dir.path(), &clear_req.to_string())).unwrap();
        assert_eq!(clear_resp["result"]["available"], false);
        assert!(!device_installed(dir.path()).available);
    }
}
