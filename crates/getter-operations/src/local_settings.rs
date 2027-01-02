//! Local settings shared by the CLI and in-process embedders, never the TCP dispatcher.
pub mod addresses;
mod backup;
pub mod grants;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod node_key;
pub mod pairing;
mod seeds;

#[cfg(target_os = "linux")]
pub use node_key::local_node_key;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use node_key::{protected_node_key, KeyProtector};
pub use seeds::LegacyPeer;

use crate::config_ui_rpc::{atomic_write_safe, resolve_safe_path};
use getter_storage::text_state::ConfigLock;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{fs, io, path::Path};
use uuid::{Builder, Uuid, Variant, Version};

pub use crate::backup::MAX_BACKUP_BYTES;
const NODE_ID: &str = "var/lib/getter/peer/node-id";
const RECONCILE_SECONDS: &str = "var/lib/getter/peer/reconcile-seconds.json";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    PeerList {
        legacy: Option<Vec<LegacyPeer>>,
    },
    PeerPermissions {
        peer_id: String,
    },
    SetPeerPermissions {
        peer_id: String,
        base_hash: String,
        permissions: Vec<String>,
    },
    PeerInventory {
        peer_id: String,
    },
    PeerSubscription {
        peer_id: String,
    },
    SetPeerSubscription {
        peer_id: String,
        base_hash: String,
        inventory: bool,
    },
    PeerReconcile {},
    SetPeerReconcile {
        seconds: u32,
    },
    PairingPermissions {
        permissions: Option<Vec<String>>,
    },
    SetPairingPermissions {
        permissions: Vec<String>,
    },
    PeerSave {
        key: Option<String>,
        name: Option<String>,
        address: String,
        permissions: Option<Vec<String>>,
        #[serde(default)]
        force: bool,
    },
    PeerDecide(pairing::Decision),
    PeerUnpair {
        peer_id: String,
        base_hash: Option<String>,
        #[serde(default)]
        confirm: bool,
        #[serde(default)]
        keep_addresses: bool,
    },
    PeerRemove {
        key: String,
    },
    NodeId,
    RandomNodeId,
    SetNodeId {
        node_id: String,
        confirm: bool,
    },
    Backup,
    Restore {
        content: String,
        confirm: bool,
        restore_id: bool,
    },
    RestoreBackup {
        content: String,
        confirm: bool,
        restore_id: bool,
        #[serde(default)]
        restore_permissions: bool,
        #[serde(default)]
        replace: bool,
    },
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Storage(String),
    #[error(transparent)]
    Pairing(#[from] pairing::Failure),
}

fn storage(error: impl std::fmt::Display) -> Error {
    Error::Storage(error.to_string())
}

fn parse_id(text: &str) -> Result<Uuid, Error> {
    Uuid::try_parse(text.trim())
        .ok()
        .filter(|id| {
            id.get_variant() == Variant::RFC4122 && id.get_version() == Some(Version::Random)
        })
        .ok_or_else(|| Error::Invalid("expected a UUIDv4 node ID".into()))
}

fn random_id() -> Result<Uuid, Error> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(storage)?;
    Ok(Builder::from_random_bytes(bytes).into_uuid())
}

/// A stable identifier, not a credential. Only explicit replacement may repair a damaged file.
pub fn local_node_id(data_dir: &Path) -> Result<Uuid, Error> {
    read_or_replace(data_dir, None)
}

fn identity_lock_path(data_dir: &Path) -> Result<std::path::PathBuf, Error> {
    resolve_safe_path(data_dir, "var/lib/getter/peer/.identity.lock")
        .map_err(|e| storage(e.message()))
}

fn identity_lock(data_dir: &Path) -> Result<ConfigLock, Error> {
    ConfigLock::acquire(identity_lock_path(data_dir)?).map_err(storage)
}

fn read_id(data_dir: &Path, meta: &fs::Metadata) -> Result<Uuid, Error> {
    if !meta.is_file() || meta.len() > 64 {
        return Err(storage("invalid local Getter node UUID"));
    }
    parse_id(&fs::read_to_string(data_dir.join(NODE_ID)).map_err(storage)?).map_err(storage)
}

fn node_id_locked(data_dir: &Path) -> Result<Uuid, Error> {
    let meta = fs::symlink_metadata(data_dir.join(NODE_ID)).map_err(storage)?;
    read_id(data_dir, &meta)
}

fn read_or_replace(data_dir: &Path, replacement: Option<Uuid>) -> Result<Uuid, Error> {
    let _lock = identity_lock(data_dir)?;
    let current = match fs::symlink_metadata(data_dir.join(NODE_ID)) {
        Ok(meta) if replacement.is_some() && meta.is_file() => {
            // An explicit repair may replace an unreadable file, but never inherit its grants.
            read_id(data_dir, &meta).ok()
        }
        Ok(meta) => return read_id(data_dir, &meta),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(storage(e)),
    };
    let id = match replacement {
        Some(id) => {
            if current != Some(id) {
                grants::before_id_change(data_dir, current, &id.to_string())?;
            }
            id
        }
        None if grants::Book::owner_key(data_dir)?.is_some() => {
            return Err(storage("missing node ID for existing peer grants"));
        }
        None => random_id()?,
    };
    atomic_write_safe(data_dir, NODE_ID, &format!("{id}\n")).map_err(|e| storage(e.message()))?;
    Ok(id)
}

fn reconcile_seconds(dir: &Path) -> Result<u32, Error> {
    let path = resolve_safe_path(dir, RECONCILE_SECONDS).map_err(|e| storage(e.message()))?;
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(storage(e)),
        Ok(meta) if !meta.is_file() || meta.len() > 1024 => {
            Err(storage("invalid peer reconciliation interval"))
        }
        Ok(_) => serde_json::from_slice(&fs::read(path).map_err(storage)?).map_err(storage),
    }
}

pub fn execute(data_dir: &Path, request: Request) -> Result<Value, Error> {
    execute_with_pairing(data_dir, request, |action| action.unavailable(data_dir))
}

/// Only the local host can supply a transport. No request parameter selects one.
pub fn execute_with_pairing(
    data_dir: &Path,
    request: Request,
    contact: impl FnOnce(pairing::Action) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let (id, preview) = match request {
        Request::PeerList { legacy } => return seeds::list(data_dir, legacy),
        Request::PeerPermissions { peer_id } => {
            return grants::permissions(data_dir, &peer_id, None)
        }
        Request::SetPeerPermissions {
            peer_id,
            base_hash,
            permissions,
        } => {
            return grants::permissions(data_dir, &peer_id, Some((base_hash, permissions)));
        }
        Request::PeerInventory { peer_id } => return grants::cached_inventory(data_dir, &peer_id),
        Request::PeerSubscription { peer_id } => {
            return grants::subscription(data_dir, &peer_id, None)
        }
        Request::SetPeerSubscription {
            peer_id,
            base_hash,
            inventory,
        } => return grants::subscription(data_dir, &peer_id, Some((base_hash, inventory))),
        Request::PeerReconcile {} => return Ok(json!({"seconds": reconcile_seconds(data_dir)?})),
        Request::SetPeerReconcile { seconds } => {
            atomic_write_safe(data_dir, RECONCILE_SECONDS, &seconds.to_string())
                .map_err(|e| storage(e.message()))?;
            return Ok(json!({"seconds": seconds}));
        }
        Request::PairingPermissions { permissions } => {
            return pairing::settings(data_dir, permissions, false);
        }
        Request::SetPairingPermissions { permissions } => {
            return pairing::settings(data_dir, Some(permissions), true);
        }
        Request::PeerSave {
            key,
            name,
            address,
            permissions,
            force,
        } => {
            let target = pairing::Target::new(name, &address, permissions)?;
            if !force {
                if key.is_some() {
                    return Err(Error::Invalid("editing an address requires force".into()));
                }
                return contact(pairing::Action::Connect(target));
            }
            return seeds::save(data_dir, key, target);
        }
        Request::PeerDecide(decision) => return contact(pairing::Action::Decide(decision)),
        Request::PeerUnpair {
            peer_id,
            base_hash,
            confirm,
            keep_addresses,
        } => {
            return grants::unpair(data_dir, &peer_id, base_hash, confirm, keep_addresses);
        }
        Request::PeerRemove { key } => return seeds::remove(data_dir, &key),
        Request::Backup => return backup::export(data_dir),
        Request::Restore {
            content,
            confirm,
            restore_id,
        } => return backup::restore(data_dir, &content, confirm, restore_id, None),
        Request::RestoreBackup {
            content,
            confirm,
            restore_id,
            restore_permissions,
            replace,
        } => {
            return backup::restore(
                data_dir,
                &content,
                confirm,
                restore_id,
                Some(backup::RestoreOptions {
                    restore_permissions,
                    replace,
                }),
            );
        }
        Request::NodeId => (local_node_id(data_dir)?, false),
        Request::RandomNodeId => (random_id()?, true),
        Request::SetNodeId { node_id, confirm } => {
            if !confirm {
                return Err(Error::Invalid(
                    "confirm the new node ID before saving".into(),
                ));
            }
            (read_or_replace(data_dir, Some(parse_id(&node_id)?))?, false)
        }
    };
    Ok(json!({ "node_id": id.to_string(), "preview": preview }))
}

/// The host must select this entry point locally. A request cannot opt into it over TCP.
pub fn handle_json_rpc(data_dir: &Path, request: &Value) -> String {
    handle_json_rpc_with_pairing(data_dir, request, |action| action.unavailable(data_dir))
}

pub fn handle_json_rpc_with_pairing(
    data_dir: &Path,
    request: &Value,
    contact: impl FnOnce(pairing::Action) -> Result<Value, Error>,
) -> String {
    let id = &request["id"];
    let error = |code: i32, message: &str| {
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
    };
    if request["jsonrpc"] != "2.0" || !(id.is_number() || id.is_string()) {
        return error(-32600, "invalid local settings request");
    }
    if request["method"] != "local.settings" {
        return error(-32601, "method not found");
    }
    let Ok(params) = Request::deserialize(&request["params"]) else {
        return error(-32602, "invalid local settings parameters");
    };
    match execute_with_pairing(data_dir, params, contact) {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
        Err(Error::Invalid(message)) => error(-32602, &message),
        Err(Error::Storage(message)) => error(-32603, &message),
        Err(Error::Pairing(e)) => {
            let (kind, code) = e.codes();
            json!({"jsonrpc":"2.0", "id":id, "error":{
                "code":code, "message":e.to_string(), "data":{"code":kind}
            }})
            .to_string()
        }
    }
}
