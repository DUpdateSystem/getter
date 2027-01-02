//! Local backups keep the node ID outside the portable configuration file list.
use super::{local_node_id, parse_id, read_or_replace, storage, Error, MAX_BACKUP_BYTES, NODE_ID};
use crate::backup::{
    export_backup, restore_backup, validate_backup_path, BackupBundle, BackupError, BackupFile,
    BackupRestoreRequest, BackupRestoreResponse, BACKUP_FORMAT, BACKUP_VERSION,
};
use crate::config_ui_rpc::{file_read, file_write, validate_relative_path, ConfigUiRpcError};
use getter_storage::text_state::format_utc_rfc3339;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    time::SystemTime,
};

#[derive(Deserialize)]
struct LocalBundle {
    #[serde(flatten)]
    bundle: BackupBundle,
    node_id_file: Option<BackupFile>,
}

fn backup_error(error: BackupError) -> Error {
    match error {
        BackupError::Io { .. } => storage(error),
        _ => Error::Invalid(error.to_string()),
    }
}

pub(super) fn export(data_dir: &Path) -> Result<Value, Error> {
    let response = export_backup(data_dir).map_err(backup_error)?;
    let mut bundle = json!(response.bundle);
    bundle["created_at"] = json!(format_utc_rfc3339(SystemTime::now()));
    bundle["node_id_file"] =
        json!({"path": NODE_ID, "content": format!("{}\n", local_node_id(data_dir)?)});
    bundle["warnings"] = json!(response.warnings);
    check_size(serde_json::to_vec_pretty(&bundle).map_err(storage)?.len())?;
    Ok(bundle)
}

fn check_size(bytes: usize) -> Result<(), Error> {
    if bytes > MAX_BACKUP_BYTES {
        return Err(Error::Invalid("The backup file is too large.".into()));
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct RestoreOptions {
    pub restore_permissions: bool,
    pub replace: bool,
}

fn parse(text: &str, legacy: bool) -> Result<LocalBundle, Error> {
    check_size(text.len())?;
    let invalid = || Error::Invalid("The file is not a valid UpgradeAll backup.".into());
    let mut doc: Value = serde_json::from_str(text).map_err(|_| invalid())?;
    if doc["ok"] == true {
        if doc["command"] == "config backup" {
            doc = doc["data"].take();
        } else if doc["command"] == "backup export" {
            doc = doc.pointer_mut("/data/bundle").ok_or_else(invalid)?.take();
        }
    }
    let local: LocalBundle = serde_json::from_value(doc).map_err(|_| invalid())?;
    let bundle = &local.bundle;
    if bundle.format != BACKUP_FORMAT
        || !(1..=BACKUP_VERSION).contains(&bundle.version)
        || (bundle.files.is_empty() && local.node_id_file.is_none())
        || local
            .node_id_file
            .as_ref()
            .is_some_and(|f| f.path != NODE_ID)
    {
        return Err(invalid());
    }
    let mut seen = HashSet::new();
    for file in &bundle.files {
        if legacy && bundle.version == 1 {
            validate_relative_path(&file.path, false).map_err(|e| Error::Invalid(e.message()))?;
        } else {
            validate_backup_path(&file.path).map_err(backup_error)?;
        }
        if !seen.insert(&file.path) {
            return Err(Error::Invalid(format!(
                "The backup lists {} twice.",
                file.path
            )));
        }
    }
    Ok(local)
}

fn restore_file(data_dir: &Path, file: &BackupFile) -> Result<(), ConfigUiRpcError> {
    let current = file_read(data_dir, &file.path)?;
    if !current.exists || current.bytes != file.content {
        file_write(data_dir, &file.path, &file.content, &current.base_hash)?;
    }
    Ok(())
}

pub(super) fn restore(
    data_dir: &Path,
    content: &str,
    confirm: bool,
    restore_id: bool,
    options: Option<RestoreOptions>,
) -> Result<Value, Error> {
    // Only the original config restore API has a per-file v1 contract.
    let legacy = options.is_none();
    let LocalBundle {
        bundle,
        node_id_file,
    } = parse(content, legacy)?;
    let id = node_id_file
        .map(|file| parse_id(&file.content))
        .transpose()?;
    if restore_id && (!confirm || id.is_none()) {
        return Err(Error::Invalid(
            "Restoring a node ID requires a backup ID and confirmation.".into(),
        ));
    }
    if !confirm {
        let mut preview = json!({
            "preview": true, "file_count": bundle.files.len() + usize::from(id.is_some()),
            "created_at": bundle.created_at, "node_id": id.map(|id| id.to_string()),
        });
        if id.is_some() {
            preview["notice"] = json!("Restore this ID only when replacing or restoring the old device. Using the same ID on two devices can cause unpredictable behavior.");
        }
        return Ok(preview);
    }
    let mut failed = BTreeMap::new();
    let mut report = if (legacy && bundle.version == 1) || bundle.files.is_empty() {
        // Legacy restores are per-file. An ID-only backup must never trigger replace.
        let mut report = BackupRestoreResponse {
            restored: Vec::new(),
            skipped: Vec::new(),
            removed: Vec::new(),
            warnings: Vec::new(),
            permissions_restored: false,
        };
        for file in bundle.files {
            if file.path == "etc/permissions" {
                report.skipped.push(file.path);
                continue;
            }
            match restore_file(data_dir, &file) {
                Ok(()) => report.restored.push(file.path),
                Err(e) => {
                    failed.insert(file.path, e.message());
                }
            }
        }
        report
    } else {
        let options = options.unwrap_or_default();
        restore_backup(
            data_dir,
            &BackupRestoreRequest {
                bundle,
                restore_permissions: options.restore_permissions,
                replace: options.replace,
            },
        )
        .map_err(backup_error)?
    };
    if let Some(id) = id.filter(|_| restore_id) {
        match read_or_replace(data_dir, Some(id)) {
            Ok(_) => report.restored.push(NODE_ID.into()),
            Err(e) => {
                failed.insert(NODE_ID.into(), e.to_string());
            }
        }
    }
    let mut result = json!(report);
    result["failed"] = json!(failed);
    Ok(result)
}
