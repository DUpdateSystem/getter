//! Portable v1 bundles. The ID is a separate file, never a generic file.write target.
use super::{local_node_id, parse_id, read_or_replace, storage, Error, NODE_ID};
use crate::config_ui_rpc::{
    config_classify, file_read, file_write, validate_relative_path, ConfigUiRpcError,
    CODE_SYMLINK_REJECTED,
};
use getter_storage::text_state::format_utc_rfc3339;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    time::SystemTime,
};

const FORMAT: &str = "upgradeall-getter-backup";

#[derive(Serialize, Deserialize)]
struct File {
    path: String,
    content: String,
}

#[derive(Deserialize)]
struct Bundle {
    format: String,
    version: u32,
    created_at: Option<String>,
    files: Vec<File>,
    node_id_file: Option<File>,
}

pub(super) fn export(data_dir: &Path) -> Result<Value, Error> {
    let classified = config_classify(data_dir, None).map_err(|e| storage(e.message()))?;
    let mut files = Vec::new();
    for entry in classified.files {
        if !entry.exists
            || entry.is_directory
            || entry.readonly
            || validate_relative_path(&entry.path, false).is_err()
            || entry
                .reasons
                .iter()
                .any(|r| r.message_i18n == CODE_SYMLINK_REJECTED)
        {
            continue;
        }
        let read = file_read(data_dir, &entry.path).map_err(|e| storage(e.message()))?;
        if read.exists {
            files.push(File {
                path: entry.path,
                content: read.bytes,
            });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let bundle = json!({
        "format": FORMAT, "version": 1, "secrets_excluded": true,
        "created_at": format_utc_rfc3339(SystemTime::now()), "files": files,
        "node_id_file": {"path": NODE_ID, "content": format!("{}\n", local_node_id(data_dir)?)},
    });
    check_size(&bundle.to_string())?;
    Ok(bundle)
}

fn check_size(text: &str) -> Result<(), Error> {
    if text.len() > super::MAX_BACKUP_BYTES {
        return Err(Error::Invalid("The backup file is too large.".into()));
    }
    Ok(())
}

fn parse(text: &str) -> Result<Bundle, Error> {
    check_size(text)?;
    let invalid = || Error::Invalid("The file is not a valid UpgradeAll backup.".into());
    let mut doc: Value = serde_json::from_str(text).map_err(|_| invalid())?;
    // Accept both a portable file and redirected `getter config backup` stdout.
    if doc["ok"] == true && doc["command"] == "config backup" {
        doc = doc["data"].take();
    }
    let bundle: Bundle = serde_json::from_value(doc).map_err(|_| invalid())?;
    if bundle.format != FORMAT
        || bundle.version != 1
        || (bundle.files.is_empty() && bundle.node_id_file.is_none())
    {
        return Err(invalid());
    }
    let mut seen = HashSet::new();
    for file in &bundle.files {
        validate_relative_path(&file.path, false).map_err(|e| Error::Invalid(e.message()))?;
        if !seen.insert(&file.path) {
            return Err(Error::Invalid(format!(
                "The backup lists {} twice.",
                file.path
            )));
        }
    }
    if let Some(file) = &bundle.node_id_file {
        if file.path != NODE_ID {
            return Err(invalid());
        }
    }
    Ok(bundle)
}

fn restore_file(data_dir: &Path, file: &File) -> Result<(), ConfigUiRpcError> {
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
) -> Result<Value, Error> {
    let bundle = parse(content)?;
    let id = bundle
        .node_id_file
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
    let mut restored = Vec::new();
    let mut failed = BTreeMap::new();
    for file in bundle.files {
        match restore_file(data_dir, &file) {
            Ok(()) => restored.push(file.path),
            Err(e) => {
                failed.insert(file.path, e.message());
            }
        }
    }
    if let Some(id) = id.filter(|_| restore_id) {
        match read_or_replace(data_dir, Some(id)) {
            Ok(_) => restored.push(NODE_ID.into()),
            Err(e) => {
                failed.insert(NODE_ID.into(), e.to_string());
            }
        }
    }
    Ok(json!({"restored":restored, "failed":failed}))
}
