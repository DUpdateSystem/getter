//! Local checkbox presets, never evidence of trust or a permission grant.
use super::{atomic_write_safe, resolve_safe_path, storage, Error};
use serde_json::{json, Value};
use std::{fs, io, path::Path};

const FILE: &str = "var/lib/getter/peer/pairing-permissions.json";
const AVAILABLE: [&str; 4] = ["inventory", "cache", "forward", "control"];

pub(super) fn checked(values: Vec<String>) -> Result<Vec<String>, Error> {
    let mut selected = Vec::new();
    for value in values {
        if !AVAILABLE.contains(&value.as_str()) || selected.contains(&value) {
            return Err(Error::Invalid(format!(
                "expected distinct pairing permissions from {}",
                AVAILABLE.join(",")
            )));
        }
        selected.push(value);
    }
    Ok(selected)
}

pub(super) fn selection(dir: &Path, once: Option<Vec<String>>) -> Result<Vec<String>, Error> {
    if let Some(values) = once {
        return checked(values);
    }
    let file = resolve_safe_path(dir, FILE).map_err(|e| storage(e.message()))?;
    match fs::symlink_metadata(&file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(AVAILABLE.map(String::from).into()),
        Err(e) => Err(storage(e)),
        Ok(meta) if !meta.is_file() || meta.len() > 1024 => {
            Err(storage("invalid pairing permission settings"))
        }
        Ok(_) => {
            let values =
                serde_json::from_slice(&fs::read(file).map_err(storage)?).map_err(storage)?;
            checked(values).map_err(storage)
        }
    }
}

pub(super) fn settings(
    dir: &Path,
    values: Option<Vec<String>>,
    save: bool,
) -> Result<Value, Error> {
    let permissions = selection(dir, values)?;
    if save {
        let text = serde_json::to_string(&permissions).map_err(storage)?;
        atomic_write_safe(dir, FILE, &text).map_err(|e| storage(e.message()))?;
    }
    Ok(json!({"available": AVAILABLE, "permissions": permissions}))
}
