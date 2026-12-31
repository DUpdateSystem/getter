//! Direct JSON state parser for `snapd`.
//!
//! Reads `/var/lib/snapd/state.json` directly without spawning `snap list`.

use super::{InstallScope, SystemPackageManager, SystemPackageRecord};
use serde_json::Value;
use std::fs;
use std::path::Path;

pub const DEFAULT_SNAPD_STATE_PATH: &str = "/var/lib/snapd/state.json";

/// Parses `/var/lib/snapd/state.json` JSON content.
pub fn parse_snapd_state_json(json_str: &str) -> Result<Vec<SystemPackageRecord>, String> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|err| format!("failed to parse snapd state.json: {err}"))?;
    let Some(snaps) = root
        .get("data")
        .and_then(|d| d.get("snaps"))
        .and_then(Value::as_object)
    else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for (name, entry) in snaps {
        let active = entry.get("active").and_then(Value::as_bool).unwrap_or(true);
        if !active {
            continue;
        }
        let current_rev = entry.get("current").and_then(Value::as_str);
        let channel = entry
            .get("channel")
            .or_else(|| entry.get("tracking-channel"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let seq_item = entry
            .get("sequence")
            .and_then(Value::as_array)
            .and_then(|arr| {
                current_rev
                    .and_then(|rev| {
                        arr.iter()
                            .find(|s| s.get("revision").and_then(Value::as_str) == Some(rev))
                    })
                    .or_else(|| arr.last())
            });
        let version = seq_item
            .and_then(|s| s.get("version").and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| current_rev.map(|r| format!("rev-{r}")))
            .unwrap_or_else(|| "unknown".to_owned());
        let rev_label = current_rev.map(|r| format!("rev:{r}"));

        out.push(SystemPackageRecord {
            manager: SystemPackageManager::Snap,
            name: name.clone(),
            version,
            candidate_version: None,
            architecture: None,
            origin: rev_label,
            description: None,
            repository: channel,
            installed_size: None,
            install_scope: InstallScope::System,
            installed: true,
            update_available: false,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Reads `/var/lib/snapd/state.json` from disk.
pub fn read_snap_packages(state_path: &Path) -> Result<Vec<SystemPackageRecord>, String> {
    let raw = fs::read_to_string(state_path).map_err(|err| {
        format!(
            "failed to read snapd state '{}': {err}",
            state_path.display()
        )
    })?;
    parse_snapd_state_json(&raw)
}
