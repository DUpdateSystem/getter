//! Offline conversion of explicit Room sources. Only validated identifiers
//! enter Lua. Network access is requested in metadata, never granted here.

use super::{LegacyRoomOperationError, LegacyRoomOperationResult};
use crate::text_state_store::check_packages_subdir_symlinks;
use getter_core::repository::{
    load_package_metadata, PackageTypeMetadata, LUA_API_SHEBANG_V1, PACKAGE_METADATA_FILE,
    REPOSITORY_LUACLASS_DIR,
};
use getter_core::PackageId;
use getter_storage::legacy_room::{map_legacy_hub_uuid, LegacyAppKind, LegacyRoomImportedApp};
use getter_storage::text_state::atomic_write;
use serde_json::json;
use std::fs;
use std::path::Path;

fn provider_call(app: &LegacyRoomImportedApp, uuid: &str) -> Option<String> {
    let hub = map_legacy_hub_uuid(uuid)?;
    let id = &app.app.installed_id;
    let (module, fields) = match (app.app.kind, hub.provider_id) {
        (LegacyAppKind::Android, "fdroid") => {
            let endpoint = if hub.endpoint_id == Some("izzyondroid") {
                ", endpoint_id = \"izzyondroid\""
            } else {
                ""
            };
            (
                "fdroid_android",
                format!("package_name = \"{id}\"{endpoint}"),
            )
        }
        (LegacyAppKind::Android, "google-play") => (
            "google_play_android_apk",
            format!("package_name = \"{id}\""),
        ),
        (LegacyAppKind::Android, "coolapk") => {
            ("coolapk_android_apk", format!("package_name = \"{id}\""))
        }
        (LegacyAppKind::Android, "lsposed") => {
            ("lsposed_android_apk", format!("package_name = \"{id}\""))
        }
        (kind, "github" | "gitlab") => {
            let project = app
                .project
                .as_ref()
                .filter(|p| p.provider_id == hub.provider_id)?;
            let (owner, repo) = (&project.owner, &project.repo);
            let (module, field) = match (kind, hub.provider_id) {
                (LegacyAppKind::Magisk, "github") => ("github_magisk_module", "module_id"),
                (LegacyAppKind::Android, "github") => ("github_android_apk", "android_package"),
                (LegacyAppKind::Android, "gitlab") => ("gitlab_android_apk", "android_package"),
                _ => return None,
            };
            (
                module,
                format!("{field} = \"{id}\", owner = \"{owner}\", repo = \"{repo}\""),
            )
        }
        _ => return None,
    };
    Some(format!(
        "require(\"luaclass.{module}\").package {{ {fields} }}"
    ))
}

pub(super) fn render(app: &LegacyRoomImportedApp) -> Option<String> {
    let mut calls = Vec::new();
    for call in app.hub_uuids.iter().filter_map(|id| provider_call(app, id)) {
        if !calls.contains(&call) {
            calls.push(call);
        }
    }
    let first = calls.first()?;
    if calls.len() == 1 {
        return Some(format!("{LUA_API_SHEBANG_V1}\nreturn {first}\n"));
    }
    let calls = calls.join(",\n  ");
    Some(format!(
        r#"{LUA_API_SHEBANG_V1}
local result = {{ source_priority = {{}}, updates = {{}} }}
for _, package in ipairs({{
  {calls}
}}) do
  table.insert(result.source_priority, package.source_priority[1])
  for _, update in ipairs(package.updates or {{}}) do
    table.insert(result.updates, update)
  end
end
return package_version(result)
"#
    ))
}

// Repository modules take precedence over builtins, even for an identical script.
pub(super) fn uses_builtin_modules(root: &Path) -> bool {
    match fs::read_dir(root.join(REPOSITORY_LUACLASS_DIR)) {
        Ok(mut files) => files.next().is_none(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

// Recognize only the two-file conversion we can prove equivalent without running Lua.
pub(super) fn matches_source(
    root: &Path,
    id: &PackageId,
    app: &LegacyRoomImportedApp,
    script: &str,
) -> bool {
    if check_packages_subdir_symlinks(root, &id.to_string()).is_err() {
        return false;
    }
    let dir = root.join(id.to_string());
    let Ok(mut files) = fs::read_dir(&dir) else {
        return false;
    };
    if !uses_builtin_modules(root) {
        return false;
    }
    if !files.all(|entry| {
        entry.is_ok_and(|entry| {
            entry.file_type().is_ok_and(|ty| ty.is_file())
                && (entry.file_name() == PACKAGE_METADATA_FILE || entry.file_name() == "9999.lua")
        })
    }) {
        return false;
    }
    let Ok(metadata) = load_package_metadata(dir.join(PACKAGE_METADATA_FILE)) else {
        return false;
    };
    let target = match (app.app.kind, metadata.package) {
        (LegacyAppKind::Android, PackageTypeMetadata::AndroidApp { android }) => {
            android.package_name
        }
        (LegacyAppKind::Magisk, PackageTypeMetadata::MagiskModule { magisk }) => magisk.module_id,
        _ => return false,
    };
    target == app.app.installed_id
        && fs::read(dir.join("9999.lua")).is_ok_and(|bytes| bytes == script.as_bytes())
}

pub(super) fn install(
    root: &Path,
    id: &PackageId,
    app: &LegacyRoomImportedApp,
    script: &str,
) -> LegacyRoomOperationResult<()> {
    let target = root.join(id.to_string());
    check_packages_subdir_symlinks(root, &id.to_string())
        .map_err(LegacyRoomOperationError::Storage)?;
    let installed = &app.app.installed_id;
    let mut metadata = match app.app.kind {
        LegacyAppKind::Android => {
            json!({"type":"android:app", "android":{"package_name":installed}})
        }
        LegacyAppKind::Magisk => json!({"type":"magisk:module", "magisk":{"module_id":installed}}),
    };
    if !app.name.trim().is_empty() {
        metadata["display_name"] = json!(app.name);
    }
    metadata["lua"] = json!({"9999.lua":{"permission":["allow_free_network"]}});

    // The loader skips .metadata. Publish both files together, never half a package.
    let staging = ".metadata/legacy-room-v17.pending";
    check_packages_subdir_symlinks(root, staging).map_err(LegacyRoomOperationError::Storage)?;
    let stage = root.join(staging);
    let io = |e: std::io::Error| LegacyRoomOperationError::Storage(e.to_string());
    fs::create_dir_all(target.parent().expect("package has kind")).map_err(io)?;
    if target.try_exists().map_err(io)? {
        return Err(LegacyRoomOperationError::Storage(
            "local package directory already exists".into(),
        ));
    }
    let metadata_dir = root.join(".metadata");
    let created_metadata = !metadata_dir.try_exists().map_err(io)?;
    if stage.try_exists().map_err(io)? {
        // A crash can leave atomic_write's temporary files. Never publish
        // unrelated files (especially other version scripts) with this app.
        for entry in fs::read_dir(&stage).map_err(io)? {
            let entry = entry.map_err(io)?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let interrupted = name
                .strip_prefix(".9999.lua.")
                .or_else(|| name.strip_prefix(".metadata.jsonc."))
                .and_then(|suffix| suffix.strip_suffix(".tmp"))
                .is_some_and(|pid| pid.parse::<u32>().is_ok());
            if !entry.file_type().map_err(io)?.is_file()
                || !(matches!(name.as_ref(), "9999.lua" | PACKAGE_METADATA_FILE) || interrupted)
            {
                return Err(LegacyRoomOperationError::Storage(
                    "unexpected entry in legacy Room staging directory".into(),
                ));
            }
            if interrupted {
                fs::remove_file(entry.path()).map_err(io)?;
            }
        }
    }
    let publish = || {
        atomic_write(stage.join("9999.lua"), script)?;
        atomic_write(
            stage.join(PACKAGE_METADATA_FILE),
            &format!("{metadata:#}\n"),
        )?;
        fs::rename(&stage, target).map_err(io)
    };
    let result = publish();
    if result.is_err() {
        let _ = fs::remove_file(stage.join("9999.lua"));
        let _ = fs::remove_file(stage.join(PACKAGE_METADATA_FILE));
        let _ = fs::remove_dir(&stage);
    }
    if created_metadata {
        let _ = fs::remove_dir(metadata_dir);
    }
    result
}
