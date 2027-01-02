use getter_operations::local_settings::{execute, local_node_id, Request};
use serde_json::{json, Value};
use std::{fs, path::Path};

const WORLD: &str = "var/lib/portage/world";
const ID: &str = "var/lib/getter/peer/node-id";

fn restore(
    dir: &Path,
    bundle: Value,
    restore_id: bool,
) -> Result<Value, getter_operations::local_settings::Error> {
    execute(
        dir,
        Request::Restore {
            content: bundle.to_string(),
            confirm: true,
            restore_id,
        },
    )
}

#[test]
fn legacy_files_restore_independently_without_changing_the_node_id() {
    let target = tempfile::tempdir().unwrap();
    let dir = target.path();
    let id = local_node_id(dir).unwrap();
    let legacy = json!({"format":"upgradeall-getter-backup", "version":1, "files":[
        {"path":"etc/portage/bad.conf", "content":"unsupported"},
        {"path":WORLD, "content":"android/app/a\n"},
    ]});
    assert!(restore(dir, legacy.clone(), true).is_err());
    assert!(!dir.join(WORLD).exists());
    let report = restore(dir, legacy, false).unwrap();
    assert_eq!(report["restored"], json!([WORLD]));
    assert!(report["failed"]["etc/portage/bad.conf"].is_string());
    assert_eq!(local_node_id(dir).unwrap(), id);
}

#[test]
fn an_id_only_backup_can_be_skipped_or_restored_without_other_peer_state() {
    let source = tempfile::tempdir().unwrap();
    let dir = source.path();
    let id = local_node_id(dir).unwrap();
    fs::create_dir_all(dir.join("usr/share/getter")).unwrap();
    fs::write(dir.join("usr/share/getter/make.globals.lua"), "builtin").unwrap();
    fs::write(dir.join("var/lib/getter/peer/key"), "private").unwrap();
    let bundle = execute(dir, Request::Backup).unwrap();
    assert_eq!(bundle["version"], 2);
    assert_eq!(bundle["files"], json!([]));
    assert_eq!(bundle["secrets_excluded"], true);
    assert_eq!(bundle["node_id_file"]["path"], ID);
    let target = tempfile::tempdir().unwrap();
    let dir = target.path();
    restore(dir, bundle.clone(), false).unwrap();
    assert_ne!(local_node_id(dir).unwrap(), id);
    fs::write(dir.join("var/lib/getter/peer/key"), "unrelated").unwrap();
    fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
    fs::write(dir.join(WORLD), "android/keep\n").unwrap();
    execute(
        dir,
        serde_json::from_value(json!({
            "action":"restore_backup", "content":bundle.to_string(), "confirm":true,
            "restore_id":true, "replace":true
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(dir.join(WORLD)).unwrap(),
        "android/keep\n"
    );
    assert_eq!(local_node_id(dir).unwrap(), id);
    assert_eq!(
        fs::read_to_string(dir.join("var/lib/getter/peer/key")).unwrap(),
        "unrelated"
    );
    assert!(!dir.join("cache.db").exists());
}

#[cfg(unix)]
#[test]
fn explicit_edit_and_restore_can_repair_an_unreadable_regular_id() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let initial = local_node_id(dir).unwrap();
    let bundle = execute(dir, Request::Backup).unwrap();
    let file = dir.join(ID);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&file).is_ok() {
        return; // A privileged runner can read mode 000.
    }
    assert!(local_node_id(dir).is_err());
    let replacement = "db041104-5c80-450b-bcc9-c76814beae68";
    execute(
        dir,
        Request::SetNodeId {
            node_id: replacement.into(),
            confirm: true,
        },
    )
    .unwrap();
    assert_eq!(local_node_id(dir).unwrap().to_string(), replacement);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let report = restore(dir, bundle, true).unwrap();
    assert_eq!(report["restored"], json!([ID]));
    assert_eq!(local_node_id(dir).unwrap(), initial);
}

#[cfg(unix)]
#[test]
fn a_nonportable_patch_name_does_not_block_the_other_files() {
    let dir = tempfile::tempdir().unwrap();
    let patches = dir.path().join("etc/portage/patches/android/app/a");
    fs::create_dir_all(&patches).unwrap();
    fs::write(patches.join(r"not\portable.patch"), "not portable").unwrap();
    fs::write(patches.join("ok.patch"), "keep").unwrap();
    let bundle = execute(dir.path(), Request::Backup).unwrap();
    assert_eq!(
        bundle["files"],
        json!([{"path":"etc/portage/patches/android/app/a/ok.patch", "content":"keep"}])
    );
    assert_eq!(bundle["node_id_file"]["path"], ID);
}

#[cfg(unix)]
#[test]
fn a_confirmed_restore_preserves_a_node_id_symlink_and_reports_only_that_failure() {
    let source = tempfile::tempdir().unwrap();
    let mut bundle = execute(source.path(), Request::Backup).unwrap();
    bundle["files"] = json!([{"path": WORLD, "content": "android/app/a\n"}]);
    let target = tempfile::tempdir().unwrap();
    let link = target.path().join(ID);
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    let other = target.path().join("other");
    fs::write(&other, "keep").unwrap();
    std::os::unix::fs::symlink(&other, &link).unwrap();

    let report = restore(target.path(), bundle, true).unwrap();
    assert_eq!(report["restored"], json!([WORLD]));
    assert_eq!(
        fs::read_to_string(target.path().join(WORLD)).unwrap(),
        "android/app/a\n"
    );
    assert_eq!(report["failed"].as_object().unwrap().len(), 1);
    assert!(report["failed"][ID].is_string());
    assert_eq!(fs::read_link(link).unwrap(), other);
    assert_eq!(fs::read_to_string(other).unwrap(), "keep");
}

#[test]
fn local_v2_preview_and_restore_keep_identity_and_permissions_opt_in() {
    let source = tempfile::tempdir().unwrap();
    let src = source.path();
    let recipe = "repo/local/android/app/metadata.jsonc";
    fs::create_dir_all(src.join("repo/local/android/app")).unwrap();
    fs::write(src.join(recipe), "{}\n").unwrap();
    fs::create_dir_all(src.join("etc")).unwrap();
    fs::write(src.join("etc/permissions"), "source:github\n").unwrap();
    let bundle = execute(src, Request::Backup).unwrap();
    let cli = json!({"ok":true, "command":"config backup", "data":bundle});
    let target = tempfile::tempdir().unwrap();
    let dir = target.path();
    let request = |confirm| {
        serde_json::from_value(json!({
            "action":"restore_backup", "content":cli.to_string(), "confirm":confirm,
            "restore_id":false, "restore_permissions":true, "replace":true
        }))
        .unwrap()
    };
    let preview = execute(dir, request(false)).unwrap();
    assert_eq!(preview["file_count"], 3);
    assert_eq!(preview["node_id"], local_node_id(src).unwrap().to_string());
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    let report = restore(dir, bundle, false).unwrap();
    assert_eq!(report["restored"], json!([recipe]));
    assert_eq!(report["skipped"], json!(["etc/permissions"]));
    assert_eq!(report["warnings"][0]["code"], "backup.permissions_skipped");
    assert_eq!(report["permissions_restored"], false);
    assert_eq!(report["failed"], json!({}));
    assert!(!dir.join("etc/permissions").exists());
    fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
    fs::write(dir.join(WORLD), "android/old\n").unwrap();
    let report = execute(dir, request(true)).unwrap();
    assert_eq!(report["removed"], json!([WORLD]));
    assert_eq!(report["permissions_restored"], true);
    assert!(dir.join("etc/permissions").exists());
    assert!(!dir.join(ID).exists());
}

#[test]
fn v2_invalid_config_aborts_before_any_file_or_id_is_restored() {
    let source = tempfile::tempdir().unwrap();
    let mut bundle = execute(source.path(), Request::Backup).unwrap();
    bundle["files"] = json!([
        {"path":WORLD, "content":"android/app\n"},
        {"path":"etc/portage/bad.conf", "content":"unsupported"}
    ]);
    let target = tempfile::tempdir().unwrap();
    assert!(restore(target.path(), bundle, true).is_err());
    assert!(!target.path().join(WORLD).exists());
    assert!(!target.path().join(ID).exists());
}

#[cfg(unix)]
fn replace_config(dir: &Path) -> Result<Value, getter_operations::local_settings::Error> {
    execute(
        dir,
        Request::RestoreBackup {
            content: json!({"format":"upgradeall-getter-backup", "version":2, "files":[
                {"path":"repo/local/android/app/metadata.jsonc", "content":"{}\n"},
            ]})
            .to_string(),
            confirm: true,
            restore_id: false,
            restore_permissions: true,
            replace: true,
        },
    )
}

#[cfg(unix)]
#[test]
fn replace_rejects_linked_parents_before_opening_locks_or_removing_files() {
    use std::os::unix::fs::symlink;
    for (link, outside) in [
        ("var", "lib/portage/world"),
        ("etc", "portage/package.mask"),
        ("etc", "permissions"),
    ] {
        let target = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let file = other.path().join(outside);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "unchanged").unwrap();
        symlink(other.path(), target.path().join(link)).unwrap();
        assert!(replace_config(target.path()).is_err(), "{outside}");
        assert!(!other.path().join("lib/portage/.config.lock").exists());
        assert_eq!(fs::read_to_string(file).unwrap(), "unchanged");
        assert!(!target.path().join("repo").exists());
    }
}

#[cfg(unix)]
#[test]
fn replace_skips_unselected_links_without_following_them() {
    use std::os::unix::fs::symlink;
    let target = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let etc = target.path().join("etc");
    fs::create_dir(&etc).unwrap();
    let file = other.path().join("permissions");
    fs::write(&file, "unchanged").unwrap();
    symlink(other.path(), etc.join("portage")).unwrap();
    symlink(&file, etc.join("permissions")).unwrap();
    assert_eq!(replace_config(target.path()).unwrap()["removed"], json!([]));
    assert!(etc.join("portage").is_symlink());
    assert!(etc.join("permissions").is_symlink());
    assert_eq!(fs::read_to_string(file).unwrap(), "unchanged");
}

#[cfg(unix)]
#[test]
fn replace_aborts_before_writing_when_the_cleanup_root_cannot_be_checked() {
    use std::os::unix::fs::PermissionsExt;
    let target = tempfile::tempdir().unwrap();
    let dir = target.path();
    let etc = dir.join("etc");
    fs::create_dir_all(etc.join("portage")).unwrap();
    fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
    fs::write(dir.join(WORLD), "android/keep\n").unwrap();
    fs::set_permissions(&etc, fs::Permissions::from_mode(0o000)).unwrap();
    let accessible = fs::symlink_metadata(etc.join("portage")).is_ok();
    let result = replace_config(dir);
    fs::set_permissions(&etc, fs::Permissions::from_mode(0o755)).unwrap();
    if accessible {
        return;
    } // A privileged runner ignores mode 000.
    assert!(matches!(
        result,
        Err(getter_operations::local_settings::Error::Storage(_))
    ));
    assert!(!dir.join("repo").exists());
    assert_eq!(
        fs::read_to_string(dir.join(WORLD)).unwrap(),
        "android/keep\n"
    );
}

#[cfg(unix)]
#[test]
fn replace_preserves_deleted_files_if_a_later_removal_fails() {
    use std::os::unix::fs::PermissionsExt;
    let target = tempfile::tempdir().unwrap();
    let dir = target.path();
    let first = dir.join("etc/portage/sets").join("a".repeat(255));
    fs::create_dir_all(first.parent().unwrap()).unwrap();
    fs::write(&first, "android/keep\n").unwrap();
    // The second cleanup root is visited after etc/portage. Refuse deletion there.
    let second = dir.join("var/lib/portage/sets/blocked");
    let parent = second.parent().unwrap();
    fs::create_dir_all(parent).unwrap();
    fs::write(&second, "android/other\n").unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o555)).unwrap();
    let can_write = fs::File::create(parent.join("probe")).is_ok();
    let result = replace_config(dir);
    fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
    if can_write {
        return;
    } // A privileged runner ignores mode 0555.
    assert!(result.unwrap_err().to_string().contains("blocked"));
    assert_eq!(fs::read_to_string(first).unwrap(), "android/keep\n");
    assert_eq!(fs::read_to_string(second).unwrap(), "android/other\n");
    assert!(!dir.join("repo").exists());
}

#[test]
fn portable_backup_never_exports_or_restores_local_peer_files() {
    use getter_operations::backup::{
        export_backup, restore_backup, BackupFile, BackupRestoreRequest,
    };

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let id = local_node_id(dir).unwrap();
    let key = "var/lib/getter/peer/key";
    let grants = "var/lib/getter/peer/grants";
    fs::write(dir.join(key), "private").unwrap();
    fs::write(dir.join(grants), "local").unwrap();
    let exported = export_backup(dir).unwrap();
    assert!(exported.bundle.files.is_empty());
    assert!(json!(exported.bundle).get("node_id_file").is_none());
    for path in [ID, key, grants] {
        let mut bundle = exported.bundle.clone();
        bundle.files.push(BackupFile {
            path: path.into(),
            content: "replacement".into(),
        });
        let request = BackupRestoreRequest {
            bundle,
            restore_permissions: true,
            replace: true,
        };
        assert!(restore_backup(dir, &request).is_err());
    }
    assert_eq!(local_node_id(dir).unwrap(), id);
    assert_eq!(fs::read_to_string(dir.join(key)).unwrap(), "private");
    assert_eq!(fs::read_to_string(dir.join(grants)).unwrap(), "local");
}

#[test]
fn cli_envelope_counts_toward_the_eight_mib_limit() {
    let dir = tempfile::tempdir().unwrap();
    let mut content = json!({"ok":true,"command":"backup export","data":{"bundle":{
        "format":"upgradeall-getter-backup", "version":2,
        "files":[{"path":WORLD,"content":"android/app\n"}]
    }}})
    .to_string();
    let preview = |text| {
        execute(
            dir.path(),
            Request::Restore {
                content: text,
                confirm: false,
                restore_id: false,
            },
        )
    };
    content.push_str(&" ".repeat(8 * 1024 * 1024 - content.len()));
    assert_eq!(preview(content.clone()).unwrap()["file_count"], 1);
    content.push(' ');
    assert!(preview(content).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn malformed_or_nonportable_bundles_fail_before_any_write() {
    let target = tempfile::tempdir().unwrap();
    let dir = target.path();
    let original = local_node_id(dir).unwrap();
    let mut bundle = execute(dir, Request::Backup).unwrap();
    bundle["files"] = json!([{"path":WORLD,"content":"android/app/a\n"}]);
    for path in [
        WORLD,
        ID,
        "var/lib/getter/peer/grants",
        "cache.db",
        "cache.db-wal",
        "main.db",
        "../etc/permissions",
        "etc/portage/../../x",
        "etc\\portage\\x",
        "/etc/portage/x",
        "usr/share/getter/make.globals.lua",
    ] {
        let mut invalid = bundle.clone();
        invalid["files"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":path,"content":"not allowed"}));
        assert!(restore(dir, invalid, true).is_err(), "{path}");
    }
    for (key, value) in [
        ("format", json!("other")),
        ("version", json!(99)),
        ("node_id_file", json!({"path":ID,"content":"invalid"})),
        (
            "node_id_file",
            json!({"path":"cache.db","content":original.to_string()}),
        ),
    ] {
        let mut invalid = bundle.clone();
        invalid[key] = value;
        assert!(restore(dir, invalid, true).is_err());
    }
    assert!(!dir.join(WORLD).exists());
    assert_eq!(local_node_id(dir).unwrap(), original);
}
