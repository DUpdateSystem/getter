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
    assert_eq!(bundle["files"], json!([]));
    assert_eq!(bundle["secrets_excluded"], true);
    assert_eq!(bundle["node_id_file"]["path"], ID);
    let target = tempfile::tempdir().unwrap();
    let dir = target.path();
    restore(dir, bundle.clone(), false).unwrap();
    assert_ne!(local_node_id(dir).unwrap(), id);
    fs::write(dir.join("var/lib/getter/peer/key"), "unrelated").unwrap();
    restore(dir, bundle, true).unwrap();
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
    fs::set_permissions(&file, fs::Permissions::from_mode(0)).unwrap();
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
    fs::set_permissions(&file, fs::Permissions::from_mode(0)).unwrap();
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
