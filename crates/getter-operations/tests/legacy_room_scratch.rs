use getter_operations::legacy_room::import_room_db_json;
use getter_operations::startup::bootstrap_data_dir;
use getter_storage::text_state::TextStateLayout;
use std::fs;
use std::path::Path;

fn empty_room_db(path: &Path) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(
            "PRAGMA user_version = 17;
             CREATE TABLE app(id, app_id, ignore_version_number, star, enable_hub_list, name,
                 cloud_config, invalid_version_number_field_regex, include_version_number_field_regex);",
        )
        .unwrap();
}

#[test]
fn retry_removes_only_room_atomic_write_files() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    bootstrap_data_dir(data).unwrap();
    let db = data.join("legacy.db");
    empty_room_db(&db);
    let layout = TextStateLayout::new(data);
    let portage = layout.var_lib_portage;
    let migrations = layout.migrations_dir;
    let reports = data.join("migration-reports");
    let interrupted = [
        portage.join("..world.legacy-room-v17.999999.tmp"),
        migrations.join(".legacy-room-v17.pending.123.tmp"),
        migrations.join(".legacy-room-v17.report.123.tmp"),
        migrations.join(".legacy-room-v17.456.tmp"),
        reports.join(".migration-imported.json.123.tmp"),
        reports.join(".migration-invalid_db.json.123.tmp"),
        reports.join(".migration-unsupported_db.json.123.tmp"),
    ];
    for path in &interrupted {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "partial").unwrap();
    }
    let keep = [
        portage.join(".world.999999.tmp"),
        portage.join("..world.legacy-room-v17.123.tmp.bak"),
        migrations.join(".legacy-room-v17.pending.0.tmp"),
        migrations.join(".legacy-room-v17.pending.001.tmp"),
        migrations.join(".legacy-room-v17.pending.+1.tmp"),
        migrations.join(".legacy-room-v17.pending.4294967296.tmp"),
        migrations.join(".legacy-room-v17.pending.user.tmp"),
        migrations.join(".migration-imported.json.123.tmp"),
        reports.join(".migration-other.json.123.tmp"),
        reports.join(".migration-imported.json.99999999.tmp/user"),
    ];
    for path in &keep {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "keep").unwrap();
    }
    #[cfg(unix)]
    let link = migrations.join(".legacy-room-v17.pending.888888.tmp");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&keep[0], &link).unwrap();

    import_room_db_json(data, &db).unwrap();
    for path in interrupted {
        assert!(!path.try_exists().unwrap(), "{path:?}");
    }
    for path in keep {
        assert_eq!(fs::read_to_string(path).unwrap(), "keep");
    }
    #[cfg(unix)]
    assert!(link.is_symlink());
}

#[cfg(unix)]
#[test]
fn already_imported_cleanup_skips_linked_report_directory() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    empty_room_db(&db);
    import_room_db_json(&data, &db).unwrap();
    let reports = data.join("migration-reports");
    let outside = temp.path().join("outside");
    fs::rename(&reports, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &reports).unwrap();
    let keep = outside.join(".migration-imported.json.123.tmp");
    fs::write(&keep, "keep").unwrap();
    let scratch = TextStateLayout::new(&data)
        .migrations_dir
        .join(".legacy-room-v17.123.tmp");
    fs::write(&scratch, "partial").unwrap();

    let retry = import_room_db_json(&data, &db).unwrap();
    assert_eq!(retry["already_imported"], true);
    assert!(!scratch.try_exists().unwrap());
    assert_eq!(fs::read_to_string(keep).unwrap(), "keep");
}
