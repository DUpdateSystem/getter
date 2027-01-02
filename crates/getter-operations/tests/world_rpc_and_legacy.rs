use getter_core::PackageId;
use getter_operations::handle_json_rpc_at;
use getter_operations::legacy_room::{import_room_db_json, LEGACY_ROOM_MIGRATION_ID};
use getter_operations::world::{self, WorldOperationError};
use getter_storage::text_state::{
    has_migration_stamp, text_state_report_path, text_state_stamp_path, TextStateLayout,
};
use getter_storage::MainDb;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_repo_package(data_dir: &Path, repo: &str, pkg: &str, pkg_name: &str, versions: &[&str]) {
    let pkg_dir = data_dir.join("repo").join(repo).join(pkg);
    write_file(
        &pkg_dir.join("metadata.jsonc"),
        &format!(
            r#"{{
  "type": "android:app",
  "display_name": "{pkg_name}",
  "android": {{ "package_name": "{pkg_name}" }}
}}"#
        ),
    );
    for v in versions {
        write_file(
            &pkg_dir.join(format!("{v}.lua")),
            "-- version stub
",
        );
    }
}

fn seed_world_fixture(data_dir: &Path) -> TextStateLayout {
    let layout = TextStateLayout::new(data_dir);
    let official_dir = data_dir.join("repo/official");
    let local_dir = data_dir.join("repo/local");
    fs::create_dir_all(&official_dir).unwrap();
    fs::create_dir_all(&local_dir).unwrap();

    write_file(
        &layout.repos_conf,
        &format!(
            "[DEFAULT]
main-repo = official

[official]
location = {}
priority = 0
auto-sync = yes

[local]
location = {}
priority = 100
auto-sync = no
",
            official_dir.display(),
            local_dir.display()
        ),
    );

    write_repo_package(
        data_dir,
        "official",
        "android/app/org.fdroid.fdroid",
        "org.fdroid.fdroid",
        &["1.2.0", "1.3.0-beta1", "1.4.0-rc1", "2.0.0", "live"],
    );
    write_repo_package(
        data_dir,
        "local",
        "android/com.example.work",
        "com.example.work",
        &["1.0.0"],
    );

    write_file(
        &layout.world,
        "# header comment

# opaque before fdroid
# tags: favorite, store
# note: primary store
# pin-version: 1.2.0
android/app/org.fdroid.fdroid

# unbound duplicate check stays untouched
android/com.example.missing::official
",
    );

    write_file(
        &layout.world_sets,
        "@work
",
    );
    write_file(
        &layout.set_path("work"),
        "# set-tags: office
# set-note: office tools
# tags: work
android/com.example.work
@nested
",
    );
    write_file(
        &layout.set_path("nested"),
        "# tags: nested-tag
android/com.example.nested
",
    );
    write_file(
        &layout.set_path("disabled"),
        "# tags: old
# note: kept disabled
# pin-version: 0.9.0
android/com.example.disabled
",
    );
    write_file(
        &layout.set_path("autogen"),
        "android/com.example.generated
",
    );
    write_file(
        &layout.package_mask,
        ">=android/app/org.fdroid.fdroid-2.0.0
",
    );
    write_file(
        &layout.package_accept_keywords,
        "android/app/org.fdroid.fdroid ~beta
",
    );
    layout
}

fn create_fixture_legacy_room_db(path: &Path, version: u32) {
    let conn = Connection::open(path).unwrap();
    conn.pragma_update(None, "user_version", version).unwrap();
    conn.execute_batch(
        r#"
CREATE TABLE app (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    app_id TEXT NOT NULL,
    invalid_version_number_field_regex TEXT,
    include_version_number_field_regex TEXT,
    ignore_version_number TEXT,
    cloud_config TEXT,
    enable_hub_list TEXT,
    star INTEGER
);
CREATE TABLE extra_app (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id TEXT NOT NULL,
    mark_version_number TEXT
);
CREATE TABLE hub (
    uuid TEXT PRIMARY KEY,
    hub_config TEXT NOT NULL,
    auth TEXT NOT NULL,
    ignore_app_id_list TEXT NOT NULL,
    applications_mode INTEGER NOT NULL DEFAULT 0,
    user_ignore_app_id_list TEXT NOT NULL,
    sort_point INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE extra_hub (
    id TEXT PRIMARY KEY,
    enable_global INTEGER NOT NULL DEFAULT 0,
    url_replace_search TEXT,
    url_replace_string TEXT
);
"#,
    )
    .unwrap();
    let app_id = r#"{"android_app_package":"org.fdroid.fdroid"}"#;
    conn.execute(
        "INSERT INTO app(id, name, app_id, ignore_version_number, star) VALUES (1, 'F-Droid', ?1, '1.10.0', 1)",
        [app_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO extra_app(id, app_id, mark_version_number) VALUES (1, ?1, '1.19.0')",
        [app_id],
    )
    .unwrap();
}

#[test]
fn world_list_filters_by_tag_and_set_and_excludes_disabled_by_default() {
    let temp = tempfile::tempdir().unwrap();
    seed_world_fixture(temp.path());

    let all = world::list(temp.path(), None, None).unwrap();
    assert_eq!(all.selected_sets, vec!["work", "nested"]);
    let ids: Vec<&str> = all.entries.iter().map(|e| e.package_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "android/app/org.fdroid.fdroid",
            "android/com.example.missing",
            "android/com.example.work",
            "android/com.example.nested",
        ]
    );
    assert_eq!(
        all.entries[0].resolved_repository.as_deref(),
        Some("official")
    );
    assert_eq!(all.entries[0].pin_version.as_deref(), Some("1.2.0"));
    assert_eq!(all.entries[0].notes, vec!["primary store"]);
    assert_eq!(all.entries[0].source, "world");
    assert_eq!(all.entries[0].source_file, "var/lib/portage/world");
    assert_eq!(all.entries[2].resolved_repository.as_deref(), Some("local"));
    assert_eq!(all.entries[2].source, "@work");
    assert_eq!(all.entries[2].source_file, "etc/portage/sets/work");

    let by_tag = world::list(temp.path(), Some("favorite"), None).unwrap();
    assert_eq!(by_tag.entries.len(), 1);
    assert_eq!(
        by_tag.entries[0].package_id,
        "android/app/org.fdroid.fdroid"
    );

    let by_set = world::list(temp.path(), None, Some("@work")).unwrap();
    assert_eq!(by_set.entries.len(), 2);
    assert_eq!(by_set.entries[0].package_id, "android/com.example.work");
    assert_eq!(by_set.entries[1].package_id, "android/com.example.nested");

    let disabled = world::list(temp.path(), None, Some("disabled")).unwrap();
    assert_eq!(disabled.entries.len(), 1);
    assert_eq!(
        disabled.entries[0].package_id,
        "android/com.example.disabled"
    );

    let autogen = world::list(temp.path(), None, Some("autogen")).unwrap();
    assert_eq!(autogen.entries.len(), 1);
    assert_eq!(
        autogen.entries[0].package_id,
        "android/com.example.generated"
    );

    let world_only = world::list(temp.path(), None, Some("world")).unwrap();
    assert_eq!(world_only.entries.len(), 2);

    assert!(matches!(
        world::list(temp.path(), Some("bad_tag"), None),
        Err(WorldOperationError::InvalidTag(_))
    ));
    assert!(matches!(
        world::list(temp.path(), None, Some("nonexistent")),
        Err(WorldOperationError::NotFound(_))
    ));
}

#[test]
fn world_show_reports_annotations_sets_mask_and_keywords() {
    let temp = tempfile::tempdir().unwrap();
    seed_world_fixture(temp.path());

    let detail = world::show(temp.path(), "android/app/org.fdroid.fdroid").unwrap();
    assert_eq!(detail.tags, vec!["favorite", "store"]);
    assert_eq!(detail.notes, vec!["primary store"]);
    assert_eq!(detail.note.as_deref(), Some("primary store"));
    assert_eq!(detail.pin_version.as_deref(), Some("1.2.0"));
    assert_eq!(detail.resolved_repository.as_deref(), Some("official"));
    assert_eq!(detail.package_resolution, "official_repository_package");
    assert!(detail.in_world);
    assert!(detail.enabled);
    assert!(!detail.disabled);
    assert!(!detail.masked);
    // 2.0.0 masked by package.mask; 1.4.0-rc1 rejected (~prerelease not accepted);
    // 1.3.0-beta1 accepted (~beta); live is independent and stays visible.
    assert_eq!(
        detail.visible_versions,
        vec!["1.2.0", "1.3.0-beta1", "live"]
    );
    assert!(detail.accepted_keywords.contains(&"~beta".to_owned()));
    assert!(detail.accepted_keywords.contains(&"stable".to_owned()));

    let disabled = world::show(temp.path(), "android/com.example.disabled").unwrap();
    assert!(!disabled.in_world);
    assert!(!disabled.enabled);
    assert!(disabled.disabled);
    assert_eq!(disabled.sets, vec!["disabled"]);
    assert_eq!(disabled.pin_version.as_deref(), Some("0.9.0"));

    assert!(matches!(
        world::show(temp.path(), "android/com.example.nope"),
        Err(WorldOperationError::NotFound(_))
    ));
}

#[test]
fn world_tag_and_note_round_trip_preserve_comments_and_pin_without_touching_mask() {
    let temp = tempfile::tempdir().unwrap();
    let layout = seed_world_fixture(temp.path());
    let mask_before = fs::read_to_string(&layout.package_mask).unwrap();

    // Invalid tag must error without touching world.
    let world_before = fs::read_to_string(&layout.world).unwrap();
    assert!(matches!(
        world::tag(
            temp.path(),
            "android/app/org.fdroid.fdroid",
            &["invalid_tag".to_owned()],
            &[],
        ),
        Err(WorldOperationError::InvalidTag(_))
    ));
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), world_before);

    let tagged = world::tag(
        temp.path(),
        "android/app/org.fdroid.fdroid",
        &["daily".to_owned()],
        &["store".to_owned()],
    )
    .unwrap();
    assert_eq!(tagged.tags, vec!["favorite", "daily"]);
    assert_eq!(tagged.pin_version.as_deref(), Some("1.2.0"));
    assert_eq!(tagged.note.as_deref(), Some("primary store"));

    let updated = world::note(
        temp.path(),
        "android/app/org.fdroid.fdroid",
        Some("line one\r\nline two"),
    )
    .unwrap();
    assert_eq!(updated.notes, vec!["line one", "line two"]);
    assert_eq!(updated.note.as_deref(), Some("line one\nline two"));
    assert_eq!(updated.tags, vec!["favorite", "daily"]);
    assert_eq!(updated.pin_version.as_deref(), Some("1.2.0"));

    let world_text = fs::read_to_string(&layout.world).unwrap();
    assert!(world_text.contains("# header comment\n\n# opaque before fdroid\n"));
    assert!(world_text.contains("# tags: favorite, daily\n# note: line one\n# note: line two\n# pin-version: 1.2.0\nandroid/app/org.fdroid.fdroid"));
    assert!(world_text.contains(
        "# unbound duplicate check stays untouched\nandroid/com.example.missing::official"
    ));
    assert_eq!(
        fs::read_to_string(&layout.package_mask).unwrap(),
        mask_before
    );

    // Clear note and update a set entry.
    let cleared = world::note(temp.path(), "android/app/org.fdroid.fdroid", None).unwrap();
    assert!(cleared.notes.is_empty());
    assert!(cleared.note.is_none());
    assert_eq!(cleared.pin_version.as_deref(), Some("1.2.0"));

    let set_tagged = world::tag(
        temp.path(),
        "android/com.example.disabled",
        &["archived".to_owned()],
        &["old".to_owned()],
    )
    .unwrap();
    assert_eq!(set_tagged.tags, vec!["archived"]);
    assert_eq!(set_tagged.pin_version.as_deref(), Some("0.9.0"));
    assert_eq!(set_tagged.note.as_deref(), Some("kept disabled"));

    let set_cleared = world::note(temp.path(), "android/com.example.disabled", Some("")).unwrap();
    assert!(set_cleared.notes.is_empty());
    assert_eq!(set_cleared.tags, vec!["archived"]);
}

#[test]
fn json_rpc_dispatches_world_methods_and_errors() {
    let temp = tempfile::tempdir().unwrap();
    seed_world_fixture(temp.path());

    let list_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":1,"method":"world.list","params":{"tag":"favorite","set":null}}"#,
    ))
    .unwrap();
    assert_eq!(list_resp["id"], 1);
    assert_eq!(list_resp["result"]["entries"].as_array().unwrap().len(), 1);

    let show_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":2,"method":"world.show","params":{"atom":"android/app/org.fdroid.fdroid"}}"#,
    ))
    .unwrap();
    assert_eq!(show_resp["result"]["pin_version"], "1.2.0");

    let tag_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":3,"method":"world.tag","params":{"atom":"android/app/org.fdroid.fdroid","add":["pinned-app"],"remove":["store"]}}"#,
    ))
    .unwrap();
    assert_eq!(
        tag_resp["result"]["tags"],
        json!(["favorite", "pinned-app"])
    );

    let note_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":4,"method":"world.note","params":{"atom":"android/app/org.fdroid.fdroid","text":"rpc note"}}"#,
    ))
    .unwrap();
    assert_eq!(note_resp["result"]["note"], "rpc note");

    let clear_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":5,"method":"world.note","params":{"atom":"android/app/org.fdroid.fdroid","clear":true}}"#,
    ))
    .unwrap();
    assert!(clear_resp["result"]["note"].is_null());

    let missing_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":6,"method":"world.show","params":{"atom":"android/com.missing"}}"#,
    ))
    .unwrap();
    assert_eq!(missing_resp["error"]["code"], -32004);

    let bad_tag_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":7,"method":"world.tag","params":{"atom":"android/app/org.fdroid.fdroid","add":["bad tag"]}}"#,
    ))
    .unwrap();
    assert_eq!(bad_tag_resp["error"]["code"], -32602);

    let perms_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":8,"method":"permissions.list","params":{}}"#,
    ))
    .unwrap();
    assert!(perms_resp["result"]["permissions"].is_array());
}

#[test]
fn legacy_room_import_uses_migration_stamp_and_does_not_dual_write_tracked_packages() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join("getter");
    let legacy_db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&legacy_db, 17);

    let first = import_room_db_json(&data_dir, &legacy_db).unwrap();
    assert_eq!(first["imported_records"], 1);
    assert_eq!(first["apps"].as_array().unwrap().len(), 1);

    let layout = TextStateLayout::new(&data_dir);
    assert!(has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
    assert!(layout
        .migrations_dir
        .join(format!("{LEGACY_ROOM_MIGRATION_ID}.report"))
        .is_file());

    // main.db tracked_packages must receive NO new rows.
    let db = MainDb::open(data_dir.join("main.db")).unwrap();
    assert!(db.tracked_packages().unwrap().is_empty());

    // Text state holds the imported package with pin_version and favorite tag.
    let imported_id: PackageId = first["apps"][0]["id"].as_str().unwrap().parse().unwrap();
    let tracked =
        getter_operations::text_state_store::find_tracked_package(&data_dir, &imported_id)
            .unwrap()
            .unwrap();
    assert!(tracked.favorite);
    // A persisted 0.20.1 app reads only app.ignore_version_number.
    assert_eq!(tracked.pin_version.as_deref(), Some("1.10.0"));

    // Repeat import is skipped via the stamp file.
    let second = import_room_db_json(&data_dir, &legacy_db).unwrap();
    assert_eq!(second["already_imported"], true);
    assert_eq!(second["imported_records"], 0);
}

#[test]
fn legacy_room_does_not_resurrect_cleared_ignores_or_track_transient_marks() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    Connection::open(&db)
        .unwrap()
        .execute_batch(
            r#"
        UPDATE app SET ignore_version_number = NULL;
        INSERT INTO extra_app(app_id, mark_version_number) VALUES
          ('{"android_app_package":"org.fdroid.fdroid","owner":"other","repo":"other"}', '5.1'),
          ('{"android_app_package":"org.example.untracked"}', '5.2');
    "#,
        )
        .unwrap();
    let blocked = data.join("migration-reports");
    write_file(&blocked, "not a directory");
    assert!(import_room_db_json(&data, &db).is_err());
    fs::remove_file(blocked).unwrap();
    let result = import_room_db_json(&data, &db).unwrap();
    assert_eq!(result["apps"].as_array().unwrap().len(), 1);
    assert!(result["apps"][0]["pin_version"].is_null());
    assert!(result["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == "legacy.missing_definition"));
    assert_eq!(
        result["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|w| w["code"] == "legacy.skipped_extra_app")
            .count(),
        3
    );
}

const FDROID: &str = "6a6d590b-1809-41bf-8ce3-7e3f6c8da945";
const GITHUB: &str = "fd9b2602-62c5-4d55-bd1e-0d6537714ca0";

fn enable_fixture_hubs(path: &Path, uuids: &[&str]) {
    let conn = Connection::open(path).unwrap();
    for uuid in uuids {
        conn.execute(
            "INSERT INTO hub(uuid, hub_config, auth, ignore_app_id_list, user_ignore_app_id_list) VALUES (?1, '{}', '{}', '[]', '[]')",
            [*uuid],
        )
        .unwrap();
    }
}

#[test]
fn legacy_room_restores_provider_packages_offline_without_grants_or_overwriting_edits() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    enable_fixture_hubs(
        &db,
        &[
            FDROID,
            GITHUB,
            "65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa",
            "1c010cc9-cff8-4461-8993-a86cd190d377",
        ],
    );
    Connection::open(&db).unwrap().execute_batch(r#"
        UPDATE app SET enable_hub_list = '6a6d590b-1809-41bf-8ce3-7e3f6c8da945 65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa';
        INSERT INTO app(name, app_id, cloud_config) VALUES
          ('AlpineTerm', '{"android_app_package":"xeffyr.alpine.term","owner":"xeffyr","repo":"alpine-term"}', '{"base_hub_uuid":"fd9b2602-62c5-4d55-bd1e-0d6537714ca0"}'),
          ('Module', '{"android_magisk_module":"zygisk-test"}', '{"base_hub_uuid":"fd9b2602-62c5-4d55-bd1e-0d6537714ca0","info":{"url":"https://github.com/example/module/"}}');
        INSERT INTO app(name, app_id, enable_hub_list) VALUES
          ('LessPass', '{"android_app_package":"com.lesspass.android"}', '65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa'),
          ('Cool', '{"android_app_package":"com.coolapk.market"}', '1c010cc9-cff8-4461-8993-a86cd190d377'),
          ('Invalid', '{"android_app_package":"../outside"}', '1c010cc9-cff8-4461-8993-a86cd190d377');
    "#).unwrap();
    let result = import_room_db_json(&data, &db).unwrap();
    assert_eq!(result["imported_records"], 5);
    let local = data.join("repo/local");
    for (id, module) in [
        ("android/org.fdroid.fdroid", "fdroid_android"),
        ("android/xeffyr.alpine.term", "github_android_apk"),
        ("android/com.lesspass.android", "google_play_android_apk"),
        ("android/com.coolapk.market", "coolapk_android_apk"),
        ("magisk/zygisk-test", "github_magisk_module"),
    ] {
        let entry = world::show(&data, id).unwrap();
        assert_eq!(entry.resolved_repository.as_deref(), Some("local"));
        let script = fs::read_to_string(local.join(id).join("9999.lua")).unwrap();
        assert!(script.contains(module), "{script}");
    }
    #[cfg(feature = "lua")]
    {
        let report = getter_core::diagnostics::validate_repository_path(&local);
        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 5);
        let snapshot = getter_operations::startup::startup(
            &data,
            getter_core::autogen::InstalledInventory::new(vec![]),
        )
        .unwrap();
        let term = snapshot
            .apps
            .iter()
            .find(|p| p.package_id == "android/xeffyr.alpine.term")
            .unwrap();
        assert_eq!(term.name.as_deref(), Some("AlpineTerm"));
        assert_eq!(
            term.installed_target.as_ref().unwrap().id,
            "xeffyr.alpine.term"
        );
        assert!(term
            .diagnostics
            .iter()
            .any(|d| d.code == getter_operations::permissions::PERMISSION_REQUIRED_CODE));
    }
    let script = local.join("android/org.fdroid.fdroid/9999.lua");
    let multi = fs::read_to_string(&script).unwrap();
    assert!(multi.find("fdroid_android").unwrap() < multi.find("google_play_android_apk").unwrap());
    getter_operations::startup::bootstrap_data_dir(&data).unwrap();
    let grants = fs::read_to_string(data.join("etc/permissions")).unwrap();
    assert!(grants
        .lines()
        .all(|l| l.trim().is_empty() || l.trim().starts_with('#')));
    fs::write(&script, "-- user edit").unwrap();
    assert_eq!(
        import_room_db_json(&data, &db).unwrap()["already_imported"],
        true
    );
    assert_eq!(fs::read_to_string(script).unwrap(), "-- user edit");
    assert_eq!(
        fs::read_to_string(data.join("etc/permissions")).unwrap(),
        grants
    );
}

#[cfg(feature = "lua")]
#[test]
fn legacy_room_startup_matches_inventory_twice_without_cache_or_grants() {
    use getter_core::autogen::{InstalledInventory, InstalledInventoryItem};
    use getter_operations::permissions::PERMISSION_REQUIRED_CODE;
    use getter_operations::startup::{startup, UpdateStatus};

    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    enable_fixture_hubs(&db, &[FDROID]);
    Connection::open(&db).unwrap().execute_batch(r#"
        INSERT INTO app(name, app_id) VALUES ('Absent', '{"android_app_package":"org.example.absent"}');
        UPDATE app SET enable_hub_list = '6a6d590b-1809-41bf-8ce3-7e3f6c8da945';
    "#).unwrap();
    import_room_db_json(&data, &db).unwrap();
    let inventory = InstalledInventory::new(vec![InstalledInventoryItem::AndroidPackage {
        package_name: "org.fdroid.fdroid".into(),
        label: Some("Device label".into()),
        version_name: Some("1.9.0".into()),
        version_code: Some(19),
    }]);
    for _ in 0..2 {
        let snapshot = startup(&data, inventory.clone()).unwrap();
        assert_eq!(snapshot.update_count, 0);
        assert_eq!(snapshot.apps.len(), 2);
        let app = |id: &str| snapshot.apps.iter().find(|p| p.package_id == id).unwrap();
        let installed = app("android/org.fdroid.fdroid");
        assert_eq!(installed.name.as_deref(), Some("F-Droid"));
        assert_eq!(
            installed.installed_target.as_ref().unwrap().id,
            "org.fdroid.fdroid"
        );
        assert_eq!(installed.installed_version.as_deref(), Some("1.9.0"));
        assert!(installed.favorite);
        assert_eq!(installed.pin_version.as_deref(), Some("1.10.0"));
        assert_eq!(
            installed.effective_installed_version.as_deref(),
            Some("1.10.0")
        );
        assert_eq!(installed.update_status, UpdateStatus::NoCandidates);
        let absent = app("android/org.example.absent");
        assert_eq!(absent.name.as_deref(), Some("Absent"));
        assert_eq!(absent.installed_version, None);
        assert_eq!(absent.update_status, UpdateStatus::NotInstalled);
        assert!(!absent.favorite);
        assert_eq!(absent.pin_version, None);
        for item in [installed, absent] {
            assert!(item.latest_version.is_none());
            assert!(item.warning.free_network);
            assert!(item
                .diagnostics
                .iter()
                .any(|d| d.code == PERMISSION_REQUIRED_CODE));
        }
    }
}

#[test]
fn legacy_room_keeps_cloud_project_on_its_source_and_respects_exclusions() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    enable_fixture_hubs(
        &db,
        &[FDROID, GITHUB, "a84e2fbe-1478-4db5-80ae-75d00454c7eb"],
    );
    Connection::open(&db).unwrap().execute_batch(r#"
        INSERT INTO hub(uuid, hub_config, auth, ignore_app_id_list, user_ignore_app_id_list)
          VALUES ('65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa', '{}', '{}', '[]', '[{"android_app_package":"org.fdroid.fdroid"}]');
        UPDATE app SET enable_hub_list = '6a6d590b-1809-41bf-8ce3-7e3f6c8da945 65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa fd9b2602-62c5-4d55-bd1e-0d6537714ca0 a84e2fbe-1478-4db5-80ae-75d00454c7eb',
          cloud_config = '{"base_hub_uuid":"a84e2fbe-1478-4db5-80ae-75d00454c7eb","info":{"url":"https://gitlab.com/example/client"}}';
    "#).unwrap();
    import_room_db_json(&data, &db).unwrap();
    let script =
        fs::read_to_string(data.join("repo/local/android/org.fdroid.fdroid/9999.lua")).unwrap();
    assert!(script.find("gitlab_android_apk").unwrap() < script.find("fdroid_android").unwrap());
    assert!(!script.contains("google_play"));
    assert!(!script.contains("github"), "{script}");
}

#[test]
fn legacy_room_does_not_replace_an_accelerator_with_direct_github() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    enable_fixture_hubs(&db, &[GITHUB, "56fca689-47a7-496a-b290-8bd717c06960"]);
    Connection::open(&db).unwrap().execute_batch(r#"
        UPDATE app SET app_id = '{"android_app_package":"org.example.only","owner":"example","repo":"client"}',
          enable_hub_list = '56fca689-47a7-496a-b290-8bd717c06960';
        INSERT INTO app(name, app_id, enable_hub_list) VALUES
          ('Both', '{"android_app_package":"org.example.both","owner":"example","repo":"client"}',
           '56fca689-47a7-496a-b290-8bd717c06960 fd9b2602-62c5-4d55-bd1e-0d6537714ca0');
    "#).unwrap();
    let result = import_room_db_json(&data, &db).unwrap();
    assert_eq!(
        result["apps"][0]["package_resolution"],
        "missing_package_definition"
    );
    assert!(result["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == "legacy.unconverted_field"));
    let local = data.join("repo/local/android");
    assert!(!local.join("org.example.only").exists());
    let script = fs::read_to_string(local.join("org.example.both/9999.lua")).unwrap();
    assert!(script.contains("github_android_apk"));
}

#[test]
fn legacy_room_retry_does_not_publish_unrelated_staging_files_or_inherit_world_comments() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    enable_fixture_hubs(&db, &[FDROID]);
    Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE app SET enable_hub_list = '6a6d590b-1809-41bf-8ce3-7e3f6c8da945'",
            [],
        )
        .unwrap();
    getter_operations::startup::bootstrap_data_dir(&data).unwrap();
    let layout = TextStateLayout::new(&data);
    write_file(&layout.world, "# pin-version: 99\n");
    let local = data.join("repo/local");
    let stage = local.join(".metadata/legacy-room-v17.pending");
    write_file(&stage.join("1.lua"), "-- unrelated");
    assert!(import_room_db_json(&data, &db).is_err());
    assert_eq!(
        fs::read_to_string(stage.join("1.lua")).unwrap(),
        "-- unrelated"
    );
    assert!(!has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
    assert_eq!(
        fs::read_to_string(&layout.world).unwrap(),
        "# pin-version: 99\n"
    );
    fs::remove_file(stage.join("1.lua")).unwrap();
    write_file(&stage.join(".9999.lua.123.tmp"), "interrupted write");
    let result = import_room_db_json(&data, &db).unwrap();
    assert_eq!(result["apps"][0]["pin_version"], "1.10.0");
    assert_eq!(
        fs::read_dir(local.join("android/org.fdroid.fdroid"))
            .unwrap()
            .count(),
        2
    );
    assert!(!stage.exists());
}

fn interrupt_text_state_report(data: &Path, db: &Path) -> TextStateLayout {
    let layout = TextStateLayout::new(data);
    let report = text_state_report_path(&layout);
    fs::create_dir_all(&report).unwrap();
    let error = import_room_db_json(data, db).unwrap_err();
    assert!(
        error.to_string().contains("text-state-v1.report"),
        "{error}"
    );
    assert!(layout.world.is_file());
    assert!(!text_state_stamp_path(&layout).exists());
    assert!(!has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
    fs::remove_dir(report).unwrap();
    assert_eq!(fs::read_dir(&layout.migrations_dir).unwrap().count(), 0);
    layout
}

#[test]
fn legacy_room_retries_interrupted_text_state_before_first_startup() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    let original = fs::read(&db).unwrap();
    let layout = interrupt_text_state_report(&data, &db);

    let result = import_room_db_json(&data, &db).unwrap();
    assert_eq!(result["imported_records"], 1);
    assert!(text_state_stamp_path(&layout).is_file());
    assert!(has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
    assert_eq!(
        import_room_db_json(&data, &db).unwrap()["already_imported"],
        true
    );
    for _ in 0..2 {
        let snapshot = getter_operations::startup::startup(
            &data,
            getter_core::autogen::InstalledInventory::new(vec![]),
        )
        .unwrap();
        assert_eq!(snapshot.apps.len(), 1);
        assert_eq!(snapshot.apps[0].package_id, "android/org.fdroid.fdroid");
        assert!(snapshot.apps[0].favorite);
        assert_eq!(snapshot.apps[0].pin_version.as_deref(), Some("1.10.0"));
    }
    assert_eq!(fs::read(db).unwrap(), original);
}

#[test]
fn legacy_room_retry_refuses_hand_edited_text_state_before_any_write() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    let layout = interrupt_text_state_report(&data, &db);
    fs::remove_file(&layout.repos_conf).unwrap();
    let edited = "# keep this edit\nandroid/org.example.user\n";
    fs::write(&layout.world, edited).unwrap();
    let error = import_room_db_json(&data, &db).unwrap_err();
    assert!(error.to_string().contains("world"), "{error}");
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), edited);
    assert!(!layout.repos_conf.exists());
    assert!(!text_state_stamp_path(&layout).exists());
    assert!(!has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
}

#[test]
fn legacy_room_failed_report_retries_without_replacing_new_state_or_duplicating_packages() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    enable_fixture_hubs(&db, &[FDROID]);
    Connection::open(&db)
        .unwrap()
        .execute_batch(
            r#"
        UPDATE app SET enable_hub_list = '6a6d590b-1809-41bf-8ce3-7e3f6c8da945';
        INSERT INTO app(name, app_id, star, ignore_version_number) VALUES
            ('Other', '{"android_app_package":"org.example.app"}', 1, '1.2.3');
    "#,
        )
        .unwrap();
    let original = fs::read(&db).unwrap();
    let layout = TextStateLayout::new(&data);
    getter_operations::startup::bootstrap_data_dir(&data).unwrap();
    write_file(
        &layout.set_path("disabled"),
        "# pin-version: 9\nandroid/org.example.app\n",
    );
    let blocked = data.join("migration-reports");
    fs::write(&blocked, "not a directory").unwrap();
    assert!(import_room_db_json(&data, &db).is_err());
    assert!(!has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
    fs::remove_file(blocked).unwrap();
    let script = data.join("repo/local/android/org.fdroid.fdroid/9999.lua");
    assert!(script.is_file());
    fs::write(&script, "-- user revision").unwrap();
    write_file(
        &layout.world,
        "# pin-version: 99\nandroid/org.fdroid.fdroid::local\n",
    );
    let result = import_room_db_json(&data, &db).unwrap();
    assert_eq!(result["apps"].as_array().unwrap().len(), 2);
    let saved = world::show(&data, "android/org.example.app").unwrap();
    assert_eq!(saved.pin_version.as_deref(), Some("9"));
    assert_eq!(
        fs::read_to_string(layout.set_path("disabled")).unwrap(),
        "# pin-version: 9\nandroid/org.example.app\n"
    );
    assert_eq!(fs::read_to_string(script).unwrap(), "-- user revision");
    assert_eq!(
        world::show(&data, "android/org.fdroid.fdroid")
            .unwrap()
            .pin_version
            .as_deref(),
        Some("99")
    );
    assert_eq!(fs::read(db).unwrap(), original);
    assert!(has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
}

#[test]
fn legacy_room_import_still_honors_legacy_main_db_migration_record() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join("getter");
    fs::create_dir_all(&data_dir).unwrap();
    let db = MainDb::open(data_dir.join("main.db")).unwrap();
    db.insert_migration_record(LEGACY_ROOM_MIGRATION_ID, "legacy-room-db", r#"{"ok":true}"#)
        .unwrap();

    let legacy_db = temp.path().join("legacy.db");
    fs::write(&legacy_db, b"should never be read").unwrap();

    let result = import_room_db_json(&data_dir, &legacy_db).unwrap();
    assert_eq!(result["already_imported"], true);
    assert_eq!(result["imported_records"], 0);
    let layout = TextStateLayout::new(&data_dir);
    let stamp = layout.migrations_dir.join(LEGACY_ROOM_MIGRATION_ID);
    assert!(stamp.is_file());

    // A user who already migrated text state may have only the SQL completion record.
    fs::remove_file(&stamp).unwrap();
    let report = layout.migrations_dir.join("legacy-room-v17.report");
    write_file(&report, "existing report");
    write_file(
        &layout.world,
        "# pin-version: 42\nandroid/org.example.edited\n",
    );
    let retry = import_room_db_json(&data_dir, &legacy_db).unwrap();
    assert_eq!(retry["already_imported"], true);
    assert_eq!(retry["apps"][0]["pin_version"], "42");
    assert!(stamp.is_file());
    assert_eq!(fs::read_to_string(report).unwrap(), "existing report");
}

#[test]
fn world_set_pin_version_round_trip_preserves_annotations_and_obeys_t7() {
    let temp = tempfile::tempdir().unwrap();
    let layout = seed_world_fixture(temp.path());
    let mask_before = fs::read_to_string(&layout.package_mask).unwrap();

    // Reject invalid pin versions without mutating world.
    let world_before = fs::read_to_string(&layout.world).unwrap();
    for bad in ["", "1.0 2.0", "1.0\n2.0", "1.0\t2.0", "1.0\r2.0"] {
        assert!(
            matches!(
                world::set_pin_version(temp.path(), "android/app/org.fdroid.fdroid", Some(bad)),
                Err(WorldOperationError::InvalidPinVersion(_))
            ),
            "expected InvalidPinVersion for {bad:?}"
        );
    }
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), world_before);

    // Reject untracked / missing atom cleanly.
    assert!(matches!(
        world::set_pin_version(temp.path(), "android/com.example.untracked", Some("1.0.0")),
        Err(WorldOperationError::NotFound(_))
    ));

    // Update pin on world entry, preserving comments, blank lines, order, tags, and note.
    let pinned =
        world::set_pin_version(temp.path(), "android/app/org.fdroid.fdroid", Some("1.2.0"))
            .unwrap();
    assert_eq!(pinned.pin_version.as_deref(), Some("1.2.0"));
    assert_eq!(pinned.tags, vec!["favorite", "store"]);
    assert_eq!(pinned.note.as_deref(), Some("primary store"));

    let world_text = fs::read_to_string(&layout.world).unwrap();
    assert!(world_text.contains("# header comment\n\n# opaque before fdroid\n"));
    assert!(world_text.contains(
        "# tags: favorite, store\n# note: primary store\n# pin-version: 1.2.0\nandroid/app/org.fdroid.fdroid"
    ));
    assert!(world_text.contains(
        "# unbound duplicate check stays untouched\nandroid/com.example.missing::official"
    ));
    assert_eq!(
        fs::read_to_string(&layout.package_mask).unwrap(),
        mask_before
    );
    assert!(!temp.path().join("main.db").exists());

    // T7: actual 1.0.0, pin 1.2.0 (from # pin-version:), upstream 1.3.0 must still notify 1.3.0.
    let update = getter_core::update::check_updates_offline(
        "android/app/org.fdroid.fdroid".parse().unwrap(),
        Some("1.0.0".to_owned()),
        vec![
            getter_core::UpdateCandidate {
                version: "1.1.0".to_owned(),
                version_code: None,
                changelog: None,
                channel: None,
                source: None,
                artifacts: vec![getter_core::UpdateArtifact {
                    name: "app.apk".to_owned(),
                    url: "https://example.invalid/1.1.0.apk".to_owned(),
                    content_type: None,
                    file_name: Some("app.apk".to_owned()),
                    sha256: None,
                    checksum_url: None,
                    size: None,
                    manual_only: false,
                    source: None,
                }],
                install: None,
                depends: Vec::new(),
            },
            getter_core::UpdateCandidate {
                version: "1.3.0".to_owned(),
                version_code: None,
                changelog: None,
                channel: None,
                source: None,
                artifacts: vec![getter_core::UpdateArtifact {
                    name: "app.apk".to_owned(),
                    url: "https://example.invalid/1.3.0.apk".to_owned(),
                    content_type: None,
                    file_name: Some("app.apk".to_owned()),
                    sha256: None,
                    checksum_url: None,
                    size: None,
                    manual_only: false,
                    source: None,
                }],
                install: None,
                depends: Vec::new(),
            },
        ],
        getter_core::update::UpdateSelectionPolicy {
            pin_version: pinned.pin_version.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        update.status,
        getter_core::update::UpdateCheckStatus::UpdateAvailable
    );
    assert_eq!(update.effective_local_version.as_deref(), Some("1.2.0"));
    assert_eq!(update.selected.unwrap().candidate.version, "1.3.0");

    // Clear pin on world entry, preserving tags and note.
    let unpinned =
        world::set_pin_version(temp.path(), "android/app/org.fdroid.fdroid", None).unwrap();
    assert!(unpinned.pin_version.is_none());
    assert_eq!(unpinned.tags, vec!["favorite", "store"]);
    assert_eq!(unpinned.note.as_deref(), Some("primary store"));
    assert!(!fs::read_to_string(&layout.world)
        .unwrap()
        .contains("# pin-version:"));

    // Pin and unpin on a set entry (sets/disabled).
    let set_pinned =
        world::set_pin_version(temp.path(), "android/com.example.disabled", Some("0.9.5")).unwrap();
    assert_eq!(set_pinned.pin_version.as_deref(), Some("0.9.5"));
    assert_eq!(set_pinned.tags, vec!["old"]);
    assert_eq!(set_pinned.note.as_deref(), Some("kept disabled"));

    let set_unpinned =
        world::set_pin_version(temp.path(), "android/com.example.disabled", None).unwrap();
    assert!(set_unpinned.pin_version.is_none());
    assert_eq!(set_unpinned.tags, vec!["old"]);
    assert_eq!(set_unpinned.note.as_deref(), Some("kept disabled"));
}

#[test]
fn legacy_room_rebuilds_unpublished_world_from_current_state() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let db = temp.path().join("legacy.db");
    create_fixture_legacy_room_db(&db, 17);
    getter_operations::startup::bootstrap_data_dir(&data).unwrap();
    let layout = TextStateLayout::new(&data);
    let staged = layout.world.with_file_name(".world.legacy-room-v17");
    let pending = layout.migrations_dir.join("legacy-room-v17.pending");
    // Simulate interruption between writing the receipt and renaming world.
    write_file(&staged, "android/org.example.stale\n");
    write_file(
        &pending,
        r#"{"imported_records":1,"source_counts":{},"warnings":[]}"#,
    );
    write_file(&layout.world, "# edited\nandroid/org.example.user\n");
    let result = import_room_db_json(&data, &db).unwrap();
    assert_eq!(result["apps"].as_array().unwrap().len(), 2);
    let world = fs::read_to_string(&layout.world).unwrap();
    assert!(world.starts_with("# edited\nandroid/org.example.user\n"));
    assert!(world.contains("android/org.fdroid.fdroid"));
    assert!(!staged.exists());
    assert!(!pending.exists());
    assert!(has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID));
}

#[test]
fn legacy_room_retries_only_reports_and_stamp_after_world_publication() {
    let original = "# before import\n";
    for (failure, edited, remaining) in [
        ("reports", "android/org.example.other\n", 1),
        ("reports", "", 0),
        ("reports", original, 0),
        ("mirror", "", 0),
        ("stamp", original, 0),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("getter");
        let db = temp.path().join("legacy.db");
        create_fixture_legacy_room_db(&db, 17);
        Connection::open(&db).unwrap().execute_batch(
            r#"INSERT INTO app(name, app_id) VALUES ('Other', '{"android_app_package":"org.example.other"}');"#,
        ).unwrap();
        getter_operations::startup::bootstrap_data_dir(&data).unwrap();
        let layout = TextStateLayout::new(&data);
        write_file(&layout.world, original);
        let stamp = layout.migrations_dir.join(LEGACY_ROOM_MIGRATION_ID);
        let pending = stamp.with_extension("pending");
        let mirror = stamp.with_extension("report");
        let reports = data.join("migration-reports");
        match failure {
            "reports" => fs::write(&reports, "blocked"),
            "mirror" => fs::create_dir(&mirror),
            _ => fs::create_dir(&stamp),
        }
        .unwrap();
        assert!(import_room_db_json(&data, &db).is_err());
        assert!(!stamp.is_file());
        let published = fs::read_to_string(&layout.world).unwrap();
        assert!(published.contains("android/org.fdroid.fdroid"));
        assert!(published.contains("android/org.example.other"));
        let receipt = fs::read_to_string(&pending).unwrap();
        assert!(!receipt.contains("org.fdroid.fdroid"));
        assert!(!receipt.contains(temp.path().to_str().unwrap()));
        fs::write(&layout.world, edited).unwrap();
        fs::remove_file(&db).unwrap();
        match failure {
            "reports" => fs::remove_file(reports),
            "mirror" => fs::remove_dir(&mirror),
            _ => fs::remove_dir(&stamp),
        }
        .unwrap();
        let result = import_room_db_json(&data, &db).unwrap();
        assert_eq!(result["apps"].as_array().unwrap().len(), remaining);
        assert_eq!(result["imported_records"], 2);
        assert_eq!(result["source_counts"]["app_rows"], 2);
        let report: Value = serde_json::from_slice(&fs::read(mirror).unwrap()).unwrap();
        assert_eq!(report["tracked_records"], remaining);
        assert_eq!(report["warnings"], result["warnings"]);
        assert!(stamp.is_file());
        assert!(!pending.exists());
        assert!(!layout
            .world
            .with_file_name(".world.legacy-room-v17")
            .exists());
        let snapshot = getter_operations::startup::startup(
            &data,
            getter_core::autogen::InstalledInventory::new(vec![]),
        )
        .unwrap();
        assert_eq!(snapshot.apps.len(), remaining);
        assert_eq!(fs::read_to_string(&layout.world).unwrap(), edited);
    }
}

#[test]
fn legacy_room_sqlite_failure_report_omits_private_path() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("private-directory/legacy.db");
    let error = import_room_db_json(&temp.path().join("getter"), &db).unwrap_err();
    assert_eq!(error.code(), "migration.invalid_db");
    let report = fs::read_to_string(error.report_path().unwrap()).unwrap();
    assert!(!report.contains("private-directory"));
    assert!(!report.contains("legacy.db"));
}

#[test]
fn world_version_rules_rpc_round_trip_and_clears() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("getter");
    let layout = getter_storage::text_state::TextStateLayout::new(&data);
    fs::create_dir_all(layout.world.parent().unwrap()).unwrap();
    fs::write(&layout.world, "android/org.example.app\n").unwrap();

    let set_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "world.version_rules",
        "params": {
            "atom": "android/org.example.app",
            "invalid_version_regex": "SDK \\d+",
            "include_version_regex": "beta"
        }
    })
    .to_string();
    let set_resp: Value =
        serde_json::from_str(&getter_operations::handle_json_rpc_at(&data, &set_req)).unwrap();
    assert_eq!(set_resp["result"]["invalid_version_regex"], "SDK \\d+");
    assert_eq!(set_resp["result"]["include_version_regex"], "beta");

    let show_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "world.show",
        "params": { "atom": "android/org.example.app" }
    })
    .to_string();
    let show_resp: Value =
        serde_json::from_str(&getter_operations::handle_json_rpc_at(&data, &show_req)).unwrap();
    assert_eq!(show_resp["result"]["invalid_version_regex"], "SDK \\d+");
    assert_eq!(show_resp["result"]["include_version_regex"], "beta");

    let clear_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "world.version_rules",
        "params": {
            "atom": "android/org.example.app",
            "invalid_version_regex": null,
            "include_version_regex": null
        }
    })
    .to_string();
    let clear_resp: Value =
        serde_json::from_str(&getter_operations::handle_json_rpc_at(&data, &clear_req)).unwrap();
    assert!(clear_resp["result"]["invalid_version_regex"].is_null());
    assert!(clear_resp["result"]["include_version_regex"].is_null());
}
