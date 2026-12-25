use getter_core::PackageId;
use getter_operations::handle_json_rpc_at;
use getter_operations::legacy_room::{import_room_db_json, LEGACY_ROOM_MIGRATION_ID};
use getter_operations::world::{self, WorldOperationError};
use getter_storage::text_state::{has_migration_stamp, TextStateLayout};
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
    assert_eq!(tracked.pin_version.as_deref(), Some("1.19.0"));

    // Repeat import is skipped via the stamp file.
    let second = import_room_db_json(&data_dir, &legacy_db).unwrap();
    assert_eq!(second["already_imported"], true);
    assert_eq!(second["imported_records"], 0);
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
                    size: None,
                }],
                install: None,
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
                    size: None,
                }],
                install: None,
            },
        ],
        getter_core::update::UpdateSelectionPolicy {
            pin_version: pinned.pin_version.clone(),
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
