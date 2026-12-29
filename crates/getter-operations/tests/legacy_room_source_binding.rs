use getter_core::autogen::InstalledInventory;
use getter_core::repository::LUA_API_SHEBANG_V1;
use getter_operations::legacy_room::import_room_db_json;
use getter_operations::startup::{bootstrap_data_dir, startup};
use getter_operations::world;
use getter_storage::text_state::TextStateLayout;
use rusqlite::Connection;
use std::fs;
use std::path::Path;

const FDROID: &str = "6a6d590b-1809-41bf-8ce3-7e3f6c8da945";
const PLAY: &str = "65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa";

fn fixture(db: &Path, rows: &[(&str, &str)]) {
    let conn = Connection::open(db).unwrap();
    conn.execute_batch(&format!(
        r#"PRAGMA user_version = 17;
        CREATE TABLE app(id INTEGER PRIMARY KEY, name TEXT, app_id TEXT, enable_hub_list TEXT,
            ignore_version_number TEXT, star INTEGER, cloud_config TEXT,
            invalid_version_number_field_regex TEXT, include_version_number_field_regex TEXT);
        CREATE TABLE hub(uuid TEXT, user_ignore_app_id_list TEXT, ignore_app_id_list TEXT, sort_point INTEGER);
        INSERT INTO hub VALUES ('{FDROID}', '[{{"android_app_package":"org.example.excluded"}}]', '[]', 0);"#
    ))
    .unwrap();
    for (name, hubs) in rows {
        let id = format!(r#"{{"android_app_package":"org.example.{name}"}}"#);
        conn.execute(
            "INSERT INTO app(name, app_id, enable_hub_list, star, ignore_version_number) VALUES (?, ?, ?, 1, '3')",
            [*name, &id, *hubs],
        )
        .unwrap();
    }
}

fn package(data: &Path, repo: &str, name: &str, module: &str) {
    let id = format!("org.example.{name}");
    let dir = data.join(format!("repo/{repo}/android/{id}"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("metadata.jsonc"),
        format!(r#"{{"type":"android:app","android":{{"package_name":"{id}"}}}}"#),
    )
    .unwrap();
    fs::write(
        dir.join("9999.lua"),
        format!("{LUA_API_SHEBANG_V1}\nreturn require(\"luaclass.{module}\").package {{ package_name = \"{id}\" }}\n"),
    )
    .unwrap();
}

#[test]
fn removed_and_excluded_sources_stay_missing_across_sync_and_two_startups() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let db = data.join("legacy.db");
    fixture(
        &db,
        &[
            ("both", &format!("{PLAY} {FDROID}")),
            ("play", PLAY),
            ("fdroid", FDROID),
            ("excluded", FDROID),
            ("compatible", FDROID),
        ],
    );
    bootstrap_data_dir(data).unwrap();
    let layout = TextStateLayout::new(data);
    fs::write(
        &layout.repos_conf,
        "[official]\npriority = 100\n[override]\npriority = 200\n",
    )
    .unwrap();
    package(data, "override", "fdroid", "fdroid_android");
    let modules = data.join("repo/override/luaclass");
    fs::create_dir(&modules).unwrap();
    fs::write(modules.join("fdroid_android.lua"), "error('override')").unwrap();
    for name in ["both", "play", "fdroid"] {
        package(data, "official", name, "google_play_android_apk");
    }
    package(data, "official", "compatible", "fdroid_android");
    let result = import_room_db_json(data, &db).unwrap();
    assert_eq!(
        result["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|warning| warning["code"] == "legacy.missing_definition")
            .count(),
        2
    );
    assert!(!fs::read_to_string(&layout.repos_conf)
        .unwrap()
        .contains("legacy-room-missing"));
    assert!(!data.join("repo/legacy-room-missing").exists());
    for name in ["both", "fdroid"] {
        let script = fs::read_to_string(
            data.join(format!("repo/local/android/org.example.{name}/9999.lua")),
        )
        .unwrap();
        assert!(script.contains("fdroid_android"));
        assert!(!script.contains("google_play"));
    }
    for pass in 0..2 {
        if pass == 1 {
            package(data, "official", "excluded", "fdroid_android");
        }
        let snapshot = startup(data, InstalledInventory::new(vec![])).unwrap();
        let entries = world::list(data, None, None).unwrap().entries;
        assert_eq!(entries.len(), 5);
        for (name, repo) in [
            ("both", Some("local")),
            ("fdroid", Some("local")),
            ("compatible", Some("official")),
            ("play", None),
            ("excluded", None),
        ] {
            let id = format!("android/org.example.{name}");
            let entry = entries.iter().find(|e| e.package_id == id).unwrap();
            let app = snapshot.apps.iter().find(|a| a.package_id == id).unwrap();
            assert_eq!(entry.resolved_repository.as_deref(), repo);
            assert_eq!(app.repository_id.as_deref(), repo);
            assert!(app.favorite);
            assert_eq!(app.pin_version.as_deref(), Some("3"));
            if repo.is_none() {
                assert_eq!(entry.repository.as_deref(), Some("legacy-room-missing"));
                #[cfg(feature = "lua")]
                assert!(app
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "startup.package_missing"));
            }
        }
    }
}

#[test]
fn local_conflict_preserves_user_script_and_avoids_configured_missing_alias() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let db = data.join("legacy.db");
    fixture(&db, &[("conflict", FDROID)]);
    bootstrap_data_dir(data).unwrap();
    let layout = TextStateLayout::new(data);
    let config = "[local]\npriority = 100\n[legacy-room-missing]\npriority = 10\n";
    fs::write(&layout.repos_conf, config).unwrap();
    package(
        data,
        "legacy-room-missing",
        "conflict",
        "google_play_android_apk",
    );
    package(data, "local", "conflict", "fdroid_android");
    let script = data.join("repo/local/android/org.example.conflict/9999.lua");
    let edited = format!(
        "{}\nerror('user code')\n",
        fs::read_to_string(&script).unwrap()
    );
    fs::write(&script, &edited).unwrap();
    let result = import_room_db_json(data, &db).unwrap();
    assert_eq!(
        result["apps"][0]["package_resolution"],
        "missing_package_definition"
    );
    let entry = world::show(data, "android/org.example.conflict").unwrap();
    assert_eq!(entry.repository.as_deref(), Some("legacy-room-missing-1"));
    assert_eq!(entry.resolved_repository, None);
    assert_eq!(fs::read_to_string(script).unwrap(), edited);
    assert_eq!(fs::read_to_string(layout.repos_conf).unwrap(), config);
}

#[test]
fn unconfigured_binding_does_not_inherit_same_id_autogen() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let db = data.join("legacy.db");
    fixture(&db, &[("only", PLAY)]);
    bootstrap_data_dir(data).unwrap();
    let layout = TextStateLayout::new(data);
    fs::write(&layout.world, "android/org.example.unbound\n").unwrap();
    let autogen = "android/org.example.unbound\nandroid/org.example.only\n";
    fs::write(layout.set_path("autogen"), autogen).unwrap();
    for _ in 0..2 {
        let result = import_room_db_json(data, &db).unwrap();
        let apps = result["apps"].as_array().unwrap();
        assert_eq!(apps[0]["package_resolution"], "generate_local_package");
        assert_eq!(apps[1]["repository_id"], "legacy-room-missing");
        assert_eq!(apps[1]["package_resolution"], "missing_package_definition");
        assert_eq!(apps[1]["pin_version"], "3");
    }
    assert_eq!(
        fs::read_to_string(layout.set_path("autogen")).unwrap(),
        autogen
    );
}

#[cfg(unix)]
#[test]
fn unchanged_failed_read_back_cannot_finish_on_retry() {
    for edit in [
        None,
        Some(""),
        Some("# pin-version: 9\nandroid/org.example.only\n"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path();
        let db = data.join("legacy.db");
        fixture(&db, &[("only", PLAY)]);
        bootstrap_data_dir(data).unwrap();
        let layout = TextStateLayout::new(data);
        let disabled = layout.set_path("disabled");
        fs::remove_file(&disabled).unwrap();
        // The published atom becomes disabled only after the world rename.
        std::os::unix::fs::symlink(&layout.world, &disabled).unwrap();
        let stamp = layout.migrations_dir.join("legacy-room-v17");
        for _ in 0..2 {
            let error = import_room_db_json(data, &db).unwrap_err();
            assert!(error
                .to_string()
                .contains("legacy import read-back mismatch"));
            assert!(!stamp.exists());
            let receipt = fs::read_to_string(stamp.with_extension("pending")).unwrap();
            assert!(!receipt.contains("org.example.only"));
        }
        fs::remove_file(disabled).unwrap();
        fs::remove_file(&db).unwrap();
        match edit {
            Some("") => fs::remove_file(&layout.world).unwrap(),
            Some(text) => fs::write(&layout.world, text).unwrap(),
            None => (),
        }
        let result = import_room_db_json(data, &db).unwrap();
        match edit {
            Some("") => assert!(result["apps"].as_array().unwrap().is_empty()),
            Some(_) => assert_eq!(result["apps"][0]["pin_version"], "9"),
            None => assert_eq!(result["apps"][0]["enabled"], true),
        }
        assert!(stamp.is_file());
    }
}

#[cfg(unix)]
#[test]
fn retry_still_checks_each_unchanged_import_after_world_edits() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let db = data.join("legacy.db");
    fixture(&db, &[("one", PLAY), ("two", PLAY)]);
    bootstrap_data_dir(data).unwrap();
    let layout = TextStateLayout::new(data);
    let disabled = layout.set_path("disabled");
    fs::remove_file(&disabled).unwrap();
    std::os::unix::fs::symlink(&layout.world, &disabled).unwrap();
    let stamp = layout.migrations_dir.join("legacy-room-v17");
    let assert_mismatch = || {
        let error = import_room_db_json(data, &db).unwrap_err();
        assert!(error
            .to_string()
            .contains("legacy import read-back mismatch"));
        assert!(!stamp.exists());
    };
    assert_mismatch();
    fs::remove_file(&db).unwrap();
    let original = fs::read_to_string(&layout.world).unwrap();
    for suffix in ["# unrelated note\n", "android/org.example.other\n"] {
        fs::write(&layout.world, format!("{original}{suffix}")).unwrap();
        assert_mismatch();
    }
    let mut edited =
        getter_storage::text_state::WorldDocument::parse(&layout.world, &original).unwrap();
    let mut deleted = edited.clone();
    deleted.remove_entry(0).unwrap();
    fs::write(&layout.world, deleted.to_text()).unwrap();
    assert_mismatch();
    edited.set_pin_version(0, Some("9")).unwrap();
    fs::write(&layout.world, edited.to_text()).unwrap();
    assert_mismatch();
    edited.remove_entry(1).unwrap();
    fs::write(&layout.world, edited.to_text()).unwrap();
    let result = import_room_db_json(data, &db).unwrap();
    assert_eq!(result["apps"].as_array().unwrap().len(), 1);
    assert_eq!(result["apps"][0]["pin_version"], "9");
    assert_eq!(fs::read_to_string(&layout.world).unwrap(), edited.to_text());
    assert!(stamp.is_file());
}

#[test]
fn registering_the_placeholder_does_not_rebind_an_imported_package() {
    use getter_operations::text_state_store::upsert_repository;
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let db = data.join("legacy.db");
    fixture(&db, &[("only", PLAY)]);
    bootstrap_data_dir(data).unwrap();
    let layout = TextStateLayout::new(data);
    let register = |alias: &str, name: &str| {
        package(data, alias, name, "google_play_android_apk");
        upsert_repository(
            data,
            &alias.parse().unwrap(),
            Some(&data.join("repo").join(alias)),
            None,
            None,
            false,
        )
        .unwrap();
    };
    register("legacy-room-missing", "user");
    fs::write(
        &layout.world,
        "android/org.example.user::legacy-room-missing\n",
    )
    .unwrap();
    let reports = data.join("migration-reports");
    fs::write(&reports, "blocked").unwrap();
    assert!(import_room_db_json(data, &db).is_err());
    let published = fs::read_to_string(&layout.world).unwrap();
    register("legacy-room-missing-1", "only");
    let id = "android/org.example.only";
    assert_eq!(world::show(data, id).unwrap().resolved_repository, None);
    fs::remove_file(reports).unwrap();
    let stamp = layout.migrations_dir.join("legacy-room-v17");
    fs::create_dir(&stamp).unwrap();
    assert!(import_room_db_json(data, &db).is_err());
    assert_eq!(world::show(data, id).unwrap().resolved_repository, None);
    fs::remove_dir(&stamp).unwrap();
    import_room_db_json(data, &db).unwrap();
    assert!(!fs::read_to_string(stamp).unwrap().contains(id));
    for _ in 0..2 {
        let snapshot = startup(data, InstalledInventory::new(vec![])).unwrap();
        assert_eq!(
            snapshot.apps[0].repository_id.as_deref(),
            Some("legacy-room-missing")
        );
        assert_eq!(snapshot.apps[1].repository_id, None);
        assert_eq!(snapshot.apps[1].name, None);
        assert_eq!(snapshot.apps[1].installed_target, None);
        assert_eq!(
            world::list(data, None, None).unwrap().entries[1].resolved_repository,
            None
        );
        let detail = world::show(data, id).unwrap();
        assert_eq!(detail.resolved_repository, None);
        assert_eq!(detail.package_resolution, "missing_package_definition");
        assert_eq!(fs::read_to_string(&layout.world).unwrap(), published);
    }
    #[cfg(feature = "lua")]
    {
        let error = getter_operations::app::check_app(
            &mut getter_core::runtime::GetterRuntime::new(),
            data,
            InstalledInventory::new(vec![]),
            &id.parse().unwrap(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("rebind"), "{error}");
    }
    register("verified", "only");
    fs::write(
        &layout.world,
        published.replace("::legacy-room-missing-1", "::verified"),
    )
    .unwrap();
    let snapshot = startup(data, InstalledInventory::new(vec![])).unwrap();
    assert_eq!(snapshot.apps[1].repository_id.as_deref(), Some("verified"));
    #[cfg(feature = "lua")]
    assert!(snapshot.apps[1].installed_target.is_some());
    assert_eq!(
        world::show(data, id)
            .unwrap()
            .resolved_repository
            .as_deref(),
        Some("verified")
    );
}

#[cfg(feature = "lua")]
#[test]
fn registered_runtime_respects_room_sources_before_evaluating_static_packages() {
    use getter_core::runtime::GetterRuntime;
    use getter_operations::runtime::issue_action_from_registered_package_json;
    use getter_storage::MainDb;
    use serde_json::json;

    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let legacy = data.join("legacy.db");
    fixture(&legacy, &[("missing", PLAY), ("bound", FDROID)]);
    bootstrap_data_dir(data).unwrap();
    let layout = TextStateLayout::new(data);
    let db = MainDb::open_in_memory().unwrap();
    let mut runtime = GetterRuntime::new();
    let mut check = |name: &str, repo: Option<&str>| {
        let mut request = json!({"package_id": format!("android/org.example.{name}")});
        if let Some(repo) = repo {
            request["repository_id"] = json!(repo);
        }
        issue_action_from_registered_package_json(&mut runtime, data, &db, &request.to_string())
            .map(|result| result["package"]["repository"].clone())
    };
    let define = |repo: &str, name: &str| {
        let dir = data.join(format!("repo/{repo}/android/org.example.{name}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("metadata.jsonc"),
            format!(
                r#"{{"type":"android:app","android":{{"package_name":"org.example.{name}"}}}}"#
            ),
        )
        .unwrap();
        let script = r#"return package_version {
            updates = { { version = '1', artifacts = {
                { name = 'app.apk', url = 'https://example.invalid/app.apk' }
            } } }
        }"#;
        fs::write(
            dir.join("9999.lua"),
            format!("{LUA_API_SHEBANG_V1}\n{script}\n"),
        )
        .unwrap();
    };
    let other = data.join("repo/other");
    fs::write(
        &layout.repos_conf,
        format!("[other]\nlocation = {}\npriority = 999\n", other.display()),
    )
    .unwrap();
    define("other", "preview");
    fs::write(&layout.world, "android/org.example.preview::absent\n").unwrap();
    let err = check("preview", None).unwrap_err();
    assert_eq!(err.code(), "package.eval_error");
    assert!(err.to_string().contains("absent"), "{err}");
    assert_eq!(check("preview", Some("other")).unwrap(), "other");
    fs::write(&layout.world, "").unwrap();
    import_room_db_json(data, &legacy).unwrap();
    for name in ["missing", "bound"] {
        define("other", name);
    }
    define("local", "bound");
    assert_eq!(check("preview", None).unwrap(), "other");
    assert_eq!(check("bound", Some("other")).unwrap(), "other");
    for repo in [None, Some("other")] {
        let err = check("missing", repo).unwrap_err();
        assert_eq!(err.code(), "package.eval_error");
        assert!(err.to_string().contains("rebind"), "{err}");
    }
    for repo in [None, Some("local")] {
        assert_eq!(check("bound", repo).unwrap(), "local");
    }
    let world = fs::read_to_string(&layout.world).unwrap();
    fs::write(
        &layout.world,
        world.replace("::legacy-room-missing", "::other"),
    )
    .unwrap();
    assert_eq!(check("missing", None).unwrap(), "other");
}
