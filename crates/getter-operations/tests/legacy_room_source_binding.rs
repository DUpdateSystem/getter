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
