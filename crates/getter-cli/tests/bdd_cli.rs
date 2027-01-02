use cucumber::{given, then, when, World as _};
use getter_storage::{StoredPackageResolution, TrackedPackageUpsert};
use rusqlite::Connection;
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

#[derive(Debug, Default, cucumber::World)]
struct CliWorld {
    temp: Option<TempDir>,
    data_dir: Option<PathBuf>,
    bundle: Option<PathBuf>,
    legacy_db: Option<PathBuf>,
    inventory: Option<PathBuf>,
    autogen_preview: Option<PathBuf>,
    update_fixture: Option<PathBuf>,
    fdroid_index: Option<PathBuf>,
    github_releases: Option<PathBuf>,
    github_commit: Option<PathBuf>,
    task_request: Option<PathBuf>,
    runtime_script: Option<PathBuf>,
    original_node_id: String,
    suggested_node_id: String,
    remembered_task_id: Option<String>,
    remembered_event_cursor: Option<u64>,
    remembered_handoff_id: Option<String>,
    fixture_repo_id: Option<String>,
    fixture_repo_path: Option<PathBuf>,
    fixture_package_id: Option<String>,
    local_artifact_server: Option<std::thread::JoinHandle<()>>,
    first_download_json: Option<Value>,
    output: Option<std::process::Output>,
    json: Option<Value>,
}

#[given("an empty getter data directory")]
fn empty_getter_data_dir(world: &mut CliWorld) {
    let temp = tempfile::tempdir().expect("create tempdir");
    let data_dir = temp.path().join("getter-data");
    world.temp = Some(temp);
    world.data_dir = Some(data_dir);
    world.json = None;
}

#[given("an initialized getter data directory")]
fn initialized_getter_data_dir(world: &mut CliWorld) {
    empty_getter_data_dir(world);
    let output = run_getter(world, ["init".to_owned()]);
    assert_success(&output);
}

#[given("a corrupted legacy export bundle")]
fn corrupted_legacy_export_bundle(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let bundle = temp.path().join("corrupted-room-bundle.json");
    fs::write(&bundle, "not-json").expect("write corrupted bundle");
    world.bundle = Some(bundle);
}

#[given("a syntactically valid legacy export bundle with an Android app")]
fn valid_legacy_export_bundle_with_android_app(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let bundle = temp.path().join("valid-room-bundle.json");
    fs::write(
        &bundle,
        r#"{
  "format": "upgradeall-legacy-room-bundle",
  "version": 17,
  "apps": [
    {
      "kind": "android",
      "installed_id": "org.fdroid.fdroid",
      "official_package_available": true,
      "ignored_version": "1.20.0",
      "favorite": true
    }
  ]
}"#,
    )
    .expect("write valid bundle");
    world.bundle = Some(bundle);
}

#[given("a legacy Room v17 database with an Android app and extra app state")]
fn legacy_room_v17_database_with_android_app(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let legacy_db = temp.path().join("app_metadata_database.db");
    create_fixture_legacy_room_db(&legacy_db, 17, true);
    world.legacy_db = Some(legacy_db);
}

#[given("an unsupported legacy Room database")]
fn unsupported_legacy_room_database(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let legacy_db = temp.path().join("app_metadata_database.db");
    create_fixture_legacy_room_db(&legacy_db, 16, true);
    world.legacy_db = Some(legacy_db);
}

#[given("a malformed legacy Room database")]
fn malformed_legacy_room_database(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let legacy_db = temp.path().join("app_metadata_database.db");
    create_fixture_legacy_room_db(&legacy_db, 17, false);
    world.legacy_db = Some(legacy_db);
}

#[given("a legacy Room v17 database with only unsupported app rows")]
fn legacy_room_v17_database_with_only_unsupported_app_rows(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let legacy_db = temp.path().join("app_metadata_database.db");
    create_fixture_legacy_room_db(&legacy_db, 17, true);
    let conn = Connection::open(&legacy_db).expect("open legacy Room fixture");
    conn.execute("DELETE FROM extra_app", [])
        .expect("delete fixture extra_app");
    conn.execute("DELETE FROM app", [])
        .expect("delete fixture app");
    conn.execute(
        "INSERT INTO app(id, name, app_id, ignore_version_number, star) VALUES (1, 'Unsupported', ?1, NULL, 0)",
        [r#"{"unknown_provider":"com.example.unsupported"}"#],
    )
    .expect("insert unsupported app row");
    world.legacy_db = Some(legacy_db);
}

#[given(expr = "an installed inventory with Android app {string} labeled {string}")]
fn installed_inventory_with_android_app(world: &mut CliWorld, package_name: String, label: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let inventory = temp.path().join("installed-inventory.json");
    fs::write(
        &inventory,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "upgradeall-installed-inventory",
            "version": 1,
            "items": [
                {
                    "kind": "android",
                    "package_name": package_name,
                    "label": label,
                    "version_name": "1.0.0",
                    "version_code": 1,
                }
            ]
        }))
        .expect("inventory serializes"),
    )
    .expect("write inventory");
    world.inventory = Some(inventory);
}

#[given(expr = "a fixture F-Droid catalog index with package {string}")]
fn fixture_fdroid_catalog_index_with_package(world: &mut CliWorld, package_name: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let index = temp.path().join("fdroid-index.xml");
    fs::write(
        &index,
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<fdroid>
  <repo name="F-Droid" timestamp="1700000000" url="https://f-droid.org/repo" />
  <application id="{package_name}">
    <name>F-Droid</name>
    <summary>App repository client</summary>
    <package>
      <version>1.20.0</version>
      <versioncode>1020000</versioncode>
      <apkname>{package_name}_1020000.apk</apkname>
      <hash type="sha256">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</hash>
      <size>1234567</size>
    </package>
  </application>
</fdroid>
"#
        ),
    )
    .expect("write F-Droid fixture index");
    world.fdroid_index = Some(index);
}

#[given(expr = "a fixture GitHub releases response for {string}")]
fn fixture_github_releases_response(world: &mut CliWorld, project: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let releases = temp.path().join("github-releases.json");
    fs::write(
        &releases,
        serde_json::to_vec_pretty(&serde_json::json!([
            {
                "tag_name": "v1.2.0",
                "name": format!("{project} 1.2.0"),
                "body": "Release notes",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-06-01T00:00:00Z",
                "assets": [
                    {
                        "name": "app-release.apk",
                        "content_type": "application/vnd.android.package-archive",
                        "size": 1234,
                        "browser_download_url": "https://github.com/DUpdateSystem/UpgradeAll/releases/download/v1.2.0/app-release.apk",
                        "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    },
                    {
                        "name": "app-debug.apk",
                        "content_type": "application/vnd.android.package-archive",
                        "size": 2345,
                        "browser_download_url": "https://github.com/DUpdateSystem/UpgradeAll/releases/download/v1.2.0/app-debug.apk"
                    },
                    {
                        "name": "notes.txt",
                        "content_type": "text/plain",
                        "size": 345,
                        "browser_download_url": "https://github.com/DUpdateSystem/UpgradeAll/releases/download/v1.2.0/notes.txt"
                    }
                ]
            },
            {
                "tag_name": "v1.3.0-beta1",
                "draft": false,
                "prerelease": true,
                "assets": [
                    {
                        "name": "app-beta.apk",
                        "size": 456,
                        "browser_download_url": "https://github.com/DUpdateSystem/UpgradeAll/releases/download/v1.3.0-beta1/app-beta.apk"
                    }
                ]
            },
            {
                "tag_name": "v1.4.0-draft",
                "draft": true,
                "prerelease": false,
                "assets": [
                    {
                        "name": "app-draft.apk",
                        "size": 567,
                        "browser_download_url": "https://github.com/DUpdateSystem/UpgradeAll/releases/download/v1.4.0-draft/app-draft.apk"
                    }
                ]
            }
        ]))
        .expect("GitHub releases serializes"),
    )
    .expect("write GitHub releases fixture");
    world.github_releases = Some(releases);
}

#[given(expr = "the committed GitHub releases snapshot for {string}")]
fn committed_github_releases_snapshot(world: &mut CliWorld, _project: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let releases = temp.path().join("github-releases-snapshot.json");
    fs::write(
        &releases,
        include_str!("../../../tests/files/web/github_api_release.json"),
    )
    .expect("write committed GitHub releases snapshot");
    world.github_releases = Some(releases);
}

#[given(expr = "a fixture GitHub commit response for {string}")]
fn fixture_github_commit_response(world: &mut CliWorld, project: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let commit = temp.path().join("github-commit.json");
    fs::write(
        &commit,
        serde_json::to_vec_pretty(&serde_json::json!({
            "sha": "0123456789abcdef0123456789abcdef01234567",
            "html_url": "https://github.com/DUpdateSystem/UpgradeAll/commit/0123456789abcdef0123456789abcdef01234567",
            "commit": {
                "message": format!("{project} live commit"),
                "author": {
                    "date": "2026-06-02T03:04:05Z"
                },
                "committer": {
                    "date": "2026-06-02T04:05:06Z"
                }
            }
        }))
        .expect("GitHub commit serializes"),
    )
    .expect("write GitHub commit fixture");
    world.github_commit = Some(commit);
}

#[given("an empty installed inventory")]
fn empty_installed_inventory(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let inventory = temp.path().join("installed-inventory.json");
    fs::write(
        &inventory,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "upgradeall-installed-inventory",
            "version": 1,
            "items": []
        }))
        .expect("inventory serializes"),
    )
    .expect("write inventory");
    world.inventory = Some(inventory);
}

#[given(expr = "a tampered autogen cleanup preview for package {string}")]
fn tampered_autogen_cleanup_preview_for_package(world: &mut CliWorld, package_id: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let preview = temp.path().join("tampered-cleanup-preview.json");
    fs::write(
        &preview,
        serde_json::to_vec_pretty(&serde_json::json!({
            "operation": "cleanup.preview",
            "target_repo_id": "autogen",
            "target_repo_path": autogen_repo_path(world),
            "summary": {
                "candidate_count": 1,
                "skipped_count": 0,
                "write_count": 0,
                "delete_count": 1,
            },
            "candidates": [
                {
                    "package_id": package_id,
                    "action": "delete",
                    "output_relative_path": package_relative_path(&package_id),
                    "content_hash": "sha512:00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                    "reason": "not_in_installed_inventory",
                }
            ],
            "skipped": [],
            "diagnostics": [],
        }))
        .expect("preview serializes"),
    )
    .expect("write tampered cleanup preview");
    world.autogen_preview = Some(preview);
}

#[given(
    expr = "an offline update fixture for package {string} installed version {string} with candidate versions {string}"
)]
fn offline_update_fixture_with_installed_version(
    world: &mut CliWorld,
    package_id: String,
    installed_version: String,
    versions: String,
) {
    write_offline_update_fixture(world, package_id, Some(installed_version), None, versions);
}

#[given(
    expr = "an offline update fixture for package {string} installed version {string} pin version {string} with candidate versions {string}"
)]
fn offline_update_fixture_with_pin_version(
    world: &mut CliWorld,
    package_id: String,
    installed_version: String,
    pin_version: String,
    versions: String,
) {
    write_offline_update_fixture(
        world,
        package_id,
        Some(installed_version),
        Some(pin_version),
        versions,
    );
}

#[given(
    expr = "an offline update fixture for package {string} without installed version with candidate versions {string}"
)]
fn offline_update_fixture_without_installed_version(
    world: &mut CliWorld,
    package_id: String,
    versions: String,
) {
    write_offline_update_fixture(world, package_id, None, None, versions);
}

#[given(
    expr = "an offline update fixture for package {string} installed version {string} with artifactless candidate version {string}"
)]
fn offline_update_fixture_with_artifactless_candidate(
    world: &mut CliWorld,
    package_id: String,
    installed_version: String,
    candidate_version: String,
) {
    write_offline_update_fixture_with_candidates(
        world,
        package_id,
        Some(installed_version),
        None,
        vec![serde_json::json!({
            "version": candidate_version,
            "channel": "stable",
            "source": "offline-fixture",
            "artifacts": [],
        })],
    );
}

#[given("a malformed offline update fixture")]
fn malformed_offline_update_fixture(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let fixture = temp.path().join("malformed-update-fixture.json");
    fs::write(&fixture, "not-json").expect("write malformed fixture");
    world.update_fixture = Some(fixture);
}

#[given(expr = "an offline download request for package {string}")]
fn offline_download_request_for_package(world: &mut CliWorld, package_id: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let request = temp.path().join("download-request.json");
    fs::write(
        &request,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "getter-download-request",
            "version": 1,
            "package_id": package_id,
            "executor": "fake",
            "actions": [
                {
                    "type": "download",
                    "url": "https://example.invalid/app.apk",
                    "file_name": "app.apk"
                },
                {
                    "type": "install",
                    "installer": "android_package",
                    "file": "app.apk"
                }
            ]
        }))
        .expect("request serializes"),
    )
    .expect("write download request");
    world.task_request = Some(request);
}

#[given("a malformed offline download request")]
fn malformed_offline_download_request(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let request = temp.path().join("malformed-download-request.json");
    fs::write(&request, "not-json").expect("write malformed request");
    world.task_request = Some(request);
}

#[given("a runtime script that submits completes removes and cleans a task")]
fn runtime_script_submits_completes_removes_and_cleans_task(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let script = temp.path().join("runtime-script.json");
    fs::write(
        &script,
        serde_json::to_vec_pretty(&serde_json::json!({
            "steps": [
                {
                    "operation": "issue_action",
                    "plan": {
                        "package_id": "android/org.fdroid.fdroid",
                        "actions": [
                            {
                                "type": "download",
                                "url": "https://example.invalid/app.apk",
                                "file_name": "app.apk"
                            }
                        ],
                        "lua_object": {
                            "object_id": "debug:android/org.fdroid.fdroid",
                            "dependency_digest": "debug-digest"
                        }
                    }
                },
                { "operation": "submit_action" },
                { "operation": "task_start" },
                { "operation": "task_complete_download" },
                { "operation": "task_remove" },
                { "operation": "task_clean", "payload": { "mode": "all_inactive" } }
            ]
        }))
        .expect("runtime script serializes"),
    )
    .expect("write runtime script");
    world.runtime_script = Some(script);
}

#[given(expr = "a runtime script checking generated package {string} at {string}")]
fn runtime_script_checks_generated_fdroid_package(
    world: &mut CliWorld,
    package_id: String,
    installed_version: String,
) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let script = temp.path().join("runtime-script.json");
    fs::write(
        &script,
        serde_json::to_vec_pretty(&serde_json::json!({
            "steps": [
                {
                    "operation": "update_check_package_issue_action",
                    "payload": {
                        "package_id": package_id,
                        "installed_version": installed_version,
                    }
                }
            ]
        }))
        .expect("runtime script serializes"),
    )
    .expect("write runtime script");
    world.runtime_script = Some(script);
    let granted = run_getter(
        world,
        ["permissions".to_owned(), "grant-all-pending".to_owned()],
    );
    assert_success(&granted);
}

#[given(expr = "a fixture Lua repository {string} with package {string}")]
fn fixture_lua_repository(world: &mut CliWorld, repo_id: String, package_id: String) {
    create_fixture_lua_repository(world, repo_id, package_id, "F-Droid".to_owned());
}

#[given(expr = "a package-directory repository {string} with package {string}")]
fn package_directory_repository(world: &mut CliWorld, repo_id: String, package_id: String) {
    create_package_directory_repository(world, repo_id, package_id, 1);
}

#[given(expr = "a package-directory repository {string} with multi-version package {string}")]
fn package_directory_repository_multi_version(
    world: &mut CliWorld,
    repo_id: String,
    package_id: String,
) {
    create_package_directory_repository(world, repo_id, package_id, 2);
}

fn create_package_directory_repository(
    world: &mut CliWorld,
    repo_id: String,
    package_id: String,
    script_count: usize,
) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let repo_path = temp.path().join(format!("repo-{repo_id}"));
    let package_dir = repo_path.join(package_id.replace('/', std::path::MAIN_SEPARATOR_STR));
    fs::create_dir_all(&package_dir).expect("create package dir");
    fs::write(
        package_dir.join("metadata.jsonc"),
        r#"{ "type": "android:app", "display_name": "F-Droid", "android": { "package_name": "org.fdroid.fdroid" } }"#,
    )
    .expect("write package metadata");
    fs::write(
        package_dir.join("1.20.0.lua"),
        "#!/bin/upa-lua v1\nreturn package_version { installed = { { kind = \"android_package\", package_name = \"org.fdroid.fdroid\" } }, updates = { { version = \"1.20.0\", artifacts = { { name = \"app.apk\", url = \"https://example.invalid/app.apk\" } } } } }",
    )
    .expect("write version Lua");
    if script_count > 1 {
        fs::write(
            package_dir.join("9999.lua"),
            "#!/bin/upa-lua v1\nreturn package_version { installed = { { kind = \"android_package\", package_name = \"org.fdroid.fdroid\" } } }",
        )
        .expect("write live version Lua");
    }

    world.fixture_repo_id = Some(repo_id);
    world.fixture_repo_path = Some(repo_path);
    world.fixture_package_id = Some(package_id);
}

#[given(expr = "a fixture Lua repository {string} with package {string} named {string}")]
fn fixture_lua_repository_named(
    world: &mut CliWorld,
    repo_id: String,
    package_id: String,
    package_name: String,
) {
    create_fixture_lua_repository(world, repo_id, package_id, package_name);
}

#[given(expr = "a fixture Lua repository {string} with invalid Lua package {string}")]
fn fixture_lua_repository_invalid_lua(world: &mut CliWorld, repo_id: String, package_id: String) {
    create_custom_fixture_lua_repository(
        world,
        repo_id,
        package_id,
        "#!/bin/upa-lua v1\nreturn package_version { name = ".to_owned(),
    );
}

#[given(expr = "a fixture Lua repository {string} with schema-invalid package {string}")]
fn fixture_lua_repository_invalid_schema(
    world: &mut CliWorld,
    repo_id: String,
    package_id: String,
) {
    create_custom_fixture_lua_repository(
        world,
        repo_id,
        package_id,
        "#!/bin/upa-lua v1\nreturn package_version { source_priority = \"fdroid\" }".to_owned(),
    );
}

#[given(expr = "a fixture Lua repository {string} with mismatched package path {string}")]
fn fixture_lua_repository_mismatched_path(
    world: &mut CliWorld,
    repo_id: String,
    package_id: String,
) {
    create_custom_fixture_lua_repository(
        world,
        repo_id,
        package_id,
        "#!/bin/upa-lua v1\nreturn package_version { id = \"android/com.termux\", name = \"Termux\" }".to_owned(),
    );
}

#[given(expr = "an incomplete Lua repository {string}")]
fn incomplete_lua_repository(world: &mut CliWorld, repo_id: String) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let repo_path = temp.path().join(format!("repo-{repo_id}"));
    let package_dir = repo_path.join("android/app/broken");
    fs::create_dir_all(&package_dir).expect("create incomplete package dir");
    fs::write(package_dir.join("metadata.jsonc"), "{not-json")
        .expect("write invalid package metadata");
    world.fixture_repo_id = Some(repo_id);
    world.fixture_repo_path = Some(repo_path);
    world.fixture_package_id = None;
}

#[when("I run getter init for that directory")]
fn run_getter_init(world: &mut CliWorld) {
    let output = run_getter(world, ["init".to_owned()]);
    world.output = Some(output);
    world.json = None;
}

fn node_id(world: &CliWorld, options: &[&str]) -> String {
    let args = ["config", "node-id"]
        .into_iter()
        .chain(options.iter().copied());
    let output = run_getter(world, args.map(str::to_owned));
    assert_success(&output);
    parse_stdout(&output)["data"]["node_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[when("I ask getter for a random node ID")]
fn suggest_node_id(world: &mut CliWorld) {
    world.original_node_id = node_id(world, &[]);
    world.suggested_node_id = node_id(world, &["--random"]);
    assert_ne!(world.original_node_id, world.suggested_node_id);
}

#[then("my current node ID has not changed")]
fn unchanged_node_id(world: &mut CliWorld) {
    assert_eq!(node_id(world, &[]), world.original_node_id);
}

#[when("I confirm the suggested node ID")]
fn confirm_node_id(world: &mut CliWorld) {
    node_id(world, &["--set", &world.suggested_node_id, "--confirm"]);
}

#[then("getter reports that ID on the next invocation")]
fn changed_node_id(world: &mut CliWorld) {
    assert_eq!(node_id(world, &[]), world.suggested_node_id);
}

#[when("I run getter app list for that directory")]
fn run_getter_app_list(world: &mut CliWorld) {
    let output = run_getter(world, ["app".to_owned(), "list".to_owned()]);
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter hub list for that directory")]
fn run_getter_hub_list(world: &mut CliWorld) {
    let output = run_getter(world, ["hub".to_owned(), "list".to_owned()]);
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter repo list for that directory")]
fn run_getter_repo_list(world: &mut CliWorld) {
    let output = run_getter(world, ["repo".to_owned(), "list".to_owned()]);
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter storage validate for that directory")]
fn run_getter_storage_validate(world: &mut CliWorld) {
    let output = run_getter(world, ["storage".to_owned(), "validate".to_owned()]);
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter repo add for that repository with priority 0")]
fn run_getter_repo_add(world: &mut CliWorld) {
    let repo_id = world
        .fixture_repo_id
        .as_ref()
        .expect("fixture repo id exists")
        .clone();
    run_getter_repo_add_with_priority(world, &repo_id, 0);
}

#[when(expr = "I run getter repo add for repository {string} with priority {int}")]
fn run_getter_repo_add_named(world: &mut CliWorld, repo_id: String, priority: i32) {
    run_getter_repo_add_with_priority(world, &repo_id, priority);
}

#[when("I run getter repo eval for that repository")]
fn run_getter_repo_eval(world: &mut CliWorld) {
    let repo_id = world
        .fixture_repo_id
        .as_ref()
        .expect("fixture repo id exists");
    let output = run_getter(
        world,
        ["repo".to_owned(), "eval".to_owned(), repo_id.to_owned()],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter repo validate for that repository")]
fn run_getter_repo_validate(world: &mut CliWorld) {
    let repo_path = world
        .fixture_repo_path
        .as_ref()
        .expect("fixture repo path exists");
    let output = run_getter(
        world,
        [
            "repo".to_owned(),
            "validate".to_owned(),
            repo_path.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[given(expr = "repository {string} is registered with priority {int}")]
fn registered_repository(world: &mut CliWorld, repo_id: String, priority: i32) {
    run_getter_repo_add_with_priority(world, &repo_id, priority);
}

#[given(expr = "package {string} is actively tracked")]
fn actively_tracked_package(world: &mut CliWorld, package_id: String) {
    getter_operations::text_state_store::upsert_tracked_package(
        world.data_dir.as_ref().expect("data dir"),
        &TrackedPackageUpsert {
            package_id: package_id.parse().unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
}

#[when(expr = "I run getter app show for {string} with that inventory")]
fn run_app_show(world: &mut CliWorld, package_id: String) {
    run_app_command(world, "show", package_id, true);
}

#[when(expr = "I run getter app check for {string} with that inventory")]
fn run_app_check(world: &mut CliWorld, package_id: String) {
    run_app_command(world, "check", package_id, true);
}

#[when(expr = "I run getter app check for {string} without inventory")]
fn run_app_check_without_inventory(world: &mut CliWorld, package_id: String) {
    run_app_command(world, "check", package_id, false);
}

#[given("the package has a deterministic locally served artifact with a Manifest checksum")]
fn deterministic_local_artifact(world: &mut CliWorld) {
    let bytes = b"BDD deterministic artifact";
    let digest = "9951fef5dd31f26c142ff2dcb6de2c56a58a3873c0211fdbaaa9e792d22d4e59";
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local fixture server");
    let address = listener.local_addr().expect("fixture address");
    world.local_artifact_server = Some(std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("fixture request");
        let mut request = [0; 1024];
        let _ = stream.read(&mut request).expect("read fixture request");
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        )
        .expect("write fixture response headers");
        stream.write_all(bytes).expect("write fixture response");
    }));
    let package_dir = world
        .fixture_repo_path
        .as_ref()
        .expect("fixture repository")
        .join(
            world
                .fixture_package_id
                .as_ref()
                .expect("fixture package")
                .replace('/', std::path::MAIN_SEPARATOR_STR),
        );
    fs::write(package_dir.join("Manifest"), format!("{digest} app.apk\n"))
        .expect("write artifact Manifest");
    fs::write(
        package_dir.join("1.20.0.lua"),
        format!(r#"#!/bin/upa-lua v1
return package_version {{ installed = {{ {{ kind = "android_package", package_name = "org.fdroid.fdroid" }} }}, updates = {{ {{ version = "1.20.0", artifacts = {{ {{ name = "app.apk", url = "http://{address}/app.apk", file_name = "app.apk" }} }} }} }} }}"#),
    )
    .expect("write local artifact package");
}

#[given("the package installer uses a fake executable")]
fn fake_package_installer(world: &mut CliWorld) {
    deterministic_local_artifact(world);
    let temp = world.temp.as_ref().unwrap().path();
    let source_path = temp.join("fake_installer.rs");
    let executable = temp.join(format!("fake-installer{}", std::env::consts::EXE_SUFFIX));
    fs::write(
        &source_path,
        r#"fn main() {
    for argument in std::env::args().skip(1) {
        println!("{argument}");
    }
}"#,
    )
    .unwrap();
    let status = Command::new("rustc")
        .arg(&source_path)
        .arg("-o")
        .arg(&executable)
        .status()
        .expect("rustc must be available while running Rust tests");
    assert!(status.success(), "compile platform-native fake installer");
    let package_dir = world.fixture_repo_path.as_ref().unwrap().join(
        world
            .fixture_package_id
            .as_ref()
            .unwrap()
            .replace('/', std::path::MAIN_SEPARATOR_STR),
    );
    let source = fs::read_to_string(package_dir.join("1.20.0.lua")).unwrap();
    let source = source.replacen("artifacts = { { name", &format!("install = {{ executable = {:?}, args = {{ \"install\", {{ artifact = \"app.apk\" }}, \"$HOME;literal\" }} }}, artifacts = {{ {{ name", executable.to_string_lossy()), 1);
    fs::write(package_dir.join("1.20.0.lua"), source).unwrap();
}

#[given("the package installer names a missing executable")]
fn missing_package_installer(world: &mut CliWorld) {
    deterministic_local_artifact(world);
    let package_dir = world.fixture_repo_path.as_ref().unwrap().join(
        world
            .fixture_package_id
            .as_ref()
            .unwrap()
            .replace('/', std::path::MAIN_SEPARATOR_STR),
    );
    let source = fs::read_to_string(package_dir.join("1.20.0.lua")).unwrap();
    let source = source.replacen(
        "artifacts = { { name",
        "install = { executable = \"getter-definitely-missing-installer\", args = {} }, artifacts = { { name",
        1,
    );
    fs::write(package_dir.join("1.20.0.lua"), source).unwrap();
}

#[when(expr = "I run getter app install for {string}")]
fn run_app_install(world: &mut CliWorld, package_id: String) {
    let granted = run_getter(
        world,
        [
            "permissions".to_owned(),
            "grant".to_owned(),
            format!("install:{package_id}"),
        ],
    );
    assert_success(&granted);
    run_app_command(world, "install", package_id, false);
    if let Some(server) = world.local_artifact_server.take() {
        server.join().unwrap();
    }
}

#[when(expr = "I run getter app download for {string}")]
fn run_app_download(world: &mut CliWorld, package_id: String) {
    run_app_command(world, "download", package_id, false);
}

#[when(expr = "I run getter app download twice for {string}")]
fn run_app_download_twice(world: &mut CliWorld, package_id: String) {
    run_app_command(world, "download", package_id.clone(), false);
    let first = world.output.as_ref().expect("first output");
    assert_success(first);
    world.first_download_json = Some(parse_stdout(first));
    world
        .local_artifact_server
        .take()
        .expect("fixture server")
        .join()
        .expect("fixture server succeeds");
    run_app_command(world, "download", package_id, false);
}

#[when(expr = "I run getter app download for {string} with a URL control")]
fn run_app_download_with_url_control(world: &mut CliWorld, package_id: String) {
    world.output = Some(run_getter(
        world,
        [
            "app".to_owned(),
            "download".to_owned(),
            package_id,
            "--url".to_owned(),
            "https://attacker.invalid/app.apk".to_owned(),
        ],
    ));
    world.json = None;
}

fn run_app_command(world: &mut CliWorld, command: &str, package_id: String, inventory: bool) {
    let mut args = vec!["app".to_owned(), command.to_owned(), package_id];
    if inventory {
        args.extend([
            "--inventory".to_owned(),
            world
                .inventory
                .as_ref()
                .expect("inventory")
                .display()
                .to_string(),
        ]);
    }
    world.output = Some(run_getter(world, args));
    world.json = None;
}

#[then(expr = "the app result names {string} and reports installed version {string}")]
fn app_result(world: &mut CliWorld, name: String, version: String) {
    let json = current_json(world);
    assert_eq!(json["data"]["name"], name);
    assert_eq!(json["data"]["installed_version"], version);
}

#[then("the app check reports an available update and issues an action")]
fn app_check_available(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["data"]["app"]["update_status"], "available");
    assert!(json["data"]["action"]["action_id"].is_string());
}

#[then("the first download is downloaded and the second is reused from the same path")]
fn download_then_reuse(world: &mut CliWorld) {
    let first = world
        .first_download_json
        .clone()
        .expect("first download result");
    let second = current_json(world).clone();
    assert_eq!(first["data"]["artifacts"][0]["status"], "downloaded");
    assert_eq!(second["data"]["artifacts"][0]["status"], "reused");
    assert_eq!(
        first["data"]["artifacts"][0]["path"],
        second["data"]["artifacts"][0]["path"]
    );
}

#[then("the install succeeds with exact literal and artifact argv")]
fn install_exact_argv(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["data"]["status"], "succeeded");
    assert_eq!(json["data"]["command"]["args"][0], "install");
    assert!(json["data"]["command"]["args"][1]
        .as_str()
        .unwrap()
        .starts_with('/'));
    assert_eq!(json["data"]["command"]["args"][2], "$HOME;literal");
}

#[then(expr = "the command fails with stable error {string}")]
fn stable_error(world: &mut CliWorld, code: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], code);
}

#[when("I run getter package eval for that fixture package")]
fn run_getter_package_eval(world: &mut CliWorld) {
    let repo_id = world
        .fixture_repo_id
        .as_ref()
        .expect("fixture repo id exists");
    let package_id = world
        .fixture_package_id
        .as_ref()
        .expect("fixture package id exists");
    let output = run_getter(
        world,
        [
            "package".to_owned(),
            "eval".to_owned(),
            package_id.to_owned(),
            "--repo".to_owned(),
            repo_id.to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter package eval for package {string}")]
fn run_getter_package_eval_without_repo(world: &mut CliWorld, package_id: String) {
    let output = run_getter(world, ["package".to_owned(), "eval".to_owned(), package_id]);
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter legacy import-room-bundle for that bundle")]
fn run_getter_legacy_import(world: &mut CliWorld) {
    let bundle = world.bundle.as_ref().expect("bundle exists");
    let output = run_getter(
        world,
        [
            "legacy".to_owned(),
            "import-room-bundle".to_owned(),
            bundle.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter legacy import-room-db for that database")]
fn run_getter_legacy_import_db(world: &mut CliWorld) {
    let legacy_db = world.legacy_db.as_ref().expect("legacy db exists");
    let output = run_getter(
        world,
        [
            "legacy".to_owned(),
            "import-room-db".to_owned(),
            legacy_db.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter legacy report-list for that directory")]
fn run_getter_legacy_report_list(world: &mut CliWorld) {
    let output = run_getter(world, ["legacy".to_owned(), "report-list".to_owned()]);
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter update check for that fixture")]
fn run_getter_update_check(world: &mut CliWorld) {
    let fixture = world
        .update_fixture
        .as_ref()
        .expect("update fixture exists");
    let output = run_getter(
        world,
        [
            "update".to_owned(),
            "check".to_owned(),
            "--fixture".to_owned(),
            fixture.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter version pin for package {string} version {string}")]
fn run_getter_version_pin(world: &mut CliWorld, package_id: String, version: String) {
    let output = run_getter(
        world,
        ["version".to_owned(), "pin".to_owned(), package_id, version],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter version unpin for package {string}")]
fn run_getter_version_unpin(world: &mut CliWorld, package_id: String) {
    let output = run_getter(
        world,
        ["version".to_owned(), "unpin".to_owned(), package_id],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter debug fake-task submit for that request")]
fn run_getter_debug_fake_task_submit(world: &mut CliWorld) {
    let request = world.task_request.as_ref().expect("task request exists");
    let output = run_getter(
        world,
        [
            "debug".to_owned(),
            "fake-task".to_owned(),
            "submit".to_owned(),
            "--request".to_owned(),
            request.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter debug fake-task list")]
fn run_getter_debug_fake_task_list(world: &mut CliWorld) {
    let output = run_getter(
        world,
        [
            "debug".to_owned(),
            "fake-task".to_owned(),
            "list".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter debug fake-task cancel for the remembered task")]
fn run_getter_debug_fake_task_cancel(world: &mut CliWorld) {
    let task_id = world
        .remembered_task_id
        .as_ref()
        .expect("remembered task id exists")
        .clone();
    let output = run_getter(
        world,
        [
            "debug".to_owned(),
            "fake-task".to_owned(),
            "cancel".to_owned(),
            task_id,
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter debug fake-task run for the remembered task")]
fn run_getter_debug_fake_task_run(world: &mut CliWorld) {
    let task_id = world
        .remembered_task_id
        .as_ref()
        .expect("remembered task id exists")
        .clone();
    let output = run_getter(
        world,
        [
            "debug".to_owned(),
            "fake-task".to_owned(),
            "run".to_owned(),
            task_id,
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter debug fake-task events after {int} limit {int}")]
fn run_getter_debug_fake_task_events_after_limit(world: &mut CliWorld, after: u64, limit: u64) {
    let output = run_getter(
        world,
        [
            "debug".to_owned(),
            "fake-task".to_owned(),
            "events".to_owned(),
            "--after".to_owned(),
            after.to_string(),
            "--limit".to_owned(),
            limit.to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter debug fake-task events after the remembered cursor limit {int}")]
fn run_getter_debug_fake_task_events_after_remembered_cursor(world: &mut CliWorld, limit: u64) {
    let after = world
        .remembered_event_cursor
        .expect("remembered event cursor exists");
    run_getter_debug_fake_task_events_after_limit(world, after, limit);
}

#[when(expr = "I run getter debug fake-task install-result {string} for the remembered handoff")]
fn run_getter_debug_fake_task_install_result(world: &mut CliWorld, status: String) {
    let handoff_id = world
        .remembered_handoff_id
        .as_ref()
        .expect("remembered handoff id exists")
        .clone();
    let output = run_getter(
        world,
        [
            "debug".to_owned(),
            "fake-task".to_owned(),
            "install-result".to_owned(),
            handoff_id,
            "--status".to_owned(),
            status,
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter runtime script for that script")]
fn run_getter_runtime_script(world: &mut CliWorld) {
    let script = world
        .runtime_script
        .as_ref()
        .expect("runtime script exists");
    let output = run_getter(
        world,
        [
            "runtime".to_owned(),
            "script".to_owned(),
            "--script".to_owned(),
            script.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter setup preview for that inventory")]
fn run_getter_setup_preview(world: &mut CliWorld) {
    let inventory = world.inventory.as_ref().expect("inventory exists");
    let output = run_getter(
        world,
        [
            "setup".to_owned(),
            "preview".to_owned(),
            "--inventory".to_owned(),
            inventory.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter setup apply for that preview with accept-all")]
fn run_getter_setup_apply_accept_all(world: &mut CliWorld) {
    let preview = world
        .autogen_preview
        .as_ref()
        .expect("setup preview exists");
    let output = run_getter(
        world,
        [
            "setup".to_owned(),
            "apply".to_owned(),
            "--preview".to_owned(),
            preview.to_string_lossy().to_string(),
            "--accept-all".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I preview the peer summary for that inventory")]
fn preview_peer_summary(world: &mut CliWorld) {
    let inventory = world.inventory.as_ref().expect("inventory exists");
    world.output = Some(run_getter(
        world,
        [
            "startup".to_owned(),
            "--peer-summary".to_owned(),
            "--inventory".to_owned(),
            inventory.to_string_lossy().into_owned(),
        ],
    ));
    world.json = None;
}

#[then("the summary includes only the tracked app identity, versions and update status")]
fn peer_summary_has_no_local_metadata(world: &mut CliWorld) {
    assert_eq!(
        current_json(world)["data"],
        serde_json::json!({
            "format": "getter-peer-summary", "version": 1,
            "apps": [{
                "package_id":"android/app/fdroid", "name":"F-Droid",
                "installed_version":"1.0.0", "effective_installed_version":"1.0.0",
                "latest_version":"1.20.0", "update_status":"available"
            }]
        })
    );
}

#[when("I run getter startup for that inventory")]
fn run_getter_startup_for_inventory(world: &mut CliWorld) {
    let inventory = world.inventory.as_ref().expect("inventory exists");
    let output = run_getter(
        world,
        [
            "startup".to_owned(),
            "--inventory".to_owned(),
            inventory.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter autogen installed preview for that inventory")]
fn run_getter_autogen_installed_preview(world: &mut CliWorld) {
    let inventory = world.inventory.as_ref().expect("inventory exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "installed".to_owned(),
            "preview".to_owned(),
            "--inventory".to_owned(),
            inventory.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter autogen installed apply for that preview with accept-all")]
fn run_getter_autogen_installed_apply_accept_all(world: &mut CliWorld) {
    let preview = world
        .autogen_preview
        .as_ref()
        .expect("autogen preview exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "installed".to_owned(),
            "apply".to_owned(),
            "--preview".to_owned(),
            preview.to_string_lossy().to_string(),
            "--accept-all".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter autogen fdroid preview for package {string}")]
fn run_getter_autogen_fdroid_preview(world: &mut CliWorld, package_name: String) {
    let index = world.fdroid_index.as_ref().expect("F-Droid index exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "fdroid".to_owned(),
            "preview".to_owned(),
            "--index".to_owned(),
            index.to_string_lossy().to_string(),
            "--package".to_owned(),
            package_name,
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter autogen fdroid preview for that inventory")]
fn run_getter_autogen_fdroid_preview_for_inventory(world: &mut CliWorld) {
    let index = world.fdroid_index.as_ref().expect("F-Droid index exists");
    let inventory = world.inventory.as_ref().expect("inventory exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "fdroid".to_owned(),
            "preview".to_owned(),
            "--index".to_owned(),
            index.to_string_lossy().to_string(),
            "--inventory".to_owned(),
            inventory.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(
    expr = "I run getter autogen github preview for owner {string} repo {string} android package {string}"
)]
fn run_getter_autogen_github_preview(
    world: &mut CliWorld,
    owner: String,
    repo: String,
    android_package: String,
) {
    let releases = world
        .github_releases
        .as_ref()
        .expect("GitHub releases fixture exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "github".to_owned(),
            "preview".to_owned(),
            "--owner".to_owned(),
            owner,
            "--repo".to_owned(),
            repo.clone(),
            "--android-package".to_owned(),
            android_package,
            "--display-name".to_owned(),
            "UpgradeAll".to_owned(),
            "--releases".to_owned(),
            releases.to_string_lossy().to_string(),
            "--asset-include".to_owned(),
            if repo == "UpgradeAll" {
                "UpgradeAll_.*[.]apk$".to_owned()
            } else {
                r"\.apk$".to_owned()
            },
            "--asset-exclude".to_owned(),
            "debug".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter provider github releases for owner {string} repo {string}")]
fn run_getter_provider_github_releases(world: &mut CliWorld, owner: String, repo: String) {
    let releases = world
        .github_releases
        .as_ref()
        .expect("GitHub releases fixture exists");
    let output = run_getter(
        world,
        [
            "provider".to_owned(),
            "github".to_owned(),
            "releases".to_owned(),
            "--owner".to_owned(),
            owner,
            "--repo".to_owned(),
            repo,
            "--releases".to_owned(),
            releases.to_string_lossy().to_string(),
            "--asset-include".to_owned(),
            r"\.apk$".to_owned(),
            "--asset-exclude".to_owned(),
            "debug".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter provider github latest-commit for owner {string} repo {string}")]
fn run_getter_provider_github_latest_commit(world: &mut CliWorld, owner: String, repo: String) {
    let commit = world
        .github_commit
        .as_ref()
        .expect("GitHub commit fixture exists");
    let output = run_getter(
        world,
        [
            "provider".to_owned(),
            "github".to_owned(),
            "latest-commit".to_owned(),
            "--owner".to_owned(),
            owner,
            "--repo".to_owned(),
            repo,
            "--commit".to_owned(),
            commit.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter autogen github apply for that preview with accept-all")]
fn run_getter_autogen_github_apply_accept_all(world: &mut CliWorld) {
    let preview = world
        .autogen_preview
        .as_ref()
        .expect("autogen preview exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "github".to_owned(),
            "apply".to_owned(),
            "--preview".to_owned(),
            preview.to_string_lossy().to_string(),
            "--accept-all".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter autogen fdroid apply for that preview with accept-all")]
fn run_getter_autogen_fdroid_apply_accept_all(world: &mut CliWorld) {
    let preview = world
        .autogen_preview
        .as_ref()
        .expect("autogen preview exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "fdroid".to_owned(),
            "apply".to_owned(),
            "--preview".to_owned(),
            preview.to_string_lossy().to_string(),
            "--accept-all".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter autogen cleanup preview for that inventory")]
fn run_getter_autogen_cleanup_preview(world: &mut CliWorld) {
    let inventory = world.inventory.as_ref().expect("inventory exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "cleanup".to_owned(),
            "preview".to_owned(),
            "--inventory".to_owned(),
            inventory.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter autogen cleanup apply for that preview with accept-all")]
fn run_getter_autogen_cleanup_apply_accept_all(world: &mut CliWorld) {
    let preview = world
        .autogen_preview
        .as_ref()
        .expect("autogen preview exists");
    let output = run_getter(
        world,
        [
            "autogen".to_owned(),
            "cleanup".to_owned(),
            "apply".to_owned(),
            "--preview".to_owned(),
            preview.to_string_lossy().to_string(),
            "--accept-all".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when("I run getter repo validate for autogen")]
fn run_getter_repo_validate_for_autogen(world: &mut CliWorld) {
    let repo_path = autogen_repo_path(world);
    let output = run_getter(
        world,
        [
            "repo".to_owned(),
            "validate".to_owned(),
            repo_path.to_string_lossy().to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[when(expr = "I run getter package eval for package {string} from autogen")]
fn run_getter_package_eval_from_autogen(world: &mut CliWorld, package_id: String) {
    let output = run_getter(
        world,
        [
            "package".to_owned(),
            "eval".to_owned(),
            package_id,
            "--repo".to_owned(),
            "autogen".to_owned(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

#[then("the command succeeds")]
fn command_succeeds(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    assert_success(output);
}

#[then("the command fails with a documented migration error")]
fn command_fails_with_migration_error(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    assert_eq!(output.status.code(), Some(20));
    let json = parse_stdout(output);
    assert_eq!(json["ok"], false);
    assert!(
        json["command"] == "legacy import-room-bundle"
            || json["command"] == "legacy import-room-db"
    );
    assert!(matches!(
        json["error"]["code"].as_str(),
        Some("migration.invalid_bundle" | "migration.invalid_db" | "migration.unsupported_db")
    ));
    world.json = Some(json);
}

#[then("the command fails with an autogen error")]
fn command_fails_with_autogen_error(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    assert_eq!(output.status.code(), Some(1));
    let json = parse_stdout(output);
    assert_eq!(json["ok"], false);
    assert!(matches!(
        json["command"].as_str(),
        Some("autogen cleanup apply" | "autogen installed apply" | "autogen fdroid apply")
    ));
    assert_eq!(json["error"]["code"], "autogen.error");
    world.json = Some(json);
}

#[then("the command fails with a package eval error")]
fn command_fails_with_package_eval_error(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    assert_eq!(output.status.code(), Some(1));
    let json = parse_stdout(output);
    assert_eq!(json["ok"], false);
    assert_eq!(json["command"], "package eval");
    assert_eq!(json["error"]["code"], "package.eval_error");
    assert!(json["error"]["detail"]
        .as_str()
        .unwrap_or_default()
        .contains("explicit version selection is not implemented"));
    world.json = Some(json);
}

#[then("the command fails with an update check error")]
fn command_fails_with_update_check_error(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    assert_eq!(output.status.code(), Some(1));
    let json = parse_stdout(output);
    assert_eq!(json["ok"], false);
    assert_eq!(json["command"], "update check");
    assert_eq!(json["error"]["code"], "update.check_error");
    world.json = Some(json);
}

#[then("the command fails with a download task error")]
fn command_fails_with_download_task_error(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    assert_eq!(output.status.code(), Some(40));
    let json = parse_stdout(output);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "download.task_error");
    world.json = Some(json);
}

#[then("the command fails with a CLI usage error")]
fn command_fails_with_cli_usage_error(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    assert_eq!(output.status.code(), Some(2));
    let json = parse_stdout(output);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "cli.usage");
    world.json = Some(json);
}

#[then(expr = "the command fails with direct DB migration error {string}")]
fn command_fails_with_direct_db_migration_error(world: &mut CliWorld, code: String) {
    let output = world.output.as_ref().expect("command output exists");
    assert_eq!(output.status.code(), Some(20));
    let json = parse_stdout(output);
    assert_eq!(json["ok"], false);
    assert_eq!(json["command"], "legacy import-room-db");
    assert_eq!(json["error"]["code"], code);
    let report_path = json["error"]["report_path"]
        .as_str()
        .expect("report_path should be a string");
    let report = fs::read_to_string(report_path).expect("report should be readable");
    let report_json: Value = serde_json::from_str(&report).expect("report should be JSON");
    assert_eq!(report_json["code"], code);
    world.json = Some(json);
}

#[then("the output is valid JSON")]
fn output_is_valid_json(world: &mut CliWorld) {
    let output = world.output.as_ref().expect("command output exists");
    let json = parse_stdout(output);
    assert!(
        json.is_object(),
        "stdout JSON should be an object: {json:?}"
    );
    world.json = Some(json);
}

#[then("the getter data directory is usable")]
fn getter_data_directory_is_usable(world: &mut CliWorld) {
    let data_dir = world.data_dir.as_ref().expect("data dir exists");
    assert!(data_dir.join("main.db").is_file(), "main.db should exist");
    assert!(data_dir.join("cache.db").is_file(), "cache.db should exist");
    assert!(data_dir.join("repo").is_dir(), "repo root should exist");
    assert!(data_dir.join("rc").is_dir(), "rc root should exist");
    let repo_metadata = data_dir.join("repo/metadata.jsonc");
    assert!(repo_metadata.is_file(), "repo metadata should exist");
    let metadata = fs::read_to_string(repo_metadata).expect("repo metadata readable");
    assert!(metadata.contains("\"autogen\": -1"));
    assert!(metadata.contains("// \"generated_repository\": \"autogen\""));

    let output = run_getter(world, ["app".to_owned(), "list".to_owned()]);
    assert_success(&output);
}

#[then("the output contains an empty app list")]
fn output_contains_empty_app_list(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "app list");
    assert_eq!(json["data"]["apps"], Value::Array(Vec::new()));
}

#[then("the output contains an empty hub list")]
fn output_contains_empty_hub_list(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "hub list");
    assert_eq!(json["data"]["hubs"], Value::Array(Vec::new()));
}

#[then("the output contains an empty repository list")]
fn output_contains_empty_repository_list(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "repo list");
    assert_eq!(json["data"]["repositories"], Value::Array(Vec::new()));
}

#[then("I remember the submitted task id")]
fn remember_submitted_task_id(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["command"], "debug fake-task submit");
    let task_id = json["data"]["task"]["id"]
        .as_str()
        .expect("task id should be a string")
        .to_owned();
    world.remembered_task_id = Some(task_id);
}

#[then("the runtime script output removes the completed task")]
fn runtime_script_output_removes_completed_task(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["command"], "runtime script");
    let steps = json["data"]["steps"].as_array().expect("runtime steps");
    assert_eq!(steps[0]["data"]["action_id"], "action-1");
    assert_eq!(steps[1]["data"]["task_id"], "task-1");
    assert_eq!(steps[3]["data"]["status"], "completed");
    assert_eq!(steps[4]["operation"], "task_remove");
    assert_eq!(steps[4]["data"]["task_id"], "task-1");
    assert_eq!(steps[5]["operation"], "task_clean");
    assert_eq!(steps[5]["data"]["tasks"].as_array().unwrap().len(), 0);
}

#[then(
    expr = "the provider-backed GitHub update check selects version {string} with artifact {string}"
)]
fn provider_backed_github_update_check_selects_version_with_artifact(
    world: &mut CliWorld,
    version: String,
    artifact_name: String,
) {
    let json = current_json(world);
    assert_eq!(json["command"], "runtime script");
    let steps = json["data"]["steps"].as_array().expect("runtime steps");
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0]["operation"], "update_check_package_issue_action");
    let data = &steps[0]["data"];
    assert_eq!(data["provider_calls"][0]["provider"], "github");
    assert_eq!(data["provider_calls"][0]["source"], "cache");
    assert_eq!(data["update"]["status"], "update_available");
    assert_eq!(data["update"]["selected"]["candidate"]["version"], version);
    assert_eq!(
        data["update"]["selected"]["candidate"]["artifacts"][0]["name"],
        artifact_name
    );
}

#[then(expr = "the provider-backed F-Droid update check selects version_code {int}")]
fn provider_backed_fdroid_update_check_selects_version_code(
    world: &mut CliWorld,
    version_code: i64,
) {
    let json = current_json(world);
    assert_eq!(json["command"], "runtime script");
    let steps = json["data"]["steps"].as_array().expect("runtime steps");
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0]["operation"], "update_check_package_issue_action");
    let data = &steps[0]["data"];
    assert_eq!(data["provider_calls"][0]["provider"], "fdroid");
    assert_eq!(data["provider_calls"][0]["source"], "cache");
    assert_eq!(data["update"]["status"], "update_available");
    assert_eq!(
        data["update"]["selected"]["candidate"]["version_code"].as_i64(),
        Some(version_code)
    );
}

#[then(expr = "the task list contains the remembered task with status {string}")]
fn task_list_contains_remembered_task_with_status(world: &mut CliWorld, status: String) {
    let task_id = world
        .remembered_task_id
        .as_ref()
        .expect("remembered task id exists")
        .clone();
    let json = current_json(world);
    assert_eq!(json["command"], "debug fake-task list");
    let tasks = json["data"]["tasks"].as_array().expect("tasks array");
    let task = tasks
        .iter()
        .find(|task| task["id"].as_str() == Some(task_id.as_str()))
        .unwrap_or_else(|| panic!("task list should contain {task_id}: {tasks:?}"));
    assert_eq!(task["status"], status);
}

#[then(expr = "the task cancel result has status {string} and changed true")]
fn task_cancel_result_changed_true(world: &mut CliWorld, status: String) {
    let json = current_json(world);
    assert_eq!(json["command"], "debug fake-task cancel");
    assert_eq!(json["data"]["status"], status);
    assert_eq!(json["data"]["changed"], true);
}

#[then(expr = "the task cancel result has status {string} and changed false")]
fn task_cancel_result_changed_false(world: &mut CliWorld, status: String) {
    let json = current_json(world);
    assert_eq!(json["command"], "debug fake-task cancel");
    assert_eq!(json["data"]["status"], status);
    assert_eq!(json["data"]["changed"], false);
}

#[then(expr = "the task run result has status {string} and install handoff {string}")]
fn task_run_result_has_status_and_install_handoff(
    world: &mut CliWorld,
    status: String,
    handoff_status: String,
) {
    let json = current_json(world);
    assert_eq!(json["command"], "debug fake-task run");
    assert_eq!(json["data"]["task"]["status"], status);
    assert_eq!(json["data"]["install_handoff"]["status"], handoff_status);
}

#[then(expr = "the task events output contains {int} events and has more events")]
fn task_events_output_contains_events_and_has_more(world: &mut CliWorld, count: usize) {
    let json = current_json(world);
    assert_eq!(json["command"], "debug fake-task events");
    assert_eq!(json["data"]["events"].as_array().unwrap().len(), count);
    assert_eq!(json["data"]["has_more"], true);
}

#[then("I remember the next event cursor")]
fn remember_next_event_cursor(world: &mut CliWorld) {
    let json = current_json(world);
    world.remembered_event_cursor = Some(
        json["data"]["next_cursor"]
            .as_u64()
            .expect("next cursor should be a u64"),
    );
}

#[then(expr = "the task events output contains event {string}")]
fn task_events_output_contains_event(world: &mut CliWorld, kind: String) {
    let json = current_json(world);
    let events = json["data"]["events"].as_array().expect("events array");
    assert!(
        events
            .iter()
            .any(|event| event["kind"].as_str() == Some(kind.as_str())),
        "events should contain {kind}: {events:?}"
    );
}

#[then("I remember the install handoff id")]
fn remember_install_handoff_id(world: &mut CliWorld) {
    let json = current_json(world);
    world.remembered_handoff_id = Some(
        json["data"]["install_handoff"]["id"]
            .as_str()
            .expect("handoff id should be a string")
            .to_owned(),
    );
}

#[then(expr = "the install result output has status {string}")]
fn install_result_output_has_status(world: &mut CliWorld, status: String) {
    let json = current_json(world);
    assert_eq!(json["command"], "debug fake-task install-result");
    assert_eq!(json["data"]["handoff"]["status"], status);
}

#[then("the output reports valid storage")]
fn output_reports_valid_storage(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "storage validate");
    assert_eq!(json["data"]["valid"], true);
    assert!(json["data"]["main_db"].as_str().is_some());
    assert!(json["data"]["cache_db"].as_str().is_some());
}

#[then("the output contains the added repository")]
fn output_contains_added_repository(world: &mut CliWorld) {
    let repo_id = world
        .fixture_repo_id
        .as_ref()
        .expect("fixture repo id exists")
        .clone();
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "repo add");
    assert_eq!(json["data"]["repository"]["id"], repo_id);
}

#[then("the output reports a valid repository without network")]
fn output_reports_valid_repository_without_network(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "repo validate");
    assert_eq!(json["data"]["valid"], true);
    assert_eq!(json["data"]["network_required"], false);
    assert_eq!(json["data"]["diagnostics"], Value::Array(Vec::new()));
    assert_eq!(json["data"]["package_count"], 1);
}

#[then(expr = "the output reports repository diagnostic {string}")]
fn output_reports_repository_diagnostic(world: &mut CliWorld, code: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "repo validate");
    assert_eq!(json["data"]["valid"], false);
    assert_eq!(json["data"]["network_required"], false);
    let diagnostics = json["data"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"].as_str() == Some(code.as_str()))
        .unwrap_or_else(|| panic!("diagnostics should contain {code}: {diagnostics:?}"));
    assert_eq!(diagnostic["severity"], "error");
    assert!(diagnostic["message"].as_str().is_some());
    assert!(diagnostic["location"]["path"].as_str().is_some());
    if code == "package.schema" {
        assert_eq!(diagnostic["package_id"], "android/org.fdroid.fdroid");
        assert!(diagnostic["location"]["field"].as_str().is_some());
    }
}

#[then("the output contains the evaluated fixture package")]
fn output_contains_evaluated_fixture_package(world: &mut CliWorld) {
    let package_id = world
        .fixture_package_id
        .as_ref()
        .expect("fixture package id exists")
        .clone();
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "repo eval");
    let packages = json["data"]["packages"]
        .as_array()
        .expect("packages should be an array");
    assert!(
        packages
            .iter()
            .any(|package| package["id"].as_str() == Some(package_id.as_str())),
        "repo eval packages should include {package_id}: {packages:?}"
    );
}

#[then("the output contains the fixture package")]
fn output_contains_fixture_package(world: &mut CliWorld) {
    let package_id = world
        .fixture_package_id
        .as_ref()
        .expect("fixture package id exists")
        .clone();
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "package eval");
    assert_eq!(json["data"]["package"]["id"], package_id);
    assert_eq!(json["data"]["package"]["name"], "F-Droid");
}

#[then(expr = "the output contains package {string} named {string}")]
fn output_contains_named_package(world: &mut CliWorld, package_id: String, package_name: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "package eval");
    assert_eq!(json["data"]["package"]["id"], package_id);
    assert_eq!(json["data"]["package"]["name"], package_name);
}

#[then(expr = "the package eval name is {string}")]
fn package_eval_name_is(world: &mut CliWorld, package_name: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "package eval");
    assert_eq!(json["data"]["package"]["name"], package_name);
}

#[then(expr = "the package eval contains update version_code {int}")]
fn package_eval_contains_update_version_code(world: &mut CliWorld, version_code: i64) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "package eval");
    let updates = json["data"]["package"]["updates"]
        .as_array()
        .expect("updates array");
    assert!(
        updates
            .iter()
            .any(|update| update["version_code"].as_i64() == Some(version_code)),
        "package eval should contain version_code {version_code}: {updates:?}"
    );
}

#[then(expr = "the pinned package version is {string}")]
fn pinned_package_version_is(world: &mut CliWorld, version: String) {
    let json = current_json(world);
    assert_eq!(json["data"]["package"]["pin_version"], version);
}

#[then("the package is unpinned")]
fn package_is_unpinned(world: &mut CliWorld) {
    let json = current_json(world);
    assert!(json["data"]["package"]["pin_version"].is_null());
}

#[then(expr = "the update check status is {string}")]
fn update_check_status_is(world: &mut CliWorld, status: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "update check");
    assert_eq!(json["data"]["network_required"], false);
    assert_eq!(json["data"]["status"], status);
}

#[then(expr = "the selected update version is {string}")]
fn selected_update_version_is(world: &mut CliWorld, version: String) {
    let json = current_json(world);
    assert_eq!(json["data"]["selected"]["candidate"]["version"], version);
}

#[then(expr = "the update check actions download file {string} and request installer {string}")]
fn update_check_actions_download_and_install(
    world: &mut CliWorld,
    file_name: String,
    installer: String,
) {
    let json = current_json(world);
    let actions = json["data"]["actions"].as_array().expect("actions array");
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0]["type"], "download");
    assert_eq!(actions[0]["file_name"], file_name);
    assert_eq!(actions[1]["type"], "install");
    assert_eq!(actions[1]["installer"], installer);
    assert_eq!(actions[1]["file"], file_name);
}

#[then("the update check has no selected update")]
fn update_check_has_no_selected_update(world: &mut CliWorld) {
    let json = current_json(world);
    assert!(json["data"]["selected"].is_null());
    assert_eq!(json["data"]["actions"], Value::Array(Vec::new()));
}

#[then(expr = "the GitHub autogen preview contains candidate {string}")]
fn github_autogen_preview_contains_candidate(world: &mut CliWorld, package_id: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "autogen github preview");
    assert_eq!(json["data"]["operation"], "github.autogen.preview");
    let candidates = json["data"]["candidates"]
        .as_array()
        .expect("candidates array");
    assert!(
        candidates
            .iter()
            .any(|candidate| candidate["package_id"].as_str() == Some(package_id.as_str())),
        "preview should contain {package_id}: {candidates:?}"
    );
}

#[then(expr = "the F-Droid autogen preview contains candidate {string}")]
fn fdroid_autogen_preview_contains_candidate(world: &mut CliWorld, package_id: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "autogen fdroid preview");
    assert_eq!(json["data"]["operation"], "fdroid.autogen.preview");
    let candidates = json["data"]["candidates"]
        .as_array()
        .expect("candidates array");
    assert!(
        candidates
            .iter()
            .any(|candidate| candidate["package_id"].as_str() == Some(package_id.as_str())),
        "preview should contain {package_id}: {candidates:?}"
    );
}

#[then(expr = "the autogen preview contains candidate {string}")]
fn autogen_preview_contains_candidate(world: &mut CliWorld, package_id: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "autogen installed preview");
    assert_eq!(json["data"]["operation"], "installed.preview");
    let candidates = json["data"]["candidates"]
        .as_array()
        .expect("candidates array");
    assert!(
        candidates
            .iter()
            .any(|candidate| candidate["package_id"].as_str() == Some(package_id.as_str())),
        "preview should contain {package_id}: {candidates:?}"
    );
}

#[then("the autogen repository has not been written")]
fn autogen_repository_has_not_been_written(world: &mut CliWorld) {
    assert!(
        !autogen_repo_path(world).exists(),
        "preview must not create autogen repository"
    );
}

#[then(expr = "setup state is {string}")]
fn setup_state_is(world: &mut CliWorld, state: String) {
    assert_eq!(current_json(world)["data"]["setup"]["state"], state);
}

#[then("I save the setup preview envelope to a file")]
fn save_setup_preview_envelope_to_file(world: &mut CliWorld) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let preview = temp.path().join("setup-preview.json");
    fs::write(
        &preview,
        serde_json::to_vec_pretty(current_json(world)).expect("preview serializes"),
    )
    .expect("write setup preview");
    world.autogen_preview = Some(preview);
}

#[then("I save the autogen preview to a file")]
fn save_autogen_preview_to_file(world: &mut CliWorld) {
    let data = current_json(world)
        .get("data")
        .expect("autogen command data exists")
        .clone();
    let temp = world.temp.as_ref().expect("tempdir exists");
    let preview = temp.path().join("autogen-preview.json");
    fs::write(
        &preview,
        serde_json::to_vec_pretty(&data).expect("preview serializes"),
    )
    .expect("write autogen preview");
    world.autogen_preview = Some(preview);
}

#[then(expr = "the GitHub release provider returns candidate {string} with artifact {string}")]
fn github_release_provider_returns_candidate(
    world: &mut CliWorld,
    version: String,
    artifact_name: String,
) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "provider github releases");
    assert_eq!(json["data"]["operation"], "github.releases");
    assert_eq!(json["data"]["provider"], "github");
    assert_eq!(json["data"]["source"], "refreshed");
    let candidates = json["data"]["candidates"]
        .as_array()
        .expect("candidates array");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["version"], version);
    assert_eq!(candidates[0]["source"], "github");
    assert_eq!(candidates[0]["artifacts"][0]["name"], artifact_name);
    assert_eq!(candidates[0]["artifacts"][0]["file_name"], artifact_name);
    assert_eq!(
        candidates[0]["artifacts"][0]["url"],
        "https://github.com/DUpdateSystem/UpgradeAll/releases/download/v1.2.0/app-release.apk"
    );
    assert!(json["data"]["diagnostics"].as_array().unwrap().is_empty());
}

#[then(expr = "the GitHub latest-commit provider returns live revision {string}")]
fn github_latest_commit_provider_returns_live_revision(world: &mut CliWorld, revision: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "provider github latest-commit");
    assert_eq!(json["data"]["operation"], "github.latest_commit");
    assert_eq!(json["data"]["provider"], "github");
    assert_eq!(json["data"]["source"], "refreshed");
    assert_eq!(json["data"]["live"], true);
    assert_eq!(json["data"]["version"], revision);
    assert_eq!(json["data"]["revision"], revision);
    assert_eq!(json["data"]["latest_commit"]["revision"], revision);
    assert_eq!(
        json["data"]["latest_commit"]["published_at"],
        "2026-06-02T03:04:05Z"
    );
    assert!(json["data"].get("candidates").is_none());
    assert!(json["data"].get("selected_update").is_none());
    assert!(json["data"].get("artifacts").is_none());
    assert!(json["data"].get("actions").is_none());
    assert!(json["data"].get("action_id").is_none());
    assert!(json["data"]["diagnostics"].as_array().unwrap().is_empty());
}

#[then(expr = "the autogen repository contains generated GitHub package {string}")]
fn autogen_repository_contains_generated_github_package(world: &mut CliWorld, package_id: String) {
    autogen_repository_contains_generated_package(world, package_id.clone());
    let path = autogen_repo_path(world).join(package_relative_path(&package_id));
    let content = fs::read_to_string(path.join("9999.lua")).expect("generated package readable");
    assert!(content.contains("local github_android = require(\"luaclass.github_android_apk\")"));
    assert!(content.contains("return github_android.package"));
    assert!(content.contains("android_package = \"net.xzos.upgradeall\""));
    assert!(content.contains("owner = \"DUpdateSystem\""));
    assert!(content.contains("repo = \"UpgradeAll\""));
    assert!(!content.contains("releases_json"));
    assert!(!content.contains("getter.provider"));
    let manifest = fs::read_to_string(path.join("Manifest")).expect("generated Manifest readable");
    assert!(
        manifest.contains("github-releases.json"),
        "generated GitHub Manifest should name provider source provenance: {manifest}"
    );
}

#[then(expr = "the autogen repository contains generated F-Droid package {string}")]
fn autogen_repository_contains_generated_fdroid_package(world: &mut CliWorld, package_id: String) {
    autogen_repository_contains_generated_package(world, package_id.clone());
    let path = autogen_repo_path(world).join(package_relative_path(&package_id));
    let content = fs::read_to_string(path.join("9999.lua")).expect("generated package readable");
    assert!(content.contains("local fdroid = require(\"luaclass.fdroid_android\")"));
    assert!(content.contains("return fdroid.package"));
    assert!(content.contains("package_name = \"org.fdroid.fdroid\""));
    assert!(!content.contains("version_code = 1020000"));
    assert!(!content.contains("local catalog_package ="));
    let manifest = fs::read_to_string(path.join("Manifest")).expect("generated Manifest readable");
    assert!(
        manifest.contains("fdroid-index.xml"),
        "generated F-Droid Manifest should name provider source provenance: {manifest}"
    );
}

#[then(expr = "the autogen repository contains generated package {string}")]
fn autogen_repository_contains_generated_package(world: &mut CliWorld, package_id: String) {
    let path = autogen_repo_path(world).join(package_relative_path(&package_id));
    assert!(
        path.is_dir(),
        "generated package directory should exist: {path:?}"
    );
    assert!(path.join("metadata.jsonc").is_file());
    assert!(path.join("Manifest").is_file());
    let version_script = path.join("9999.lua");
    assert!(version_script.is_file());
    assert!(path.join(".autogen.jsonc").is_file());
    let content = fs::read_to_string(version_script).expect("generated package readable");
    assert!(content.contains("@generated by UpgradeAll getter autogen"));
}

#[then(expr = "the app list contains autogen tracked package {string}")]
fn app_list_contains_autogen_tracked_package(world: &mut CliWorld, package_id: String) {
    let output = run_getter(world, ["app".to_owned(), "list".to_owned()]);
    assert_success(&output);
    let json = parse_stdout(&output);
    let apps = json["data"]["apps"].as_array().expect("apps array");
    let app = apps
        .iter()
        .find(|app| app["id"].as_str() == Some(package_id.as_str()))
        .unwrap_or_else(|| panic!("app list should contain {package_id}: {apps:?}"));
    assert_eq!(app["repository_id"], "autogen");
    // Per docs/design/text-state.md, once generated files exist on disk,
    // derived resolution becomes official_repository_package while membership
    // in sets/autogen tracks autogen ownership.
    assert_eq!(app["package_resolution"], "official_repository_package");
    let autogen_set = fs::read_to_string(
        world
            .data_dir
            .as_ref()
            .expect("data dir")
            .join("etc/portage/sets/autogen"),
    )
    .expect("sets/autogen readable");
    assert!(
        autogen_set.contains(&package_id),
        "sets/autogen should contain {package_id}: {autogen_set}"
    );
}

#[then(
    expr = "the F-Droid autogen preview skips package {string} because repository {string} covers it"
)]
fn fdroid_autogen_preview_skips_package_because_repository_covers_it(
    world: &mut CliWorld,
    package_id: String,
    repository_id: String,
) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "autogen fdroid preview");
    let skipped = json["data"]["skipped"].as_array().expect("skipped array");
    let skip = skipped
        .iter()
        .find(|skip| skip["package_id"].as_str() == Some(package_id.as_str()))
        .unwrap_or_else(|| panic!("skipped should contain {package_id}: {skipped:?}"));
    assert_eq!(skip["reason"], "covered_by_higher_priority_repo");
    assert_eq!(skip["covering_repo_id"], repository_id);
}

#[then(expr = "the autogen preview skips package {string} because repository {string} covers it")]
fn autogen_preview_skips_package_because_repository_covers_it(
    world: &mut CliWorld,
    package_id: String,
    repository_id: String,
) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "autogen installed preview");
    let skipped = json["data"]["skipped"].as_array().expect("skipped array");
    let skip = skipped
        .iter()
        .find(|skip| skip["package_id"].as_str() == Some(package_id.as_str()))
        .unwrap_or_else(|| panic!("skipped should contain {package_id}: {skipped:?}"));
    assert_eq!(skip["reason"], "covered_by_higher_priority_repo");
    assert_eq!(skip["covering_repo_id"], repository_id);
}

#[then(expr = "the autogen cleanup preview contains delete candidate {string}")]
fn autogen_cleanup_preview_contains_delete_candidate(world: &mut CliWorld, package_id: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "autogen cleanup preview");
    assert_eq!(json["data"]["operation"], "cleanup.preview");
    let candidates = json["data"]["candidates"]
        .as_array()
        .expect("candidates array");
    let candidate = candidates
        .iter()
        .find(|candidate| candidate["package_id"].as_str() == Some(package_id.as_str()))
        .unwrap_or_else(|| {
            panic!("cleanup candidates should contain {package_id}: {candidates:?}")
        });
    assert_eq!(candidate["action"], "delete");
}

#[then(expr = "the autogen repository does not contain generated package {string}")]
fn autogen_repository_does_not_contain_generated_package(world: &mut CliWorld, package_id: String) {
    let path = autogen_repo_path(world).join(package_relative_path(&package_id));
    assert!(
        path.is_dir(),
        "cleanup keeps generated package directory: {path:?}"
    );
    assert_eq!(
        fs::read_dir(&path)
            .expect("generated package dir readable")
            .count(),
        0,
        "generated package directory should be empty after cleanup: {path:?}"
    );
}

#[then(expr = "the app list does not contain package {string}")]
fn app_list_does_not_contain_package(world: &mut CliWorld, package_id: String) {
    let output = run_getter(world, ["app".to_owned(), "list".to_owned()]);
    assert_success(&output);
    let json = parse_stdout(&output);
    let apps = json["data"]["apps"].as_array().expect("apps array");
    assert!(
        apps.iter()
            .all(|app| app["id"].as_str() != Some(package_id.as_str())),
        "app list must not contain {package_id}: {apps:?}"
    );
}

#[then(expr = "I replace generated autogen package {string} with user-edited content")]
fn replace_generated_autogen_package_with_user_edited_content(
    world: &mut CliWorld,
    package_id: String,
) {
    let path = autogen_repo_path(world).join(package_relative_path(&package_id));
    let version_script = path.join("9999.lua");
    assert!(
        version_script.is_file(),
        "generated package version script should exist before edit"
    );
    fs::write(
        &version_script,
        "#!/bin/upa-lua v1\n-- user edited\nreturn package_version {}\n",
    )
    .expect("overwrite generated package with user edit");
}

#[then("local repository has not been written")]
fn local_repository_has_not_been_written(world: &mut CliWorld) {
    let local_path = world
        .data_dir
        .as_ref()
        .expect("data dir exists")
        .join("repo")
        .join("local");
    assert!(
        !local_path.exists(),
        "autogen ownership conflicts must not preserve files into local: {local_path:?}"
    );
}

#[then("no partially usable imported state is created")]
fn no_partially_usable_imported_state(world: &mut CliWorld) {
    let output = run_getter(world, ["app".to_owned(), "list".to_owned()]);
    assert_success(&output);
    let json = parse_stdout(&output);
    assert_eq!(json["data"]["apps"], Value::Array(Vec::new()));
}

#[then("a sanitized migration report is available")]
fn sanitized_migration_report_available(world: &mut CliWorld) {
    let json = current_json(world);
    let report_path = json["error"]["report_path"]
        .as_str()
        .expect("report_path should be a string");
    let report = fs::read_to_string(report_path).expect("report should be readable");
    let report_json: Value = serde_json::from_str(&report).expect("report should be JSON");
    assert_eq!(report_json["ok"], false);
    assert_eq!(report_json["imported_records"], 0);
    assert!(
        report_json.get("source_file_name").is_some()
            || report_json.get("bundle_file_name").is_some()
    );
    assert!(
        report_json.get("raw_bundle").is_none(),
        "report must not include raw bundle content"
    );
}

#[then("the import reports one tracked app")]
fn import_reports_one_tracked_app(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert!(
        json["command"] == "legacy import-room-bundle"
            || json["command"] == "legacy import-room-db"
    );
    assert_eq!(json["data"]["imported_records"], 1);
    assert_eq!(
        json["data"]["apps"].as_array().expect("apps array").len(),
        1
    );
}

#[then("the direct migration reports dropped legacy hub warnings")]
fn direct_migration_reports_dropped_hub_warnings(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "legacy import-room-db");
    assert_eq!(json["data"]["source_counts"]["hub_rows"], 1);
    assert_eq!(json["data"]["source_counts"]["extra_hub_rows"], 1);
    let warnings = json["data"]["warnings"].as_array().expect("warnings array");
    assert!(warnings
        .iter()
        .any(|warning| { warning["code"].as_str() == Some("legacy.dropped_hub_rows") }));
    assert!(warnings
        .iter()
        .any(|warning| { warning["code"].as_str() == Some("legacy.dropped_extra_hub_rows") }));
}

#[then("the direct migration report stays sanitized")]
fn direct_migration_report_stays_sanitized(world: &mut CliWorld) {
    let json = current_json(world);
    let stdout = serde_json::to_string(json).expect("JSON output serializes");
    assert_sanitized_direct_room_report_text(&stdout);
    let report_path = json["data"]["report_path"]
        .as_str()
        .expect("report_path should be a string");
    let report = fs::read_to_string(report_path).expect("report should be readable");
    assert_sanitized_direct_room_report_text(&report);
    let report_json: Value = serde_json::from_str(&report).expect("report should be JSON");
    assert_eq!(report_json["source_counts"]["hub_rows"], 1);
    assert_eq!(report_json["source_counts"]["extra_hub_rows"], 1);
    assert_report_has_drop_warnings(&report_json);
    assert_report_has_pin_version_notice(&report_json);
}

#[then("the output reports the legacy Room migration was already completed")]
fn output_reports_legacy_room_migration_already_completed(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "legacy import-room-db");
    assert_eq!(json["data"]["already_imported"], true);
    assert_eq!(json["data"]["imported_records"], 0);
    assert_eq!(
        json["data"]["apps"].as_array().expect("apps array").len(),
        1
    );
}

#[then("the bundle output reports the legacy Room migration was already completed")]
fn bundle_output_reports_legacy_room_migration_already_completed(world: &mut CliWorld) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "legacy import-room-bundle");
    assert_eq!(json["data"]["already_imported"], true);
    assert_eq!(json["data"]["imported_records"], 0);
    assert_eq!(
        json["data"]["apps"].as_array().expect("apps array").len(),
        1
    );
}

#[then(expr = "the output lists migration report {string}")]
fn output_lists_migration_report(world: &mut CliWorld, code: String) {
    let json = current_json(world);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "legacy report-list");
    let reports = json["data"]["reports"].as_array().expect("reports array");
    assert!(
        reports
            .iter()
            .any(|report| report["code"].as_str() == Some(code.as_str())),
        "reports should contain {code}: {reports:?}"
    );
}

#[then("the direct migration report list stays sanitized")]
fn direct_migration_report_list_stays_sanitized(world: &mut CliWorld) {
    let json = current_json(world);
    let report_list = serde_json::to_string(json).expect("report list serializes");
    assert_sanitized_direct_room_report_text(&report_list);
    let reports = json["data"]["reports"].as_array().expect("reports array");
    let imported = reports
        .iter()
        .find(|report| report["code"].as_str() == Some("migration.imported"))
        .expect("imported report exists");
    assert_eq!(imported["source_counts"]["hub_rows"], 1);
    assert_eq!(imported["source_counts"]["extra_hub_rows"], 1);
    assert_report_has_drop_warnings(imported);
    assert_report_has_pin_version_notice(imported);
}

#[then(expr = "the app list contains imported package {string}")]
fn app_list_contains_imported_package(world: &mut CliWorld, package_id: String) {
    let output = run_getter(world, ["app".to_owned(), "list".to_owned()]);
    assert_success(&output);
    let json = parse_stdout(&output);
    let apps = json["data"]["apps"].as_array().expect("apps array");
    let app = apps
        .iter()
        .find(|app| app["id"].as_str() == Some(package_id.as_str()))
        .unwrap_or_else(|| panic!("app list should contain {package_id}: {apps:?}"));
    assert_eq!(app["favorite"], true);
    assert_eq!(app["pin_version"], "1.20.0");
    // Resolution is derived from repositories on disk; this bundle fixture has
    // no repository directory, so derived resolution is missing_package_definition.
    assert_eq!(app["package_resolution"], "missing_package_definition");
    world.output = Some(output);
    world.json = Some(json);
}

#[then(expr = "the app list contains directly imported package {string}")]
fn app_list_contains_directly_imported_package(world: &mut CliWorld, package_id: String) {
    let output = run_getter(world, ["app".to_owned(), "list".to_owned()]);
    assert_success(&output);
    let json = parse_stdout(&output);
    let apps = json["data"]["apps"].as_array().expect("apps array");
    let app = apps
        .iter()
        .find(|app| app["id"].as_str() == Some(package_id.as_str()))
        .unwrap_or_else(|| panic!("app list should contain {package_id}: {apps:?}"));
    assert_eq!(app["favorite"], true);
    assert_eq!(app["pin_version"], "1.10.0");
    assert_eq!(app["package_resolution"], "missing_package_definition");
    world.output = Some(output);
    world.json = Some(json);
}

fn current_json(world: &mut CliWorld) -> &Value {
    world
        .json
        .get_or_insert_with(|| parse_stdout(world.output.as_ref().expect("command output exists")))
}

fn autogen_repo_path(world: &CliWorld) -> PathBuf {
    world
        .data_dir
        .as_ref()
        .expect("data dir exists")
        .join("repo")
        .join("autogen")
}

fn package_relative_path(package_id: &str) -> PathBuf {
    package_id.split('/').collect()
}

fn create_fixture_lua_repository(
    world: &mut CliWorld,
    repo_id: String,
    package_id: String,
    package_name: String,
) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let repo_path = temp.path().join(format!("repo-{repo_id}"));
    let android_package_name = package_id
        .strip_prefix("android/app/")
        .or_else(|| package_id.strip_prefix("android/"))
        .expect("fixture package id should be android package id");
    let package_dir = repo_path.join(package_relative_path(&package_id));
    fs::create_dir_all(&package_dir).expect("create package dir");
    fs::write(
        package_dir.join("metadata.jsonc"),
        format!(
            r#"{{ "type": "android:app", "display_name": {name:?}, "android": {{ "package_name": {android_package_name:?} }} }}"#,
            name = package_name,
        ),
    )
    .expect("write package metadata");
    fs::write(package_dir.join("Manifest"), "").expect("write Manifest");
    fs::write(
        package_dir.join("9999.lua"),
        format!(
            r#"#!/bin/upa-lua v1
return package_version {{
  installed = {{
    {{ kind = "android_package", package_name = "{android_package_name}" }},
  }},
}}
"#
        ),
    )
    .expect("write package Lua");

    world.fixture_repo_id = Some(repo_id);
    world.fixture_repo_path = Some(repo_path);
    world.fixture_package_id = Some(package_id);
}

fn write_offline_update_fixture(
    world: &mut CliWorld,
    package_id: String,
    installed_version: Option<String>,
    pin_version: Option<String>,
    versions: String,
) {
    let candidates: Vec<Value> = versions
        .split(',')
        .map(str::trim)
        .filter(|version| !version.is_empty())
        .map(|version| {
            serde_json::json!({
                "version": version,
                "channel": "stable",
                "source": "offline-fixture",
                "artifacts": [
                    {
                        "name": "APK",
                        "url": format!("https://example.invalid/{version}.apk"),
                        "file_name": "app.apk",
                    }
                ],
            })
        })
        .collect();
    write_offline_update_fixture_with_candidates(
        world,
        package_id,
        installed_version,
        pin_version,
        candidates,
    );
}

fn write_offline_update_fixture_with_candidates(
    world: &mut CliWorld,
    package_id: String,
    installed_version: Option<String>,
    pin_version: Option<String>,
    candidates: Vec<Value>,
) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let fixture = temp.path().join("offline-update-fixture.json");
    fs::write(
        &fixture,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "getter-offline-update-check",
            "version": 1,
            "package_id": package_id,
            "installed_version": installed_version,
            "pin_version": pin_version,
            "candidates": candidates,
        }))
        .expect("fixture serializes"),
    )
    .expect("write offline update fixture");
    world.update_fixture = Some(fixture);
}

fn create_fixture_legacy_room_db(path: &PathBuf, version: u32, include_app_table: bool) {
    let conn = Connection::open(path).expect("create legacy Room fixture");
    conn.pragma_update(None, "user_version", version)
        .expect("set user_version");
    if include_app_table {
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
        .expect("create legacy tables");
        let app_id = r#"{"android_app_package":"org.fdroid.fdroid"}"#;
        conn.execute(
            "INSERT INTO app(id, name, app_id, ignore_version_number, star) VALUES (1, 'F-Droid', ?1, '1.10.0', 1)",
            [app_id],
        )
        .expect("insert app");
        conn.execute(
            "INSERT INTO extra_app(id, app_id, mark_version_number) VALUES (1, ?1, '1.20.0')",
            [app_id],
        )
        .expect("insert extra app");
        conn.execute(
            "INSERT INTO hub(uuid, hub_config, auth, ignore_app_id_list, user_ignore_app_id_list) VALUES ('legacy-hub', '{\"secret\":\"UA_DIRECT_DB_SENTINEL_SECRET\"}', '{\"token\":\"UA_DIRECT_DB_SENTINEL_TOKEN\"}', '[]', '[]')",
            [],
        )
        .expect("insert hub");
        conn.execute(
            "INSERT INTO extra_hub(id, enable_global, url_replace_search, url_replace_string) VALUES ('GLOBAL', 1, 'UA_DIRECT_DB_SENTINEL_SEARCH', 'UA_DIRECT_DB_SENTINEL_REPLACE')",
            [],
        )
        .expect("insert extra hub");
    }
}

fn assert_report_has_drop_warnings(report: &Value) {
    let warnings = report["warnings"].as_array().expect("warnings array");
    assert!(warnings
        .iter()
        .any(|warning| warning["code"].as_str() == Some("legacy.dropped_hub_rows")));
    assert!(warnings
        .iter()
        .any(|warning| warning["code"].as_str() == Some("legacy.dropped_extra_hub_rows")));
}

fn assert_report_has_pin_version_notice(report: &Value) {
    let notices = report["notices"].as_array().expect("notices array");
    assert!(notices.iter().any(|notice| {
        notice["code"].as_str() == Some("migration.renamed_ignored_version_to_pin_version")
    }));
}

fn assert_sanitized_direct_room_report_text(text: &str) {
    for forbidden in [
        "UA_DIRECT_DB_SENTINEL_SECRET",
        "UA_DIRECT_DB_SENTINEL_TOKEN",
        "UA_DIRECT_DB_SENTINEL_SEARCH",
        "UA_DIRECT_DB_SENTINEL_REPLACE",
        "legacy-hub",
    ] {
        assert!(
            !text.contains(forbidden),
            "direct Room migration report must not expose {forbidden}: {text}"
        );
    }
}

fn create_custom_fixture_lua_repository(
    world: &mut CliWorld,
    repo_id: String,
    package_id: String,
    package_source: String,
) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let repo_path = temp.path().join(format!("repo-{repo_id}"));
    let package_dir = repo_path.join(package_id.replace('/', std::path::MAIN_SEPARATOR_STR));
    fs::create_dir_all(&package_dir).expect("create package dir");
    fs::write(
        package_dir.join("metadata.jsonc"),
        r#"{ "type": "android:app", "display_name": "F-Droid", "android": { "package_name": "org.fdroid.fdroid" } }"#,
    )
    .expect("write package metadata");
    fs::write(package_dir.join("1.20.0.lua"), package_source).expect("write package Lua");

    world.fixture_repo_id = Some(repo_id);
    world.fixture_repo_path = Some(repo_path);
    world.fixture_package_id = Some(package_id);
}

fn run_getter_repo_add_with_priority(world: &mut CliWorld, repo_id: &str, priority: i32) {
    let temp = world.temp.as_ref().expect("tempdir exists");
    let repo_path = temp.path().join(format!("repo-{repo_id}"));
    let output = run_getter(
        world,
        [
            "repo".to_owned(),
            "add".to_owned(),
            repo_id.to_owned(),
            repo_path.to_string_lossy().to_string(),
            "--priority".to_owned(),
            priority.to_string(),
        ],
    );
    world.output = Some(output);
    world.json = None;
}

fn run_getter<I>(world: &CliWorld, command_args: I) -> std::process::Output
where
    I: IntoIterator<Item = String>,
{
    let exe = env!("CARGO_BIN_EXE_getter-cli");
    let data_dir = world.data_dir.as_ref().expect("data dir exists");
    let mut command = Command::new(exe);
    command.arg("--data-dir").arg(data_dir);
    for arg in command_args {
        command.arg(arg);
    }
    command.output().expect("run getter binary")
}

fn assert_success(output: &std::process::Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout(output);
    assert_eq!(json["ok"], true);
}

fn parse_stdout(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout should be JSON: {error}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[tokio::main]
async fn main() {
    let features = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/features/cli");
    CliWorld::cucumber()
        .fail_on_skipped()
        .max_concurrent_scenarios(Some(1))
        .run_and_exit(features)
        .await;
}
