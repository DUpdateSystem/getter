use getter_cli::{run, ExitCode};
use serde_json::Value;
use std::fs;

#[test]
fn config_show_cli_returns_effective_config_per_package_and_errors_on_broken_lua() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let portage = data_dir.join("etc/portage");
    let env_dir = portage.join("env");
    fs::create_dir_all(&env_dir).unwrap();

    fs::write(
        portage.join("make.conf.lua"),
        "ACCEPT_KEYWORDS = \"stable\"\nMAKEOPTS = \"-j32\"\n",
    )
    .unwrap();
    fs::write(
        portage.join("package.env"),
        "android/com.example.app beta-off\n",
    )
    .unwrap();
    fs::write(
        env_dir.join("beta-off.lua"),
        "ACCEPT_KEYWORDS = \"~prerelease -~beta\"\n",
    )
    .unwrap();
    fs::write(portage.join("mirrors"), "github https://gh.example/\n").unwrap();
    fs::write(portage.join("package.use"), "android/com.example.app foo\n").unwrap();
    fs::write(
        portage.join("package.license"),
        "android/com.example.app MIT\n",
    )
    .unwrap();

    let global = run([
        "getter",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "config",
        "show",
    ]);
    assert_eq!(global.exit_code, ExitCode::Success, "{}", global.stdout);
    let global_json: Value = serde_json::from_str(&global.stdout).unwrap();
    assert_eq!(global_json["command"], "config show");
    assert_eq!(
        global_json["data"]["values"]["MAKEOPTS"]["effective_jobs"],
        32
    );
    assert_eq!(
        global_json["data"]["mirrors_replace_lua_url_rewriting"],
        false
    );

    let scoped = run([
        "getter",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "config",
        "show",
        "--package",
        "android/com.example.app",
        "--name",
        "ACCEPT_KEYWORDS",
    ]);
    assert_eq!(scoped.exit_code, ExitCode::Success, "{}", scoped.stdout);
    let scoped_json: Value = serde_json::from_str(&scoped.stdout).unwrap();
    assert_eq!(scoped_json["data"]["name"], "ACCEPT_KEYWORDS");
    let kws = scoped_json["data"]["effective"].as_array().unwrap();
    assert!(kws.iter().any(|v| v == "~prerelease"));
    assert!(!kws.iter().any(|v| v == "~beta"));

    // Broken make.conf.lua must fail loudly rather than returning defaults.
    fs::write(portage.join("make.conf.lua"), "ACCEPT_KEYWORDS = (\n").unwrap();
    let broken = run([
        "getter",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "config",
        "show",
    ]);
    assert_ne!(broken.exit_code, ExitCode::Success);
    assert!(broken.stdout.contains("config.error"));
}

fn config(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_getter-cli"))
        .arg("--data-dir")
        .arg(dir)
        .arg("config")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn the_export_limit_covers_the_complete_cli_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("etc/portage/make.conf.lua");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "--").unwrap();
    let initial = config(dir.path(), &["backup"]);
    assert!(initial.status.success());
    let limit = getter_operations::local_settings::MAX_BACKUP_BYTES;
    let mut comment = format!("--{}", "x".repeat(limit - initial.stdout.len()));
    fs::write(&path, &comment).unwrap();
    let exact = config(dir.path(), &["backup"]);
    assert!(exact.status.success());
    assert_eq!(exact.stdout.len(), limit);
    let backup = dir.path().join("backup.json");
    fs::write(&backup, exact.stdout).unwrap();
    assert!(config(dir.path(), &["restore", backup.to_str().unwrap()])
        .status
        .success());
    comment.push('x');
    fs::write(path, comment).unwrap();
    let large = config(dir.path(), &["backup"]);
    assert!(!large.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&large.stdout).unwrap()["ok"],
        false
    );
}

#[test]
fn a_partial_restore_returns_an_error_with_the_per_file_report() {
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("backup.json");
    let bundle = serde_json::json!({"format":"upgradeall-getter-backup","version":1,"files":[
        {"path":"var/lib/portage/world","content":"android/app/a\n"},
        {"path":"etc/portage/bad.conf","content":"unsupported"}
    ]});
    fs::write(&backup, bundle.to_string()).unwrap();
    let output = config(
        dir.path(),
        &["restore", backup.to_str().unwrap(), "--confirm"],
    );
    assert!(!output.status.success());
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["error"]["code"], "config.restore_failed");
    assert_eq!(
        reply["error"]["report"]["restored"][0],
        "var/lib/portage/world"
    );
    assert!(reply["error"]["report"]["failed"]["etc/portage/bad.conf"].is_string());
}

#[test]
fn backup_restore_requires_an_independent_decision_about_the_node_id() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let call = |dir: &std::path::Path, args: &[&str]| {
        let output = config(dir, args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let native = |dir: &std::path::Path, params| {
        let request = serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"local.settings", "params":params});
        let raw = getter_operations::local_settings::handle_json_rpc(dir, &request);
        let mut reply: Value = serde_json::from_str(&raw).unwrap();
        assert!(reply.get("result").is_some(), "{reply}");
        reply["result"].take()
    };
    let original = call(source.path(), &["node-id"])["data"]["node_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let local = call(target.path(), &["node-id"])["data"]["node_id"].clone();
    let world = "var/lib/portage/world";
    fs::create_dir_all(source.path().join("var/lib/portage")).unwrap();
    fs::write(source.path().join(world), "android/app/a\n").unwrap();
    for private in [
        "var/lib/getter/peer/key",
        "var/lib/getter/peer/grants",
        "cache.db",
        "main.db",
    ] {
        fs::write(source.path().join(private), "not portable").unwrap();
    }
    let output = config(source.path(), &["backup"]);
    assert!(output.status.success());
    let backup = String::from_utf8(output.stdout).unwrap();
    assert!(!backup.contains("not portable"));
    assert_eq!(
        serde_json::from_str::<Value>(&backup).unwrap()["data"]["node_id_file"]["content"],
        format!("{original}\n")
    );
    let apply = |confirm, restore_id| {
        native(
            target.path(),
            serde_json::json!({
                "action":"restore", "content":backup, "confirm":confirm, "restore_id":restore_id
            }),
        )
    };
    assert_eq!(apply(false, false)["node_id"], original);
    assert!(!target.path().join(world).exists());
    assert_eq!(call(target.path(), &["node-id"])["data"]["node_id"], local);
    assert_eq!(apply(true, false)["restored"], serde_json::json!([world]));
    assert_eq!(
        fs::read_to_string(target.path().join(world))
            .unwrap()
            .trim(),
        "android/app/a"
    );
    assert_eq!(call(target.path(), &["node-id"])["data"]["node_id"], local);
    assert_eq!(apply(true, true)["failed"], serde_json::json!({}));
    assert_eq!(
        call(target.path(), &["node-id"])["data"]["node_id"],
        original
    );

    let portable = native(source.path(), serde_json::json!({"action":"backup"}));
    let file = source.path().join("backup.json");
    fs::write(&file, portable.to_string()).unwrap();
    let path = file.to_str().unwrap();
    let target = tempfile::tempdir().unwrap();
    let preview = call(target.path(), &["restore", path]);
    assert_eq!(preview["data"]["node_id"], original);
    assert!(!target.path().join(world).exists());
    call(target.path(), &["restore", path, "--confirm"]);
    assert_ne!(
        call(target.path(), &["node-id"])["data"]["node_id"],
        original
    );
    call(
        target.path(),
        &["restore", path, "--confirm", "--restore-id"],
    );
    assert_eq!(
        call(target.path(), &["node-id"])["data"]["node_id"],
        original
    );
}

#[test]
fn config_schema_classify_and_read_cli_work() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let portage = data_dir.join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    fs::write(portage.join("make.conf.lua"), "MAKEOPTS = \"-j32\"\n").unwrap();

    let schema = run([
        "getter",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "config",
        "schema",
    ]);
    assert_eq!(schema.exit_code, ExitCode::Success, "{}", schema.stdout);
    let schema_json: Value = serde_json::from_str(&schema.stdout).unwrap();
    assert_eq!(schema_json["command"], "config schema");
    assert_eq!(schema_json["data"]["version"], 1);

    let cls = run([
        "getter",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "config",
        "classify",
    ]);
    assert_eq!(cls.exit_code, ExitCode::Success, "{}", cls.stdout);
    let cls_json: Value = serde_json::from_str(&cls.stdout).unwrap();
    assert_eq!(cls_json["command"], "config classify");
    assert_eq!(cls_json["data"]["files"][0]["mode"], "simple");

    let read_out = run([
        "getter",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "config",
        "read",
        "etc/portage/make.conf.lua",
    ]);
    assert_eq!(read_out.exit_code, ExitCode::Success, "{}", read_out.stdout);
    let read_json: Value = serde_json::from_str(&read_out.stdout).unwrap();
    assert_eq!(read_json["command"], "config read");
    assert_eq!(read_json["data"]["bytes"], "MAKEOPTS = \"-j32\"\n");
    assert_eq!(read_json["data"]["exists"], true);
}
