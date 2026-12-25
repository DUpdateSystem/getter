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
