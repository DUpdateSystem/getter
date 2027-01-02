#![cfg(feature = "lua")]

use getter_core::{PackageId, RepositoryId};
use getter_operations::config::{ConfigError, ConfigLayerKind, ConfigRawValue};
use getter_operations::config_lua::{
    evaluate_config_lua_source, load_build_config, load_effective_config_for_package_with_env,
    load_effective_config_with_env,
};
use getter_storage::text_state::KeywordToken;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[test]
fn loads_make_conf_lua_with_array_sugar_and_stacking() {
    let dir = tempfile::tempdir().unwrap();
    let profile_dir = dir.path().join("etc/portage/profile");
    let etc_portage = dir.path().join("etc/portage");
    let globals_dir = dir.path().join("usr/share/getter");
    fs::create_dir_all(&profile_dir).unwrap();
    fs::create_dir_all(&etc_portage).unwrap();
    fs::create_dir_all(&globals_dir).unwrap();

    fs::write(
        profile_dir.join("make.defaults.lua"),
        r#"
ACCEPT_KEYWORDS = { "stable", "~beta" }
USE = "from_profile"
"#,
    )
    .unwrap();

    fs::write(
        globals_dir.join("make.globals.lua"),
        r#"
MAKEOPTS = "-j8"
"#,
    )
    .unwrap();

    fs::write(
        etc_portage.join("make.conf.lua"),
        r#"
ACCEPT_KEYWORDS = { "-~beta", "~prerelease" }
FEATURES = { "userpriv", "test", "my-custom" }
GENTOO_MIRRORS = { "https://mirror1.example/distfiles", "https://mirror2.example/distfiles" }
MAKEOPTS = "-j32"
FETCHCOMMAND = "curl -o ${FILE} ${URI}"
http_proxy = "http://conf.proxy:8080"
EXTRA_FLAG = true
"#,
    )
    .unwrap();

    let mut env = BTreeMap::new();
    env.insert("https_proxy".to_owned(), "http://env.proxy:8443".to_owned());

    let cfg = load_effective_config_with_env(dir.path(), &env).unwrap();

    assert!(cfg.accept_keywords.accepts(KeywordToken::Stable));
    assert!(cfg.accept_keywords.accepts(KeywordToken::Prerelease));
    assert!(!cfg.accept_keywords.accepts(KeywordToken::Beta));
    assert!(cfg.features.contains("userpriv"));
    assert!(cfg.features.contains("test"));
    assert!(cfg.features.unknown_tokens().contains("my-custom"));
    assert!(!cfg.features.allows_manifest_bypass());
    assert!(cfg.manifest_required_for_package(false));
    assert!(!cfg.manifest_required_for_package(true));
    assert_eq!(cfg.makeopts.effective_jobs(), 32);
    assert_eq!(
        cfg.gentoo_mirrors,
        vec![
            "https://mirror1.example/distfiles",
            "https://mirror2.example/distfiles"
        ]
    );
    assert_eq!(cfg.http_proxy.as_deref(), Some("http://conf.proxy:8080"));
    assert_eq!(cfg.https_proxy.as_deref(), Some("http://env.proxy:8443"));
    assert_eq!(cfg.fetchcommand.as_deref(), Some("curl -o ${FILE} ${URI}"));
    assert_eq!(cfg.unknown_variables.len(), 1);
    assert_eq!(cfg.unknown_variables[0].name, "EXTRA_FLAG");
    assert_eq!(cfg.unknown_variables[0].value, ConfigRawValue::Bool(true));
}

#[test]
fn build_config_uses_host_in_every_layer_and_defaults_to_native() {
    let dir = tempfile::tempdir().unwrap();
    let portage = dir.path().join("etc/portage");
    let globals = dir.path().join("usr/share/getter");
    fs::create_dir_all(portage.join("profile")).unwrap();
    fs::create_dir_all(portage.join("env")).unwrap();
    fs::create_dir_all(&globals).unwrap();
    fs::write(
        portage.join("profile/make.defaults.lua"),
        "BUILD_NODE = ctx.host.os",
    )
    .unwrap();
    fs::write(
        globals.join("make.globals.lua"),
        "CONTAINER_IMAGE = ctx.host.arch",
    )
    .unwrap();
    fs::write(
        portage.join("make.conf.lua"),
        r#"
BUILD_EXECUTOR = ctx.build.os .. "/" .. ctx.build.arch
CONTAINER_INIT = "init"
CONTAINER_RUNTIME = "runtime"
if ctx.host.os == "custom" then BUILD_RUNNER = "wrapper" end
"#,
    )
    .unwrap();
    fs::write(
        portage.join("package.env"),
        "android/app/org.example target\n",
    )
    .unwrap();
    fs::write(
        portage.join("env/target.lua"),
        r#"
CONTAINER_INIT = ""
if ctx.host.arch == "foreign" then CONTAINER_FILE = "cross" end
"#,
    )
    .unwrap();

    let pkg: PackageId = "android/app/org.example".parse().unwrap();
    let repo = RepositoryId::new("main").unwrap();
    let native = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg,
        Some("1"),
        Some(&repo),
        &BTreeMap::from([("CONTAINER_RUNTIME".to_owned(), "env".to_owned())]),
    )
    .unwrap();
    assert_eq!(native.build["BUILD_NODE"], std::env::consts::OS);
    assert_eq!(native.build["CONTAINER_IMAGE"], std::env::consts::ARCH);
    assert_eq!(native.build["CONTAINER_RUNTIME"], "env");
    assert_eq!(native.build["CONTAINER_INIT"], "");
    assert_eq!(
        native.winning_source["CONTAINER_INIT"].layer,
        ConfigLayerKind::PackageEnv
    );
    assert!(!native.build.contains_key("BUILD_RUNNER"));
    assert!(!native.build.contains_key("CONTAINER_FILE"));

    let cross = load_build_config(dir.path(), &pkg, "1", &repo, "custom", "foreign", None).unwrap();
    assert_eq!(
        cross.build["BUILD_EXECUTOR"],
        format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
    );
    assert_eq!(cross.build["BUILD_NODE"], "custom");
    assert_eq!(cross.build["CONTAINER_IMAGE"], "foreign");
    assert_eq!(cross.build["BUILD_RUNNER"], "wrapper");
    assert_eq!(cross.build["CONTAINER_FILE"], "cross");
    assert!(cross.unknown_variables.is_empty());
}

#[test]
fn loads_make_conf_directory_in_lexical_order() {
    let dir = tempfile::tempdir().unwrap();
    let conf_dir = dir.path().join("etc/portage/make.conf");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::write(conf_dir.join("10-base.lua"), "MAKEOPTS = \"-j6\"\n").unwrap();
    fs::write(conf_dir.join("20-override.lua"), "MAKEOPTS = \"-j24\"\n").unwrap();
    fs::write(conf_dir.join(".ignored.lua"), "MAKEOPTS = \"-j99\"\n").unwrap();
    fs::write(conf_dir.join("backup.lua~"), "MAKEOPTS = \"-j88\"\n").unwrap();

    let cfg = load_effective_config_with_env(dir.path(), &BTreeMap::new()).unwrap();
    assert_eq!(cfg.makeopts.effective_jobs(), 24);
}

#[test]
fn sandbox_blocks_io_os_debug_package_require_load_and_random() {
    let forbidden_snippets = [
        "DISTDIR = io.open(\"/etc/passwd\")",
        "DISTDIR = tostring(os.time())",
        "DISTDIR = tostring(debug.getinfo)",
        "DISTDIR = tostring(package.loaded)",
        "DISTDIR = require(\"os\")",
        "DISTDIR = dofile(\"x.lua\")",
        "DISTDIR = load(\"return 1\")",
        "DISTDIR = loadfile(\"x.lua\")",
        "DISTDIR = loadstring(\"return 1\")",
        "DISTDIR = tostring(math.random())",
        "math.randomseed(1)",
        "DISTDIR = tostring(collectgarbage(\"count\"))",
        "DISTDIR = tostring(string.dump)",
        "DISTDIR = tostring(_G)",
    ];

    for snippet in forbidden_snippets {
        let result = evaluate_config_lua_source(
            ConfigLayerKind::MakeConf,
            Path::new("etc/portage/make.conf.lua"),
            snippet,
        );
        // For string.dump / _G / math.randomseed etc., either runtime error (nil call/index)
        // or tostring(nil) -> "nil" confirms absence. Ensure no API succeeded.
        match result {
            Err(ConfigError::Parse { .. }) => {}
            Ok(layer) => {
                assert_eq!(
                    layer.values.get("DISTDIR").map(String::as_str),
                    Some("nil"),
                    "sandbox leaked API for snippet: {snippet}"
                );
            }
            Err(other) => panic!("unexpected error for '{snippet}': {other}"),
        }
    }
}

#[test]
fn parse_error_includes_path_line_and_stops_stack() {
    let dir = tempfile::tempdir().unwrap();
    let conf_dir = dir.path().join("etc/portage/make.conf");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::write(
        conf_dir.join("10-broken.lua"),
        "MAKEOPTS = \"-j4\"\nACCEPT_KEYWORDS =\n",
    )
    .unwrap();
    fs::write(conf_dir.join("20-later.lua"), "MAKEOPTS = \"-j16\"\n").unwrap();

    let err = load_effective_config_with_env(dir.path(), &BTreeMap::new()).unwrap_err();
    match err {
        ConfigError::Parse {
            path,
            line,
            message,
        } => {
            assert!(path.ends_with("10-broken.lua"));
            assert!(line >= 2, "expected line >= 2, got {line}: {message}");
            assert!(!message.is_empty());
        }
        other => panic!("expected parse error, got {other}"),
    }
}

#[test]
fn records_functions_without_executing_them() {
    let layer = evaluate_config_lua_source(
        ConfigLayerKind::PackageEnv,
        Path::new("etc/portage/env/custom.lua"),
        r#"
ACCEPT_KEYWORDS = "~prerelease"
function pre_pkg_pretend(ctx)
  error("must not execute during config pass")
end
"#,
    )
    .unwrap();

    assert!(layer.has_functions);
    assert_eq!(
        layer.values.get("ACCEPT_KEYWORDS").map(String::as_str),
        Some("~prerelease")
    );
}

#[test]
fn rejects_non_string_and_non_array_table_values() {
    let num_err = evaluate_config_lua_source(
        ConfigLayerKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "MAKEOPTS = 4",
    )
    .unwrap_err();
    assert!(matches!(num_err, ConfigError::Validation { .. }));

    let map_err = evaluate_config_lua_source(
        ConfigLayerKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        r#"FEATURES = { userpriv = true }"#,
    )
    .unwrap_err();
    assert!(matches!(map_err, ConfigError::Validation { .. }));
}

#[test]
fn rejects_binary_bytecode_chunks() {
    let bytecode = "\x1bLJ\x01\x00";
    let err = evaluate_config_lua_source(
        ConfigLayerKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        bytecode,
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Parse { .. }));
}

#[test]
fn loads_per_package_config_with_package_env_dir_use_license_and_mirrors() {
    let dir = tempfile::tempdir().unwrap();
    let etc_portage = dir.path().join("etc/portage");
    let profile_dir = etc_portage.join("profile");
    let env_dir = etc_portage.join("env");
    let pe_dir = etc_portage.join("package.env");
    let pu_dir = etc_portage.join("package.use");
    let pl_dir = etc_portage.join("package.license");
    let mirrors_dir = etc_portage.join("mirrors");
    for d in [
        &profile_dir,
        &env_dir,
        &pe_dir,
        &pu_dir,
        &pl_dir,
        &mirrors_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        profile_dir.join("make.defaults.lua"),
        r#"
ACCEPT_KEYWORDS = "stable"
USE = "from_profile"
"#,
    )
    .unwrap();
    fs::write(
        etc_portage.join("make.conf.lua"),
        r#"
ACCEPT_KEYWORDS = "stable ~beta"
ACCEPT_LICENSE = "-* @FREE"
FEATURES = { "userpriv", "my-unknown" }
USE = "from_conf"
MAKEOPTS = "-j32"
"#,
    )
    .unwrap();

    // Multiple env files on one line + directory lexical order + ignored dotfiles/backups
    fs::write(
        pe_dir.join("10-base"),
        "android/app/org.fdroid.fdroid fdroid ~prerelease-off\n",
    )
    .unwrap();
    fs::write(
        pe_dir.join("20-override"),
        "android/app/org.fdroid.fdroid reenable\n",
    )
    .unwrap();
    fs::write(
        pe_dir.join(".ignored"),
        "android/app/org.fdroid.fdroid missing\n",
    )
    .unwrap();
    fs::write(
        pe_dir.join("backup~"),
        "android/app/org.fdroid.fdroid missing\n",
    )
    .unwrap();

    fs::write(
        env_dir.join("fdroid.lua"),
        r#"
ACCEPT_KEYWORDS = { "~prerelease", "-~beta" }
USE = "from_fdroid"
function pre_pkg_pretend(ctx)
  error("must never execute in config pass")
end
"#,
    )
    .unwrap();
    fs::write(
        env_dir.join("~prerelease-off.lua"),
        r#"ACCEPT_KEYWORDS = "-~prerelease""#,
    )
    .unwrap();
    fs::write(
        env_dir.join("reenable.lua"),
        r#"
ACCEPT_KEYWORDS = "~prerelease"
ACCEPT_LICENSE = "BSD"
"#,
    )
    .unwrap();

    // package.use directory
    fs::write(
        pu_dir.join("10-use"),
        "android/app/org.fdroid.fdroid -from_conf pkg_flag\n",
    )
    .unwrap();

    // package.license directory
    fs::write(
        pl_dir.join("10-lic"),
        "android/app/org.fdroid.fdroid -BSD Apache-2.0\n",
    )
    .unwrap();

    // mirrors directory with github group (C2)
    fs::write(
        mirrors_dir.join("10-github"),
        "github https://ghproxy.example/\n",
    )
    .unwrap();

    let pkg_id: PackageId = "android/app/org.fdroid.fdroid".parse().unwrap();
    let cfg = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg_id,
        Some("1.20.0"),
        None,
        &BTreeMap::new(),
    )
    .unwrap();

    // C5: ~prerelease on, ~beta removed
    assert!(cfg.accept_keywords.accepts(KeywordToken::Stable));
    assert!(cfg.accept_keywords.accepts(KeywordToken::Prerelease));
    assert!(!cfg.accept_keywords.accepts(KeywordToken::Beta));

    // C7 + U7 + C2
    assert!(cfg.features.contains("userpriv"));
    assert!(!cfg.features.allows_manifest_bypass());
    assert_eq!(cfg.makeopts.effective_jobs(), 32);
    assert!(!cfg.mirrors_replace_lua_url_rewriting());
    assert_eq!(
        cfg.mirror_group("github"),
        Some(["https://ghproxy.example/".to_owned()].as_slice())
    );

    // package.use + USE_ORDER
    assert!(cfg.use_flags.is_enabled("from_profile"));
    assert!(!cfg.use_flags.is_enabled("from_conf"));
    assert!(cfg.use_flags.is_enabled("from_fdroid"));
    assert!(cfg.use_flags.is_enabled("pkg_flag"));

    // package.license
    assert!(cfg.accept_license.accepts("@FREE"));
    assert!(cfg.accept_license.accepts("Apache-2.0"));
    assert!(!cfg.accept_license.accepts("BSD"));
    assert_eq!(
        cfg.winning_source.get("ACCEPT_LICENSE").map(|s| s.layer),
        Some(ConfigLayerKind::PackageLicense)
    );

    // unknown-features-warn enabled by default
    assert!(cfg
        .warnings
        .iter()
        .any(|w| w.code == "config.feature_unknown" && w.token.as_deref() == Some("my-unknown")));
}

#[test]
fn package_env_rejects_late_hook_collision_slots_and_missing_env_file() {
    let dir = tempfile::tempdir().unwrap();
    let etc_portage = dir.path().join("etc/portage");
    let env_dir = etc_portage.join("env");
    fs::create_dir_all(env_dir.join("android/app")).unwrap();
    fs::write(env_dir.join("custom.lua"), "MAKEOPTS = \"-j6\"\n").unwrap();
    fs::write(
        env_dir.join("android/app/org.example.lua"),
        "function pre_pkg_pretend(ctx) end\n",
    )
    .unwrap();
    fs::write(
        env_dir.join("android/app/org.example-1.0.0.lua"),
        "function pre_pkg_pretend(ctx) end\n",
    )
    .unwrap();

    let pkg_id: PackageId = "android/app/org.example".parse().unwrap();

    // Valid early config file allowed alongside separate late hook file.
    fs::write(
        etc_portage.join("package.env"),
        "android/app/org.example custom\n",
    )
    .unwrap();
    let cfg = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg_id,
        Some("1.0.0"),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(cfg.makeopts.effective_jobs(), 6);

    // Direct reference to env/<package-id>.lua rejected.
    fs::write(
        etc_portage.join("package.env"),
        "android/app/org.example android/app/org.example\n",
    )
    .unwrap();
    let err = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg_id,
        Some("1.0.0"),
        None,
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Conflict { .. }));

    // Direct reference to env/<package-id>-<version>.lua rejected.
    fs::write(
        etc_portage.join("package.env"),
        "android/app/org.example android/app/org.example-1.0.0\n",
    )
    .unwrap();
    let err = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg_id,
        Some("1.0.0"),
        None,
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Conflict { .. }));

    // Slot syntax rejected.
    fs::write(
        etc_portage.join("package.env"),
        "android/app/org.example android/app/org.example:0\n",
    )
    .unwrap();
    let err = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg_id,
        Some("1.0.0"),
        None,
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Parse { .. }));

    // Missing env/<name>.lua rejected.
    fs::write(
        etc_portage.join("package.env"),
        "android/app/org.example nonexistent\n",
    )
    .unwrap();
    let err = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg_id,
        Some("1.0.0"),
        None,
        &BTreeMap::new(),
    )
    .unwrap_err();
    assert!(matches!(err, ConfigError::Validation { .. }));
}

#[test]
fn package_env_sandbox_blocks_unsafe_apis_and_halts_on_error() {
    let dir = tempfile::tempdir().unwrap();
    let etc_portage = dir.path().join("etc/portage");
    let env_dir = etc_portage.join("env");
    fs::create_dir_all(&env_dir).unwrap();

    fs::write(
        etc_portage.join("package.env"),
        "android/app/org.example bad later\n",
    )
    .unwrap();
    fs::write(
        env_dir.join("bad.lua"),
        "MAKEOPTS = \"-j2\"\nDISTDIR = io.open(\"/etc/passwd\")\n",
    )
    .unwrap();
    fs::write(env_dir.join("later.lua"), "MAKEOPTS = \"-j16\"\n").unwrap();

    let pkg_id: PackageId = "android/app/org.example".parse().unwrap();
    let err = load_effective_config_for_package_with_env(
        dir.path(),
        &pkg_id,
        None,
        None,
        &BTreeMap::new(),
    )
    .unwrap_err();
    match err {
        ConfigError::Parse { path, line, .. } => {
            assert!(path.ends_with("bad.lua"));
            assert!(line >= 2, "expected line >= 2, got {line}");
        }
        other => panic!("expected parse error from sandboxed package.env, got {other}"),
    }
}

#[test]
fn mirrors_parse_error_halts_global_load() {
    let dir = tempfile::tempdir().unwrap();
    let etc_portage = dir.path().join("etc/portage");
    fs::create_dir_all(&etc_portage).unwrap();
    fs::write(etc_portage.join("mirrors"), "github not-a-uri\n").unwrap();

    let err = load_effective_config_with_env(dir.path(), &BTreeMap::new()).unwrap_err();
    assert!(matches!(err, ConfigError::Parse { .. }));
}

#[test]
fn config_get_rpc_returns_full_lua_provenance_functions_and_per_package_layers() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let portage = data_dir.join("etc/portage");
    let env_dir = portage.join("env");
    fs::create_dir_all(&env_dir).unwrap();

    fs::write(
        portage.join("make.conf.lua"),
        r#"
ACCEPT_KEYWORDS = "stable"
MAKEOPTS = "-j32"
http_proxy = "http://127.0.0.1:8080"
DISTDIR = "/tmp/custom-dist"
BUILD_NODE = ctx.host.os
MY_UNKNOWN = "hello"
function src_prepare()
    return true
end
"#,
    )
    .unwrap();
    fs::write(
        portage.join("package.env"),
        "android/app/org.fdroid.fdroid fdroid\n",
    )
    .unwrap();
    fs::write(
        env_dir.join("fdroid.lua"),
        r#"ACCEPT_KEYWORDS = "~prerelease -~beta""#,
    )
    .unwrap();
    fs::write(portage.join("mirrors"), "github https://gh.example/\n").unwrap();
    fs::write(
        portage.join("package.use"),
        "android/app/org.fdroid.fdroid flag1\n",
    )
    .unwrap();
    fs::write(
        portage.join("package.license"),
        "android/app/org.fdroid.fdroid Apache-2.0\n",
    )
    .unwrap();

    let raw = getter_operations::handle_json_rpc_at(
        data_dir,
        r#"{"jsonrpc":"2.0","id":1,"method":"config.get","params":{"atom":"android/app/org.fdroid.fdroid","name":"BUILD_NODE"}}"#,
    );
    let resp: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let result = &resp["result"];
    assert_eq!(result["values"]["MAKEOPTS"]["effective_jobs"], 32);
    assert_eq!(result["values"]["DISTDIR"], "/tmp/custom-dist");
    assert_eq!(result["values"]["BUILD_NODE"], std::env::consts::OS);
    assert_eq!(result["effective"], std::env::consts::OS);
    assert_eq!(result["values"]["http_proxy"], "http://127.0.0.1:8080");
    assert_eq!(result["mirrors"]["github"][0], "https://gh.example/");
    assert_eq!(result["mirrors_replace_lua_url_rewriting"], false);
    assert_eq!(result["has_functions"], true);
    assert!(!result["files_with_functions"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(result["unknown_variables"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["name"] == "MY_UNKNOWN"));
    let kws = result["values"]["ACCEPT_KEYWORDS"]["tokens"]
        .as_array()
        .unwrap();
    assert!(kws.iter().any(|k| k == "~prerelease"));
    assert!(!kws.iter().any(|k| k == "~beta"));
    let use_layers: Vec<&str> = result["contributing_sources"]["USE"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["layer"].as_str().unwrap())
        .collect();
    assert!(use_layers.contains(&"package_use"));
    let lic_layers: Vec<&str> = result["contributing_sources"]["ACCEPT_LICENSE"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["layer"].as_str().unwrap())
        .collect();
    assert!(lic_layers.contains(&"package_license"));
    assert_eq!(
        result["winning_source"]["ACCEPT_KEYWORDS"]["layer"],
        "package_env"
    );
}

#[test]
fn config_get_rpc_surfaces_invalid_lua_syntax_as_structured_error() {
    let temp = tempfile::tempdir().unwrap();
    let portage = temp.path().join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    fs::write(
        portage.join("make.conf.lua"),
        "ACCEPT_KEYWORDS = \"stable\"\nBROKEN = (\n",
    )
    .unwrap();

    let raw = getter_operations::handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":9,"method":"config.get","params":{}}"#,
    );
    let resp: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(resp["error"]["code"], -32001);
    assert_eq!(resp["error"]["data"]["kind"], "parse");
    assert!(resp["error"]["data"]["path"]
        .as_str()
        .unwrap()
        .ends_with("make.conf.lua"));
    assert!(resp["error"]["data"]["line"].as_u64().unwrap() >= 1);
}

#[test]
fn world_show_uses_effective_lua_accept_keywords_and_surfaces_errors() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let portage = data_dir.join("etc/portage");
    let env_dir = portage.join("env");
    fs::create_dir_all(&env_dir).unwrap();
    fs::create_dir_all(data_dir.join("var/lib/portage")).unwrap();
    fs::write(
        data_dir.join("var/lib/portage/world"),
        "android/com.example.kw\n",
    )
    .unwrap();
    let official_root = data_dir.join("repo/official");
    let pkg_dir = official_root.join("android/com.example.kw");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        portage.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = official\n\n[official]\nlocation = {}\npriority = 10\n",
            official_root.display()
        ),
    )
    .unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{
  "type": "android:app",
  "display_name": "com.example.kw",
  "android": { "package_name": "com.example.kw" }
}"#,
    )
    .unwrap();
    fs::write(pkg_dir.join("1.2.0.lua"), "return {}\n").unwrap();
    fs::write(pkg_dir.join("1.3.0-beta1.lua"), "return {}\n").unwrap();
    fs::write(pkg_dir.join("1.4.0-rc1.lua"), "return {}\n").unwrap();
    fs::write(pkg_dir.join("live.lua"), "return {}\n").unwrap();

    fs::write(
        portage.join("make.conf.lua"),
        r#"ACCEPT_KEYWORDS = "stable ~prerelease""#,
    )
    .unwrap();
    let detail = getter_operations::world::show(data_dir, "android/com.example.kw").unwrap();
    assert_eq!(detail.visible_versions, vec!["1.2.0", "1.4.0-rc1", "live"]);

    fs::write(
        portage.join("package.env"),
        "android/com.example.kw switch-beta\n",
    )
    .unwrap();
    fs::write(
        env_dir.join("switch-beta.lua"),
        r#"ACCEPT_KEYWORDS = "-~prerelease ~beta""#,
    )
    .unwrap();
    let overridden = getter_operations::world::show(data_dir, "android/com.example.kw").unwrap();
    assert_eq!(
        overridden.visible_versions,
        vec!["1.2.0", "1.3.0-beta1", "live"]
    );

    fs::write(portage.join("make.conf.lua"), "ACCEPT_KEYWORDS = (\n").unwrap();
    let err = getter_operations::world::show(data_dir, "android/com.example.kw").unwrap_err();
    assert!(matches!(
        err,
        getter_operations::world::WorldOperationError::Config(_)
    ));
}

#[test]
fn bootstrap_uses_custom_lua_dirs_and_rejects_broken_lua_config() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let portage = data_dir.join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    let custom_dist = data_dir.join("custom-dist");
    let custom_tmp = data_dir.join("custom-tmp");
    let custom_log = data_dir.join("custom-log");
    fs::write(
        portage.join("make.conf.lua"),
        format!(
            "DISTDIR = {:?}\nPORTAGE_TMPDIR = {:?}\nPORTAGE_LOGDIR = {:?}\n",
            custom_dist.to_string_lossy(),
            custom_tmp.to_string_lossy(),
            custom_log.to_string_lossy(),
        ),
    )
    .unwrap();

    let status = getter_operations::startup::bootstrap_data_dir(data_dir).unwrap();
    assert_eq!(status.distdir, custom_dist);
    assert_eq!(status.portage_tmpdir, custom_tmp);
    assert_eq!(status.portage_logdir, custom_log);
    assert!(custom_dist.is_dir());
    assert!(custom_tmp.is_dir());
    assert!(custom_log.is_dir());

    fs::write(portage.join("make.conf.lua"), "DISTDIR = (\n").unwrap();
    let err = getter_operations::startup::bootstrap_data_dir(data_dir).unwrap_err();
    assert!(matches!(
        err,
        getter_operations::startup::StartupError::Config(_)
    ));
}
