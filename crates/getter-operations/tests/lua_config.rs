#![cfg(feature = "lua")]

use getter_operations::config::{ConfigError, ConfigLayerKind, ConfigRawValue};
use getter_operations::config_lua::{evaluate_config_lua_source, load_effective_config_with_env};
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
