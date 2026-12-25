use getter_operations::config::{
    migrate_downloads_to_distdir, resolve_effective_config, ConfigLayer, ConfigLayerKind,
    ConfigLayout, DISTDIR_MIGRATION_ID,
};
use getter_operations::download::{
    download_concurrency_from_config, resolve_download_concurrency, run_bounded_downloads,
    UreqRuntimeDownloadTransport,
};
use getter_operations::http_agent::{
    getter_http_agent_for_data_dir, HttpProxyConfig, ProxyConfigError,
};
use getter_operations::startup::{bootstrap_data_dir, BootstrapLifecycle};
use getter_operations::{handle_json_rpc_at, world};
use getter_storage::text_state::{parse_keyword_action, KeywordSet, KeywordToken, TextStateLayout};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn rpc(data_dir: &Path, payload: &str) -> Value {
    let raw = handle_json_rpc_at(data_dir, payload);
    serde_json::from_str(&raw).expect("valid JSON-RPC response")
}

#[test]
fn bootstrap_creates_default_runtime_dirs_and_migrates_downloads_idempotently() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();

    let downloads = data_dir.join("downloads");
    fs::create_dir_all(downloads.join("nested")).unwrap();
    fs::write(downloads.join("top.apk"), b"legacy-top").unwrap();
    fs::write(downloads.join("nested/sub.apk"), b"legacy-sub").unwrap();

    // Existing file in DISTDIR must NEVER be overwritten.
    let distdir = data_dir.join("var/cache/distfiles");
    fs::create_dir_all(&distdir).unwrap();
    fs::write(distdir.join("top.apk"), b"existing-top").unwrap();

    let first = bootstrap_data_dir(data_dir).unwrap();
    assert_eq!(first.lifecycle, BootstrapLifecycle::Initialized);
    assert_eq!(first.distdir, distdir);
    assert_eq!(first.portage_tmpdir, data_dir.join("var/tmp"));
    assert_eq!(first.portage_logdir, data_dir.join("var/log/portage"));
    assert!(first.distdir.is_dir());
    assert!(first.portage_tmpdir.is_dir());
    assert!(first.portage_logdir.is_dir());
    assert!(first
        .diagnostics
        .iter()
        .any(|d| d.code == "storage.distdir_migrated"));

    // Existing file preserved; missing file copied; source files untouched.
    assert_eq!(fs::read(distdir.join("top.apk")).unwrap(), b"existing-top");
    assert_eq!(
        fs::read(distdir.join("nested/sub.apk")).unwrap(),
        b"legacy-sub"
    );
    assert_eq!(fs::read(downloads.join("top.apk")).unwrap(), b"legacy-top");
    assert_eq!(
        fs::read(downloads.join("nested/sub.apk")).unwrap(),
        b"legacy-sub"
    );

    let stamp_dir = data_dir.join("var/lib/getter/migrations");
    assert!(stamp_dir.join(DISTDIR_MIGRATION_ID).is_file());
    let report: Value = serde_json::from_str(
        &fs::read_to_string(stamp_dir.join(format!("{DISTDIR_MIGRATION_ID}.report"))).unwrap(),
    )
    .unwrap();
    assert_eq!(report["skipped"], false);
    assert_eq!(
        report["migrated_files"],
        serde_json::json!(["nested/sub.apk"])
    );
    assert_eq!(report["skipped_existing"], serde_json::json!(["top.apk"]));

    // Second bootstrap is idempotent and does not re-run migration.
    let second = bootstrap_data_dir(data_dir).unwrap();
    assert_eq!(second.lifecycle, BootstrapLifecycle::AlreadyInitialized);
    assert!(!second
        .diagnostics
        .iter()
        .any(|d| d.code == "storage.distdir_migrated"));
}

#[test]
fn bootstrap_skips_distdir_stamp_when_no_legacy_downloads_dir() {
    let temp = tempfile::tempdir().unwrap();
    let status = bootstrap_data_dir(temp.path()).unwrap();
    assert!(status.distdir.is_dir());
    assert!(status.portage_tmpdir.is_dir());
    assert!(status.portage_logdir.is_dir());
    assert!(!status
        .diagnostics
        .iter()
        .any(|d| d.code == "storage.distdir_migrated"));
    assert!(!temp
        .path()
        .join("var/lib/getter/migrations")
        .join(DISTDIR_MIGRATION_ID)
        .exists());
}

#[test]
fn distdir_migration_skips_self_copy_when_distdir_equals_downloads() {
    let temp = tempfile::tempdir().unwrap();
    let downloads = temp.path().join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    fs::write(downloads.join("a.apk"), b"bytes").unwrap();

    let layout = ConfigLayout::new(temp.path());
    let mut layer = ConfigLayer::new(ConfigLayerKind::MakeConf, None);
    layer.set_value("DISTDIR", downloads.to_string_lossy().into_owned());
    let cfg = resolve_effective_config(&layout, &[], &[], &[layer], &[], &[], None).unwrap();

    let report = migrate_downloads_to_distdir(temp.path(), &cfg).unwrap();
    assert!(!report.skipped);
    assert!(report.distdir_matches_legacy);
    assert!(report.migrated_files.is_empty());
    assert_eq!(fs::read(downloads.join("a.apk")).unwrap(), b"bytes");

    let second = migrate_downloads_to_distdir(temp.path(), &cfg).unwrap();
    assert!(second.skipped);
}

#[test]
fn proxy_config_and_download_concurrency_u7_behave_correctly() {
    let temp = tempfile::tempdir().unwrap();
    let layout = ConfigLayout::new(temp.path());
    let mut layer = ConfigLayer::new(ConfigLayerKind::MakeConf, None);
    layer.set_value("MAKEOPTS", "-j32 -l8");
    layer.set_value("http_proxy", "http://127.0.0.1:8080");
    layer.set_value("https_proxy", "http://127.0.0.1:8443");
    let cfg = resolve_effective_config(&layout, &[], &[], &[layer], &[], &[], None).unwrap();

    // U7: never truncate -j32
    assert_eq!(cfg.makeopts.parallel_jobs, Some(32));
    assert_eq!(download_concurrency_from_config(&cfg, None).unwrap(), 32);
    assert_eq!(download_concurrency_from_config(&cfg, Some(6)).unwrap(), 6);
    assert!(download_concurrency_from_config(&cfg, Some(0)).is_err());
    assert_eq!(
        resolve_download_concurrency(temp.path(), Some(40)).unwrap(),
        40
    );
    assert!(resolve_download_concurrency(temp.path(), Some(0)).is_err());

    let proxy_cfg = HttpProxyConfig::from_effective_config(&cfg);
    assert_eq!(
        proxy_cfg.selected_proxy_url(),
        Some("http://127.0.0.1:8443")
    );
    let _transport = UreqRuntimeDownloadTransport::with_proxy(&proxy_cfg).unwrap();
    let _agent = getter_http_agent_for_data_dir(temp.path(), Some(Duration::from_secs(2))).unwrap();

    let bad_proxy = HttpProxyConfig {
        http_proxy: Some("://bad".into()),
        https_proxy: None,
        no_proxy: None,
    };
    assert!(matches!(
        UreqRuntimeDownloadTransport::with_proxy(&bad_proxy),
        Err(ProxyConfigError::InvalidProxyUrl { .. })
    ));

    // Bounded execution preserves input order and allows >16 threads.
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let items: Vec<usize> = (0..32).collect();
    let out = run_bounded_downloads(items, 32, |item| {
        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(cur, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(5));
        active.fetch_sub(1, Ordering::SeqCst);
        item * 2
    });
    assert_eq!(out, (0..32).map(|i| i * 2).collect::<Vec<_>>());
    assert!(peak.load(Ordering::SeqCst) >= 2);
}

#[test]
fn accept_keywords_c5_keeps_beta_prerelease_and_live_distinct() {
    let mut set = KeywordSet::empty();
    let path = Path::new("make.conf.lua");
    for tok in ["stable", "~prerelease"] {
        set.apply(parse_keyword_action(path, 1, tok).unwrap());
    }
    assert!(set.accepts(KeywordToken::Stable));
    assert!(set.accepts(KeywordToken::Prerelease));
    assert!(!set.accepts(KeywordToken::Beta));
    assert!(parse_keyword_action(path, 1, "live").is_err());

    let mut beta_set = KeywordSet::empty();
    beta_set.apply(parse_keyword_action(path, 1, "stable").unwrap());
    beta_set.apply(parse_keyword_action(path, 1, "~beta").unwrap());
    assert!(beta_set.accepts(KeywordToken::Beta));
    assert!(!beta_set.accepts(KeywordToken::Prerelease));

    // world::show non-Lua fallback applies default stable + package.accept_keywords.
    let temp = tempfile::tempdir().unwrap();
    let layout = TextStateLayout::new(temp.path());
    fs::create_dir_all(&layout.etc_portage).unwrap();
    fs::create_dir_all(layout.world.parent().unwrap()).unwrap();
    fs::write(&layout.world, "android/com.example.c5\n").unwrap();
    fs::write(
        &layout.package_accept_keywords,
        "android/com.example.c5 ~prerelease\n",
    )
    .unwrap();
    let repo_root = temp.path().join("repo/official");
    let repo_dir = repo_root.join("android/com.example.c5");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        repo_dir.join("metadata.jsonc"),
        r#"{
  "type": "android:app",
  "display_name": "com.example.c5",
  "android": { "package_name": "com.example.c5" }
}"#,
    )
    .unwrap();
    fs::write(repo_dir.join("1.0.0.lua"), "return {}\n").unwrap();
    fs::write(repo_dir.join("1.1.0-beta1.lua"), "return {}\n").unwrap();
    fs::write(repo_dir.join("1.2.0-rc1.lua"), "return {}\n").unwrap();
    fs::write(repo_dir.join("live.lua"), "return {}\n").unwrap();
    fs::write(
        &layout.repos_conf,
        format!(
            "[DEFAULT]\nmain-repo = official\n\n[official]\nlocation = {}\npriority = 10\n",
            repo_root.display()
        ),
    )
    .unwrap();

    let detail = world::show(temp.path(), "android/com.example.c5").unwrap();
    assert_eq!(detail.visible_versions, vec!["1.0.0", "1.2.0-rc1", "live"]);
    assert!(detail.accepted_keywords.contains(&"~prerelease".to_owned()));
    assert!(!detail.accepted_keywords.contains(&"~beta".to_owned()));
}

#[test]
fn config_get_rpc_handles_defaults_layers_errors_and_routing() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();

    // Defaults
    let res = rpc(
        data_dir,
        r#"{"jsonrpc":"2.0","id":1,"method":"config.get","params":{}}"#,
    );
    assert_eq!(res["id"], 1);
    assert_eq!(
        res["result"]["values"]["ACCEPT_KEYWORDS"]["tokens"],
        serde_json::json!(["stable"])
    );
    assert_eq!(res["result"]["mirrors_replace_lua_url_rewriting"], false);
    assert_eq!(res["result"]["userpriv_enforced"], true);
    assert_eq!(res["result"]["manifest_verification_immutable"], true);
    assert_eq!(res["result"]["has_functions"], false);

    // Single variable name query
    let named = rpc(
        data_dir,
        r#"{"jsonrpc":"2.0","id":2,"method":"config.get","params":{"name":"ACCEPT_KEYWORDS"}}"#,
    );
    assert_eq!(named["result"]["name"], "ACCEPT_KEYWORDS");
    assert_eq!(named["result"]["effective"], serde_json::json!(["stable"]));

    // Mirrors + package.use + package.license provenance
    let portage = data_dir.join("etc/portage");
    fs::create_dir_all(&portage).unwrap();
    fs::write(portage.join("mirrors"), "github https://gh.example/\n").unwrap();
    fs::write(
        portage.join("package.use"),
        "android/com.example.app customflag\n",
    )
    .unwrap();
    fs::write(
        portage.join("package.license"),
        "android/com.example.app Apache-2.0\n",
    )
    .unwrap();

    let pkg_res = rpc(
        data_dir,
        r#"{"jsonrpc":"2.0","id":3,"method":"config.get","params":{"atom":"android/com.example.app"}}"#,
    );
    assert_eq!(
        pkg_res["result"]["mirrors"]["github"],
        serde_json::json!(["https://gh.example/"])
    );
    assert_eq!(
        pkg_res["result"]["mirrors_replace_lua_url_rewriting"],
        false
    );
    let use_sources: Vec<String> = pkg_res["result"]["contributing_sources"]["USE"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["layer"].as_str().unwrap().to_owned())
        .collect();
    assert!(use_sources.contains(&"package_use".to_owned()));
    let lic_sources: Vec<String> = pkg_res["result"]["contributing_sources"]["ACCEPT_LICENSE"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["layer"].as_str().unwrap().to_owned())
        .collect();
    assert!(lic_sources.contains(&"package_license".to_owned()));

    // Non-Lua build warns when make.conf.lua is present instead of silently ignoring it.
    #[cfg(not(feature = "lua"))]
    {
        fs::write(
            portage.join("make.conf.lua"),
            "ACCEPT_KEYWORDS = \"~beta\"\n",
        )
        .unwrap();
        let warned = rpc(
            data_dir,
            r#"{"jsonrpc":"2.0","id":4,"method":"config.get","params":{}}"#,
        );
        assert!(warned["result"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "config.lua_disabled"));
        let _ = fs::remove_file(portage.join("make.conf.lua"));
    }

    // Invalid mirrors file surfaces structured JSON-RPC error instead of swallowing.
    fs::write(portage.join("mirrors"), "github not-a-uri\n").unwrap();
    let bad = rpc(
        data_dir,
        r#"{"jsonrpc":"2.0","id":5,"method":"config.get","params":{}}"#,
    );
    assert_eq!(bad["error"]["code"], -32001);
    assert!(bad["error"]["data"]["path"]
        .as_str()
        .unwrap()
        .ends_with("mirrors"));

    // Unknown config.* method -> -32601; invalid params -> -32602; bad JSON -> -32700.
    let missing = rpc(
        data_dir,
        r#"{"jsonrpc":"2.0","id":6,"method":"config.unknown","params":{}}"#,
    );
    assert_eq!(missing["error"]["code"], -32601);

    let invalid_params = rpc(
        data_dir,
        r#"{"jsonrpc":"2.0","id":7,"method":"config.get","params":{"atom":"android/a","package_id":"android/b"}}"#,
    );
    assert_eq!(invalid_params["error"]["code"], -32602);

    let parse_err = rpc(data_dir, "{bad json");
    assert_eq!(parse_err["error"]["code"], -32700);

    // permissions.* routing remains untouched.
    let perm_missing = rpc(
        data_dir,
        r#"{"jsonrpc":"2.0","id":8,"method":"permissions.unknown","params":{}}"#,
    );
    assert_eq!(perm_missing["error"]["code"], -32601);

    // Explicit env map helper works for show_config_with_env.
    let _ = fs::remove_file(portage.join("mirrors"));
    let mut env = BTreeMap::new();
    env.insert("MAKEOPTS".to_owned(), "-j32".to_owned());
    let snap = getter_operations::config_rpc::show_config_with_env(
        data_dir,
        &getter_operations::config_rpc::ConfigShowRequest::default(),
        &env,
    )
    .unwrap();
    assert_eq!(snap.values.makeopts.effective_jobs, 32);
}
