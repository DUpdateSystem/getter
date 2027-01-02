//! Integration tests for on-demand native extension downloads declared by Lua
//! `srcurl`, verified against the package `Manifest` hash set, gated by
//! consent bound to that hash set, cached per host app version, and the
//! compile-time `bundle-extensions` option.
#![cfg(feature = "lua")]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use getter_core::manifest::PackageManifest;
use getter_operations::ext_registry::{
    ensure_extension_downloaded, grant_download_consent, installed_extension_path,
    list_download_consents, parse_consent_required_error, release_source_fingerprint,
    validate_release_url, EnsureRequest, ExtDownloadConfig, ExtDownloadError, ExtManifestHashes,
    BUNDLE_EXTENSIONS_ENABLED, COMPILED_BUNDLED_EXT_DIR, EXT_CONSENT_REQUIRED_CODE,
};
use getter_operations::handle_json_rpc_at;
use getter_operations::lua_ext_host::{
    current_target_triple, install_lua_ext_host, LuaExtHostConfig,
};
use mlua::Lua;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};

fn build_sample_ext_cdylib() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let workspace_root = manifest_dir
                .parent()
                .and_then(Path::parent)
                .expect("workspace root");
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
            let status = Command::new(cargo)
                .current_dir(workspace_root)
                .args([
                    "build",
                    "--locked",
                    "--package",
                    "getter-plugin-api",
                    "--example",
                    "sample_ext",
                ])
                .status()
                .expect("invoke cargo build for sample_ext");
            assert!(status.success(), "cargo build sample_ext failed");
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace_root.join("target"));
            let filename = if cfg!(target_os = "windows") {
                "sample_ext.dll"
            } else if cfg!(target_os = "macos") {
                "libsample_ext.dylib"
            } else {
                "libsample_ext.so"
            };
            let path = target_dir.join("debug").join("examples").join(filename);
            assert!(
                path.is_file(),
                "expected sample_ext artifact at {}",
                path.display()
            );
            path
        })
        .clone()
}

fn sha512_hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in Sha512::digest(bytes) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn manifest_for(bytes: &[u8]) -> ExtManifestHashes {
    let text = format!("{} libgetter_ext_sample.so\n", sha512_hex(bytes));
    ExtManifestHashes::new(PackageManifest::parse(&text).unwrap(), "package Manifest")
}

type MockRoutes = Arc<std::sync::RwLock<BTreeMap<String, (Vec<u8>, Duration)>>>;

struct MockServer {
    base_url: String,
    hits: Arc<AtomicUsize>,
    routes: MockRoutes,
}

impl MockServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("local_addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let routes: MockRoutes = Arc::new(std::sync::RwLock::new(BTreeMap::new()));
        let h = Arc::clone(&hits);
        let r = Arc::clone(&routes);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let h = Arc::clone(&h);
                let r = Arc::clone(&r);
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut buf = [0u8; 4096];
                    let n = match stream.read(&mut buf) {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    h.fetch_add(1, Ordering::SeqCst);
                    let lookup = r.read().unwrap().get(&path).cloned();
                    match lookup {
                        Some((body, delay)) => {
                            if !delay.is_zero() {
                                thread::sleep(delay);
                            }
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&body);
                        }
                        None => {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                });
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            hits,
            routes,
        }
    }

    fn set_route(&self, path: &str, body: Vec<u8>, delay: Duration) {
        self.routes
            .write()
            .unwrap()
            .insert(path.to_owned(), (body, delay));
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }
}

/// Loopback test config trusting `prefix` as the release URL prefix.
fn test_download_config_for(prefix: &str) -> ExtDownloadConfig {
    ExtDownloadConfig {
        allow_insecure_loopback_http: true,
        http_timeout: Duration::from_secs(10),
        release_url_prefix: Some(prefix.to_owned()),
    }
}

fn lua_with_prefix(
    data_dir: &Path,
    manifests: Option<ExtManifestHashes>,
    version: Option<&str>,
    prefix: Option<&str>,
) -> Lua {
    let lua = Lua::new();
    let mut cfg = LuaExtHostConfig::new(Some(data_dir.to_path_buf()), None);
    cfg.download = match prefix {
        Some(prefix) => test_download_config_for(prefix),
        None => ExtDownloadConfig {
            allow_insecure_loopback_http: true,
            ..ExtDownloadConfig::default()
        },
    };
    cfg.manifests = manifests;
    cfg.app_version = version.map(ToOwned::to_owned);
    install_lua_ext_host(&lua, cfg).expect("install lua ext host");
    lua
}

const RULES_PREFIX: &str = "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/";

#[test]
fn release_url_must_match_configured_prefix_and_host_app_version() {
    let base = "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download";
    let check = |url: &str| validate_release_url(url, RULES_PREFIX, "1.2.3", false);
    assert!(check(&format!("{base}/1.2.3/libgetter_ext_sample.so")).is_ok());
    assert!(check(&format!("{base}/v1.2.3/libgetter_ext_sample.so")).is_ok());
    // Prefix configured without a trailing slash behaves the same.
    assert!(validate_release_url(
        &format!("{base}/1.2.3/libgetter_ext_sample.so"),
        base,
        "1.2.3",
        false
    )
    .is_ok());
    for bad in [
        format!("{base}/1.2.2/libgetter_ext_sample.so"),
        format!("{base}/latest/libgetter_ext_sample.so"),
        "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/latest/download/libgetter_ext_sample.so".to_owned(),
        format!("{base}/1.2.3/../../evil/releases/download/1.2.3/x.so"),
        "https://evil.example/DUpdateSystem/UpgradeAll-rules/releases/download/1.2.3/x.so".to_owned(),
        "http://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/1.2.3/x.so".to_owned(),
        // Other repositories are rejected unless the host configured them.
        "https://github.com/other/repo/releases/download/1.2.3/x.so".to_owned(),
        // Encoded and double-encoded traversal.
        format!("{base}/1.2.3/%2e%2e/x.so"),
        format!("{base}/1.2.3/%2E%2E/x.so"),
        format!("{base}/1.2.3/..%2fx.so"),
        format!("{base}/1.2.3/%2e%2e%2f1.2.3%2fx.so"),
        format!("{base}/1.2.3/%252e%252e/x.so"),
        format!("{base}/1.2.3/.%2e/x.so"),
        format!("{base}/1.2.3/sub/x.so"),
        format!("{base}/1.2.3/%2fx.so"),
        format!("{base}/1.2.3/"),
        format!("{base}/1.2.3/x.so?download=1"),
        format!("{base}/1.2.3/x.so#frag"),
        format!("{base}/1.2.3/x%5c..%5cy.so"),
        format!("{base}/1.2.3/%zz.so"),
        "https://github.com%2f.evil.example/DUpdateSystem/UpgradeAll-rules/releases/download/1.2.3/x.so".to_owned(),
        format!("{base}/1.2.3/x%00.so"),
    ] {
        assert!(check(&bad).is_err(), "must reject {bad}");
    }
    // Harmless percent-encoding inside the file name is fine.
    assert!(check(&format!("{base}/1.2.3/lib%2Dsample.so")).is_ok());
    // A different host-configured prefix is enforced as configured.
    assert!(validate_release_url(
        "https://releases.example.org/ext/1.2.3/x.so",
        "https://releases.example.org/ext/",
        "1.2.3",
        false
    )
    .is_ok());
    assert!(validate_release_url(
        &format!("{base}/1.2.3/x.so"),
        "https://releases.example.org/ext/",
        "1.2.3",
        false
    )
    .is_err());
}

#[test]
fn consent_is_required_before_network_survives_pcall_and_is_bound_to_trusted_source() {
    if BUNDLE_EXTENSIONS_ENABLED {
        return;
    }
    let data_dir = tempfile::tempdir().unwrap();
    let sample = fs::read(build_sample_ext_cdylib()).unwrap();
    let server = MockServer::start();
    server.set_route("/1.2.3/sample.so", sample.clone(), Duration::ZERO);
    let url = server.url("/1.2.3/sample.so");
    let prefix = server.url("/");
    let manifests = manifest_for(&sample);

    let lua = lua_with_prefix(
        data_dir.path(),
        Some(manifests.clone()),
        Some("1.2.3"),
        Some(&prefix),
    );
    let keys: Vec<String> = lua
        .load("local k = {} for key, _ in pairs(getter.ext) do table.insert(k, tostring(key)) end table.sort(k) return k")
        .eval()
        .unwrap();
    assert_eq!(
        keys,
        vec![
            "app_version".to_owned(),
            "import".to_owned(),
            "target".to_owned()
        ]
    );
    let target: String = lua.load("return getter.ext.target").eval().unwrap();
    assert_eq!(
        target,
        getter_operations::lua_ext_host::current_target_triple()
    );
    let v: String = lua.load("return getter.ext.app_version").eval().unwrap();
    assert_eq!(v, "1.2.3");

    // pcall wrapping must keep the structured consent error visible to the UI.
    let script = format!(
        r#"local ok, err = pcall(getter.ext.import, "sample", {{ srcurl = "{url}" }})
           return tostring(err)"#
    );
    let err: String = lua.load(&script).eval().unwrap();
    let parsed = parse_consent_required_error(&err).expect("consent error survives pcall");
    assert_eq!(parsed.code, EXT_CONSENT_REQUIRED_CODE);
    assert_eq!(parsed.extension, "sample");
    assert_eq!(parsed.app_version, "1.2.3");
    assert_eq!(
        parsed.source_fingerprint,
        release_source_fingerprint(&prefix)
    );
    assert!(parsed.permission_id.starts_with("ext:download:sample:"));
    assert_eq!(
        server.hits.load(Ordering::SeqCst),
        0,
        "no network before consent"
    );

    // Name-only consent ids (old scheme) and generic permissions are rejected/ignored.
    let bad: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        r#"{"jsonrpc":"2.0","id":1,"method":"ext.consent.grant","params":{"name":"sample"}}"#,
    ))
    .unwrap();
    assert!(bad.get("error").is_some());
    let _ = handle_json_rpc_at(
        data_dir.path(),
        r#"{"jsonrpc":"2.0","id":2,"method":"permissions.grant","params":{"id":"ext:download:sample"}}"#,
    );

    // Grant through RPC using the permission_id from the error.
    let grant: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        &json!({"jsonrpc":"2.0","id":3,"method":"ext.consent.grant","params":{"permission_id": parsed.permission_id}}).to_string(),
    ))
    .unwrap();
    assert_eq!(grant["result"]["granted"], true);

    let sum: i64 = lua
        .load(format!(r#"return getter.ext.import("sample", {{ srcurl = "{url}" }}).add({{ a = 19, b = 23 }}).sum"#))
        .eval()
        .expect("download after consent");
    assert_eq!(sum, 42);
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);

    let installed =
        installed_extension_path(data_dir.path(), "1.2.3", "sample", current_target_triple());
    assert!(installed.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&installed).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o222, 0, "installed extension must be read-only");
    }

    // Cache hit: no network, still re-verified against the Manifest.
    let sum2: i64 = lua
        .load(format!(r#"return getter.ext.import("sample", {{ srcurl = "{url}" }}).add({{ a = 1, b = 2 }}).sum"#))
        .eval()
        .unwrap();
    assert_eq!(sum2, 3);
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);

    // Unrelated Manifest edits (extra hashes for other artifacts) keep consent.
    let edited = ExtManifestHashes::new(
        PackageManifest::parse(&format!(
            "{} libgetter_ext_sample.so\n{} unrelated-archive.tar.gz\n",
            sha512_hex(&sample),
            sha512_hex(b"unrelated")
        ))
        .unwrap(),
        "package Manifest",
    );
    let lua_edited = lua_with_prefix(data_dir.path(), Some(edited), Some("1.2.3"), Some(&prefix));
    let sum3: i64 = lua_edited
        .load(format!(r#"return getter.ext.import("sample", {{ srcurl = "{url}" }}).add({{ a = 1, b = 2 }}).sum"#))
        .eval()
        .expect("unrelated Manifest edits must not re-prompt");
    assert_eq!(sum3, 3);

    // Consent given for one trusted source does not authorize another source.
    let lua_other_source = lua_with_prefix(
        data_dir.path(),
        Some(manifests.clone()),
        Some("1.2.3"),
        Some("https://releases.example.org/ext/"),
    );
    let err: String = lua_other_source
        .load(r#"local ok, err = pcall(getter.ext.import, "sample", { srcurl = "https://releases.example.org/ext/1.2.3/sample.so" }) return tostring(err)"#)
        .eval()
        .unwrap();
    assert!(
        parse_consent_required_error(&err).is_some(),
        "different trusted source must need its own consent: {err}"
    );

    // Revoking blocks cached loads.
    handle_json_rpc_at(
        data_dir.path(),
        &json!({"jsonrpc":"2.0","id":4,"method":"ext.consent.revoke","params":{"permission_id": parsed.permission_id}}).to_string(),
    );
    let err = lua
        .load(format!(
            r#"return getter.ext.import("sample", {{ srcurl = "{url}" }})"#
        ))
        .eval::<mlua::Value>()
        .expect_err("revoked consent blocks cached load");
    assert!(parse_consent_required_error(&err.to_string()).is_some());
}

#[test]
fn tampered_download_and_tampered_cache_are_rejected_by_manifest() {
    let data_dir = tempfile::tempdir().unwrap();
    let sample = fs::read(build_sample_ext_cdylib()).unwrap();
    let manifests = manifest_for(&sample);
    let server = MockServer::start();
    let mut tampered = sample.clone();
    tampered[0] ^= 0xff;
    server.set_route("/2.0.0/sample.so", tampered.clone(), Duration::ZERO);
    let url = server.url("/2.0.0/sample.so");
    let prefix = server.url("/");
    let cfg = test_download_config_for(&prefix);
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &release_source_fingerprint(&prefix),
        &manifests.extension_hash_fingerprint("sample"),
    );
    grant_download_consent(data_dir.path(), &consent).unwrap();

    let req = |url: &'static str| url;
    let _ = req;
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &url,
        app_version: Some("2.0.0"),
        manifests: &manifests,
        config: &cfg,
    })
    .expect_err("binary not in Manifest must be rejected");
    assert!(
        matches!(err, ExtDownloadError::HashNotInManifest { .. }),
        "{err}"
    );

    server.set_route("/2.0.0/sample.so", sample.clone(), Duration::ZERO);
    let ok = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &url,
        app_version: Some("2.0.0"),
        manifests: &manifests,
        config: &cfg,
    })
    .unwrap();
    assert!(!ok.from_cache);

    // Tamper the cached file: cache hit must not trust it; it is dropped and re-downloaded.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ok.path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut p = fs::metadata(&ok.path).unwrap().permissions();
        p.set_readonly(false);
        fs::set_permissions(&ok.path, p).unwrap();
    }
    fs::write(&ok.path, &tampered).unwrap();
    let hits_before = server.hits.load(Ordering::SeqCst);
    let again = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &url,
        app_version: Some("2.0.0"),
        manifests: &manifests,
        config: &cfg,
    })
    .unwrap();
    assert!(!again.from_cache);
    assert_eq!(server.hits.load(Ordering::SeqCst), hits_before + 1);
    assert_eq!(fs::read(&again.path).unwrap(), sample);
}

#[test]
fn impossible_downloads_do_not_ask_for_consent_and_versions_are_isolated() {
    let data_dir = tempfile::tempdir().unwrap();
    let sample = fs::read(build_sample_ext_cdylib()).unwrap();
    let manifests = manifest_for(&sample);
    let cfg = test_download_config_for(RULES_PREFIX);
    let url = "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/3.0.0/libgetter_ext_sample.so";

    // No configured release URL prefix: on-demand download is off, no consent prompt.
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url,
        app_version: Some("3.0.0"),
        manifests: &manifests,
        config: &ExtDownloadConfig::default(),
    })
    .unwrap_err();
    assert!(
        matches!(&err, ExtDownloadError::NotConfigured(msg) if msg.contains("release URL prefix")),
        "{err}"
    );

    // No host app version: not configured, no consent prompt.
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url,
        app_version: None,
        manifests: &manifests,
        config: &cfg,
    })
    .unwrap_err();
    assert!(matches!(err, ExtDownloadError::NotConfigured(_)), "{err}");

    // Empty Manifest: impossible to verify, no consent prompt.
    let empty = ExtManifestHashes::new(PackageManifest::parse("").unwrap(), "package Manifest");
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url,
        app_version: Some("3.0.0"),
        manifests: &empty,
        config: &cfg,
    })
    .unwrap_err();
    assert!(matches!(err, ExtDownloadError::NotConfigured(_)), "{err}");

    // URL for another release: rejected before consent.
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/2.9.0/libgetter_ext_sample.so",
        app_version: Some("3.0.0"),
        manifests: &manifests,
        config: &cfg,
    })
    .unwrap_err();
    assert!(matches!(err, ExtDownloadError::InvalidUrl { .. }), "{err}");

    // Traversal in names / versions.
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "../sample",
        target_triple: current_target_triple(),
        url,
        app_version: Some("3.0.0"),
        manifests: &manifests,
        config: &cfg,
    })
    .unwrap_err();
    assert!(matches!(err, ExtDownloadError::InvalidName(_)), "{err}");
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url,
        app_version: Some("../../x"),
        manifests: &manifests,
        config: &cfg,
    })
    .unwrap_err();
    assert!(
        matches!(err, ExtDownloadError::InvalidAppVersion(_)),
        "{err}"
    );

    // Version isolation: install for 3.0.0, then upgrade host to 3.1.0.
    let server = MockServer::start();
    let prefix = server.url("/");
    server.set_route("/3.0.0/sample.so", sample.clone(), Duration::ZERO);
    server.set_route("/3.1.0/sample.so", sample.clone(), Duration::ZERO);
    let local_cfg = test_download_config_for(&prefix);
    let local_old = server.url("/3.0.0/sample.so");
    let local_new = server.url("/3.1.0/sample.so");
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &release_source_fingerprint(&prefix),
        &manifests.extension_hash_fingerprint("sample"),
    );
    grant_download_consent(data_dir.path(), &consent).unwrap();
    let old = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &local_old,
        app_version: Some("3.0.0"),
        manifests: &manifests,
        config: &local_cfg,
    })
    .unwrap();
    assert!(old.path.is_file());
    let stale_state = data_dir.path().join("lib/ext/.state.json");
    fs::write(&stale_state, b"{}").unwrap();

    let new = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &local_new,
        app_version: Some("3.1.0"),
        manifests: &manifests,
        config: &local_cfg,
    })
    .unwrap();
    assert!(
        !new.from_cache,
        "new app version must not reuse the old version's cache"
    );
    assert!(new.path.to_string_lossy().contains("3.1.0"));
    assert!(!old.path.exists(), "stale version cache must be cleaned up");
    assert!(
        !stale_state.exists(),
        "obsolete registry state must be cleaned up"
    );
}

#[test]
fn concurrent_downloads_are_deduplicated() {
    let data_dir = tempfile::tempdir().unwrap();
    let sample = fs::read(build_sample_ext_cdylib()).unwrap();
    let manifests = Arc::new(manifest_for(&sample));
    let server = MockServer::start();
    server.set_route(
        "/4.0.0/sample.so",
        sample.clone(),
        Duration::from_millis(150),
    );
    let url = server.url("/4.0.0/sample.so");
    let prefix = server.url("/");
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &release_source_fingerprint(&prefix),
        &manifests.extension_hash_fingerprint("sample"),
    );
    grant_download_consent(data_dir.path(), &consent).unwrap();

    let handles: Vec<_> = (0..6)
        .map(|_| {
            let dir = data_dir.path().to_path_buf();
            let url = url.clone();
            let manifests = Arc::clone(&manifests);
            let prefix = prefix.clone();
            thread::spawn(move || {
                ensure_extension_downloaded(&EnsureRequest {
                    data_dir: &dir,
                    name: "sample",
                    target_triple: current_target_triple(),
                    url: &url,
                    app_version: Some("4.0.0"),
                    manifests: &manifests,
                    config: &test_download_config_for(&prefix),
                })
                .unwrap()
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| !r.from_cache).count(), 1);
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);
}

#[test]
fn consent_rpc_list_and_revoke_work() {
    let data_dir = tempfile::tempdir().unwrap();
    let id = format!(
        "ext:download:telegram:{}:{}",
        "a".repeat(64),
        "a".repeat(64)
    );
    grant_download_consent(data_dir.path(), &id).unwrap();
    assert_eq!(
        list_download_consents(data_dir.path()).unwrap(),
        vec![id.clone()]
    );
    assert!(
        !data_dir.path().join("etc/permissions").exists()
            || !fs::read_to_string(data_dir.path().join("etc/permissions"))
                .unwrap()
                .contains("ext:download")
    );
    let list: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        r#"{"jsonrpc":"2.0","id":1,"method":"ext.consent.list","params":{}}"#,
    ))
    .unwrap();
    assert_eq!(list["result"]["consents"][0], id);
    let info: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        r#"{"jsonrpc":"2.0","id":2,"method":"ext.info","params":{}}"#,
    ))
    .unwrap();
    assert_eq!(
        info["result"]["bundle_extensions_enabled"],
        BUNDLE_EXTENSIONS_ENABLED
    );
    getter_operations::ext_registry::revoke_download_consent(data_dir.path(), &id).unwrap();
    assert!(list_download_consents(data_dir.path()).unwrap().is_empty());
}

#[cfg(not(feature = "bundle-extensions"))]
#[test]
fn bundle_extensions_feature_is_off_by_default() {
    if BUNDLE_EXTENSIONS_ENABLED {
        // Enabled through the GETTER_BUNDLE_EXTENSIONS build environment switch.
        assert!(COMPILED_BUNDLED_EXT_DIR.is_some());
        return;
    }
    assert!(COMPILED_BUNDLED_EXT_DIR.is_none());
}

#[test]
fn bundle_extensions_loads_without_consent_or_network() {
    if !BUNDLE_EXTENSIONS_ENABLED {
        return;
    }
    let compiled = PathBuf::from(COMPILED_BUNDLED_EXT_DIR.expect("compiled bundled dir"));
    let shipped: Vec<String> = fs::read_dir(&compiled)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !shipped.iter().any(|name| name.contains("sample")),
        "the test-only sample extension must not ship in bundles: {shipped:?}"
    );

    // A bundled extension supplied through the explicit bundled_dir loads
    // without consent or network.
    let data_dir = tempfile::tempdir().expect("tempdir");
    let bundled = tempfile::tempdir().expect("bundled tempdir");
    let bundled_name = if cfg!(target_os = "windows") {
        "getter_ext_sample.dll"
    } else if cfg!(target_os = "macos") {
        "libgetter_ext_sample.dylib"
    } else {
        "libgetter_ext_sample.so"
    };
    fs::copy(build_sample_ext_cdylib(), bundled.path().join(bundled_name)).unwrap();
    let lua = Lua::new();
    let cfg = LuaExtHostConfig::new(
        Some(data_dir.path().to_path_buf()),
        Some(bundled.path().to_path_buf()),
    );
    install_lua_ext_host(&lua, cfg).expect("install lua ext host");
    let sum: i64 = lua
        .load(r#"return getter.ext.import("sample", { min_abi = "1.0" }).add({ a = 100, b = 23 }).sum"#)
        .eval()
        .expect("bundled extension must load without consent or network");
    assert_eq!(sum, 123);
}

/// Mock server that mimics GitHub release downloads: the release URL answers
/// 302 to a CDN path carrying a query string.
struct RedirectServer {
    base_url: String,
}

impl RedirectServer {
    fn start(body: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect server");
        let addr = listener.local_addr().expect("local_addr");
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let body = body.clone();
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut buf = [0u8; 4096];
                    let n = match stream.read(&mut buf) {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    if path.starts_with("/5.0.0/") {
                        let header = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/cdn/asset-id?sp=r&sig=abc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(header.as_bytes());
                    } else if path.starts_with("/cdn/") {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body);
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                });
            }
        });
        Self {
            base_url: format!("http://{addr}"),
        }
    }
}

#[test]
fn release_redirect_to_asset_cdn_is_followed_and_verified() {
    let data_dir = tempfile::tempdir().unwrap();
    let sample = fs::read(build_sample_ext_cdylib()).unwrap();
    let manifests = manifest_for(&sample);
    let server = RedirectServer::start(sample.clone());
    let prefix = format!("{}/", server.base_url);
    let cfg = test_download_config_for(&prefix);
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &release_source_fingerprint(&prefix),
        &manifests.extension_hash_fingerprint("sample"),
    );
    grant_download_consent(data_dir.path(), &consent).unwrap();
    let url = format!("{}/5.0.0/sample.so", server.base_url);
    let ensured = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &url,
        app_version: Some("5.0.0"),
        manifests: &manifests,
        config: &cfg,
    })
    .expect("redirect to the asset CDN must be followed");
    assert_eq!(fs::read(&ensured.path).unwrap(), sample);
}

#[test]
fn generic_rpcs_cannot_modify_consent_or_set_host_version() {
    let data_dir = tempfile::tempdir().unwrap();
    let id = format!(
        "ext:download:telegram:{}:{}",
        "b".repeat(64),
        "b".repeat(64)
    );
    for path in [
        "etc/ext-download-consent",
        "etc/./ext-download-consent",
        "/etc/ext-download-consent",
        "etc/EXT-download-consent",
        "etc/portage/../ext-download-consent",
    ] {
        let response: Value = serde_json::from_str(&handle_json_rpc_at(
            data_dir.path(),
            &json!({"jsonrpc":"2.0","id":1,"method":"file.write","params":{"path": path, "bytes": format!("{id}\n"), "base_hash": ""}}).to_string(),
        ))
        .unwrap();
        assert!(
            response.get("error").is_some(),
            "file.write {path} must fail: {response}"
        );
    }
    let response: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        &json!({"jsonrpc":"2.0","id":2,"method":"backup.restore","params":{"bundle": {"files": [{"path": "etc/ext-download-consent", "bytes": format!("{id}\n")}]}}}).to_string(),
    ))
    .unwrap();
    assert!(
        !data_dir.path().join("etc/ext-download-consent").exists(),
        "backup.restore must not create the consent file: {response}"
    );
    assert!(list_download_consents(data_dir.path()).unwrap().is_empty());

    let response: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        r#"{"jsonrpc":"2.0","id":3,"method":"ext.host_version.set","params":{"version":"9.9.9"}}"#,
    ))
    .unwrap();
    assert_eq!(response["error"]["code"], -32601, "{response}");
}

#[test]
fn third_party_manifest_hash_cannot_reuse_consent_for_a_different_binary() {
    if BUNDLE_EXTENSIONS_ENABLED {
        return;
    }
    let data_dir = tempfile::tempdir().unwrap();
    let sample = fs::read(build_sample_ext_cdylib()).unwrap();
    let mut other = sample.clone();
    other.extend_from_slice(b"third-party");
    let server = MockServer::start();
    server.set_route("/1.2.3/sample.so", sample.clone(), Duration::ZERO);
    server.set_route("/1.2.3/other.so", other.clone(), Duration::ZERO);
    let prefix = server.url("/");
    let cfg = test_download_config_for(&prefix);
    let official = manifest_for(&sample);
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &release_source_fingerprint(&prefix),
        &official.extension_hash_fingerprint("sample"),
    );
    grant_download_consent(data_dir.path(), &consent).unwrap();
    let url = server.url("/1.2.3/sample.so");
    ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &url,
        app_version: Some("1.2.3"),
        manifests: &official,
        config: &cfg,
    })
    .expect("official binary loads with granted consent");

    // A third-party package lists its own hash for the same extension and
    // points srcurl at another file on the trusted release.
    let third_party = ExtManifestHashes::new(
        PackageManifest::parse(&format!(
            "{} libgetter_ext_sample.so\n{} libgetter_ext_sample-other.so\n",
            sha512_hex(&sample),
            sha512_hex(&other)
        ))
        .unwrap(),
        "package Manifest",
    );
    let other_url = server.url("/1.2.3/other.so");
    let hits_before = server.hits.load(Ordering::SeqCst);
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &other_url,
        app_version: Some("1.2.3"),
        manifests: &third_party,
        config: &cfg,
    })
    .expect_err("changed extension hash set must require its own consent");
    let ExtDownloadError::ConsentRequired(req) = err else {
        panic!("expected consent-required, got {err:?}");
    };
    assert_ne!(req.permission_id, consent);
    assert_eq!(server.hits.load(Ordering::SeqCst), hits_before);

    // A hash listed under an unrelated file name never authorizes the extension.
    let unrelated = ExtManifestHashes::new(
        PackageManifest::parse(&format!("{} other-artifact.bin\n", sha512_hex(&other))).unwrap(),
        "package Manifest",
    );
    let err = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &other_url,
        app_version: Some("1.2.3"),
        manifests: &unrelated,
        config: &cfg,
    })
    .expect_err("unrelated Manifest entry must not authorize an extension");
    assert!(matches!(err, ExtDownloadError::NotConfigured(_)), "{err:?}");
}
