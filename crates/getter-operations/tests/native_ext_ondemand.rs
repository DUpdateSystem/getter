//! Integration tests for on-demand native extension downloads declared by Lua
//! `srcurl`, verified against the package `Manifest` hash set, gated by
//! consent bound to that hash set, cached per host app version, and the
//! compile-time `bundle-extensions` option.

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
    list_download_consents, parse_consent_required_error, validate_release_url, EnsureRequest,
    ExtDownloadConfig, ExtDownloadError, ExtManifestHashes, BUNDLE_EXTENSIONS_ENABLED,
    COMPILED_BUNDLED_EXT_DIR, EXT_CONSENT_REQUIRED_CODE,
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

fn test_download_config() -> ExtDownloadConfig {
    ExtDownloadConfig {
        allow_insecure_loopback_http: true,
        http_timeout: Duration::from_secs(10),
    }
}

fn lua_with(data_dir: &Path, manifests: Option<ExtManifestHashes>, version: Option<&str>) -> Lua {
    let lua = Lua::new();
    let mut cfg = LuaExtHostConfig::new(Some(data_dir.to_path_buf()), None);
    cfg.download = test_download_config();
    cfg.manifests = manifests;
    cfg.app_version = version.map(ToOwned::to_owned);
    install_lua_ext_host(&lua, cfg).expect("install lua ext host");
    lua
}

fn grant_from_error(data_dir: &Path, err: &str) -> String {
    let parsed = parse_consent_required_error(err).expect("consent error");
    grant_download_consent(data_dir, &parsed.permission_id).unwrap();
    parsed.permission_id
}

#[test]
fn release_url_must_match_host_app_version() {
    let base = "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download";
    assert!(validate_release_url(
        &format!("{base}/1.2.3/libgetter_ext_sample.so"),
        "1.2.3",
        false
    )
    .is_ok());
    assert!(validate_release_url(
        &format!("{base}/v1.2.3/libgetter_ext_sample.so"),
        "1.2.3",
        false
    )
    .is_ok());
    assert!(validate_release_url(
        &format!("{base}/1.2.2/libgetter_ext_sample.so"),
        "1.2.3",
        false
    )
    .is_err());
    assert!(validate_release_url(
        "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/latest/download/libgetter_ext_sample.so",
        "1.2.3",
        false
    )
    .is_err());
    assert!(validate_release_url(
        &format!("{base}/1.2.3/../../evil/releases/download/1.2.3/x.so"),
        "1.2.3",
        false
    )
    .is_err());
    assert!(validate_release_url(
        "https://evil.example/DUpdateSystem/UpgradeAll-rules/releases/download/1.2.3/x.so",
        "1.2.3",
        false
    )
    .is_err());
    assert!(validate_release_url(
        "http://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/1.2.3/x.so",
        "1.2.3",
        false
    )
    .is_err());
}

#[test]
fn consent_is_required_before_network_survives_pcall_and_is_bound_to_manifest() {
    if BUNDLE_EXTENSIONS_ENABLED {
        return;
    }
    let data_dir = tempfile::tempdir().unwrap();
    let sample = fs::read(build_sample_ext_cdylib()).unwrap();
    let server = MockServer::start();
    server.set_route("/bin/sample.so", sample.clone(), Duration::ZERO);
    let url = server.url("/bin/sample.so");
    let manifests = manifest_for(&sample);

    let lua = lua_with(data_dir.path(), Some(manifests.clone()), Some("1.2.3"));
    let keys: Vec<String> = lua
        .load("local k = {} for key, _ in pairs(getter.ext) do table.insert(k, tostring(key)) end table.sort(k) return k")
        .eval()
        .unwrap();
    assert_eq!(keys, vec!["app_version".to_owned(), "import".to_owned()]);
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
    assert_eq!(parsed.manifest_fingerprint, manifests.fingerprint());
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

    // A different Manifest hash set (another repository listing another binary)
    // does not inherit the earlier consent.
    let mut other = sample.clone();
    other.push(0);
    let other_manifest = manifest_for(&other);
    let lua_other = lua_with(data_dir.path(), Some(other_manifest), Some("1.2.3"));
    let err: String = lua_other
        .load(format!(r#"local ok, err = pcall(getter.ext.import, "sample", {{ srcurl = "{url}" }}) return tostring(err)"#))
        .eval()
        .unwrap();
    assert!(
        parse_consent_required_error(&err).is_some(),
        "different manifest must need its own consent: {err}"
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
    server.set_route("/bin/sample.so", tampered.clone(), Duration::ZERO);
    let url = server.url("/bin/sample.so");
    let cfg = test_download_config();
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &manifests.fingerprint(),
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

    server.set_route("/bin/sample.so", sample.clone(), Duration::ZERO);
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
    let cfg = test_download_config();
    let url = "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/3.0.0/libgetter_ext_sample.so";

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
    server.set_route("/bin/sample.so", sample.clone(), Duration::ZERO);
    let local = server.url("/bin/sample.so");
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &manifests.fingerprint(),
    );
    grant_download_consent(data_dir.path(), &consent).unwrap();
    let old = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &local,
        app_version: Some("3.0.0"),
        manifests: &manifests,
        config: &cfg,
    })
    .unwrap();
    assert!(old.path.is_file());
    let stale_state = data_dir.path().join("lib/ext/.state.json");
    fs::write(&stale_state, b"{}").unwrap();

    let new = ensure_extension_downloaded(&EnsureRequest {
        data_dir: data_dir.path(),
        name: "sample",
        target_triple: current_target_triple(),
        url: &local,
        app_version: Some("3.1.0"),
        manifests: &manifests,
        config: &cfg,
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
    server.set_route("/bin/sample.so", sample.clone(), Duration::from_millis(150));
    let url = server.url("/bin/sample.so");
    let consent = getter_operations::ext_registry::ext_download_consent_id(
        "sample",
        &manifests.fingerprint(),
    );
    grant_download_consent(data_dir.path(), &consent).unwrap();

    let handles: Vec<_> = (0..6)
        .map(|_| {
            let dir = data_dir.path().to_path_buf();
            let url = url.clone();
            let manifests = Arc::clone(&manifests);
            thread::spawn(move || {
                ensure_extension_downloaded(&EnsureRequest {
                    data_dir: &dir,
                    name: "sample",
                    target_triple: current_target_triple(),
                    url: &url,
                    app_version: Some("4.0.0"),
                    manifests: &manifests,
                    config: &test_download_config(),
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
    let id = format!("ext:download:telegram:{}", "a".repeat(64));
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
    const {
        assert!(!BUNDLE_EXTENSIONS_ENABLED);
    }
    assert!(COMPILED_BUNDLED_EXT_DIR.is_none());
}

#[cfg(feature = "bundle-extensions")]
#[test]
fn bundle_extensions_loads_without_consent_or_network() {
    const {
        assert!(BUNDLE_EXTENSIONS_ENABLED);
    }
    assert!(COMPILED_BUNDLED_EXT_DIR.is_some());
    let data_dir = tempfile::tempdir().expect("tempdir");
    let lua = Lua::new();
    let cfg = LuaExtHostConfig::new(Some(data_dir.path().to_path_buf()), None);
    install_lua_ext_host(&lua, cfg).expect("install lua ext host");
    let sum: i64 = lua
        .load(r#"return getter.ext.import("sample", { min_abi = "1.0" }).add({ a = 100, b = 23 }).sum"#)
        .eval()
        .expect("bundled extension must load without consent or network");
    assert_eq!(sum, 123);
}
