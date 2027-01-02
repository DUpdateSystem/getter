//! End-to-end integration tests for on-demand signed native extension downloads,
//! F-Droid opt-in consent, rollback protection, concurrent download deduplication,
//! Android 17 Safer Native DCL read-only enforcement, and compile-time bundling.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use getter_operations::ext_registry::{
    ensure_extension_downloaded, grant_download_consent, has_download_consent,
    installed_extension_path, parse_consent_required_error, revoke_download_consent,
    ExtDownloadError, ExtManifest, ExtManifestEntry, ExtRegistryConfig, ExtTargetArtifact,
    BUNDLE_EXTENSIONS_ENABLED, COMPILED_BUNDLED_EXT_DIR, EXT_CONSENT_REQUIRED_CODE,
};
use getter_operations::handle_json_rpc_at;
use getter_operations::lua_ext_host::{
    current_target_triple, install_lua_ext_host, LuaExtHostConfig,
};
use mlua::Lua;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sign_manifest(kp: &minisign::KeyPair, manifest_bytes: &[u8]) -> String {
    let sig_box = minisign::sign(
        Some(&kp.pk),
        &kp.sk,
        Cursor::new(manifest_bytes),
        Some("getter test manifest"),
        Some("untrusted test comment"),
    )
    .expect("minisign sign");
    sig_box.into_string()
}

type MockRoutes = Arc<std::sync::RwLock<BTreeMap<String, (Vec<u8>, Duration)>>>;

struct MockServer {
    base_url: String,
    total_hits: Arc<AtomicUsize>,
    binary_hits: Arc<AtomicUsize>,
    routes: MockRoutes,
}

impl MockServer {
    fn start(initial_routes: BTreeMap<String, (Vec<u8>, Duration)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("local_addr");
        let total_hits = Arc::new(AtomicUsize::new(0));
        let binary_hits = Arc::new(AtomicUsize::new(0));
        let routes = Arc::new(std::sync::RwLock::new(initial_routes));

        let t_hits = Arc::clone(&total_hits);
        let b_hits = Arc::clone(&binary_hits);
        let r_map = Arc::clone(&routes);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let t_hits = Arc::clone(&t_hits);
                let b_hits = Arc::clone(&b_hits);
                let r_map = Arc::clone(&r_map);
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

                    t_hits.fetch_add(1, Ordering::SeqCst);
                    if path.contains("/bin/") {
                        b_hits.fetch_add(1, Ordering::SeqCst);
                    }

                    let lookup = r_map.read().unwrap().get(&path).cloned();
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
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                            );
                        }
                    }
                });
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            total_hits,
            binary_hits,
            routes,
        }
    }

    fn set_route(&self, path: &str, body: Vec<u8>, delay: Duration) {
        self.routes
            .write()
            .unwrap()
            .insert(path.to_owned(), (body, delay));
    }
}

fn make_signed_manifest_routes(
    kp: &minisign::KeyPair,
    base_url: &str,
    manifest_version: u64,
    ext_version: &str,
    binary_bytes: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut targets = BTreeMap::new();
    targets.insert(
        current_target_triple().to_owned(),
        ExtTargetArtifact {
            url: format!("{base_url}/bin/sample.so"),
            size: binary_bytes.len() as u64,
            sha256: sha256_hex(binary_bytes),
        },
    );
    let mut extensions = BTreeMap::new();
    extensions.insert(
        "sample".to_owned(),
        ExtManifestEntry {
            version: ext_version.to_owned(),
            abi_major: 1,
            abi_minor: 0,
            targets,
        },
    );
    let manifest = ExtManifest {
        schema_version: 1,
        manifest_version,
        published_at: Some("2027-01-02T12:00:00Z".to_owned()),
        extensions,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize manifest");
    let sig = sign_manifest(kp, &manifest_bytes);
    (manifest_bytes, sig.into_bytes())
}

#[test]
fn consent_required_blocks_network_and_lua_cannot_self_grant() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    let sample_bytes = fs::read(build_sample_ext_cdylib()).expect("read sample_ext");
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("keygen");
    let server = MockServer::start(BTreeMap::new());
    let (manifest_bytes, sig_bytes) =
        make_signed_manifest_routes(&kp, &server.base_url, 1, "1.0.0", &sample_bytes);
    server.set_route("/manifest.json", manifest_bytes, Duration::ZERO);
    server.set_route("/manifest.json.minisig", sig_bytes, Duration::ZERO);
    server.set_route("/bin/sample.so", sample_bytes.clone(), Duration::ZERO);

    let lua = Lua::new();
    let mut cfg = LuaExtHostConfig::new(Some(data_dir.path().to_path_buf()), None);
    cfg.registry = ExtRegistryConfig {
        manifest_url: Some(format!("{}/manifest.json", server.base_url)),
        manifest_sig_url: None,
        trust_root_pubkey: Some(kp.pk.to_base64()),
        allow_insecure_loopback_http: true,
        http_timeout: Duration::from_secs(10),
    };
    install_lua_ext_host(&lua, cfg).expect("install lua ext host");

    // 1. Verify Lua cannot grant itself consent (only `import` is exposed on getter.ext).
    let ext_keys: Vec<String> = lua
        .load(
            r#"
            local keys = {}
            for k, _ in pairs(getter.ext) do
                table.insert(keys, tostring(k))
            end
            return keys
            "#,
        )
        .eval()
        .expect("inspect getter.ext");
    assert_eq!(ext_keys, vec!["import".to_owned()]);

    // 2. Without consent (and when not compiled with bundle-extensions), import fails
    //    with structured ConsentRequired and makes ZERO HTTP requests.
    if !BUNDLE_EXTENSIONS_ENABLED {
        let err = lua
            .load(r#"return getter.ext.import("sample", { min_abi = "1.0" })"#)
            .eval::<mlua::Value>()
            .expect_err("must require opt-in consent");
        let parsed = parse_consent_required_error(&err.to_string())
            .expect("must parse structured consent error");
        assert_eq!(parsed.code, EXT_CONSENT_REQUIRED_CODE);
        assert_eq!(parsed.extension, "sample");
        assert_eq!(parsed.permission_id, "ext:download:sample");
        assert!(parsed.policy_notice.contains("F-Droid"));
        assert_eq!(
            server.total_hits.load(Ordering::SeqCst),
            0,
            "must not make any network request before consent"
        );

        // 3. Grant consent via JSON-RPC (host/UI layer), then import succeeds!
        let grant_resp: Value = serde_json::from_str(&handle_json_rpc_at(
            data_dir.path(),
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "ext.consent.grant",
                "params": { "name": "sample" }
            })
            .to_string(),
        ))
        .expect("parse grant rpc");
        assert_eq!(grant_resp["result"]["granted"], true);

        let sum: i64 = lua
            .load(
                r#"
                local ext = getter.ext.import("sample", { min_abi = "1.0" })
                local res = ext.add({ a = 19, b = 23 })
                return res.sum
                "#,
            )
            .eval()
            .expect("import and run downloaded extension");
        assert_eq!(sum, 42);
        let hits_after_first = server.total_hits.load(Ordering::SeqCst);
        assert_eq!(server.binary_hits.load(Ordering::SeqCst), 1);

        // Verify installed binary is read-only (Android 17 Safer Native DCL).
        let installed =
            installed_extension_path(data_dir.path(), "sample", current_target_triple());
        assert!(installed.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&installed).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode & 0o222,
                0,
                "installed extension must be read-only (got {mode:o})"
            );
        }

        // 4. Second import uses local cache (ZERO additional HTTP requests).
        let sum2: i64 = lua
            .load(
                r#"
                local ext = getter.ext.import("sample", { min_abi = "1.0" })
                return ext.add({ a = 1, b = 2 }).sum
                "#,
            )
            .eval()
            .expect("cached import");
        assert_eq!(sum2, 3);
        assert_eq!(
            server.total_hits.load(Ordering::SeqCst),
            hits_after_first,
            "second import must hit local cache"
        );

        // 5. Revoke consent via JSON-RPC -> subsequent import is blocked again!
        let revoke_resp: Value = serde_json::from_str(&handle_json_rpc_at(
            data_dir.path(),
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ext.consent.revoke",
                "params": { "name": "sample" }
            })
            .to_string(),
        ))
        .expect("parse revoke rpc");
        assert_eq!(revoke_resp["result"]["granted"], false);
        assert!(!has_download_consent(data_dir.path(), "sample").unwrap());

        let err_after_revoke = lua
            .load(r#"return getter.ext.import("sample", { min_abi = "1.0" })"#)
            .eval::<mlua::Value>()
            .expect_err("revoked consent must block loading");
        assert!(parse_consent_required_error(&err_after_revoke.to_string()).is_some());
    }
}

#[test]
fn rejects_bad_signature_tampered_hash_insecure_url_and_rollback() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    grant_download_consent(data_dir.path(), "sample").unwrap();

    let sample_bytes = fs::read(build_sample_ext_cdylib()).expect("read sample_ext");
    let kp_trusted =
        minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
            .expect("keygen 1");
    let kp_wrong = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("keygen 2");
    let server = MockServer::start(BTreeMap::new());

    let registry = ExtRegistryConfig {
        manifest_url: Some(format!("{}/manifest.json", server.base_url)),
        manifest_sig_url: None,
        trust_root_pubkey: Some(kp_trusted.pk.to_base64()),
        allow_insecure_loopback_http: true,
        http_timeout: Duration::from_secs(10),
    };

    // 1. Wrong signing key -> SignatureVerification error.
    let (m_bytes, wrong_sig) =
        make_signed_manifest_routes(&kp_wrong, &server.base_url, 2, "1.2.0", &sample_bytes);
    server.set_route("/manifest.json", m_bytes, Duration::ZERO);
    server.set_route("/manifest.json.minisig", wrong_sig, Duration::ZERO);
    server.set_route("/bin/sample.so", sample_bytes.clone(), Duration::ZERO);
    let err = ensure_extension_downloaded(
        data_dir.path(),
        "sample",
        current_target_triple(),
        Some((1, 0)),
        &registry,
    )
    .expect_err("wrong key must fail");
    assert!(matches!(err, ExtDownloadError::SignatureVerification(_)));

    // 2. Non-HTTPS URL rejected when allow_insecure_loopback_http is false.
    let strict_registry = ExtRegistryConfig {
        allow_insecure_loopback_http: false,
        ..registry.clone()
    };
    let err = ensure_extension_downloaded(
        data_dir.path(),
        "sample",
        current_target_triple(),
        Some((1, 0)),
        &strict_registry,
    )
    .expect_err("http URL must fail in strict mode");
    assert!(matches!(err, ExtDownloadError::InvalidUrl { .. }));

    // 3. Valid signature, tampered binary -> HashMismatch.
    let (m_bytes, good_sig) =
        make_signed_manifest_routes(&kp_trusted, &server.base_url, 2, "1.2.0", &sample_bytes);
    let mut tampered = sample_bytes.clone();
    tampered[0] ^= 0xff;
    server.set_route("/manifest.json", m_bytes.clone(), Duration::ZERO);
    server.set_route("/manifest.json.minisig", good_sig.clone(), Duration::ZERO);
    server.set_route("/bin/sample.so", tampered, Duration::ZERO);
    let err = ensure_extension_downloaded(
        data_dir.path(),
        "sample",
        current_target_triple(),
        Some((1, 0)),
        &registry,
    )
    .expect_err("tampered binary must fail");
    assert!(matches!(err, ExtDownloadError::HashMismatch { .. }));

    // 4. Valid signature + valid binary -> succeeds and records manifest_version=2, version=1.2.0.
    server.set_route("/bin/sample.so", sample_bytes.clone(), Duration::ZERO);
    let ensured = ensure_extension_downloaded(
        data_dir.path(),
        "sample",
        current_target_triple(),
        Some((1, 0)),
        &registry,
    )
    .expect("valid download must succeed");
    assert!(!ensured.from_cache);
    assert_eq!(ensured.version, "1.2.0");

    // 5. Rollback protection: remove cached file to force re-fetch, serve older manifest_version=1.
    fs::remove_file(&ensured.path).expect("remove cached file");
    let (old_m, old_sig) =
        make_signed_manifest_routes(&kp_trusted, &server.base_url, 1, "1.2.0", &sample_bytes);
    server.set_route("/manifest.json", old_m, Duration::ZERO);
    server.set_route("/manifest.json.minisig", old_sig, Duration::ZERO);
    let err = ensure_extension_downloaded(
        data_dir.path(),
        "sample",
        current_target_triple(),
        Some((1, 0)),
        &registry,
    )
    .expect_err("manifest_version rollback must fail");
    assert!(matches!(err, ExtDownloadError::RollbackDetected(_)));

    // 6. Rollback protection: newer manifest_version=3 but downgraded extension version=1.1.0.
    let (downgrade_m, downgrade_sig) =
        make_signed_manifest_routes(&kp_trusted, &server.base_url, 3, "1.1.0", &sample_bytes);
    server.set_route("/manifest.json", downgrade_m, Duration::ZERO);
    server.set_route("/manifest.json.minisig", downgrade_sig, Duration::ZERO);
    let err = ensure_extension_downloaded(
        data_dir.path(),
        "sample",
        current_target_triple(),
        Some((1, 0)),
        &registry,
    )
    .expect_err("extension version downgrade must fail");
    assert!(matches!(err, ExtDownloadError::RollbackDetected(_)));
}

#[test]
fn concurrent_downloads_are_deduplicated() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    grant_download_consent(data_dir.path(), "sample").unwrap();

    let sample_bytes = fs::read(build_sample_ext_cdylib()).expect("read sample_ext");
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("keygen");
    let server = MockServer::start(BTreeMap::new());
    let (manifest_bytes, sig_bytes) =
        make_signed_manifest_routes(&kp, &server.base_url, 1, "1.0.0", &sample_bytes);
    server.set_route("/manifest.json", manifest_bytes, Duration::ZERO);
    server.set_route("/manifest.json.minisig", sig_bytes, Duration::ZERO);
    // Artificial delay on binary download so all 6 threads contend on the lock.
    server.set_route("/bin/sample.so", sample_bytes, Duration::from_millis(120));

    let registry = Arc::new(ExtRegistryConfig {
        manifest_url: Some(format!("{}/manifest.json", server.base_url)),
        manifest_sig_url: None,
        trust_root_pubkey: Some(kp.pk.to_base64()),
        allow_insecure_loopback_http: true,
        http_timeout: Duration::from_secs(10),
    });

    let mut handles = Vec::new();
    for _ in 0..6 {
        let dir = data_dir.path().to_path_buf();
        let reg = Arc::clone(&registry);
        handles.push(thread::spawn(move || {
            ensure_extension_downloaded(&dir, "sample", current_target_triple(), Some((1, 0)), &reg)
                .expect("concurrent download must succeed")
        }));
    }

    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let fresh_count = results.iter().filter(|r| !r.from_cache).count();
    let cached_count = results.iter().filter(|r| r.from_cache).count();
    assert_eq!(fresh_count, 1, "exactly one thread should download");
    assert_eq!(cached_count, 5, "five threads should hit cache");
    assert_eq!(
        server.binary_hits.load(Ordering::SeqCst),
        1,
        "binary endpoint must only be fetched once"
    );
}

#[test]
fn consent_rpc_list_status_and_revoke_work() {
    let data_dir = tempfile::tempdir().expect("tempdir");
    assert!(!has_download_consent(data_dir.path(), "telegram").unwrap());
    grant_download_consent(data_dir.path(), "telegram").unwrap();
    assert!(has_download_consent(data_dir.path(), "telegram").unwrap());

    let list_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        r#"{"jsonrpc":"2.0","id":10,"method":"ext.consent.list","params":{}}"#,
    ))
    .unwrap();
    let consents = list_resp["result"]["consents"].as_array().unwrap();
    assert_eq!(consents.len(), 1);
    assert_eq!(consents[0]["extension"], "telegram");

    let info_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        r#"{"jsonrpc":"2.0","id":11,"method":"ext.info","params":{}}"#,
    ))
    .unwrap();
    assert_eq!(
        info_resp["result"]["bundle_extensions_enabled"],
        BUNDLE_EXTENSIONS_ENABLED
    );

    revoke_download_consent(data_dir.path(), "telegram").unwrap();
    assert!(!has_download_consent(data_dir.path(), "telegram").unwrap());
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
    // No consent granted, no registry configured!
    let lua = Lua::new();
    let cfg = LuaExtHostConfig::new(Some(data_dir.path().to_path_buf()), None);
    install_lua_ext_host(&lua, cfg).expect("install lua ext host");

    let sum: i64 = lua
        .load(
            r#"
            local ext = getter.ext.import("sample", { min_abi = "1.0" })
            return ext.add({ a = 100, b = 23 }).sum
            "#,
        )
        .eval()
        .expect("bundled extension must load without consent or network");
    assert_eq!(sum, 123);
}
