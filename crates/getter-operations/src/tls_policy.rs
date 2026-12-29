//! Shared TLS trust policy for every getter HTTPS client.
//!
//! Both the ureq agents (`http_agent`) and the gix/reqwest Git transport use
//! this module to decide which trust anchors verify server certificates.
//!
//! * Default priority is **system first**: the operating system trust store
//!   (which includes user- or administrator-installed private CAs, e.g. in
//!   self-hosted / VPN environments), honouring `SSL_CERT_FILE` /
//!   `SSL_CERT_DIR` on Unix.
//! * The global option `TLS_CERT_PRIORITY` (`system` | `builtin`) in getter's
//!   text config (`make.conf.lua`, environment) switches to **builtin first**
//!   (Mozilla roots bundled via `webpki-roots`).
//! * Fallback to the other source happens only when the preferred source is
//!   *unavailable* (cannot be loaded or is empty). A certificate that the
//!   chosen source rejects (unknown issuer, expired, revoked, ...) is never
//!   retried with the other source.
//! * On Android the system store is the platform verifier when the embedder
//!   initialized it (the UpgradeAll app does). A standalone Android binary
//!   without JNI initialization would panic inside the platform verifier, so
//!   getter detects that case and uses the Android system CA directory
//!   (`/system/etc/security/cacerts`) instead.

use std::path::{Path, PathBuf};
#[cfg(target_os = "android")]
use std::sync::OnceLock;
use std::sync::{Arc, RwLock};

/// Config variable selecting the trust priority.
pub const TLS_CERT_PRIORITY_VARIABLE: &str = "TLS_CERT_PRIORITY";

/// Which trust anchor source is preferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsCertPriority {
    /// Operating system / platform trust store first (default).
    #[default]
    SystemFirst,
    /// Bundled Mozilla roots first.
    BuiltinFirst,
}

impl TlsCertPriority {
    /// Parses a config value. Unknown or empty values keep the default.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "system" | "system-first" | "platform" => Some(Self::SystemFirst),
            "builtin" | "builtin-first" | "bundled" | "webpki" => Some(Self::BuiltinFirst),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemFirst => "system",
            Self::BuiltinFirst => "builtin",
        }
    }
}

/// Trust anchor source actually selected for a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustSource {
    /// Platform verifier (Android platform verifier, or OS verifier).
    PlatformVerifier,
    /// Certificates loaded from the OS trust store / Android CA directory.
    SystemStore,
    /// Bundled Mozilla roots.
    Builtin,
}

static CONFIGURED_PRIORITY: RwLock<Option<TlsCertPriority>> = RwLock::new(None);
static CONFIG_DATA_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Records the data directory whose text config holds `TLS_CERT_PRIORITY`.
/// Called during data-dir bootstrap.
pub fn set_config_data_dir(data_dir: &Path) {
    if let Ok(mut slot) = CONFIG_DATA_DIR.write() {
        *slot = Some(data_dir.to_path_buf());
    }
    if let Ok(cfg) = crate::config::load_runtime_effective_config(data_dir) {
        set_priority(cfg.tls_cert_priority);
    }
}

/// Overrides the process-wide priority (used by bootstrap and tests).
pub fn set_priority(priority: TlsCertPriority) {
    if let Ok(mut slot) = CONFIGURED_PRIORITY.write() {
        *slot = Some(priority);
    }
}

/// Returns the effective priority: explicit process setting, else the
/// `TLS_CERT_PRIORITY` environment variable, else system first.
pub fn priority() -> TlsCertPriority {
    if let Ok(slot) = CONFIGURED_PRIORITY.read() {
        if let Some(priority) = *slot {
            return priority;
        }
    }
    if let Ok(value) = std::env::var(TLS_CERT_PRIORITY_VARIABLE) {
        if let Some(priority) = TlsCertPriority::parse(&value) {
            return priority;
        }
    }
    let _ = &CONFIG_DATA_DIR;
    TlsCertPriority::SystemFirst
}

/// DER certificates of the system trust store, if available.
///
/// Desktop (Linux, macOS, Windows): `rustls-native-certs`, which honours
/// `SSL_CERT_FILE` / `SSL_CERT_DIR`. Android: the system CA directory, used
/// only when the platform verifier is not initialized.
pub fn system_store_roots() -> Option<Vec<Vec<u8>>> {
    #[cfg(target_os = "android")]
    {
        let mut certs = Vec::new();
        for dir in [
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
        ] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    if let Ok(bytes) = std::fs::read(entry.path()) {
                        certs.extend(pem_certificates(&bytes));
                    }
                }
            }
            if !certs.is_empty() {
                break;
            }
        }
        // SSL_CERT_FILE / SSL_CERT_DIR still override, as on other Unix systems.
        if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some()
        {
            let loaded = rustls_native_certs::load_native_certs();
            if !loaded.certs.is_empty() {
                certs = loaded.certs.iter().map(|c| c.as_ref().to_vec()).collect();
            }
        }
        (!certs.is_empty()).then_some(certs)
    }
    #[cfg(not(target_os = "android"))]
    {
        let loaded = rustls_native_certs::load_native_certs();
        let certs: Vec<Vec<u8>> = loaded.certs.iter().map(|c| c.as_ref().to_vec()).collect();
        (!certs.is_empty()).then_some(certs)
    }
}

#[cfg(target_os = "android")]
fn pem_certificates(bytes: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            break;
        };
        let end = end + "-----END CERTIFICATE-----".len();
        let block = &after[..end];
        let body: String = block
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .map(str::trim)
            .collect();
        if let Ok(der) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body) {
            out.push(der);
        }
        rest = &after[end..];
    }
    out
}

/// Whether the Android platform verifier has been initialized by the embedder.
///
/// The verifier panics (`Expect rustls-platform-verifier to be initialized`)
/// on first use when it was not initialized, so probe it once with
/// `catch_unwind` and cache the result.
#[cfg(target_os = "android")]
pub fn android_platform_verifier_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let result = std::panic::catch_unwind(|| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let verifier = rustls_platform_verifier::Verifier::new(provider).ok()?;
            // `Verifier::new` succeeds without initialization; only verification
            // touches the global Android context. Verify an empty chain so the
            // probe fails fast without a panic when initialized.
            use rustls::client::danger::ServerCertVerifier;
            let end_entity = rustls::pki_types::CertificateDer::from(Vec::new());
            let name = rustls::pki_types::ServerName::try_from("probe.invalid").ok()?;
            let _ = verifier.verify_server_cert(
                &end_entity,
                &[],
                &name,
                &[],
                rustls::pki_types::UnixTime::now(),
            );
            Some(())
        });
        std::panic::set_hook(previous);
        matches!(result, Ok(Some(())))
    })
}

#[cfg(not(target_os = "android"))]
pub fn android_platform_verifier_available() -> bool {
    false
}

/// Resolves the trust source to use for new clients.
pub fn resolve_trust_source() -> TrustSource {
    let system_available = || {
        if cfg!(target_os = "android") {
            android_platform_verifier_available() || system_store_roots().is_some()
        } else {
            system_store_roots().is_some()
        }
    };
    let system_source = || {
        if cfg!(target_os = "android") && android_platform_verifier_available() {
            TrustSource::PlatformVerifier
        } else {
            TrustSource::SystemStore
        }
    };
    match priority() {
        TlsCertPriority::SystemFirst => {
            if system_available() {
                system_source()
            } else {
                TrustSource::Builtin
            }
        }
        TlsCertPriority::BuiltinFirst => TrustSource::Builtin,
    }
}

/// Applies the resolved trust source to a ureq TLS config builder.
pub fn apply_to_ureq(builder: ureq::tls::TlsConfigBuilder) -> ureq::tls::TlsConfigBuilder {
    match resolve_trust_source() {
        TrustSource::PlatformVerifier => builder.root_certs(ureq::tls::RootCerts::PlatformVerifier),
        TrustSource::SystemStore => {
            let certs: Vec<ureq::tls::Certificate<'static>> = system_store_roots()
                .unwrap_or_default()
                .into_iter()
                .map(|der| ureq::tls::Certificate::from_der(&der).to_owned())
                .collect();
            if certs.is_empty() {
                builder.root_certs(ureq::tls::RootCerts::WebPki)
            } else {
                builder.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
            }
        }
        TrustSource::Builtin => builder.root_certs(ureq::tls::RootCerts::WebPki),
    }
}

/// Builds a rustls client config implementing the resolved trust source, for
/// HTTP stacks that accept a preconfigured rustls config (gix's reqwest
/// transport).
pub fn rustls_client_config() -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("failed to configure TLS protocol versions: {err}"))?;
    let config = match resolve_trust_source() {
        TrustSource::PlatformVerifier => {
            #[cfg(feature = "rustls-platform-verifier")]
            {
                let verifier = rustls_platform_verifier::Verifier::new(provider)
                    .map_err(|err| format!("platform verifier unavailable: {err}"))?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier))
                    .with_no_client_auth()
            }
            #[cfg(not(feature = "rustls-platform-verifier"))]
            {
                builtin_roots_config(builder)
            }
        }
        TrustSource::SystemStore => {
            let mut roots = rustls::RootCertStore::empty();
            for der in system_store_roots().unwrap_or_default() {
                let _ = roots.add(rustls::pki_types::CertificateDer::from(der));
            }
            if roots.is_empty() {
                builtin_roots_config(builder)
            } else {
                builder.with_root_certificates(roots).with_no_client_auth()
            }
        }
        TrustSource::Builtin => builtin_roots_config(builder),
    };
    Ok(config)
}

fn builtin_roots_config(
    builder: rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    builder.with_root_certificates(roots).with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_priority_values() {
        assert_eq!(
            TlsCertPriority::parse("system"),
            Some(TlsCertPriority::SystemFirst)
        );
        assert_eq!(
            TlsCertPriority::parse(" Builtin "),
            Some(TlsCertPriority::BuiltinFirst)
        );
        assert_eq!(TlsCertPriority::parse("nonsense"), None);
        assert_eq!(TlsCertPriority::default(), TlsCertPriority::SystemFirst);
    }
}

#[cfg(test)]
mod private_ca_tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;

    static LOCK: Mutex<()> = Mutex::new(());
    const DIR: &str = "/var/tmp/getter-gaps/private-ca";

    struct Server(Child, u16);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start_server() -> Option<Server> {
        if !Path::new(DIR).join("srv.pem").exists() {
            return None;
        }
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                &port.to_string(),
                "-cert",
                &format!("{DIR}/srv.pem"),
                "-key",
                &format!("{DIR}/srv.key"),
                "-www",
                "-quiet",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        std::thread::sleep(std::time::Duration::from_millis(400));
        Some(Server(child, port))
    }

    fn get(port: u16) -> Result<String, String> {
        let agent = crate::http_agent::getter_http_agent(Some(std::time::Duration::from_secs(10)));
        let mut response = agent
            .get(&format!("https://localhost:{port}/"))
            .call()
            .map_err(|e| e.to_string())?;
        response
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())
    }

    #[test]
    fn system_first_trusts_private_ca_from_ssl_cert_file_and_builtin_first_does_not() {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(server) = start_server() else {
            eprintln!("skipping: private CA fixture or openssl missing");
            return;
        };
        let previous = std::env::var_os("SSL_CERT_FILE");
        std::env::set_var("SSL_CERT_FILE", format!("{DIR}/ca.pem"));

        set_priority(TlsCertPriority::SystemFirst);
        assert_eq!(resolve_trust_source(), TrustSource::SystemStore);
        let ok = get(server.1);

        set_priority(TlsCertPriority::BuiltinFirst);
        assert_eq!(resolve_trust_source(), TrustSource::Builtin);
        let builtin = get(server.1);

        // System first, but the private CA is not in the configured store:
        // verification must fail and must not fall back to other roots.
        std::env::set_var("SSL_CERT_FILE", format!("{DIR}/srv.pem"));
        set_priority(TlsCertPriority::SystemFirst);
        let rejected = get(server.1);

        match previous {
            Some(value) => std::env::set_var("SSL_CERT_FILE", value),
            None => std::env::remove_var("SSL_CERT_FILE"),
        }
        set_priority(TlsCertPriority::SystemFirst);

        assert!(
            ok.is_ok(),
            "system-first should trust the private CA: {ok:?}"
        );
        assert!(
            builtin.is_err(),
            "builtin-first must not trust the private CA"
        );
        assert!(
            rejected.is_err(),
            "untrusted server cert must be rejected: {rejected:?}"
        );
        let _ = std::io::stderr().write_all(b"");
    }
}
