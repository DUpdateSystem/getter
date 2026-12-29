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
        // An invalid extra CA configuration is remembered and makes HTTPS
        // clients fail closed; startup reports it as an error.
        let _ = apply_effective_tls_config(&cfg, data_dir);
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

/// Config variable listing additional CA certificate files trusted by getter.
pub const TLS_EXTRA_CA_CERTS_VARIABLE: &str = "TLS_EXTRA_CA_CERTS";

/// Extra CA certificates configured through TLS_EXTRA_CA_CERTS.
#[derive(Debug, Clone, Default)]
struct ExtraCaCerts {
    /// Set once the value came from a loaded effective configuration.
    from_config: bool,
    certs: Vec<Vec<u8>>,
    error: Option<String>,
}

static EXTRA_CA_CERTS: RwLock<ExtraCaCerts> = RwLock::new(ExtraCaCerts {
    from_config: false,
    certs: Vec::new(),
    error: None,
});

/// Splits a TLS_EXTRA_CA_CERTS value into paths.
///
/// Array sugar is stored one path per line, so lines are split on newlines and
/// may contain spaces. Otherwise the value is whitespace-separated like other
/// Portage lists, unless the whole value names an existing file (which may
/// then contain spaces). Relative paths are resolved against base_dir.
fn split_ca_paths(raw: &str, base_dir: Option<&Path>) -> Vec<PathBuf> {
    let resolve = |p: &str| -> PathBuf {
        let path = PathBuf::from(p);
        match base_dir {
            Some(base) if path.is_relative() => base.join(path),
            _ => path,
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.contains('\n') {
        return trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(resolve)
            .collect();
    }
    if resolve(trimmed).is_file() {
        return vec![resolve(trimmed)];
    }
    trimmed.split_whitespace().map(resolve).collect()
}

/// Loads the certificates from one configured CA file (PEM bundle or DER).
fn load_ca_file(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let bytes = std::fs::read(path).map_err(|err| {
        format!(
            "{TLS_EXTRA_CA_CERTS_VARIABLE}: cannot read CA certificate file {}: {err}",
            path.display()
        )
    })?;
    let invalid = |reason: &str| {
        format!(
            "{TLS_EXTRA_CA_CERTS_VARIABLE}: {} is not a valid CA certificate file: {reason}",
            path.display()
        )
    };
    let certs = if bytes.windows(10).any(|w| w == b"-----BEGIN") {
        let text = String::from_utf8_lossy(&bytes);
        let begin = text.matches("-----BEGIN CERTIFICATE-----").count();
        let end = text.matches("-----END CERTIFICATE-----").count();
        if begin == 0 {
            return Err(invalid("PEM data contains no CERTIFICATE block"));
        }
        if begin != end {
            return Err(invalid("unterminated PEM CERTIFICATE block"));
        }
        let certs = pem_certificates(&bytes);
        if certs.len() != begin {
            return Err(invalid("PEM CERTIFICATE block is not valid base64"));
        }
        certs
    } else if bytes.first() == Some(&0x30) {
        vec![bytes]
    } else {
        return Err(invalid("expected PEM or DER encoded certificates"));
    };
    for der in &certs {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .map_err(|err| invalid(&err.to_string()))?;
    }
    Ok(certs)
}

fn load_extra_ca_certs(raw: &str, base_dir: Option<&Path>) -> Result<Vec<Vec<u8>>, String> {
    let mut certs = Vec::new();
    for path in split_ca_paths(raw, base_dir) {
        certs.extend(load_ca_file(&path)?);
    }
    Ok(certs)
}

/// Loads and records the extra CA certificates from a TLS_EXTRA_CA_CERTS
/// value. Returns a clear error when a listed file is missing, unreadable or
/// not a certificate; the error is also remembered so HTTPS clients fail
/// closed instead of silently ignoring the configuration.
pub fn set_extra_ca_certs(raw: &str, base_dir: Option<&Path>) -> Result<(), String> {
    let result = load_extra_ca_certs(raw, base_dir);
    if let Ok(mut slot) = EXTRA_CA_CERTS.write() {
        slot.from_config = true;
        match &result {
            Ok(certs) => {
                slot.certs = certs.clone();
                slot.error = None;
            }
            Err(err) => {
                slot.certs = Vec::new();
                slot.error = Some(err.clone());
            }
        }
    }
    result.map(|_| ())
}

/// Forgets any loaded extra CA configuration (tests).
#[cfg(test)]
pub(crate) fn reset_extra_ca_certs_for_tests() {
    if let Ok(mut slot) = EXTRA_CA_CERTS.write() {
        *slot = ExtraCaCerts::default();
    }
}

/// Applies priority and extra CA certificates from an effective configuration.
pub fn apply_effective_tls_config(
    cfg: &crate::config::EffectiveConfig,
    data_dir: &Path,
) -> Result<(), String> {
    set_priority(cfg.tls_cert_priority);
    set_extra_ca_certs(&cfg.tls_extra_ca_certs_raw, Some(data_dir))
}

/// Returns the configured extra CA certificates, or the configuration error.
fn extra_ca_certs() -> Result<Vec<Vec<u8>>, String> {
    if let Ok(slot) = EXTRA_CA_CERTS.read() {
        if slot.from_config {
            return match &slot.error {
                Some(err) => Err(err.clone()),
                None => Ok(slot.certs.clone()),
            };
        }
    }
    // No configuration loaded yet: honour the environment variable directly.
    match std::env::var(TLS_EXTRA_CA_CERTS_VARIABLE) {
        Ok(raw) => load_extra_ca_certs(&raw, None),
        Err(_) => Ok(Vec::new()),
    }
}

fn builtin_root_ders() -> Vec<Vec<u8>> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect()
}

/// Root certificates of the active trust source, used when extra CAs are added.
///
/// The Android platform verifier cannot be given extra roots, so when extra
/// CAs are configured and the platform verifier would be used, getter verifies
/// with rustls against the Android system CA directory instead, plus the extra
/// CAs. Without extra CAs the platform verifier stays in use.
fn active_source_roots(source: TrustSource) -> Vec<Vec<u8>> {
    match source {
        TrustSource::Builtin => builtin_root_ders(),
        TrustSource::SystemStore | TrustSource::PlatformVerifier => match system_store_roots() {
            Some(roots) => roots,
            // The system source was selected, so it was available; if it
            // disappeared meanwhile keep the documented fallback source.
            None => builtin_root_ders(),
        },
    }
}

/// Applies the resolved trust source to a ureq TLS config builder.
pub fn apply_to_ureq(builder: ureq::tls::TlsConfigBuilder) -> ureq::tls::TlsConfigBuilder {
    let extra = extra_ca_certs();
    if matches!(&extra, Ok(certs) if certs.is_empty()) {
        return apply_source_to_ureq(builder, resolve_trust_source());
    }
    let roots = match extra {
        // Invalid extra CA configuration: trust nothing so every HTTPS
        // connection fails instead of silently ignoring the configuration.
        Err(_) => Vec::new(),
        Ok(extra) => {
            let mut roots = active_source_roots(resolve_trust_source());
            roots.extend(extra);
            roots
        }
    };
    let certs: Vec<ureq::tls::Certificate<'static>> = roots
        .iter()
        .map(|der| ureq::tls::Certificate::from_der(der).to_owned())
        .collect();
    builder.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
}

fn apply_source_to_ureq(
    builder: ureq::tls::TlsConfigBuilder,
    source: TrustSource,
) -> ureq::tls::TlsConfigBuilder {
    match source {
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
    let extra = extra_ca_certs()?;
    if !extra.is_empty() {
        let mut roots = rustls::RootCertStore::empty();
        for der in active_source_roots(resolve_trust_source())
            .into_iter()
            .chain(extra)
        {
            let _ = roots.add(rustls::pki_types::CertificateDer::from(der));
        }
        return Ok(builder.with_root_certificates(roots).with_no_client_auth());
    }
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

#[cfg(test)]
mod extra_ca_tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;

    static LOCK: Mutex<()> = Mutex::new(());

    struct Server(Child, u16);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn openssl(dir: &Path, args: &[&str]) -> bool {
        Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Creates CA <name> and a localhost server certificate signed by it.
    fn make_ca(dir: &Path, name: &str) -> bool {
        let ca_key = format!("{name}.key");
        let ca = format!("{name}.pem");
        let key = format!("{name}-srv.key");
        let csr = format!("{name}-srv.csr");
        let srv = format!("{name}-srv.pem");
        std::fs::write(
            dir.join(format!("{name}.ext")),
            "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("{name}-ca.ext")),
            "basicConstraints=critical,CA:TRUE\n",
        )
        .unwrap();
        openssl(
            dir,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                &format!("/CN=getter test {name}"),
                "-keyout",
                &ca_key,
                "-out",
                &ca,
                "-extensions",
                "v3_ca",
            ],
        ) && openssl(
            dir,
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-keyout",
                &key,
                "-out",
                &csr,
            ],
        ) && openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                &ca,
                "-CAkey",
                &ca_key,
                "-CAcreateserial",
                "-days",
                "2",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &srv,
            ],
        )
    }

    fn start_server(dir: &Path, name: &str) -> Server {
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
                &dir.join(format!("{name}-srv.pem")).to_string_lossy(),
                "-key",
                &dir.join(format!("{name}-srv.key")).to_string_lossy(),
                "-www",
                "-quiet",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(400));
        Server(child, port)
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

    /// Same trust decision through the rustls config used by the git transport.
    fn rustls_connect(port: u16) -> Result<(), String> {
        let config = rustls_client_config()?;
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
        let mut sock =
            std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    struct EnvGuard(Vec<(&'static str, Option<std::ffi::OsString>)>);
    impl EnvGuard {
        fn clear(names: &[&'static str]) -> Self {
            let saved = names.iter().map(|n| (*n, std::env::var_os(n))).collect();
            for n in names {
                std::env::remove_var(n);
            }
            Self(saved)
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (n, v) in &self.0 {
                match v {
                    Some(v) => std::env::set_var(n, v),
                    None => std::env::remove_var(n),
                }
            }
            set_priority(TlsCertPriority::SystemFirst);
            reset_extra_ca_certs_for_tests();
        }
    }

    #[test]
    fn two_extra_cas_are_trusted_under_both_priorities_and_others_rejected() {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let dir: PathBuf = tmp.path().to_path_buf();
        if !(make_ca(&dir, "caA") && make_ca(&dir, "caB") && make_ca(&dir, "caC")) {
            eprintln!("skipping: openssl unavailable");
            return;
        }
        let _env = EnvGuard::clear(&["SSL_CERT_FILE", "SSL_CERT_DIR", "TLS_EXTRA_CA_CERTS"]);
        // System store that does not contain any of the test CAs.
        std::env::set_var(
            "SSL_CERT_FILE",
            dir.join("caC.pem").with_file_name("nonexistent.pem"),
        );
        let a = start_server(&dir, "caA");
        let b = start_server(&dir, "caB");
        let c = start_server(&dir, "caC");

        let both = format!(
            "{} {}",
            dir.join("caA.pem").display(),
            dir.join("caB.pem").display()
        );
        set_extra_ca_certs(&both, None).expect("two CA files load");

        let mut results = Vec::new();
        for priority in [TlsCertPriority::SystemFirst, TlsCertPriority::BuiltinFirst] {
            set_priority(priority);
            results.push((
                priority,
                get(a.1),
                get(b.1),
                get(c.1),
                rustls_connect(a.1),
                rustls_connect(b.1),
                rustls_connect(c.1),
            ));
        }

        // Without extra CAs, neither priority trusts caA.
        set_extra_ca_certs("", None).unwrap();
        set_priority(TlsCertPriority::BuiltinFirst);
        let without = get(a.1);

        for (priority, ra, rb, rc, ga, gb, gc) in results {
            assert!(ra.is_ok(), "{priority:?}: CA A should be trusted: {ra:?}");
            assert!(rb.is_ok(), "{priority:?}: CA B should be trusted: {rb:?}");
            assert!(
                rc.is_err(),
                "{priority:?}: unconfigured CA C must be rejected"
            );
            assert!(
                ga.is_ok(),
                "{priority:?}: git TLS config should trust CA A: {ga:?}"
            );
            assert!(
                gb.is_ok(),
                "{priority:?}: git TLS config should trust CA B: {gb:?}"
            );
            assert!(gc.is_err(), "{priority:?}: git TLS config must reject CA C");
        }
        assert!(without.is_err(), "without extra CAs, CA A must be rejected");
    }

    #[test]
    fn invalid_or_missing_extra_ca_files_are_reported() {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let _env = EnvGuard::clear(&["TLS_EXTRA_CA_CERTS"]);

        let missing = set_extra_ca_certs("certs/missing.pem", Some(dir)).unwrap_err();
        assert!(
            missing.contains("TLS_EXTRA_CA_CERTS") && missing.contains("missing.pem"),
            "{missing}"
        );
        assert!(extra_ca_certs().is_err(), "error must be remembered");

        std::fs::write(dir.join("junk.pem"), "not a certificate").unwrap();
        let junk = set_extra_ca_certs("junk.pem", Some(dir)).unwrap_err();
        assert!(junk.contains("not a valid CA certificate"), "{junk}");

        std::fs::write(
            dir.join("broken.pem"),
            "-----BEGIN CERTIFICATE-----\nAAAA\n",
        )
        .unwrap();
        assert!(set_extra_ca_certs("broken.pem", Some(dir)).is_err());

        assert!(
            rustls_client_config().is_err(),
            "git TLS config must report the error"
        );
        reset_extra_ca_certs_for_tests();
    }

    #[test]
    // Reading make.conf.lua needs the lua feature.
    #[cfg(feature = "lua")]
    fn extra_ca_paths_come_from_config_array_and_relative_to_data_dir() {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        if !(make_ca(dir, "caA") && make_ca(dir, "caB")) {
            return;
        }
        let _env = EnvGuard::clear(&["TLS_EXTRA_CA_CERTS"]);
        std::fs::create_dir_all(dir.join("etc/portage")).unwrap();
        std::fs::write(
            dir.join("etc/portage/make.conf.lua"),
            "TLS_EXTRA_CA_CERTS = { \"caA.pem\", \"caB.pem\" }\n",
        )
        .unwrap();
        let cfg = crate::config::load_runtime_effective_config(dir).unwrap();
        apply_effective_tls_config(&cfg, dir).expect("relative paths resolve against data dir");
        assert_eq!(extra_ca_certs().unwrap().len(), 2);
        reset_extra_ca_certs_for_tests();
    }
}
