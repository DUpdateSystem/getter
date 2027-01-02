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
#[cfg(all(target_os = "android", feature = "rustls-platform-verifier"))]
use std::sync::OnceLock;
use std::sync::{Arc, Mutex, RwLock};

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

/// Data directory whose text config holds the TLS settings.
static CONFIG_DATA_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Serializes reloads of the TLS settings from the recorded data dir, so two
/// entry points reloading concurrently cannot apply an older snapshot after a
/// newer one (which could drop extra CAs or an invalid-CA error).
static TLS_RELOAD_LOCK: Mutex<()> = Mutex::new(());

fn lock_tls_reload() -> std::sync::MutexGuard<'static, ()> {
    TLS_RELOAD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Records the data directory whose text config holds `TLS_CERT_PRIORITY` and
/// `TLS_EXTRA_CA_CERTS`, and applies them.
///
/// Called by data-dir bootstrap and by every entry point that knows the data
/// dir (CLI commands, JSON-RPC requests, downloads), so the settings from
/// `make.conf.lua` apply even when bootstrap did not run first.
pub fn set_config_data_dir(data_dir: &Path) {
    let _reload = lock_tls_reload();
    if let Ok(mut slot) = CONFIG_DATA_DIR.write() {
        *slot = Some(data_dir.to_path_buf());
    }
    reload_tls_config(data_dir);
}

/// Returns the data directory recorded by [`set_config_data_dir`], if any.
///
/// Shared by the TLS settings and the `make.conf.lua` proxy settings so both
/// follow the same entry points.
pub(crate) fn recorded_config_data_dir() -> Option<PathBuf> {
    CONFIG_DATA_DIR.read().ok().and_then(|slot| slot.clone())
}

/// Re-reads the recorded data dir. The caller holds [`TLS_RELOAD_LOCK`].
fn reload_recorded_tls_config_locked() {
    let recorded = CONFIG_DATA_DIR.read().ok().and_then(|slot| slot.clone());
    if let Some(data_dir) = recorded {
        reload_tls_config(&data_dir);
    }
}

fn reload_tls_config(data_dir: &Path) {
    // Unit tests that set the process-wide TLS state directly hold the TLS
    // test lock; entry points running on other test threads must not reload
    // the recorded data dir's settings underneath them.
    #[cfg(test)]
    let _isolation = tls_test_isolation::enter_reload();
    if let Ok(cfg) = crate::config::load_runtime_effective_config(data_dir) {
        // An invalid extra CA configuration is remembered; HTTPS clients fail
        // closed with that error, and startup reports it as a diagnostic.
        let _ = apply_effective_tls_config_locked(&cfg, data_dir);
    }
}

#[cfg(test)]
thread_local! {
    static REFRESH_IN_TESTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Forgets the recorded config data dir (tests).
#[cfg(test)]
pub(crate) fn reset_config_data_dir_for_tests() {
    if let Ok(mut slot) = CONFIG_DATA_DIR.write() {
        *slot = None;
    }
}

#[cfg(test)]
pub(crate) mod tls_test_isolation {
    //! Serializes unit tests that set the process-wide TLS state with the
    //! reloads that entry points (`set_config_data_dir`, bootstrap) perform.
    use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
    use std::thread::ThreadId;

    static OWNER: Mutex<Option<(ThreadId, usize)>> = Mutex::new(None);
    static RELEASED: Condvar = Condvar::new();

    fn lock() -> MutexGuard<'static, Option<(ThreadId, usize)>> {
        OWNER.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Held by a test while it controls the process-wide TLS state.
    pub(crate) struct TestGuard(());

    pub(crate) fn lock_for_test() -> TestGuard {
        let me = std::thread::current().id();
        let mut owner = lock();
        loop {
            match *owner {
                None => {
                    *owner = Some((me, 1));
                    break;
                }
                Some((id, depth)) if id == me => {
                    *owner = Some((id, depth + 1));
                    break;
                }
                Some(_) => owner = RELEASED.wait(owner).unwrap_or_else(PoisonError::into_inner),
            }
        }
        TestGuard(())
    }

    impl Drop for TestGuard {
        fn drop(&mut self) {
            let mut owner = lock();
            if let Some((id, depth)) = *owner {
                if depth <= 1 {
                    *owner = None;
                    RELEASED.notify_all();
                } else {
                    *owner = Some((id, depth - 1));
                }
            }
        }
    }

    /// Held while an entry point reloads the TLS configuration.
    pub(crate) struct ReloadGuard(Option<MutexGuard<'static, Option<(ThreadId, usize)>>>);

    pub(crate) fn enter_reload() -> ReloadGuard {
        let me = std::thread::current().id();
        let mut owner = lock();
        loop {
            match *owner {
                // A test on this thread is reloading on purpose.
                Some((id, _)) if id == me => return ReloadGuard(None),
                None => return ReloadGuard(Some(owner)),
                Some(_) => owner = RELEASED.wait(owner).unwrap_or_else(PoisonError::into_inner),
            }
        }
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
#[cfg(all(target_os = "android", feature = "rustls-platform-verifier"))]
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

#[cfg(not(all(target_os = "android", feature = "rustls-platform-verifier")))]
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
    // Tolerate a UTF-8 byte order mark and CRLF line endings (Windows editors).
    let bytes = bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .map(<[u8]>::to_vec)
        .unwrap_or(bytes);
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
///
/// Serialized with reloads from the recorded data dir.
pub fn apply_effective_tls_config(
    cfg: &crate::config::EffectiveConfig,
    data_dir: &Path,
) -> Result<(), String> {
    let _reload = lock_tls_reload();
    apply_effective_tls_config_locked(cfg, data_dir)
}

fn apply_effective_tls_config_locked(
    cfg: &crate::config::EffectiveConfig,
    data_dir: &Path,
) -> Result<(), String> {
    set_priority(cfg.tls_cert_priority);
    set_extra_ca_certs(&cfg.tls_extra_ca_certs_raw, Some(data_dir))
}

/// The current TLS_EXTRA_CA_CERTS configuration error, if any.
pub fn extra_ca_error() -> Option<String> {
    let _reload = lock_tls_reload();
    #[cfg(test)]
    let refresh = REFRESH_IN_TESTS.with(|enabled| enabled.get());
    #[cfg(not(test))]
    let refresh = true;
    if refresh {
        reload_recorded_tls_config_locked();
    }
    extra_ca_certs().err()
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
/// When the platform verifier is the active source and extra CAs are
/// configured, it is not replaced: a composite verifier keeps the platform
/// verifier (including user-installed CAs and Android's own checks) and also
/// accepts chains that validate against the extra CAs. This function is only
/// used for root-store sources, or for the platform source in builds without
/// the platform verifier feature.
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

/// How an HTTPS client should verify server certificates.
enum ClientTrust {
    /// Use the resolved source as before (no extra CAs configured).
    Source(TrustSource),
    /// Verify with rustls against these roots (active source plus extra CAs).
    Roots(Vec<Vec<u8>>),
    /// Android platform verifier plus extra CAs: a chain is accepted when it
    /// chains to one of the extra CAs (webpki) or when the platform verifier,
    /// which also trusts user-installed CAs and applies Android's own checks,
    /// accepts it. The extra-CA check never accepts a chain that does not end
    /// in a configured extra CA, so a platform rejection (for example a
    /// revoked certificate) is never retried against another system source.
    PlatformPlusExtra(Vec<Vec<u8>>),
    /// Invalid TLS_EXTRA_CA_CERTS: reject every certificate with this message.
    Reject(String),
}

fn client_trust() -> ClientTrust {
    // Refresh and read priority and extra CAs as one snapshot, so a reload on
    // another thread cannot land between the refresh and the reads.
    let _reload = lock_tls_reload();
    #[cfg(test)]
    let refresh = REFRESH_IN_TESTS.with(|enabled| enabled.get());
    #[cfg(not(test))]
    let refresh = true;
    if refresh {
        reload_recorded_tls_config_locked();
    }
    let source = resolve_trust_source();
    match extra_ca_certs() {
        Err(err) => ClientTrust::Reject(err),
        Ok(extra) if extra.is_empty() => ClientTrust::Source(source),
        Ok(extra) => {
            if source == TrustSource::PlatformVerifier {
                ClientTrust::PlatformPlusExtra(extra)
            } else {
                let mut roots = active_source_roots(source);
                roots.extend(extra);
                ClientTrust::Roots(roots)
            }
        }
    }
}

fn root_store(roots: &[Vec<u8>]) -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    for der in roots {
        let _ = store.add(rustls::pki_types::CertificateDer::from(der.clone()));
    }
    store
}

#[cfg(feature = "rustls-platform-verifier")]
/// Accepts a chain that validates against the extra CAs only, otherwise
/// defers to the platform verifier and returns its result unchanged.
#[derive(Debug)]
struct ExtraCaOrPlatformVerifier {
    extra: Arc<rustls::client::WebPkiServerVerifier>,
    platform: Arc<dyn rustls::client::danger::ServerCertVerifier>,
}

#[cfg(feature = "rustls-platform-verifier")]
impl ExtraCaOrPlatformVerifier {
    fn new(
        extra: &[Vec<u8>],
        platform: Arc<dyn rustls::client::danger::ServerCertVerifier>,
        provider: &Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self, String> {
        let extra = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store(extra)),
            provider.clone(),
        )
        .build()
        .map_err(|err| format!("{TLS_EXTRA_CA_CERTS_VARIABLE}: {err}"))?;
        Ok(Self { extra, platform })
    }
}

#[cfg(feature = "rustls-platform-verifier")]
impl rustls::client::danger::ServerCertVerifier for ExtraCaOrPlatformVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self
            .extra
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .is_ok()
        {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        self.platform
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.platform.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.platform.supported_verify_schemes()
    }
}

/// Rejects every server certificate, reporting the configuration error.
#[derive(Debug)]
struct RejectAllVerifier {
    message: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for RejectAllVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General(self.message.clone()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds the custom verifier needed when ureq's root settings cannot express
/// the policy: the Android platform verifier combined with extra CAs. Also
/// used to reject every connection with the configuration error.
fn custom_ureq_verifier(
    trust: &ClientTrust,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>, String> {
    match trust {
        ClientTrust::Reject(message) => Ok(Some(Arc::new(RejectAllVerifier {
            message: message.clone(),
            provider: provider.clone(),
        }))),
        ClientTrust::PlatformPlusExtra(extra) => {
            #[cfg(feature = "rustls-platform-verifier")]
            {
                let platform = rustls_platform_verifier::Verifier::new(provider.clone())
                    .map_err(|err| format!("platform verifier unavailable: {err}"))?;
                let composite =
                    ExtraCaOrPlatformVerifier::new(extra, Arc::new(platform), provider)?;
                Ok(Some(Arc::new(composite)))
            }
            #[cfg(not(feature = "rustls-platform-verifier"))]
            {
                // Without the platform verifier feature the platform source is
                // never selected; keep the system directory plus extras.
                let _ = extra;
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

/// Applies the resolved trust source to a ureq TLS config builder.
pub fn apply_to_ureq(builder: ureq::tls::TlsConfigBuilder) -> ureq::tls::TlsConfigBuilder {
    match client_trust() {
        ClientTrust::Source(source) => apply_source_to_ureq(builder, source),
        ClientTrust::Roots(roots) => {
            let certs: Vec<ureq::tls::Certificate<'static>> = roots
                .iter()
                .map(|der| ureq::tls::Certificate::from_der(der).to_owned())
                .collect();
            builder.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
        }
        // Handled by the custom ureq connector in `http_agent`; if an agent
        // bypassed it, keep the platform verifier rather than dropping trust.
        ClientTrust::PlatformPlusExtra(_) => {
            apply_source_to_ureq(builder, TrustSource::PlatformVerifier)
        }
        // Handled by the custom ureq connector, which reports the error. Fail
        // closed here as well.
        ClientTrust::Reject(_) => {
            builder.root_certs(ureq::tls::RootCerts::Specific(Arc::new(Vec::new())))
        }
    }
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
    let config = match client_trust() {
        ClientTrust::Reject(message) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RejectAllVerifier {
                message,
                provider: provider.clone(),
            }))
            .with_no_client_auth(),
        ClientTrust::Roots(roots) => builder
            .with_root_certificates(root_store(&roots))
            .with_no_client_auth(),
        ClientTrust::PlatformPlusExtra(extra) => {
            #[cfg(feature = "rustls-platform-verifier")]
            {
                let platform = rustls_platform_verifier::Verifier::new(provider.clone())
                    .map_err(|err| format!("platform verifier unavailable: {err}"))?;
                let composite =
                    ExtraCaOrPlatformVerifier::new(&extra, Arc::new(platform), &provider)?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(composite))
                    .with_no_client_auth()
            }
            #[cfg(not(feature = "rustls-platform-verifier"))]
            {
                let mut roots = active_source_roots(TrustSource::PlatformVerifier);
                roots.extend(extra);
                builder
                    .with_root_certificates(root_store(&roots))
                    .with_no_client_auth()
            }
        }
        ClientTrust::Source(TrustSource::PlatformVerifier) => {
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
        ClientTrust::Source(TrustSource::SystemStore) => {
            let roots = root_store(&system_store_roots().unwrap_or_default());
            if roots.is_empty() {
                builtin_roots_config(builder)
            } else {
                builder.with_root_certificates(roots).with_no_client_auth()
            }
        }
        ClientTrust::Source(TrustSource::Builtin) => builtin_roots_config(builder),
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

/// Runs a unit test that sets process-wide TLS state (trust priority, extra
/// CA certificates, `SSL_CERT_FILE`, the recorded data dir) in its own child
/// process, so no other test in the same process can observe or overwrite it.
///
/// Returns true in the child, where the test body runs. In the parent it runs
/// the same test in a child copy of the test binary and returns false.
#[cfg(test)]
fn tls_state_test_in_child(test_path: &str) -> bool {
    const CHILD_ENV: &str = "GETTER_TLS_STATE_TEST_CHILD";
    if std::env::var(CHILD_ENV).as_deref() == Ok(test_path) {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([test_path, "--exact"])
        .env(CHILD_ENV, test_path)
        .output()
        .expect("spawn child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("running 1 test"),
        "child process did not run {test_path}:\n{stdout}"
    );
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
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
        if !tls_state_test_in_child("tls_policy::private_ca_tests::system_first_trusts_private_ca_from_ssl_cert_file_and_builtin_first_does_not") {
            return;
        }
        let _guard = tls_test_isolation::lock_for_test();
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

    pub(super) static LOCK: Mutex<()> = Mutex::new(());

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
        if !tls_state_test_in_child("tls_policy::extra_ca_tests::two_extra_cas_are_trusted_under_both_priorities_and_others_rejected") {
            return;
        }
        let _guard = tls_test_isolation::lock_for_test();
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
        if !tls_state_test_in_child(
            "tls_policy::extra_ca_tests::invalid_or_missing_extra_ca_files_are_reported",
        ) {
            return;
        }
        let _guard = tls_test_isolation::lock_for_test();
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
            rustls_client_config().is_ok(),
            "git TLS config builds a client that rejects connections with the error"
        );
        assert!(extra_ca_error().is_some(), "error stays reported");
        reset_extra_ca_certs_for_tests();
    }

    #[test]
    // Reading make.conf.lua needs the lua feature.
    #[cfg(feature = "lua")]
    fn extra_ca_paths_come_from_config_array_and_relative_to_data_dir() {
        if !tls_state_test_in_child("tls_policy::extra_ca_tests::extra_ca_paths_come_from_config_array_and_relative_to_data_dir") {
            return;
        }
        let _guard = tls_test_isolation::lock_for_test();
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

/// ureq connector installing getter's custom certificate verifier when the
/// policy needs one (Android platform verifier plus extra CAs, or an invalid
/// extra CA configuration). Otherwise it behaves like ureq's own rustls
/// connector, driven by the `TlsConfig` set through [`apply_to_ureq`].
#[derive(Debug, Default)]
pub(crate) struct PolicyTlsConnector {
    default: ureq::unversioned::transport::RustlsConnector,
}

struct PolicyTlsTransport {
    buffers: ureq::unversioned::transport::LazyBuffers,
    stream: rustls::StreamOwned<
        rustls::ClientConnection,
        ureq::unversioned::transport::TransportAdapter,
    >,
}

impl std::fmt::Debug for PolicyTlsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyTlsTransport").finish()
    }
}

impl ureq::unversioned::transport::Transport for PolicyTlsTransport {
    fn buffers(&mut self) -> &mut dyn ureq::unversioned::transport::Buffers {
        &mut self.buffers
    }

    fn transmit_output(
        &mut self,
        amount: usize,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<(), ureq::Error> {
        use std::io::Write;
        use ureq::unversioned::transport::Buffers;
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(
        &mut self,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<bool, ureq::Error> {
        use std::io::Read;
        use ureq::unversioned::transport::Buffers;
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

impl<In: ureq::unversioned::transport::Transport> ureq::unversioned::transport::Connector<In>
    for PolicyTlsConnector
{
    type Out = Box<dyn ureq::unversioned::transport::Transport>;

    fn connect(
        &self,
        details: &ureq::unversioned::transport::ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        use ureq::unversioned::transport::{Transport, TransportAdapter};
        let Some(transport) = chained else {
            return Ok(None);
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let custom = if details.needs_tls() && !transport.is_tls() {
            custom_ureq_verifier(&client_trust(), &provider).unwrap_or(None)
        } else {
            None
        };
        let Some(verifier) = custom else {
            let out = self.default.connect(details, Some(transport))?;
            return Ok(out.map(|either| match either {
                ureq::unversioned::transport::Either::A(inner) => inner.boxed(),
                ureq::unversioned::transport::Either::B(tls) => tls.boxed(),
            }));
        };

        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ureq::Error::Tls("failed to configure TLS protocol versions"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let host = details
            .uri
            .authority()
            .map(|authority| {
                let host = authority.host();
                host.strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(host)
                    .to_owned()
            })
            .ok_or(ureq::Error::Tls("missing host for TLS"))?;
        let name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|_| ureq::Error::Tls("Rustls invalid dns name error"))?;
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name)?;
        let mut sock = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        sock.set_timeout(details.timeout);
        conn.complete_io(&mut sock)?;
        let buffers = ureq::unversioned::transport::LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Box::new(PolicyTlsTransport {
            buffers,
            stream: rustls::StreamOwned { conn, sock },
        })))
    }
}

/// Builds a ureq agent whose TLS connections go through
/// [`PolicyTlsConnector`], keeping ureq's default TCP and CONNECT proxy
/// connectors.
pub(crate) fn ureq_agent_with_policy_connector(config: ureq::config::Config) -> ureq::Agent {
    use ureq::unversioned::transport::{ConnectProxyConnector, Connector, TcpConnector};
    let connector =
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(PolicyTlsConnector::default());
    ureq::Agent::with_parts(
        config,
        connector,
        ureq::unversioned::resolver::DefaultResolver::default(),
    )
}

#[cfg(test)]
mod review_followup_tests {
    use super::*;
    use std::process::{Command, Stdio};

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

    fn make_ca(dir: &Path, name: &str) -> bool {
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
                &format!("/CN=getter review {name}"),
                "-addext",
                "subjectAltName=DNS:localhost",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.pem"),
            ],
        )
    }

    #[test]
    fn pem_with_bom_and_crlf_loads_and_broken_second_cert_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        if !(make_ca(dir, "caA") && make_ca(dir, "caB")) {
            return;
        }
        let a = std::fs::read_to_string(dir.join("caA.pem")).unwrap();
        let b = std::fs::read_to_string(dir.join("caB.pem")).unwrap();
        let bundle = format!("{a}{b}");
        let mut crlf_bom = b"\xef\xbb\xbf".to_vec();
        crlf_bom.extend(bundle.replace('\n', "\r\n").bytes());
        std::fs::write(dir.join("crlf.pem"), crlf_bom).unwrap();
        assert_eq!(load_ca_file(&dir.join("crlf.pem")).unwrap().len(), 2);

        // Second block is base64 but not a certificate.
        let broken = format!("{a}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        std::fs::write(dir.join("broken2.pem"), broken).unwrap();
        let err = load_ca_file(&dir.join("broken2.pem")).unwrap_err();
        assert!(err.contains("TLS_EXTRA_CA_CERTS"), "{err}");

        // Second block is truncated (no END line).
        let truncated = format!("{a}-----BEGIN CERTIFICATE-----\nAAAA\n");
        std::fs::write(dir.join("trunc2.pem"), truncated).unwrap();
        assert!(load_ca_file(&dir.join("trunc2.pem")).is_err());
    }

    #[cfg(feature = "rustls-platform-verifier")]
    #[test]
    fn composite_keeps_platform_trust_and_adds_extra_cas() {
        use rustls::client::danger::ServerCertVerifier;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        if !(make_ca(dir, "caA") && make_ca(dir, "caB") && make_ca(dir, "caC")) {
            return;
        }
        let der = |name: &str| {
            load_ca_file(&dir.join(format!("{name}.pem")))
                .unwrap()
                .remove(0)
        };
        // Server certificates signed by each CA.
        for name in ["caA", "caB", "caC"] {
            std::fs::write(
                dir.join("srv.ext"),
                "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n",
            )
            .unwrap();
            assert!(openssl(
                dir,
                &[
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-subj",
                    "/CN=localhost",
                    "-keyout",
                    &format!("{name}-srv.key"),
                    "-out",
                    &format!("{name}-srv.csr"),
                ],
            ));
            assert!(openssl(
                dir,
                &[
                    "x509",
                    "-req",
                    "-in",
                    &format!("{name}-srv.csr"),
                    "-CA",
                    &format!("{name}.pem"),
                    "-CAkey",
                    &format!("{name}.key"),
                    "-CAcreateserial",
                    "-days",
                    "2",
                    "-extfile",
                    "srv.ext",
                    "-out",
                    &format!("{name}-srv.pem"),
                ],
            ));
        }
        let leaf = |name: &str| {
            load_ca_file(&dir.join(format!("{name}-srv.pem")))
                .unwrap()
                .remove(0)
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        // Stand-in for the platform verifier: trusts caB only (like a
        // user-installed CA the platform knows about).
        let platform = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store(&[der("caB")])),
            provider.clone(),
        )
        .build()
        .unwrap();
        let composite = ExtraCaOrPlatformVerifier::new(&[der("caA")], platform, &provider).unwrap();
        let check = |name: &str| {
            let cert = rustls::pki_types::CertificateDer::from(leaf(name));
            composite.verify_server_cert(
                &cert,
                &[],
                &rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
        };
        assert!(check("caA").is_ok(), "extra CA is trusted");
        assert!(check("caB").is_ok(), "platform trust is kept");
        assert!(check("caC").is_err(), "unknown CA is rejected");
    }
}

#[cfg(all(test, feature = "lua"))]
mod config_entry_tests {
    use super::*;

    #[test]
    fn recorded_data_dir_config_applies_without_bootstrap_and_follows_runtime_changes() {
        if !super::tls_state_test_in_child("tls_policy::config_entry_tests::recorded_data_dir_config_applies_without_bootstrap_and_follows_runtime_changes") {
            return;
        }
        let _guard = super::tls_test_isolation::lock_for_test();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::create_dir_all(dir.join("etc/portage")).unwrap();
        let conf = dir.join("etc/portage/make.conf.lua");
        std::fs::write(
            &conf,
            "TLS_CERT_PRIORITY = \"builtin\"\nTLS_EXTRA_CA_CERTS = \"missing.pem\"\n",
        )
        .unwrap();
        // Entry point that does not bootstrap (CLI command, RPC request).
        set_config_data_dir(dir);
        assert_eq!(priority(), TlsCertPriority::BuiltinFirst);
        assert!(extra_ca_certs().unwrap_err().contains("missing.pem"));

        // Startup reports the problem instead of failing.
        let status = crate::startup::bootstrap_data_dir(dir).expect("startup stays usable");
        assert!(status
            .diagnostics
            .iter()
            .any(|d| d.code == "config.tls_extra_ca_certs_invalid"
                && d.message.contains("missing.pem")));

        // Runtime change (for example config.set RPC): next client reloads.
        REFRESH_IN_TESTS.with(|enabled| enabled.set(true));
        std::fs::write(&conf, "TLS_CERT_PRIORITY = \"system\"\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(
            priority(),
            TlsCertPriority::BuiltinFirst,
            "not yet refreshed"
        );
        let _ = rustls_client_config();
        REFRESH_IN_TESTS.with(|enabled| enabled.set(false));
        assert_eq!(priority(), TlsCertPriority::SystemFirst);
        assert!(extra_ca_certs().unwrap().is_empty());
        reset_config_data_dir_for_tests();
        reset_extra_ca_certs_for_tests();
    }
}

#[cfg(test)]
mod tls_test_isolation_tests {
    use super::*;

    /// Entry points on other test threads (downloads, RPC requests, bootstrap)
    /// record their data dir and reload its TLS settings. While a test holds
    /// the TLS test lock, that reload must wait instead of replacing the
    /// state the test set up.
    #[test]
    fn entry_points_on_other_threads_do_not_overwrite_locked_tls_test_state() {
        if !tls_state_test_in_child("tls_policy::tls_test_isolation_tests::entry_points_on_other_threads_do_not_overwrite_locked_tls_test_state") {
            return;
        }
        let guard = tls_test_isolation::lock_for_test();
        let tmp = tempfile::tempdir().unwrap();
        let _ = set_extra_ca_certs("missing.pem", Some(tmp.path()));
        assert!(extra_ca_certs().is_err());

        let other = tempfile::tempdir().unwrap();
        let path = other.path().to_path_buf();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            set_config_data_dir(&path);
            let _ = crate::startup::bootstrap_data_dir(&path);
            done_tx.send(()).unwrap();
        });
        let finished_early = done_rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_ok();
        let still_reported = extra_ca_certs().is_err();

        reset_extra_ca_certs_for_tests();
        drop(guard);
        handle.join().unwrap();
        reset_config_data_dir_for_tests();
        reset_extra_ca_certs_for_tests();
        assert!(
            !finished_early,
            "entry point reloaded while the test held the lock"
        );
        assert!(
            still_reported,
            "extra CA error was cleared by another thread"
        );
    }
}
