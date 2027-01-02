//! On-demand native extension registry, signed manifest verification,
//! F-Droid-compliant opt-in download consent, atomic read-only installation,
//! concurrent download deduplication, and rollback protection.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use fs2::FileExt;
use getter_plugin_api::ABI_MAJOR;
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::http_agent::{getter_http_agent_for_data_dir, retry_idempotent_get};
/// Maximum allowed native extension binary size (128 MiB).
pub const MAX_EXT_FILE_BYTES: usize = 128 * 1024 * 1024;

/// Returns the target triple string used to locate external native extensions.
pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "musl"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_env = "gnu"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_env = "musl"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_arch = "riscv64", target_os = "linux", target_env = "gnu"))]
    {
        "riscv64gc-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    {
        "aarch64-linux-android"
    }
    #[cfg(all(target_arch = "arm", target_os = "android"))]
    {
        "armv7-linux-androideabi"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "android"))]
    {
        "x86_64-linux-android"
    }
    #[cfg(all(target_arch = "x86", target_os = "android"))]
    {
        "i686-linux-android"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows", target_env = "msvc"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows", target_env = "gnu"))]
    {
        "x86_64-pc-windows-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "windows"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "freebsd"))]
    {
        "x86_64-unknown-freebsd"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "freebsd"))]
    {
        "aarch64-unknown-freebsd"
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "x86_64", target_os = "linux", target_env = "musl"),
        all(target_arch = "aarch64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "aarch64", target_os = "linux", target_env = "musl"),
        all(target_arch = "riscv64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "aarch64", target_os = "android"),
        all(target_arch = "arm", target_os = "android"),
        all(target_arch = "x86_64", target_os = "android"),
        all(target_arch = "x86", target_os = "android"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows", target_env = "msvc"),
        all(target_arch = "x86_64", target_os = "windows", target_env = "gnu"),
        all(target_arch = "aarch64", target_os = "windows"),
        all(target_arch = "x86_64", target_os = "freebsd"),
        all(target_arch = "aarch64", target_os = "freebsd"),
    )))]
    {
        "unknown"
    }
}

/// Platform-specific shared library filename for an external extension.
pub fn platform_lib_filename(name: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("{name}.dll")
    } else if cfg!(target_os = "macos") {
        format!("lib{name}.dylib")
    } else {
        format!("lib{name}.so")
    }
}

/// Validates an extension name: ASCII lowercase alphanumeric plus `_` and `-`,
/// 1..=64 chars, starting with ASCII alphanumeric (prevents path traversal).
pub fn validate_ext_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "invalid extension name '{name}': length must be 1..=64"
        ));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!(
            "invalid extension name '{name}': must start with [a-z0-9]"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(format!(
            "invalid extension name '{name}': only [a-z0-9_-] allowed"
        ));
    }
    Ok(())
}
use crate::permissions;

/// Build-time trust root (minisign public key, e.g. `RW...`).
/// Intentionally `None` unless configured at build time; no production key is
/// committed to source control.
pub const BUILD_TIME_TRUST_ROOT_PUBKEY: Option<&str> = option_env!("GETTER_EXT_TRUST_ROOT_PUBKEY");

/// Build-time default signed manifest URL.
pub const BUILD_TIME_MANIFEST_URL: Option<&str> = option_env!("GETTER_EXT_MANIFEST_URL");

/// Build-time optional signature URL override (defaults to `<manifest_url>.minisig`).
pub const BUILD_TIME_MANIFEST_SIG_URL: Option<&str> = option_env!("GETTER_EXT_MANIFEST_SIG_URL");

/// Whether getter was compiled with `--features bundle-extensions` (OFF by default).
pub const BUNDLE_EXTENSIONS_ENABLED: bool = cfg!(feature = "bundle-extensions");

/// Compile-time bundled extension directory emitted by `build.rs` when
/// `--features bundle-extensions` is enabled.
pub const COMPILED_BUNDLED_EXT_DIR: Option<&str> = option_env!("GETTER_COMPILED_BUNDLED_EXT_DIR");

/// Maximum manifest or signature payload size (4 MiB).
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Structured error prefix emitted when on-demand extension download requires
/// explicit user opt-in consent.
pub const EXT_CONSENT_REQUIRED_PREFIX: &str = "GETTER_EXT_CONSENT_REQUIRED:";

/// Stable error code inside `ExtConsentRequired`.
pub const EXT_CONSENT_REQUIRED_CODE: &str = "ext_download_consent_required";

/// Disclosure shown to the user before enabling on-demand native extension
/// downloads, matching F-Droid's Inclusion Policy requirements.
pub const FDROID_POLICY_NOTICE: &str = "Downloading this native extension fetches prebuilt executable code from outside F-Droid and bypasses F-Droid's reproducible build and security checks. Only enable this if you trust the extension publisher.";

const STATE_FILE_NAME: &str = ".state.json";
const LOCKS_DIR_NAME: &str = ".locks";
const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Configuration for on-demand native extension downloads.
///
/// By default this reads build-time environment variables
/// (`GETTER_EXT_TRUST_ROOT_PUBKEY`, `GETTER_EXT_MANIFEST_URL`,
/// `GETTER_EXT_MANIFEST_SIG_URL`). Never exposed to Lua.
#[derive(Debug, Clone)]
pub struct ExtRegistryConfig {
    pub manifest_url: Option<String>,
    pub manifest_sig_url: Option<String>,
    pub trust_root_pubkey: Option<String>,
    /// Allow `http://` only for loopback hosts (`127.0.0.1`, `[::1]`, `localhost`).
    /// Always `false` by default; intended for local integration tests.
    pub allow_insecure_loopback_http: bool,
    pub http_timeout: Duration,
}

impl Default for ExtRegistryConfig {
    fn default() -> Self {
        Self {
            manifest_url: BUILD_TIME_MANIFEST_URL
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            manifest_sig_url: BUILD_TIME_MANIFEST_SIG_URL
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            trust_root_pubkey: BUILD_TIME_TRUST_ROOT_PUBKEY
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            allow_insecure_loopback_http: false,
            http_timeout: Duration::from_secs(60),
        }
    }
}

impl ExtRegistryConfig {
    pub fn is_configured(&self) -> bool {
        self.manifest_url.is_some() && self.trust_root_pubkey.is_some()
    }

    pub fn resolved_sig_url(&self) -> Option<String> {
        if let Some(sig) = &self.manifest_sig_url {
            return Some(sig.clone());
        }
        self.manifest_url
            .as_ref()
            .map(|url| format!("{url}.minisig"))
    }
}

/// Structured consent-required error that UI / RPC clients can parse and act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtConsentRequired {
    pub code: String,
    pub extension: String,
    pub target_triple: String,
    pub permission_id: String,
    pub policy_notice: String,
}

impl ExtConsentRequired {
    pub fn new(extension: &str, target_triple: &str) -> Self {
        Self {
            code: EXT_CONSENT_REQUIRED_CODE.to_owned(),
            extension: extension.to_owned(),
            target_triple: target_triple.to_owned(),
            permission_id: ext_download_consent_id(extension),
            policy_notice: FDROID_POLICY_NOTICE.to_owned(),
        }
    }
}

/// Consent status for one native extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtConsentStatus {
    pub extension: String,
    pub permission_id: String,
    pub granted: bool,
    pub policy_notice: String,
}

/// Signed extension registry manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtManifest {
    pub schema_version: u32,
    pub manifest_version: u64,
    #[serde(default)]
    pub published_at: Option<String>,
    pub extensions: BTreeMap<String, ExtManifestEntry>,
}

/// One extension's metadata in a signed manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtManifestEntry {
    pub version: String,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub targets: BTreeMap<String, ExtTargetArtifact>,
}

/// Platform-specific binary artifact inside a signed manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtTargetArtifact {
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

/// Persistent metadata for a verified, installed extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledExtRecord {
    pub name: String,
    pub version: String,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub target_triple: String,
    pub sha256: String,
    pub size: u64,
    pub manifest_version: u64,
}

/// Persistent rollback-protection & installation state stored at
/// `<data_dir>/lib/ext/.state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtRegistryState {
    pub highest_manifest_version: u64,
    #[serde(default)]
    pub installed: BTreeMap<String, InstalledExtRecord>,
}

/// Result of ensuring an extension binary is installed and verified locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsuredExtension {
    pub path: PathBuf,
    pub sha256: String,
    pub version: String,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub from_cache: bool,
}

/// Errors produced by on-demand extension consent, manifest verification, or download.
#[derive(Debug, thiserror::Error)]
pub enum ExtDownloadError {
    #[error("invalid extension name '{0}'")]
    InvalidName(String),

    #[error("{}", format_consent_required_error(.0))]
    ConsentRequired(ExtConsentRequired),

    #[error("on-demand extension download is not configured: {0}")]
    NotConfigured(String),

    #[error("invalid extension registry URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("failed to fetch {url}: {reason}")]
    Http { url: String, reason: String },

    #[error("extension manifest signature verification failed: {0}")]
    SignatureVerification(String),

    #[error("invalid extension manifest: {0}")]
    InvalidManifest(String),

    #[error("rollback detected: {0}")]
    RollbackDetected(String),

    #[error("extension '{name}' not found in manifest for target '{target}'")]
    NotFoundInManifest { name: String, target: String },

    #[error("extension '{name}' ABI {actual_major}.{actual_minor} incompatible with required {required}")]
    IncompatibleAbi {
        name: String,
        actual_major: u16,
        actual_minor: u16,
        required: String,
    },

    #[error("extension '{name}' size mismatch: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        name: String,
        expected: u64,
        actual: u64,
    },

    #[error("extension '{name}' sha256 mismatch: expected {expected}, got {actual}")]
    HashMismatch {
        name: String,
        expected: String,
        actual: String,
    },

    #[error("permission store error: {0}")]
    Permission(#[from] permissions::PermissionError),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Permission ID representing explicit user opt-in consent to download and load
/// an official signed native extension.
pub fn ext_download_consent_id(name: &str) -> String {
    format!("ext:download:{name}")
}

/// Formats a structured consent-required error string parseable by UI / RPC callers.
pub fn format_consent_required_error(req: &ExtConsentRequired) -> String {
    let payload = serde_json::to_string(req).unwrap_or_else(|_| {
        json!({
            "code": req.code,
            "extension": req.extension,
            "permission_id": req.permission_id,
        })
        .to_string()
    });
    format!("{EXT_CONSENT_REQUIRED_PREFIX}{payload}")
}

/// Parses a structured consent-required error out of an error message string.
pub fn parse_consent_required_error(message: &str) -> Option<ExtConsentRequired> {
    let idx = message.find(EXT_CONSENT_REQUIRED_PREFIX)?;
    let rest = &message[idx + EXT_CONSENT_REQUIRED_PREFIX.len()..];
    let mut de = serde_json::Deserializer::from_str(rest);
    ExtConsentRequired::deserialize(&mut de).ok()
}

/// Returns whether the user has explicitly granted on-demand download consent
/// for `name`.
pub fn has_download_consent(data_dir: &Path, name: &str) -> Result<bool, ExtDownloadError> {
    validate_ext_name(name).map_err(|_| ExtDownloadError::InvalidName(name.to_owned()))?;
    match permissions::require_ids(data_dir, &[ext_download_consent_id(name)]) {
        Ok(()) => Ok(true),
        Err(permissions::PermissionError::Required(_)) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Grants explicit opt-in consent for downloading native extension `name`.
/// Must only be invoked by the host/UI/RPC layer, never by Lua.
pub fn grant_download_consent(
    data_dir: &Path,
    name: &str,
) -> Result<ExtConsentStatus, ExtDownloadError> {
    validate_ext_name(name).map_err(|_| ExtDownloadError::InvalidName(name.to_owned()))?;
    let permission_id = ext_download_consent_id(name);
    let status = permissions::grant(data_dir, &permission_id)?;
    Ok(ExtConsentStatus {
        extension: name.to_owned(),
        permission_id,
        granted: status.granted,
        policy_notice: FDROID_POLICY_NOTICE.to_owned(),
    })
}

/// Revokes on-demand download consent for native extension `name`.
pub fn revoke_download_consent(
    data_dir: &Path,
    name: &str,
) -> Result<ExtConsentStatus, ExtDownloadError> {
    validate_ext_name(name).map_err(|_| ExtDownloadError::InvalidName(name.to_owned()))?;
    let permission_id = ext_download_consent_id(name);
    let status = permissions::revoke(data_dir, &permission_id)?;
    Ok(ExtConsentStatus {
        extension: name.to_owned(),
        permission_id,
        granted: status.granted,
        policy_notice: FDROID_POLICY_NOTICE.to_owned(),
    })
}

/// Lists all extensions that currently have download consent granted.
pub fn list_download_consents(data_dir: &Path) -> Result<Vec<ExtConsentStatus>, ExtDownloadError> {
    let listed = permissions::list(data_dir, None, false)?;
    let prefix = "ext:download:";
    let mut out = Vec::new();
    for status in listed.permissions {
        if status.granted {
            if let Some(ext_name) = status.id.strip_prefix(prefix) {
                if validate_ext_name(ext_name).is_ok() {
                    out.push(ExtConsentStatus {
                        extension: ext_name.to_owned(),
                        permission_id: status.id,
                        granted: true,
                        policy_notice: FDROID_POLICY_NOTICE.to_owned(),
                    });
                }
            }
        }
    }
    Ok(out)
}

/// Verifies a minisign signature over `manifest_bytes` using `trust_root_pubkey`
/// and parses + validates the manifest schema.
pub fn verify_signed_manifest(
    manifest_bytes: &[u8],
    signature_text: &str,
    trust_root_pubkey: &str,
    allow_insecure_loopback_http: bool,
) -> Result<ExtManifest, ExtDownloadError> {
    let pk = PublicKey::from_base64(trust_root_pubkey.trim()).map_err(|err| {
        ExtDownloadError::SignatureVerification(format!("invalid public key: {err}"))
    })?;
    let sig = Signature::decode(signature_text.trim()).map_err(|err| {
        ExtDownloadError::SignatureVerification(format!("invalid signature: {err}"))
    })?;
    pk.verify(manifest_bytes, &sig, false).map_err(|err| {
        ExtDownloadError::SignatureVerification(format!("signature mismatch: {err}"))
    })?;

    let manifest: ExtManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|err| ExtDownloadError::InvalidManifest(format!("JSON parse error: {err}")))?;
    validate_manifest(&manifest, allow_insecure_loopback_http)?;
    Ok(manifest)
}

fn validate_manifest(
    manifest: &ExtManifest,
    allow_insecure_loopback_http: bool,
) -> Result<(), ExtDownloadError> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(ExtDownloadError::InvalidManifest(format!(
            "unsupported schema_version {} (expected {MANIFEST_SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }
    if manifest.manifest_version == 0 {
        return Err(ExtDownloadError::InvalidManifest(
            "manifest_version must be >= 1".to_owned(),
        ));
    }
    for (name, entry) in &manifest.extensions {
        validate_ext_name(name).map_err(ExtDownloadError::InvalidManifest)?;
        if entry.version.trim().is_empty() {
            return Err(ExtDownloadError::InvalidManifest(format!(
                "extension '{name}' has empty version"
            )));
        }
        for (triple, artifact) in &entry.targets {
            if triple.trim().is_empty() {
                return Err(ExtDownloadError::InvalidManifest(format!(
                    "extension '{name}' has empty target triple"
                )));
            }
            validate_url(&artifact.url, allow_insecure_loopback_http)?;
            if artifact.size == 0 || artifact.size > MAX_EXT_FILE_BYTES as u64 {
                return Err(ExtDownloadError::InvalidManifest(format!(
                    "extension '{name}' target '{triple}' has invalid size {}",
                    artifact.size
                )));
            }
            if !is_valid_sha256_hex(&artifact.sha256) {
                return Err(ExtDownloadError::InvalidManifest(format!(
                    "extension '{name}' target '{triple}' has invalid sha256 '{}'",
                    artifact.sha256
                )));
            }
        }
    }
    Ok(())
}

fn validate_url(url: &str, allow_insecure_loopback_http: bool) -> Result<(), ExtDownloadError> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        return Ok(());
    }
    if allow_insecure_loopback_http {
        if let Some(rest) = trimmed.strip_prefix("http://") {
            let host_port = rest.split('/').next().unwrap_or("");
            if host_port == "127.0.0.1"
                || host_port.starts_with("127.0.0.1:")
                || host_port == "[::1]"
                || host_port.starts_with("[::1]:")
                || host_port == "localhost"
                || host_port.starts_with("localhost:")
            {
                return Ok(());
            }
        }
    }
    Err(ExtDownloadError::InvalidUrl {
        url: trimmed.to_owned(),
        reason: "URL must use https://".to_owned(),
    })
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn state_key(name: &str, target_triple: &str) -> String {
    format!("{name}:{target_triple}")
}

fn ext_root_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("lib").join("ext")
}

fn state_file_path(data_dir: &Path) -> PathBuf {
    ext_root_dir(data_dir).join(STATE_FILE_NAME)
}

pub fn installed_extension_path(data_dir: &Path, name: &str, target_triple: &str) -> PathBuf {
    ext_root_dir(data_dir)
        .join(name)
        .join(target_triple)
        .join(platform_lib_filename(name))
}

/// Loads the persistent extension registry state (or default empty state if absent).
pub fn load_registry_state(data_dir: &Path) -> Result<ExtRegistryState, ExtDownloadError> {
    let path = state_file_path(data_dir);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|err| {
            ExtDownloadError::InvalidManifest(format!(
                "corrupted extension state {}: {err}",
                path.display()
            ))
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ExtRegistryState::default()),
        Err(source) => Err(ExtDownloadError::Io { path, source }),
    }
}

fn save_registry_state(data_dir: &Path, state: &ExtRegistryState) -> Result<(), ExtDownloadError> {
    let root = ext_root_dir(data_dir);
    fs::create_dir_all(&root).map_err(|source| ExtDownloadError::Io {
        path: root.clone(),
        source,
    })?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|err| ExtDownloadError::InvalidManifest(format!("serialize state: {err}")))?;
    let target = state_file_path(data_dir);
    atomic_write_file(&root, &target, &bytes, false)
}

/// Looks up a previously installed, verified registry record for `(name, target_triple)`.
pub fn lookup_installed_record(
    data_dir: &Path,
    name: &str,
    target_triple: &str,
) -> Result<Option<InstalledExtRecord>, ExtDownloadError> {
    let state = load_registry_state(data_dir)?;
    Ok(state
        .installed
        .get(&state_key(name, target_triple))
        .cloned())
}

/// Ensures the requested native extension is downloaded, signature-verified,
/// hash-verified, and atomically installed as read-only (Android 17 Safer Native DCL).
///
/// - Checks explicit user opt-in consent **before** any network activity.
/// - Deduplicates concurrent downloads in-process and cross-process.
/// - Serves verified local cache hits without hitting the network.
/// - Enforces rollback protection on both `manifest_version` and extension version.
pub fn ensure_extension_downloaded(
    data_dir: &Path,
    name: &str,
    target_triple: &str,
    min_abi: Option<(u16, u16)>,
    registry: &ExtRegistryConfig,
) -> Result<EnsuredExtension, ExtDownloadError> {
    validate_ext_name(name).map_err(|_| ExtDownloadError::InvalidName(name.to_owned()))?;

    // 1. Explicit opt-in consent MUST be granted before any network request.
    if !has_download_consent(data_dir, name)? {
        return Err(ExtDownloadError::ConsentRequired(ExtConsentRequired::new(
            name,
            target_triple,
        )));
    }

    // 2. Deduplicate concurrent downloads in-process and across processes.
    let mem_lock = in_process_lock(data_dir, name, target_triple);
    let _mem_guard = mem_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _file_lock = acquire_file_lock(data_dir, name, target_triple)?;

    // Re-check consent under lock in case it was revoked while waiting.
    if !has_download_consent(data_dir, name)? {
        return Err(ExtDownloadError::ConsentRequired(ExtConsentRequired::new(
            name,
            target_triple,
        )));
    }

    let mut state = load_registry_state(data_dir)?;
    let key = state_key(name, target_triple);
    let dest_path = installed_extension_path(data_dir, name, target_triple);

    // 3. Fast path: verified local cache hit (zero network calls).
    if let Some(record) = state.installed.get(&key) {
        if abi_satisfies(record.abi_major, record.abi_minor, min_abi) && dest_path.is_file() {
            if let Ok(existing_bytes) = read_bounded_file(&dest_path, MAX_EXT_FILE_BYTES) {
                if existing_bytes.len() as u64 == record.size
                    && sha256_hex(&existing_bytes) == record.sha256
                {
                    ensure_readonly(&dest_path)?;
                    return Ok(EnsuredExtension {
                        path: dest_path,
                        sha256: record.sha256.clone(),
                        version: record.version.clone(),
                        abi_major: record.abi_major,
                        abi_minor: record.abi_minor,
                        from_cache: true,
                    });
                }
            }
        }
    }

    // 4. Require trust root & manifest URL before touching the network.
    let trust_root = registry.trust_root_pubkey.as_deref().ok_or_else(|| {
        ExtDownloadError::NotConfigured(
            "no trust root public key configured (set GETTER_EXT_TRUST_ROOT_PUBKEY at build time)"
                .to_owned(),
        )
    })?;
    let manifest_url = registry.manifest_url.as_deref().ok_or_else(|| {
        ExtDownloadError::NotConfigured(
            "no extension manifest URL configured (set GETTER_EXT_MANIFEST_URL at build time)"
                .to_owned(),
        )
    })?;
    let sig_url = registry
        .resolved_sig_url()
        .expect("sig_url present when manifest_url is Some");

    validate_url(manifest_url, registry.allow_insecure_loopback_http)?;
    validate_url(&sig_url, registry.allow_insecure_loopback_http)?;

    // 5. Fetch manifest & signature using getter's HTTP agent (proxy + TLS policy).
    let agent =
        getter_http_agent_for_data_dir(data_dir, Some(registry.http_timeout)).map_err(|err| {
            ExtDownloadError::Http {
                url: manifest_url.to_owned(),
                reason: err.to_string(),
            }
        })?;

    let manifest_bytes = http_get_bytes(
        &agent,
        manifest_url,
        MAX_MANIFEST_BYTES,
        registry.http_timeout,
    )?;
    let sig_bytes = http_get_bytes(&agent, &sig_url, MAX_MANIFEST_BYTES, registry.http_timeout)?;
    let sig_text = std::str::from_utf8(&sig_bytes).map_err(|err| {
        ExtDownloadError::SignatureVerification(format!("signature is not valid UTF-8: {err}"))
    })?;

    let manifest = verify_signed_manifest(
        &manifest_bytes,
        sig_text,
        trust_root,
        registry.allow_insecure_loopback_http,
    )?;

    // 6. Rollback protection on manifest_version.
    if manifest.manifest_version < state.highest_manifest_version {
        return Err(ExtDownloadError::RollbackDetected(format!(
            "manifest_version {} is older than highest seen {}",
            manifest.manifest_version, state.highest_manifest_version
        )));
    }

    // 7. Locate target artifact & validate ABI + per-extension rollback protection.
    let entry =
        manifest
            .extensions
            .get(name)
            .ok_or_else(|| ExtDownloadError::NotFoundInManifest {
                name: name.to_owned(),
                target: target_triple.to_owned(),
            })?;
    let artifact =
        entry
            .targets
            .get(target_triple)
            .ok_or_else(|| ExtDownloadError::NotFoundInManifest {
                name: name.to_owned(),
                target: target_triple.to_owned(),
            })?;

    if !abi_satisfies(entry.abi_major, entry.abi_minor, min_abi) {
        let required = match min_abi {
            Some((maj, min)) => format!("{maj}.{min}+"),
            None => format!("{ABI_MAJOR}.x"),
        };
        return Err(ExtDownloadError::IncompatibleAbi {
            name: name.to_owned(),
            actual_major: entry.abi_major,
            actual_minor: entry.abi_minor,
            required,
        });
    }

    if let Some(prev) = state.installed.get(&key) {
        if manifest.manifest_version < prev.manifest_version {
            return Err(ExtDownloadError::RollbackDetected(format!(
                "extension '{name}' manifest_version {} < installed {}",
                manifest.manifest_version, prev.manifest_version
            )));
        }
        if compare_semver(&entry.version, &prev.version) == Some(Ordering::Less) {
            return Err(ExtDownloadError::RollbackDetected(format!(
                "extension '{name}' version {} < installed {}",
                entry.version, prev.version
            )));
        }
    }

    // 8. Download binary artifact and verify exact size + SHA-256.
    let binary_bytes = http_get_bytes(
        &agent,
        &artifact.url,
        artifact.size as usize,
        registry.http_timeout,
    )?;
    if binary_bytes.len() as u64 != artifact.size {
        return Err(ExtDownloadError::SizeMismatch {
            name: name.to_owned(),
            expected: artifact.size,
            actual: binary_bytes.len() as u64,
        });
    }
    let actual_sha = sha256_hex(&binary_bytes);
    if actual_sha != artifact.sha256 {
        return Err(ExtDownloadError::HashMismatch {
            name: name.to_owned(),
            expected: artifact.sha256.clone(),
            actual: actual_sha,
        });
    }

    // 9. Atomically install binary as read-only (Android 17 Safer Native DCL).
    let dest_dir = dest_path
        .parent()
        .expect("installed_extension_path always has parent");
    fs::create_dir_all(dest_dir).map_err(|source| ExtDownloadError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dest_dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            ExtDownloadError::Io {
                path: dest_dir.to_path_buf(),
                source,
            }
        })?;
    }
    atomic_write_file(dest_dir, &dest_path, &binary_bytes, true)?;

    // 10. Persist updated rollback state atomically.
    state.highest_manifest_version = state
        .highest_manifest_version
        .max(manifest.manifest_version);
    state.installed.insert(
        key,
        InstalledExtRecord {
            name: name.to_owned(),
            version: entry.version.clone(),
            abi_major: entry.abi_major,
            abi_minor: entry.abi_minor,
            target_triple: target_triple.to_owned(),
            sha256: actual_sha.clone(),
            size: artifact.size,
            manifest_version: manifest.manifest_version,
        },
    );
    save_registry_state(data_dir, &state)?;

    Ok(EnsuredExtension {
        path: dest_path,
        sha256: actual_sha,
        version: entry.version.clone(),
        abi_major: entry.abi_major,
        abi_minor: entry.abi_minor,
        from_cache: false,
    })
}

fn abi_satisfies(major: u16, minor: u16, min_abi: Option<(u16, u16)>) -> bool {
    if major != ABI_MAJOR {
        return false;
    }
    if let Some((req_major, req_minor)) = min_abi {
        if major != req_major || minor < req_minor {
            return false;
        }
    }
    true
}

fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let core = s.trim().trim_start_matches('v').split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let maj = parts.next()?.parse::<u64>().ok()?;
        let min = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let pat = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some((maj, min, pat))
    };
    Some(parse(a)?.cmp(&parse(b)?))
}

fn http_get_bytes(
    agent: &ureq::Agent,
    url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, ExtDownloadError> {
    retry_idempotent_get(timeout, |_attempt| {
        let response = agent.get(url).call()?;
        let mut reader = response.into_body().into_reader();
        let mut out = Vec::new();
        reader
            .by_ref()
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(ureq::Error::Io)?;
        Ok(out)
    })
    .map_err(|err| ExtDownloadError::Http {
        url: url.to_owned(),
        reason: err.to_string(),
    })
    .and_then(|bytes| {
        if bytes.len() > max_bytes {
            Err(ExtDownloadError::SizeMismatch {
                name: url.to_owned(),
                expected: max_bytes as u64,
                actual: bytes.len() as u64,
            })
        } else {
            Ok(bytes)
        }
    })
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut out = Vec::new();
    file.take((max_bytes as u64) + 1).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds maximum allowed size",
        ));
    }
    Ok(out)
}

fn ensure_readonly(path: &Path) -> Result<(), ExtDownloadError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|source| ExtDownloadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o222 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o444)).map_err(|source| {
                ExtDownloadError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
        }
    }
    #[cfg(not(unix))]
    {
        let meta = fs::metadata(path).map_err(|source| ExtDownloadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut perms = meta.permissions();
        if !perms.readonly() {
            perms.set_readonly(true);
            fs::set_permissions(path, perms).map_err(|source| ExtDownloadError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        }
    }
    Ok(())
}

/// Atomically writes `bytes` to `dest_path` via a temporary file in `parent_dir`.
/// When `readonly` is true, the temporary file is marked read-only BEFORE rename
/// so `dest_path` is never observable as writable (Android 17 Safer Native DCL).
fn atomic_write_file(
    parent_dir: &Path,
    dest_path: &Path,
    bytes: &[u8],
    readonly: bool,
) -> Result<(), ExtDownloadError> {
    let mut tmp = tempfile::Builder::new()
        .prefix(".ext-tmp-")
        .tempfile_in(parent_dir)
        .map_err(|source| ExtDownloadError::Io {
            path: parent_dir.to_path_buf(),
            source,
        })?;
    tmp.write_all(bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|source| ExtDownloadError::Io {
            path: tmp.path().to_path_buf(),
            source,
        })?;

    if readonly {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o444)).map_err(
                |source| ExtDownloadError::Io {
                    path: tmp.path().to_path_buf(),
                    source,
                },
            )?;
        }
        #[cfg(not(unix))]
        {
            let mut perms = fs::metadata(tmp.path())
                .map_err(|source| ExtDownloadError::Io {
                    path: tmp.path().to_path_buf(),
                    source,
                })?
                .permissions();
            perms.set_readonly(true);
            fs::set_permissions(tmp.path(), perms).map_err(|source| ExtDownloadError::Io {
                path: tmp.path().to_path_buf(),
                source,
            })?;
        }
    }

    #[cfg(windows)]
    if dest_path.exists() {
        if let Ok(meta) = fs::metadata(dest_path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(dest_path, perms);
            }
        }
    }

    tmp.persist(dest_path).map_err(|err| ExtDownloadError::Io {
        path: dest_path.to_path_buf(),
        source: err.error,
    })?;
    Ok(())
}

type InProcessLockMap = HashMap<(PathBuf, String, String), Arc<Mutex<()>>>;

fn in_process_lock(data_dir: &Path, name: &str, target_triple: &str) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<InProcessLockMap>> = OnceLock::new();
    let canonical = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let key = (canonical, name.to_owned(), target_triple.to_owned());
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(guard.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
}

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_file_lock(
    data_dir: &Path,
    name: &str,
    target_triple: &str,
) -> Result<FileLockGuard, ExtDownloadError> {
    let locks_dir = ext_root_dir(data_dir).join(LOCKS_DIR_NAME);
    fs::create_dir_all(&locks_dir).map_err(|source| ExtDownloadError::Io {
        path: locks_dir.clone(),
        source,
    })?;
    let lock_path = locks_dir.join(format!("{name}.{target_triple}.lock"));
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|source| ExtDownloadError::Io {
            path: lock_path.clone(),
            source,
        })?;
    file.lock_exclusive()
        .map_err(|source| ExtDownloadError::Io {
            path: lock_path,
            source,
        })?;
    Ok(FileLockGuard { file })
}

/// JSON-RPC dispatcher for `ext.*` methods:
/// - `ext.consent.status` params `{ "name": string }`
/// - `ext.consent.grant` params `{ "name": string }`
/// - `ext.consent.revoke` params `{ "name": string }`
/// - `ext.consent.list` params `{}`
/// - `ext.info` params `{}`
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(value) => value,
        Err(_) => return rpc_error(None, -32700, "parse error"),
    };
    let id = value.get("id").cloned();
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));

    let result: Result<Value, ExtDownloadError> = match method {
        "ext.consent.status" => match params.get("name").and_then(Value::as_str) {
            Some(name) => has_download_consent(data_dir, name).map(|granted| {
                serde_json::to_value(ExtConsentStatus {
                    extension: name.to_owned(),
                    permission_id: ext_download_consent_id(name),
                    granted,
                    policy_notice: FDROID_POLICY_NOTICE.to_owned(),
                })
                .expect("serialize ExtConsentStatus")
            }),
            None => return rpc_error(id, -32602, "missing required string param 'name'"),
        },
        "ext.consent.grant" => match params.get("name").and_then(Value::as_str) {
            Some(name) => grant_download_consent(data_dir, name)
                .map(|status| serde_json::to_value(status).expect("serialize ExtConsentStatus")),
            None => return rpc_error(id, -32602, "missing required string param 'name'"),
        },
        "ext.consent.revoke" => match params.get("name").and_then(Value::as_str) {
            Some(name) => revoke_download_consent(data_dir, name)
                .map(|status| serde_json::to_value(status).expect("serialize ExtConsentStatus")),
            None => return rpc_error(id, -32602, "missing required string param 'name'"),
        },
        "ext.consent.list" => list_download_consents(data_dir).map(|consents| {
            json!({
                "consents": consents,
                "policy_notice": FDROID_POLICY_NOTICE,
            })
        }),
        "ext.info" => {
            let defaults = ExtRegistryConfig::default();
            Ok(json!({
                "bundle_extensions_enabled": BUNDLE_EXTENSIONS_ENABLED,
                "target_triple": current_target_triple(),
                "trust_root_configured": defaults.trust_root_pubkey.is_some(),
                "manifest_url_configured": defaults.manifest_url.is_some(),
                "policy_notice": FDROID_POLICY_NOTICE,
            }))
        }
        _ => return rpc_error(id, -32601, "method not found"),
    };

    match result {
        Ok(res) => json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": res,
        })
        .to_string(),
        Err(ExtDownloadError::InvalidName(name)) => {
            rpc_error(id, -32602, &format!("invalid extension name '{name}'"))
        }
        Err(err) => rpc_error(id, -32603, &err.to_string()),
    }
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string()
}
