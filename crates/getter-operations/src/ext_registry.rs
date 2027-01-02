//! On-demand native extension downloads declared by Lua (`srcurl`), verified
//! against the package `Manifest` hash set, gated by explicit opt-in consent
//! bound to that hash set, cached per host app version, and installed
//! atomically as read-only files (Android 17 Safer Native DCL).
//!
//! Trust model:
//! - getter is a generic runner: it does not hardcode any release repository.
//!   The host configures the allowed release URL prefix (in process with
//!   [`set_ext_release_url_prefix`] or at build time with
//!   `GETTER_EXT_RELEASE_URL_PREFIX`). With no prefix configured, on-demand
//!   downloads are off.
//! - The source's Lua code declares the download URL (`srcurl`, optionally per
//!   target triple). The URL must be `<prefix><tag>/<file>` where `<tag>`
//!   equals the host app version.
//! - The downloaded `.so` must match a SHA-512 (or SHA-256) hash recorded in the
//!   union of the package `Manifest`, the repository `luaclass/Manifest`, and
//!   the built-in luaclass Manifest. This holds even for scripts with
//!   `allow_free_network`.
//! - Only Manifest entries that name the extension library
//!   (`[lib]getter_ext_<name>[-<target>].so|.dylib|.dll`) can authorize it.
//! - Consent is bound to the extension name, the trusted source (the
//!   configured release URL prefix), and the hashes recorded for that
//!   extension. Unrelated Manifest edits do not re-prompt, consent for one
//!   trusted source cannot authorize another, and a rule package that adds or
//!   changes a hash for the extension needs its own consent.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use fs2::FileExt;
use getter_core::manifest::PackageManifest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::http_agent::{getter_http_agent_for_data_dir, retry_idempotent_get};

/// Maximum allowed native extension binary size (128 MiB).
pub const MAX_EXT_FILE_BYTES: usize = 128 * 1024 * 1024;

/// Build-time host app version (`GETTER_HOST_APP_VERSION`). The host may
/// override it at runtime with [`set_host_app_version`].
pub const BUILD_TIME_HOST_APP_VERSION: Option<&str> = option_env!("GETTER_HOST_APP_VERSION");

/// Build-time allowed release URL prefix (`GETTER_EXT_RELEASE_URL_PREFIX`).
/// The host may override it in process with [`set_ext_release_url_prefix`].
pub const BUILD_TIME_EXT_RELEASE_URL_PREFIX: Option<&str> =
    option_env!("GETTER_EXT_RELEASE_URL_PREFIX");

/// Whether getter was compiled with `--features bundle-extensions` or the
/// build-time environment variable `GETTER_BUNDLE_EXTENSIONS=1` (OFF by default).
/// Fixed at build time; setting the variable only at runtime has no effect.
pub const BUNDLE_EXTENSIONS_ENABLED: bool = cfg!(feature = "bundle-extensions")
    || option_env!("GETTER_COMPILED_BUNDLE_EXTENSIONS").is_some();

/// Compile-time bundled extension directory emitted by `build.rs` when
/// `--features bundle-extensions` is enabled.
pub const COMPILED_BUNDLED_EXT_DIR: Option<&str> = option_env!("GETTER_COMPILED_BUNDLED_EXT_DIR");

/// Structured error prefix emitted when on-demand extension download requires
/// explicit user opt-in consent.
pub const EXT_CONSENT_REQUIRED_PREFIX: &str = "GETTER_EXT_CONSENT_REQUIRED:";

/// Stable error code inside `ExtConsentRequired`.
pub const EXT_CONSENT_REQUIRED_CODE: &str = "ext_download_consent_required";

/// Disclosure shown to the user before enabling on-demand native extension
/// downloads, matching F-Droid's Inclusion Policy requirements.
pub const FDROID_POLICY_NOTICE: &str = "Downloading this native extension fetches prebuilt executable code from outside F-Droid and bypasses F-Droid's reproducible build and security checks. Only enable this if you trust the extension publisher.";

const CONSENT_FILE_REL: &str = "etc/ext-download-consent";
const CONSENT_ID_PREFIX: &str = "ext:download:";
const VERSION_CACHE_DIR: &str = "by-app-version";
const LOCKS_DIR_NAME: &str = ".locks";

static HOST_APP_VERSION: RwLock<Option<String>> = RwLock::new(None);
static RELEASE_URL_PREFIX: RwLock<Option<String>> = RwLock::new(None);

/// Sets (or clears) the allowed release URL prefix in process, e.g.
/// `https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/`.
/// A trailing `/` is added when missing. On-demand downloads are accepted only
/// for URLs `<prefix><tag>/<file>` whose `<tag>` equals the host app version.
///
/// This is deliberately not exposed through JSON-RPC, so remote callers cannot
/// change the trusted source. Passing an invalid prefix clears it, which turns
/// on-demand downloads off.
pub fn set_ext_release_url_prefix(prefix: Option<String>) {
    let normalized = prefix
        .map(|p| normalize_release_prefix(p.trim()))
        .filter(|p| validate_release_prefix(p).is_ok());
    *RELEASE_URL_PREFIX
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = normalized;
}

/// Returns the in-process release URL prefix, falling back to the build-time value.
pub fn ext_release_url_prefix() -> Option<String> {
    if let Some(p) = RELEASE_URL_PREFIX
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        return Some(p);
    }
    BUILD_TIME_EXT_RELEASE_URL_PREFIX
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_release_prefix)
        .filter(|p| validate_release_prefix(p).is_ok())
}

fn normalize_release_prefix(prefix: &str) -> String {
    if prefix.ends_with('/') {
        prefix.to_owned()
    } else {
        format!("{prefix}/")
    }
}

/// A prefix must be an absolute `https://` URL (loopback `http://` is checked by
/// the caller), without percent-encoding, query, fragment, userinfo, or dot segments.
fn validate_release_prefix(prefix: &str) -> Result<(), &'static str> {
    let rest = if let Some(rest) = prefix.strip_prefix("https://") {
        rest
    } else if let Some(rest) = prefix.strip_prefix("http://") {
        if !is_loopback_http(prefix) {
            return Err("prefix must use https://");
        }
        rest
    } else {
        return Err("prefix must use https://");
    };
    if prefix.len() > 2048
        || prefix
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b"%\\?#@".contains(&b))
    {
        return Err("prefix must not contain whitespace, '%', '\\', '?', '#', or '@'");
    }
    let Some((host, path)) = rest.split_once('/') else {
        return Err("prefix must include a path ending in '/'");
    };
    if host.is_empty() {
        return Err("prefix must include a host");
    }
    let segments: Vec<&str> = path.split('/').collect();
    // Last segment is empty because the prefix ends with '/'.
    if segments[..segments.len() - 1]
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err("prefix must not contain empty, '.', or '..' path segments");
    }
    Ok(())
}

/// Sets (or clears) the host app version (UpgradeAll's version) in process.
/// Extension downloads use the release whose tag equals this version, and the
/// download cache is keyed by it. Not exposed through JSON-RPC; hosts that
/// cannot call it in process build with `GETTER_HOST_APP_VERSION`.
pub fn set_host_app_version(version: Option<String>) {
    *HOST_APP_VERSION
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = version
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
}

/// Returns the runtime host app version, falling back to the build-time value.
pub fn host_app_version() -> Option<String> {
    if let Some(v) = HOST_APP_VERSION
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        return Some(v);
    }
    BUILD_TIME_HOST_APP_VERSION
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Validates a host app version for use as a release tag and path component.
pub fn validate_app_version(version: &str) -> Result<(), ExtDownloadError> {
    let ok = !version.is_empty()
        && version.len() <= 64
        && version != "."
        && version != ".."
        && !version.contains("..")
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(ExtDownloadError::InvalidAppVersion(version.to_owned()))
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

/// Validates an extension name (prevents path traversal). Delegates to the
/// loader's validator when Lua is enabled; otherwise applies the same rules.
pub fn validate_ext_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!("invalid extension name '{name}'"));
    }
    Ok(())
}

fn validate_target_triple(triple: &str) -> Result<(), ExtDownloadError> {
    let ok = !triple.is_empty()
        && triple.len() <= 64
        && triple
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !triple.contains("..");
    if ok {
        Ok(())
    } else {
        Err(ExtDownloadError::InvalidName(triple.to_owned()))
    }
}

/// Download settings. Never exposed to Lua.
#[derive(Debug, Clone)]
pub struct ExtDownloadConfig {
    /// Allow `http://` only for loopback hosts. Always `false` by default;
    /// intended for local integration tests (also relaxes the release-URL pin).
    pub allow_insecure_loopback_http: bool,
    pub http_timeout: Duration,
    /// Allowed release URL prefix for this context. `None` uses the in-process
    /// or build-time prefix ([`ext_release_url_prefix`]).
    pub release_url_prefix: Option<String>,
}

impl Default for ExtDownloadConfig {
    fn default() -> Self {
        Self {
            allow_insecure_loopback_http: false,
            http_timeout: Duration::from_secs(60),
            release_url_prefix: None,
        }
    }
}

impl ExtDownloadConfig {
    /// Effective allowed release URL prefix, if on-demand downloads are enabled.
    pub fn effective_release_url_prefix(&self) -> Option<String> {
        self.release_url_prefix
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(normalize_release_prefix)
            .filter(|p| validate_release_prefix(p).is_ok())
            .or_else(ext_release_url_prefix)
    }
}

/// The effective `Manifest` hash set that a downloaded extension must match.
#[derive(Debug, Clone)]
pub struct ExtManifestHashes {
    manifest: PackageManifest,
    /// Where the hashes came from (`package Manifest` or `luaclass/Manifest`).
    pub source: String,
}

impl ExtManifestHashes {
    pub fn new(manifest: PackageManifest, source: impl Into<String>) -> Self {
        Self {
            manifest,
            source: source.into(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.manifest.is_empty()
    }

    /// Hashes recorded for native extension `name`: entries whose file name is
    /// `getter_ext_<name>` or `libgetter_ext_<name>`, optionally followed by
    /// `-<target>` and a library suffix (`.so`, `.dylib`, `.dll`).
    ///
    /// Package and repository Manifests also list hashes of unrelated download
    /// artifacts, and a third-party or user-added rule package controls its own
    /// Manifest. Only entries that name this extension can authorize its
    /// binary, so unrelated entries neither authorize code nor change consent.
    pub fn extension_hashes(&self, name: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .manifest
            .entries()
            .filter(|(file_name, _, _)| manifest_entry_names_extension(file_name, name))
            .map(|(_, algorithm, digest)| {
                let algo = match algorithm {
                    getter_core::manifest::ManifestAlgorithm::Sha256 => "sha256",
                    getter_core::manifest::ManifestAlgorithm::Sha512 => "sha512",
                };
                format!("{algo}:{digest}")
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether the Manifest records at least one hash for extension `name`.
    pub fn has_extension_hashes(&self, name: &str) -> bool {
        !self.extension_hashes(name).is_empty()
    }

    /// Fingerprint of the hashes recorded for extension `name`. Consent is
    /// bound to it, so a package that adds or changes a hash for this
    /// extension needs its own consent.
    pub fn extension_hash_fingerprint(&self, name: &str) -> String {
        sha256_hex(self.extension_hashes(name).join("\n").as_bytes())
    }

    /// Whether the bytes match a hash recorded in the Manifest for extension `name`.
    pub fn matches(&self, name: &str, bytes: &[u8]) -> bool {
        let hashes = self.extension_hashes(name);
        let sha512 = format!("sha512:{}", sha512_hex(bytes));
        let sha256 = format!("sha256:{}", sha256_hex(bytes));
        hashes.contains(&sha512) || hashes.contains(&sha256)
    }
}

/// Whether a Manifest entry file name names native extension `name`:
/// `[lib]getter_ext_<name>[-<qualifier>].(so|dylib|dll)`.
fn manifest_entry_names_extension(file_name: &str, name: &str) -> bool {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let base = base.strip_prefix("lib").unwrap_or(base);
    let Some(stem) = base
        .strip_suffix(".so")
        .or_else(|| base.strip_suffix(".dylib"))
        .or_else(|| base.strip_suffix(".dll"))
    else {
        return false;
    };
    let Some(rest) = stem
        .strip_prefix("getter_ext_")
        .and_then(|rest| rest.strip_prefix(name))
    else {
        return false;
    };
    rest.is_empty()
        || rest
            .strip_prefix('-')
            .is_some_and(|qualifier| !qualifier.is_empty())
}

/// Structured consent-required error that UI / RPC clients can parse and act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtConsentRequired {
    pub code: String,
    pub extension: String,
    pub target_triple: String,
    pub app_version: String,
    pub url: String,
    /// SHA-256 of the trusted release URL prefix that consent is bound to.
    pub source_fingerprint: String,
    pub manifest_source: String,
    pub permission_id: String,
    pub policy_notice: String,
}

/// Consent status for one consent id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtConsentStatus {
    pub permission_id: String,
    pub granted: bool,
    pub policy_notice: String,
}

/// Result of ensuring an extension binary is installed and verified locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsuredExtension {
    pub path: PathBuf,
    pub sha256: String,
    pub app_version: String,
    pub from_cache: bool,
}

/// Errors produced by on-demand extension consent, download, or verification.
#[derive(Debug, thiserror::Error)]
pub enum ExtDownloadError {
    #[error("invalid extension name '{0}'")]
    InvalidName(String),

    #[error("invalid host app version '{0}'")]
    InvalidAppVersion(String),

    #[error("{}", format_consent_required_error(.0))]
    ConsentRequired(Box<ExtConsentRequired>),

    #[error("on-demand extension download is not available: {0}")]
    NotConfigured(String),

    #[error("invalid extension download URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("failed to fetch {url}: {reason}")]
    Http { url: String, reason: String },

    #[error("extension '{name}' does not match any hash in {manifest_source} (sha512 {sha512})")]
    HashNotInManifest {
        name: String,
        manifest_source: String,
        sha512: String,
    },

    #[error("extension '{name}' exceeds the maximum size of {max} bytes")]
    TooLarge { name: String, max: usize },

    #[error("invalid consent id '{0}'")]
    InvalidConsentId(String),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn sha512_hex(bytes: &[u8]) -> String {
    hex(&Sha512::digest(bytes))
}

/// Consent id bound to the extension name, the trusted source (SHA-256 of the
/// configured release URL prefix), and the hashes recorded for this extension
/// in the effective Manifest set. Binding the hash set means a consent granted
/// for one binary does not authorize a different binary that another rule
/// package lists for the same extension.
pub fn ext_download_consent_id(
    name: &str,
    source_fingerprint: &str,
    hash_fingerprint: &str,
) -> String {
    format!("{CONSENT_ID_PREFIX}{name}:{source_fingerprint}:{hash_fingerprint}")
}

/// Fingerprint of a trusted release URL prefix used in consent ids.
pub fn release_source_fingerprint(prefix: &str) -> String {
    sha256_hex(normalize_release_prefix(prefix.trim()).as_bytes())
}

fn validate_consent_id(id: &str) -> Result<(), ExtDownloadError> {
    let invalid = || ExtDownloadError::InvalidConsentId(id.to_owned());
    let rest = id.strip_prefix(CONSENT_ID_PREFIX).ok_or_else(invalid)?;
    let mut parts = rest.split(':');
    let (Some(name), Some(fingerprint), Some(hashes), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    validate_ext_name(name).map_err(|_| invalid())?;
    for part in [fingerprint, hashes] {
        if part.len() != 64 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Formats a structured consent-required error string parseable by UI / RPC callers.
pub fn format_consent_required_error(req: &ExtConsentRequired) -> String {
    let payload = serde_json::to_string(req).unwrap_or_else(|_| "{}".to_owned());
    format!("{EXT_CONSENT_REQUIRED_PREFIX}{payload}")
}

/// Parses a structured consent-required error out of an error message string.
pub fn parse_consent_required_error(message: &str) -> Option<ExtConsentRequired> {
    let idx = message.find(EXT_CONSENT_REQUIRED_PREFIX)?;
    let rest = &message[idx + EXT_CONSENT_REQUIRED_PREFIX.len()..];
    let mut de = serde_json::Deserializer::from_str(rest);
    ExtConsentRequired::deserialize(&mut de).ok()
}

// ---------------------------------------------------------------------------
// Consent store: `<data_dir>/etc/ext-download-consent`, one consent id per line.
// Deliberately separate from `etc/permissions`, which generic `permissions.grant`
// and `file.write` RPC can modify.
// ---------------------------------------------------------------------------

fn consent_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONSENT_FILE_REL)
}

fn consent_lock(data_dir: &Path) -> Result<FileLockGuard, ExtDownloadError> {
    let dir = data_dir.join("etc");
    fs::create_dir_all(&dir).map_err(|source| ExtDownloadError::Io {
        path: dir.clone(),
        source,
    })?;
    lock_file(&dir.join(".ext-download-consent.lock"))
}

fn read_consents(data_dir: &Path) -> Result<Vec<String>, ExtDownloadError> {
    let path = consent_path(data_dir);
    match fs::read_to_string(&path) {
        Ok(text) => Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(ToOwned::to_owned)
            .collect()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(ExtDownloadError::Io { path, source }),
    }
}

fn write_consents(data_dir: &Path, ids: &[String]) -> Result<(), ExtDownloadError> {
    let path = consent_path(data_dir);
    let mut text =
        String::from("# getter native extension download consents (managed by ext.consent.*)\n");
    for id in ids {
        text.push_str(id);
        text.push('\n');
    }
    let parent = path.parent().expect("consent path has parent");
    atomic_write_file(parent, &path, text.as_bytes(), false)
}

/// Whether consent `permission_id` is granted.
pub fn has_consent_id(data_dir: &Path, permission_id: &str) -> Result<bool, ExtDownloadError> {
    validate_consent_id(permission_id)?;
    Ok(read_consents(data_dir)?
        .iter()
        .any(|id| id == permission_id))
}

fn set_consent(
    data_dir: &Path,
    permission_id: &str,
    granted: bool,
) -> Result<ExtConsentStatus, ExtDownloadError> {
    validate_consent_id(permission_id)?;
    let _guard = consent_lock(data_dir)?;
    let mut ids = read_consents(data_dir)?;
    let present = ids.iter().any(|id| id == permission_id);
    if granted && !present {
        ids.push(permission_id.to_owned());
        write_consents(data_dir, &ids)?;
    } else if !granted && present {
        ids.retain(|id| id != permission_id);
        write_consents(data_dir, &ids)?;
    }
    Ok(ExtConsentStatus {
        permission_id: permission_id.to_owned(),
        granted,
        policy_notice: FDROID_POLICY_NOTICE.to_owned(),
    })
}

/// Grants consent for `permission_id` (from the consent-required error).
/// Must only be invoked by the host/UI after the user explicitly opts in, never by Lua.
pub fn grant_download_consent(
    data_dir: &Path,
    permission_id: &str,
) -> Result<ExtConsentStatus, ExtDownloadError> {
    set_consent(data_dir, permission_id, true)
}

/// Revokes consent for `permission_id`. Subsequent loads are blocked even if cached.
pub fn revoke_download_consent(
    data_dir: &Path,
    permission_id: &str,
) -> Result<ExtConsentStatus, ExtDownloadError> {
    set_consent(data_dir, permission_id, false)
}

/// Lists granted consent ids.
pub fn list_download_consents(data_dir: &Path) -> Result<Vec<String>, ExtDownloadError> {
    let mut ids = read_consents(data_dir)?;
    ids.retain(|id| validate_consent_id(id).is_ok());
    ids.sort();
    ids.dedup();
    Ok(ids)
}

// ---------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------

fn is_loopback_http(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("http://") {
        let host_port = rest.split('/').next().unwrap_or("");
        return host_port == "127.0.0.1"
            || host_port.starts_with("127.0.0.1:")
            || host_port == "[::1]"
            || host_port.starts_with("[::1]:")
            || host_port == "localhost"
            || host_port.starts_with("localhost:");
    }
    false
}

/// Percent-decodes `input` repeatedly until no `%XX` remains (bounded), so
/// encoded and double-encoded traversal such as `%2e%2e` or `%252e%252e` is
/// visible to the checks below. Invalid escapes and non-UTF-8 results fail.
fn fully_percent_decode(input: &str) -> Result<String, &'static str> {
    let mut current = input.to_owned();
    for _ in 0..4 {
        if !current.contains('%') {
            return Ok(current);
        }
        let bytes = current.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err("URL contains a truncated percent-escape");
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or("URL contains an invalid percent-escape")?;
                out.push(hex);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        current = String::from_utf8(out).map_err(|_| "URL percent-encoding is not UTF-8")?;
    }
    if current.contains('%') {
        return Err("URL percent-encoding is nested too deeply");
    }
    Ok(current)
}

/// Validates that `url` is `<release_url_prefix><tag>/<file>` where `<tag>`
/// equals `app_version` (optionally prefixed with `v`).
///
/// The URL is percent-decoded before comparison, must not contain query,
/// fragment, userinfo, backslashes, whitespace, or empty/`.`/`..` path
/// segments, and `<file>` must be a single path segment. Redirects performed
/// by the HTTP client afterwards (for example GitHub's redirect to its release
/// asset CDN) are not re-validated here; integrity comes from the Manifest hash.
pub fn validate_release_url(
    url: &str,
    release_url_prefix: &str,
    app_version: &str,
    allow_loopback: bool,
) -> Result<(), ExtDownloadError> {
    let trimmed = url.trim();
    let err = |reason: &str| ExtDownloadError::InvalidUrl {
        url: trimmed.to_owned(),
        reason: reason.to_owned(),
    };
    if trimmed.len() > 4096 {
        return Err(err("URL is too long"));
    }
    let decoded = fully_percent_decode(trimmed).map_err(err)?;
    if decoded
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b"\\?#".contains(&b))
    {
        return Err(err(
            "URL must not contain whitespace, control characters, '\\', '?', or '#'",
        ));
    }
    let scheme_len = if decoded.starts_with("https://") {
        "https://".len()
    } else if allow_loopback && is_loopback_http(&decoded) {
        "http://".len()
    } else {
        return Err(err("URL must use https://"));
    };
    let authority = decoded[scheme_len..].split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(err("URL must not contain userinfo and must name a host"));
    }
    let prefix = normalize_release_prefix(release_url_prefix.trim());
    validate_release_prefix(&prefix).map_err(err)?;
    let Some(after) = decoded.strip_prefix(prefix.as_str()) else {
        return Err(err(&format!(
            "URL must be under the configured release URL prefix '{prefix}'"
        )));
    };
    let segments: Vec<&str> = after.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(err(
            "URL must not contain empty, '.', or '..' path segments",
        ));
    }
    let [tag, _file] = segments.as_slice() else {
        return Err(err(
            "URL must be <prefix><release-tag>/<file> with a single file name",
        ));
    };
    let bare = app_version.strip_prefix('v').unwrap_or(app_version);
    if *tag != app_version && *tag != bare && tag.strip_prefix('v') != Some(bare) {
        return Err(err(&format!(
            "release tag '{tag}' does not match host app version '{app_version}'"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

fn ext_root_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("lib").join("ext")
}

/// Installed path of a downloaded extension for one host app version.
pub fn installed_extension_path(
    data_dir: &Path,
    app_version: &str,
    name: &str,
    target_triple: &str,
) -> PathBuf {
    ext_root_dir(data_dir)
        .join(VERSION_CACHE_DIR)
        .join(app_version)
        .join(name)
        .join(target_triple)
        .join(platform_lib_filename(name))
}

/// Removes downloaded extensions cached for other app versions, the obsolete
/// minisign-registry state file, and unversioned registry leftovers.
pub fn cleanup_stale_versions(data_dir: &Path, current_version: &str) {
    let root = ext_root_dir(data_dir);
    let versions = root.join(VERSION_CACHE_DIR);
    if let Ok(entries) = fs::read_dir(&versions) {
        for entry in entries.flatten() {
            if entry.file_name().to_str() != Some(current_version) && entry.path().is_dir() {
                make_tree_writable(&entry.path());
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
    let _ = fs::remove_file(root.join(".state.json"));
}

fn make_tree_writable(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                make_tree_writable(&path);
            } else if let Ok(meta) = fs::metadata(&path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&path, perms);
                }
            }
        }
    }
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

/// Request to ensure one extension binary is present.
pub struct EnsureRequest<'a> {
    pub data_dir: &'a Path,
    pub name: &'a str,
    pub target_triple: &'a str,
    /// URL declared by Lua for this target.
    pub url: &'a str,
    pub app_version: Option<&'a str>,
    pub manifests: &'a ExtManifestHashes,
    pub config: &'a ExtDownloadConfig,
}

/// Ensures the requested native extension is present, verified against the
/// Manifest hash set, consented to, and installed read-only.
///
/// Order: validate inputs (no consent prompt for impossible downloads) ->
/// verified cache hit -> consent -> download -> Manifest hash check -> install.
pub fn ensure_extension_downloaded(
    req: &EnsureRequest<'_>,
) -> Result<EnsuredExtension, ExtDownloadError> {
    let EnsureRequest {
        data_dir,
        name,
        target_triple,
        url,
        app_version,
        manifests,
        config,
    } = *req;
    validate_ext_name(name).map_err(|_| ExtDownloadError::InvalidName(name.to_owned()))?;
    validate_target_triple(target_triple)?;

    let app_version = app_version.ok_or_else(|| {
        ExtDownloadError::NotConfigured(
            "host app version is not set (host must call set_host_app_version or build with GETTER_HOST_APP_VERSION)".to_owned(),
        )
    })?;
    validate_app_version(app_version)?;
    let release_url_prefix = config.effective_release_url_prefix().ok_or_else(|| {
        ExtDownloadError::NotConfigured(
            "no release URL prefix is configured (host must call set_ext_release_url_prefix or build with GETTER_EXT_RELEASE_URL_PREFIX)".to_owned(),
        )
    })?;
    validate_release_url(
        url,
        &release_url_prefix,
        app_version,
        config.allow_insecure_loopback_http,
    )?;
    if !manifests.has_extension_hashes(name) {
        return Err(ExtDownloadError::NotConfigured(format!(
            "no hashes recorded in {} for extension '{name}' (Manifest entries must name the library, e.g. 'libgetter_ext_{name}.so')",
            manifests.source
        )));
    }

    let fingerprint = release_source_fingerprint(&release_url_prefix);
    let hash_fingerprint = manifests.extension_hash_fingerprint(name);
    let consent_id = ext_download_consent_id(name, &fingerprint, &hash_fingerprint);
    let consent_error = || {
        ExtDownloadError::ConsentRequired(Box::new(ExtConsentRequired {
            code: EXT_CONSENT_REQUIRED_CODE.to_owned(),
            extension: name.to_owned(),
            target_triple: target_triple.to_owned(),
            app_version: app_version.to_owned(),
            url: url.to_owned(),
            source_fingerprint: fingerprint.clone(),
            manifest_source: manifests.source.clone(),
            permission_id: consent_id.clone(),
            policy_notice: FDROID_POLICY_NOTICE.to_owned(),
        }))
    };

    let mem_lock = in_process_lock(data_dir, name, target_triple);
    let _mem_guard = mem_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _file_lock = acquire_file_lock(data_dir, name, target_triple)?;

    cleanup_stale_versions(data_dir, app_version);
    let dest_path = installed_extension_path(data_dir, app_version, name, target_triple);

    // Cache hit: re-verify the cached bytes against the CURRENT Manifest hash
    // set, then require consent bound to that hash set.
    if dest_path.is_file() {
        if let Ok(bytes) = read_bounded_file(&dest_path, MAX_EXT_FILE_BYTES) {
            if manifests.matches(name, &bytes) {
                if !has_consent_id(data_dir, &consent_id)? {
                    return Err(consent_error());
                }
                ensure_readonly(&dest_path)?;
                return Ok(EnsuredExtension {
                    path: dest_path,
                    sha256: sha256_hex(&bytes),
                    app_version: app_version.to_owned(),
                    from_cache: true,
                });
            }
        }
        // Stale or tampered cache entry: drop it and re-download.
        make_tree_writable(dest_path.parent().unwrap_or(data_dir));
        let _ = fs::remove_file(&dest_path);
    }

    if !has_consent_id(data_dir, &consent_id)? {
        return Err(consent_error());
    }

    let agent =
        getter_http_agent_for_data_dir(data_dir, Some(config.http_timeout)).map_err(|err| {
            ExtDownloadError::Http {
                url: url.to_owned(),
                reason: err.to_string(),
            }
        })?;
    let bytes = http_get_bytes(&agent, url, MAX_EXT_FILE_BYTES, config.http_timeout, name)?;
    if !manifests.matches(name, &bytes) {
        return Err(ExtDownloadError::HashNotInManifest {
            name: name.to_owned(),
            manifest_source: manifests.source.clone(),
            sha512: sha512_hex(&bytes),
        });
    }

    let dest_dir = dest_path.parent().expect("installed path has parent");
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
    atomic_write_file(dest_dir, &dest_path, &bytes, true)?;

    Ok(EnsuredExtension {
        path: dest_path,
        sha256: sha256_hex(&bytes),
        app_version: app_version.to_owned(),
        from_cache: false,
    })
}

fn http_get_bytes(
    agent: &ureq::Agent,
    url: &str,
    max_bytes: usize,
    timeout: Duration,
    name: &str,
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
            Err(ExtDownloadError::TooLarge {
                name: name.to_owned(),
                max: max_bytes,
            })
        } else {
            Ok(bytes)
        }
    })
}

fn ensure_readonly(path: &Path) -> Result<(), ExtDownloadError> {
    let meta = fs::metadata(path).map_err(|source| ExtDownloadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut perms = meta.permissions();
    #[cfg(unix)]
    let needs = {
        use std::os::unix::fs::PermissionsExt;
        perms.mode() & 0o222 != 0
    };
    #[cfg(not(unix))]
    let needs = !perms.readonly();
    if needs {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o444);
        }
        #[cfg(not(unix))]
        perms.set_readonly(true);
        fs::set_permissions(path, perms).map_err(|source| ExtDownloadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `dest_path` via a temporary file in `parent_dir`.
/// When `readonly` is true, the temporary file is marked read-only BEFORE rename.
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
        let mut perms = fs::metadata(tmp.path())
            .map_err(|source| ExtDownloadError::Io {
                path: tmp.path().to_path_buf(),
                source,
            })?
            .permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o444);
        }
        #[cfg(not(unix))]
        perms.set_readonly(true);
        fs::set_permissions(tmp.path(), perms).map_err(|source| ExtDownloadError::Io {
            path: tmp.path().to_path_buf(),
            source,
        })?;
    }

    // Windows refuses to replace an existing read-only file; clear the flag first.
    #[cfg(windows)]
    if let Ok(meta) = fs::metadata(dest_path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(dest_path, perms);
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

fn lock_file(lock_path: &Path) -> Result<FileLockGuard, ExtDownloadError> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|source| ExtDownloadError::Io {
            path: lock_path.to_path_buf(),
            source,
        })?;
    file.lock_exclusive()
        .map_err(|source| ExtDownloadError::Io {
            path: lock_path.to_path_buf(),
            source,
        })?;
    Ok(FileLockGuard { file })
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
    lock_file(&locks_dir.join(format!("{name}.{target_triple}.lock")))
}

/// JSON-RPC dispatcher for `ext.*` methods:
/// - `ext.consent.status` params `{ "permission_id": string }`
/// - `ext.consent.grant` params `{ "permission_id": string }`
/// - `ext.consent.revoke` params `{ "permission_id": string }`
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
    let permission_id = params.get("permission_id").and_then(Value::as_str);

    let result: Result<Value, ExtDownloadError> = match method {
        "ext.consent.status" => match permission_id {
            Some(pid) => has_consent_id(data_dir, pid).map(|granted| {
                serde_json::to_value(ExtConsentStatus {
                    permission_id: pid.to_owned(),
                    granted,
                    policy_notice: FDROID_POLICY_NOTICE.to_owned(),
                })
                .expect("serialize")
            }),
            None => return rpc_error(id, -32602, "missing required string param 'permission_id'"),
        },
        "ext.consent.grant" => match permission_id {
            Some(pid) => grant_download_consent(data_dir, pid)
                .map(|status| serde_json::to_value(status).expect("serialize")),
            None => return rpc_error(id, -32602, "missing required string param 'permission_id'"),
        },
        "ext.consent.revoke" => match permission_id {
            Some(pid) => revoke_download_consent(data_dir, pid)
                .map(|status| serde_json::to_value(status).expect("serialize")),
            None => return rpc_error(id, -32602, "missing required string param 'permission_id'"),
        },
        "ext.consent.list" => list_download_consents(data_dir)
            .map(|consents| json!({ "consents": consents, "policy_notice": FDROID_POLICY_NOTICE })),
        "ext.info" => {
            #[cfg(feature = "lua")]
            let triple = crate::lua_ext_host::current_target_triple();
            #[cfg(not(feature = "lua"))]
            let triple = "unknown";
            Ok(json!({
                "bundle_extensions_enabled": BUNDLE_EXTENSIONS_ENABLED,
                "target_triple": triple,
                "app_version": host_app_version(),
                "release_url_prefix": ExtDownloadConfig::default().effective_release_url_prefix(),
                "on_demand_download_enabled": ExtDownloadConfig::default().effective_release_url_prefix().is_some(),
                "policy_notice": FDROID_POLICY_NOTICE,
            }))
        }
        _ => return rpc_error(id, -32601, "method not found"),
    };

    match result {
        Ok(res) => {
            json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "result": res }).to_string()
        }
        Err(ExtDownloadError::InvalidName(name)) => {
            rpc_error(id, -32602, &format!("invalid extension name '{name}'"))
        }
        Err(
            err @ (ExtDownloadError::InvalidConsentId(_) | ExtDownloadError::InvalidAppVersion(_)),
        ) => rpc_error(id, -32602, &err.to_string()),
        Err(err) => rpc_error(id, -32603, &err.to_string()),
    }
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": { "code": code, "message": message },
    })
    .to_string()
}
