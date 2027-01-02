//! Perforce (Helix Core / P4) update source support.
//!
//! Provides a unified [PerforceBackend] interface backed by:
//! - [P4CliBackend]: invokes the official 'p4' CLI directly (never via a shell)
//!   using a strict read-only subcommand allowlist (info, fstat, files, changes,
//!   labels, print, and trust only for an explicit user-configured SSL
//!   fingerprint), reusing the user's existing 'p4 login' ticket by default.
//! - [SwarmHttpBackend]: queries Perforce Swarm / P4 Code Review HTTP v11 API
//!   (ideal for Android or environments without the 'p4' binary), with strict
//!   cross-origin credential isolation on redirects.
//!
//! Downloads use the custom 'getter-p4://depot?...' scheme which carries only
//! source_id, depot path, pinned revision (#rev or @cl), and optional
//! archive=zip flag -- never passwords or tickets.

use crate::credentials_registry;
use crate::http_agent::getter_http_agent;
use crate::provider_instances::{self, ProviderInstance};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Prefix for Perforce download URLs routed through getter's download pipeline.
pub const PERFORCE_FILE_URL_PREFIX: &str = "getter-p4://depot?";

const DEFAULT_CLI_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_PRINT_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 5;
const DEFAULT_CANDIDATE_LIMIT: usize = 20;
const MAX_CANDIDATE_LIMIT: usize = 100;

/// Errors produced by Perforce validation, backend selection, CLI/HTTP calls, or URL parsing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PerforceError {
    #[error("invalid Perforce parameter: {0}")]
    InvalidParams(String),
    #[error("Perforce configuration error: {0}")]
    Config(String),
    #[error("Perforce operation unsupported by backend: {0}")]
    Unsupported(String),
    #[error("Perforce CLI error: {0}")]
    Cli(String),
    #[error("Perforce Swarm HTTP error: {0}")]
    Http(String),
    #[error("Perforce I/O error: {0}")]
    Io(String),
    #[error("Perforce operation timed out: {0}")]
    Timeout(String),
}

/// Transport selection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerforceTransportMode {
    #[default]
    Auto,
    P4Cli,
    Swarm,
}

impl PerforceTransportMode {
    pub fn parse(raw: Option<&str>) -> Result<Self, PerforceError> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("auto") => Ok(Self::Auto),
            Some("p4_cli") | Some("cli") => Ok(Self::P4Cli),
            Some("swarm") | Some("http") => Ok(Self::Swarm),
            Some(other) => Err(PerforceError::InvalidParams(format!(
                "invalid transport '{other}' (expected 'auto', 'p4_cli', or 'swarm')"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::P4Cli => "p4_cli",
            Self::Swarm => "swarm",
        }
    }
}

/// Tracking mode for a Perforce package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerforceTrackMode {
    #[default]
    File,
    Changes,
    Labels,
}

impl PerforceTrackMode {
    pub fn parse(raw: Option<&str>) -> Result<Self, PerforceError> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("file") => Ok(Self::File),
            Some("changes") | Some("changelist") | Some("stream") => Ok(Self::Changes),
            Some("labels") | Some("label") => Ok(Self::Labels),
            Some(other) => Err(PerforceError::InvalidParams(format!(
                "invalid tracking mode '{other}' (expected 'file', 'changes', or 'labels')"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Changes => "changes",
            Self::Labels => "labels",
        }
    }
}

/// Connection settings for a Perforce server and/or Swarm instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerforceConnectionConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p4port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default)]
    pub unicode_server: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p4_path: Option<String>,
    #[serde(default)]
    pub transport: PerforceTransportMode,
}

impl PerforceConnectionConfig {
    pub fn from_instance(inst: &ProviderInstance) -> Self {
        Self {
            source_id: Some(inst.id.clone()),
            p4port: inst.p4port.clone(),
            swarm_url: inst.swarm_url.clone(),
            username: inst.username.clone(),
            unicode_server: inst.unicode_server.unwrap_or(false),
            client: inst.client.clone(),
            ssl_fingerprint: inst.ssl_fingerprint.clone(),
            p4_path: inst.p4_path.clone(),
            transport: PerforceTransportMode::Auto,
        }
    }
}

/// Specification for querying update candidates from Perforce.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerforceQuerySpec {
    #[serde(default)]
    pub mode: PerforceTrackMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depot_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_pattern: Option<String>,
    #[serde(default)]
    pub archive_zip: bool,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

fn default_limit() -> usize {
    DEFAULT_CANDIDATE_LIMIT
}

/// A single update candidate returned by a Perforce backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerforceCandidate {
    pub version: String,
    pub revision_pin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_rev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changelog: Option<String>,
    pub file_name: String,
    pub download_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<i64>,
}

/// Result of testing a Perforce connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerforceConnectionTestResult {
    pub ok: bool,
    pub transport_used: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub authenticated: bool,
    pub message: String,
}

/// Metadata produced when downloading a Perforce artifact to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerforceDownloadMeta {
    pub bytes: u64,
    pub content_type: String,
    pub is_https_or_tls: bool,
}

// ============================================================================
// Validation & URL helpers
// ============================================================================

const ALLOWED_P4PORT_SCHEMES: &[&str] = &["tcp", "ssl", "tcp4", "ssl4", "tcp6", "ssl6"];

/// Validates a P4PORT value.
///
/// Only accepts '[tcp|ssl|tcp4|ssl4|tcp6|ssl6:]host:port' (with IPv6 bracketed
/// as '[::1]:1666'). Strictly rejects 'rsh:', whitespace, control characters,
/// and shell metacharacters.
pub fn validate_p4port(raw: &str) -> Result<String, PerforceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PerforceError::InvalidParams(
            "p4port must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > 512 {
        return Err(PerforceError::InvalidParams(
            "p4port exceeds maximum length".to_owned(),
        ));
    }
    for ch in trimmed.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                ';' | '|'
                    | '&'
                    | '$'
                    | '\x60'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\\'
                    | '\''
                    | '"'
                    | '*'
                    | '?'
                    | '{'
                    | '}'
                    | '!'
            )
        {
            return Err(PerforceError::InvalidParams(format!(
                "p4port contains forbidden character '{ch}'"
            )));
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("rsh:") || lower.contains("rsh:") {
        return Err(PerforceError::InvalidParams(
            "rsh: P4PORT transport is strictly forbidden for security".to_owned(),
        ));
    }

    let (scheme_prefix, host_port) = if let Some((first, rest)) = trimmed.split_once(':') {
        if first.starts_with('[') {
            (None, trimmed)
        } else if rest.contains(':') {
            let scheme_lower = first.to_ascii_lowercase();
            if !ALLOWED_P4PORT_SCHEMES.contains(&scheme_lower.as_str()) {
                return Err(PerforceError::InvalidParams(format!(
                    "unsupported P4PORT transport prefix '{first}:' (allowed: {})",
                    ALLOWED_P4PORT_SCHEMES.join(", ")
                )));
            }
            (Some(scheme_lower), rest)
        } else {
            (None, trimmed)
        }
    } else {
        return Err(PerforceError::InvalidParams(format!(
            "p4port must include a port (host:port): '{trimmed}'"
        )));
    };

    let (host, port_str) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((ipv6_host, after_bracket)) = rest.split_once("]:") else {
            return Err(PerforceError::InvalidParams(format!(
                "invalid IPv6 host:port in p4port: '{trimmed}'"
            )));
        };
        if ipv6_host.is_empty()
            || !ipv6_host
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return Err(PerforceError::InvalidParams(format!(
                "invalid IPv6 address in p4port: '{trimmed}'"
            )));
        }
        (ipv6_host, after_bracket)
    } else {
        let Some((h, p)) = host_port.rsplit_once(':') else {
            return Err(PerforceError::InvalidParams(format!(
                "p4port must include a port (host:port): '{trimmed}'"
            )));
        };
        if h.is_empty()
            || h.contains(':')
            || !h
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(PerforceError::InvalidParams(format!(
                "invalid host in p4port: '{trimmed}'"
            )));
        }
        (h, p)
    };

    let port: u16 = port_str.parse().map_err(|_| {
        PerforceError::InvalidParams(format!("invalid port '{port_str}' in p4port: '{trimmed}'"))
    })?;
    if port == 0 {
        return Err(PerforceError::InvalidParams(format!(
            "port must be between 1 and 65535 in p4port: '{trimmed}'"
        )));
    }

    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Ok(match scheme_prefix {
        Some(scheme) => format!("{scheme}:{formatted_host}:{port}"),
        None => format!("{formatted_host}:{port}"),
    })
}

/// Extracts the host portion from a validated P4PORT string for permission checks.
pub fn p4port_host(p4port: &str) -> Option<String> {
    let valid = validate_p4port(p4port).ok()?;
    let host_port = if let Some((first, rest)) = valid.split_once(':') {
        if ALLOWED_P4PORT_SCHEMES.contains(&first) {
            rest
        } else {
            valid.as_str()
        }
    } else {
        valid.as_str()
    };
    if let Some(rest) = host_port.strip_prefix('[') {
        let (h, _) = rest.split_once("]:")?;
        Some(h.to_ascii_lowercase())
    } else {
        let (h, _) = host_port.rsplit_once(':')?;
        Some(h.to_ascii_lowercase())
    }
}

/// Returns true if a P4PORT uses TLS (ssl:, ssl4:, ssl6:).
pub fn p4port_is_tls(p4port: &str) -> bool {
    let lower = p4port.trim().to_ascii_lowercase();
    lower.starts_with("ssl:") || lower.starts_with("ssl4:") || lower.starts_with("ssl6:")
}

/// Validates a Perforce depot path (e.g. //depot/main/tools/app.exe or //depot/main/...).
pub fn validate_depot_path(raw: &str) -> Result<String, PerforceError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("//") || trimmed.len() <= 2 {
        return Err(PerforceError::InvalidParams(format!(
            "depot_path must start with '//': '{trimmed}'"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(PerforceError::InvalidParams(
            "depot_path must not contain control characters".to_owned(),
        ));
    }
    if trimmed.contains('#') || trimmed.contains('@') {
        return Err(PerforceError::InvalidParams(
            "depot_path must not include revision specifiers ('#' or '@')".to_owned(),
        ));
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(PerforceError::InvalidParams(
            "depot_path must not contain '..' path traversal segments".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates a Perforce revision pin (#17, @12345, or @release-1.0).
pub fn validate_revision_pin(raw: &str) -> Result<String, PerforceError> {
    let trimmed = raw.trim();
    if let Some(rev) = trimmed.strip_prefix('#') {
        if rev.is_empty() || !rev.chars().all(|c| c.is_ascii_digit()) {
            return Err(PerforceError::InvalidParams(format!(
                "invalid file revision pin '{trimmed}' (expected #<number>)"
            )));
        }
        return Ok(trimmed.to_owned());
    }
    if let Some(spec) = trimmed.strip_prefix('@') {
        if spec.is_empty()
            || spec
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '#' || c == '@')
        {
            return Err(PerforceError::InvalidParams(format!(
                "invalid revision pin '{trimmed}'"
            )));
        }
        return Ok(trimmed.to_owned());
    }
    Err(PerforceError::InvalidParams(format!(
        "revision_pin must start with '#' or '@': '{trimmed}'"
    )))
}

/// Validates a label pattern for 'p4 labels -e <pattern>'.
pub fn validate_label_pattern(raw: &str) -> Result<String, PerforceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PerforceError::InvalidParams(
            "label_pattern must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(PerforceError::InvalidParams(
            "label_pattern must not start with '-'".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(PerforceError::InvalidParams(
            "label_pattern must not contain whitespace or control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates an optional simple text field (username, client, fingerprint, path) against control chars.
pub fn validate_clean_field(name: &str, raw: &str) -> Result<String, PerforceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PerforceError::InvalidParams(format!(
            "{name} must not be empty"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(PerforceError::InvalidParams(format!(
            "{name} must not contain control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Normalizes an optional Swarm HTTP/HTTPS base URL.
pub fn validate_swarm_url(raw: &str) -> Result<String, PerforceError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(PerforceError::InvalidParams(
            "swarm_url must not be empty".to_owned(),
        ));
    }
    let uri: ureq::http::Uri = trimmed
        .parse()
        .map_err(|_| PerforceError::InvalidParams(format!("invalid swarm_url: '{trimmed}'")))?;
    let scheme = uri
        .scheme_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if scheme != "http" && scheme != "https" {
        return Err(PerforceError::InvalidParams(format!(
            "swarm_url must use http or https: '{trimmed}'"
        )));
    }
    if uri.host().unwrap_or("").trim().is_empty() {
        return Err(PerforceError::InvalidParams(format!(
            "swarm_url is missing a host: '{trimmed}'"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Parsed components of a 'getter-p4://depot?...' download URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerforceDownloadUrl {
    pub source_id: String,
    pub depot_path: String,
    pub revision_pin: String,
    pub archive_zip: bool,
    pub transport: PerforceTransportMode,
    pub file_name: Option<String>,
}

const FORBIDDEN_URL_KEYS: &[&str] = &[
    "password", "passwd", "p4passwd", "ticket", "token", "secret",
];

/// Builds a 'getter-p4://depot?...' URL carrying ONLY source_id, depot path,
/// pinned revision, and optional archive flag -- never credentials.
pub fn build_perforce_download_url(
    source_id: &str,
    depot_path: &str,
    revision_pin: &str,
    archive_zip: bool,
    transport: PerforceTransportMode,
    file_name: Option<&str>,
) -> Result<String, PerforceError> {
    let sid = validate_clean_field("source_id", source_id)?;
    let path = validate_depot_path(depot_path)?;
    let pin = validate_revision_pin(revision_pin)?;

    let mut url = format!(
        "{PERFORCE_FILE_URL_PREFIX}source_id={}&path={}&rev={}",
        percent_encode(&sid),
        percent_encode(&path),
        percent_encode(&pin),
    );
    if archive_zip {
        url.push_str("&archive=zip");
    }
    if transport != PerforceTransportMode::Auto {
        url.push_str("&transport=");
        url.push_str(transport.as_str());
    }
    if let Some(name) = file_name.map(str::trim).filter(|s| !s.is_empty()) {
        url.push_str("&file_name=");
        url.push_str(&percent_encode(name));
    }
    Ok(url)
}

/// Parses a 'getter-p4://depot?...' URL. Returns Ok(None) for non-matching URLs.
pub fn parse_perforce_download_url(
    url: &str,
) -> Result<Option<PerforceDownloadUrl>, PerforceError> {
    let Some(query) = url.strip_prefix(PERFORCE_FILE_URL_PREFIX) else {
        return Ok(None);
    };
    let mut source_id: Option<String> = None;
    let mut depot_path: Option<String> = None;
    let mut revision_pin: Option<String> = None;
    let mut archive_zip = false;
    let mut transport = PerforceTransportMode::Auto;
    let mut file_name: Option<String> = None;

    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key_lower = k.to_ascii_lowercase();
        if FORBIDDEN_URL_KEYS.contains(&key_lower.as_str()) {
            return Err(PerforceError::InvalidParams(format!(
                "getter-p4:// URL must never contain credential parameter '{k}'"
            )));
        }
        let val = percent_decode(v)?;
        match key_lower.as_str() {
            "source_id" => source_id = Some(val),
            "path" => depot_path = Some(val),
            "rev" => revision_pin = Some(val),
            "archive" => {
                if val.eq_ignore_ascii_case("zip") || val == "1" || val.eq_ignore_ascii_case("true")
                {
                    archive_zip = true;
                } else if !val.is_empty() && !val.eq_ignore_ascii_case("none") {
                    return Err(PerforceError::InvalidParams(format!(
                        "unsupported archive format '{val}' in getter-p4:// URL"
                    )));
                }
            }
            "transport" => transport = PerforceTransportMode::parse(Some(&val))?,
            "file_name" if !val.trim().is_empty() => file_name = Some(val),
            _ => {}
        }
    }

    let sid = validate_clean_field(
        "source_id",
        source_id.as_deref().ok_or_else(|| {
            PerforceError::InvalidParams("getter-p4:// URL missing 'source_id'".to_owned())
        })?,
    )?;
    let path = validate_depot_path(depot_path.as_deref().ok_or_else(|| {
        PerforceError::InvalidParams("getter-p4:// URL missing 'path'".to_owned())
    })?)?;
    let pin = validate_revision_pin(revision_pin.as_deref().ok_or_else(|| {
        PerforceError::InvalidParams("getter-p4:// URL missing 'rev'".to_owned())
    })?)?;

    Ok(Some(PerforceDownloadUrl {
        source_id: sid,
        depot_path: path,
        revision_pin: pin,
        archive_zip,
        transport,
        file_name,
    }))
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, PerforceError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PerforceError::InvalidParams(
                    "truncated percent-encoding in getter-p4:// URL".to_owned(),
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| PerforceError::InvalidParams("invalid percent-encoding".to_owned()))?;
            let val = u8::from_str_radix(hex, 16).map_err(|_| {
                PerforceError::InvalidParams(format!("invalid hex escape '%{hex}'"))
            })?;
            out.push(val);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| PerforceError::InvalidParams("invalid UTF-8 in getter-p4:// URL".to_owned()))
}

fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// URL-safe base64 without padding (used by Swarm v11 /api/v11/files/{id}).
pub fn base64_encode_urlsafe_nopad(input: &[u8]) -> String {
    base64_encode_standard(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

fn default_file_name_for_path(depot_path: &str, revision_pin: &str, archive_zip: bool) -> String {
    let trimmed = depot_path
        .trim_end_matches("/...")
        .trim_end_matches("...")
        .trim_end_matches('/');
    let base = trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("perforce-artifact");
    if archive_zip {
        let safe_pin: String = revision_pin
            .trim_start_matches(['@', '#'])
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("{base}-{safe_pin}.zip")
    } else {
        base.to_owned()
    }
}

fn is_deleted_action(action: &str) -> bool {
    let lower = action.trim().to_ascii_lowercase();
    lower == "delete" || lower == "move/delete" || lower == "purge"
}

fn extract_u64(obj: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
            if let Some(s) = v.as_str() {
                if let Ok(n) = s.trim().parse::<u64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn extract_i64(obj: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(n) = v.as_i64() {
                return Some(n);
            }
            if let Some(s) = v.as_str() {
                if let Ok(n) = s.trim().parse::<i64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn extract_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

// ============================================================================
// Unified PerforceBackend trait
// ============================================================================

/// Resolved label revision pin returned by the raw Perforce transport seam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerforceLabelPin {
    pub pin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_rev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<u64>,
}

/// Raw transport-level query output returned to Lua provider policy.
///
/// Keeps p4 CLI / Swarm HTTP transport primitives behind a clean seam so
/// candidate filtering, version formatting, filename defaults, and
/// `getter-p4://` URL assembly live in `luaclass/perforce.lua`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerforceRawQueryResult {
    pub transport: String,
    pub source_id: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depot_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<String>,
    pub archive_zip: bool,
    pub limit: usize,
    pub records: Vec<Value>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub version_by_change: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub label_pins: std::collections::BTreeMap<String, PerforceLabelPin>,
}

/// Unified interface implemented by both P4CliBackend and SwarmHttpBackend.
pub trait PerforceBackend: Send + Sync {
    fn transport_name(&self) -> &'static str;
    fn test_connection(&self) -> Result<PerforceConnectionTestResult, PerforceError>;
    fn fetch_raw_records(
        &self,
        spec: &PerforceQuerySpec,
    ) -> Result<PerforceRawQueryResult, PerforceError>;
    fn list_candidates(
        &self,
        spec: &PerforceQuerySpec,
    ) -> Result<Vec<PerforceCandidate>, PerforceError>;
    fn download_to_file(
        &self,
        depot_path: &str,
        revision_pin: &str,
        archive_zip: bool,
        dest: &Path,
    ) -> Result<PerforceDownloadMeta, PerforceError>;
}

// ============================================================================
// P4CliBackend (official p4 CLI, read-only allowlist, -Mj -z tag)
// ============================================================================

/// Strict read-only allowlist of p4 subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P4ReadOnlySubcommand {
    Info,
    Fstat,
    Files,
    Changes,
    Labels,
    Print,
    Trust,
}

impl P4ReadOnlySubcommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Fstat => "fstat",
            Self::Files => "files",
            Self::Changes => "changes",
            Self::Labels => "labels",
            Self::Print => "print",
            Self::Trust => "trust",
        }
    }
}

/// Parses line-delimited JSON produced by 'p4 -Mj -z tag'.
pub fn parse_p4_json_lines(stdout: &str) -> Result<Vec<Value>, PerforceError> {
    let mut records = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|err| {
            PerforceError::Cli(format!("failed to parse p4 -Mj JSON line: {err}"))
        })?;
        if val.get("code").and_then(Value::as_str) == Some("error") {
            let severity = extract_u64(&val, &["severity"]).unwrap_or(3);
            let msg = extract_str(&val, &["data"])
                .unwrap_or("unknown p4 error")
                .to_owned();
            if severity >= 3 {
                return Err(PerforceError::Cli(msg));
            }
            continue;
        }
        records.push(val);
    }
    Ok(records)
}

/// Parses 'p4 -Mj -z tag files' or 'fstat' records into update candidates.
pub fn parse_p4_file_candidates(
    records: &[Value],
    source_id: &str,
    transport: PerforceTransportMode,
    limit: usize,
) -> Result<Vec<PerforceCandidate>, PerforceError> {
    let mut out = Vec::new();
    for rec in records {
        let Some(depot_file) = extract_str(rec, &["depotFile"]) else {
            continue;
        };
        let action = extract_str(rec, &["action", "headAction"]).map(str::to_owned);
        if action.as_deref().is_some_and(is_deleted_action) {
            continue;
        }
        let Some(rev) = extract_u64(rec, &["rev", "headRev"]) else {
            continue;
        };
        let change = extract_u64(rec, &["change", "headChange"]);
        let size = extract_u64(rec, &["fileSize"]);
        let digest = extract_str(rec, &["digest"]).map(str::to_owned);
        let published_at = extract_i64(rec, &["time", "headTime"]);
        let revision_pin = format!("#{rev}");
        let version = match change {
            Some(cl) => format!("#{rev} (CL {cl})"),
            None => format!("#{rev}"),
        };
        let file_name = default_file_name_for_path(depot_file, &revision_pin, false);
        let download_url = build_perforce_download_url(
            source_id,
            depot_file,
            &revision_pin,
            false,
            transport,
            Some(&file_name),
        )?;
        out.push(PerforceCandidate {
            version,
            revision_pin,
            change,
            file_rev: Some(rev),
            changelog: None,
            file_name,
            download_url,
            size,
            digest,
            action,
            published_at,
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// Parses 'p4 -Mj -z tag changes -s submitted -l' records into update candidates.
pub fn parse_p4_change_candidates<F>(
    records: &[Value],
    source_id: &str,
    artifact_depot_path: &str,
    archive_zip: bool,
    transport: PerforceTransportMode,
    limit: usize,
    mut read_version_at_change: F,
) -> Result<Vec<PerforceCandidate>, PerforceError>
where
    F: FnMut(u64) -> Option<String>,
{
    let mut out = Vec::new();
    for rec in records {
        let Some(cl) = extract_u64(rec, &["change"]) else {
            continue;
        };
        let desc = extract_str(rec, &["desc"]).map(str::to_owned);
        let published_at = extract_i64(rec, &["time"]);
        let revision_pin = format!("@{cl}");
        let version = read_version_at_change(cl)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("CL {cl}"));
        let file_name = default_file_name_for_path(artifact_depot_path, &revision_pin, archive_zip);
        let download_url = build_perforce_download_url(
            source_id,
            artifact_depot_path,
            &revision_pin,
            archive_zip,
            transport,
            Some(&file_name),
        )?;
        out.push(PerforceCandidate {
            version,
            revision_pin,
            change: Some(cl),
            file_rev: None,
            changelog: desc,
            file_name,
            download_url,
            size: None,
            digest: None,
            action: None,
            published_at,
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// Parses 'p4 -Mj -z tag labels -t' records into update candidates, resolving
/// concrete pinned revisions when a target artifact path is supplied.
pub fn parse_p4_label_candidates<F>(
    records: &[Value],
    source_id: &str,
    target_path: &str,
    archive_zip: bool,
    transport: PerforceTransportMode,
    limit: usize,
    mut resolve_label_pin: F,
) -> Result<Vec<PerforceCandidate>, PerforceError>
where
    F: FnMut(&str) -> Option<(String, Option<u64>, Option<u64>)>,
{
    let mut out = Vec::new();
    for rec in records {
        let Some(label) = extract_str(rec, &["label"]) else {
            continue;
        };
        let desc = extract_str(rec, &["Description", "desc"]).map(str::to_owned);
        let published_at = extract_i64(rec, &["Update", "Access"]);
        let (revision_pin, file_rev, change) =
            resolve_label_pin(label).unwrap_or_else(|| (format!("@{label}"), None, None));
        let file_name = default_file_name_for_path(target_path, &revision_pin, archive_zip);
        let download_url = build_perforce_download_url(
            source_id,
            target_path,
            &revision_pin,
            archive_zip,
            transport,
            Some(&file_name),
        )?;
        out.push(PerforceCandidate {
            version: label.to_owned(),
            revision_pin,
            change,
            file_rev,
            changelog: desc,
            file_name,
            download_url,
            size: None,
            digest: None,
            action: None,
            published_at,
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// Official p4 CLI backend.
pub struct P4CliBackend {
    p4_bin: PathBuf,
    p4port: String,
    source_id: String,
    username: Option<String>,
    unicode_server: bool,
    client: Option<String>,
    ssl_fingerprint: Option<String>,
    /// Explicitly bound secret for this exact source_id (never from 'all'), passed via P4PASSWD env.
    explicit_secret: Option<String>,
    timeout: Duration,
}

impl P4CliBackend {
    pub fn new(
        config: &PerforceConnectionConfig,
        p4_bin: PathBuf,
        explicit_secret: Option<String>,
    ) -> Result<Self, PerforceError> {
        let raw_port = config.p4port.as_deref().ok_or_else(|| {
            PerforceError::Config("p4_cli transport requires 'p4port'".to_owned())
        })?;
        let p4port = validate_p4port(raw_port)?;
        let source_id = config
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("perforce")
            .to_owned();
        Ok(Self {
            p4_bin,
            p4port,
            source_id,
            username: config.username.clone(),
            unicode_server: config.unicode_server,
            client: config.client.clone(),
            ssl_fingerprint: config.ssl_fingerprint.clone(),
            explicit_secret,
            timeout: DEFAULT_CLI_TIMEOUT,
        })
    }

    fn run_p4(
        &self,
        subcommand: P4ReadOnlySubcommand,
        args: &[&str],
        json_mode: bool,
        timeout: Duration,
    ) -> Result<String, PerforceError> {
        let mut _trust_dir: Option<tempfile::TempDir> = None;
        let trust_file_path: Option<PathBuf> = if let Some(fp) = self
            .ssl_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if subcommand != P4ReadOnlySubcommand::Trust {
                let dir = tempfile::Builder::new()
                    .prefix("getter-p4-trust-")
                    .tempdir()
                    .map_err(|e| PerforceError::Io(format!("failed to create trust dir: {e}")))?;
                let trust_file = dir.path().join("p4trust");
                self.install_explicit_trust(&trust_file, fp)?;
                _trust_dir = Some(dir);
                Some(trust_file)
            } else {
                None
            }
        } else {
            None
        };

        let mut cmd = Command::new(&self.p4_bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        cmd.env("P4PORT", &self.p4port);
        if let Some(user) = self.username.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.env("P4USER", user);
        }
        if let Some(client) = self.client.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.env("P4CLIENT", client);
        }
        if self.unicode_server {
            cmd.env("P4CHARSET", "utf8");
        }
        if let Some(trust_path) = trust_file_path.as_deref() {
            cmd.env("P4TRUST", trust_path);
        }
        // Pass secret strictly via child env P4PASSWD, never via -P CLI argument.
        if let Some(secret) = self.explicit_secret.as_deref().filter(|s| !s.is_empty()) {
            cmd.env("P4PASSWD", secret);
        }

        if json_mode {
            cmd.arg("-Mj").arg("-z").arg("tag");
        }
        cmd.arg(subcommand.as_str());
        for a in args {
            cmd.arg(a);
        }

        run_command_with_timeout(cmd, timeout)
    }

    fn install_explicit_trust(
        &self,
        trust_file: &Path,
        fingerprint: &str,
    ) -> Result<(), PerforceError> {
        let fp = validate_clean_field("ssl_fingerprint", fingerprint)?;
        let mut cmd = Command::new(&self.p4_bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("P4PORT", &self.p4port)
            .env("P4TRUST", trust_file)
            .arg(P4ReadOnlySubcommand::Trust.as_str())
            .arg("-i")
            .arg(&fp);
        let _ = run_command_with_timeout(cmd, self.timeout)?;
        Ok(())
    }

    fn read_version_file_at(&self, version_file: &str, rev_spec: &str) -> Option<String> {
        let target = format!("{version_file}{rev_spec}");
        let output = self
            .run_p4(
                P4ReadOnlySubcommand::Print,
                &["-q", &target],
                false,
                self.timeout,
            )
            .ok()?;
        output
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(|s| s.chars().take(128).collect())
    }
}

fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<String, PerforceError> {
    let mut child = cmd
        .spawn()
        .map_err(|err| PerforceError::Cli(format!("failed to spawn p4 binary: {err}")))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PerforceError::Timeout(format!(
                        "p4 command exceeded {}s timeout",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                return Err(PerforceError::Cli(format!("failed waiting on p4: {err}")));
            }
        }
    };

    let stdout_bytes = stdout_thread.join().unwrap_or_default();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();

    if !status.success() {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_owned()
        } else {
            format!("p4 exited with status {status}")
        };
        return Err(PerforceError::Cli(detail));
    }
    Ok(stdout)
}

impl PerforceBackend for P4CliBackend {
    fn transport_name(&self) -> &'static str {
        "p4_cli"
    }

    fn test_connection(&self) -> Result<PerforceConnectionTestResult, PerforceError> {
        let stdout = self.run_p4(P4ReadOnlySubcommand::Info, &[], true, self.timeout)?;
        let records = parse_p4_json_lines(&stdout)?;
        let info = records.first();
        let server_address = info
            .and_then(|v| extract_str(v, &["serverAddress"]))
            .map(str::to_owned)
            .or_else(|| Some(self.p4port.clone()));
        let server_version = info
            .and_then(|v| extract_str(v, &["serverVersion"]))
            .map(str::to_owned);
        let user = info
            .and_then(|v| extract_str(v, &["userName"]))
            .map(str::to_owned)
            .or_else(|| self.username.clone());

        let authenticated = self
            .run_p4(
                P4ReadOnlySubcommand::Changes,
                &["-m", "1"],
                true,
                self.timeout,
            )
            .is_ok();

        Ok(PerforceConnectionTestResult {
            ok: true,
            transport_used: "p4_cli".to_owned(),
            server_address,
            server_version,
            user,
            authenticated,
            message: if authenticated {
                "Connected and authenticated via p4 CLI".to_owned()
            } else {
                "Connected to Perforce server via p4 CLI (not yet logged in; run 'p4 login' or bind a credential)".to_owned()
            },
        })
    }

    fn fetch_raw_records(
        &self,
        spec: &PerforceQuerySpec,
    ) -> Result<PerforceRawQueryResult, PerforceError> {
        let limit = spec.limit.clamp(1, MAX_CANDIDATE_LIMIT);
        let limit_str = limit.to_string();
        match spec.mode {
            PerforceTrackMode::File => {
                let depot_path =
                    validate_depot_path(spec.depot_path.as_deref().ok_or_else(|| {
                        PerforceError::InvalidParams("file mode requires 'depot_path'".to_owned())
                    })?)?;
                let fstat_records = self
                    .run_p4(
                        P4ReadOnlySubcommand::Fstat,
                        &["-Ol", &depot_path],
                        true,
                        self.timeout,
                    )
                    .ok()
                    .and_then(|s| parse_p4_json_lines(&s).ok())
                    .unwrap_or_default();
                let files_out = self.run_p4(
                    P4ReadOnlySubcommand::Files,
                    &["-a", "-m", &limit_str, &depot_path],
                    true,
                    self.timeout,
                )?;
                let mut file_records = parse_p4_json_lines(&files_out)?;
                if let Some(head) = fstat_records.first() {
                    let head_rev = extract_u64(head, &["headRev"]);
                    let head_size = head.get("fileSize").cloned();
                    let head_digest = head.get("digest").cloned();
                    for rec in &mut file_records {
                        if extract_u64(rec, &["rev"]) == head_rev {
                            if let Some(obj) = rec.as_object_mut() {
                                if let Some(ref sz) = head_size {
                                    obj.entry("fileSize").or_insert_with(|| sz.clone());
                                }
                                if let Some(ref dg) = head_digest {
                                    obj.entry("digest").or_insert_with(|| dg.clone());
                                }
                            }
                        }
                    }
                }
                Ok(PerforceRawQueryResult {
                    transport: "p4_cli".to_owned(),
                    source_id: self.source_id.clone(),
                    mode: "file".to_owned(),
                    depot_path: Some(depot_path),
                    artifact_path: None,
                    archive_zip: false,
                    limit,
                    records: file_records,
                    version_by_change: std::collections::BTreeMap::new(),
                    label_pins: std::collections::BTreeMap::new(),
                })
            }
            PerforceTrackMode::Changes => {
                let depot_path =
                    validate_depot_path(spec.depot_path.as_deref().ok_or_else(|| {
                        PerforceError::InvalidParams(
                            "changes mode requires 'depot_path'".to_owned(),
                        )
                    })?)?;
                let artifact_path = match spec.artifact_path.as_deref() {
                    Some(p) if !p.trim().is_empty() => validate_depot_path(p)?,
                    _ => depot_path.clone(),
                };
                let version_file = match spec.version_file.as_deref() {
                    Some(vf) if !vf.trim().is_empty() => Some(validate_depot_path(vf)?),
                    _ => None,
                };
                let stdout = self.run_p4(
                    P4ReadOnlySubcommand::Changes,
                    &["-s", "submitted", "-l", "-m", &limit_str, &depot_path],
                    true,
                    self.timeout,
                )?;
                let records = parse_p4_json_lines(&stdout)?;
                let mut version_by_change = std::collections::BTreeMap::new();
                if let Some(vf) = version_file.as_deref() {
                    for rec in records.iter().take(limit) {
                        if let Some(cl) = extract_u64(rec, &["change"]) {
                            if let Some(v) = self.read_version_file_at(vf, &format!("@{cl}")) {
                                version_by_change.insert(cl.to_string(), v);
                            }
                        }
                    }
                }
                Ok(PerforceRawQueryResult {
                    transport: "p4_cli".to_owned(),
                    source_id: self.source_id.clone(),
                    mode: "changes".to_owned(),
                    depot_path: Some(depot_path),
                    artifact_path: Some(artifact_path),
                    archive_zip: spec.archive_zip,
                    limit,
                    records,
                    version_by_change,
                    label_pins: std::collections::BTreeMap::new(),
                })
            }
            PerforceTrackMode::Labels => {
                let pattern = validate_label_pattern(spec.label_pattern.as_deref().unwrap_or("*"))?;
                let target_path = match spec.artifact_path.as_deref().or(spec.depot_path.as_deref())
                {
                    Some(p) if !p.trim().is_empty() => validate_depot_path(p)?,
                    _ => {
                        return Err(PerforceError::InvalidParams(
                            "labels mode requires 'artifact_path' or 'depot_path'".to_owned(),
                        ))
                    }
                };
                let stdout = self.run_p4(
                    P4ReadOnlySubcommand::Labels,
                    &["-t", "-e", &pattern, "-m", &limit_str],
                    true,
                    self.timeout,
                )?;
                let records = parse_p4_json_lines(&stdout)?;
                let mut label_pins = std::collections::BTreeMap::new();
                if !spec.archive_zip {
                    for rec in records.iter().take(limit) {
                        if let Some(label) = extract_str(rec, &["label"]) {
                            let query = format!("{target_path}@{label}");
                            if let Some(first) = self
                                .run_p4(
                                    P4ReadOnlySubcommand::Files,
                                    &["-m", "1", &query],
                                    true,
                                    self.timeout,
                                )
                                .ok()
                                .and_then(|out| parse_p4_json_lines(&out).ok())
                                .and_then(|recs| recs.into_iter().next())
                            {
                                if let Some(rev) = extract_u64(&first, &["rev"]) {
                                    let change = extract_u64(&first, &["change"]);
                                    label_pins.insert(
                                        label.to_owned(),
                                        PerforceLabelPin {
                                            pin: format!("#{rev}"),
                                            file_rev: Some(rev),
                                            change,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                Ok(PerforceRawQueryResult {
                    transport: "p4_cli".to_owned(),
                    source_id: self.source_id.clone(),
                    mode: "labels".to_owned(),
                    depot_path: spec.depot_path.clone(),
                    artifact_path: Some(target_path),
                    archive_zip: spec.archive_zip,
                    limit,
                    records,
                    version_by_change: std::collections::BTreeMap::new(),
                    label_pins,
                })
            }
        }
    }

    fn list_candidates(
        &self,
        spec: &PerforceQuerySpec,
    ) -> Result<Vec<PerforceCandidate>, PerforceError> {
        let limit = spec.limit.clamp(1, MAX_CANDIDATE_LIMIT);
        let limit_str = limit.to_string();

        match spec.mode {
            PerforceTrackMode::File => {
                let depot_path =
                    validate_depot_path(spec.depot_path.as_deref().ok_or_else(|| {
                        PerforceError::InvalidParams("file mode requires 'depot_path'".to_owned())
                    })?)?;
                let fstat_records = self
                    .run_p4(
                        P4ReadOnlySubcommand::Fstat,
                        &["-Ol", &depot_path],
                        true,
                        self.timeout,
                    )
                    .ok()
                    .and_then(|s| parse_p4_json_lines(&s).ok())
                    .unwrap_or_default();
                let files_out = self.run_p4(
                    P4ReadOnlySubcommand::Files,
                    &["-a", "-m", &limit_str, &depot_path],
                    true,
                    self.timeout,
                )?;
                let mut file_records = parse_p4_json_lines(&files_out)?;
                if let Some(head) = fstat_records.first() {
                    let head_rev = extract_u64(head, &["headRev"]);
                    let head_size = head.get("fileSize").cloned();
                    let head_digest = head.get("digest").cloned();
                    for rec in &mut file_records {
                        if extract_u64(rec, &["rev"]) == head_rev {
                            if let Some(obj) = rec.as_object_mut() {
                                if let Some(ref sz) = head_size {
                                    obj.entry("fileSize").or_insert_with(|| sz.clone());
                                }
                                if let Some(ref dg) = head_digest {
                                    obj.entry("digest").or_insert_with(|| dg.clone());
                                }
                            }
                        }
                    }
                }
                parse_p4_file_candidates(
                    &file_records,
                    &self.source_id,
                    PerforceTransportMode::P4Cli,
                    limit,
                )
            }
            PerforceTrackMode::Changes => {
                let depot_path =
                    validate_depot_path(spec.depot_path.as_deref().ok_or_else(|| {
                        PerforceError::InvalidParams(
                            "changes mode requires 'depot_path'".to_owned(),
                        )
                    })?)?;
                let artifact_path = match spec.artifact_path.as_deref() {
                    Some(p) if !p.trim().is_empty() => validate_depot_path(p)?,
                    _ => depot_path.clone(),
                };
                let version_file = match spec.version_file.as_deref() {
                    Some(vf) if !vf.trim().is_empty() => Some(validate_depot_path(vf)?),
                    _ => None,
                };
                let stdout = self.run_p4(
                    P4ReadOnlySubcommand::Changes,
                    &["-s", "submitted", "-l", "-m", &limit_str, &depot_path],
                    true,
                    self.timeout,
                )?;
                let records = parse_p4_json_lines(&stdout)?;
                parse_p4_change_candidates(
                    &records,
                    &self.source_id,
                    &artifact_path,
                    spec.archive_zip,
                    PerforceTransportMode::P4Cli,
                    limit,
                    |cl| {
                        version_file
                            .as_deref()
                            .and_then(|vf| self.read_version_file_at(vf, &format!("@{cl}")))
                    },
                )
            }
            PerforceTrackMode::Labels => {
                let pattern = validate_label_pattern(spec.label_pattern.as_deref().unwrap_or("*"))?;
                let target_path = match spec.artifact_path.as_deref().or(spec.depot_path.as_deref())
                {
                    Some(p) if !p.trim().is_empty() => validate_depot_path(p)?,
                    _ => {
                        return Err(PerforceError::InvalidParams(
                            "labels mode requires 'artifact_path' or 'depot_path'".to_owned(),
                        ))
                    }
                };
                let stdout = self.run_p4(
                    P4ReadOnlySubcommand::Labels,
                    &["-t", "-e", &pattern, "-m", &limit_str],
                    true,
                    self.timeout,
                )?;
                let records = parse_p4_json_lines(&stdout)?;
                parse_p4_label_candidates(
                    &records,
                    &self.source_id,
                    &target_path,
                    spec.archive_zip,
                    PerforceTransportMode::P4Cli,
                    limit,
                    |label| {
                        if spec.archive_zip {
                            return None;
                        }
                        let query = format!("{target_path}@{label}");
                        let out = self
                            .run_p4(
                                P4ReadOnlySubcommand::Files,
                                &["-m", "1", &query],
                                true,
                                self.timeout,
                            )
                            .ok()?;
                        let recs = parse_p4_json_lines(&out).ok()?;
                        let first = recs.first()?;
                        let rev = extract_u64(first, &["rev"])?;
                        let change = extract_u64(first, &["change"]);
                        Some((format!("#{rev}"), Some(rev), change))
                    },
                )
            }
        }
    }

    fn download_to_file(
        &self,
        depot_path: &str,
        revision_pin: &str,
        archive_zip: bool,
        dest: &Path,
    ) -> Result<PerforceDownloadMeta, PerforceError> {
        let path = validate_depot_path(depot_path)?;
        let pin = validate_revision_pin(revision_pin)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| PerforceError::Io(format!("failed to create download dir: {e}")))?;
        }

        if !archive_zip {
            let spec = format!("{path}{pin}");
            let dest_str = dest.to_str().ok_or_else(|| {
                PerforceError::Io("destination path is not valid UTF-8".to_owned())
            })?;
            self.run_p4(
                P4ReadOnlySubcommand::Print,
                &["-q", "-o", dest_str, &spec],
                false,
                DEFAULT_PRINT_TIMEOUT,
            )?;
            let bytes = fs::metadata(dest)
                .map_err(|e| PerforceError::Io(format!("failed to stat printed file: {e}")))?
                .len();
            return Ok(PerforceDownloadMeta {
                bytes,
                content_type: "application/octet-stream".to_owned(),
                is_https_or_tls: p4port_is_tls(&self.p4port),
            });
        }

        let list_spec = if path.ends_with("/...") || path.ends_with("...") {
            format!("{path}{pin}")
        } else {
            format!("{path}/...{pin}")
        };
        let list_out = self.run_p4(
            P4ReadOnlySubcommand::Files,
            &[&list_spec],
            true,
            self.timeout,
        )?;
        let records = parse_p4_json_lines(&list_out)?;
        let prefix = path
            .trim_end_matches("/...")
            .trim_end_matches("...")
            .trim_end_matches('/');

        let temp_dir = tempfile::Builder::new()
            .prefix("getter-p4-zip-")
            .tempdir()
            .map_err(|e| PerforceError::Io(format!("failed to create temp dir: {e}")))?;

        let zip_file = File::create(dest)
            .map_err(|e| PerforceError::Io(format!("failed to create zip file: {e}")))?;
        let mut zip_writer = zip::ZipWriter::new(zip_file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        for (idx, rec) in records.iter().enumerate() {
            let Some(df) = extract_str(rec, &["depotFile"]) else {
                continue;
            };
            if extract_str(rec, &["action"]).is_some_and(is_deleted_action) {
                continue;
            }
            let Some(rev) = extract_u64(rec, &["rev"]) else {
                continue;
            };
            let rel = df
                .strip_prefix(prefix)
                .unwrap_or(df)
                .trim_start_matches('/');
            if rel.is_empty() || rel.split('/').any(|s| s == "..") {
                continue;
            }
            let tmp_item = temp_dir.path().join(format!("item_{idx}"));
            let tmp_str = tmp_item
                .to_str()
                .ok_or_else(|| PerforceError::Io("temp file path is not valid UTF-8".to_owned()))?;
            let item_spec = format!("{df}#{rev}");
            self.run_p4(
                P4ReadOnlySubcommand::Print,
                &["-q", "-o", tmp_str, &item_spec],
                false,
                DEFAULT_PRINT_TIMEOUT,
            )?;
            let data = fs::read(&tmp_item)
                .map_err(|e| PerforceError::Io(format!("failed to read printed item: {e}")))?;
            zip_writer
                .start_file(rel, options)
                .map_err(|e| PerforceError::Io(format!("failed to start zip entry: {e}")))?;
            zip_writer
                .write_all(&data)
                .map_err(|e| PerforceError::Io(format!("failed to write zip entry: {e}")))?;
            let _ = fs::remove_file(&tmp_item);
        }
        zip_writer
            .finish()
            .map_err(|e| PerforceError::Io(format!("failed to finalize zip archive: {e}")))?;

        let bytes = fs::metadata(dest)
            .map_err(|e| PerforceError::Io(format!("failed to stat zip archive: {e}")))?
            .len();
        Ok(PerforceDownloadMeta {
            bytes,
            content_type: "application/zip".to_owned(),
            is_https_or_tls: p4port_is_tls(&self.p4port),
        })
    }
}

// ============================================================================
// SwarmHttpBackend (Perforce Swarm / P4 Code Review v11 API)
// ============================================================================

/// Parsed HTTP origin (scheme://host:port) for strict cross-origin credential guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl SwarmOrigin {
    pub fn parse(url: &str) -> Option<Self> {
        let uri: ureq::http::Uri = url.trim().parse().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let host = uri.host()?.trim().to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        Some(Self { scheme, host, port })
    }
}

/// Returns true iff request_url shares the exact same scheme, host, and port
/// as base_origin, so Swarm Basic Auth credentials may be attached.
pub fn swarm_credentials_allowed_for_url(base_origin: &SwarmOrigin, request_url: &str) -> bool {
    SwarmOrigin::parse(request_url).is_some_and(|target| &target == base_origin)
}

fn resolve_redirect_url(current_url: &str, location: &str) -> Result<String, PerforceError> {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_owned());
    }
    let origin = SwarmOrigin::parse(current_url).ok_or_else(|| {
        PerforceError::Http(format!(
            "cannot resolve redirect from invalid URL '{current_url}'"
        ))
    })?;
    let default_port = if origin.scheme == "https" { 443 } else { 80 };
    let authority = if origin.port == default_port {
        origin.host
    } else {
        format!("{}:{}", origin.host, origin.port)
    };
    if loc.starts_with('/') {
        Ok(format!("{}://{}{}", origin.scheme, authority, loc))
    } else {
        Ok(format!("{}://{}/{}", origin.scheme, authority, loc))
    }
}

/// Parses Swarm v11 GET /api/v11/files/{b64} JSON into update candidates.
pub fn parse_swarm_file_json(
    body: &Value,
    depot_path: &str,
    source_id: &str,
    limit: usize,
) -> Result<Vec<PerforceCandidate>, PerforceError> {
    let data = body.get("data").unwrap_or(body);
    let mut out = Vec::new();

    if let Some(revs) = data.get("revisions").and_then(Value::as_array) {
        for rec in revs {
            let action = extract_str(rec, &["action"]).map(str::to_owned);
            if action.as_deref().is_some_and(is_deleted_action) {
                continue;
            }
            let Some(rev) = extract_u64(rec, &["rev", "revision", "headRev"]) else {
                continue;
            };
            let change = extract_u64(rec, &["change", "changelist", "headChange"]);
            let size = extract_u64(rec, &["fileSize", "size"]);
            let digest = extract_str(rec, &["digest"]).map(str::to_owned);
            let published_at = extract_i64(rec, &["time", "headTime"]);
            let changelog = extract_str(rec, &["desc", "description"]).map(str::to_owned);
            let revision_pin = format!("#{rev}");
            let version = match change {
                Some(cl) => format!("#{rev} (CL {cl})"),
                None => format!("#{rev}"),
            };
            let file_name = default_file_name_for_path(depot_path, &revision_pin, false);
            let download_url = build_perforce_download_url(
                source_id,
                depot_path,
                &revision_pin,
                false,
                PerforceTransportMode::Swarm,
                Some(&file_name),
            )?;
            out.push(PerforceCandidate {
                version,
                revision_pin,
                change,
                file_rev: Some(rev),
                changelog,
                file_name,
                download_url,
                size,
                digest,
                action,
                published_at,
            });
            if out.len() >= limit {
                break;
            }
        }
        return Ok(out);
    }

    let file_obj = data.get("file").unwrap_or(data);
    let action = extract_str(file_obj, &["headAction", "action"]).map(str::to_owned);
    if action.as_deref().is_some_and(is_deleted_action) {
        return Ok(Vec::new());
    }
    if let Some(rev) = extract_u64(file_obj, &["headRev", "rev", "revision"]) {
        let change = extract_u64(file_obj, &["headChange", "change", "changelist"]);
        let size = extract_u64(file_obj, &["fileSize", "size"]);
        let digest = extract_str(file_obj, &["digest"]).map(str::to_owned);
        let published_at = extract_i64(file_obj, &["headTime", "time"]);
        let revision_pin = format!("#{rev}");
        let version = match change {
            Some(cl) => format!("#{rev} (CL {cl})"),
            None => format!("#{rev}"),
        };
        let file_name = default_file_name_for_path(depot_path, &revision_pin, false);
        let download_url = build_perforce_download_url(
            source_id,
            depot_path,
            &revision_pin,
            false,
            PerforceTransportMode::Swarm,
            Some(&file_name),
        )?;
        out.push(PerforceCandidate {
            version,
            revision_pin,
            change,
            file_rev: Some(rev),
            changelog: None,
            file_name,
            download_url,
            size,
            digest,
            action,
            published_at,
        });
    }
    Ok(out)
}

/// Parses Swarm v11 GET /api/v11/changes JSON into update candidates.
pub fn parse_swarm_changes_json<F>(
    body: &Value,
    source_id: &str,
    artifact_path: &str,
    archive_zip: bool,
    limit: usize,
    mut read_version_at_change: F,
) -> Result<Vec<PerforceCandidate>, PerforceError>
where
    F: FnMut(u64) -> Option<String>,
{
    let data = body.get("data").unwrap_or(body);
    let changes = data
        .get("changes")
        .and_then(Value::as_array)
        .or_else(|| body.get("changes").and_then(Value::as_array))
        .ok_or_else(|| {
            PerforceError::Http("Swarm changes response missing 'changes' array".to_owned())
        })?;

    let mut out = Vec::new();
    for ch in changes {
        let Some(cl) = extract_u64(ch, &["id", "change"]) else {
            continue;
        };
        let desc = extract_str(ch, &["desc", "description"]).map(str::to_owned);
        let published_at = extract_i64(ch, &["time"]);
        let revision_pin = format!("@{cl}");
        let version = read_version_at_change(cl)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("CL {cl}"));
        let file_name = default_file_name_for_path(artifact_path, &revision_pin, archive_zip);
        let download_url = build_perforce_download_url(
            source_id,
            artifact_path,
            &revision_pin,
            archive_zip,
            PerforceTransportMode::Swarm,
            Some(&file_name),
        )?;
        out.push(PerforceCandidate {
            version,
            revision_pin,
            change: Some(cl),
            file_rev: None,
            changelog: desc,
            file_name,
            download_url,
            size: None,
            digest: None,
            action: None,
            published_at,
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// Swarm / P4 Code Review HTTP v11 API backend.
pub struct SwarmHttpBackend {
    base_url: String,
    base_origin: SwarmOrigin,
    source_id: String,
    basic_auth_header: Option<String>,
    username: Option<String>,
    agent: ureq::Agent,
}

impl SwarmHttpBackend {
    pub fn new(
        config: &PerforceConnectionConfig,
        explicit_secret: Option<String>,
    ) -> Result<Self, PerforceError> {
        let raw_url = config.swarm_url.as_deref().ok_or_else(|| {
            PerforceError::Config("swarm transport requires 'swarm_url'".to_owned())
        })?;
        let base_url = validate_swarm_url(raw_url)?;
        let base_origin = SwarmOrigin::parse(&base_url).ok_or_else(|| {
            PerforceError::InvalidParams(format!("invalid swarm_url origin: '{base_url}'"))
        })?;
        let source_id = config
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("perforce")
            .to_owned();
        let basic_auth_header = match (
            config
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            explicit_secret.as_deref().filter(|s| !s.is_empty()),
        ) {
            (Some(user), Some(secret)) => {
                let encoded = base64_encode_standard(format!("{user}:{secret}").as_bytes());
                Some(format!("Basic {encoded}"))
            }
            _ => None,
        };
        let agent = getter_http_agent(Some(DEFAULT_HTTP_TIMEOUT));
        Ok(Self {
            base_url,
            base_origin,
            source_id,
            basic_auth_header,
            username: config.username.clone(),
            agent,
        })
    }

    /// Performs a GET request following up to MAX_REDIRECTS redirects while
    /// strictly stripping Basic Auth credentials if any hop leaves self.base_origin.
    fn get_bytes_with_origin_guard(
        &self,
        start_url: &str,
    ) -> Result<(Vec<u8>, String, bool), PerforceError> {
        let mut current = start_url.to_owned();
        let mut all_https = current.starts_with("https://");
        let mut auth_still_allowed = true;

        for _ in 0..=MAX_REDIRECTS {
            let send_auth = auth_still_allowed
                && swarm_credentials_allowed_for_url(&self.base_origin, &current);
            if !send_auth {
                auth_still_allowed = false;
            }
            let mut req = self
                .agent
                .get(&current)
                .config()
                .max_redirects(0)
                .http_status_as_error(false)
                .build()
                .header("Accept", "application/json, */*");
            if send_auth {
                if let Some(ref auth) = self.basic_auth_header {
                    req = req.header("Authorization", auth);
                }
            }

            let resp = req
                .call()
                .map_err(|err| PerforceError::Http(format!("Swarm request failed: {err}")))?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        PerforceError::Http(format!(
                            "Swarm redirect ({status}) missing Location header"
                        ))
                    })?;
                current = resolve_redirect_url(&current, loc)?;
                all_https = all_https && current.starts_with("https://");
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(PerforceError::Http(format!(
                    "Swarm HTTP {status} for {current}"
                )));
            }
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_owned();
            let mut bytes = Vec::new();
            resp.into_body()
                .into_reader()
                .read_to_end(&mut bytes)
                .map_err(|e| PerforceError::Http(format!("failed reading Swarm body: {e}")))?;
            return Ok((bytes, content_type, all_https));
        }

        Err(PerforceError::Http(
            "Swarm request exceeded maximum redirects".to_owned(),
        ))
    }

    fn get_json(&self, path_and_query: &str) -> Result<Value, PerforceError> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let (bytes, _, _) = self.get_bytes_with_origin_guard(&url)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| PerforceError::Http(format!("invalid JSON from Swarm API: {e}")))
    }

    fn fetch_file_content(
        &self,
        depot_path: &str,
        rev_pin: &str,
    ) -> Result<(Vec<u8>, String, bool), PerforceError> {
        let b64 = base64_encode_urlsafe_nopad(depot_path.as_bytes());
        let meta = self.get_json(&format!(
            "/api/v11/files/{b64}?version={}",
            percent_encode(rev_pin)
        ))?;
        let data = meta.get("data").unwrap_or(&meta);
        let file_obj = data.get("file").unwrap_or(data);
        if let Some(link) = extract_str(file_obj, &["contentLink", "downloadLink"]) {
            let resolved = resolve_redirect_url(&self.base_url, link)?;
            return self.get_bytes_with_origin_guard(&resolved);
        }
        let fallback_url = format!(
            "{}/files/{}?v={}",
            self.base_url,
            depot_path.trim_start_matches("//"),
            percent_encode(rev_pin)
        );
        self.get_bytes_with_origin_guard(&fallback_url)
    }

    fn read_version_file_at(&self, version_file: &str, rev_spec: &str) -> Option<String> {
        let (bytes, _, _) = self.fetch_file_content(version_file, rev_spec).ok()?;
        let text = String::from_utf8_lossy(&bytes);
        text.lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(|s| s.chars().take(128).collect())
    }
}

impl PerforceBackend for SwarmHttpBackend {
    fn transport_name(&self) -> &'static str {
        "swarm"
    }

    fn test_connection(&self) -> Result<PerforceConnectionTestResult, PerforceError> {
        let resp = self.get_json("/api/v11/projects?fields=id,name")?;
        let project_count = resp
            .get("data")
            .and_then(|d| d.get("projects"))
            .and_then(Value::as_array)
            .or_else(|| resp.get("projects").and_then(Value::as_array))
            .map(|a| a.len())
            .unwrap_or(0);
        Ok(PerforceConnectionTestResult {
            ok: true,
            transport_used: "swarm".to_owned(),
            server_address: Some(self.base_url.clone()),
            server_version: Some("Swarm API v11".to_owned()),
            user: self.username.clone(),
            authenticated: self.basic_auth_header.is_some(),
            message: format!(
                "Connected to Swarm API v11 at {} ({project_count} visible projects)",
                self.base_url
            ),
        })
    }

    fn fetch_raw_records(
        &self,
        spec: &PerforceQuerySpec,
    ) -> Result<PerforceRawQueryResult, PerforceError> {
        let limit = spec.limit.clamp(1, MAX_CANDIDATE_LIMIT);
        match spec.mode {
            PerforceTrackMode::File => {
                let depot_path = validate_depot_path(spec.depot_path.as_deref().ok_or_else(
                    || PerforceError::InvalidParams("file mode requires 'depot_path'".to_owned()),
                )?)?;
                let b64 = base64_encode_urlsafe_nopad(depot_path.as_bytes());
                let body = self.get_json(&format!("/api/v11/files/{b64}"))?;
                let data = body.get("data").unwrap_or(&body);
                let records = if let Some(revs) = data.get("revisions").and_then(Value::as_array) {
                    revs.clone()
                } else {
                    vec![data.get("file").unwrap_or(data).clone()]
                };
                Ok(PerforceRawQueryResult {
                    transport: "swarm".to_owned(),
                    source_id: self.source_id.clone(),
                    mode: "file".to_owned(),
                    depot_path: Some(depot_path),
                    artifact_path: None,
                    archive_zip: false,
                    limit,
                    records,
                    version_by_change: std::collections::BTreeMap::new(),
                    label_pins: std::collections::BTreeMap::new(),
                })
            }
            PerforceTrackMode::Changes => {
                let depot_path = validate_depot_path(spec.depot_path.as_deref().ok_or_else(
                    || {
                        PerforceError::InvalidParams(
                            "changes mode requires 'depot_path'".to_owned(),
                        )
                    },
                )?)?;
                let artifact_path = match spec.artifact_path.as_deref() {
                    Some(p) if !p.trim().is_empty() => validate_depot_path(p)?,
                    _ => depot_path.clone(),
                };
                let version_file = match spec.version_file.as_deref() {
                    Some(vf) if !vf.trim().is_empty() => Some(validate_depot_path(vf)?),
                    _ => None,
                };
                let root_path = depot_path
                    .trim_end_matches("/...")
                    .trim_end_matches("...");
                let body = self.get_json(&format!(
                    "/api/v11/changes?pending=false&max={limit}&rootPath={}",
                    percent_encode(root_path)
                ))?;
                let data = body.get("data").unwrap_or(&body);
                let records = data
                    .get("changes")
                    .and_then(Value::as_array)
                    .or_else(|| body.get("changes").and_then(Value::as_array))
                    .cloned()
                    .ok_or_else(|| {
                        PerforceError::Http(
                            "Swarm changes response missing 'changes' array".to_owned(),
                        )
                    })?;
                let mut version_by_change = std::collections::BTreeMap::new();
                if let Some(vf) = version_file.as_deref() {
                    for ch in records.iter().take(limit) {
                        if let Some(cl) = extract_u64(ch, &["id", "change"]) {
                            if let Some(v) = self.read_version_file_at(vf, &format!("@{cl}")) {
                                version_by_change.insert(cl.to_string(), v);
                            }
                        }
                    }
                }
                Ok(PerforceRawQueryResult {
                    transport: "swarm".to_owned(),
                    source_id: self.source_id.clone(),
                    mode: "changes".to_owned(),
                    depot_path: Some(depot_path),
                    artifact_path: Some(artifact_path),
                    archive_zip: spec.archive_zip,
                    limit,
                    records,
                    version_by_change,
                    label_pins: std::collections::BTreeMap::new(),
                })
            }
            PerforceTrackMode::Labels => Err(PerforceError::Unsupported(
                "Swarm v11 API does not expose label listing; use the p4 CLI transport or switch tracking mode to 'changes' or 'file'"
                    .to_owned(),
            )),
        }
    }

    fn list_candidates(
        &self,
        spec: &PerforceQuerySpec,
    ) -> Result<Vec<PerforceCandidate>, PerforceError> {
        let limit = spec.limit.clamp(1, MAX_CANDIDATE_LIMIT);
        match spec.mode {
            PerforceTrackMode::File => {
                let depot_path = validate_depot_path(spec.depot_path.as_deref().ok_or_else(
                    || PerforceError::InvalidParams("file mode requires 'depot_path'".to_owned()),
                )?)?;
                let b64 = base64_encode_urlsafe_nopad(depot_path.as_bytes());
                let body = self.get_json(&format!("/api/v11/files/{b64}"))?;
                parse_swarm_file_json(&body, &depot_path, &self.source_id, limit)
            }
            PerforceTrackMode::Changes => {
                let depot_path = validate_depot_path(spec.depot_path.as_deref().ok_or_else(
                    || {
                        PerforceError::InvalidParams(
                            "changes mode requires 'depot_path'".to_owned(),
                        )
                    },
                )?)?;
                let artifact_path = match spec.artifact_path.as_deref() {
                    Some(p) if !p.trim().is_empty() => validate_depot_path(p)?,
                    _ => depot_path.clone(),
                };
                let version_file = match spec.version_file.as_deref() {
                    Some(vf) if !vf.trim().is_empty() => Some(validate_depot_path(vf)?),
                    _ => None,
                };
                let root_path = depot_path
                    .trim_end_matches("/...")
                    .trim_end_matches("...");
                let body = self.get_json(&format!(
                    "/api/v11/changes?pending=false&max={limit}&rootPath={}",
                    percent_encode(root_path)
                ))?;
                parse_swarm_changes_json(
                    &body,
                    &self.source_id,
                    &artifact_path,
                    spec.archive_zip,
                    limit,
                    |cl| {
                        version_file
                            .as_deref()
                            .and_then(|vf| self.read_version_file_at(vf, &format!("@{cl}")))
                    },
                )
            }
            PerforceTrackMode::Labels => Err(PerforceError::Unsupported(
                "Swarm v11 API does not expose label listing; use the p4 CLI transport or switch tracking mode to 'changes' or 'file'"
                    .to_owned(),
            )),
        }
    }

    fn download_to_file(
        &self,
        depot_path: &str,
        revision_pin: &str,
        archive_zip: bool,
        dest: &Path,
    ) -> Result<PerforceDownloadMeta, PerforceError> {
        let path = validate_depot_path(depot_path)?;
        let pin = validate_revision_pin(revision_pin)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| PerforceError::Io(format!("failed to create download dir: {e}")))?;
        }

        if !archive_zip {
            let (bytes, content_type, all_https) = self.fetch_file_content(&path, &pin)?;
            fs::write(dest, &bytes)
                .map_err(|e| PerforceError::Io(format!("failed writing Swarm download: {e}")))?;
            return Ok(PerforceDownloadMeta {
                bytes: bytes.len() as u64,
                content_type,
                is_https_or_tls: all_https,
            });
        }

        let change_id = pin
            .strip_prefix('@')
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| {
                PerforceError::Unsupported(
                    "Swarm archive_zip download requires a changelist pin (@<change>)".to_owned(),
                )
            })?;
        let files_json = self.get_json(&format!("/api/v11/changes/{change_id}/files"))?;
        let data = files_json.get("data").unwrap_or(&files_json);
        let files = data.get("files").and_then(Value::as_array).ok_or_else(|| {
            PerforceError::Http("Swarm change files response missing 'files' array".to_owned())
        })?;

        let prefix = path
            .trim_end_matches("/...")
            .trim_end_matches("...")
            .trim_end_matches('/');
        let zip_file = File::create(dest)
            .map_err(|e| PerforceError::Io(format!("failed to create zip file: {e}")))?;
        let mut zip_writer = zip::ZipWriter::new(zip_file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let mut all_https = self.base_url.starts_with("https://");

        for entry in files {
            let Some(df) = extract_str(entry, &["depotFile", "file"]) else {
                continue;
            };
            if !df.starts_with(prefix) {
                continue;
            }
            if extract_str(entry, &["action"]).is_some_and(is_deleted_action) {
                continue;
            }
            let rel = df
                .strip_prefix(prefix)
                .unwrap_or(df)
                .trim_start_matches('/');
            if rel.is_empty() || rel.split('/').any(|s| s == "..") {
                continue;
            }
            let item_pin = extract_u64(entry, &["rev"])
                .map(|r| format!("#{r}"))
                .unwrap_or_else(|| pin.clone());
            let (data_bytes, _, hop_https) = self.fetch_file_content(df, &item_pin)?;
            all_https = all_https && hop_https;
            zip_writer
                .start_file(rel, options)
                .map_err(|e| PerforceError::Io(format!("failed to start zip entry: {e}")))?;
            zip_writer
                .write_all(&data_bytes)
                .map_err(|e| PerforceError::Io(format!("failed to write zip entry: {e}")))?;
        }
        zip_writer
            .finish()
            .map_err(|e| PerforceError::Io(format!("failed to finalize zip archive: {e}")))?;
        let bytes = fs::metadata(dest)
            .map_err(|e| PerforceError::Io(format!("failed to stat zip archive: {e}")))?
            .len();
        Ok(PerforceDownloadMeta {
            bytes,
            content_type: "application/zip".to_owned(),
            is_https_or_tls: all_https,
        })
    }
}

// ============================================================================
// Backend auto-selection & credential resolution
// ============================================================================

/// Resolves the path to the p4 CLI binary if available.
pub fn find_p4_binary(explicit_path: Option<&str>) -> Option<PathBuf> {
    if let Some(custom) = explicit_path.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Some(p);
        }
        return which::which(custom).ok();
    }
    which::which("p4").ok()
}

/// Decides which backend transport to use for config.
///
/// - P4Cli: requires p4port and an available p4 binary.
/// - Swarm: requires swarm_url.
/// - Auto: prefers P4Cli when p4port is configured and p4 is available
///   on the host (reusing 'p4 login' automatically); otherwise falls back to
///   Swarm when swarm_url is configured.
pub fn resolve_transport_choice(
    config: &PerforceConnectionConfig,
    p4_available: bool,
) -> Result<PerforceTransportMode, PerforceError> {
    let has_p4port = config
        .p4port
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_swarm = config
        .swarm_url
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    match config.transport {
        PerforceTransportMode::P4Cli => {
            if !has_p4port {
                return Err(PerforceError::Config(
                    "p4_cli transport requires 'p4port'".to_owned(),
                ));
            }
            if !p4_available {
                return Err(PerforceError::Config(
                    "p4 CLI binary not found (install official 'p4' CLI or configure 'p4_path')"
                        .to_owned(),
                ));
            }
            Ok(PerforceTransportMode::P4Cli)
        }
        PerforceTransportMode::Swarm => {
            if !has_swarm {
                return Err(PerforceError::Config(
                    "swarm transport requires 'swarm_url'".to_owned(),
                ));
            }
            Ok(PerforceTransportMode::Swarm)
        }
        PerforceTransportMode::Auto => {
            if has_p4port && p4_available {
                Ok(PerforceTransportMode::P4Cli)
            } else if has_swarm {
                Ok(PerforceTransportMode::Swarm)
            } else if has_p4port {
                Err(PerforceError::Config(
                    "p4 CLI binary not found on PATH and no 'swarm_url' fallback is configured"
                        .to_owned(),
                ))
            } else {
                Err(PerforceError::Config(
                    "Perforce source requires at least 'p4port' or 'swarm_url'".to_owned(),
                ))
            }
        }
    }
}

/// Resolves a PerforceConnectionConfig by merging a registered provider_instances
/// entry (if source_id is present) with any explicit inline overrides.
pub fn resolve_connection_config(
    data_dir: Option<&Path>,
    inline: &PerforceConnectionConfig,
) -> Result<PerforceConnectionConfig, PerforceError> {
    let mut cfg = inline.clone();
    if let (Some(dir), Some(sid)) = (
        data_dir,
        inline
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        if let Ok(Some(inst)) = provider_instances::find_instance(dir, sid) {
            if inst.provider_id != "perforce" {
                return Err(PerforceError::Config(format!(
                    "provider instance '{sid}' is '{}', not 'perforce'",
                    inst.provider_id
                )));
            }
            if cfg.p4port.is_none() {
                cfg.p4port = inst.p4port;
            }
            if cfg.swarm_url.is_none() {
                cfg.swarm_url = inst.swarm_url;
            }
            if cfg.username.is_none() {
                cfg.username = inst.username;
            }
            if !cfg.unicode_server {
                cfg.unicode_server = inst.unicode_server.unwrap_or(false);
            }
            if cfg.client.is_none() {
                cfg.client = inst.client;
            }
            if cfg.ssl_fingerprint.is_none() {
                cfg.ssl_fingerprint = inst.ssl_fingerprint;
            }
            if cfg.p4_path.is_none() {
                cfg.p4_path = inst.p4_path;
            }
        }
    }
    Ok(cfg)
}

/// Builds the selected [PerforceBackend] for a resolved configuration.
pub fn build_backend(
    data_dir: Option<&Path>,
    inline: &PerforceConnectionConfig,
) -> Result<Box<dyn PerforceBackend>, PerforceError> {
    let mut cfg = resolve_connection_config(data_dir, inline)?;

    // Only resolve a credential explicitly bound to this exact source_id (NEVER "all").
    let (explicit_secret, cred_username) = match (data_dir, cfg.source_id.as_deref()) {
        (Some(dir), Some(sid)) if !sid.trim().is_empty() => {
            match credentials_registry::resolve_exact_source_secret(dir, sid) {
                Some((_cred_id, secret, user_hint)) => (Some(secret), user_hint),
                None => (None, None),
            }
        }
        _ => (None, None),
    };
    if cfg.username.is_none() {
        cfg.username = cred_username;
    }

    let p4_bin = find_p4_binary(cfg.p4_path.as_deref());
    let chosen = resolve_transport_choice(&cfg, p4_bin.is_some())?;
    match chosen {
        PerforceTransportMode::P4Cli => {
            let bin = p4_bin
                .ok_or_else(|| PerforceError::Config("p4 CLI binary not found".to_owned()))?;
            Ok(Box::new(P4CliBackend::new(&cfg, bin, explicit_secret)?))
        }
        PerforceTransportMode::Swarm => Ok(Box::new(SwarmHttpBackend::new(&cfg, explicit_secret)?)),
        PerforceTransportMode::Auto => unreachable!(),
    }
}

// ============================================================================
// Lua package script generation & JSON-RPC handlers (perforce.*)
// ============================================================================

fn lua_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Renders a clean version.lua script using luaclass.perforce.
pub fn render_perforce_package_lua(
    source_id: &str,
    spec: &PerforceQuerySpec,
    transport: PerforceTransportMode,
) -> String {
    let mut lines = vec![
        "#!/bin/upa-lua v1".to_owned(),
        "local perforce = require(\"luaclass.perforce\")".to_owned(),
        String::new(),
        "return perforce.package({".to_owned(),
        format!("  source_id = {},", lua_quote(source_id)),
        format!("  mode = {},", lua_quote(spec.mode.as_str())),
    ];
    if let Some(ref name) = spec.name {
        if !name.trim().is_empty() {
            lines.push(format!("  name = {},", lua_quote(name.trim())));
        }
    }
    if let Some(ref dp) = spec.depot_path {
        if !dp.trim().is_empty() {
            lines.push(format!("  depot_path = {},", lua_quote(dp.trim())));
        }
    }
    if let Some(ref ap) = spec.artifact_path {
        if !ap.trim().is_empty() {
            lines.push(format!("  artifact_path = {},", lua_quote(ap.trim())));
        }
    }
    if let Some(ref vf) = spec.version_file {
        if !vf.trim().is_empty() {
            lines.push(format!("  version_file = {},", lua_quote(vf.trim())));
        }
    }
    if let Some(ref lp) = spec.label_pattern {
        if !lp.trim().is_empty() {
            lines.push(format!("  label_pattern = {},", lua_quote(lp.trim())));
        }
    }
    if spec.archive_zip {
        lines.push("  archive_zip = true,".to_owned());
    }
    if transport != PerforceTransportMode::Auto {
        lines.push(format!("  transport = {},", lua_quote(transport.as_str())));
    }
    if spec.limit != DEFAULT_CANDIDATE_LIMIT {
        lines.push(format!(
            "  limit = {},",
            spec.limit.clamp(1, MAX_CANDIDATE_LIMIT)
        ));
    }
    lines.push("})".to_owned());
    lines.push(String::new());
    lines.join("\n")
}

fn sanitize_package_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "perforce-package".to_owned()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn derive_package_id(
    explicit: Option<&str>,
    name: Option<&str>,
    depot_path: Option<&str>,
) -> String {
    if let Some(pkg) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        if pkg.contains('/') {
            return pkg.to_owned();
        }
        return format!("perforce/{}", sanitize_package_slug(pkg));
    }
    let base = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            depot_path.and_then(|p| {
                p.trim_end_matches("/...")
                    .trim_end_matches("...")
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
            })
        })
        .unwrap_or("package");
    format!("perforce/{}", sanitize_package_slug(base))
}

fn parse_conn_from_params(params: &Value) -> Result<PerforceConnectionConfig, PerforceError> {
    let transport = PerforceTransportMode::parse(params.get("transport").and_then(Value::as_str))?;
    Ok(PerforceConnectionConfig {
        source_id: params
            .get("source_id")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        p4port: params
            .get("p4port")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        swarm_url: params
            .get("swarm_url")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        username: params
            .get("username")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        unicode_server: params
            .get("unicode_server")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        client: params
            .get("client")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        ssl_fingerprint: params
            .get("ssl_fingerprint")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        p4_path: params
            .get("p4_path")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        transport,
    })
}

fn parse_query_from_params(params: &Value) -> Result<PerforceQuerySpec, PerforceError> {
    let mode = PerforceTrackMode::parse(params.get("mode").and_then(Value::as_str))?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, MAX_CANDIDATE_LIMIT))
        .unwrap_or(DEFAULT_CANDIDATE_LIMIT);
    Ok(PerforceQuerySpec {
        mode,
        depot_path: params
            .get("depot_path")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        artifact_path: params
            .get("artifact_path")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        version_file: params
            .get("version_file")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        label_pattern: params
            .get("label_pattern")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        archive_zip: params
            .get("archive_zip")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        limit,
        name: params
            .get("name")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
    })
}

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": { "code": code, "message": message },
    })
    .to_string()
}

/// Dispatches perforce.* JSON-RPC requests:
/// - perforce.test_connection
/// - perforce.preview_package
/// - perforce.save_package
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_error(None, -32700, "invalid JSON-RPC request");
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "perforce.test_connection" => {
            let conn = match parse_conn_from_params(&params) {
                Ok(c) => c,
                Err(e) => return rpc_error(id, -32602, &e.to_string()),
            };
            let backend = match build_backend(Some(data_dir), &conn) {
                Ok(b) => b,
                Err(e) => return rpc_error(id, -32020, &e.to_string()),
            };
            match backend.test_connection() {
                Ok(res) => rpc_result(id, serde_json::to_value(res).unwrap_or_else(|_| json!({}))),
                Err(e) => rpc_error(id, -32020, &e.to_string()),
            }
        }
        "perforce.preview_package" => {
            let conn = match parse_conn_from_params(&params) {
                Ok(c) => c,
                Err(e) => return rpc_error(id, -32602, &e.to_string()),
            };
            let spec = match parse_query_from_params(&params) {
                Ok(s) => s,
                Err(e) => return rpc_error(id, -32602, &e.to_string()),
            };
            let source_id = conn
                .source_id
                .clone()
                .unwrap_or_else(|| "perforce".to_owned());
            let package_id = derive_package_id(
                params.get("package_id").and_then(Value::as_str),
                spec.name.as_deref(),
                spec.artifact_path.as_deref().or(spec.depot_path.as_deref()),
            );
            let lua_script = render_perforce_package_lua(&source_id, &spec, conn.transport);
            let dry_run = params
                .get("skip_fetch")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if dry_run {
                return rpc_result(
                    id,
                    json!({
                        "package_id": package_id,
                        "source_id": source_id,
                        "name": spec.name.clone().unwrap_or_else(|| package_id.clone()),
                        "lua_script": lua_script,
                        "candidates": [],
                    }),
                );
            }
            let backend = match build_backend(Some(data_dir), &conn) {
                Ok(b) => b,
                Err(e) => return rpc_error(id, -32020, &e.to_string()),
            };
            let transport_used = backend.transport_name().to_owned();
            match backend.list_candidates(&spec) {
                Ok(candidates) => rpc_result(
                    id,
                    json!({
                        "package_id": package_id,
                        "source_id": source_id,
                        "name": spec.name.clone().unwrap_or_else(|| package_id.clone()),
                        "transport_used": transport_used,
                        "lua_script": lua_script,
                        "candidates": candidates,
                    }),
                ),
                Err(e) => rpc_error(id, -32020, &e.to_string()),
            }
        }
        "perforce.save_package" => {
            let conn = match parse_conn_from_params(&params) {
                Ok(c) => c,
                Err(e) => return rpc_error(id, -32602, &e.to_string()),
            };
            let spec = match parse_query_from_params(&params) {
                Ok(s) => s,
                Err(e) => return rpc_error(id, -32602, &e.to_string()),
            };
            let Some(source_id) = conn.source_id.clone() else {
                return rpc_error(id, -32602, "perforce.save_package requires 'source_id'");
            };
            let package_id = derive_package_id(
                params.get("package_id").and_then(Value::as_str),
                spec.name.as_deref(),
                spec.artifact_path.as_deref().or(spec.depot_path.as_deref()),
            );
            if package_id
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return rpc_error(id, -32602, "invalid 'package_id'");
            }
            let lua_script = render_perforce_package_lua(&source_id, &spec, conn.transport);
            let repo_root = crate::autogen::default_autogen_repo_path(data_dir);
            let pkg_dir = repo_root.join(&package_id);
            if let Err(err) = fs::create_dir_all(&pkg_dir) {
                return rpc_error(
                    id,
                    -32020,
                    &format!("failed to create package directory: {err}"),
                );
            }
            let display_name = spec
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&package_id);
            let metadata_json = json!({
                "type": "generic",
                "display_name": display_name,
                "lua": {
                    "9999.lua": {
                        "permission": []
                    }
                }
            });
            let metadata_path = pkg_dir.join("metadata.jsonc");
            if let Err(err) = fs::write(
                &metadata_path,
                serde_json::to_string_pretty(&metadata_json).unwrap_or_default(),
            ) {
                return rpc_error(
                    id,
                    -32020,
                    &format!("failed to write metadata.jsonc: {err}"),
                );
            }
            let script_path = pkg_dir.join("9999.lua");
            if let Err(err) = fs::write(&script_path, &lua_script) {
                return rpc_error(id, -32020, &format!("failed to write 9999.lua: {err}"));
            }
            let add_to_world = params
                .get("add_to_world")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let mut added_to_world = false;
            if add_to_world && crate::world::add(data_dir, &package_id).is_ok() {
                added_to_world = true;
            }
            rpc_result(
                id,
                json!({
                    "package_id": package_id,
                    "source_id": source_id,
                    "script_path": script_path.to_string_lossy(),
                    "lua_script": lua_script,
                    "added_to_world": added_to_world,
                }),
            )
        }
        _ => rpc_error(
            id,
            -32601,
            &format!("unknown perforce RPC method '{method}'"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p4port_validation_accepts_valid_forms() {
        assert_eq!(
            validate_p4port("ssl:perforce.example.com:1666").unwrap(),
            "ssl:perforce.example.com:1666"
        );
        assert_eq!(
            validate_p4port("tcp:10.0.0.5:1666").unwrap(),
            "tcp:10.0.0.5:1666"
        );
        assert_eq!(
            validate_p4port("perforce.internal:1666").unwrap(),
            "perforce.internal:1666"
        );
        assert_eq!(
            validate_p4port("ssl6:[::1]:1666").unwrap(),
            "ssl6:[::1]:1666"
        );
        assert_eq!(
            p4port_host("ssl:Perforce.Example.com:1666").as_deref(),
            Some("perforce.example.com")
        );
        assert!(p4port_is_tls("ssl:perforce.example.com:1666"));
        assert!(!p4port_is_tls("tcp:perforce.example.com:1666"));
    }

    #[test]
    fn p4port_validation_rejects_rsh_and_injection() {
        assert!(validate_p4port("rsh:ssh host p4d -i").is_err());
        assert!(validate_p4port("RSH:/bin/sh -c id").is_err());
        assert!(validate_p4port("ssl:host:1666;rm -rf /").is_err());
        assert!(validate_p4port("ssl:host:1666 | cat /etc/passwd").is_err());
        assert!(validate_p4port("ssl:host:1666$(whoami)").is_err());
        assert!(validate_p4port("http:host:1666").is_err());
        assert!(validate_p4port("host-without-port").is_err());
        assert!(validate_p4port("host:0").is_err());
        assert!(validate_p4port("host:99999").is_err());
    }

    #[test]
    fn parse_p4_json_lines_handles_fstat_files_changes_labels() {
        let files_out = r#"{"code":"stat","depotFile":"//depot/main/tools/app.exe","rev":"17","change":"12345","action":"edit","time":"1700000000","fileSize":"4096","digest":"ABCDEF"}
{"code":"stat","depotFile":"//depot/main/tools/app.exe","rev":"16","change":"12000","action":"delete","time":"1699000000"}
{"code":"stat","depotFile":"//depot/main/tools/app.exe","rev":"15","change":"11900","action":"add","time":"1698000000"}"#;
        let recs = parse_p4_json_lines(files_out).unwrap();
        let cands =
            parse_p4_file_candidates(&recs, "perforce:corp", PerforceTransportMode::P4Cli, 10)
                .unwrap();
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].version, "#17 (CL 12345)");
        assert_eq!(cands[0].revision_pin, "#17");
        assert_eq!(cands[0].size, Some(4096));
        assert_eq!(cands[0].digest.as_deref(), Some("ABCDEF"));
        assert!(cands[0].download_url.starts_with(PERFORCE_FILE_URL_PREFIX));

        let changes_out = r#"{"code":"stat","change":"500","time":"1700000100","user":"alice","desc":"Release 2.1.0\nFix crash"}
{"code":"stat","change":"499","time":"1700000000","user":"bob","desc":"Internal cleanup"}"#;
        let ch_recs = parse_p4_json_lines(changes_out).unwrap();
        let ch_cands = parse_p4_change_candidates(
            &ch_recs,
            "perforce:corp",
            "//depot/main/bin/app.exe",
            false,
            PerforceTransportMode::P4Cli,
            10,
            |cl| {
                if cl == 500 {
                    Some("2.1.0".to_owned())
                } else {
                    None
                }
            },
        )
        .unwrap();
        assert_eq!(ch_cands.len(), 2);
        assert_eq!(ch_cands[0].version, "2.1.0");
        assert_eq!(ch_cands[0].revision_pin, "@500");
        assert_eq!(ch_cands[1].version, "CL 499");

        let labels_out = r#"{"code":"stat","label":"release-1.2.0","Description":"Ship 1.2.0","Update":"1700000200"}"#;
        let lb_recs = parse_p4_json_lines(labels_out).unwrap();
        let lb_cands = parse_p4_label_candidates(
            &lb_recs,
            "perforce:corp",
            "//depot/main/bin/app.exe",
            false,
            PerforceTransportMode::P4Cli,
            10,
            |_| Some(("#22".to_owned(), Some(22), Some(510))),
        )
        .unwrap();
        assert_eq!(lb_cands.len(), 1);
        assert_eq!(lb_cands[0].version, "release-1.2.0");
        assert_eq!(lb_cands[0].revision_pin, "#22");
        assert_eq!(lb_cands[0].file_rev, Some(22));
    }

    #[test]
    fn swarm_json_parsing_and_cross_origin_credential_guard() {
        let base = SwarmOrigin::parse("https://swarm.company.com").unwrap();
        assert!(swarm_credentials_allowed_for_url(
            &base,
            "https://swarm.company.com/api/v11/files/abc"
        ));
        assert!(!swarm_credentials_allowed_for_url(
            &base,
            "https://cdn.evil.com/file.bin"
        ));
        assert!(!swarm_credentials_allowed_for_url(
            &base,
            "http://swarm.company.com/api/v11/files/abc"
        ));
        assert!(!swarm_credentials_allowed_for_url(
            &base,
            "https://swarm.company.com:8443/api/v11/files/abc"
        ));

        let file_json = json!({
            "data": {
                "file": {
                    "headRev": "9",
                    "headChange": "3210",
                    "headAction": "edit",
                    "fileSize": 1024,
                    "digest": "1234ABCD"
                }
            }
        });
        let fc =
            parse_swarm_file_json(&file_json, "//depot/tools/cli", "perforce:swarm", 10).unwrap();
        assert_eq!(fc.len(), 1);
        assert_eq!(fc[0].version, "#9 (CL 3210)");
        assert_eq!(fc[0].revision_pin, "#9");

        let changes_json = json!({
            "data": {
                "changes": [
                    { "id": 888, "desc": "Build 3.0", "time": 1700001000 }
                ]
            }
        });
        let cc = parse_swarm_changes_json(
            &changes_json,
            "perforce:swarm",
            "//depot/tools/cli",
            false,
            10,
            |_| Some("3.0.0".to_owned()),
        )
        .unwrap();
        assert_eq!(cc.len(), 1);
        assert_eq!(cc[0].version, "3.0.0");
        assert_eq!(cc[0].revision_pin, "@888");
    }

    #[test]
    fn getter_p4_url_encode_decode_and_reject_secrets() {
        let url = build_perforce_download_url(
            "perforce:corp",
            "//depot/main/tools/app.exe",
            "#17",
            true,
            PerforceTransportMode::P4Cli,
            Some("app-17.zip"),
        )
        .unwrap();
        assert!(url.starts_with(PERFORCE_FILE_URL_PREFIX));
        let parsed = parse_perforce_download_url(&url).unwrap().unwrap();
        assert_eq!(parsed.source_id, "perforce:corp");
        assert_eq!(parsed.depot_path, "//depot/main/tools/app.exe");
        assert_eq!(parsed.revision_pin, "#17");
        assert!(parsed.archive_zip);
        assert_eq!(parsed.transport, PerforceTransportMode::P4Cli);
        assert_eq!(parsed.file_name.as_deref(), Some("app-17.zip"));

        assert!(parse_perforce_download_url("https://example.com/a.zip")
            .unwrap()
            .is_none());

        let bad = "getter-p4://depot?source_id=perforce:corp&path=%2F%2Fdepot%2Fa&rev=%231&ticket=deadbeef";
        assert!(parse_perforce_download_url(bad).is_err());
    }

    #[test]
    fn backend_auto_selection_prefers_p4_cli_then_falls_back_to_swarm() {
        let both = PerforceConnectionConfig {
            p4port: Some("ssl:p4.corp:1666".to_owned()),
            swarm_url: Some("https://swarm.corp".to_owned()),
            transport: PerforceTransportMode::Auto,
            ..Default::default()
        };
        assert_eq!(
            resolve_transport_choice(&both, true).unwrap(),
            PerforceTransportMode::P4Cli
        );
        assert_eq!(
            resolve_transport_choice(&both, false).unwrap(),
            PerforceTransportMode::Swarm
        );

        let cli_only = PerforceConnectionConfig {
            p4port: Some("ssl:p4.corp:1666".to_owned()),
            transport: PerforceTransportMode::Auto,
            ..Default::default()
        };
        assert_eq!(
            resolve_transport_choice(&cli_only, true).unwrap(),
            PerforceTransportMode::P4Cli
        );
        assert!(resolve_transport_choice(&cli_only, false).is_err());

        let swarm_override = PerforceConnectionConfig {
            p4port: Some("ssl:p4.corp:1666".to_owned()),
            swarm_url: Some("https://swarm.corp".to_owned()),
            transport: PerforceTransportMode::Swarm,
            ..Default::default()
        };
        assert_eq!(
            resolve_transport_choice(&swarm_override, true).unwrap(),
            PerforceTransportMode::Swarm
        );
    }

    #[test]
    fn swarm_labels_mode_returns_actionable_unsupported_error() {
        let cfg = PerforceConnectionConfig {
            source_id: Some("perforce:swarm".to_owned()),
            swarm_url: Some("https://swarm.company.com".to_owned()),
            transport: PerforceTransportMode::Swarm,
            ..Default::default()
        };
        let backend = SwarmHttpBackend::new(&cfg, None).unwrap();
        let err = backend
            .list_candidates(&PerforceQuerySpec {
                mode: PerforceTrackMode::Labels,
                depot_path: Some("//depot/main/app.exe".to_owned()),
                label_pattern: Some("release-*".to_owned()),
                ..Default::default()
            })
            .unwrap_err();
        assert!(matches!(err, PerforceError::Unsupported(_)));
        assert!(err
            .to_string()
            .contains("Swarm v11 API does not expose label listing"));
    }
}
