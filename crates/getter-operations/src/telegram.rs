//! Two-layer Telegram Channel software source:
//!
//! 1. **Anonymous public mode** (`https://t.me/s/<channel>`): zero login, zero
//!    credentials. Parses the public Telegram web preview HTML for recent
//!    messages, document filenames/sizes, timestamps, post URLs, and external
//!    direct download links. Document attachments without an external direct URL
//!    are returned honestly as track-only candidates with remediation pointing
//!    the user to **MTProto mode (Recommended)**.
//! 2. **MTProto mode (Recommended)** (`grammers-client`, pure Rust): user-owned
//!    `api_id` + `api_hash` (NEVER built-in/hardcoded!) and user Telegram login
//!    (phone -> code -> optional 2FA password). Persists the MTProto session
//!    inside `getter`'s host `SecretStore` (never printed, never leaked to Lua
//!    or RPC). Supports public channels and joined private channels, incremental
//!    `min_id` message fetching, `FLOOD_WAIT` backoff, and 2–4 GB chunked
//!    resumable downloads (`telegram-file://...`) wired into `getter`'s `.part`
//!    staging and live progress stream.

use crate::download::{
    RuntimeDownloadResponseInfo, RuntimeDownloadSink, RuntimeDownloadTransportError,
};
use crate::provider_secrets::{
    self, TELEGRAM_API_HASH_SECRET_REF, TELEGRAM_API_ID_SECRET_REF, TELEGRAM_SESSION_SECRET_REF,
};
use getter_core::runtime::DownloadTransportSecurity;
use grammers_client::client::{LoginToken, PasswordToken};
use grammers_client::media::Media;
use grammers_client::peer::Peer;
use grammers_client::{Client, SignInError};
use grammers_mtsender::{InvocationError, SenderPool, SenderPoolRunner};
use grammers_session::types::{
    ChannelState, DcOption, PeerId, PeerInfo, PeerRef, UpdateState, UpdatesState,
};
use grammers_session::{BoxFuture, Session, SessionData};
use grammers_tl_types as tl;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Download URL prefix handled by getter's MTProto resumable download transport.
pub const TELEGRAM_FILE_URL_PREFIX: &str = "telegram-file://";

/// Official Telegram developer portal where users create their own `api_id` and `api_hash`.
pub const TELEGRAM_MY_APPS_URL: &str = "https://my.telegram.org/apps";

/// Chunk size used for MTProto `upload.getFile` transfers (512 KiB, Telegram's max & alignment).
pub const TELEGRAM_DOWNLOAD_CHUNK_SIZE: usize = 512 * 1024;

/// Maximum number of recent messages kept in per-channel incremental cache.
const MAX_CACHED_MESSAGES: usize = 100;

/// Maximum messages fetched in a single MTProto history sync pass.
const DEFAULT_MTPROTO_FETCH_LIMIT: usize = 50;

/// Maximum `FLOOD_WAIT` duration (seconds) we will sleep inline during a download chunk;
/// longer waits fail fast with `TelegramError::FloodWait` so the caller backs off cleanly.
const MAX_INLINE_FLOOD_WAIT_SECS: u64 = 15;

/// TTL for an in-progress phone/code/2FA login flow in memory.
const PENDING_AUTH_TTL: Duration = Duration::from_secs(15 * 60);

/// Errors returned by Telegram Channel source & MTProto operations.
#[derive(Debug, thiserror::Error)]
pub enum TelegramError {
    #[error("invalid Telegram channel target '{input}': {reason}")]
    InvalidTarget { input: String, reason: String },
    #[error("invalid regex '{pattern}': {reason}")]
    InvalidRegex { pattern: String, reason: String },
    #[error("Telegram API credentials missing or invalid: {0}")]
    MissingApiCredentials(String),
    #[error("Telegram MTProto session is not authorized; sign in first")]
    NotAuthorized,
    #[error("Telegram rate limit (FLOOD_WAIT): wait {seconds} seconds before retrying")]
    FloodWait { seconds: u64 },
    #[error("Telegram HTTP error: {0}")]
    Http(String),
    #[error("Telegram MTProto error: {0}")]
    Mtproto(String),
    #[error("Telegram download canceled")]
    Canceled,
    #[error("Telegram channel requires MTProto login: {0}")]
    RequiresMtproto(String),
    #[error("Telegram I/O error: {0}")]
    Io(String),
}

/// Parsed Telegram channel target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelegramChannelTarget {
    /// Public channel username (without leading `@`, normalized to lowercase).
    Public { username: String },
    /// Private channel numeric ID (as used in `https://t.me/c/<id>` or `-100<id>`).
    PrivateId { channel_id: i64 },
    /// Private invite link (`https://t.me/+<hash>` or `https://t.me/joinchat/<hash>`).
    InviteLink { invite_url: String, hash: String },
}

impl TelegramChannelTarget {
    /// Parses a user-supplied Telegram channel identifier or URL.
    pub fn parse(raw: &str) -> Result<Self, TelegramError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(TelegramError::InvalidTarget {
                input: raw.to_owned(),
                reason: "empty channel identifier".to_owned(),
            });
        }

        // Bare @username
        if let Some(rest) = trimmed.strip_prefix('@') {
            return Self::parse_username(raw, rest);
        }

        // Bare numeric private channel ID (-1001234567890 or 1234567890)
        if trimmed
            .strip_prefix("-100")
            .is_some_and(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
        {
            let digits = &trimmed[4..];
            let id = digits
                .parse::<i64>()
                .map_err(|_| TelegramError::InvalidTarget {
                    input: raw.to_owned(),
                    reason: "invalid numeric channel id".to_owned(),
                })?;
            return Ok(Self::PrivateId { channel_id: id });
        }
        if trimmed.len() >= 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
            let id = trimmed
                .parse::<i64>()
                .map_err(|_| TelegramError::InvalidTarget {
                    input: raw.to_owned(),
                    reason: "invalid numeric channel id".to_owned(),
                })?;
            return Ok(Self::PrivateId { channel_id: id });
        }

        // URL forms: https://t.me/..., http://t.me/..., t.me/..., telegram.me/...
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);

        let path_part = if let Some(rest) = without_scheme
            .strip_prefix("t.me/")
            .or_else(|| without_scheme.strip_prefix("www.t.me/"))
            .or_else(|| without_scheme.strip_prefix("telegram.me/"))
            .or_else(|| without_scheme.strip_prefix("www.telegram.me/"))
            .or_else(|| without_scheme.strip_prefix("telegram.dog/"))
        {
            rest
        } else if !trimmed.contains('/') && !trimmed.contains(':') && !trimmed.contains(' ') {
            // Plain username without @
            return Self::parse_username(raw, trimmed);
        } else {
            return Err(TelegramError::InvalidTarget {
                input: raw.to_owned(),
                reason: "expected @channel, https://t.me/<channel>, https://t.me/s/<channel>, https://t.me/c/<id>, or invite link".to_owned(),
            });
        };

        // Strip query and fragment
        let path_clean = path_part
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_matches('/');

        if path_clean.is_empty() {
            return Err(TelegramError::InvalidTarget {
                input: raw.to_owned(),
                reason: "missing channel name in Telegram URL".to_owned(),
            });
        }

        // Invite link: t.me/+<hash>
        if let Some(hash) = path_clean.strip_prefix('+') {
            let hash = hash.split('/').next().unwrap_or("").trim();
            if hash.is_empty() {
                return Err(TelegramError::InvalidTarget {
                    input: raw.to_owned(),
                    reason: "empty invite hash".to_owned(),
                });
            }
            return Ok(Self::InviteLink {
                invite_url: format!("https://t.me/+{hash}"),
                hash: hash.to_owned(),
            });
        }

        let segments: Vec<&str> = path_clean.split('/').filter(|s| !s.is_empty()).collect();
        match segments.as_slice() {
            ["joinchat", hash, ..] if !hash.is_empty() => Ok(Self::InviteLink {
                invite_url: format!("https://t.me/joinchat/{hash}"),
                hash: (*hash).to_owned(),
            }),
            ["c", id_str, ..] => {
                let channel_id =
                    id_str
                        .parse::<i64>()
                        .map_err(|_| TelegramError::InvalidTarget {
                            input: raw.to_owned(),
                            reason: format!("invalid private channel id '{id_str}'"),
                        })?;
                if channel_id <= 0 {
                    return Err(TelegramError::InvalidTarget {
                        input: raw.to_owned(),
                        reason: "private channel id must be positive".to_owned(),
                    });
                }
                Ok(Self::PrivateId { channel_id })
            }
            ["s", username, ..] => Self::parse_username(raw, username),
            [username, ..] => Self::parse_username(raw, username),
            [] => Err(TelegramError::InvalidTarget {
                input: raw.to_owned(),
                reason: "missing channel name".to_owned(),
            }),
        }
    }

    fn parse_username(raw: &str, candidate: &str) -> Result<Self, TelegramError> {
        let username = candidate.trim().trim_matches('/').to_ascii_lowercase();
        if username.len() < 4
            || username.len() > 64
            || !username
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(TelegramError::InvalidTarget {
                input: raw.to_owned(),
                reason: format!("invalid Telegram channel username '{candidate}'"),
            });
        }
        Ok(Self::Public { username })
    }

    /// Stable normalized key used for cache filenames and `telegram-file://` URLs.
    pub fn channel_key(&self) -> String {
        match self {
            Self::Public { username } => username.clone(),
            Self::PrivateId { channel_id } => format!("c/{channel_id}"),
            Self::InviteLink { hash, .. } => format!("invite/{hash}"),
        }
    }

    /// Human-readable display label.
    pub fn display_name(&self) -> String {
        match self {
            Self::Public { username } => format!("@{username}"),
            Self::PrivateId { channel_id } => format!("t.me/c/{channel_id}"),
            Self::InviteLink { invite_url, .. } => invite_url.clone(),
        }
    }

    /// Public web preview URL (`https://t.me/s/<username>`), if public.
    pub fn web_preview_url(&self) -> Option<String> {
        match self {
            Self::Public { username } => Some(format!("https://t.me/s/{username}")),
            Self::PrivateId { .. } | Self::InviteLink { .. } => None,
        }
    }

    /// Canonical post URL for a message ID in this channel.
    pub fn post_url(&self, message_id: i32) -> String {
        match self {
            Self::Public { username } => format!("https://t.me/{username}/{message_id}"),
            Self::PrivateId { channel_id } => format!("https://t.me/c/{channel_id}/{message_id}"),
            Self::InviteLink { invite_url, .. } => invite_url.clone(),
        }
    }
}

/// Mode requested when fetching candidates from a Telegram Channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramChannelMode {
    /// Use MTProto when an authorized session exists, otherwise fall back to anonymous `t.me/s/`.
    Auto,
    /// Require MTProto mode (full direct downloads, public + joined private channels).
    Mtproto,
    /// Force anonymous public `t.me/s/<channel>` mode (zero login).
    Anonymous,
}

impl TelegramChannelMode {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("mtproto") => Self::Mtproto,
            Some("anonymous") | Some("public") | Some("web") => Self::Anonymous,
            _ => Self::Auto,
        }
    }
}

/// Normalized message extracted from either `t.me/s/<channel>` HTML or MTProto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramChannelMessage {
    pub message_id: i32,
    pub post_url: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_size_display: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_urls: Vec<String>,
}

/// Spec for fetching update candidates from a Telegram Channel.
#[derive(Debug, Clone)]
pub struct TelegramChannelSpec {
    pub channel: String,
    pub mode: TelegramChannelMode,
    pub file_regex: Option<String>,
    pub version_regex: Option<String>,
    pub name: Option<String>,
    /// Optional base URL override for `t.me/s/` (used in offline tests).
    pub web_base_url: Option<String>,
}

/// Candidate entry returned to Lua (`luaclass.telegram_channel`) and callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramUpdateCandidate {
    pub version: String,
    pub url: String,
    pub filename: String,
    pub post_url: String,
    pub message_id: i32,
    pub source: String,
    pub telegram_mode: String,
    pub telegram_track_only: bool,
    pub download_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changelog: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_hint: Option<String>,
}

/// Full result of querying a Telegram Channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramChannelQueryResult {
    pub channel_key: String,
    pub channel_display: String,
    pub active_mode: String,
    pub candidates: Vec<TelegramUpdateCandidate>,
}

// ============================================================================
// Layer 1: Anonymous public `https://t.me/s/<channel>` HTML parser
// ============================================================================

/// Decodes common HTML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`, numeric).
pub fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        rest = &rest[amp_idx + 1..];
        if let Some(semi_idx) = rest.find(';').filter(|&i| i <= 12) {
            let entity = &rest[..semi_idx];
            let decoded = match entity {
                "amp" => Some("&".to_owned()),
                "lt" => Some("<".to_owned()),
                "gt" => Some(">".to_owned()),
                "quot" => Some("\"".to_owned()),
                "apos" | "#39" | "#x27" | "#X27" => Some("'".to_owned()),
                "nbsp" => Some(" ".to_owned()),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                }
                _ if entity.starts_with('#') => entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string()),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push_str(&ch);
                rest = &rest[semi_idx + 1..];
            } else {
                out.push('&');
            }
        } else {
            out.push('&');
        }
    }
    out.push_str(rest);
    out
}

/// Strips HTML tags (turning `<br>` into newline) and decodes entities.
fn strip_html_to_text(html: &str) -> String {
    let mut raw = String::with_capacity(html.len());
    let mut chars = html.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '<' {
            let mut tag = String::new();
            for tc in chars.by_ref() {
                if tc == '>' {
                    break;
                }
                tag.push(tc);
            }
            let lower = tag.trim().to_ascii_lowercase();
            if lower == "br" || lower.starts_with("br ") || lower == "br/" {
                raw.push('\n');
            }
        } else {
            raw.push(ch);
        }
    }
    decode_html_entities(&raw).trim().to_owned()
}

/// Parses human-readable file sizes such as `"357.43 MB"`, `"12.4 KB"`, `"1.2 GB"`, `"512 B"`.
pub fn parse_human_size_bytes(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    static SIZE_RE: OnceLock<Regex> = OnceLock::new();
    let re = SIZE_RE.get_or_init(|| {
        Regex::new(r"(?i)(\d+(?:\.\d+)?)\s*(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB)\b").unwrap()
    });
    let caps = re.captures(trimmed)?;
    let value: f64 = caps.get(1)?.as_str().parse().ok()?;
    let unit = caps.get(2)?.as_str().to_ascii_uppercase();
    let mult: f64 = match unit.as_str() {
        "B" => 1.0,
        "KB" | "KIB" => 1024.0,
        "MB" | "MIB" => 1024.0 * 1024.0,
        "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    Some((value * mult).round() as u64)
}

/// Returns true if a URL looks like a direct external artifact download link.
pub fn is_direct_download_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return false;
    }
    // Never treat t.me internal links as external direct downloads
    if lower.starts_with("https://t.me/")
        || lower.starts_with("http://t.me/")
        || lower.starts_with("https://telegram.me/")
    {
        return false;
    }
    let path_only = lower.split(['?', '#']).next().unwrap_or("");
    const EXTENSIONS: &[&str] = &[
        ".apk",
        ".apks",
        ".xapk",
        ".aab",
        ".appimage",
        ".exe",
        ".msi",
        ".dmg",
        ".pkg",
        ".deb",
        ".rpm",
        ".zip",
        ".7z",
        ".tar.gz",
        ".tgz",
        ".tar.xz",
        ".tar.zst",
        ".ipa",
        ".flatpak",
        ".snap",
    ];
    if EXTENSIONS.iter().any(|ext| path_only.ends_with(ext)) {
        return true;
    }
    // GitHub / GitLab / Codeberg release asset download endpoints
    path_only.contains("/releases/download/") || path_only.contains("/-/releases/")
}

/// Extracts external direct download URLs from HTML anchors and plain text.
pub fn extract_external_download_urls(html_or_text: &str) -> Vec<String> {
    static HREF_RE: OnceLock<Regex> = OnceLock::new();
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let href_re = HREF_RE.get_or_init(|| Regex::new(r#"(?i)href=["']([^"']+)["']"#).unwrap());
    let url_re = URL_RE.get_or_init(|| Regex::new(r#"https?://[^\s<>"'()\[\]]+"#).unwrap());

    let mut urls = Vec::new();
    let mut push_unique = |raw: &str| {
        let decoded = decode_html_entities(raw)
            .trim_end_matches(['.', ',', ';', ')', ']', '!'])
            .to_owned();
        if is_direct_download_url(&decoded) && !urls.contains(&decoded) {
            urls.push(decoded);
        }
    };

    for cap in href_re.captures_iter(html_or_text) {
        if let Some(m) = cap.get(1) {
            push_unique(m.as_str());
        }
    }
    for m in url_re.find_iter(html_or_text) {
        push_unique(m.as_str());
    }
    urls
}

/// Extracts the inner HTML of the first element containing `class_marker` in `block`.
fn extract_element_inner_html<'a>(block: &'a str, class_marker: &str) -> Option<&'a str> {
    let class_pos = block.find(class_marker)?;
    // Find the closing '>' of the opening tag containing class_marker
    let open_end = block[class_pos..].find('>')? + class_pos + 1;
    // Find the tag name by scanning backward to '<'
    let open_start = block[..class_pos].rfind('<')?;
    let tag_header = &block[open_start + 1..class_pos];
    let tag_name = tag_header.split_whitespace().next().unwrap_or("div");
    let open_pat = format!("<{tag_name}");
    let close_pat = format!("</{tag_name}>");

    let mut depth = 1usize;
    let mut cursor = open_end;
    while cursor < block.len() {
        let next_open = block[cursor..].find(&open_pat).map(|i| cursor + i);
        let next_close = block[cursor..].find(&close_pat).map(|i| cursor + i);
        match (next_open, next_close) {
            (_, None) => return None,
            (Some(o), Some(c)) if o < c => {
                // Verify it's an actual tag boundary (whitespace, '>', or '/')
                let after = block.as_bytes().get(o + open_pat.len()).copied();
                if matches!(after, Some(b' ' | b'>' | b'/' | b'\t' | b'\n')) {
                    depth += 1;
                }
                cursor = o + open_pat.len();
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some(&block[open_end..c]);
                }
                cursor = c + close_pat.len();
            }
        }
    }
    None
}

/// Parses `https://t.me/s/<channel>` HTML into structured messages, newest first.
pub fn parse_tme_web_preview_html(
    html: &str,
    channel_username: &str,
) -> Vec<TelegramChannelMessage> {
    static DATA_POST_RE: OnceLock<Regex> = OnceLock::new();
    static TIME_RE: OnceLock<Regex> = OnceLock::new();
    let data_post_re =
        DATA_POST_RE.get_or_init(|| Regex::new(r#"data-post="([^"/]+)/(\d+)""#).unwrap());
    let time_re = TIME_RE.get_or_init(|| Regex::new(r#"<time[^>]+datetime="([^"]+)""#).unwrap());

    // Locate every message block starting at data-post="<chan>/<id>"
    let matches: Vec<(usize, String, i32)> = data_post_re
        .captures_iter(html)
        .filter_map(|cap| {
            let full = cap.get(0)?;
            let chan = cap.get(1)?.as_str().to_owned();
            let id = cap.get(2)?.as_str().parse::<i32>().ok()?;
            Some((full.start(), chan, id))
        })
        .collect();

    let mut messages = Vec::with_capacity(matches.len());
    for (idx, (start, chan, msg_id)) in matches.iter().enumerate() {
        let end = matches.get(idx + 1).map(|m| m.0).unwrap_or(html.len());
        let block = &html[*start..end];

        let post_channel = if chan.is_empty() {
            channel_username
        } else {
            chan.as_str()
        };
        let post_url = format!("https://t.me/{post_channel}/{msg_id}");

        let text_html = extract_element_inner_html(block, "tgme_widget_message_text");
        let text = text_html.map(strip_html_to_text).unwrap_or_default();

        let document_name = extract_element_inner_html(block, "tgme_widget_message_document_title")
            .map(strip_html_to_text)
            .filter(|s| !s.is_empty());

        let document_size_display =
            extract_element_inner_html(block, "tgme_widget_message_document_extra")
                .map(strip_html_to_text)
                .filter(|s| !s.is_empty());

        let document_size_bytes = document_size_display
            .as_deref()
            .and_then(parse_human_size_bytes);

        let timestamp = time_re
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_owned());

        let external_urls = text_html
            .map(extract_external_download_urls)
            .unwrap_or_default();

        messages.push(TelegramChannelMessage {
            message_id: *msg_id,
            post_url,
            text,
            timestamp,
            document_name,
            document_size_bytes,
            document_size_display,
            external_urls,
        });
    }

    // Sort newest message_id first and deduplicate by message_id
    messages.sort_by_key(|a| std::cmp::Reverse(a.message_id));
    messages.dedup_by_key(|m| m.message_id);
    messages
}

/// Fetches `https://t.me/s/<username>` over HTTPS and parses its recent messages.
pub fn fetch_tme_web_preview(
    username: &str,
    base_url_override: Option<&str>,
) -> Result<Vec<TelegramChannelMessage>, TelegramError> {
    let url = match base_url_override {
        Some(base) => format!("{}/s/{username}", base.trim_end_matches('/')),
        None => format!("https://t.me/s/{username}"),
    };
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .build(),
    );
    let mut response = agent
        .get(&url)
        .header(
            "User-Agent",
            "Mozilla/5.0 (compatible; UpgradeAll-getter/1.0; +https://github.com/DUpdateSystem/UpgradeAll)",
        )
        .header("Accept", "text/html,application/xhtml+xml")
        .call()
        .map_err(|err| TelegramError::Http(format!("GET {url} failed: {err}")))?;
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|err| TelegramError::Http(format!("reading {url} failed: {err}")))?;
    Ok(parse_tme_web_preview_html(&body, username))
}

// ============================================================================
// Candidate filtering: file_regex + version_regex + two-layer remediation
// ============================================================================

/// Extracts a version string using `version_regex` (capture group 1 if present, else group 0)
/// or smart default semver/tag extraction from `filename` then `caption`.
pub fn extract_version(
    filename: &str,
    caption: &str,
    version_regex: Option<&Regex>,
) -> Option<String> {
    if let Some(re) = version_regex {
        for haystack in [filename, caption] {
            if let Some(caps) = re.captures(haystack) {
                let matched = caps
                    .get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str().trim());
                if let Some(v) = matched.filter(|s| !s.is_empty()) {
                    return Some(v.to_owned());
                }
            }
        }
        return None;
    }

    static DEFAULT_VER_RE: OnceLock<Regex> = OnceLock::new();
    let re = DEFAULT_VER_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^0-9a-z])v?(\d+\.\d+(?:\.\d+)?(?:[-._+][0-9a-z][0-9a-z.-]*)?)")
            .unwrap()
    });
    for haystack in [filename, caption] {
        if let Some(caps) = re.captures(haystack) {
            if let Some(m) = caps.get(1) {
                let v = m.as_str().trim_end_matches(['.', '-', '_']);
                // Strip trailing file extension accidentally captured in prerelease suffix
                let cleaned = strip_known_extension_suffix(v);
                if !cleaned.is_empty() {
                    return Some(cleaned.to_owned());
                }
            }
        }
    }
    None
}

fn strip_known_extension_suffix(s: &str) -> &str {
    const SUFFIXES: &[&str] = &[
        ".tar.gz",
        ".tar.xz",
        ".tar.zst",
        ".appimage",
        ".AppImage",
        ".apk",
        ".apks",
        ".xapk",
        ".aab",
        ".exe",
        ".msi",
        ".dmg",
        ".pkg",
        ".deb",
        ".rpm",
        ".zip",
        ".7z",
        ".tgz",
    ];
    let mut cur = s;
    for suf in SUFFIXES {
        if cur.len() > suf.len() && cur[cur.len() - suf.len()..].eq_ignore_ascii_case(suf) {
            cur = &cur[..cur.len() - suf.len()];
            break;
        }
    }
    const ABI_SUFFIXES: &[&str] = &[
        "-release",
        "-debug",
        "-arm64-v8a",
        "-armeabi-v7a",
        "-x86_64",
        "-aarch64",
        "-arm64",
        "-x86",
        "-universal",
        "_arm64",
        "_x86_64",
    ];
    loop {
        let mut changed = false;
        for suf in ABI_SUFFIXES {
            if cur.len() > suf.len() && cur[cur.len() - suf.len()..].eq_ignore_ascii_case(suf) {
                cur = &cur[..cur.len() - suf.len()];
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    cur
}

fn filename_from_url(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    path.rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download")
        .to_owned()
}

/// Percent-encodes a filename segment for `telegram-file://<channel_key>/<msg_id>/<filename>`.
fn encode_url_segment(input: &str) -> String {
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

fn decode_url_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Builds a `telegram-file://` URL for MTProto chunked resumable downloads.
pub fn build_telegram_file_url(
    target: &TelegramChannelTarget,
    message_id: i32,
    filename: &str,
) -> String {
    let encoded_name = encode_url_segment(filename);
    format!(
        "{TELEGRAM_FILE_URL_PREFIX}{}/{message_id}/{encoded_name}",
        target.channel_key()
    )
}

/// Parsed `telegram-file://` URL components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTelegramFileUrl {
    pub target: TelegramChannelTarget,
    pub message_id: i32,
    pub filename: String,
}

/// Parses `telegram-file://<channel_key>/<message_id>/<encoded_filename>`.
pub fn parse_telegram_file_url(url: &str) -> Result<ParsedTelegramFileUrl, TelegramError> {
    let rest =
        url.strip_prefix(TELEGRAM_FILE_URL_PREFIX)
            .ok_or_else(|| TelegramError::InvalidTarget {
                input: url.to_owned(),
                reason: "missing telegram-file:// prefix".to_owned(),
            })?;
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    let (target, msg_str, name_str) = match segments.as_slice() {
        ["c", id_str, msg_str, name_str] => {
            let channel_id = id_str
                .parse::<i64>()
                .map_err(|_| TelegramError::InvalidTarget {
                    input: url.to_owned(),
                    reason: "invalid private channel id in telegram-file URL".to_owned(),
                })?;
            (
                TelegramChannelTarget::PrivateId { channel_id },
                *msg_str,
                *name_str,
            )
        }
        ["invite", hash, msg_str, name_str] => (
            TelegramChannelTarget::InviteLink {
                invite_url: format!("https://t.me/+{hash}"),
                hash: (*hash).to_owned(),
            },
            *msg_str,
            *name_str,
        ),
        [username, msg_str, name_str] => (
            TelegramChannelTarget::Public {
                username: (*username).to_ascii_lowercase(),
            },
            *msg_str,
            *name_str,
        ),
        _ => {
            return Err(TelegramError::InvalidTarget {
                input: url.to_owned(),
                reason: "expected telegram-file://<channel_key>/<message_id>/<filename>".to_owned(),
            });
        }
    };
    let message_id = msg_str
        .parse::<i32>()
        .map_err(|_| TelegramError::InvalidTarget {
            input: url.to_owned(),
            reason: format!("invalid message_id '{msg_str}'"),
        })?;
    Ok(ParsedTelegramFileUrl {
        target,
        message_id,
        filename: decode_url_segment(name_str),
    })
}

/// Converts normalized channel messages into `TelegramUpdateCandidate` entries.
pub fn build_channel_candidates(
    target: &TelegramChannelTarget,
    messages: &[TelegramChannelMessage],
    active_mode: TelegramChannelMode,
    file_regex: Option<&str>,
    version_regex: Option<&str>,
) -> Result<Vec<TelegramUpdateCandidate>, TelegramError> {
    let file_re = match file_regex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pat) => Some(Regex::new(pat).map_err(|e| TelegramError::InvalidRegex {
            pattern: pat.to_owned(),
            reason: e.to_string(),
        })?),
        None => None,
    };
    let ver_re = match version_regex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pat) => Some(Regex::new(pat).map_err(|e| TelegramError::InvalidRegex {
            pattern: pat.to_owned(),
            reason: e.to_string(),
        })?),
        None => None,
    };

    let mut candidates = Vec::new();
    let mode_label = match active_mode {
        TelegramChannelMode::Mtproto => "mtproto",
        TelegramChannelMode::Anonymous | TelegramChannelMode::Auto => "anonymous",
    };

    for msg in messages {
        // 1. Document attachment
        if let Some(doc_name) = msg.document_name.as_deref() {
            if file_re.as_ref().is_none_or(|re| re.is_match(doc_name)) {
                let version = extract_version(doc_name, &msg.text, ver_re.as_ref())
                    .unwrap_or_else(|| format!("msg-{}", msg.message_id));

                if active_mode == TelegramChannelMode::Mtproto {
                    candidates.push(TelegramUpdateCandidate {
                        version,
                        url: build_telegram_file_url(target, msg.message_id, doc_name),
                        filename: doc_name.to_owned(),
                        post_url: msg.post_url.clone(),
                        message_id: msg.message_id,
                        source: "telegram".to_owned(),
                        telegram_mode: mode_label.to_owned(),
                        telegram_track_only: false,
                        download_available: true,
                        size_bytes: msg.document_size_bytes,
                        size_display: msg.document_size_display.clone(),
                        timestamp: msg.timestamp.clone(),
                        changelog: (!msg.text.is_empty()).then(|| msg.text.clone()),
                        remediation_hint: None,
                    });
                    continue;
                }

                // Anonymous mode: check if the message also provides a matching external direct URL
                let matching_ext = msg.external_urls.iter().find(|u| {
                    let fname = filename_from_url(u);
                    file_re
                        .as_ref()
                        .is_none_or(|re| re.is_match(&fname) || re.is_match(u))
                });
                if let Some(ext_url) = matching_ext {
                    candidates.push(TelegramUpdateCandidate {
                        version,
                        url: ext_url.clone(),
                        filename: doc_name.to_owned(),
                        post_url: msg.post_url.clone(),
                        message_id: msg.message_id,
                        source: "telegram".to_owned(),
                        telegram_mode: mode_label.to_owned(),
                        telegram_track_only: false,
                        download_available: true,
                        size_bytes: msg.document_size_bytes,
                        size_display: msg.document_size_display.clone(),
                        timestamp: msg.timestamp.clone(),
                        changelog: (!msg.text.is_empty()).then(|| msg.text.clone()),
                        remediation_hint: None,
                    });
                } else {
                    // Honest track-only candidate in anonymous mode
                    candidates.push(TelegramUpdateCandidate {
                        version,
                        url: msg.post_url.clone(),
                        filename: doc_name.to_owned(),
                        post_url: msg.post_url.clone(),
                        message_id: msg.message_id,
                        source: "telegram".to_owned(),
                        telegram_mode: mode_label.to_owned(),
                        telegram_track_only: true,
                        download_available: false,
                        size_bytes: msg.document_size_bytes,
                        size_display: msg.document_size_display.clone(),
                        timestamp: msg.timestamp.clone(),
                        changelog: (!msg.text.is_empty()).then(|| msg.text.clone()),
                        remediation_hint: Some(format!(
                            "Anonymous t.me/s/ mode cannot download Telegram attachments directly. Switch to MTProto mode (Recommended) and enter your own api_id & api_hash from {TELEGRAM_MY_APPS_URL} for direct resumable downloads, or open the Telegram post."
                        )),
                    });
                }
                continue;
            }
        }

        // 2. External direct download URLs in message text (even when no Telegram document is attached)
        for ext_url in &msg.external_urls {
            let fname = filename_from_url(ext_url);
            if file_re
                .as_ref()
                .is_none_or(|re| re.is_match(&fname) || re.is_match(ext_url))
            {
                let version = extract_version(&fname, &msg.text, ver_re.as_ref())
                    .unwrap_or_else(|| format!("msg-{}", msg.message_id));
                candidates.push(TelegramUpdateCandidate {
                    version,
                    url: ext_url.clone(),
                    filename: fname,
                    post_url: msg.post_url.clone(),
                    message_id: msg.message_id,
                    source: "telegram".to_owned(),
                    telegram_mode: mode_label.to_owned(),
                    telegram_track_only: false,
                    download_available: true,
                    size_bytes: None,
                    size_display: None,
                    timestamp: msg.timestamp.clone(),
                    changelog: (!msg.text.is_empty()).then(|| msg.text.clone()),
                    remediation_hint: None,
                });
            }
        }
    }

    Ok(candidates)
}

// ============================================================================
// Incremental `min_id` cache & FLOOD_WAIT state persistence
// ============================================================================

/// Persistent per-channel incremental sync state (`min_id` + `FLOOD_WAIT` backoff).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncState {
    #[serde(default)]
    pub last_seen_message_id: i32,
    #[serde(default)]
    pub cached_messages: Vec<TelegramChannelMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flood_wait_until_unix: Option<i64>,
}

impl ChannelSyncState {
    /// Returns remaining `FLOOD_WAIT` seconds if still in backoff window.
    pub fn remaining_flood_wait_secs(&self, now_unix: i64) -> Option<u64> {
        let until = self.flood_wait_until_unix?;
        if until > now_unix {
            Some((until - now_unix) as u64)
        } else {
            None
        }
    }

    /// Merges newly fetched messages (with `message_id > last_seen_message_id`) into the cache.
    pub fn merge_new_messages(&mut self, mut incoming: Vec<TelegramChannelMessage>) {
        if incoming.is_empty() {
            return;
        }
        let mut by_id: BTreeMap<i32, TelegramChannelMessage> = self
            .cached_messages
            .drain(..)
            .map(|m| (m.message_id, m))
            .collect();
        for msg in incoming.drain(..) {
            if msg.message_id > self.last_seen_message_id {
                self.last_seen_message_id = msg.message_id;
            }
            by_id.insert(msg.message_id, msg);
        }
        let mut merged: Vec<TelegramChannelMessage> = by_id.into_values().rev().collect();
        merged.truncate(MAX_CACHED_MESSAGES);
        self.cached_messages = merged;
    }

    /// Records a `FLOOD_WAIT` backoff deadline.
    pub fn record_flood_wait(&mut self, now_unix: i64, seconds: u64) {
        let until = now_unix.saturating_add(seconds as i64);
        self.flood_wait_until_unix = Some(until);
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn channel_state_path(data_dir: &Path, channel_key: &str) -> PathBuf {
    let safe_key: String = channel_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    data_dir
        .join("var/cache/getter/telegram")
        .join(format!("{safe_key}.json"))
}

pub fn load_channel_sync_state(data_dir: &Path, channel_key: &str) -> ChannelSyncState {
    let path = channel_state_path(data_dir, channel_key);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_channel_sync_state(
    data_dir: &Path,
    channel_key: &str,
    state: &ChannelSyncState,
) -> Result<(), TelegramError> {
    let path = channel_state_path(data_dir, channel_key);
    if let Some(parent) = path.parent() {
        getter_core::private_dirs::create_dir_all(parent)
            .map_err(|e| TelegramError::Io(e.to_string()))?;
    }
    let json = serde_json::to_string_pretty(state).map_err(|e| TelegramError::Io(e.to_string()))?;
    fs::write(&path, json).map_err(|e| TelegramError::Io(e.to_string()))
}

/// Extracts `FLOOD_WAIT` / `SLOWMODE_WAIT` wait duration (seconds) from a grammers `InvocationError`.
pub fn parse_flood_wait_seconds(err: &InvocationError) -> Option<u64> {
    if let InvocationError::Rpc(rpc) = err {
        if rpc.name == "FLOOD_WAIT" || rpc.name == "SLOWMODE_WAIT" {
            return rpc.value.map(|v| v as u64).or(Some(30));
        }
    }
    None
}

// ============================================================================
// Layer 2: Pure-Rust MTProto Session backed by getter's SecretStore
// ============================================================================

/// In-memory `grammers_session::Session` wrapping `SessionData` so it can be
/// serialized to JSON and persisted exclusively inside `getter`'s `SecretStore`.
pub struct SecretBackedSession {
    data: RwLock<SessionData>,
}

impl Default for SecretBackedSession {
    fn default() -> Self {
        Self {
            data: RwLock::new(SessionData::default()),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredSessionData {
    home_dc: i32,
    dc_options: Vec<DcOption>,
    peer_infos: Vec<PeerInfo>,
    updates_state: UpdatesState,
}

impl SecretBackedSession {
    pub fn from_json(raw: &str) -> Result<Self, TelegramError> {
        let stored: StoredSessionData = serde_json::from_str(raw)
            .map_err(|e| TelegramError::Mtproto(format!("corrupt Telegram session data: {e}")))?;
        let data = SessionData {
            home_dc: stored.home_dc,
            dc_options: stored.dc_options.into_iter().map(|d| (d.id, d)).collect(),
            peer_infos: stored.peer_infos.into_iter().map(|p| (p.id(), p)).collect(),
            updates_state: stored.updates_state,
        };
        Ok(Self {
            data: RwLock::new(data),
        })
    }

    pub fn export_json(&self) -> Result<String, TelegramError> {
        let guard = self
            .data
            .read()
            .map_err(|_| TelegramError::Mtproto("session lock poisoned".to_owned()))?;
        let stored = StoredSessionData {
            home_dc: guard.home_dc,
            dc_options: guard.dc_options.values().cloned().collect(),
            peer_infos: guard.peer_infos.values().cloned().collect(),
            updates_state: guard.updates_state.clone(),
        };
        serde_json::to_string(&stored)
            .map_err(|e| TelegramError::Mtproto(format!("failed to serialize session: {e}")))
    }
}

#[derive(Debug)]
pub struct SecretSessionError(String);

impl std::fmt::Display for SecretSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SecretSessionError {}

impl Session for SecretBackedSession {
    type Error = SecretSessionError;

    fn home_dc_id(&self) -> Result<i32, Self::Error> {
        self.data
            .read()
            .map(|d| d.home_dc)
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()))
    }

    fn set_home_dc_id(&self, dc_id: i32) -> BoxFuture<'_, Result<(), Self::Error>> {
        let res = self
            .data
            .write()
            .map(|mut d| d.home_dc = dc_id)
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()));
        Box::pin(async move { res })
    }

    fn dc_option(&self, dc_id: i32) -> Result<Option<DcOption>, Self::Error> {
        self.data
            .read()
            .map(|d| d.dc_options.get(&dc_id).cloned())
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()))
    }

    fn set_dc_option(&self, dc_option: &DcOption) -> BoxFuture<'_, Result<(), Self::Error>> {
        let dc_option = dc_option.clone();
        let res = self
            .data
            .write()
            .map(|mut d| {
                d.dc_options.insert(dc_option.id, dc_option);
            })
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()));
        Box::pin(async move { res })
    }

    fn peer(&self, peer: PeerId) -> BoxFuture<'_, Result<Option<PeerInfo>, Self::Error>> {
        let res = self
            .data
            .read()
            .map(|d| d.peer_infos.get(&peer).cloned())
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()));
        Box::pin(async move { res })
    }

    fn cache_peer(&self, peer: PeerInfo) -> BoxFuture<'_, Result<(), Self::Error>> {
        let res = self
            .data
            .write()
            .map(|mut d| {
                d.peer_infos.insert(peer.id(), peer);
            })
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()));
        Box::pin(async move { res })
    }

    fn updates_state(&self) -> BoxFuture<'_, Result<UpdatesState, Self::Error>> {
        let res = self
            .data
            .read()
            .map(|d| d.updates_state.clone())
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()));
        Box::pin(async move { res })
    }

    fn set_update_state(&self, update: UpdateState) -> BoxFuture<'_, Result<(), Self::Error>> {
        let res = self
            .data
            .write()
            .map(|mut d| match update {
                UpdateState::All(state) => d.updates_state = state,
                UpdateState::Primary { pts, date, seq } => {
                    d.updates_state.pts = pts;
                    d.updates_state.date = date;
                    d.updates_state.seq = seq;
                }
                UpdateState::Secondary { qts } => {
                    d.updates_state.qts = qts;
                }
                UpdateState::Channel { id, pts } => {
                    if let Some(ch) = d.updates_state.channels.iter_mut().find(|c| c.id == id) {
                        ch.pts = pts;
                    } else {
                        d.updates_state.channels.push(ChannelState { id, pts });
                    }
                }
            })
            .map_err(|_| SecretSessionError("session lock poisoned".to_owned()));
        Box::pin(async move { res })
    }
}

/// Validates user-supplied `api_id` and `api_hash`.
///
/// **Hard rule**: UpgradeAll NEVER ships built-in/default `api_id` or `api_hash`.
/// Both values must always be provided by the user from https://my.telegram.org/apps.
pub fn validate_api_credentials(
    api_id_raw: &str,
    api_hash_raw: &str,
) -> Result<(i32, String), TelegramError> {
    let api_id_str = api_id_raw.trim();
    if api_id_str.is_empty() {
        return Err(TelegramError::MissingApiCredentials(format!(
            "api_id is required. Obtain your own api_id and api_hash at {TELEGRAM_MY_APPS_URL}"
        )));
    }
    let api_id = api_id_str.parse::<i32>().map_err(|_| {
        TelegramError::MissingApiCredentials(format!(
            "api_id must be a positive integer (obtain yours at {TELEGRAM_MY_APPS_URL})"
        ))
    })?;
    if api_id <= 0 {
        return Err(TelegramError::MissingApiCredentials(format!(
            "api_id must be a positive integer (obtain yours at {TELEGRAM_MY_APPS_URL})"
        )));
    }
    let api_hash = api_hash_raw.trim();
    if api_hash.is_empty() {
        return Err(TelegramError::MissingApiCredentials(format!(
            "api_hash is required. Obtain your own api_id and api_hash at {TELEGRAM_MY_APPS_URL}"
        )));
    }
    Ok((api_id, api_hash.to_owned()))
}

fn ensure_store(
    data_dir: &Path,
) -> Result<Arc<dyn getter_core::provider_setup::SecretStore>, TelegramError> {
    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    provider_secrets::secret_store_for_data_dir(Some(data_dir))
        .ok_or_else(|| TelegramError::Io("secret store not registered for data_dir".to_owned()))
}

fn load_stored_api_credentials(data_dir: &Path) -> Result<Option<(i32, String)>, TelegramError> {
    let store = ensure_store(data_dir)?;
    let id_opt = store
        .get_for_host(TELEGRAM_API_ID_SECRET_REF)
        .map_err(|e| TelegramError::Io(e.to_string()))?;
    let hash_opt = store
        .get_for_host(TELEGRAM_API_HASH_SECRET_REF)
        .map_err(|e| TelegramError::Io(e.to_string()))?;
    match (id_opt, hash_opt) {
        (Some(id_s), Some(hash_s)) => Ok(Some(validate_api_credentials(&id_s, &hash_s)?)),
        _ => Ok(None),
    }
}

fn load_stored_session(data_dir: &Path) -> Result<Option<Arc<SecretBackedSession>>, TelegramError> {
    let store = ensure_store(data_dir)?;
    let Some(raw) = store
        .get_for_host(TELEGRAM_SESSION_SECRET_REF)
        .map_err(|e| TelegramError::Io(e.to_string()))?
    else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(Arc::new(SecretBackedSession::from_json(&raw)?)))
}

fn save_session_to_store(
    data_dir: &Path,
    session: &SecretBackedSession,
) -> Result<(), TelegramError> {
    let store = ensure_store(data_dir)?;
    let json = session.export_json()?;
    store
        .put(TELEGRAM_SESSION_SECRET_REF, &json)
        .map_err(|e| TelegramError::Io(e.to_string()))
}

/// Returns true if an MTProto session and user API credentials are stored for `data_dir`.
pub fn has_mtproto_session(data_dir: &Path) -> bool {
    let Ok(store) = ensure_store(data_dir) else {
        return false;
    };
    store.has(TELEGRAM_SESSION_SECRET_REF).unwrap_or(false)
        && store.has(TELEGRAM_API_ID_SECRET_REF).unwrap_or(false)
        && store.has(TELEGRAM_API_HASH_SECRET_REF).unwrap_or(false)
}

// Shared Tokio runtime for synchronous getter-operations call sites (RPC / download transport).
fn telegram_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("getter-telegram")
            .build()
            .expect("failed to build Tokio runtime for Telegram MTProto")
    })
}

enum PendingAuthStage {
    Code { token: LoginToken },
    Password { token: PasswordToken },
}

struct PendingAuthState {
    client: Client,
    session: Arc<SecretBackedSession>,
    runner_task: tokio::task::JoinHandle<()>,
    stage: Option<PendingAuthStage>,
    phone_masked: String,
    created_at: Instant,
}

impl Drop for PendingAuthState {
    fn drop(&mut self) {
        self.runner_task.abort();
    }
}

fn pending_auth_map() -> &'static Mutex<HashMap<PathBuf, PendingAuthState>> {
    static MAP: OnceLock<Mutex<HashMap<PathBuf, PendingAuthState>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn normalize_dir_key(data_dir: &Path) -> PathBuf {
    std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf())
}

fn mask_phone(phone: &str) -> String {
    let trimmed = phone.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return "****".to_owned();
    }
    let prefix: String = chars[..2].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{prefix}****{suffix}")
}

fn spawn_client(
    session: Arc<SecretBackedSession>,
    api_id: i32,
) -> (Client, tokio::task::JoinHandle<()>) {
    let SenderPool { runner, handle, .. } = SenderPool::new(Arc::clone(&session), api_id);
    let client = Client::new(handle);
    let task = telegram_runtime().spawn(async move {
        let _: () = SenderPoolRunner::run(runner).await;
    });
    (client, task)
}

async fn resolve_channel_peer(
    client: &Client,
    target: &TelegramChannelTarget,
) -> Result<Peer, TelegramError> {
    match target {
        TelegramChannelTarget::Public { username } => client
            .resolve_username(username)
            .await
            .map_err(|e| {
                if let Some(secs) = parse_flood_wait_seconds(&e) {
                    TelegramError::FloodWait { seconds: secs }
                } else {
                    TelegramError::Mtproto(format!("resolve @{username} failed: {e}"))
                }
            })?
            .ok_or_else(|| {
                TelegramError::Mtproto(format!("Telegram channel @{username} not found"))
            }),
        TelegramChannelTarget::PrivateId { channel_id } => {
            // Try cached peer first, then scan joined dialogs for matching channel id
            let mut dialogs = client.iter_dialogs();
            while let Some(dialog) = dialogs.next().await.map_err(|e| {
                if let Some(secs) = parse_flood_wait_seconds(&e) {
                    TelegramError::FloodWait { seconds: secs }
                } else {
                    TelegramError::Mtproto(format!("listing Telegram dialogs failed: {e}"))
                }
            })? {
                if dialog.peer().id().bare_id() == Some(*channel_id) {
                    return Ok(dialog.peer().clone());
                }
            }
            Err(TelegramError::Mtproto(format!(
                "private channel t.me/c/{channel_id} not found in joined dialogs; join it in Telegram first"
            )))
        }
        TelegramChannelTarget::InviteLink { hash, .. } => {
            let invite = client
                .invoke(&tl::functions::messages::CheckChatInvite { hash: hash.clone() })
                .await
                .map_err(|e| {
                    if let Some(secs) = parse_flood_wait_seconds(&e) {
                        TelegramError::FloodWait { seconds: secs }
                    } else {
                        TelegramError::Mtproto(format!("invite link lookup failed: {e}"))
                    }
                })?;
            match invite {
                tl::enums::ChatInvite::Already(already) => {
                    let channel_id = match already.chat {
                        tl::enums::Chat::Channel(ch) => ch.id,
                        tl::enums::Chat::Chat(ch) => ch.id,
                        _ => {
                            return Err(TelegramError::Mtproto(
                                "invite link does not point to a channel".to_owned(),
                            ));
                        }
                    };
                    let mut dialogs = client.iter_dialogs();
                    while let Some(dialog) = dialogs.next().await.map_err(|e| {
                        TelegramError::Mtproto(format!("listing dialogs failed: {e}"))
                    })? {
                        if dialog.peer().id().bare_id() == Some(channel_id) {
                            return Ok(dialog.peer().clone());
                        }
                    }
                    Err(TelegramError::Mtproto(
                        "joined invite channel not found in dialogs".to_owned(),
                    ))
                }
                _ => Err(TelegramError::Mtproto(
                    "join this private channel in Telegram first before subscribing".to_owned(),
                )),
            }
        }
    }
}

/// Fetches recent messages from a Telegram channel via MTProto using incremental `min_id`
/// and `FLOOD_WAIT` backoff.
pub fn fetch_mtproto_channel_messages(
    data_dir: &Path,
    target: &TelegramChannelTarget,
) -> Result<Vec<TelegramChannelMessage>, TelegramError> {
    let channel_key = target.channel_key();
    let mut state = load_channel_sync_state(data_dir, &channel_key);
    let now = now_unix_secs();
    if let Some(remaining) = state.remaining_flood_wait_secs(now) {
        return Err(TelegramError::FloodWait { seconds: remaining });
    }

    let (api_id, _api_hash) = load_stored_api_credentials(data_dir)?.ok_or_else(|| {
        TelegramError::MissingApiCredentials(format!(
            "enter your own api_id and api_hash from {TELEGRAM_MY_APPS_URL} first"
        ))
    })?;
    let session = load_stored_session(data_dir)?.ok_or(TelegramError::NotAuthorized)?;

    let min_id = state.last_seen_message_id;
    let target_clone = target.clone();
    let session_clone = Arc::clone(&session);

    let fetched = telegram_runtime().block_on(async move {
        let (client, runner_task) = spawn_client(Arc::clone(&session_clone), api_id);
        let result = async {
            if !client
                .is_authorized()
                .await
                .map_err(|e| TelegramError::Mtproto(e.to_string()))?
            {
                return Err(TelegramError::NotAuthorized);
            }
            let peer = resolve_channel_peer(&client, &target_clone).await?;
            let peer_ref: PeerRef = peer
                .to_ref()
                .await
                .map_err(|e| TelegramError::Mtproto(format!("resolving peer ref failed: {e}")))?
                .ok_or_else(|| {
                    TelegramError::Mtproto("channel peer missing access hash".to_owned())
                })?;
            let mut iter = client
                .iter_messages(peer_ref)
                .limit(DEFAULT_MTPROTO_FETCH_LIMIT);
            let mut fresh = Vec::new();
            while let Some(msg) = iter.next().await.map_err(|e| {
                if let Some(secs) = parse_flood_wait_seconds(&e) {
                    TelegramError::FloodWait { seconds: secs }
                } else {
                    TelegramError::Mtproto(format!("fetching channel messages failed: {e}"))
                }
            })? {
                if min_id > 0 && msg.id() <= min_id {
                    break;
                }
                let text = msg.text().to_owned();
                let external_urls = extract_external_download_urls(&text);
                let (doc_name, doc_size) = match msg.media() {
                    Some(Media::Document(doc)) => (
                        doc.name()
                            .map(str::to_owned)
                            .or_else(|| Some(format!("telegram_doc_{}", doc.id()))),
                        doc.size().map(|s| s as u64),
                    ),
                    _ => (None, None),
                };
                fresh.push(TelegramChannelMessage {
                    message_id: msg.id(),
                    post_url: target_clone.post_url(msg.id()),
                    text,
                    timestamp: Some(msg.date().to_string()),
                    document_name: doc_name,
                    document_size_bytes: doc_size,
                    document_size_display: doc_size.map(format_human_size),
                    external_urls,
                });
            }
            Ok(fresh)
        }
        .await;
        runner_task.abort();
        result
    });

    match fetched {
        Ok(fresh) => {
            let _ = save_session_to_store(data_dir, &session);
            state.flood_wait_until_unix = None;
            state.merge_new_messages(fresh);
            let _ = save_channel_sync_state(data_dir, &channel_key, &state);
            Ok(state.cached_messages)
        }
        Err(TelegramError::FloodWait { seconds }) => {
            state.record_flood_wait(now_unix_secs(), seconds);
            let _ = save_channel_sync_state(data_dir, &channel_key, &state);
            Err(TelegramError::FloodWait { seconds })
        }
        Err(err) => Err(err),
    }
}

fn format_human_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Raw transport-level channel messages returned to Lua provider policy.
///
/// Keeps MTProto (`grammers-client`) and anonymous `t.me/s/` scraping behind a
/// clean transport seam so file/message filtering, version & ABI-suffix
/// extraction, and candidate construction live in `luaclass/telegram_channel.lua`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramChannelMessagesResult {
    pub channel_key: String,
    pub channel_display: String,
    pub active_mode: String,
    pub messages: Vec<TelegramChannelMessage>,
}

/// Transport primitive: resolves channel mode and fetches raw normalized
/// channel messages without applying file/version filtering or candidate policy.
pub fn fetch_channel_messages(
    data_dir: Option<&Path>,
    channel: &str,
    mode: TelegramChannelMode,
    web_base_url: Option<&str>,
) -> Result<TelegramChannelMessagesResult, TelegramError> {
    let target = TelegramChannelTarget::parse(channel)?;
    let has_session = data_dir.is_some_and(has_mtproto_session);

    let active_mode = match mode {
        TelegramChannelMode::Mtproto => TelegramChannelMode::Mtproto,
        TelegramChannelMode::Anonymous => TelegramChannelMode::Anonymous,
        TelegramChannelMode::Auto => {
            if has_session || target.web_preview_url().is_none() {
                TelegramChannelMode::Mtproto
            } else {
                TelegramChannelMode::Anonymous
            }
        }
    };

    let messages = match active_mode {
        TelegramChannelMode::Mtproto => {
            let dir = data_dir.ok_or(TelegramError::NotAuthorized)?;
            fetch_mtproto_channel_messages(dir, &target)?
        }
        TelegramChannelMode::Anonymous | TelegramChannelMode::Auto => match &target {
            TelegramChannelTarget::Public { username } => {
                fetch_tme_web_preview(username, web_base_url)?
            }
            TelegramChannelTarget::PrivateId { .. } | TelegramChannelTarget::InviteLink { .. } => {
                return Err(TelegramError::RequiresMtproto(format!(
                    "private Telegram channels require MTProto mode (Recommended). Sign in with your own api_id & api_hash from {TELEGRAM_MY_APPS_URL}."
                )));
            }
        },
    };

    Ok(TelegramChannelMessagesResult {
        channel_key: target.channel_key(),
        channel_display: target.display_name(),
        active_mode: match active_mode {
            TelegramChannelMode::Mtproto => "mtproto".to_owned(),
            _ => "anonymous".to_owned(),
        },
        messages,
    })
}

/// High-level entry point called by Lua `luaclass.telegram_channel` and operations.
pub fn fetch_channel_candidates(
    data_dir: Option<&Path>,
    spec: &TelegramChannelSpec,
) -> Result<TelegramChannelQueryResult, TelegramError> {
    let target = TelegramChannelTarget::parse(&spec.channel)?;
    let has_session = data_dir.is_some_and(has_mtproto_session);

    let active_mode = match spec.mode {
        TelegramChannelMode::Mtproto => TelegramChannelMode::Mtproto,
        TelegramChannelMode::Anonymous => TelegramChannelMode::Anonymous,
        TelegramChannelMode::Auto => {
            if has_session || target.web_preview_url().is_none() {
                TelegramChannelMode::Mtproto
            } else {
                TelegramChannelMode::Anonymous
            }
        }
    };

    let messages = match active_mode {
        TelegramChannelMode::Mtproto => {
            let dir = data_dir.ok_or(TelegramError::NotAuthorized)?;
            fetch_mtproto_channel_messages(dir, &target)?
        }
        TelegramChannelMode::Anonymous | TelegramChannelMode::Auto => match &target {
            TelegramChannelTarget::Public { username } => {
                fetch_tme_web_preview(username, spec.web_base_url.as_deref())?
            }
            TelegramChannelTarget::PrivateId { .. } | TelegramChannelTarget::InviteLink { .. } => {
                return Err(TelegramError::RequiresMtproto(format!(
                    "private Telegram channels require MTProto mode (Recommended). Sign in with your own api_id & api_hash from {TELEGRAM_MY_APPS_URL}."
                )));
            }
        },
    };

    let candidates = build_channel_candidates(
        &target,
        &messages,
        active_mode,
        spec.file_regex.as_deref(),
        spec.version_regex.as_deref(),
    )?;

    Ok(TelegramChannelQueryResult {
        channel_key: target.channel_key(),
        channel_display: target.display_name(),
        active_mode: match active_mode {
            TelegramChannelMode::Mtproto => "mtproto".to_owned(),
            _ => "anonymous".to_owned(),
        },
        candidates,
    })
}

// ============================================================================
// Chunked resumable download (`telegram-file://...`)
// ============================================================================

/// Abstraction over a chunked Telegram file stream so offset-based `.part` resume,
/// cancellation, and `FLOOD_WAIT` backoff can be unit-tested completely offline.
pub trait TelegramChunkSource {
    fn total_bytes(&self) -> Option<u64>;
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, TelegramError>;
}

/// Streams a `TelegramChunkSource` into `getter`'s `RuntimeDownloadSink` with
/// full HTTP-206-style offset resume semantics, leading-byte alignment discard,
/// and cancellation checks between chunks.
pub fn stream_chunk_source_to_sink(
    source: &mut dyn TelegramChunkSource,
    resume_offset: u64,
    leading_discard: usize,
    sink: &mut dyn RuntimeDownloadSink,
) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
    let total = source.total_bytes();
    let (status_code, content_length, content_range) = if resume_offset > 0 {
        let remaining = total.map(|t| t.saturating_sub(resume_offset));
        let range_hdr = total.and_then(|t| {
            if t > resume_offset {
                Some(format!("bytes {resume_offset}-{}/{t}", t - 1))
            } else {
                None
            }
        });
        (206u16, remaining, range_hdr)
    } else {
        (200u16, total, None)
    };

    let info = RuntimeDownloadResponseInfo {
        status: status_code,
        content_length,
        content_range,
        etag: None,
        last_modified: None,
        transport_security: DownloadTransportSecurity::Https,
        ..RuntimeDownloadResponseInfo::default()
    };
    sink.begin_response(&info)
        .map_err(RuntimeDownloadTransportError::Sink)?;
    sink.set_total_bytes(total)
        .map_err(RuntimeDownloadTransportError::Sink)?;

    let mut discard = leading_discard;
    loop {
        if sink.is_canceled() {
            return Err(RuntimeDownloadTransportError::Canceled);
        }
        let next = source.next_chunk().map_err(|err| match err {
            TelegramError::Canceled => RuntimeDownloadTransportError::Canceled,
            other => RuntimeDownloadTransportError::Transport(other.to_string()),
        })?;
        let Some(chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        if discard >= chunk.len() {
            discard -= chunk.len();
            continue;
        }
        let slice = &chunk[discard..];
        discard = 0;
        if !slice.is_empty() {
            sink.write_chunk(slice)
                .map_err(RuntimeDownloadTransportError::Sink)?;
        }
    }

    Ok(info)
}

/// Computes `(aligned_chunks_to_skip, leading_bytes_to_discard)` for a given byte offset
/// and MTProto chunk size (512 KiB).
pub fn compute_chunk_resume_alignment(resume_offset: u64, chunk_size: usize) -> (i32, usize) {
    let cs = chunk_size as u64;
    let skip_chunks = (resume_offset / cs) as i32;
    let leading_discard = (resume_offset % cs) as usize;
    (skip_chunks, leading_discard)
}

/// Downloads a `telegram-file://` URL via MTProto `upload.getFile` into `sink`,
/// honoring `resume_offset` for `.part` resume and checking `sink.is_canceled()`.
pub fn download_telegram_file_resumable(
    data_dir: &Path,
    url: &str,
    resume_offset: u64,
    sink: &mut dyn RuntimeDownloadSink,
) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
    let parsed = parse_telegram_file_url(url)
        .map_err(|e| RuntimeDownloadTransportError::Transport(e.to_string()))?;
    let (api_id, _api_hash) = load_stored_api_credentials(data_dir)
        .map_err(|e| RuntimeDownloadTransportError::Transport(e.to_string()))?
        .ok_or_else(|| {
            RuntimeDownloadTransportError::Transport(format!(
                "Telegram MTProto api_id/api_hash not configured. Obtain yours at {TELEGRAM_MY_APPS_URL}"
            ))
        })?;
    let session = load_stored_session(data_dir)
        .map_err(|e| RuntimeDownloadTransportError::Transport(e.to_string()))?
        .ok_or_else(|| {
            RuntimeDownloadTransportError::Transport(
                "Telegram MTProto session not authorized; sign in first".to_owned(),
            )
        })?;

    let (skip_chunks, leading_discard) =
        compute_chunk_resume_alignment(resume_offset, TELEGRAM_DOWNLOAD_CHUNK_SIZE);

    let session_clone = Arc::clone(&session);
    let result = telegram_runtime().block_on(async move {
        let (client, runner_task) = spawn_client(Arc::clone(&session_clone), api_id);
        let outcome = async {
            if !client
                .is_authorized()
                .await
                .map_err(|e| RuntimeDownloadTransportError::Transport(e.to_string()))?
            {
                return Err(RuntimeDownloadTransportError::Transport(
                    "Telegram MTProto session not authorized".to_owned(),
                ));
            }
            let peer = resolve_channel_peer(&client, &parsed.target)
                .await
                .map_err(|e| RuntimeDownloadTransportError::Transport(e.to_string()))?;
            let peer_ref = peer
                .to_ref()
                .await
                .map_err(|e| {
                    RuntimeDownloadTransportError::Transport(format!(
                        "resolving peer ref failed: {e}"
                    ))
                })?
                .ok_or_else(|| {
                    RuntimeDownloadTransportError::Transport(
                        "Telegram channel peer missing access hash".to_owned(),
                    )
                })?;
            let msgs = client
                .get_messages_by_id(peer_ref, &[parsed.message_id])
                .await
                .map_err(|e| RuntimeDownloadTransportError::Transport(e.to_string()))?;
            let msg = msgs.into_iter().flatten().next().ok_or_else(|| {
                RuntimeDownloadTransportError::Transport(format!(
                    "Telegram message {} not found",
                    parsed.message_id
                ))
            })?;
            let doc = match msg.media() {
                Some(Media::Document(doc)) => doc,
                _ => {
                    return Err(RuntimeDownloadTransportError::Transport(format!(
                        "Telegram message {} does not contain a downloadable document",
                        parsed.message_id
                    )));
                }
            };
            let total = doc.size().map(|s| s as u64);
            let mut iter = client
                .iter_download(&doc)
                .chunk_size(TELEGRAM_DOWNLOAD_CHUNK_SIZE as i32)
                .skip_chunks(skip_chunks);

            let (status_code, content_length, content_range) = if resume_offset > 0 {
                let remaining = total.map(|t| t.saturating_sub(resume_offset));
                let range_hdr = total.and_then(|t| {
                    if t > resume_offset {
                        Some(format!("bytes {resume_offset}-{}/{t}", t - 1))
                    } else {
                        None
                    }
                });
                (206u16, remaining, range_hdr)
            } else {
                (200u16, total, None)
            };

            let info = RuntimeDownloadResponseInfo {
                status: status_code,
                content_length,
                content_range,
                etag: None,
                last_modified: None,
                transport_security: DownloadTransportSecurity::Https,
                ..RuntimeDownloadResponseInfo::default()
            };
            sink.begin_response(&info)
                .map_err(RuntimeDownloadTransportError::Sink)?;
            sink.set_total_bytes(total)
                .map_err(RuntimeDownloadTransportError::Sink)?;

            let mut discard = leading_discard;
            loop {
                if sink.is_canceled() {
                    return Err(RuntimeDownloadTransportError::Canceled);
                }
                let next_chunk = match iter.next().await {
                    Ok(c) => c,
                    Err(e) => {
                        if let Some(secs) = parse_flood_wait_seconds(&e) {
                            if secs <= MAX_INLINE_FLOOD_WAIT_SECS {
                                tokio::time::sleep(Duration::from_secs(secs)).await;
                                continue;
                            }
                            return Err(RuntimeDownloadTransportError::Transport(format!(
                                "Telegram FLOOD_WAIT: wait {secs}s before retrying"
                            )));
                        }
                        return Err(RuntimeDownloadTransportError::Transport(format!(
                            "MTProto chunk download failed: {e}"
                        )));
                    }
                };
                let Some(chunk) = next_chunk else {
                    break;
                };
                if discard >= chunk.len() {
                    discard -= chunk.len();
                    continue;
                }
                let slice = &chunk[discard..];
                discard = 0;
                if !slice.is_empty() {
                    sink.write_chunk(slice)
                        .map_err(RuntimeDownloadTransportError::Sink)?;
                }
            }
            Ok(info)
        }
        .await;
        runner_task.abort();
        outcome
    });

    if result.is_ok() {
        let _ = save_session_to_store(data_dir, &session);
    }
    result
}

// ============================================================================
// JSON-RPC handlers: telegram.auth.*
// ============================================================================

fn rpc_ok(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_err(id: Option<Value>, code: i64, message: impl Into<String>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
    .to_string()
}

/// Dispatches `telegram.auth.*` JSON-RPC requests.
///
/// Supported methods:
/// - `telegram.auth.status`
/// - `telegram.auth.start_phone` (`{ api_id, api_hash, phone }`)
/// - `telegram.auth.verify_code` (`{ code }`)
/// - `telegram.auth.verify_password` (`{ password }`)
/// - `telegram.auth.logout` (`{ clear_api_credentials?: bool }`)
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let parsed: Value = match serde_json::from_str(request) {
        Ok(v) => v,
        Err(err) => return rpc_err(None, -32700, format!("invalid JSON: {err}")),
    };
    let id = parsed.get("id").cloned();
    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
    let params = parsed.get("params");

    match method {
        "telegram.auth.status" => handle_auth_status(data_dir, id),
        "telegram.auth.start_phone" => handle_auth_start_phone(data_dir, id, params),
        "telegram.auth.verify_code" => handle_auth_verify_code(data_dir, id, params),
        "telegram.auth.verify_password" => handle_auth_verify_password(data_dir, id, params),
        "telegram.auth.logout" => handle_auth_logout(data_dir, id, params),
        _ => rpc_err(
            id,
            -32601,
            format!("unknown Telegram RPC method '{method}'"),
        ),
    }
}

fn handle_auth_status(data_dir: &Path, id: Option<Value>) -> String {
    let store = match ensure_store(data_dir) {
        Ok(s) => s,
        Err(e) => return rpc_err(id, -32000, e.to_string()),
    };
    let has_api_id = store.has(TELEGRAM_API_ID_SECRET_REF).unwrap_or(false);
    let has_api_hash = store.has(TELEGRAM_API_HASH_SECRET_REF).unwrap_or(false);
    let has_session = store.has(TELEGRAM_SESSION_SECRET_REF).unwrap_or(false);
    let has_api_credentials = has_api_id && has_api_hash;

    let key = normalize_dir_key(data_dir);
    let (pending_step, password_hint, phone_masked) = {
        let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = map.get(&key) {
            if st.created_at.elapsed() > PENDING_AUTH_TTL {
                map.remove(&key);
                ("none", None, None)
            } else {
                match st.stage.as_ref() {
                    Some(PendingAuthStage::Code { .. }) => {
                        ("code", None, Some(st.phone_masked.clone()))
                    }
                    Some(PendingAuthStage::Password { token }) => (
                        "password",
                        token.hint().map(str::to_owned),
                        Some(st.phone_masked.clone()),
                    ),
                    None => ("none", None, None),
                }
            }
        } else {
            ("none", None, None)
        }
    };

    // Never return raw api_id, api_hash, session bytes, or full phone number!
    rpc_ok(
        id,
        json!({
            "authorized": has_session && has_api_credentials,
            "has_api_credentials": has_api_credentials,
            "pending_step": pending_step,
            "password_hint": password_hint,
            "phone_masked": phone_masked,
            "guide_url": TELEGRAM_MY_APPS_URL,
        }),
    )
}

fn handle_auth_start_phone(data_dir: &Path, id: Option<Value>, params: Option<&Value>) -> String {
    let api_id_raw = params
        .and_then(|p| p.get("api_id"))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let api_hash_raw = params
        .and_then(|p| p.get("api_hash"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let phone = params
        .and_then(|p| p.get("phone"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    let (api_id, api_hash) = match validate_api_credentials(&api_id_raw, api_hash_raw) {
        Ok(pair) => pair,
        Err(e) => return rpc_err(id, -32602, e.to_string()),
    };
    if phone.is_empty() || !phone.starts_with('+') && !phone.chars().any(|c| c.is_ascii_digit()) {
        return rpc_err(
            id,
            -32602,
            "valid international phone number is required (e.g. +8613800138000)",
        );
    }

    let store = match ensure_store(data_dir) {
        Ok(s) => s,
        Err(e) => return rpc_err(id, -32000, e.to_string()),
    };
    if let Err(e) = store.put(TELEGRAM_API_ID_SECRET_REF, &api_id.to_string()) {
        return rpc_err(id, -32000, format!("failed to store api_id: {e}"));
    }
    if let Err(e) = store.put(TELEGRAM_API_HASH_SECRET_REF, &api_hash) {
        return rpc_err(id, -32000, format!("failed to store api_hash: {e}"));
    }

    let session = Arc::new(SecretBackedSession::default());
    let (client, runner_task) = spawn_client(Arc::clone(&session), api_id);
    let phone_owned = phone.to_owned();
    let api_hash_owned = api_hash.clone();

    let login_res = telegram_runtime().block_on(async {
        client
            .request_login_code(&phone_owned, &api_hash_owned)
            .await
    });

    match login_res {
        Ok(token) => {
            let masked = mask_phone(phone);
            let key = normalize_dir_key(data_dir);
            let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                key,
                PendingAuthState {
                    client,
                    session,
                    runner_task,
                    stage: Some(PendingAuthStage::Code { token }),
                    phone_masked: masked.clone(),
                    created_at: Instant::now(),
                },
            );
            rpc_ok(
                id,
                json!({
                    "status": "code_required",
                    "phone_masked": masked,
                }),
            )
        }
        Err(err) => {
            runner_task.abort();
            if let Some(secs) = parse_flood_wait_seconds(&err) {
                rpc_err(
                    id,
                    -32029,
                    format!(
                        "Telegram FLOOD_WAIT: wait {secs} seconds before requesting another code"
                    ),
                )
            } else {
                rpc_err(
                    id,
                    -32000,
                    format!("failed to request Telegram login code: {err}"),
                )
            }
        }
    }
}

fn handle_auth_verify_code(data_dir: &Path, id: Option<Value>, params: Option<&Value>) -> String {
    let code = params
        .and_then(|p| p.get("code"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if code.is_empty() {
        return rpc_err(id, -32602, "login code is required");
    }

    let key = normalize_dir_key(data_dir);
    let mut pending = {
        let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
        match map.remove(&key) {
            Some(p) => p,
            None => {
                return rpc_err(
                    id,
                    -32000,
                    "no pending Telegram phone login; start with telegram.auth.start_phone",
                );
            }
        }
    };

    let token = match pending.stage.take() {
        Some(PendingAuthStage::Code { token }) => token,
        other => {
            pending.stage = other;
            let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, pending);
            return rpc_err(
                id,
                -32000,
                "pending Telegram login is awaiting 2FA password, not code",
            );
        }
    };

    let sign_res =
        telegram_runtime().block_on(async { pending.client.sign_in(&token, code).await });

    match sign_res {
        Ok(user) => {
            if let Err(e) = save_session_to_store(data_dir, &pending.session) {
                return rpc_err(id, -32000, format!("failed to persist Telegram session: {e}"));
            }
            rpc_ok(
                id,
                json!({
                    "status": "authorized",
                    "account": {
                        "id": user.id().bare_id(),
                        "username": user.username(),
                        "first_name": user.first_name(),
                        "phone_masked": pending.phone_masked,
                    },
                }),
            )
        }
        Err(SignInError::PasswordRequired(pw_token)) => {
            let hint = pw_token.hint().map(str::to_owned);
            pending.stage = Some(PendingAuthStage::Password { token: pw_token });
            let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, pending);
            rpc_ok(
                id,
                json!({
                    "status": "password_required",
                    "password_hint": hint,
                }),
            )
        }
        Err(SignInError::InvalidCode) => {
            // Put token back so user can re-enter code without restarting
            pending.stage = Some(PendingAuthStage::Code { token });
            let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, pending);
            rpc_err(id, -32001, "invalid Telegram login code; please check and try again")
        }
        Err(SignInError::SignUpRequired) => rpc_err(
            id,
            -32002,
            "this phone number is not registered on Telegram; sign up in an official Telegram app first",
        ),
        Err(err) => rpc_err(id, -32000, format!("Telegram sign-in failed: {err}")),
    }
}

fn handle_auth_verify_password(
    data_dir: &Path,
    id: Option<Value>,
    params: Option<&Value>,
) -> String {
    let password = params
        .and_then(|p| p.get("password"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if password.is_empty() {
        return rpc_err(id, -32602, "2FA cloud password is required");
    }

    let key = normalize_dir_key(data_dir);
    let mut pending = {
        let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
        match map.remove(&key) {
            Some(p) => p,
            None => {
                return rpc_err(
                    id,
                    -32000,
                    "no pending Telegram 2FA login; start with telegram.auth.start_phone",
                );
            }
        }
    };

    let pw_token = match pending.stage.take() {
        Some(PendingAuthStage::Password { token }) => token,
        other => {
            pending.stage = other;
            let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, pending);
            return rpc_err(
                id,
                -32000,
                "pending Telegram login is awaiting login code, not 2FA password",
            );
        }
    };

    let check_res = telegram_runtime().block_on(async {
        pending
            .client
            .check_password(pw_token, password.as_bytes())
            .await
    });

    match check_res {
        Ok(user) => {
            if let Err(e) = save_session_to_store(data_dir, &pending.session) {
                return rpc_err(
                    id,
                    -32000,
                    format!("failed to persist Telegram session: {e}"),
                );
            }
            rpc_ok(
                id,
                json!({
                    "status": "authorized",
                    "account": {
                        "id": user.id().bare_id(),
                        "username": user.username(),
                        "first_name": user.first_name(),
                        "phone_masked": pending.phone_masked,
                    },
                }),
            )
        }
        Err(SignInError::InvalidPassword(next_token)) => {
            let hint = next_token.hint().map(str::to_owned);
            pending.stage = Some(PendingAuthStage::Password { token: next_token });
            let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, pending);
            rpc_err(
                id,
                -32001,
                match hint {
                    Some(h) if !h.is_empty() => {
                        format!("invalid Telegram 2FA password (hint: {h})")
                    }
                    _ => "invalid Telegram 2FA password".to_owned(),
                },
            )
        }
        Err(err) => rpc_err(
            id,
            -32000,
            format!("Telegram 2FA verification failed: {err}"),
        ),
    }
}

fn handle_auth_logout(data_dir: &Path, id: Option<Value>, params: Option<&Value>) -> String {
    let clear_api = params
        .and_then(|p| p.get("clear_api_credentials"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let key = normalize_dir_key(data_dir);
    {
        let mut map = pending_auth_map().lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }

    if let Ok(store) = ensure_store(data_dir) {
        let _ = store.delete(TELEGRAM_SESSION_SECRET_REF);
        if clear_api {
            let _ = store.delete(TELEGRAM_API_ID_SECRET_REF);
            let _ = store.delete(TELEGRAM_API_HASH_SECRET_REF);
        }
    }

    rpc_ok(
        id,
        json!({
            "status": "logged_out",
            "cleared_api_credentials": clear_api,
        }),
    )
}
