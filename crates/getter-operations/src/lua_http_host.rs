//! Generic Lua host bindings for conditional HTTP, persistent provider cache,
//! and regex matching.
//!
//! These bindings expose transport- and provider-agnostic primitives to Lua
//! modules (`luaclass.http_cache`, `luaclass.github_releases`, and any future
//! Lua sources):
//! - `getter.http.get(request)` — HTTP GET honoring `data_dir` proxy/TLS config,
//!   host-side permission checks, and origin-scoped secrets (`auth_secret`) that
//!   are never exposed to Lua.
//! - `getter.cache.{mode, get, put, touch}` — persistent `CacheDb`
//!   (`provider_responses`) read/write/304-revalidation helpers.
//! - `getter.regex.is_match(pattern, text)` — Rust `regex` matching for asset
//!   filters and parsing.

use crate::provider_cache::{
    source_response_sha512, ProviderCacheMode, PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1,
};
use getter_storage::{CacheDb, ProviderResponseUpsert};
use mlua::{Lua, Table, Value as LuaValue};
use serde_json::{json, Map, Value};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

const LUA_HTTP_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuaHttpRequest {
    pub url: String,
    pub method: Option<String>,
    pub body: Option<String>,
    pub decompress: Option<String>,
    /// When set to `apt` or `rpm`, stream-decompress and return only records
    /// for this package so large repository indexes are never held whole.
    pub select_kind: Option<String>,
    pub select_package: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub auth_secret: Option<String>,
    pub permission_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuaHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub authenticated: bool,
}

pub trait LuaHttpTransport {
    fn get(&self, request: &LuaHttpRequest) -> Result<LuaHttpResponse, String>;
}

pub struct UreqLuaHttpTransport {
    agent: ureq::Agent,
    data_dir: Option<PathBuf>,
}

impl Default for UreqLuaHttpTransport {
    fn default() -> Self {
        Self {
            agent: crate::http_agent::getter_http_agent(Some(LUA_HTTP_TRANSPORT_TIMEOUT)),
            data_dir: None,
        }
    }
}

impl UreqLuaHttpTransport {
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        let agent = match crate::http_agent::getter_http_agent_for_data_dir(
            &data_dir,
            Some(LUA_HTTP_TRANSPORT_TIMEOUT),
        ) {
            Ok(agent) => agent,
            Err(_) => {
                crate::tls_policy::set_config_data_dir(&data_dir);
                crate::http_agent::getter_http_agent(Some(LUA_HTTP_TRANSPORT_TIMEOUT))
            }
        };
        Self {
            agent,
            data_dir: Some(data_dir),
        }
    }

    fn resolve_scoped_auth(
        &self,
        secret_ref: &str,
        url: &str,
    ) -> Option<crate::provider_secrets::ScopedAuthHeader> {
        match secret_ref {
            crate::provider_secrets::GITHUB_PAT_SECRET_REF => {
                if !crate::github_releases::github_api_pat_allowed_for_url(url) {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                Some(crate::provider_secrets::ScopedAuthHeader::new(
                    "Authorization",
                    format!("Bearer {token}"),
                ))
            }
            crate::provider_secrets::GITLAB_PRIVATE_TOKEN_SECRET_REF => {
                let host = crate::download::http_url_host(url)?;
                let allowed = host.eq_ignore_ascii_case("gitlab.com") || is_loopback_host(&host);
                if !allowed {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                Some(crate::provider_secrets::ScopedAuthHeader::new(
                    "PRIVATE-TOKEN",
                    token,
                ))
            }
            crate::provider_secrets::CODEBERG_TOKEN_SECRET_REF => {
                let host = crate::download::http_url_host(url)?;
                let allowed = host.eq_ignore_ascii_case("codeberg.org") || is_loopback_host(&host);
                if !allowed {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                Some(crate::provider_secrets::ScopedAuthHeader::new(
                    "Authorization",
                    format!("token {token}"),
                ))
            }
            crate::provider_secrets::GITEA_TOKEN_SECRET_REF => {
                let host = crate::download::http_url_host(url)?;
                let is_https = url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://");
                let allowed = is_https || is_loopback_host(&host);
                if !allowed {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                Some(crate::provider_secrets::ScopedAuthHeader::new(
                    "Authorization",
                    format!("token {token}"),
                ))
            }
            crate::provider_secrets::GITEE_TOKEN_SECRET_REF => {
                let host = crate::download::http_url_host(url)?;
                let allowed = host.eq_ignore_ascii_case("gitee.com") || is_loopback_host(&host);
                if !allowed {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                Some(crate::provider_secrets::ScopedAuthHeader::new(
                    "Authorization",
                    format!("Bearer {token}"),
                ))
            }
            crate::provider_secrets::BITBUCKET_TOKEN_SECRET_REF => {
                let host = crate::download::http_url_host(url)?;
                let allowed = host.eq_ignore_ascii_case("api.bitbucket.org")
                    || host.eq_ignore_ascii_case("bitbucket.org")
                    || is_loopback_host(&host);
                if !allowed {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                if token.contains(':') {
                    Some(crate::provider_secrets::basic_auth_header(&token))
                } else {
                    Some(crate::provider_secrets::ScopedAuthHeader::new(
                        "Authorization",
                        format!("Bearer {token}"),
                    ))
                }
            }
            crate::provider_secrets::AZURE_DEVOPS_PAT_SECRET_REF => {
                let host = crate::download::http_url_host(url)?;
                let lower = host.to_ascii_lowercase();
                let allowed = lower == "dev.azure.com"
                    || lower.ends_with(".visualstudio.com")
                    || is_loopback_host(&host);
                if !allowed {
                    return None;
                }
                let pat =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                Some(crate::provider_secrets::basic_auth_header(&format!(
                    ":{pat}"
                )))
            }
            crate::provider_secrets::SAVANNAH_TOKEN_SECRET_REF => {
                let host = crate::download::http_url_host(url)?;
                let lower = host.to_ascii_lowercase();
                let allowed = lower == "savannah.gnu.org"
                    || lower == "savannah.nongnu.org"
                    || lower == "download.savannah.gnu.org"
                    || lower == "download.savannah.nongnu.org"
                    || is_loopback_host(&host);
                if !allowed {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), secret_ref)?;
                Some(crate::provider_secrets::ScopedAuthHeader::new(
                    "Authorization",
                    format!("Bearer {token}"),
                ))
            }
            other => {
                let (provider_id, expected_segment, field) =
                    crate::provider_secrets::parse_host_scoped_secret_ref(other)?;
                if !crate::provider_secrets::host_matches_secret_segment(url, expected_segment) {
                    return None;
                }
                let token =
                    crate::provider_secrets::lookup_secret(self.data_dir.as_deref(), other)?;
                match (provider_id, field) {
                    ("gitlab", "private_token") => Some(
                        crate::provider_secrets::ScopedAuthHeader::new("PRIVATE-TOKEN", token),
                    ),
                    ("gitea" | "forgejo" | "codeberg", "token") => {
                        Some(crate::provider_secrets::ScopedAuthHeader::new(
                            "Authorization",
                            format!("token {token}"),
                        ))
                    }
                    ("azure_devops", "pat") => Some(crate::provider_secrets::basic_auth_header(
                        &format!(":{token}"),
                    )),
                    ("savannah" | "gitee", "token") => {
                        Some(crate::provider_secrets::ScopedAuthHeader::new(
                            "Authorization",
                            format!("Bearer {token}"),
                        ))
                    }
                    ("bitbucket", "token") => {
                        if token.contains(':') {
                            Some(crate::provider_secrets::basic_auth_header(&token))
                        } else {
                            Some(crate::provider_secrets::ScopedAuthHeader::new(
                                "Authorization",
                                format!("Bearer {token}"),
                            ))
                        }
                    }
                    _ => None,
                }
            }
        }
    }
}

const MAX_DECOMPRESSED_HTTP_BYTES: usize = 64 * 1024 * 1024;

fn read_bounded<R: std::io::Read>(mut reader: R, label: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("{label} decompression failed: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_DECOMPRESSED_HTTP_BYTES {
            return Err(format!(
                "{label} decompressed payload exceeded {MAX_DECOMPRESSED_HTTP_BYTES} bytes"
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

struct LimitedWriter {
    inner: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl std::io::Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.inner.len().saturating_add(buf.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("decompressed payload exceeded limit"));
        }
        self.inner.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn decompress_http_bytes(raw: &[u8], url: &str, mode: &str) -> Result<String, String> {
    let effective = match mode.to_ascii_lowercase().as_str() {
        "gzip" | "gz" => "gzip",
        "xz" => "xz",
        "zstd" | "zst" => "zstd",
        "auto" => {
            if raw.starts_with(&[0x1f, 0x8b]) || url.ends_with(".gz") {
                "gzip"
            } else if raw.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) || url.ends_with(".xz")
            {
                "xz"
            } else if raw.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || url.ends_with(".zst") {
                "zstd"
            } else {
                "none"
            }
        }
        "none" | "" => "none",
        other => return Err(format!("unsupported decompress mode '{other}'")),
    };
    let bytes = match effective {
        "gzip" => {
            let decoder = flate2::read::GzDecoder::new(raw);
            read_bounded(decoder, "gzip")?
        }
        "xz" => {
            let mut cursor = std::io::Cursor::new(raw);
            let mut out = LimitedWriter {
                inner: Vec::new(),
                limit: MAX_DECOMPRESSED_HTTP_BYTES,
                exceeded: false,
            };
            if let Err(e) = lzma_rs::xz_decompress(&mut cursor, &mut out) {
                if out.exceeded {
                    return Err(format!(
                        "xz decompressed payload exceeded {MAX_DECOMPRESSED_HTTP_BYTES} bytes"
                    ));
                }
                return Err(format!("xz decompression failed: {e}"));
            }
            out.inner
        }
        "zstd" => {
            let decoder = ruzstd::decoding::StreamingDecoder::new(raw)
                .map_err(|e| format!("zstd decoder init failed: {e}"))?;
            read_bounded(decoder, "zstd")?
        }
        _ => raw.to_vec(),
    };
    String::from_utf8(bytes)
        .map_err(|err| format!("decompressed HTTP response body is not valid UTF-8: {err}"))
}

/// Upper bound on bytes streamed out of one compressed repository index while
/// selecting a single package (zip-bomb guard). Fedora `primary.xml` is about
/// 190 MiB decompressed; Debian/Ubuntu `Packages.xz` about 65-75 MiB.
const MAX_STREAMED_INDEX_BYTES: usize = 1024 * 1024 * 1024;
/// Upper bound on the selected records returned to Lua.
const MAX_SELECTED_BYTES: usize = 16 * 1024 * 1024;

enum IndexSelector {
    Apt {
        package: String,
        stanza: Vec<u8>,
        line: Vec<u8>,
        matches: bool,
    },
    Rpm {
        needle: Vec<u8>,
        buf: Vec<u8>,
    },
}

impl IndexSelector {
    fn new(kind: &str, package: &str) -> Result<Self, String> {
        match kind {
            "apt" => Ok(Self::Apt {
                package: package.to_owned(),
                stanza: Vec::new(),
                line: Vec::new(),
                matches: false,
            }),
            "rpm" => Ok(Self::Rpm {
                needle: format!("<name>{package}</name>").into_bytes(),
                buf: Vec::new(),
            }),
            other => Err(format!("unsupported select_kind '{other}'")),
        }
    }

    fn feed(&mut self, mut data: &[u8], selected: &mut Vec<u8>) {
        match self {
            Self::Apt {
                package,
                stanza,
                line,
                matches,
            } => {
                while !data.is_empty() {
                    match data.iter().position(|b| *b == b'\n') {
                        Some(idx) => {
                            line.extend_from_slice(&data[..idx]);
                            data = &data[idx + 1..];
                            let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
                            if trimmed.is_empty() {
                                if *matches {
                                    selected.extend_from_slice(stanza);
                                    selected.push(b'\n');
                                }
                                stanza.clear();
                                *matches = false;
                            } else {
                                if let Some(value) = trimmed.strip_prefix(b"Package:") {
                                    if String::from_utf8_lossy(value).trim() == package.as_str() {
                                        *matches = true;
                                    }
                                }
                                stanza.extend_from_slice(line);
                                stanza.push(b'\n');
                            }
                            line.clear();
                        }
                        None => {
                            line.extend_from_slice(data);
                            break;
                        }
                    }
                }
            }
            Self::Rpm { needle, buf } => {
                buf.extend_from_slice(data);
                let mut cursor = 0usize;
                loop {
                    let Some(start_rel) = find_bytes(&buf[cursor..], b"<package") else {
                        let keep = (buf.len() - cursor).min(b"<package".len() - 1);
                        cursor = buf.len() - keep;
                        break;
                    };
                    let start = cursor + start_rel;
                    let Some(end_rel) = find_bytes(&buf[start..], b"</package>") else {
                        cursor = start;
                        break;
                    };
                    let end = start + end_rel + b"</package>".len();
                    if find_bytes(&buf[start..end], needle).is_some() {
                        selected.extend_from_slice(&buf[start..end]);
                        selected.push(b'\n');
                    }
                    cursor = end;
                }
                if cursor > 0 {
                    buf.drain(..cursor);
                }
            }
        }
    }

    fn finish(&mut self, selected: &mut Vec<u8>) {
        match self {
            Self::Apt {
                package,
                stanza,
                line,
                matches,
            } => {
                if !line.is_empty() {
                    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
                    if let Some(value) = trimmed.strip_prefix(b"Package:") {
                        if String::from_utf8_lossy(value).trim() == package.as_str() {
                            *matches = true;
                        }
                    }
                    stanza.extend_from_slice(line);
                    stanza.push(b'\n');
                    line.clear();
                }
                if *matches {
                    selected.extend_from_slice(stanza);
                    selected.push(b'\n');
                }
            }
            Self::Rpm { .. } => {}
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut offset = 0usize;
    while offset + needle.len() <= haystack.len() {
        let rel = haystack[offset..].iter().position(|b| *b == first)?;
        let at = offset + rel;
        if at + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[at..at + needle.len()] == needle {
            return Some(at);
        }
        offset = at + 1;
    }
    None
}

struct SelectingWriter<'a> {
    selector: &'a mut IndexSelector,
    selected: &'a mut Vec<u8>,
    streamed: usize,
    exceeded: bool,
}

impl std::io::Write for SelectingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.streamed = self.streamed.saturating_add(buf.len());
        if self.streamed > MAX_STREAMED_INDEX_BYTES {
            self.exceeded = true;
            return Err(std::io::Error::other(
                "repository index exceeded stream limit",
            ));
        }
        self.selector.feed(buf, self.selected);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Streams a (possibly compressed) repository index and keeps only the records
/// belonging to `package`, so multi-hundred-MiB indexes are never held whole.
pub(crate) fn select_index_records(
    raw: &[u8],
    url: &str,
    mode: &str,
    kind: &str,
    package: &str,
) -> Result<String, String> {
    let effective = match mode.to_ascii_lowercase().as_str() {
        "gzip" | "gz" => "gzip",
        "xz" => "xz",
        "zstd" | "zst" => "zstd",
        "auto" => {
            if raw.starts_with(&[0x1f, 0x8b]) || url.ends_with(".gz") {
                "gzip"
            } else if raw.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) || url.ends_with(".xz")
            {
                "xz"
            } else if raw.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || url.ends_with(".zst") {
                "zstd"
            } else {
                "none"
            }
        }
        "none" | "" => "none",
        other => return Err(format!("unsupported decompress mode '{other}'")),
    };
    let mut selector = IndexSelector::new(kind, package)?;
    let mut selected = Vec::new();
    if kind == "rpm" {
        selected.extend_from_slice(b"<metadata>\n");
    }
    {
        let mut sink = SelectingWriter {
            selector: &mut selector,
            selected: &mut selected,
            streamed: 0,
            exceeded: false,
        };
        let result = match effective {
            "gzip" => std::io::copy(&mut flate2::read::GzDecoder::new(raw), &mut sink),
            "zstd" => {
                let mut decoder = ruzstd::decoding::StreamingDecoder::new(raw)
                    .map_err(|e| format!("zstd decoder init failed: {e}"))?;
                std::io::copy(&mut decoder, &mut sink)
            }
            "xz" => {
                let mut decoder = lzma_rust2::XzReader::new(std::io::Cursor::new(raw), true);
                std::io::copy(&mut decoder, &mut sink)
            }
            _ => std::io::copy(&mut &raw[..], &mut sink),
        };
        if let Err(e) = result {
            if sink.exceeded {
                return Err("repository index exceeded stream limit".to_owned());
            }
            return Err(format!("index decompression failed: {e}"));
        }
    }
    selector.finish(&mut selected);
    if kind == "rpm" {
        selected.extend_from_slice(b"</metadata>\n");
    }
    if selected.len() > MAX_SELECTED_BYTES {
        return Err("selected repository records exceeded limit".to_owned());
    }
    String::from_utf8(selected).map_err(|e| format!("selected records are not valid UTF-8: {e}"))
}

fn decode_response_body(raw: &[u8], request: &LuaHttpRequest) -> Result<String, String> {
    if let (Some(kind), Some(package)) = (
        request.select_kind.as_deref(),
        request.select_package.as_deref(),
    ) {
        return select_index_records(
            raw,
            &request.url,
            request.decompress.as_deref().unwrap_or("auto"),
            kind,
            package,
        );
    }
    if let Some(mode) = request.decompress.as_deref() {
        return decompress_http_bytes(raw, &request.url, mode);
    }
    String::from_utf8(raw.to_vec())
        .map_err(|err| format!("HTTP response body is not valid UTF-8: {err}"))
}

/// Compressed repository indexes reused across package lookups in this process.
/// Several packages from one repo otherwise re-download the same index because
/// the Lua cache key includes the package name (the cached value is the selected
/// subset, not the whole index).
struct CachedIndexBytes {
    stored_at: std::time::Instant,
    status: u16,
    headers: BTreeMap<String, String>,
    raw: Vec<u8>,
    authenticated: bool,
}

const INDEX_BYTES_TTL: std::time::Duration = std::time::Duration::from_secs(10 * 60);
const INDEX_BYTES_CACHE_LIMIT: usize = 64 * 1024 * 1024;

fn index_bytes_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, CachedIndexBytes>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, CachedIndexBytes>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn index_cache_key(request: &LuaHttpRequest) -> Option<String> {
    if request.select_kind.is_none() || request.select_package.is_none() {
        return None;
    }
    if request
        .method
        .as_deref()
        .is_some_and(|m| !m.eq_ignore_ascii_case("GET"))
    {
        return None;
    }
    Some(request.url.clone())
}

fn lookup_cached_index(request: &LuaHttpRequest) -> Option<LuaHttpResponse> {
    let key = index_cache_key(request)?;
    let mut cache = index_bytes_cache().lock().ok()?;
    let entry = cache.get(&key)?;
    if entry.stored_at.elapsed() > INDEX_BYTES_TTL {
        cache.remove(&key);
        return None;
    }
    let body = decode_response_body(&entry.raw, request).ok()?;
    Some(LuaHttpResponse {
        status: entry.status,
        headers: entry.headers.clone(),
        body,
        authenticated: entry.authenticated,
    })
}

fn store_cached_index(
    request: &LuaHttpRequest,
    status: u16,
    headers: &BTreeMap<String, String>,
    raw: &[u8],
    authenticated: bool,
) {
    if !(200..300).contains(&status) || raw.is_empty() {
        return;
    }
    let Some(key) = index_cache_key(request) else {
        return;
    };
    let Ok(mut cache) = index_bytes_cache().lock() else {
        return;
    };
    cache.retain(|_, entry| entry.stored_at.elapsed() <= INDEX_BYTES_TTL);
    let mut total: usize = cache.values().map(|entry| entry.raw.len()).sum();
    if !cache.contains_key(&key) {
        while total + raw.len() > INDEX_BYTES_CACHE_LIMIT {
            let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.stored_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = cache.remove(&oldest) {
                total = total.saturating_sub(removed.raw.len());
            }
        }
        if total + raw.len() > INDEX_BYTES_CACHE_LIMIT {
            return;
        }
    }
    cache.insert(
        key,
        CachedIndexBytes {
            stored_at: std::time::Instant::now(),
            status,
            headers: headers.clone(),
            raw: raw.to_vec(),
            authenticated,
        },
    );
}

impl LuaHttpTransport for UreqLuaHttpTransport {
    fn get(&self, request: &LuaHttpRequest) -> Result<LuaHttpResponse, String> {
        if let Some(cached) = lookup_cached_index(request) {
            return Ok(cached);
        }
        let header_pairs: Vec<(&str, &str)> = request
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let auth = request
            .auth_secret
            .as_deref()
            .and_then(|secret_ref| self.resolve_scoped_auth(secret_ref, &request.url));
        let authenticated = auth.is_some();

        let is_post = request
            .method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("POST"));
        let (status, raw_headers, body) = if let Some(auth) = auth.filter(|_| !is_post) {
            let response = crate::http_agent::retry_idempotent_get_message(
                LUA_HTTP_TRANSPORT_TIMEOUT,
                |timeout| {
                    crate::provider_secrets::get_with_scoped_auth(
                        &self.agent,
                        &request.url,
                        &header_pairs,
                        &auth,
                        Some(timeout),
                    )
                },
            )?;
            (response.status, response.headers, response.body)
        } else if request
            .method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("POST"))
        {
            let mut builder = self
                .agent
                .post(&request.url)
                .config()
                .max_redirects(0)
                .max_redirects_will_error(false)
                .http_status_as_error(false)
                .timeout_global(Some(LUA_HTTP_TRANSPORT_TIMEOUT))
                .build();
            for (name, value) in &header_pairs {
                builder = builder.header(*name, *value);
            }
            let payload = request.body.as_deref().unwrap_or("");
            let mut response = builder.send(payload).map_err(|source| source.to_string())?;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let body = if status == 304 {
                String::new()
            } else if request.decompress.is_some() || request.select_kind.is_some() {
                let raw = response
                    .body_mut()
                    .read_to_vec()
                    .map_err(|source| source.to_string())?;
                decode_response_body(&raw, request)?
            } else {
                response
                    .body_mut()
                    .read_to_string()
                    .map_err(|source| source.to_string())?
            };
            (status, headers, body)
        } else {
            let req_url = request.url.clone();
            let (status, headers, raw_bytes) =
                crate::http_agent::retry_idempotent_get(LUA_HTTP_TRANSPORT_TIMEOUT, |timeout| {
                    let mut builder = self
                        .agent
                        .get(&req_url)
                        .config()
                        .max_redirects(0)
                        .max_redirects_will_error(false)
                        .http_status_as_error(false)
                        .timeout_global(Some(timeout))
                        .build();
                    for (name, value) in &header_pairs {
                        builder = builder.header(*name, *value);
                    }
                    let mut response = builder.call()?;
                    let status = response.status().as_u16();
                    let headers = response.headers().clone();
                    let raw = if status == 304 {
                        Vec::new()
                    } else {
                        response.body_mut().read_to_vec()?
                    };
                    Ok((status, headers, raw))
                })
                .map_err(|source| source.to_string())?;
            let body = if status == 304 {
                String::new()
            } else {
                decode_response_body(&raw_bytes, request)?
            };
            if status != 304 {
                let mut stored = BTreeMap::new();
                for (name, value) in &headers {
                    if let Ok(val_str) = value.to_str() {
                        stored.insert(name.as_str().to_ascii_lowercase(), val_str.to_owned());
                    }
                }
                store_cached_index(request, status, &stored, &raw_bytes, authenticated);
            }
            (status, headers, body)
        };

        let mut headers = BTreeMap::new();
        for (name, value) in &raw_headers {
            if let Ok(val_str) = value.to_str() {
                headers.insert(name.as_str().to_ascii_lowercase(), val_str.to_owned());
            }
        }

        Ok(LuaHttpResponse {
            status,
            headers,
            body,
            authenticated,
        })
    }
}

#[derive(Clone)]
pub(crate) struct LuaHttpHostConfig {
    pub(crate) cache_db_path: PathBuf,
    pub(crate) mode: ProviderCacheMode,
    pub(crate) transport: Option<Rc<dyn LuaHttpTransport>>,
    pub(crate) allow_free_network: bool,
    pub(crate) github_endpoint_id: String,
    pub(crate) github_api_base_url: String,
    pub(crate) manifest: Option<getter_core::manifest::PackageManifest>,
    pub(crate) cache_scope: String,
    pub(crate) state: Rc<LuaHttpHostState>,
    /// Effective `Manifest` hash set for native extension downloads (loaded
    /// even when the script has `allow_free_network`).
    pub(crate) ext_manifests: Option<crate::ext_registry::ExtManifestHashes>,
}

#[derive(Default)]
pub(crate) struct LuaHttpHostState {
    verified_responses: RefCell<BTreeSet<String>>,
    pub(crate) provider_depth: Cell<usize>,
    pub(crate) remediation:
        RefCell<Option<Rc<RefCell<Option<getter_core::remediation::SourceRemediation>>>>>,
}

const DIRECT_DOWNLOAD_FILE: &str = "etc/direct-downloads.json";
static DIRECT_DOWNLOAD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn read_direct_downloads(data_dir: &Path) -> Result<BTreeSet<String>, String> {
    match std::fs::read_to_string(data_dir.join(DIRECT_DOWNLOAD_FILE)) {
        Ok(content) => serde_json::from_str(&content).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e.to_string()),
    }
}

/// Whether a download must use only its Lua-produced URL. Fails closed: an
/// unreadable policy disables mirror expansion.
#[cfg(test)]
pub(crate) fn download_requires_direct_url(data_dir: &Path, url: &str) -> bool {
    match read_direct_downloads(data_dir) {
        Ok(urls) => urls.contains(url.trim()),
        Err(_) => true,
    }
}

fn remember_direct_download(data_dir: &Path, url: &str) -> Result<(), String> {
    let _guard = DIRECT_DOWNLOAD_LOCK
        .lock()
        .map_err(|_| "direct download policy lock poisoned".to_owned())?;
    let mut urls = read_direct_downloads(data_dir)?;
    if !urls.insert(url.trim().to_owned()) {
        return Ok(());
    }
    let path = data_dir.join(DIRECT_DOWNLOAD_FILE);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    let content = serde_json::to_vec(&urls).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, content).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn cache_allowed(
    config: &LuaHttpHostConfig,
    stored: &getter_storage::StoredProviderResponse,
) -> bool {
    match &config.manifest {
        None => true,
        Some(manifest) => {
            stored.provenance_schema_version.as_deref()
                == Some(PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1)
                && !stored.source_response_sha512.is_empty()
                && stored
                    .source_response_sha512
                    .iter()
                    .all(|digest| manifest.contains_sha512(digest))
        }
    }
}

fn isolated_cache_key(config: &LuaHttpHostConfig, key: &str) -> String {
    format!(
        "lua-restricted:{}:{key}",
        source_response_sha512(config.cache_scope.as_bytes())
    )
}

/// Loads a cache entry visible to this package together with its physical key.
fn load_visible_cache(
    db: &CacheDb,
    config: &LuaHttpHostConfig,
    key: &str,
) -> mlua::Result<Option<getter_storage::StoredProviderResponse>> {
    let mut rejected = None;
    if config.manifest.is_some() {
        if let Some(stored) = db
            .provider_response(&isolated_cache_key(config, key))
            .map_err(mlua::Error::external)?
        {
            if cache_allowed(config, &stored) {
                return Ok(Some(stored));
            }
            rejected = Some(stored);
        }
    }
    if let Some(stored) = db.provider_response(key).map_err(mlua::Error::external)? {
        if cache_allowed(config, &stored) {
            return Ok(Some(stored));
        }
        rejected = Some(stored);
    }
    if rejected.is_some() && config.mode == ProviderCacheMode::CacheOnly {
        return Err(mlua::Error::external(format!(
            "package.provider.response_not_in_manifest: provider cache for '{key}' lacks Manifest-compatible source response provenance"
        )));
    }
    Ok(None)
}

fn cache_provenance_allowed(
    config: &LuaHttpHostConfig,
    provenance_schema_version: Option<&str>,
    source_response_sha512: &[String],
) -> bool {
    match &config.manifest {
        None => true,
        Some(manifest) => {
            provenance_schema_version == Some(PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1)
                && !source_response_sha512.is_empty()
                && source_response_sha512
                    .iter()
                    .all(|digest| manifest.contains_sha512(digest))
        }
    }
}

fn load_visible_cache_raw(
    db: &CacheDb,
    config: &LuaHttpHostConfig,
    key: &str,
) -> mlua::Result<Option<getter_storage::StoredProviderResponseRaw>> {
    let mut rejected = false;
    if config.manifest.is_some() {
        if let Some(stored) = db
            .provider_response_raw(&isolated_cache_key(config, key))
            .map_err(mlua::Error::external)?
        {
            if cache_provenance_allowed(
                config,
                stored.provenance_schema_version.as_deref(),
                &stored.source_response_sha512,
            ) {
                return Ok(Some(stored));
            }
            rejected = true;
        }
    }
    if let Some(stored) = db
        .provider_response_raw(key)
        .map_err(mlua::Error::external)?
    {
        if cache_provenance_allowed(
            config,
            stored.provenance_schema_version.as_deref(),
            &stored.source_response_sha512,
        ) {
            return Ok(Some(stored));
        }
        rejected = true;
    }
    if rejected && config.mode == ProviderCacheMode::CacheOnly {
        return Err(mlua::Error::external(format!(
            "package.provider.response_not_in_manifest: provider cache for '{key}' lacks Manifest-compatible source response provenance"
        )));
    }
    Ok(None)
}

fn clean_sandboxed_cache_rel_path(relative_path: &str, api_name: &str) -> mlua::Result<PathBuf> {
    if relative_path.is_empty() || relative_path.contains('\0') || relative_path.contains('\\') {
        return Err(mlua::Error::external(format!(
            "{api_name} requires a non-empty relative path inside cache/"
        )));
    }
    let rel = Path::new(relative_path);
    if rel.is_absolute() {
        return Err(mlua::Error::external(format!(
            "{api_name} forbids absolute paths"
        )));
    }
    let mut clean_rel = PathBuf::new();
    for component in rel.components() {
        match component {
            std::path::Component::Normal(part) => clean_rel.push(part),
            std::path::Component::CurDir => {}
            _ => {
                return Err(mlua::Error::external(format!(
                    "{api_name} forbids path traversal"
                )))
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err(mlua::Error::external(format!(
            "{api_name} requires a file path inside cache/"
        )));
    }
    Ok(clean_rel)
}

/// Reads a relative file strictly inside `<data_dir>/cache/`, rejecting
/// absolute paths, traversal segments, symlinks escaping the cache root, and
/// non-regular files (validated on the open file handle to avoid TOCTOU).
fn resolve_sandboxed_cache_file_path(
    data_dir: &Path,
    relative_path: &str,
) -> mlua::Result<PathBuf> {
    let clean_rel = clean_sandboxed_cache_rel_path(relative_path, "getter.cache.json_view_file")?;
    let cache_root = data_dir.join("cache");
    let canonical_root = std::fs::canonicalize(&cache_root).map_err(|source| {
        mlua::Error::external(format!(
            "getter.cache.json_view_file cache directory unavailable: {source}"
        ))
    })?;
    let target = canonical_root.join(&clean_rel);
    let canonical_target = std::fs::canonicalize(&target).map_err(|source| {
        mlua::Error::external(format!(
            "getter.cache.json_view_file failed to resolve '{relative_path}': {source}"
        ))
    })?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(mlua::Error::external(
            "getter.cache.json_view_file target escapes cache directory",
        ));
    }
    let meta = std::fs::metadata(&canonical_target).map_err(|source| {
        mlua::Error::external(format!(
            "getter.cache.json_view_file failed to stat '{relative_path}': {source}"
        ))
    })?;
    if !meta.is_file() {
        return Err(mlua::Error::external(
            "getter.cache.json_view_file target is not a regular file",
        ));
    }
    Ok(canonical_target)
}

#[allow(dead_code)]
fn read_sandboxed_cache_file(data_dir: &Path, relative_path: &str) -> mlua::Result<Vec<u8>> {
    use std::io::Read as _;

    let clean_rel = clean_sandboxed_cache_rel_path(relative_path, "getter.cache.json_view_file")?;
    let cache_root = data_dir.join("cache");
    let canonical_root = std::fs::canonicalize(&cache_root).map_err(|source| {
        mlua::Error::external(format!(
            "getter.cache.json_view_file cache directory unavailable: {source}"
        ))
    })?;
    let candidate = cache_root.join(&clean_rel);
    let canonical_target = std::fs::canonicalize(&candidate).map_err(|source| {
        mlua::Error::external(format!(
            "getter.cache.json_view_file failed to resolve '{relative_path}': {source}"
        ))
    })?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(mlua::Error::external(
            "getter.cache.json_view_file target escapes cache directory",
        ));
    }
    let mut file = std::fs::File::open(&canonical_target).map_err(mlua::Error::external)?;
    let metadata = file.metadata().map_err(mlua::Error::external)?;
    if !metadata.is_file() {
        return Err(mlua::Error::external(
            "getter.cache.json_view_file target is not a regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .map_err(mlua::Error::external)?;
    Ok(bytes)
}

/// Resolves and prepares a write target strictly inside `<data_dir>/cache/`,
/// rejecting traversal, symlinked parents escaping `cache/`, and existing
/// symlink/directory targets.
fn resolve_sandboxed_cache_write_path(
    data_dir: &Path,
    relative_path: &str,
) -> mlua::Result<(PathBuf, PathBuf, String)> {
    let clean_rel = clean_sandboxed_cache_rel_path(relative_path, "getter.http.download_to_cache")?;
    let file_name = clean_rel.file_name().ok_or_else(|| {
        mlua::Error::external("getter.http.download_to_cache requires a file name")
    })?;
    let cache_root = data_dir.join("cache");
    std::fs::create_dir_all(&cache_root).map_err(mlua::Error::external)?;
    let canonical_root = std::fs::canonicalize(&cache_root).map_err(mlua::Error::external)?;

    let parent_rel = clean_rel.parent().unwrap_or_else(|| Path::new(""));
    let parent_dir = if parent_rel.as_os_str().is_empty() {
        canonical_root.clone()
    } else {
        let joined = cache_root.join(parent_rel);
        // Check no existing prefix component is a symlink escaping cache_root before creating dirs.
        let mut cur = cache_root.clone();
        for comp in parent_rel.components() {
            cur.push(comp);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    let resolved = std::fs::canonicalize(&cur).map_err(mlua::Error::external)?;
                    if !resolved.starts_with(&canonical_root) {
                        return Err(mlua::Error::external(
                            "getter.http.download_to_cache target parent escapes cache directory",
                        ));
                    }
                }
            }
        }
        std::fs::create_dir_all(&joined).map_err(mlua::Error::external)?;
        let canonical_parent = std::fs::canonicalize(&joined).map_err(mlua::Error::external)?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(mlua::Error::external(
                "getter.http.download_to_cache target parent escapes cache directory",
            ));
        }
        canonical_parent
    };

    let target = parent_dir.join(file_name);
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(mlua::Error::external(
                "getter.http.download_to_cache refuses to overwrite symlink or directory",
            ));
        }
    }
    let normalized = clean_rel.to_string_lossy().replace('\\', "/");
    Ok((parent_dir, target, normalized))
}

/// Normalize a JSON value to what survives a Lua round trip (nil fields and
/// empty tables).
fn normalize_lua_json(value: Value) -> Value {
    match value {
        Value::Array(items) if items.is_empty() => Value::Object(Map::new()),
        Value::Array(items) => Value::Array(items.into_iter().map(normalize_lua_json).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, normalize_lua_json(v)))
                .collect(),
        ),
        other => other,
    }
}

pub(crate) fn install_generic_lua_host_bindings(
    lua: &Lua,
    config: LuaHttpHostConfig,
) -> mlua::Result<()> {
    let http_get_cfg = config.clone();
    let http_get = lua.create_function(move |lua, req_table: Table| {
        lua_http_get(lua, req_table, &http_get_cfg)
    })?;

    let http_dl_cfg = config.clone();
    let http_download_to_cache = lua.create_function(move |lua, req_table: Table| {
        lua_http_download_to_cache(lua, req_table, &http_dl_cfg)
    })?;

    let mode_str = match config.mode {
        ProviderCacheMode::UseCached => "use_cached",
        ProviderCacheMode::CacheOnly => "cache_only",
        ProviderCacheMode::ForceRefresh => "force_refresh",
    };
    let cache_mode = lua.create_function(move |_, ()| Ok(mode_str.to_owned()))?;

    let cache_get_cfg = config.clone();
    let cache_get = lua.create_function(move |lua, key: String| {
        if key.trim().is_empty() {
            return Err(mlua::Error::external(
                "getter.cache.get requires a non-empty key",
            ));
        }
        let db = CacheDb::open(&cache_get_cfg.cache_db_path).map_err(mlua::Error::external)?;
        let Some(stored) = load_visible_cache(&db, &cache_get_cfg, &key)? else {
            return Ok(LuaValue::Nil);
        };
        let entry = lua.create_table()?;
        entry.set("key", key)?;
        entry.set("provider", stored.provider)?;
        entry.set("value", json_value_to_lua(lua, stored.response_json)?)?;
        entry.set("freshness", json_value_to_lua(lua, stored.freshness_json)?)?;
        entry.set("fetched_at_unix", stored.fetched_at_unix)?;
        Ok(LuaValue::Table(entry))
    })?;

    let cache_get_view_cfg = config.clone();
    let cache_get_view = lua.create_function(move |lua, key: String| {
        if key.trim().is_empty() {
            return Err(mlua::Error::external(
                "getter.cache.get_view requires a non-empty key",
            ));
        }
        let db = CacheDb::open(&cache_get_view_cfg.cache_db_path).map_err(mlua::Error::external)?;
        let Some(stored) = load_visible_cache_raw(&db, &cache_get_view_cfg, &key)? else {
            return Ok(LuaValue::Nil);
        };
        let entry = lua.create_table()?;
        entry.set("key", key)?;
        entry.set("provider", stored.provider)?;
        entry.set(
            "value",
            getter_core::json_view::JsonView::into_lua_value_cached(
                lua,
                stored.response_json_raw.into_bytes(),
            )?,
        )?;
        entry.set("freshness", json_value_to_lua(lua, stored.freshness_json)?)?;
        entry.set("fetched_at_unix", stored.fetched_at_unix)?;
        Ok(LuaValue::Table(entry))
    })?;

    let cache_view_file_cfg = config.clone();
    let cache_json_view_file = lua.create_function(move |lua, relative_path: String| {
        let data_dir = cache_view_file_cfg
            .cache_db_path
            .parent()
            .ok_or_else(|| {
                mlua::Error::external("getter.cache.json_view_file requires a data directory")
            })?;
        let canonical = resolve_sandboxed_cache_file_path(data_dir, &relative_path)?;
        if let Some(manifest) = &cache_view_file_cfg.manifest {
            let bytes = std::fs::read(&canonical).map_err(|source| {
                mlua::Error::external(format!(
                    "getter.cache.json_view_file failed to read '{relative_path}': {source}"
                ))
            })?;
            let digest = source_response_sha512(&bytes);
            if !manifest.contains_sha512(&digest) {
                return Err(mlua::Error::external(
                    "package.provider.response_not_in_manifest: cached file digest is not listed in package Manifest",
                ));
            }
            getter_core::json_view::JsonView::into_lua_value_cached(lua, bytes)
        } else {
            getter_core::json_view::JsonView::into_lua_value_cached_file(lua, &canonical)
        }
    })?;

    let cache_put_cfg = config.clone();
    let cache_put = lua.create_function(move |_, entry: Table| {
        let key = required_string(&entry, "key", "getter.cache.put")?;
        let provider = required_string(&entry, "provider", "getter.cache.put")?;
        let raw_value: LuaValue = entry.get("value")?;
        if matches!(raw_value, LuaValue::Nil) {
            return Err(mlua::Error::external(
                "getter.cache.put requires non-nil 'value'",
            ));
        }
        let response_json = lua_value_to_json(raw_value)?;
        let freshness_json = match entry.get::<LuaValue>("freshness")? {
            LuaValue::Nil => json!({}),
            other => lua_value_to_json(other)?,
        };
        let raw_body = match entry.get::<LuaValue>("raw_body")? {
            LuaValue::Nil => None,
            LuaValue::String(s) => Some(s.as_bytes().to_vec()),
            _ => {
                return Err(mlua::Error::external(
                    "getter.cache.put field 'raw_body' must be a string",
                ))
            }
        };
        let mut digests = Vec::new();
        if let Some(raw) = &raw_body {
            digests.push(source_response_sha512(raw));
        }
        match entry.get::<LuaValue>("extra_raw_bodies")? {
            LuaValue::Nil => {}
            LuaValue::Table(extra) => {
                for body in extra.sequence_values::<mlua::LuaString>() {
                    digests.push(source_response_sha512(body?.as_bytes()));
                }
            }
            _ => {
                return Err(mlua::Error::external(
                    "getter.cache.put field 'extra_raw_bodies' must be a list of strings",
                ))
            }
        }
        let db = CacheDb::open(&cache_put_cfg.cache_db_path).map_err(mlua::Error::external)?;
        let mut keys = vec![key.clone()];
        if let Some(manifest) = &cache_put_cfg.manifest {
            let verified = cache_put_cfg.state.verified_responses.borrow();
            if digests.is_empty()
                || digests
                    .iter()
                    .any(|d| !manifest.contains_sha512(d) || !verified.contains(d))
            {
                return Err(mlua::Error::external(
                    "package.provider.response_not_in_manifest: cache write requires responses verified against package Manifest",
                ));
            }
            // Only unmodified JSON responses may enter the shared cache from a
            // Manifest-restricted package. Derived data stays private to it.
            let identical_json = digests.len() == 1
                && raw_body
                    .as_ref()
                    .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
                    .is_some_and(|parsed| {
                        normalize_lua_json(parsed) == normalize_lua_json(response_json.clone())
                    });
            let isolated = isolated_cache_key(&cache_put_cfg, &key);
            if identical_json {
                if db
                    .provider_response(&isolated)
                    .map_err(mlua::Error::external)?
                    .is_some()
                {
                    keys.push(isolated);
                }
            } else {
                keys = vec![isolated];
            }
        } else if key.starts_with("lua-restricted:") {
            return Err(mlua::Error::external(
                "getter.cache.put cannot write a reserved cache key",
            ));
        }
        for cache_key in keys {
            db.upsert_provider_response(&ProviderResponseUpsert {
                cache_key,
                provider: provider.clone(),
                response_json: response_json.clone(),
                source_response_sha512: digests.clone(),
                provenance_schema_version: Some(
                    PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1.to_owned(),
                ),
                freshness_json: freshness_json.clone(),
            })
            .map_err(mlua::Error::external)?;
        }
        Ok(true)
    })?;

    let cache_touch_cfg = config.clone();
    let cache_touch =
        lua.create_function(move |_, (key, freshness): (String, Option<LuaValue>)| {
            if key.trim().is_empty() {
                return Err(mlua::Error::external(
                    "getter.cache.touch requires a non-empty key",
                ));
            }
            let freshness_json = match freshness {
                None | Some(LuaValue::Nil) => None,
                Some(other) => Some(lua_value_to_json(other)?),
            };
            let db =
                CacheDb::open(&cache_touch_cfg.cache_db_path).map_err(mlua::Error::external)?;
            let Some(stored) = load_visible_cache(&db, &cache_touch_cfg, &key)? else {
                return Ok(false);
            };
            // Restricted packages may refresh timestamps only on their own
            // isolated entries; shared entries remain unchanged by them.
            if cache_touch_cfg.manifest.is_some() && stored.cache_key == key {
                return Ok(true);
            }
            let updated = db
                .touch_provider_response(&stored.cache_key, freshness_json.as_ref())
                .map_err(mlua::Error::external)?;
            Ok(updated.is_some())
        })?;

    let regex_is_match = lua.create_function(|_, (pattern, text): (String, String)| {
        let compiled = regex::Regex::new(&pattern).map_err(|source| {
            mlua::Error::external(format!("invalid regex '{pattern}': {source}"))
        })?;
        Ok(compiled.is_match(&text))
    })?;
    let regex_captures = lua.create_function(|lua, (pattern, text): (String, String)| {
        let compiled = regex::Regex::new(&pattern).map_err(|source| {
            mlua::Error::external(format!("invalid regex '{pattern}': {source}"))
        })?;
        let Some(caps) = compiled.captures(&text) else {
            return Ok(mlua::Value::Nil);
        };
        let tbl = lua.create_table()?;
        if let Some(m0) = caps.get(0) {
            tbl.set(0, m0.as_str())?;
        }
        for i in 1..caps.len() {
            if let Some(m) = caps.get(i) {
                tbl.set(i, m.as_str())?;
            }
        }
        Ok(mlua::Value::Table(tbl))
    })?;

    let secrets_data_dir = config.cache_db_path.parent().map(Path::to_path_buf);
    let secrets_has = lua.create_function(move |_, secret_ref: String| {
        let present =
            crate::provider_secrets::lookup_secret(secrets_data_dir.as_deref(), secret_ref.trim())
                .is_some();
        Ok(present)
    })?;
    let secrets_host_ref =
        lua.create_function(|_, (provider_id, host, field): (String, String, String)| {
            Ok(crate::provider_secrets::host_scoped_secret_ref(
                provider_id.trim(),
                host.trim(),
                field.trim(),
            ))
        })?;

    let log_info = lua.create_function(|_, (target, message): (String, String)| {
        crate::runtime_logs::record_runtime_log("info", &target, &message, None);
        Ok(())
    })?;
    let log_debug = lua.create_function(|_, (target, message): (String, String)| {
        crate::runtime_logs::record_runtime_log("debug", &target, &message, None);
        Ok(())
    })?;

    let rewrite_data_dir = config.cache_db_path.parent().map(Path::to_path_buf);
    let url_rewrite = lua.create_function(move |_, (url, group): (String, Option<String>)| {
        let Some(data_dir) = rewrite_data_dir.as_deref() else {
            return Ok(url);
        };
        Ok(rewrite_url_with_granted_mirrors(
            data_dir,
            &url,
            group.as_deref(),
        ))
    })?;

    let direct_data_dir = config.cache_db_path.parent().map(Path::to_path_buf);
    let require_direct_download = lua.create_function(move |_, url: String| {
        let data_dir = direct_data_dir
            .as_deref()
            .ok_or_else(|| mlua::Error::external("getter.url requires a data directory"))?;
        remember_direct_download(data_dir, &url).map_err(mlua::Error::external)
    })?;

    let permission_cfg = config.clone();
    let check_permission = lua.create_function(move |_, req: Table| {
        let url = required_string(&req, "url", "getter.http.check_permission")?;
        let permission_id = optional_string(&req, "permission_id", "getter.http.check_permission")?;
        if let Some(data_dir) = permission_cfg.cache_db_path.parent() {
            enforce_http_permissions(data_dir, &url, permission_id.as_deref(), &permission_cfg)?;
        }
        Ok(true)
    })?;

    let resolve_host = lua.create_function(|lua, host: String| {
        use std::net::ToSocketAddrs;
        let host = host.trim().trim_start_matches('[').trim_end_matches(']');
        let host = host.trim_end_matches('.');
        let out = lua.create_table()?;
        if host.is_empty() {
            return Ok(out);
        }
        let addrs = (host, 0).to_socket_addrs().map_err(mlua::Error::external)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut idx = 1;
        for addr in addrs {
            let ip = addr.ip().to_string();
            if seen.insert(ip.clone()) {
                out.set(idx, ip)?;
                idx += 1;
            }
        }
        Ok(out)
    })?;

    let globals = lua.globals();
    for root_name in ["getter", "getter_builtin"] {
        let root = nested_table(lua, globals.clone(), root_name)?;
        let http_tbl = nested_table(lua, root.clone(), "http")?;
        http_tbl.set("get", http_get.clone())?;
        http_tbl.set("download_to_cache", http_download_to_cache.clone())?;
        http_tbl.set("check_permission", check_permission.clone())?;
        http_tbl.set("resolve_host", resolve_host.clone())?;

        let cache_tbl = nested_table(lua, root.clone(), "cache")?;
        cache_tbl.set("mode", cache_mode.clone())?;
        cache_tbl.set("get", cache_get.clone())?;
        cache_tbl.set("get_view", cache_get_view.clone())?;
        cache_tbl.set("json_view_file", cache_json_view_file.clone())?;
        cache_tbl.set("put", cache_put.clone())?;
        cache_tbl.set("touch", cache_touch.clone())?;

        let regex_tbl = nested_table(lua, root.clone(), "regex")?;
        regex_tbl.set("is_match", regex_is_match.clone())?;
        regex_tbl.set("captures", regex_captures.clone())?;

        let secrets_tbl = nested_table(lua, root.clone(), "secrets")?;
        secrets_tbl.set("has", secrets_has.clone())?;
        secrets_tbl.set("host_ref", secrets_host_ref.clone())?;

        let log_tbl = nested_table(lua, root.clone(), "log")?;
        log_tbl.set("info", log_info.clone())?;
        log_tbl.set("debug", log_debug.clone())?;

        let url_tbl = nested_table(lua, root, "url")?;
        url_tbl.set("rewrite", url_rewrite.clone())?;
        url_tbl.set("require_direct_download", require_direct_download.clone())?;
    }

    let mut ext_cfg = crate::lua_ext_host::LuaExtHostConfig::new(
        config.cache_db_path.parent().map(Path::to_path_buf),
        None,
    );
    // Downloaded extensions are always checked against the Manifest hash set,
    // so Manifest-restricted packages may use them too.
    ext_cfg.allow_external = true;
    ext_cfg.manifests = config.ext_manifests.clone();
    // Bundled extensions are resolved by the loader (host override, env, or the
    // directory of the loaded getter library/executable).
    ext_cfg.caller_scope = if config.cache_scope.trim().is_empty() {
        None
    } else {
        Some(config.cache_scope.clone())
    };
    crate::lua_ext_host::install_lua_ext_host(lua, ext_cfg)?;

    Ok(())
}

fn lua_http_get(lua: &Lua, req_table: Table, config: &LuaHttpHostConfig) -> mlua::Result<Table> {
    let url = required_string(&req_table, "url", "getter.http.get")?;
    let lower_url = url.to_ascii_lowercase();
    if !lower_url.starts_with("http://") && !lower_url.starts_with("https://") {
        return Err(mlua::Error::external(
            "getter.http.get url must use http:// or https://",
        ));
    }

    let mut headers = BTreeMap::new();
    match req_table.get::<LuaValue>("headers")? {
        LuaValue::Nil => {}
        LuaValue::Table(tbl) => {
            for pair in tbl.pairs::<LuaValue, LuaValue>() {
                let (k, v) = pair?;
                let LuaValue::String(k) = k else {
                    return Err(mlua::Error::external(
                        "getter.http.get headers keys must be strings",
                    ));
                };
                let LuaValue::String(v) = v else {
                    return Err(mlua::Error::external(
                        "getter.http.get headers values must be strings",
                    ));
                };
                headers.insert(k.to_str()?.to_owned(), v.to_str()?.to_owned());
            }
        }
        _ => {
            return Err(mlua::Error::external(
                "getter.http.get headers must be a table",
            ))
        }
    }

    let auth_secret = optional_string(&req_table, "auth_secret", "getter.http.get")?;
    let permission_id = optional_string(&req_table, "permission_id", "getter.http.get")?;
    let skip_mirror = match req_table.get::<LuaValue>("skip_mirror")? {
        LuaValue::Nil => false,
        LuaValue::Boolean(b) => b,
        _ => {
            return Err(mlua::Error::external(
                "getter.http.get skip_mirror must be a boolean",
            ))
        }
    };

    let url = if let Some(data_dir) = config.cache_db_path.parent() {
        let has_auth_secret = auth_secret.as_deref().is_some_and(|secret_ref| {
            crate::provider_secrets::lookup_secret(Some(data_dir), secret_ref.trim()).is_some()
        });
        let effective_url =
            if !skip_mirror && !has_auth_secret && permission_id.as_deref() == Some("github") {
                rewrite_url_with_granted_mirrors(data_dir, &url, Some("github"))
            } else {
                url
            };
        enforce_http_permissions(data_dir, &effective_url, permission_id.as_deref(), config)?;
        effective_url
    } else {
        url
    };

    let Some(transport) = config.transport.as_ref() else {
        return Err(mlua::Error::external(
            "getter.http.get has no live HTTP transport installed",
        ));
    };

    let method = optional_string(&req_table, "method", "getter.http.get")?;
    let body = optional_string(&req_table, "body", "getter.http.get")?;
    let decompress = optional_string(&req_table, "decompress", "getter.http.get")?;
    let select_kind = optional_string(&req_table, "select_kind", "getter.http.get")?;
    let select_package = optional_string(&req_table, "select_package", "getter.http.get")?;
    let request = LuaHttpRequest {
        url,
        method,
        body,
        decompress,
        select_kind,
        select_package,
        headers,
        auth_secret,
        permission_id,
    };
    if config.mode == ProviderCacheMode::CacheOnly {
        return Err(mlua::Error::external(
            "getter.http.get is disabled in cache-only mode",
        ));
    }
    let response = transport.get(&request).map_err(mlua::Error::external)?;
    let mut response = follow_lua_http_redirects(transport.as_ref(), request, response, config)?;
    if let Some(manifest) = &config.manifest {
        let digest = source_response_sha512(response.body.as_bytes());
        if response.status == 304 {
            response.body.clear();
        } else if manifest.contains_sha512(&digest) {
            config.state.verified_responses.borrow_mut().insert(digest);
        } else if !(200..300).contains(&response.status) {
            // Preserve error status for classification without exposing an
            // unverified response body to a Manifest-restricted package.
            let rate_limited = response.body.to_ascii_lowercase().contains("rate limit");
            response.body = if rate_limited {
                "rate limit".to_owned()
            } else {
                String::new()
            };
        } else {
            return Err(mlua::Error::external(
                "package.provider.response_not_in_manifest: HTTP response body is not listed in package Manifest",
            ));
        }
    }

    let out = lua.create_table()?;
    out.set("status", response.status)?;
    out.set("ok", (200..300).contains(&response.status))?;
    out.set("not_modified", response.status == 304)?;
    out.set("body", response.body)?;
    out.set("authenticated", response.authenticated)?;
    let headers_tbl = lua.create_table()?;
    for (name, value) in response.headers {
        headers_tbl.set(name, value)?;
    }
    out.set("headers", headers_tbl)?;
    Ok(out)
}

/// CDN hosts that built-in providers are redirected to by their official
/// download endpoints. Verified redirect chains (2027-01-02):
/// - github.com/<o>/<r>/releases/download/... -> release-assets.githubusercontent.com
/// - api.github.com/repos/<o>/<r>/tarball|zipball/... -> codeload.github.com
/// - sourceforge.net/projects/<p>/files/latest/download -> downloads.sourceforge.net
///   -> <mirror>.dl.sourceforge.net
/// - crates.io/api/v1/crates/<c>/<v>/download -> static.crates.io
/// - launchpad.net/.../+sourcefiles/... -> launchpadlibrarian.net
fn builtin_cdn_redirect_allowed(source_id: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match source_id {
        "github" | "github:accelerator" => {
            host == "codeload.github.com" || host.ends_with(".githubusercontent.com")
        }
        "sourceforge" => {
            host == "downloads.sourceforge.net" || host.ends_with(".dl.sourceforge.net")
        }
        "crates_io" => host == "static.crates.io",
        "launchpad" => host == "launchpadlibrarian.net",
        _ => false,
    }
}

fn follow_lua_http_redirects(
    transport: &dyn LuaHttpTransport,
    mut request: LuaHttpRequest,
    mut response: LuaHttpResponse,
    config: &LuaHttpHostConfig,
) -> mlua::Result<LuaHttpResponse> {
    let initial_origin = crate::provider_secrets::HttpOrigin::parse(&request.url);
    let mut redirects = 0usize;
    let data_dir = config.cache_db_path.parent();
    while matches!(response.status, 301 | 302 | 303 | 307 | 308) {
        let Some(location) = response.headers.get("location").cloned() else {
            break;
        };
        let Some(next) = crate::provider_secrets::resolve_redirect_target(&request.url, &location)
        else {
            return Err(mlua::Error::external(format!(
                "invalid redirect target '{location}'"
            )));
        };
        redirects += 1;
        if redirects > 10 {
            return Err(mlua::Error::external("exceeded 10 redirects"));
        }
        if let Some(data_dir) = data_dir {
            let cdn_allowed = match (
                request.permission_id.as_deref(),
                crate::download::http_url_host(&next),
            ) {
                (Some(source_id), Some(host)) => builtin_cdn_redirect_allowed(source_id, &host),
                _ => false,
            };
            if !cdn_allowed {
                enforce_http_permissions(
                    data_dir,
                    &next,
                    request.permission_id.as_deref(),
                    config,
                )?;
            } else if let Some(source_id) = request.permission_id.as_deref() {
                // CDN hop of a built-in provider: still require the source grant.
                if let Some(spec) = crate::permissions::BUILTIN_SOURCES
                    .iter()
                    .find(|spec| spec.source_id == source_id)
                {
                    let required: Vec<String> = spec
                        .permission_ids
                        .iter()
                        .filter(|id| !id.starts_with("network:host:"))
                        .map(|id| (*id).to_owned())
                        .collect();
                    crate::permissions::require_ids(data_dir, &required)
                        .map_err(|error| mlua::Error::external(error.to_string()))?;
                }
            }
        }
        let next_origin = crate::provider_secrets::HttpOrigin::parse(&next);
        if next_origin != initial_origin {
            request.headers.retain(|name, _| {
                !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "authorization" | "cookie" | "proxy-authorization"
                )
            });
            request.auth_secret = None;
        }
        if response.status == 303 {
            request.method = None;
            request.body = None;
        }
        request.url = next;
        response = transport.get(&request).map_err(mlua::Error::external)?;
    }
    Ok(response)
}

fn lua_http_download_to_cache(
    lua: &Lua,
    req_table: Table,
    config: &LuaHttpHostConfig,
) -> mlua::Result<Table> {
    use std::io::Write as _;

    let url = required_string(&req_table, "url", "getter.http.download_to_cache")?;
    let rel_path = required_string(&req_table, "path", "getter.http.download_to_cache")?;
    let lower_url = url.to_ascii_lowercase();
    if !lower_url.starts_with("http://") && !lower_url.starts_with("https://") {
        return Err(mlua::Error::external(
            "getter.http.download_to_cache url must use http:// or https://",
        ));
    }

    let data_dir = config.cache_db_path.parent().ok_or_else(|| {
        mlua::Error::external("getter.http.download_to_cache requires a data directory")
    })?;
    let (parent_dir, target_path, normalized_path) =
        resolve_sandboxed_cache_write_path(data_dir, &rel_path)?;

    let mut headers = BTreeMap::new();
    match req_table.get::<LuaValue>("headers")? {
        LuaValue::Nil => {}
        LuaValue::Table(tbl) => {
            for pair in tbl.pairs::<LuaValue, LuaValue>() {
                let (k, v) = pair?;
                let LuaValue::String(k) = k else {
                    return Err(mlua::Error::external(
                        "getter.http.download_to_cache headers keys must be strings",
                    ));
                };
                let LuaValue::String(v) = v else {
                    return Err(mlua::Error::external(
                        "getter.http.download_to_cache headers values must be strings",
                    ));
                };
                headers.insert(k.to_str()?.to_owned(), v.to_str()?.to_owned());
            }
        }
        _ => {
            return Err(mlua::Error::external(
                "getter.http.download_to_cache headers must be a table",
            ))
        }
    }

    let auth_secret = optional_string(&req_table, "auth_secret", "getter.http.download_to_cache")?;
    let permission_id =
        optional_string(&req_table, "permission_id", "getter.http.download_to_cache")?;
    enforce_http_permissions(data_dir, &url, permission_id.as_deref(), config)?;

    let Some(transport) = config.transport.as_ref() else {
        return Err(mlua::Error::external(
            "getter.http.download_to_cache has no live HTTP transport installed",
        ));
    };
    if config.mode == ProviderCacheMode::CacheOnly {
        return Err(mlua::Error::external(
            "getter.http.download_to_cache is disabled in cache-only mode",
        ));
    }

    let decompress = optional_string(&req_table, "decompress", "getter.http.download_to_cache")?;
    let request = LuaHttpRequest {
        url,
        method: None,
        body: None,
        decompress,
        select_kind: None,
        select_package: None,
        headers,
        auth_secret,
        permission_id,
    };
    let response = transport.get(&request).map_err(mlua::Error::external)?;
    let response = follow_lua_http_redirects(transport.as_ref(), request, response, config)?;
    let ok = (200..300).contains(&response.status);
    let not_modified = response.status == 304;

    let mut written = false;
    let mut bytes_written: usize = 0;
    let mut sha512_hex: Option<String> = None;

    if ok {
        let body_bytes = response.body.as_bytes();
        let digest = source_response_sha512(body_bytes);
        if let Some(manifest) = &config.manifest {
            if manifest.contains_sha512(&digest) {
                config
                    .state
                    .verified_responses
                    .borrow_mut()
                    .insert(digest.clone());
            } else {
                return Err(mlua::Error::external(
                    "package.provider.response_not_in_manifest: HTTP response body is not listed in package Manifest",
                ));
            }
        }
        let mut tmp = tempfile::Builder::new()
            .prefix(".cache-dl-")
            .tempfile_in(&parent_dir)
            .map_err(mlua::Error::external)?;
        tmp.write_all(body_bytes)
            .and_then(|()| tmp.as_file().sync_all())
            .map_err(mlua::Error::external)?;
        tmp.persist(&target_path)
            .map_err(|err| mlua::Error::external(err.error))?;
        written = true;
        bytes_written = body_bytes.len();
        sha512_hex = Some(digest);
    }

    let out = lua.create_table()?;
    out.set("status", response.status)?;
    out.set("ok", ok)?;
    out.set("not_modified", not_modified)?;
    out.set("path", normalized_path)?;
    out.set("written", written)?;
    out.set("bytes", bytes_written)?;
    if let Some(digest) = sha512_hex {
        out.set("sha512", digest)?;
    }
    out.set("authenticated", response.authenticated)?;
    let headers_tbl = lua.create_table()?;
    for (name, value) in response.headers {
        headers_tbl.set(name, value)?;
    }
    out.set("headers", headers_tbl)?;
    Ok(out)
}

fn enforce_http_permissions(
    data_dir: &Path,
    url: &str,
    permission_id: Option<&str>,
    config: &LuaHttpHostConfig,
) -> mlua::Result<()> {
    let map_perm_err = |error: crate::permissions::PermissionError| -> mlua::Error {
        match error {
            crate::permissions::PermissionError::Required(required) => mlua::Error::external(
                crate::permissions::format_permission_required(&required.missing),
            ),
            other => mlua::Error::external(other.to_string()),
        }
    };

    if let Some(source_id) = permission_id {
        if source_id == "github" {
            let ids = crate::permissions::github_permission_ids(
                &config.github_endpoint_id,
                &config.github_api_base_url,
            );
            crate::permissions::require_ids(data_dir, &ids).map_err(map_perm_err)?;
            if !config.allow_free_network {
                if let Some(host) = crate::download::http_url_host(url) {
                    let configured_api_host =
                        crate::download::http_url_host(&config.github_api_base_url);
                    let is_official_or_configured = host.eq_ignore_ascii_case("api.github.com")
                        || host.eq_ignore_ascii_case("github.com")
                        || is_loopback_host(&host)
                        || configured_api_host
                            .as_deref()
                            .is_some_and(|h| h.eq_ignore_ascii_case(&host));
                    if !is_official_or_configured {
                        crate::permissions::require_ids(
                            data_dir,
                            &[format!("network:host:{host}")],
                        )
                        .map_err(map_perm_err)?;
                    }
                }
            }
            return Ok(());
        }

        if let Some(spec) = crate::permissions::BUILTIN_SOURCES
            .iter()
            .find(|spec| spec.source_id == source_id)
        {
            let host = crate::download::http_url_host(url).ok_or_else(|| {
                mlua::Error::external("getter.http.get url has no valid HTTP(S) host")
            })?;
            // Require the source's non-host permission ids (e.g. `source:<id>`)
            // plus the exact target host being contacted. This keeps alternate
            // official mirrors and custom endpoints working without special
            // cases while still requiring an explicit host grant for any URL.
            let mut required: Vec<String> = spec
                .permission_ids
                .iter()
                .filter(|id| !id.starts_with("network:host:"))
                .map(|id| (*id).to_owned())
                .collect();
            required.push(format!("network:host:{host}"));
            required.dedup();
            crate::permissions::require_ids(data_dir, &required).map_err(map_perm_err)?;
            return Ok(());
        }
    }

    if !config.allow_free_network {
        if let Some(host) = crate::download::http_url_host(url) {
            if !is_loopback_host(&host) {
                crate::permissions::require_ids(data_dir, &[format!("network:host:{host}")])
                    .map_err(map_perm_err)?;
            }
        }
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn nested_table(lua: &Lua, parent: Table, key: &str) -> mlua::Result<Table> {
    match parent.get::<LuaValue>(key)? {
        LuaValue::Table(table) => Ok(table),
        LuaValue::Nil => {
            let table = lua.create_table()?;
            parent.set(key, table.clone())?;
            Ok(table)
        }
        _ => Err(mlua::Error::external(format!("{key} must be a table"))),
    }
}

fn required_string(table: &Table, field: &str, context: &str) -> mlua::Result<String> {
    match table.get::<LuaValue>(field)? {
        LuaValue::String(value) => {
            let s = value.to_str()?.trim().to_owned();
            if s.is_empty() {
                Err(mlua::Error::external(format!(
                    "{context} requires non-empty string '{field}'"
                )))
            } else {
                Ok(s)
            }
        }
        _ => Err(mlua::Error::external(format!(
            "{context} requires string '{field}'"
        ))),
    }
}

fn optional_string(table: &Table, field: &str, context: &str) -> mlua::Result<Option<String>> {
    match table.get::<LuaValue>(field)? {
        LuaValue::Nil => Ok(None),
        LuaValue::String(value) => {
            let s = value.to_str()?.trim().to_owned();
            Ok((!s.is_empty()).then_some(s))
        }
        _ => Err(mlua::Error::external(format!(
            "{context} field '{field}' must be a string"
        ))),
    }
}

/// Builds GitHub release update candidates using `luaclass.github_releases.build_candidates`.
pub fn build_github_release_candidates_via_lua(
    releases: &[getter_providers::GithubRelease],
    include_prereleases: bool,
    asset_filter: &getter_providers::GithubAssetFilter,
) -> Result<(Vec<getter_core::UpdateCandidate>, usize), getter_providers::GithubProviderError> {
    if let Some(pattern) = asset_filter.include.as_deref() {
        regex::Regex::new(pattern).map_err(|source| {
            getter_providers::GithubProviderError::AssetFilterRegex {
                filter_kind: "include",
                pattern: pattern.to_owned(),
                source,
            }
        })?;
    }
    if let Some(pattern) = asset_filter.exclude.as_deref() {
        regex::Regex::new(pattern).map_err(|source| {
            getter_providers::GithubProviderError::AssetFilterRegex {
                filter_kind: "exclude",
                pattern: pattern.to_owned(),
                source,
            }
        })?;
    }
    let run = || -> mlua::Result<(Vec<getter_core::UpdateCandidate>, usize)> {
        let lua = Lua::new();
        getter_core::lua::install_builtin_luaclass_loader(&lua)?;
        let getter = lua.create_table()?;
        let regex_tbl = lua.create_table()?;
        regex_tbl.set(
            "is_match",
            lua.create_function(|_, (pattern, text): (String, String)| {
                let re = regex::Regex::new(&pattern).map_err(mlua::Error::external)?;
                Ok(re.is_match(&text))
            })?,
        )?;
        getter.set("regex", regex_tbl)?;
        lua.globals().set("getter", getter)?;

        let require: mlua::Function = lua.globals().get("require")?;
        let module: Table = require.call("luaclass.github_releases")?;
        let build_fn: mlua::Function = module.get("build_candidates")?;
        let releases_json = serde_json::to_value(releases).map_err(mlua::Error::external)?;
        let releases_lua = json_value_to_lua(&lua, releases_json)?;
        let opts_json = serde_json::json!({
            "include_prereleases": include_prereleases,
            "legacy_host_builder": true,
            "asset_filter": {
                "include": asset_filter.include,
                "exclude": asset_filter.exclude,
                "apk_only": asset_filter.apk_only,
            }
        });
        let opts_lua = json_value_to_lua(&lua, opts_json)?;
        let (candidates_lua, eligible_count): (LuaValue, usize) =
            build_fn.call((releases_lua, opts_lua))?;
        let candidates_json = lua_value_to_json(candidates_lua)?;
        let candidates: Vec<getter_core::UpdateCandidate> = if candidates_json
            .as_object()
            .is_some_and(|map| map.is_empty())
        {
            Vec::new()
        } else {
            serde_json::from_value(candidates_json).map_err(mlua::Error::external)?
        };
        Ok((candidates, eligible_count))
    };
    run().map_err(|err| getter_providers::GithubProviderError::InvalidCommit {
        field: "lua_candidates",
        message: err.to_string(),
    })
}

/// Builds GitLab release update candidates using `luaclass.gitlab_releases.build_candidates`.
pub fn build_gitlab_release_candidates_via_lua(
    releases: &[getter_providers::GitlabRelease],
    web_base_url: &str,
) -> Result<Vec<getter_core::UpdateCandidate>, String> {
    let run = || -> mlua::Result<Vec<getter_core::UpdateCandidate>> {
        let lua = Lua::new();
        getter_core::lua::install_builtin_luaclass_loader(&lua)?;
        let getter = lua.create_table()?;
        let regex_tbl = lua.create_table()?;
        regex_tbl.set(
            "is_match",
            lua.create_function(|_, (pattern, text): (String, String)| {
                let re = regex::Regex::new(&pattern).map_err(mlua::Error::external)?;
                Ok(re.is_match(&text))
            })?,
        )?;
        getter.set("regex", regex_tbl)?;
        lua.globals().set("getter", getter)?;

        let require: mlua::Function = lua.globals().get("require")?;
        let module: Table = require.call("luaclass.gitlab_releases")?;
        let build_fn: mlua::Function = module.get("build_candidates")?;
        let releases_json = serde_json::to_value(releases).map_err(mlua::Error::external)?;
        let releases_lua = json_value_to_lua(&lua, releases_json)?;
        let opts_lua = json_value_to_lua(
            &lua,
            serde_json::json!({ "legacy_host_builder": true, "asset_filter": {} }),
        )?;
        let (candidates_lua, _eligible_count): (LuaValue, usize) =
            build_fn.call((releases_lua, web_base_url, opts_lua))?;
        let candidates_json = lua_value_to_json(candidates_lua)?;
        if candidates_json
            .as_object()
            .is_some_and(|map| map.is_empty())
        {
            Ok(Vec::new())
        } else {
            serde_json::from_value(candidates_json).map_err(mlua::Error::external)
        }
    };
    run().map_err(|err| err.to_string())
}

pub(crate) enum GithubAutogenLuaPlan {
    Trackable {
        package_id: getter_core::PackageId,
        metadata: Value,
        version_lua: String,
        candidates: Vec<getter_core::UpdateCandidate>,
    },
    Skipped {
        package_id: getter_core::PackageId,
        skip_reason: String,
        diagnostic: Value,
    },
}

pub(crate) struct FdroidAutogenLuaPlan {
    pub(crate) package_id: getter_core::PackageId,
    pub(crate) metadata: Value,
    pub(crate) version_lua: String,
}

fn parse_package_id_from_lua(kind: &str, slug: &str) -> Result<getter_core::PackageId, String> {
    let pkg_kind = match kind {
        "android" => getter_core::PackageKind::Android,
        "magisk" => getter_core::PackageKind::Magisk,
        "generic" => getter_core::PackageKind::Generic,
        other => return Err(format!("unsupported autogen package kind '{other}'")),
    };
    getter_core::PackageId::new(pkg_kind, slug).map_err(|err| err.to_string())
}

pub(crate) fn github_android_package_id_via_lua(
    owner: &str,
    repo: &str,
    android_package: &str,
) -> Result<getter_core::PackageId, String> {
    let run = || -> mlua::Result<(String, String)> {
        let lua = Lua::new();
        getter_core::lua::install_builtin_luaclass_loader(&lua)?;
        let require: mlua::Function = lua.globals().get("require")?;
        let module: Table = require.call("luaclass.autogen")?;
        let id_fn: mlua::Function = module.get("github_android_package_id")?;
        let tbl: Table = id_fn.call((owner, repo, android_package))?;
        Ok((tbl.get("kind")?, tbl.get("slug")?))
    };
    let (kind, slug) = run().map_err(|err| err.to_string())?;
    parse_package_id_from_lua(&kind, &slug)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_github_android_autogen_via_lua(
    owner: &str,
    repo: &str,
    android_package: &str,
    display_name: &str,
    include_prereleases: bool,
    asset_filter: &getter_providers::GithubAssetFilter,
    releases: &[getter_providers::GithubRelease],
    cache_key: &str,
) -> Result<GithubAutogenLuaPlan, String> {
    if let Some(pattern) = asset_filter.include.as_deref() {
        regex::Regex::new(pattern).map_err(|source| {
            getter_providers::GithubProviderError::AssetFilterRegex {
                filter_kind: "include",
                pattern: pattern.to_owned(),
                source,
            }
            .to_string()
        })?;
    }
    if let Some(pattern) = asset_filter.exclude.as_deref() {
        regex::Regex::new(pattern).map_err(|source| {
            getter_providers::GithubProviderError::AssetFilterRegex {
                filter_kind: "exclude",
                pattern: pattern.to_owned(),
                source,
            }
            .to_string()
        })?;
    }
    let run = || -> mlua::Result<Value> {
        let lua = Lua::new();
        getter_core::lua::install_builtin_luaclass_loader(&lua)?;
        let getter = lua.create_table()?;
        let regex_tbl = lua.create_table()?;
        regex_tbl.set(
            "is_match",
            lua.create_function(|_, (pattern, text): (String, String)| {
                let re = regex::Regex::new(&pattern).map_err(mlua::Error::external)?;
                Ok(re.is_match(&text))
            })?,
        )?;
        getter.set("regex", regex_tbl)?;
        lua.globals().set("getter", getter)?;

        let require: mlua::Function = lua.globals().get("require")?;
        let module: Table = require.call("luaclass.autogen")?;
        let rule_fn: mlua::Function = module.get("github_android_rule")?;
        let spec = serde_json::json!({
            "owner": owner,
            "repo": repo,
            "android_package": android_package,
            "display_name": display_name,
            "include_prereleases": include_prereleases,
            "asset": {
                "include": asset_filter.include,
                "exclude": asset_filter.exclude,
                "apk_only": asset_filter.apk_only,
            },
            "releases": releases,
            "cache_key": cache_key,
        });
        let spec_lua = json_value_to_lua(&lua, spec)?;
        let result_lua: LuaValue = rule_fn.call(spec_lua)?;
        lua_value_to_json(result_lua)
    };
    let result = run().map_err(|err| err.to_string())?;
    let kind = result["package_id_kind"]
        .as_str()
        .ok_or_else(|| "luaclass.autogen.github_android_rule missing package_id_kind".to_owned())?;
    let slug = result["package_id_slug"]
        .as_str()
        .ok_or_else(|| "luaclass.autogen.github_android_rule missing package_id_slug".to_owned())?;
    let package_id = parse_package_id_from_lua(kind, slug)?;
    if result["trackable"].as_bool() == Some(true) {
        let metadata = result["metadata"].clone();
        let version_lua = result["version_lua"]
            .as_str()
            .ok_or_else(|| "luaclass.autogen.github_android_rule missing version_lua".to_owned())?
            .to_owned();
        let candidates_val = result["candidates"].clone();
        let candidates: Vec<getter_core::UpdateCandidate> =
            if candidates_val.as_object().is_some_and(|map| map.is_empty()) {
                Vec::new()
            } else {
                serde_json::from_value(candidates_val).map_err(|err| err.to_string())?
            };
        Ok(GithubAutogenLuaPlan::Trackable {
            package_id,
            metadata,
            version_lua,
            candidates,
        })
    } else {
        let skip_reason = result["skip_reason"]
            .as_str()
            .ok_or_else(|| "luaclass.autogen.github_android_rule missing skip_reason".to_owned())?
            .to_owned();
        let diagnostic = result["diagnostic"].clone();
        Ok(GithubAutogenLuaPlan::Skipped {
            package_id,
            skip_reason,
            diagnostic,
        })
    }
}

pub(crate) fn fdroid_android_package_id_via_lua(
    package_name: &str,
) -> Result<getter_core::PackageId, String> {
    let run = || -> mlua::Result<(String, String)> {
        let lua = Lua::new();
        getter_core::lua::install_builtin_luaclass_loader(&lua)?;
        let require: mlua::Function = lua.globals().get("require")?;
        let module: Table = require.call("luaclass.autogen")?;
        let id_fn: mlua::Function = module.get("fdroid_android_package_id")?;
        let tbl: Table = id_fn.call(package_name)?;
        Ok((tbl.get("kind")?, tbl.get("slug")?))
    };
    let (kind, slug) = run().map_err(|err| err.to_string())?;
    parse_package_id_from_lua(&kind, &slug)
}

pub(crate) fn plan_fdroid_android_autogen_via_lua(
    package_name: &str,
    endpoint_id: &str,
    default_endpoint_id: &str,
) -> Result<FdroidAutogenLuaPlan, String> {
    let run = || -> mlua::Result<Value> {
        let lua = Lua::new();
        getter_core::lua::install_builtin_luaclass_loader(&lua)?;
        let require: mlua::Function = lua.globals().get("require")?;
        let module: Table = require.call("luaclass.autogen")?;
        let rule_fn: mlua::Function = module.get("fdroid_android_rule")?;
        let spec = serde_json::json!({
            "package_name": package_name,
            "endpoint_id": endpoint_id,
            "default_endpoint_id": default_endpoint_id,
        });
        let spec_lua = json_value_to_lua(&lua, spec)?;
        let result_lua: LuaValue = rule_fn.call(spec_lua)?;
        lua_value_to_json(result_lua)
    };
    let result = run().map_err(|err| err.to_string())?;
    let kind = result["package_id_kind"]
        .as_str()
        .ok_or_else(|| "luaclass.autogen.fdroid_android_rule missing package_id_kind".to_owned())?;
    let slug = result["package_id_slug"]
        .as_str()
        .ok_or_else(|| "luaclass.autogen.fdroid_android_rule missing package_id_slug".to_owned())?;
    let package_id = parse_package_id_from_lua(kind, slug)?;
    let metadata = result["metadata"].clone();
    let version_lua = result["version_lua"]
        .as_str()
        .ok_or_else(|| "luaclass.autogen.fdroid_android_rule missing version_lua".to_owned())?
        .to_owned();
    Ok(FdroidAutogenLuaPlan {
        package_id,
        metadata,
        version_lua,
    })
}

fn json_value_to_lua(lua: &Lua, value: Value) -> mlua::Result<LuaValue> {
    match value {
        Value::Null => Ok(LuaValue::Nil),
        Value::Bool(b) => Ok(LuaValue::Boolean(b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                // Integer conversion is fallible on 32-bit targets and infallible on 64-bit.
                match mlua::Integer::try_from(i) {
                    Ok(lua_i) => return Ok(LuaValue::Integer(lua_i)),
                    #[allow(unreachable_patterns)]
                    Err(_) => return Ok(LuaValue::Number(i as f64)),
                }
            }
            if let Some(u) = n.as_u64() {
                if let Ok(lua_i) = mlua::Integer::try_from(u) {
                    return Ok(LuaValue::Integer(lua_i));
                }
            }
            n.as_f64()
                .map(LuaValue::Number)
                .ok_or_else(|| mlua::Error::external(format!("unsupported JSON number {n}")))
        }
        Value::String(s) => Ok(LuaValue::String(lua.create_string(&s)?)),
        Value::Array(items) => {
            let table = lua.create_table_with_capacity(items.len(), 0)?;
            for (index, item) in items.into_iter().enumerate() {
                table.set(index + 1, json_value_to_lua(lua, item)?)?;
            }
            Ok(LuaValue::Table(table))
        }
        Value::Object(map) => {
            let table = lua.create_table_with_capacity(0, map.len())?;
            for (key, item) in map {
                table.set(key, json_value_to_lua(lua, item)?)?;
            }
            Ok(LuaValue::Table(table))
        }
    }
}

fn lua_value_to_json(value: LuaValue) -> mlua::Result<Value> {
    match value {
        LuaValue::Nil => Ok(Value::Null),
        LuaValue::Boolean(b) => Ok(Value::Bool(b)),
        LuaValue::Integer(i) => Ok(Value::Number(i.into())),
        LuaValue::Number(n) => serde_json::Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| mlua::Error::external("non-finite Lua number cannot be serialized")),
        LuaValue::String(s) => Ok(Value::String(s.to_str()?.to_owned())),
        LuaValue::Table(table) => lua_table_to_json(table),
        LuaValue::UserData(ud) => match getter_core::json_view::try_userdata_to_json(&ud)
            .map_err(mlua::Error::external)?
        {
            Some(json) => Ok(json),
            None => Err(mlua::Error::external("unsupported Lua userdata value")),
        },
        other => Err(mlua::Error::external(format!(
            "unsupported Lua value type '{}'",
            other.type_name()
        ))),
    }
}

fn lua_table_to_json(table: Table) -> mlua::Result<Value> {
    let mut keys = Vec::new();
    let mut max_index = 0usize;
    let mut all_positive_ints = true;
    for pair in table.clone().pairs::<LuaValue, LuaValue>() {
        let (k, _) = pair?;
        match k {
            LuaValue::Integer(i) if i >= 1 => {
                let idx = i as usize;
                if idx > max_index {
                    max_index = idx;
                }
                keys.push(idx);
            }
            _ => {
                all_positive_ints = false;
                break;
            }
        }
    }

    if all_positive_ints && !keys.is_empty() && keys.len() == max_index {
        let mut items = Vec::with_capacity(max_index);
        for index in 1..=max_index {
            items.push(lua_value_to_json(table.get(index)?)?);
        }
        return Ok(Value::Array(items));
    }

    let mut object = Map::new();
    for pair in table.pairs::<LuaValue, LuaValue>() {
        let (k, v) = pair?;
        let key = match k {
            LuaValue::String(s) => s.to_str()?.to_owned(),
            LuaValue::Integer(i) => i.to_string(),
            other => {
                return Err(mlua::Error::external(format!(
                    "unsupported Lua table key type '{}'",
                    other.type_name()
                )))
            }
        };
        object.insert(key, lua_value_to_json(v)?);
    }
    Ok(Value::Object(object))
}
/// Rewrites `url` using the first granted mirror in `etc/portage/mirrors`
/// for `group` (prefix group `<group>`, then origin-replacement group
/// `<group>-origin`). Returns `url` unchanged when no granted mirror applies.
fn rewrite_url_with_granted_mirrors(data_dir: &Path, url: &str, group: Option<&str>) -> String {
    let Some(group) = group.map(str::trim).filter(|g| !g.is_empty()) else {
        return url.to_owned();
    };
    let layout = crate::config::ConfigLayout::new(data_dir);
    let Ok(doc) = crate::config::load_mirrors_document(&layout) else {
        return url.to_owned();
    };
    let mirrors = doc.groups();
    let origin_group = format!("{group}-origin");
    for (group_name, origin_style) in [(group, false), (origin_group.as_str(), true)] {
        if let Some(entries) = mirrors.get(group_name) {
            for mirror in entries {
                if let Some(candidate) =
                    crate::download::rewrite_github_mirror_url(mirror, url, origin_style)
                {
                    if let Some(host) = crate::download::http_url_host(&candidate) {
                        let perm = format!("network:host:{host}");
                        if is_loopback_host(&host)
                            || crate::permissions::require_ids(data_dir, &[perm]).is_ok()
                        {
                            return candidate;
                        }
                    }
                }
            }
        }
    }
    url.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lua_provider_host::{
        evaluate_provider_backed_package_with_luaclass_and_http, ProviderBackedPackageEvalConfig,
    };
    use getter_core::provider_setup::{SecretStore, SecretStoreError};
    use getter_core::repository::RepositoryPackageDirectoryLayout;
    use getter_core::RepositoryId;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;
    use tempfile::TempDir;

    struct MemorySecretStore(BTreeMap<String, String>);

    impl SecretStore for MemorySecretStore {
        fn get_for_host(&self, secret_ref: &str) -> Result<Option<String>, SecretStoreError> {
            Ok(self.0.get(secret_ref).cloned())
        }
        fn has(&self, secret_ref: &str) -> Result<bool, SecretStoreError> {
            Ok(self.0.contains_key(secret_ref))
        }
        fn put(&self, _secret_ref: &str, _value: &str) -> Result<(), SecretStoreError> {
            Ok(())
        }
        fn delete(&self, _secret_ref: &str) -> Result<bool, SecretStoreError> {
            Ok(false)
        }
    }

    type MockHttpHandler = Box<dyn Fn(&LuaHttpRequest, usize) -> Result<LuaHttpResponse, String>>;

    struct MockHttpTransport {
        requests: Rc<RefCell<Vec<LuaHttpRequest>>>,
        handler: MockHttpHandler,
    }

    impl MockHttpTransport {
        fn new<F>(handler: F) -> (Rc<Self>, Rc<RefCell<Vec<LuaHttpRequest>>>)
        where
            F: Fn(&LuaHttpRequest, usize) -> Result<LuaHttpResponse, String> + 'static,
        {
            let requests = Rc::new(RefCell::new(Vec::new()));
            let transport = Rc::new(Self {
                requests: Rc::clone(&requests),
                handler: Box::new(handler),
            });
            (transport, requests)
        }
    }

    impl LuaHttpTransport for MockHttpTransport {
        fn get(&self, request: &LuaHttpRequest) -> Result<LuaHttpResponse, String> {
            let index = self.requests.borrow().len();
            self.requests.borrow_mut().push(request.clone());
            (self.handler)(request, index)
        }
    }

    fn base_eval_config(mode: ProviderCacheMode) -> ProviderBackedPackageEvalConfig {
        ProviderBackedPackageEvalConfig {
            mode,
            fdroid_endpoint_id: None,
            fdroid_endpoint_url: None,
            fdroid_index_xml: None,
            fdroid_catalog_transport: None,
            github_endpoint_id: None,
            github_api_base_url: None,
            github_releases_json: None,
            github_release_transport: None,
            github_include_prereleases: false,
            gitlab_releases_json: None,
            gitlab_release_transport: None,
            coolapk_detail_json: None,
            coolapk_detail_transport: None,
            coolapk_history_json: None,
            coolapk_offline_fixtures: true,
            google_play_bridge: None,
            lsposed_modules_json: None,
            lsposed_catalog_transport: None,
        }
    }

    fn write_test_package(
        repo_root: &Path,
        category: &str,
        name: &str,
        script: &str,
    ) -> RepositoryPackageDirectoryLayout {
        let pkg_dir = repo_root.join(category).join("app").join(name);
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"android:app","android":{"package_name":"com.example.test"},"lua":{"9999.lua":{"permission":["allow_free_network"]}}}"#,
        )
        .unwrap();
        fs::write(
            pkg_dir.join("9999.lua"),
            format!("#!/bin/upa-lua v1\n{script}"),
        )
        .unwrap();
        RepositoryPackageDirectoryLayout::load(repo_root).unwrap()
    }

    fn grant_all(data_dir: &Path, ids: &[&str]) {
        crate::permissions::grant(data_dir, "allow_free_network").unwrap();
        for id in ids {
            crate::permissions::grant(data_dir, id).unwrap();
        }
    }

    const CLOVER_RELEASES_JSON: &str = r#"[
      {
        "tag_name": "v0.2.4",
        "name": "v0.2.4",
        "body": "Release 0.2.4",
        "draft": false,
        "prerelease": false,
        "assets": [
          {
            "name": "PixivClover_0.2.4.apk",
            "browser_download_url": "https://github.com/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk",
            "content_type": "application/vnd.android.package-archive",
            "size": 12345678
          }
        ]
      }
    ]"#;

    const CLOVER_ATOM_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Release notes from Pixiv-Clover</title>
  <entry>
    <id>tag:github.com,2008:Repository/490953660/v0.2.4</id>
    <updated>2026-12-25T08:23:24Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/CeuiLiSA/Pixiv-Clover/releases/tag/v0.2.4"/>
    <title>v0.2.4</title>
    <content type="html">&lt;p&gt;v0.2.4 changelog&lt;/p&gt;</content>
  </entry>
</feed>"#;

    const CLOVER_EXPANDED_ASSETS_HTML: &str = r#"<div><ul>
  <li class="Box-row">
    <a href="/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk" rel="nofollow">
      <span>PixivClover_0.2.4.apk</span>
    </a>
    <span>sha256:83d7a74507356d1228b4e06f814f1413b799d55a23647dc60ec2e36666f95a65</span>
  </li>
  <li class="Box-row">
    <a href="/CeuiLiSA/Pixiv-Clover/archive/refs/tags/v0.2.4.zip" rel="nofollow">Source code (zip)</a>
  </li>
</ul></div>"#;

    #[test]
    fn generic_http_cache_handles_200_cache_hit_304_revalidation_and_update() {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(data_dir.path(), &["network:host:example.test"]);

        let script = r#"
local http_cache = require("luaclass.http_cache")
local res = http_cache.fetch_json({
  cache_key = "custom:example:v1",
  provider = "custom",
  url = "https://example.test/releases.json",
  headers = { ["Accept"] = "application/json" },
})
return package_version {
  name = res.value.version .. (res.revalidated and ":304" or ":200"),
  updates = {
    {
      version = res.value.version,
      artifacts = {
        { name = "app.apk", url = "https://example.test/app.apk", file_name = "app.apk" }
      }
    }
  }
}
"#;
        let layout = write_test_package(repo_dir.path(), "android", "custom-app", script);
        let repo_id = RepositoryId::new("test-repo").unwrap();
        let pkg = layout.packages.first().unwrap();
        let meta = layout.package_metadata(pkg).unwrap();
        let ver_script = layout.unambiguous_version_script(pkg).unwrap();

        let (transport, requests) = MockHttpTransport::new(|req, idx| {
            let mut headers = BTreeMap::new();
            match idx {
                0 => {
                    assert!(!req.headers.contains_key("If-None-Match"));
                    headers.insert("etag".to_owned(), r#""etag-v1""#.to_owned());
                    headers.insert(
                        "last-modified".to_owned(),
                        "Wed, 01 Jan 2026 00:00:00 GMT".to_owned(),
                    );
                    Ok(LuaHttpResponse {
                        status: 200,
                        headers,
                        body: r#"{"version":"1.0.0"}"#.to_owned(),
                        authenticated: false,
                    })
                }
                1 => {
                    assert_eq!(
                        req.headers.get("If-None-Match").map(String::as_str),
                        Some(r#""etag-v1""#)
                    );
                    assert_eq!(
                        req.headers.get("If-Modified-Since").map(String::as_str),
                        Some("Wed, 01 Jan 2026 00:00:00 GMT")
                    );
                    headers.insert("etag".to_owned(), r#""etag-v1""#.to_owned());
                    Ok(LuaHttpResponse {
                        status: 304,
                        headers,
                        body: String::new(),
                        authenticated: false,
                    })
                }
                2 => {
                    assert_eq!(
                        req.headers.get("If-None-Match").map(String::as_str),
                        Some(r#""etag-v1""#)
                    );
                    headers.insert("etag".to_owned(), r#""etag-v2""#.to_owned());
                    Ok(LuaHttpResponse {
                        status: 200,
                        headers,
                        body: r#"{"version":"2.0.0"}"#.to_owned(),
                        authenticated: false,
                    })
                }
                _ => panic!("unexpected HTTP request index {idx}"),
            }
        });

        // 1. Initial 200 miss
        let r1 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::UseCached),
            Some(Rc::clone(&transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(r1.package.name, "1.0.0:200");
        assert_eq!(requests.borrow().len(), 1);

        // 2. Cached hit (no HTTP call)
        let r2 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::UseCached),
            Some(Rc::clone(&transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(r2.package.name, "1.0.0:200");
        assert_eq!(requests.borrow().len(), 1);

        // 3. ForceRefresh -> sends If-None-Match + If-Modified-Since -> 304 renews cache
        let r3 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(r3.package.name, "1.0.0:304");
        assert_eq!(requests.borrow().len(), 2);

        // 4. ForceRefresh -> 200 updates body and ETag
        let r4 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(r4.package.name, "2.0.0:200");
        assert_eq!(requests.borrow().len(), 3);

        let db = CacheDb::open(data_dir.path().join("cache.db")).unwrap();
        let stored = db.provider_response("custom:example:v1").unwrap().unwrap();
        assert_eq!(stored.freshness_json["etag"], r#""etag-v2""#);
    }

    #[test]
    fn github_lua_uses_etag_304_and_falls_back_to_atom_on_unauthenticated_rate_limit() {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(
            data_dir.path(),
            &["source:github", "network:host:api.github.com"],
        );

        let script = r#"
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "Clover",
  owner = "CeuiLiSA",
  repo = "Pixiv-Clover",
  android_package = "com.example.test",
}
"#;
        let layout = write_test_package(repo_dir.path(), "android", "clover", script);
        let repo_id = RepositoryId::new("test-repo").unwrap();
        let pkg = layout.packages.first().unwrap();
        let meta = layout.package_metadata(pkg).unwrap();
        let ver_script = layout.unambiguous_version_script(pkg).unwrap();

        // Part A: 403 rate limit on cold cache -> Atom + expanded_assets fallback
        let (fallback_transport, fallback_reqs) = MockHttpTransport::new(|req, _idx| {
            if req.url.contains("/repos/CeuiLiSA/Pixiv-Clover/releases") {
                let mut headers = BTreeMap::new();
                headers.insert("x-ratelimit-remaining".to_owned(), "0".to_owned());
                Ok(LuaHttpResponse {
                    status: 403,
                    headers,
                    body: r#"{"message":"API rate limit exceeded"}"#.to_owned(),
                    authenticated: false,
                })
            } else if req.url == "https://github.com/CeuiLiSA/Pixiv-Clover/releases.atom" {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: CLOVER_ATOM_XML.to_owned(),
                    authenticated: false,
                })
            } else if req.url
                == "https://github.com/CeuiLiSA/Pixiv-Clover/releases/expanded_assets/v0.2.4"
            {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: CLOVER_EXPANDED_ASSETS_HTML.to_owned(),
                    authenticated: false,
                })
            } else {
                panic!("unexpected URL: {}", req.url);
            }
        });

        let fb_eval = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&fallback_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(fb_eval.package.updates.len(), 1);
        assert_eq!(fb_eval.package.updates[0].version, "v0.2.4");
        assert_eq!(fb_eval.package.updates[0].artifacts.len(), 1);
        assert_eq!(
            fb_eval.package.updates[0].artifacts[0].url,
            "https://github.com/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk"
        );
        assert_eq!(fallback_reqs.borrow().len(), 3);

        // Part B: Normal 200 with ETag followed by 304 Not Modified
        let (etag_transport, etag_reqs) = MockHttpTransport::new(|req, idx| {
            let mut headers = BTreeMap::new();
            if idx == 0 {
                headers.insert("etag".to_owned(), r#""gh-v024""#.to_owned());
                Ok(LuaHttpResponse {
                    status: 200,
                    headers,
                    body: CLOVER_RELEASES_JSON.to_owned(),
                    authenticated: false,
                })
            } else {
                assert_eq!(
                    req.headers.get("If-None-Match").map(String::as_str),
                    Some(r#""gh-v024""#)
                );
                Ok(LuaHttpResponse {
                    status: 304,
                    headers,
                    body: String::new(),
                    authenticated: false,
                })
            }
        });

        let r1 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&etag_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(r1.package.updates[0].version, "v0.2.4");

        let r2 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&etag_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(r2.package.updates[0].version, "v0.2.4");
        assert_eq!(etag_reqs.borrow().len(), 2);
    }

    #[test]
    fn github_public_api_requests_are_mirrored_by_http_host_while_assets_stay_canonical() {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(
            data_dir.path(),
            &[
                "source:github",
                "network:host:api.github.com",
                "network:host:ghproxy.example",
            ],
        );

        let portage_dir = data_dir.path().join("etc/portage");
        fs::create_dir_all(&portage_dir).unwrap();
        fs::write(
            portage_dir.join("mirrors"),
            "github https://ghproxy.example\n",
        )
        .unwrap();

        let gh_public_script = r#"
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "Clover",
  owner = "CeuiLiSA",
  repo = "Pixiv-Clover",
}
"#;
        let layout = write_test_package(
            repo_dir.path(),
            "android",
            "gh-pub-mirror",
            gh_public_script,
        );
        let repo_id = RepositoryId::new("test-repo").unwrap();
        let pkg = layout
            .package(
                &"android/app/gh-pub-mirror"
                    .parse::<getter_core::PackageId>()
                    .unwrap(),
            )
            .unwrap();
        let meta = layout.package_metadata(pkg).unwrap();
        let ver = layout.unambiguous_version_script(pkg).unwrap();

        let (transport, reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: CLOVER_RELEASES_JSON.to_owned(),
                authenticated: false,
            })
        });

        let res = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();

        assert_eq!(
            reqs.borrow()[0].url,
            "https://ghproxy.example/https://api.github.com/repos/CeuiLiSA/Pixiv-Clover/releases",
            "Unauthenticated public GitHub API request must be mirrored by HTTP host"
        );
        assert_eq!(
            res.package.updates[0].artifacts[0].url,
            "https://github.com/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk",
            "Asset download URL must stay canonical in Lua so only the downloader expands mirrors"
        );
    }

    #[test]
    fn github_and_gitlab_skip_mirror_for_pat_and_private_repos_while_allowing_public_asset_mirrors()
    {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(
            data_dir.path(),
            &[
                "source:github",
                "network:host:api.github.com",
                "network:host:ghproxy.example",
                "source:gitlab",
                "network:host:gitlab.com",
                "network:host:glproxy.example",
            ],
        );

        // Configure etc/portage/mirrors for both github and gitlab
        let portage_dir = data_dir.path().join("etc/portage");
        fs::create_dir_all(&portage_dir).unwrap();
        fs::write(
            portage_dir.join("mirrors"),
            "github https://ghproxy.example
gitlab https://glproxy.example
",
        )
        .unwrap();

        // Register secrets for both github.pat and gitlab.private_token
        let mut secrets = BTreeMap::new();
        secrets.insert("github.pat".to_owned(), "ghp_test_secret_token".to_owned());
        secrets.insert(
            "gitlab.private_token".to_owned(),
            "glpat_test_secret_token".to_owned(),
        );
        crate::provider_secrets::register_secret_store_for_data_dir(
            data_dir.path(),
            Arc::new(MemorySecretStore(secrets)),
        );

        // Also install an rc/hook/*.lua that wraps getter.http.get to rewrite api.github.com -> mirror;
        // PAT-authenticated GitHub API requests must bypass it via getter_builtin.http.get!
        let hook_dir = data_dir.path().join("rc/hook");
        fs::create_dir_all(&hook_dir).unwrap();
        fs::write(
            hook_dir.join("10-mirror-hook.lua"),
            r#"
local orig_get = getter.http.get
getter.http.get = function(req)
  if type(req) == "table" and type(req.url) == "string" then
    req.url = string.gsub(req.url, "^https://api%.github%.com/", "https://hook-mirror.invalid/")
  end
  return orig_get(req)
end
"#,
        )
        .unwrap();

        // 1. Public GitHub repo WITH PAT: API skips mirror, public asset download still uses mirror
        let gh_public_script = r#"
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "Clover",
  owner = "CeuiLiSA",
  repo = "Pixiv-Clover",
}
"#;
        let layout1 = write_test_package(repo_dir.path(), "android", "gh-public", gh_public_script);
        let repo_id = RepositoryId::new("test-repo").unwrap();
        let pkg1 = layout1
            .package(
                &"android/app/gh-public"
                    .parse::<getter_core::PackageId>()
                    .unwrap(),
            )
            .unwrap();
        let meta1 = layout1.package_metadata(pkg1).unwrap();
        let ver1 = layout1.unambiguous_version_script(pkg1).unwrap();

        let (gh_pub_transport, gh_pub_reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: CLOVER_RELEASES_JSON.to_owned(),
                authenticated: true,
            })
        });

        let res_gh_pub = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg1,
            &meta1,
            ver1,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&gh_pub_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(
            gh_pub_reqs.borrow()[0].url,
            "https://api.github.com/repos/CeuiLiSA/Pixiv-Clover/releases",
            "GitHub API request with PAT must NOT use mirror"
        );
        assert_eq!(
            res_gh_pub.package.updates[0].artifacts[0].url,
            "https://github.com/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk",
            "Public GitHub asset URL stays canonical; mirror expansion happens in the downloader"
        );
        assert!(
            !download_requires_direct_url(
                data_dir.path(),
                &res_gh_pub.package.updates[0].artifacts[0].url
            ),
            "Public GitHub asset should remain eligible for downloader mirror expansion"
        );
        let effective_cfg = crate::config::load_runtime_effective_config(data_dir.path()).unwrap();
        let expanded = crate::download::expand_download_urls_for_artifact(
            &res_gh_pub.package.updates[0].artifacts[0].url,
            None,
            &effective_cfg,
        );
        assert_eq!(
            expanded,
            vec![
                "https://ghproxy.example/https://github.com/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk".to_owned(),
                "https://github.com/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk".to_owned(),
            ],
            "Downloader expands public GitHub asset URL through configured mirror with canonical fallback"
        );
        assert!(
            res_gh_pub.provider_calls[0]["diagnostics"]
                .as_array()
                .unwrap()
                .is_empty(),
            "Mirror skip must be log-only, not a UI diagnostic"
        );

        // 2. Private GitHub repo WITH PAT: BOTH API and asset download skip mirror
        let gh_private_script = r#"
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "PrivateApp",
  owner = "CeuiLiSA",
  repo = "Pixiv-Clover",
  private = true,
}
"#;
        let layout2 =
            write_test_package(repo_dir.path(), "android", "gh-private", gh_private_script);
        let pkg2 = layout2
            .package(
                &"android/app/gh-private"
                    .parse::<getter_core::PackageId>()
                    .unwrap(),
            )
            .unwrap();
        let meta2 = layout2.package_metadata(pkg2).unwrap();
        let ver2 = layout2.unambiguous_version_script(pkg2).unwrap();

        let (gh_priv_transport, gh_priv_reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: CLOVER_RELEASES_JSON.to_owned(),
                authenticated: true,
            })
        });
        let res_gh_priv = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg2,
            &meta2,
            ver2,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&gh_priv_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(
            gh_priv_reqs.borrow()[0].url,
            "https://api.github.com/repos/CeuiLiSA/Pixiv-Clover/releases"
        );
        assert_eq!(
            res_gh_priv.package.updates[0].artifacts[0].url,
            "https://github.com/CeuiLiSA/Pixiv-Clover/releases/download/v0.2.4/PixivClover_0.2.4.apk",
            "Private GitHub repo asset downloads must NOT use mirror"
        );
        assert!(download_requires_direct_url(
            data_dir.path(),
            &res_gh_priv.package.updates[0].artifacts[0].url
        ));

        // 3. GitLab public & private WITH gitlab.private_token + ETag 304
        const GITLAB_RELEASES_JSON: &str = r#"[
          {
            "tag_name": "v1.5.0",
            "name": "v1.5.0",
            "description": "GitLab release",
            "upcoming_release": false,
            "assets": {
              "links": [
                {
                  "name": "AuroraStore-1.5.0.apk",
                  "url": "https://gitlab.com/AuroraOSS/AuroraStore/-/releases/v1.5.0/downloads/AuroraStore-1.5.0.apk"
                }
              ]
            }
          }
        ]"#;

        let gl_pub_script = r#"
local gitlab_android = require("luaclass.gitlab_android_apk")
return gitlab_android.package {
  name = "AuroraStore",
  owner = "AuroraOSS",
  repo = "AuroraStore",
}
"#;
        let layout3 = write_test_package(repo_dir.path(), "android", "gl-public", gl_pub_script);
        let pkg3 = layout3
            .package(
                &"android/app/gl-public"
                    .parse::<getter_core::PackageId>()
                    .unwrap(),
            )
            .unwrap();
        let meta3 = layout3.package_metadata(pkg3).unwrap();
        let ver3 = layout3.unambiguous_version_script(pkg3).unwrap();

        let (gl_transport, gl_reqs) = MockHttpTransport::new(|req, idx| {
            let mut headers = BTreeMap::new();
            if idx == 0 {
                headers.insert("etag".to_owned(), r#""gl-etag-1""#.to_owned());
                Ok(LuaHttpResponse {
                    status: 200,
                    headers,
                    body: GITLAB_RELEASES_JSON.to_owned(),
                    authenticated: true,
                })
            } else {
                assert_eq!(
                    req.headers.get("If-None-Match").map(String::as_str),
                    Some(r#""gl-etag-1""#)
                );
                Ok(LuaHttpResponse {
                    status: 304,
                    headers,
                    body: String::new(),
                    authenticated: true,
                })
            }
        });

        let res_gl_pub = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg3,
            &meta3,
            ver3,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&gl_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(
            gl_reqs.borrow()[0].url,
            "https://gitlab.com/api/v4/projects/AuroraOSS%2FAuroraStore/releases",
            "GitLab API request with token must NOT use mirror"
        );
        assert_eq!(
            res_gl_pub.package.updates[0].artifacts[0].url,
            "https://glproxy.example/https://gitlab.com/AuroraOSS/AuroraStore/-/releases/v1.5.0/downloads/AuroraStore-1.5.0.apk",
            "Public GitLab asset download should still allow mirror rewrite"
        );

        // Second ForceRefresh triggers 304 Not Modified via generic luaclass.http_cache
        let res_gl_304 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg3,
            &meta3,
            ver3,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&gl_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(res_gl_304.package.updates[0].version, "v1.5.0");
        assert_eq!(gl_reqs.borrow().len(), 2);

        // Private GitLab repo skips mirror on asset download too
        let gl_priv_script = r#"
local gitlab_android = require("luaclass.gitlab_android_apk")
return gitlab_android.package {
  name = "PrivateGL",
  owner = "AuroraOSS",
  repo = "AuroraStore",
  private = true,
}
"#;
        let layout4 = write_test_package(repo_dir.path(), "android", "gl-private", gl_priv_script);
        let pkg4 = layout4
            .package(
                &"android/app/gl-private"
                    .parse::<getter_core::PackageId>()
                    .unwrap(),
            )
            .unwrap();
        let meta4 = layout4.package_metadata(pkg4).unwrap();
        let ver4 = layout4.unambiguous_version_script(pkg4).unwrap();

        let (gl_priv_transport, _) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: GITLAB_RELEASES_JSON.to_owned(),
                authenticated: true,
            })
        });
        let res_gl_priv = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg4,
            &meta4,
            ver4,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&gl_priv_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(
            res_gl_priv.package.updates[0].artifacts[0].url,
            "https://gitlab.com/AuroraOSS/AuroraStore/-/releases/v1.5.0/downloads/AuroraStore-1.5.0.apk",
            "Private GitLab asset downloads must NOT use mirror"
        );
    }

    #[test]
    fn ureq_lua_http_transport_sends_scoped_auth_and_handles_304_over_loopback() {
        let data_dir = TempDir::new().unwrap();
        let mut secrets = BTreeMap::new();
        secrets.insert("github.pat".to_owned(), "ghp_loopback_secret".to_owned());
        crate::provider_secrets::register_secret_store_for_data_dir(
            data_dir.path(),
            Arc::new(MemorySecretStore(secrets)),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for i in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req_text = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req_text.contains("Authorization: Bearer ghp_loopback_secret")
                        || req_text.contains("authorization: Bearer ghp_loopback_secret"),
                    "expected Authorization header on loopback request {i}: {req_text}"
                );
                if i == 0 {
                    let resp = "HTTP/1.1 200 OK
ETag: \"lb-1\"
Content-Length: 2
Connection: close

[]";
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    assert!(
                        req_text.contains(r#"If-None-Match: "lb-1""#)
                            || req_text.contains(r#"if-none-match: "lb-1""#),
                        "expected If-None-Match on second request: {req_text}"
                    );
                    let resp = "HTTP/1.1 304 Not Modified
ETag: \"lb-1\"
Connection: close

";
                    stream.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        let transport = UreqLuaHttpTransport::with_data_dir(data_dir.path());
        let url = format!("http://{addr}/repos/o/r/releases");
        let r1 = transport
            .get(&LuaHttpRequest {
                method: None,
                body: None,
                decompress: None,
                select_kind: None,
                select_package: None,
                url: url.clone(),
                headers: BTreeMap::new(),
                auth_secret: Some("github.pat".to_owned()),
                permission_id: Some("github".to_owned()),
            })
            .unwrap();
        assert_eq!(r1.status, 200);
        assert!(r1.authenticated);
        assert_eq!(
            r1.headers.get("etag").map(String::as_str),
            Some(r#""lb-1""#)
        );

        let mut h2 = BTreeMap::new();
        h2.insert("If-None-Match".to_owned(), r#""lb-1""#.to_owned());
        let r2 = transport
            .get(&LuaHttpRequest {
                method: None,
                body: None,
                decompress: None,
                select_kind: None,
                select_package: None,
                url,
                headers: h2,
                auth_secret: Some("github.pat".to_owned()),
                permission_id: Some("github".to_owned()),
            })
            .unwrap();
        assert_eq!(r2.status, 304);
        assert!(r2.authenticated);

        server.join().unwrap();
    }

    /// Live smoke test against real `CeuiLiSA/Pixiv-Clover`:
    /// 1. Real GitHub REST API fetch -> ETag stored -> ForceRefresh gets 304 Not Modified.
    /// 2. Simulated 403 API rate limit -> real `github.com/.../releases.atom` +
    ///    `releases/expanded_assets/<tag>` fallback -> parses APK + sha256!
    #[test]
    #[ignore = "hits live github.com and api.github.com"]
    fn live_smoke_clover_api_304_and_atom_fallback() {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(
            data_dir.path(),
            &["source:github", "network:host:api.github.com"],
        );

        let script = r#"
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "Clover",
  owner = "CeuiLiSA",
  repo = "Pixiv-Clover",
  android_package = "com.example.test",
}
"#;
        let layout = write_test_package(repo_dir.path(), "android", "clover-live", script);
        let repo_id = RepositoryId::new("live-repo").unwrap();
        let pkg = layout.packages.first().unwrap();
        let meta = layout.package_metadata(pkg).unwrap();
        let ver_script = layout.unambiguous_version_script(pkg).unwrap();

        // 1. Live API + 304 revalidation
        let live_transport = Rc::new(UreqLuaHttpTransport::with_data_dir(data_dir.path()));
        let r1 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&live_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert!(
            !r1.package.updates.is_empty(),
            "expected live Clover releases"
        );
        println!(
            "LIVE API: latest={} artifacts={}",
            r1.package.updates[0].version, r1.package.updates[0].artifacts[0].url
        );

        let r2 = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&live_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert_eq!(r2.package.updates[0].version, r1.package.updates[0].version);
        println!(
            "LIVE 304 REVALIDATION: version={}",
            r2.package.updates[0].version
        );

        // 2. Simulated 403 rate limit on api.github.com -> real github.com releases.atom + expanded_assets
        let data_dir_fb = TempDir::new().unwrap();
        grant_all(
            data_dir_fb.path(),
            &["source:github", "network:host:api.github.com"],
        );
        let real_for_web = UreqLuaHttpTransport::with_data_dir(data_dir_fb.path());
        let (sim_transport, sim_reqs) = MockHttpTransport::new(move |req, _| {
            if req.url.contains("api.github.com") {
                let mut headers = BTreeMap::new();
                headers.insert("x-ratelimit-remaining".to_owned(), "0".to_owned());
                Ok(LuaHttpResponse {
                    status: 403,
                    headers,
                    body: r#"{"message":"API rate limit exceeded"}"#.to_owned(),
                    authenticated: false,
                })
            } else {
                real_for_web.get(req)
            }
        });
        let fb = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir_fb.path(),
            &repo_id,
            pkg,
            &meta,
            ver_script,
            None,
            base_eval_config(ProviderCacheMode::ForceRefresh),
            Some(Rc::clone(&sim_transport) as Rc<dyn LuaHttpTransport>),
        )
        .unwrap();
        assert!(
            !fb.package.updates.is_empty(),
            "expected live Atom fallback releases"
        );
        assert_eq!(fb.package.updates[0].version, r1.package.updates[0].version);
        assert!(
            fb.package.updates[0].artifacts[0].url.ends_with(".apk"),
            "expected APK artifact from live expanded_assets"
        );
        println!(
            "LIVE ATOM FALLBACK: latest={} url={} sha256={:?} requests={}",
            fb.package.updates[0].version,
            fb.package.updates[0].artifacts[0].url,
            fb.package.updates[0].artifacts[0].sha256,
            sim_reqs.borrow().len()
        );
    }

    #[test]
    fn manifest_packages_and_direct_calls_use_lua_with_manifest_enforcement() {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(
            data_dir.path(),
            &[
                "source:github",
                "network:host:api.github.com",
                "source:gitlab",
                "network:host:gitlab.com",
            ],
        );
        let gitlab_body = r#"[{"tag_name":"v1.0.0","assets":{"links":[{"name":"gl.apk","url":"https://gitlab.com/o/r/-/releases/v1.0.0/downloads/gl.apk"}]}}]"#;
        let script = r#"
local gh = getter.provider.github.release_candidates { owner = "CeuiLiSA", repo = "Pixiv-Clover", apk_only = true }
local gl = getter.provider.gitlab.release_candidates { owner = "o", repo = "r", apk_only = true }
return package_version {
  name = tostring(gh.revalidated) .. ":" .. tostring(gl.revalidated) .. ":" .. tostring(gh.candidates[1].artifacts[1].name),
  updates = gh.candidates,
}
"#;
        write_test_package(repo_dir.path(), "android", "pinned", script);
        let pkg_dir = repo_dir.path().join("android/app/pinned");
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"android:app","android":{"package_name":"com.example.test"}}"#,
        )
        .unwrap();
        let manifest = [
            CLOVER_RELEASES_JSON,
            gitlab_body,
            CLOVER_ATOM_XML,
            CLOVER_EXPANDED_ASSETS_HTML,
        ]
        .iter()
        .enumerate()
        .map(|(i, body)| format!("{} source-{i}\n", source_response_sha512(body.as_bytes())))
        .collect::<String>();
        fs::write(pkg_dir.join("Manifest"), manifest).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(repo_dir.path()).unwrap();
        let pkg = layout.packages.first().unwrap();
        let meta = layout.package_metadata(pkg).unwrap();
        let ver = layout.unambiguous_version_script(pkg).unwrap();
        let repo_id = RepositoryId::new("test-repo").unwrap();

        let mode = Rc::new(Cell::new(0));
        let handler_mode = Rc::clone(&mode);
        let (transport, requests) = MockHttpTransport::new(move |req, _| {
            let m = handler_mode.get();
            let response = |status: u16, body: &str, etag: bool| {
                let mut headers = BTreeMap::new();
                if etag {
                    headers.insert("etag".to_owned(), "\"v1\"".to_owned());
                }
                Ok(LuaHttpResponse {
                    status,
                    headers,
                    body: body.to_owned(),
                    authenticated: false,
                })
            };
            if req.url.ends_with("/releases.atom") {
                return response(200, CLOVER_ATOM_XML, false);
            }
            if req.url.contains("/expanded_assets/") {
                return response(200, CLOVER_EXPANDED_ASSETS_HTML, false);
            }
            if m == 1 {
                assert_eq!(
                    req.headers.get("If-None-Match").map(String::as_str),
                    Some("\"v1\"")
                );
                return response(304, "", true);
            }
            if m == 2 && req.url.starts_with("https://api.github.com/") {
                return response(429, "rate limited", false);
            }
            if m == 3 && req.url.starts_with("https://api.github.com/") {
                assert!(!req.headers.contains_key("If-None-Match"));
            }
            if m == 4 {
                return response(200, "[]", false);
            }
            if req.url.starts_with("https://gitlab.com/") {
                return response(200, gitlab_body, true);
            }
            response(200, CLOVER_RELEASES_JSON, true)
        });

        let evaluate = |cache_mode: ProviderCacheMode| {
            evaluate_provider_backed_package_with_luaclass_and_http(
                data_dir.path(),
                &repo_id,
                pkg,
                &meta,
                ver,
                None,
                base_eval_config(cache_mode),
                Some(Rc::clone(&transport) as Rc<dyn LuaHttpTransport>),
            )
        };

        let first = evaluate(ProviderCacheMode::ForceRefresh).unwrap();
        assert_eq!(first.package.name, "false:false:PixivClover_0.2.4.apk");
        assert_eq!(first.provider_calls.len(), 2);

        mode.set(1);
        let second = evaluate(ProviderCacheMode::ForceRefresh).unwrap();
        assert_eq!(second.package.name, "true:true:PixivClover_0.2.4.apk");

        mode.set(2);
        evaluate(ProviderCacheMode::ForceRefresh).unwrap();

        mode.set(3);
        evaluate(ProviderCacheMode::ForceRefresh).unwrap();

        let before = requests.borrow().len();
        let cached = evaluate_provider_backed_package_with_luaclass_and_http(
            data_dir.path(),
            &repo_id,
            pkg,
            &meta,
            ver,
            None,
            base_eval_config(ProviderCacheMode::CacheOnly),
            None,
        )
        .unwrap();
        assert_eq!(cached.package.updates[0].version, "v0.2.4");
        assert_eq!(requests.borrow().len(), before);

        mode.set(4);
        let error = evaluate(ProviderCacheMode::ForceRefresh)
            .err()
            .expect("unmanifested response must fail");
        assert!(
            error
                .to_string()
                .contains("package.provider.response_not_in_manifest"),
            "{error}"
        );
        let db = CacheDb::open(data_dir.path().join("cache.db")).unwrap();
        let github_key = format!(
            "github:github-releases-v1:releases:{}:CeuiLiSA/Pixiv-Clover",
            source_response_sha512(b"https://api.github.com")
        );
        // Any shared data written by a restricted package must match a verified response.
        let shared = db.provider_response(&github_key).unwrap().unwrap();
        assert_eq!(
            shared.source_response_sha512,
            vec![source_response_sha512(CLOVER_RELEASES_JSON.as_bytes())]
        );
        assert_eq!(
            normalize_lua_json(shared.response_json),
            normalize_lua_json(serde_json::from_str(CLOVER_RELEASES_JSON).unwrap())
        );
    }

    #[test]
    fn lua_rate_limit_errors_preserve_source_remediation() {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(
            data_dir.path(),
            &[
                "source:github",
                "network:host:api.github.com",
                "source:gitlab",
                "network:host:gitlab.com",
            ],
        );
        let repo_id = RepositoryId::new("test-repo").unwrap();
        for (index, call) in [
            "getter.provider.github.release_candidates { owner = 'o', repo = 'r' }",
            "getter.provider.gitlab.release_candidates { owner = 'o', repo = 'r' }",
        ]
        .iter()
        .enumerate()
        {
            let script = format!("{call}\nreturn package_version {{ name = 'unused' }}");
            let name = format!("limited-{index}");
            let layout = write_test_package(repo_dir.path(), "android", &name, &script);
            let pkg = layout
                .package(
                    &format!("android/app/{name}")
                        .parse::<getter_core::PackageId>()
                        .unwrap(),
                )
                .unwrap();
            let meta = layout.package_metadata(pkg).unwrap();
            let ver = layout.unambiguous_version_script(pkg).unwrap();
            let (transport, _) = MockHttpTransport::new(|_, _| {
                Ok(LuaHttpResponse {
                    status: 429,
                    headers: BTreeMap::new(),
                    body: "rate limit".to_owned(),
                    authenticated: false,
                })
            });
            let error = evaluate_provider_backed_package_with_luaclass_and_http(
                data_dir.path(),
                &repo_id,
                pkg,
                &meta,
                ver,
                None,
                base_eval_config(ProviderCacheMode::ForceRefresh),
                Some(Rc::clone(&transport) as Rc<dyn LuaHttpTransport>),
            )
            .err()
            .expect("rate limit without cache must fail");
            assert!(error.remediation().is_some(), "{error}");
        }
    }
    #[test]
    fn host_scoped_pat_isolation_prevents_cross_host_and_plaintext_leakage() {
        let data_dir = TempDir::new().unwrap();
        let gl_ref = crate::provider_secrets::host_scoped_secret_ref(
            "gitlab",
            "git.internal.example",
            "private_token",
        )
        .unwrap();
        assert_eq!(gl_ref, "gitlab.host.h_git__internal__example.private_token");

        let gitea_ref =
            crate::provider_secrets::host_scoped_secret_ref("gitea", "forge.corp.example", "token")
                .unwrap();
        let az_ref = crate::provider_secrets::host_scoped_secret_ref(
            "azure_devops",
            "tfs.corp.example",
            "pat",
        )
        .unwrap();
        let sav_ref = crate::provider_secrets::host_scoped_secret_ref(
            "savannah",
            "savane.corp.example",
            "token",
        )
        .unwrap();

        let mut secrets = BTreeMap::new();
        secrets.insert(gl_ref.clone(), "glpat-internal-only".to_owned());
        secrets.insert(gitea_ref.clone(), "gitea-internal-only".to_owned());
        secrets.insert(az_ref.clone(), "az-internal-pat".to_owned());
        secrets.insert(sav_ref.clone(), "sav-internal-token".to_owned());
        secrets.insert("gitee.token".to_owned(), "gitee-tok".to_owned());
        secrets.insert("bitbucket.token".to_owned(), "alice:apppass".to_owned());
        secrets.insert("azure_devops.pat".to_owned(), "cloud-pat".to_owned());
        crate::provider_secrets::register_secret_store_for_data_dir(
            data_dir.path(),
            Arc::new(MemorySecretStore(secrets)),
        );

        let transport = UreqLuaHttpTransport::with_data_dir(data_dir.path());

        // Exact HTTPS host match succeeds
        let gl_ok = transport
            .resolve_scoped_auth(&gl_ref, "https://git.internal.example/api/v4/projects")
            .expect("exact self-hosted GitLab host must receive its token");
        assert_eq!(gl_ok.header_name(), "PRIVATE-TOKEN");
        assert_eq!(gl_ok.header_value(), "glpat-internal-only");

        // Must NEVER leak to gitlab.com, mirrors, spoofed hostnames, or plaintext HTTP
        assert!(
            transport
                .resolve_scoped_auth(&gl_ref, "https://gitlab.com/api/v4/projects")
                .is_none(),
            "host-scoped token must never be sent to gitlab.com"
        );
        assert!(
            transport
                .resolve_scoped_auth(&gl_ref, "https://mirror.example/api/v4/projects")
                .is_none(),
            "host-scoped token must never be sent to a mirror"
        );
        assert!(
            transport
                .resolve_scoped_auth(&gl_ref, "https://evil-git.internal.example/api/v4/projects")
                .is_none(),
            "host-scoped token must never match suffix-spoofed host"
        );
        assert!(
            transport
                .resolve_scoped_auth(&gl_ref, "http://git.internal.example/api/v4/projects")
                .is_none(),
            "host-scoped token must never be sent over plaintext HTTP"
        );

        // Self-hosted Gitea / Forgejo
        let gitea_ok = transport
            .resolve_scoped_auth(&gitea_ref, "https://forge.corp.example/api/v1/user")
            .unwrap();
        assert_eq!(gitea_ok.header_name(), "Authorization");
        assert_eq!(gitea_ok.header_value(), "token gitea-internal-only");
        assert!(transport
            .resolve_scoped_auth(&gitea_ref, "https://codeberg.org/api/v1/user")
            .is_none());

        // Self-hosted Azure DevOps Server (Basic :<pat>)
        let az_ok = transport
            .resolve_scoped_auth(
                &az_ref,
                "https://tfs.corp.example/DefaultCollection/_apis/git",
            )
            .unwrap();
        assert_eq!(az_ok.header_name(), "Authorization");
        assert!(az_ok.header_value().starts_with("Basic "));
        assert!(transport
            .resolve_scoped_auth(&az_ref, "https://dev.azure.com/org/proj/_apis/git")
            .is_none());

        // Self-hosted Savane
        let sav_ok = transport
            .resolve_scoped_auth(&sav_ref, "https://savane.corp.example/releases/foo/")
            .unwrap();
        assert_eq!(sav_ok.header_value(), "Bearer sav-internal-token");
        assert!(transport
            .resolve_scoped_auth(&sav_ref, "https://download.savannah.gnu.org/releases/foo/")
            .is_none());

        // Global Gitee / Bitbucket (user:pass -> Basic) / Azure DevOps Cloud
        let gitee_ok = transport
            .resolve_scoped_auth("gitee.token", "https://gitee.com/api/v5/user")
            .unwrap();
        assert_eq!(gitee_ok.header_value(), "Bearer gitee-tok");
        assert!(transport
            .resolve_scoped_auth("gitee.token", "https://evil.example/api/v5/user")
            .is_none());

        let bb_ok = transport
            .resolve_scoped_auth("bitbucket.token", "https://api.bitbucket.org/2.0/user")
            .unwrap();
        assert!(bb_ok.header_value().starts_with("Basic "));

        let az_cloud_ok = transport
            .resolve_scoped_auth(
                "azure_devops.pat",
                "https://dev.azure.com/org/proj/_apis/git",
            )
            .unwrap();
        assert!(az_cloud_ok.header_value().starts_with("Basic "));
    }

    #[test]
    fn more_forges_lua_providers_parse_releases_with_mock_http() {
        let data_dir = TempDir::new().unwrap();
        let repo_dir = TempDir::new().unwrap();
        grant_all(
            data_dir.path(),
            &[
                "source:gitee",
                "network:host:gitee.com",
                "source:bitbucket",
                "network:host:api.bitbucket.org",
                "source:azure_devops",
                "network:host:dev.azure.com",
                "network:host:tfs.corp.example",
                "source:sourceforge",
                "network:host:sourceforge.net",
                "source:savannah",
                "network:host:download.savannah.gnu.org",
                "network:host:savane.internal.example",
                "source:launchpad",
                "network:host:api.launchpad.net",
                "source:ourproject",
                "network:host:ourproject.org",
                "source:gitlab",
                "network:host:gitlab.com",
                "network:host:git.internal.example",
            ],
        );

        let repo_id = RepositoryId::new("test-more-forges").unwrap();

        let eval_script = |pkg_name: &str, script: &str, transport: Rc<dyn LuaHttpTransport>| {
            let layout = write_test_package(repo_dir.path(), "android", pkg_name, script);
            let pkg_id: getter_core::PackageId = format!("android/app/{pkg_name}").parse().unwrap();
            let pkg = layout.package(&pkg_id).unwrap();
            let meta = layout.package_metadata(pkg).unwrap();
            let ver = layout.unambiguous_version_script(pkg).unwrap();
            evaluate_provider_backed_package_with_luaclass_and_http(
                data_dir.path(),
                &repo_id,
                pkg,
                &meta,
                ver,
                None,
                base_eval_config(ProviderCacheMode::ForceRefresh),
                Some(transport),
            )
            .unwrap()
        };

        // 1. Gitee
        let (gitee_t, gitee_reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"[{"tag_name":"v2.1.0","name":"v2.1.0","body":"notes","prerelease":false,"assets":[{"name":"demo-2.1.0.apk","browser_download_url":"https://gitee.com/acme/demo/releases/download/v2.1.0/demo-2.1.0.apk"}]}]"#.to_owned(),
                authenticated: false,
            })
        });
        let gitee_res = eval_script(
            "gitee-demo",
            r#"
local gitee = require("luaclass.gitee_releases")
local env = gitee.release_candidates { owner = "acme", repo = "demo", apk_only = true }
return { name = "Gitee Demo", updates = env.candidates }
"#,
            gitee_t,
        );
        assert_eq!(gitee_res.package.updates[0].version, "v2.1.0");
        assert_eq!(
            gitee_reqs.borrow()[0].auth_secret.as_deref(),
            Some("gitee.token")
        );

        // 2. Bitbucket (empty downloads -> tags fallback)
        let (bb_t, bb_reqs) = MockHttpTransport::new(|req, _| {
            if req.url.contains("/downloads") {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"values":[]}"#.to_owned(),
                    authenticated: false,
                })
            } else {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"values":[{"name":"v1.4.2","message":"release 1.4.2"}]}"#.to_owned(),
                    authenticated: false,
                })
            }
        });
        let bb_res = eval_script(
            "bb-demo",
            r#"
local bb = require("luaclass.bitbucket_releases")
local env = bb.release_candidates { workspace = "acme", repo = "tool" }
return { name = "BB Demo", updates = env.candidates }
"#,
            bb_t,
        );
        assert_eq!(bb_res.package.updates[0].version, "v1.4.2");
        assert_eq!(
            bb_res.package.updates[0].artifacts[0].url,
            "https://bitbucket.org/acme/tool/get/v1.4.2.zip"
        );
        assert_eq!(bb_reqs.borrow().len(), 2);

        // 3. Azure DevOps Server (self-hosted with host-scoped PAT)
        let (az_t, az_reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"value":[{"name":"refs/tags/v1.0.0","objectId":"aaa"},{"name":"refs/tags/v2.0.0","objectId":"bbb"}]}"#.to_owned(),
                authenticated: true,
            })
        });
        let az_res = eval_script(
            "az-demo",
            r#"
local az = require("luaclass.azure_devops_releases")
local env = az.release_candidates { host = "tfs.corp.example", collection = "DefaultCollection", project = "Core", repo = "agent" }
return { name = "AZ Demo", updates = env.candidates }
"#,
            az_t,
        );
        assert_eq!(az_res.package.updates[0].version, "v2.0.0");
        assert!(az_res.package.updates[0].artifacts[0]
            .url
            .contains("$format=zip"));
        assert_eq!(
            az_reqs.borrow()[0].auth_secret.as_deref(),
            Some("azure_devops.host.h_tfs__corp__example.pat")
        );

        // 4. SourceForge RSS
        let (sf_t, _sf_reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"<rss><channel><item><title><![CDATA[/v3.2.1/mytool-3.2.1.tar.gz]]></title><link>https://sourceforge.net/projects/mytool/files/v3.2.1/mytool-3.2.1.tar.gz/download</link></item></channel></rss>"#.to_owned(),
                authenticated: false,
            })
        });
        let sf_res = eval_script(
            "sf-demo",
            r#"
local sf = require("luaclass.sourceforge_releases")
local env = sf.release_candidates { project = "mytool" }
return { name = "SF Demo", updates = env.candidates }
"#,
            sf_t,
        );
        assert_eq!(sf_res.package.updates[0].version, "3.2.1");

        // 5. GNU Savannah & self-hosted Savane
        let (sav_t, sav_reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"<html><body><a href="hello-2.10.tar.gz">hello-2.10.tar.gz</a><a href="hello-2.10.tar.gz.sig">sig</a><a href="hello-2.12.tar.xz">hello-2.12.tar.xz</a></body></html>"#.to_owned(),
                authenticated: false,
            })
        });
        let sav_res = eval_script(
            "sav-demo",
            r#"
local sav = require("luaclass.savannah_releases")
local env = sav.release_candidates { host = "savane.internal.example", project = "hello" }
return { name = "Savannah Demo", updates = env.candidates }
"#,
            sav_t,
        );
        assert_eq!(sav_res.package.updates[0].version, "2.12");
        assert_eq!(
            sav_reqs.borrow()[0].auth_secret.as_deref(),
            Some("savannah.host.h_savane__internal__example.token")
        );

        // 6. Launchpad
        let (lp_t, _lp_reqs) = MockHttpTransport::new(|req, _| {
            if req.url.ends_with("/releases") {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"entries":[{"version":"0.9.0","date_released":"2025-01-01","files_collection_link":"https://api.launchpad.net/1.0/myproj/0.9/0.9.0/files"},{"version":"1.2.0","date_released":"2026-06-01","release_notes":"New release","files_collection_link":"https://api.launchpad.net/1.0/myproj/1.2/1.2.0/files"}]}"#.to_owned(),
                    authenticated: false,
                })
            } else {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"entries":[{"file_link":"https://api.launchpad.net/1.0/myproj/1.2/1.2.0/+file/myproj-1.2.0.tar.gz"}]}"#.to_owned(),
                    authenticated: false,
                })
            }
        });
        let lp_res = eval_script(
            "lp-demo",
            r#"
local lp = require("luaclass.launchpad_releases")
local env = lp.release_candidates { project = "myproj", max_releases = 1 }
return { name = "LP Demo", updates = env.candidates }
"#,
            lp_t,
        );
        assert_eq!(lp_res.package.updates[0].version, "1.2.0");

        // 7. Ourproject.org (project page -> FRS page -> download link)
        let (op_t, _op_reqs) = MockHttpTransport::new(|req, _| {
            if req.url.contains("/projects/") {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"<html><a href="/frs/?group_id=42">Files</a></html>"#.to_owned(),
                    authenticated: false,
                })
            } else {
                Ok(LuaHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"<html><a href="/frs/download.php/file/99/libfoo-1.5.0.tar.gz">libfoo-1.5.0.tar.gz</a></html>"#.to_owned(),
                    authenticated: false,
                })
            }
        });
        let op_res = eval_script(
            "op-demo",
            r#"
local op = require("luaclass.ourproject_releases")
local env = op.release_candidates { project = "libfoo" }
return { name = "OP Demo", updates = env.candidates }
"#,
            op_t,
        );
        assert_eq!(op_res.package.updates[0].version, "1.5.0");
        assert_eq!(
            op_res.package.updates[0].artifacts[0].url,
            "https://ourproject.org/frs/download.php/file/99/libfoo-1.5.0.tar.gz"
        );

        // 8. Self-hosted GitLab uses host-scoped secret_ref
        let (gl_t, gl_reqs) = MockHttpTransport::new(|_req, _| {
            Ok(LuaHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"[{"tag_name":"v4.0.0","name":"v4.0.0","description":"self-hosted","upcoming_release":false,"project_id":7,"assets":{"links":[{"name":"app-4.0.0.apk","url":"https://git.internal.example/acme/app/-/releases/v4.0.0/downloads/app-4.0.0.apk"}]}}]"#.to_owned(),
                authenticated: true,
            })
        });
        let gl_res = eval_script(
            "gl-selfhosted",
            r#"
local gl = require("luaclass.gitlab_releases")
local env = gl.release_candidates { host = "git.internal.example", owner = "acme", repo = "app" }
return { name = "GL Self-Hosted", updates = env.candidates }
"#,
            gl_t,
        );
        assert_eq!(gl_res.package.updates[0].version, "v4.0.0");
        assert_eq!(
            gl_reqs.borrow()[0].auth_secret.as_deref(),
            Some("gitlab.host.h_git__internal__example.private_token")
        );
    }

    #[test]
    fn new_forge_setup_modules_and_host_scoped_secret_rpcs_work() {
        let host = crate::provider_setup_host::ProviderSetupHost::new(None);
        for provider_id in [
            "gitee",
            "bitbucket",
            "azure_devops",
            "sourceforge",
            "savannah",
            "launchpad",
            "ourproject",
        ] {
            let desc = host.describe(provider_id).unwrap();
            assert_eq!(desc.provider_id, provider_id);
            let status = host.status(provider_id).unwrap();
            assert_eq!(status.provider_id, provider_id);
        }

        // Host-scoped secret put / has / delete via JSON-RPC
        let scoped = crate::provider_secrets::host_scoped_secret_ref(
            "gitlab",
            "git.internal.example",
            "private_token",
        )
        .unwrap();
        let put_resp: serde_json::Value = serde_json::from_str(
            &crate::provider_setup_rpc::handle_json_rpc_with_host(
                &host,
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "provider.setup.put_secret",
                    "params": { "provider_id": "gitlab", "secret_ref": scoped, "value": "glpat-host-1" }
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(put_resp["result"]["stored"], true);

        let has_resp: serde_json::Value =
            serde_json::from_str(&crate::provider_setup_rpc::handle_json_rpc_with_host(
                &host,
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "provider.setup.has_secret",
                    "params": { "provider_id": "gitlab", "secret_ref": scoped }
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(has_resp["result"]["present"], true);

        let del_resp: serde_json::Value =
            serde_json::from_str(&crate::provider_setup_rpc::handle_json_rpc_with_host(
                &host,
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "provider.setup.delete_secret",
                    "params": { "provider_id": "gitlab", "secret_ref": scoped }
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(del_resp["result"]["deleted"], true);

        let has_after: serde_json::Value =
            serde_json::from_str(&crate::provider_setup_rpc::handle_json_rpc_with_host(
                &host,
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "provider.setup.has_secret",
                    "params": { "provider_id": "gitlab", "secret_ref": scoped }
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(has_after["result"]["present"], false);
    }

    #[test]
    fn cache_get_view_returns_lazy_view_without_dom_and_respects_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let cache_db_path = temp.path().join("cache.db");
        let db = CacheDb::open(&cache_db_path).unwrap();
        let raw_body =
            br#"{"packages":{"org.demo.app":{"versions":{"v1":{"manifest":{"versionCode":42}}}}}}"#;
        let digest = source_response_sha512(raw_body);
        db.upsert_provider_response(&ProviderResponseUpsert {
            cache_key: "demo:index".to_owned(),
            provider: "demo".to_owned(),
            response_json: serde_json::from_slice(raw_body).unwrap(),
            source_response_sha512: vec![digest],
            provenance_schema_version: Some(PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1.to_owned()),
            freshness_json: json!({"etag": "e1"}),
        })
        .unwrap();

        let lua = Lua::new();
        let json_tbl = lua.create_table().unwrap();
        getter_core::json_view::install_json_view_helpers(&lua, &json_tbl).unwrap();
        let getter_tbl = lua.create_table().unwrap();
        getter_tbl.set("json", json_tbl).unwrap();
        lua.globals().set("getter", getter_tbl).unwrap();

        install_generic_lua_host_bindings(
            &lua,
            LuaHttpHostConfig {
                cache_db_path: cache_db_path.clone(),
                mode: ProviderCacheMode::UseCached,
                transport: None,
                allow_free_network: false,
                github_endpoint_id: "official".to_owned(),
                github_api_base_url: "https://api.github.com".to_owned(),
                manifest: None,
                cache_scope: "test".to_owned(),
                state: Rc::new(LuaHttpHostState::default()),
                ext_manifests: None,
            },
        )
        .unwrap();

        let vc: i64 = lua
            .load(
                r#"
                local entry = getter.cache.get_view("demo:index")
                assert(entry ~= nil)
                assert(entry.provider == "demo")
                assert(entry.freshness.etag == "e1")
                assert(getter.json.kind(entry.value) == "object")
                local ok = pcall(function() entry.value.packages = nil end)
                assert(not ok)
                return entry.value.packages["org.demo.app"].versions.v1.manifest.versionCode
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(vc, 42);
    }

    #[test]
    fn cache_json_view_file_sandboxes_to_cache_dir_and_blocks_escapes() {
        let temp = tempfile::tempdir().unwrap();
        let cache_db_path = temp.path().join("cache.db");
        let cache_dir = temp.path().join("cache");
        std::fs::create_dir_all(cache_dir.join("sub")).unwrap();
        std::fs::write(
            cache_dir.join("sub/index.json"),
            r#"{"apps":[{"id":"a","ver":7}]}"#,
        )
        .unwrap();
        let outside = temp.path().join("secret.json");
        std::fs::write(&outside, r#"{"secret":true}"#).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, cache_dir.join("escape_link.json")).unwrap();

        let lua = Lua::new();
        install_generic_lua_host_bindings(
            &lua,
            LuaHttpHostConfig {
                cache_db_path,
                mode: ProviderCacheMode::UseCached,
                transport: None,
                allow_free_network: false,
                github_endpoint_id: "official".to_owned(),
                github_api_base_url: "https://api.github.com".to_owned(),
                manifest: None,
                cache_scope: "test".to_owned(),
                state: Rc::new(LuaHttpHostState::default()),
                ext_manifests: None,
            },
        )
        .unwrap();

        let res: i64 = lua
            .load(
                r#"
                local v = getter.cache.json_view_file("sub/index.json")
                assert(#v.apps == 1)
                assert(v.apps[1].id == "a")

                -- Reject absolute paths
                local ok_abs = pcall(function() return getter.cache.json_view_file("/etc/passwd") end)
                assert(not ok_abs)

                -- Reject parent traversal
                local ok_trav = pcall(function() return getter.cache.json_view_file("../secret.json") end)
                assert(not ok_trav)

                -- Reject backslash traversal
                local ok_bs = pcall(function() return getter.cache.json_view_file("..\\secret.json") end)
                assert(not ok_bs)

                return v.apps[1].ver
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, 7);

        #[cfg(unix)]
        {
            let ok_sym: bool = lua
                .load(r#"local ok = pcall(function() return getter.cache.json_view_file("escape_link.json") end); return ok"#)
                .eval()
                .unwrap();
            assert!(!ok_sym, "symlink escaping cache/ must be rejected");
        }
    }

    #[test]
    fn http_download_to_cache_feeds_json_view_file_and_blocks_escapes() {
        struct StaticJsonTransport {
            status: u16,
            body: String,
        }
        impl LuaHttpTransport for StaticJsonTransport {
            fn get(&self, _request: &LuaHttpRequest) -> Result<LuaHttpResponse, String> {
                Ok(LuaHttpResponse {
                    status: self.status,
                    body: self.body.clone(),
                    headers: BTreeMap::new(),
                    authenticated: false,
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let cache_db_path = data_dir.join("cache.db");

        let lua = Lua::new();
        let getter_tbl = lua.create_table().unwrap();
        let json_tbl = lua.create_table().unwrap();
        getter_core::json_view::install_json_view_helpers(&lua, &json_tbl).unwrap();
        getter_tbl.set("json", json_tbl).unwrap();
        lua.globals().set("getter", getter_tbl).unwrap();

        install_generic_lua_host_bindings(
            &lua,
            LuaHttpHostConfig {
                cache_db_path,
                mode: ProviderCacheMode::UseCached,
                transport: Some(Rc::new(StaticJsonTransport {
                    status: 200,
                    body: r#"{"packages":{"demo":{"ver":42}}}"#.to_owned(),
                })),
                allow_free_network: true,
                github_endpoint_id: "official".to_owned(),
                github_api_base_url: "https://api.github.com".to_owned(),
                manifest: None,
                cache_scope: "test".to_owned(),
                state: Rc::new(LuaHttpHostState::default()),
                ext_manifests: None,
            },
        )
        .unwrap();

        let ver: i64 = lua
            .load(
                r#"
                local dl = getter.http.download_to_cache({
                    url = "https://example.invalid/index-v2.json",
                    path = "fdroid/index-v2.json",
                })
                assert(dl.ok == true and dl.written == true)
                assert(dl.path == "fdroid/index-v2.json")
                assert(dl.bytes > 0 and type(dl.sha512) == "string" and #dl.sha512 == 128)

                local view = getter.cache.json_view_file(dl.path)
                assert(view.packages.demo.ver == 42)

                -- Traversal must be rejected
                local ok_trav = pcall(function()
                    return getter.http.download_to_cache({
                        url = "https://example.invalid/x.json",
                        path = "../escape.json",
                    })
                end)
                assert(not ok_trav)

                return view.packages.demo.ver
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(ver, 42);
    }

    #[test]
    fn select_index_records_streams_apt_and_rpm_indexes() {
        let apt = b"Package: other\nVersion: 9\n\nPackage: curl\nVersion: 8.1-1\nFilename: pool/curl.deb\n\nPackage: curl\nVersion: 8.2-1\n\nPackage: curl-dev\nVersion: 1\n";
        let mut gz = Vec::new();
        {
            use std::io::Write as _;
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(apt).unwrap();
            enc.finish().unwrap();
        }
        let out = select_index_records(
            &gz,
            "https://deb.example/Packages.gz",
            "auto",
            "apt",
            "curl",
        )
        .unwrap();
        assert!(out.contains("Version: 8.1-1"));
        assert!(out.contains("Version: 8.2-1"));
        assert!(!out.contains("curl-dev"));
        assert!(!out.contains("other"));

        let rpm = br#"<metadata><package type="rpm"><name>curl</name><version ver="8.1"/></package><package type="rpm"><name>wget</name></package></metadata>"#;
        let out = select_index_records(
            rpm,
            "https://rpm.example/primary.xml",
            "auto",
            "rpm",
            "curl",
        )
        .unwrap();
        assert!(out.starts_with("<metadata>"));
        assert!(out.contains("<name>curl</name>"));
        assert!(!out.contains("wget"));
    }

    #[test]
    fn builtin_cdn_redirects_are_allowed_only_for_their_provider() {
        assert!(builtin_cdn_redirect_allowed(
            "github",
            "release-assets.githubusercontent.com"
        ));
        assert!(builtin_cdn_redirect_allowed(
            "github",
            "codeload.github.com"
        ));
        assert!(builtin_cdn_redirect_allowed(
            "sourceforge",
            "downloads.sourceforge.net"
        ));
        assert!(builtin_cdn_redirect_allowed(
            "sourceforge",
            "sf-west-interserver-1.dl.sourceforge.net"
        ));
        assert!(builtin_cdn_redirect_allowed(
            "crates_io",
            "static.crates.io"
        ));
        assert!(!builtin_cdn_redirect_allowed(
            "npm",
            "release-assets.githubusercontent.com"
        ));
        assert!(!builtin_cdn_redirect_allowed("github", "evil.example.com"));
        assert!(!builtin_cdn_redirect_allowed(
            "sourceforge",
            "dl.sourceforge.net.evil.com"
        ));
    }

    #[test]
    fn select_index_records_handles_real_repo_indexes_when_present() {
        for (path, kind, pkg) in [
            ("/tmp/idxsize/deb.xz", "apt", "curl"),
            ("/tmp/idxsize/ubu-univ.xz", "apt", "0ad-data"),
            ("/tmp/idxsize/fedora.zst", "rpm", "curl"),
        ] {
            let Ok(raw) = std::fs::read(path) else {
                continue;
            };
            let started = std::time::Instant::now();
            let out = select_index_records(&raw, path, "auto", kind, pkg).unwrap();
            eprintln!(
                "{path}: selected {} bytes in {:?}",
                out.len(),
                started.elapsed()
            );
            assert!(out.contains(pkg), "{path}");
        }
    }
}
