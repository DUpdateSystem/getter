//! HTTP/1.1 transport for browser-reachable JSON-RPC (`POST /rpc`) and
//! optional minimal static file serving (`--web-dir`).
//!
//! Security properties:
//! - `POST /rpc` always requires a configured shared token sent via
//!   `Authorization: Bearer <token>`. Token length and constant-time SHA-256
//!   verification happen before validating `Content-Length` or reading the body.
//! - `Content-Length` is checked against `max_request_bytes` before reading.
//! - Strict HTTP/1.x parsing rejects request-smuggling vectors (whitespace
//!   before `:`, duplicate `Content-Length`/`Authorization`/`Host`,
//!   `Transfer-Encoding`, non-zero `Content-Length` on `GET`/`HEAD`).
//! - No CORS headers are emitted; deployments serve the web UI same-origin
//!   (via Caddy/Nginx reverse proxy or `--web-dir`).
//! - `X-Forwarded-For` is consulted for the IP allowlist *only* when the
//!   immediate TCP peer matches `trusted_proxies`, walking right-to-left to
//!   pick the rightmost untrusted hop.
//! - RPC dispatch runs on `tokio::task::spawn_blocking` so slow operations
//!   (e.g. `repo.sync`, `package.check_update`) never block async workers or
//!   hit the 5s socket read timeout.

use crate::allowlist::normalize_ip;
use crate::server_expose::{dispatch_authenticated, rpc_error_line, verify_token, ServerState};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{hash_map::Entry, HashMap};
use std::io::{SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_KEEPALIVE_REQUESTS: usize = 64;
const STATIC_STREAM_CHUNK_BYTES: usize = 4 * 1024;
const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_GZIP_MIN_BYTES: usize = 512;
const ETAG_CACHE_MAX_ENTRIES: usize = 512;

/// Returns true when the initial bytes of a TCP stream look like an HTTP/1.x
/// request line rather than line-delimited JSON-RPC.
pub(crate) fn is_http_prefix(bytes: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"OPTIONS ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
    ];
    PREFIXES.iter().any(|prefix| bytes.starts_with(prefix))
}

struct ParsedRequest {
    method: String,
    target: String,
    version: String,
    headers: HashMap<String, String>,
    body_prefix: Vec<u8>,
}

enum HeaderReadError {
    Eof,
    TooLarge,
    Malformed,
    Timeout,
    Io,
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

fn is_singleton_header(key: &str) -> bool {
    matches!(
        key,
        "content-length" | "authorization" | "host" | "transfer-encoding"
    )
}

async fn read_http_headers(
    socket: &mut TcpStream,
    carry: &mut Vec<u8>,
    timeout: std::time::Duration,
) -> Result<ParsedRequest, HeaderReadError> {
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(carry) {
            break pos;
        }
        if carry.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HeaderReadError::TooLarge);
        }
        let want = (MAX_HTTP_HEADER_BYTES - carry.len()).min(chunk.len());
        match tokio::time::timeout(timeout, socket.read(&mut chunk[..want])).await {
            Ok(Ok(0)) => {
                return if carry.is_empty() {
                    Err(HeaderReadError::Eof)
                } else {
                    Err(HeaderReadError::Malformed)
                };
            }
            Ok(Ok(n)) => carry.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => return Err(HeaderReadError::Io),
            Err(_) => return Err(HeaderReadError::Timeout),
        }
    };

    let header_bytes = carry[..header_end].to_vec();
    let rest = carry[header_end + 4..].to_vec();
    carry.clear();

    let header_str = std::str::from_utf8(&header_bytes).map_err(|_| HeaderReadError::Malformed)?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or(HeaderReadError::Malformed)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HeaderReadError::Malformed)?.to_owned();
    let target = parts.next().ok_or(HeaderReadError::Malformed)?.to_owned();
    let version = parts.next().ok_or(HeaderReadError::Malformed)?.to_owned();
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || !target.starts_with('/')
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#')
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err(HeaderReadError::Malformed);
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            return Err(HeaderReadError::Malformed);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HeaderReadError::Malformed);
        };
        // Reject whitespace before ':' (RFC 9112 §5.1) and invalid header tokens.
        if !is_valid_header_name(name) {
            return Err(HeaderReadError::Malformed);
        }
        let val = value.trim();
        if !is_valid_header_value(val) {
            return Err(HeaderReadError::Malformed);
        }
        let key = name.to_ascii_lowercase();
        match headers.entry(key) {
            Entry::Occupied(mut occupied) => {
                if is_singleton_header(occupied.key()) {
                    return Err(HeaderReadError::Malformed);
                }
                occupied.get_mut().push_str(", ");
                occupied.get_mut().push_str(val);
            }
            Entry::Vacant(vacant) => {
                vacant.insert(val.to_owned());
            }
        }
    }

    if version == "HTTP/1.1" && !headers.contains_key("host") {
        return Err(HeaderReadError::Malformed);
    }

    Ok(ParsedRequest {
        method,
        target,
        version,
        headers,
        body_prefix: rest,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Resolve the effective client IP for allowlist enforcement.
///
/// Only trusts `X-Forwarded-For` when `peer_ip` is in `state.trusted_proxies`.
/// Walks right-to-left skipping trusted proxies and returns the first
/// untrusted IP (standard secure XFF traversal). Fails closed (`None`) if a
/// malformed entry is encountered before an untrusted IP.
fn effective_client_ip(
    peer_ip: IpAddr,
    headers: &HashMap<String, String>,
    state: &ServerState,
) -> Option<IpAddr> {
    let peer = normalize_ip(peer_ip);
    if !state.trusted_proxies.enabled() || !state.trusted_proxies.allows(peer) {
        return Some(peer);
    }
    let Some(xff) = headers.get("x-forwarded-for") else {
        return Some(peer);
    };
    let mut saw_any = false;
    for part in xff.rsplit(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return None;
        }
        saw_any = true;
        let ip = normalize_ip(trimmed.parse::<IpAddr>().ok()?);
        if !state.trusted_proxies.allows(ip) {
            return Some(ip);
        }
    }
    if saw_any {
        Some(peer)
    } else {
        None
    }
}

pub(crate) async fn serve_http_connection(
    mut socket: TcpStream,
    peer_ip: IpAddr,
    initial: Vec<u8>,
    state: Arc<ServerState>,
) {
    let mut carry = initial;
    for req_index in 0..MAX_KEEPALIVE_REQUESTS {
        let header_timeout = if req_index > 0 && carry.is_empty() {
            state.limits.read_timeout.min(IDLE_KEEPALIVE_TIMEOUT)
        } else {
            state.limits.read_timeout
        };
        let req = match read_http_headers(&mut socket, &mut carry, header_timeout).await {
            Ok(req) => req,
            Err(HeaderReadError::Eof) | Err(HeaderReadError::Io) => return,
            Err(HeaderReadError::Timeout) => {
                state.counters.timed_out.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Err(HeaderReadError::TooLarge) => {
                state
                    .counters
                    .rejected_oversize
                    .fetch_add(1, Ordering::Relaxed);
                let _ = write_simple_response(
                    &mut socket,
                    "431 Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    b"request headers too large",
                    &[("Cache-Control", "no-store")],
                    false,
                    state.limits.write_timeout,
                )
                .await;
                return;
            }
            Err(HeaderReadError::Malformed) => {
                let _ = write_simple_response(
                    &mut socket,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    b"bad request",
                    &[("Cache-Control", "no-store")],
                    false,
                    state.limits.write_timeout,
                )
                .await;
                return;
            }
        };

        // Enforce allowlist (with trusted-proxy X-Forwarded-For when configured).
        let allowed = match effective_client_ip(peer_ip, &req.headers, &state) {
            Some(client_ip) => state.allowlist.allows(client_ip),
            None => false,
        };
        if !allowed {
            state.counters.rejected.fetch_add(1, Ordering::Relaxed);
            let _ = write_simple_response(
                &mut socket,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                b"forbidden",
                &[("Cache-Control", "no-store")],
                false,
                state.limits.write_timeout,
            )
            .await;
            return;
        }

        let keep_alive = should_keep_alive(&req);
        let path_only = req.target.split('?').next().unwrap_or(&req.target);

        if path_only == "/rpc" {
            let cont = handle_rpc_http(&mut socket, req, &mut carry, &state, keep_alive).await;
            if !cont || !keep_alive {
                return;
            }
            continue;
        }

        // Reject Transfer-Encoding or non-zero Content-Length on non-/rpc requests
        // to prevent keep-alive request smuggling.
        if req.headers.contains_key("transfer-encoding") {
            let _ = write_simple_response(
                &mut socket,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"transfer-encoding not supported",
                &[("Cache-Control", "no-store")],
                false,
                state.limits.write_timeout,
            )
            .await;
            return;
        }
        if let Some(cl) = req.headers.get("content-length") {
            if cl.trim() != "0" {
                let _ = write_simple_response(
                    &mut socket,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    b"unexpected request body",
                    &[("Cache-Control", "no-store")],
                    false,
                    state.limits.write_timeout,
                )
                .await;
                return;
            }
        }

        if let Some(web_root) = state.web_dir.as_deref() {
            if req.method == "GET" || req.method == "HEAD" {
                let ok = handle_static_file(
                    &mut socket,
                    web_root,
                    path_only,
                    req.method == "HEAD",
                    &req.headers,
                    keep_alive,
                    state.limits.write_timeout,
                )
                .await;
                carry = req.body_prefix;
                if !ok || !keep_alive {
                    return;
                }
                continue;
            }
            let _ = write_simple_response(
                &mut socket,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                b"method not allowed",
                &[("Allow", "GET, HEAD"), ("Cache-Control", "no-store")],
                false,
                state.limits.write_timeout,
            )
            .await;
            return;
        }

        let _ = write_simple_response(
            &mut socket,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found",
            &[("Cache-Control", "no-store")],
            false,
            state.limits.write_timeout,
        )
        .await;
        return;
    }
}

fn should_keep_alive(req: &ParsedRequest) -> bool {
    let conn = req
        .headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase());
    if req.version == "HTTP/1.1" {
        !conn.as_deref().is_some_and(|v| v.contains("close"))
    } else {
        conn.as_deref().is_some_and(|v| v.contains("keep-alive"))
    }
}

async fn handle_rpc_http(
    socket: &mut TcpStream,
    req: ParsedRequest,
    carry: &mut Vec<u8>,
    state: &Arc<ServerState>,
    keep_alive: bool,
) -> bool {
    if req.method != "POST" {
        let _ = write_simple_response(
            socket,
            "405 Method Not Allowed",
            "application/json; charset=utf-8",
            rpc_error_line(Value::Null, -32600, "POST required for /rpc").as_bytes(),
            &[("Allow", "POST"), ("Cache-Control", "no-store")],
            false,
            state.limits.write_timeout,
        )
        .await;
        return false;
    }

    if req.headers.contains_key("transfer-encoding") {
        let _ = write_simple_response(
            socket,
            "411 Length Required",
            "application/json; charset=utf-8",
            rpc_error_line(Value::Null, -32600, "Content-Length required").as_bytes(),
            &[("Cache-Control", "no-store")],
            false,
            state.limits.write_timeout,
        )
        .await;
        return false;
    }

    // HTTP RPC always requires a configured token and a valid Bearer token,
    // checked before Content-Length limits or reading/parsing the body so
    // unauthenticated callers cannot probe server limits.
    if state.token_digest.is_none() {
        state.counters.unauthorized.fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            socket,
            "401 Unauthorized",
            "application/json; charset=utf-8",
            rpc_error_line(
                Value::Null,
                -32001,
                "unauthorized: HTTP RPC requires an authentication token to be configured",
            )
            .as_bytes(),
            &[
                ("WWW-Authenticate", "Bearer"),
                ("Cache-Control", "no-store"),
                ("Pragma", "no-cache"),
            ],
            false,
            state.limits.write_timeout,
        )
        .await;
        return false;
    }

    let token = req
        .headers
        .get("authorization")
        .and_then(|v| extract_bearer_token(v));
    if !token.is_some_and(|t| verify_token(state, t.as_bytes())) {
        state.counters.unauthorized.fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            socket,
            "401 Unauthorized",
            "application/json; charset=utf-8",
            rpc_error_line(
                Value::Null,
                -32001,
                "unauthorized: missing, invalid, or oversized auth token",
            )
            .as_bytes(),
            &[
                ("WWW-Authenticate", "Bearer"),
                ("Cache-Control", "no-store"),
                ("Pragma", "no-cache"),
            ],
            false,
            state.limits.write_timeout,
        )
        .await;
        return false;
    }

    let Some(content_length) = req
        .headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    else {
        let _ = write_simple_response(
            socket,
            "411 Length Required",
            "application/json; charset=utf-8",
            rpc_error_line(Value::Null, -32600, "valid Content-Length required").as_bytes(),
            &[("Cache-Control", "no-store")],
            false,
            state.limits.write_timeout,
        )
        .await;
        return false;
    };

    if content_length > state.limits.max_request_bytes {
        state
            .counters
            .rejected_oversize
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_simple_response(
            socket,
            "413 Payload Too Large",
            "application/json; charset=utf-8",
            rpc_error_line(Value::Null, -32600, "request exceeds max_request_bytes").as_bytes(),
            &[("Cache-Control", "no-store")],
            false,
            state.limits.write_timeout,
        )
        .await;
        return false;
    }

    // Read exact body bytes bounded by content_length <= max_request_bytes.
    let mut body = req.body_prefix;
    if body.len() > content_length {
        *carry = body.split_off(content_length);
    } else if body.len() < content_length {
        let mut remaining = content_length - body.len();
        let mut buf = vec![0u8; remaining.min(8192)];
        while remaining > 0 {
            let want = remaining.min(buf.len());
            match tokio::time::timeout(state.limits.read_timeout, socket.read(&mut buf[..want]))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => return false,
                Ok(Ok(n)) => {
                    body.extend_from_slice(&buf[..n]);
                    remaining -= n;
                }
                Err(_) => {
                    state.counters.timed_out.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            }
        }
    }

    // Run synchronous getter operations on the blocking pool so slow calls
    // (repo.sync, package.check_update) never stall Tokio worker threads.
    let state_bg = Arc::clone(state);
    let response = tokio::task::spawn_blocking(move || dispatch_authenticated(&state_bg, &body))
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| rpc_error_line(Value::Null, -32603, "internal error"));

    let raw_bytes = response.as_bytes();
    let accept_encoding = req
        .headers
        .get("accept-encoding")
        .map(String::as_str)
        .unwrap_or("");
    let maybe_gzip = if raw_bytes.len() >= RPC_GZIP_MIN_BYTES
        && preferred_encodings(accept_encoding, &["gzip"]).contains(&"gzip")
    {
        compress_gzip(raw_bytes).filter(|gz| gz.len() < raw_bytes.len())
    } else {
        None
    };

    if let Some(gz) = maybe_gzip {
        write_simple_response(
            socket,
            "200 OK",
            "application/json; charset=utf-8",
            &gz,
            &[
                ("Cache-Control", "no-store"),
                ("Pragma", "no-cache"),
                ("Content-Encoding", "gzip"),
                ("Vary", "Accept-Encoding"),
            ],
            keep_alive,
            state.limits.write_timeout,
        )
        .await
        .is_ok()
    } else {
        write_simple_response(
            socket,
            "200 OK",
            "application/json; charset=utf-8",
            raw_bytes,
            &[
                ("Cache-Control", "no-store"),
                ("Pragma", "no-cache"),
                ("Vary", "Accept-Encoding"),
            ],
            keep_alive,
            state.limits.write_timeout,
        )
        .await
        .is_ok()
    }
}

fn extract_bearer_token(header: &str) -> Option<&str> {
    let mut parts = header.trim().splitn(2, char::is_whitespace);
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

fn decode_url_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                let decoded = u8::from_str_radix(hex, 16).ok()?;
                if decoded == 0 || decoded == b'\\' {
                    return None;
                }
                out.push(decoded);
                i += 3;
            }
            0 | b'\\' => return None,
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

async fn resolve_static_path(web_root: &Path, raw_path: &str) -> Option<(PathBuf, String)> {
    let decoded = decode_url_path(raw_path)?;
    let trimmed = decoded.trim_start_matches('/');
    let rel = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    let candidate = web_root.join(&clean);
    if let Ok(canon) = tokio::fs::canonicalize(&candidate).await {
        if canon.starts_with(web_root)
            && tokio::fs::metadata(&canon).await.is_ok_and(|m| m.is_file())
        {
            return Some((canon, clean.to_string_lossy().replace('\\', "/")));
        }
    }
    // SPA fallback to index.html only for routes without a file extension.
    if Path::new(rel).extension().is_none() {
        let index = web_root.join("index.html");
        if let Ok(canon) = tokio::fs::canonicalize(&index).await {
            if canon.starts_with(web_root)
                && tokio::fs::metadata(&canon).await.is_ok_and(|m| m.is_file())
            {
                return Some((canon, "index.html".to_owned()));
            }
        }
    }
    None
}

fn compress_gzip(data: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder.write_all(data).ok()?;
    encoder.finish().ok()
}

/// Parses an RFC 9110 `Accept-Encoding` header and returns accepted encodings
/// from `available` sorted by descending q-value, breaking ties by `available`
/// order (so `["br", "gzip"]` prefers Brotli over gzip when equal).
fn preferred_encodings<'a>(header: &str, available: &[&'a str]) -> Vec<&'a str> {
    if header.trim().is_empty() {
        return Vec::new();
    }
    let mut explicit: HashMap<String, f32> = HashMap::new();
    let mut wildcard_q: Option<f32> = None;

    for raw_item in header.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if coding.is_empty() {
            continue;
        }
        let mut q: f32 = 1.0;
        let mut valid = true;
        for param in parts {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            if let Some((k, v)) = param.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    match parse_qvalue(v.trim()) {
                        Some(parsed) => q = parsed,
                        None => {
                            valid = false;
                            break;
                        }
                    }
                }
            }
        }
        if !valid {
            continue;
        }
        if coding == "*" {
            wildcard_q = Some(q);
        } else {
            explicit.insert(coding, q);
        }
    }

    let mut scored: Vec<(&'a str, f32, usize)> = Vec::new();
    for (idx, &enc) in available.iter().enumerate() {
        let q = explicit.get(enc).copied().or(wildcard_q).unwrap_or(0.0);
        if q > 0.0 {
            scored.push((enc, q, idx));
        }
    }
    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.2.cmp(&b.2))
    });
    scored.into_iter().map(|(enc, _, _)| enc).collect()
}

fn parse_qvalue(raw: &str) -> Option<f32> {
    if raw.is_empty() || raw.len() > 5 {
        return None;
    }
    if !raw.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    if raw.bytes().filter(|&b| b == b'.').count() > 1 {
        return None;
    }
    let val: f32 = raw.parse().ok()?;
    if !(0.0..=1.0).contains(&val) {
        return None;
    }
    Some(val)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedRange {
    /// No valid single range header (or multi-range, which falls back to 200).
    Ignore,
    /// Valid single byte range, inclusive [start, end].
    Single { start: u64, end: u64 },
    /// Syntactically valid range that cannot be satisfied for this file size.
    Unsatisfiable,
}

fn parse_single_byte_range(header: &str, file_len: u64) -> ParsedRange {
    let trimmed = header.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=").or_else(|| {
        if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bytes=") {
            Some(&trimmed[6..])
        } else {
            None
        }
    }) else {
        return ParsedRange::Ignore;
    };
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        // Multi-range requests fall back to 200 OK full representation.
        return ParsedRange::Ignore;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return ParsedRange::Ignore;
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        // Suffix range: -<suffix_len>
        if end_str.is_empty() || !end_str.bytes().all(|b| b.is_ascii_digit()) {
            return ParsedRange::Ignore;
        }
        let Ok(suffix) = end_str.parse::<u64>() else {
            return ParsedRange::Unsatisfiable;
        };
        if suffix == 0 || file_len == 0 {
            return ParsedRange::Unsatisfiable;
        }
        let start = file_len.saturating_sub(suffix);
        return ParsedRange::Single {
            start,
            end: file_len - 1,
        };
    }

    if !start_str.bytes().all(|b| b.is_ascii_digit()) {
        return ParsedRange::Ignore;
    }
    let Ok(start) = start_str.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };

    if end_str.is_empty() {
        // Open-ended range: <start>-
        if start >= file_len {
            return ParsedRange::Unsatisfiable;
        }
        return ParsedRange::Single {
            start,
            end: file_len - 1,
        };
    }

    if !end_str.bytes().all(|b| b.is_ascii_digit()) {
        return ParsedRange::Ignore;
    }
    let Ok(raw_end) = end_str.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };
    if start > raw_end || start >= file_len {
        return ParsedRange::Unsatisfiable;
    }
    ParsedRange::Single {
        start,
        end: raw_end.min(file_len - 1),
    }
}

fn etag_matches_weak(header: &str, strong_etag: &str) -> bool {
    let target = strong_etag.strip_prefix("W/").unwrap_or(strong_etag);
    for raw in header.split(',') {
        let tag = raw.trim();
        if tag == "*" {
            return true;
        }
        let norm = tag.strip_prefix("W/").unwrap_or(tag);
        if norm == target {
            return true;
        }
    }
    false
}

fn if_range_matches_strong(header: &str, strong_etag: &str) -> bool {
    let trimmed = header.trim();
    if trimmed.starts_with("W/") {
        return false;
    }
    trimmed == strong_etag
}

#[derive(Hash, PartialEq, Eq)]
struct EtagCacheKey {
    path: PathBuf,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

fn etag_cache() -> &'static Mutex<HashMap<EtagCacheKey, String>> {
    static CACHE: OnceLock<Mutex<HashMap<EtagCacheKey, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn compute_strong_etag(
    file: &mut tokio::fs::File,
    serve_path: &Path,
    file_len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    encoding: Option<&str>,
) -> std::io::Result<String> {
    let key = EtagCacheKey {
        path: serve_path.to_path_buf(),
        len: file_len,
        mtime_secs,
        mtime_nanos,
    };
    let cached_hex = etag_cache()
        .lock()
        .ok()
        .and_then(|map| map.get(&key).cloned());
    let hex = if let Some(hex) = cached_hex {
        hex
    } else {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        file.seek(SeekFrom::Start(0)).await?;
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(32);
        for b in &digest[..16] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        if let Ok(mut map) = etag_cache().lock() {
            if map.len() >= ETAG_CACHE_MAX_ENTRIES {
                map.clear();
            }
            map.insert(key, hex.clone());
        }
        hex
    };

    Ok(match encoding {
        Some(enc) => format!("\"sha256-{hex}-{enc}\""),
        None => format!("\"sha256-{hex}\""),
    })
}

async fn handle_static_file(
    socket: &mut TcpStream,
    web_root: &Path,
    raw_path: &str,
    head_only: bool,
    headers: &HashMap<String, String>,
    keep_alive: bool,
    write_timeout: std::time::Duration,
) -> bool {
    let Some((file_path, rel_path)) = resolve_static_path(web_root, raw_path).await else {
        return write_simple_response(
            socket,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found",
            &[("Cache-Control", "no-store")],
            keep_alive,
            write_timeout,
        )
        .await
        .is_ok();
    };

    let content_type = mime_type_for(&file_path);
    let cache_control = cache_control_for(&rel_path);

    // Prefer precompressed sidecar (.br, then .gz) when accepted by the client,
    // unless the client explicitly requested a raw .br or .gz sidecar asset.
    let accept_encoding = headers
        .get("accept-encoding")
        .map(String::as_str)
        .unwrap_or("");
    let (serve_path, encoding) = choose_precompressed(&file_path, web_root, accept_encoding).await;

    // Open the file first and derive all metadata from the open handle so a
    // concurrent redeploy cannot mismatch headers and body bytes.
    let Ok(mut file) = tokio::fs::File::open(&serve_path).await else {
        return false;
    };
    let Ok(meta) = file.metadata().await else {
        return false;
    };
    let file_len = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();

    let Ok(etag) = compute_strong_etag(
        &mut file,
        &serve_path,
        file_len,
        mtime.as_secs(),
        mtime.subsec_nanos(),
        encoding,
    )
    .await
    else {
        return false;
    };

    // RFC 9110 conditional evaluation order: If-None-Match before Range.
    if headers
        .get("if-none-match")
        .is_some_and(|v| etag_matches_weak(v, &etag))
    {
        let mut extra = vec![
            ("ETag", etag.as_str()),
            ("Cache-Control", cache_control),
            ("Accept-Ranges", "bytes"),
            ("Vary", "Accept-Encoding"),
        ];
        if let Some(enc) = encoding {
            extra.push(("Content-Encoding", enc));
        }
        return write_head_only(
            socket,
            "304 Not Modified",
            &extra,
            keep_alive,
            write_timeout,
        )
        .await
        .is_ok();
    }

    // Evaluate Range + If-Range.
    let range_decision = if let Some(range_hdr) = headers.get("range") {
        let if_range_ok = headers
            .get("if-range")
            .is_none_or(|ir| if_range_matches_strong(ir, &etag));
        if if_range_ok {
            parse_single_byte_range(range_hdr, file_len)
        } else {
            ParsedRange::Ignore
        }
    } else {
        ParsedRange::Ignore
    };

    if matches!(range_decision, ParsedRange::Unsatisfiable) {
        let content_range = format!("bytes */{file_len}");
        let extra = vec![
            ("ETag", etag.as_str()),
            ("Cache-Control", cache_control),
            ("Accept-Ranges", "bytes"),
            ("Content-Range", content_range.as_str()),
            ("Vary", "Accept-Encoding"),
        ];
        return write_response_headers_only(
            socket,
            "416 Range Not Satisfiable",
            "text/plain; charset=utf-8",
            0,
            &extra,
            keep_alive,
            write_timeout,
        )
        .await
        .is_ok();
    }

    let (status, start, send_len, content_range_owned) = match range_decision {
        ParsedRange::Single { start, end } => (
            "206 Partial Content",
            start,
            end - start + 1,
            Some(format!("bytes {start}-{end}/{file_len}")),
        ),
        _ => ("200 OK", 0, file_len, None),
    };

    let mut extra = vec![
        ("ETag", etag.as_str()),
        ("Cache-Control", cache_control),
        ("Accept-Ranges", "bytes"),
        ("Vary", "Accept-Encoding"),
    ];
    if let Some(ref cr) = content_range_owned {
        extra.push(("Content-Range", cr.as_str()));
    }
    if let Some(enc) = encoding {
        extra.push(("Content-Encoding", enc));
    }

    if head_only {
        return write_response_headers_only(
            socket,
            status,
            content_type,
            send_len,
            &extra,
            keep_alive,
            write_timeout,
        )
        .await
        .is_ok();
    }

    if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
        return false;
    }

    if write_response_headers_only(
        socket,
        status,
        content_type,
        send_len,
        &extra,
        keep_alive,
        write_timeout,
    )
    .await
    .is_err()
    {
        return false;
    }

    let mut buf = vec![0u8; STATIC_STREAM_CHUNK_BYTES];
    let mut remaining = send_len;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let Ok(n) = file.read(&mut buf[..want]).await else {
            return false;
        };
        if n == 0 {
            return false;
        }
        if write_all_with_progress(socket, &buf[..n], write_timeout)
            .await
            .is_err()
        {
            return false;
        }
        remaining -= n as u64;
    }
    true
}

async fn choose_precompressed(
    file_path: &Path,
    web_root: &Path,
    accept_encoding: &str,
) -> (PathBuf, Option<&'static str>) {
    // Never look for precompressed sidecars of already-compressed raw sidecar URLs.
    if matches!(
        file_path.extension().and_then(|e| e.to_str()),
        Some("br") | Some("gz")
    ) {
        return (file_path.to_path_buf(), None);
    }

    let preferred = preferred_encodings(accept_encoding, &["br", "gzip"]);
    for enc in preferred {
        let ext = match enc {
            "br" => ".br",
            "gzip" => ".gz",
            _ => continue,
        };
        let mut os = file_path.as_os_str().to_os_string();
        os.push(ext);
        let sidecar = PathBuf::from(os);
        if let Ok(canon) = tokio::fs::canonicalize(&sidecar).await {
            if canon.starts_with(web_root)
                && tokio::fs::metadata(&canon).await.is_ok_and(|m| m.is_file())
            {
                return (canon, Some(enc));
            }
        }
    }
    (file_path.to_path_buf(), None)
}

fn cache_control_for(rel_path: &str) -> &'static str {
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if matches!(
        file_name,
        "index.html"
            | "flutter_bootstrap.js"
            | "sw.js"
            | "manifest.json"
            | "precache_manifest.json"
            | "resume_manifest.json"
            | "version.json"
    ) {
        return "no-cache";
    }
    if rel_path.starts_with("v/") || rel_path.starts_with("_v/") || has_content_hash(file_name) {
        return "public, max-age=31536000, immutable";
    }
    if rel_path.starts_with("canvaskit/") {
        return "public, no-cache";
    }
    "public, max-age=86400"
}

fn has_content_hash(file_name: &str) -> bool {
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    parts[1..parts.len() - 1]
        .iter()
        .any(|seg| seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn mime_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Writes `data` to `socket`, resetting the `write_timeout` deadline every
/// time forward progress is made so slow links (e.g. 1 KiB/s, 10 s RTT) are
/// never cut off by a whole-body timeout while bytes are still draining.
async fn write_all_with_progress(
    socket: &mut TcpStream,
    data: &[u8],
    write_timeout: std::time::Duration,
) -> std::io::Result<()> {
    let mut written = 0;
    while written < data.len() {
        let n = tokio::time::timeout(write_timeout, socket.write(&data[written..]))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))??;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        written += n;
    }
    Ok(())
}

async fn write_simple_response(
    socket: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
    keep_alive: bool,
    write_timeout: std::time::Duration,
) -> std::io::Result<()> {
    write_response_with_len(
        socket,
        status,
        content_type,
        body.len(),
        body,
        extra_headers,
        keep_alive,
        write_timeout,
    )
    .await
}

async fn write_head_only(
    socket: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    keep_alive: bool,
    write_timeout: std::time::Duration,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut head = format!(
        "HTTP/1.1 {status}\r\nConnection: {conn}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    write_all_with_progress(socket, head.as_bytes(), write_timeout).await
}

async fn write_response_headers_only(
    socket: &mut TcpStream,
    status: &str,
    content_type: &str,
    content_length: u64,
    extra_headers: &[(&str, &str)],
    keep_alive: bool,
    write_timeout: std::time::Duration,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {content_length}\r\nConnection: {conn}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    write_all_with_progress(socket, head.as_bytes(), write_timeout).await
}

#[allow(clippy::too_many_arguments)]
async fn write_response_with_len(
    socket: &mut TcpStream,
    status: &str,
    content_type: &str,
    content_length: usize,
    body: &[u8],
    extra_headers: &[(&str, &str)],
    keep_alive: bool,
    write_timeout: std::time::Duration,
) -> std::io::Result<()> {
    write_response_headers_only(
        socket,
        status,
        content_type,
        content_length as u64,
        extra_headers,
        keep_alive,
        write_timeout,
    )
    .await?;
    if !body.is_empty() {
        write_all_with_progress(socket, body, write_timeout).await?;
    }
    Ok(())
}
