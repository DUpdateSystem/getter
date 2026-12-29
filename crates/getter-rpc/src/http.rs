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
use serde_json::Value;
use std::collections::{hash_map::Entry, HashMap};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_KEEPALIVE_REQUESTS: usize = 64;
const STATIC_STREAM_CHUNK_BYTES: usize = 16 * 1024;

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
    for _ in 0..MAX_KEEPALIVE_REQUESTS {
        let req = match read_http_headers(&mut socket, &mut carry, state.limits.read_timeout).await
        {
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

    write_simple_response(
        socket,
        "200 OK",
        "application/json; charset=utf-8",
        response.as_bytes(),
        &[("Cache-Control", "no-store"), ("Pragma", "no-cache")],
        keep_alive,
        state.limits.write_timeout,
    )
    .await
    .is_ok()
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

    // Prefer precompressed sidecar (.br, then .gz) when accepted by the client.
    let accept_encoding = headers
        .get("accept-encoding")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let (serve_path, encoding) = choose_precompressed(&file_path, web_root, &accept_encoding).await;

    let Ok(meta) = tokio::fs::metadata(&serve_path).await else {
        return false;
    };
    let file_len = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let etag = match encoding {
        Some(enc) => format!(
            "\"{}-{}-{}-{}\"",
            file_len,
            mtime.as_secs(),
            mtime.subsec_nanos(),
            enc
        ),
        None => format!(
            "\"{}-{}-{}\"",
            file_len,
            mtime.as_secs(),
            mtime.subsec_nanos()
        ),
    };

    if headers
        .get("if-none-match")
        .is_some_and(|v| v.split(',').any(|tag| tag.trim() == etag))
    {
        let mut extra = vec![
            ("ETag", etag.as_str()),
            ("Cache-Control", cache_control),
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

    let mut extra = vec![
        ("ETag", etag.as_str()),
        ("Cache-Control", cache_control),
        ("Vary", "Accept-Encoding"),
    ];
    if let Some(enc) = encoding {
        extra.push(("Content-Encoding", enc));
    }

    if head_only {
        return write_response_headers_only(
            socket,
            "200 OK",
            content_type,
            file_len,
            &extra,
            keep_alive,
            write_timeout,
        )
        .await
        .is_ok();
    }

    let Ok(mut file) = tokio::fs::File::open(&serve_path).await else {
        return false;
    };
    if write_response_headers_only(
        socket,
        "200 OK",
        content_type,
        file_len,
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
    let mut remaining = file_len;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let Ok(n) = file.read(&mut buf[..want]).await else {
            return false;
        };
        if n == 0 {
            return false;
        }
        if tokio::time::timeout(write_timeout, socket.write_all(&buf[..n]))
            .await
            .map_or(true, |res| res.is_err())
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
    let candidates: &[(&str, &str)] = &[("br", ".br"), ("gzip", ".gz")];
    for &(enc, ext) in candidates {
        if !accept_encoding.contains(enc) {
            continue;
        }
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
            | "version.json"
    ) {
        return "no-cache";
    }
    if rel_path.starts_with("canvaskit/") {
        return "public, max-age=86400";
    }
    if has_content_hash(file_name) {
        return "public, max-age=31536000, immutable";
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
    tokio::time::timeout(write_timeout, socket.write_all(head.as_bytes()))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))?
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
    tokio::time::timeout(write_timeout, socket.write_all(head.as_bytes()))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))?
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
        tokio::time::timeout(write_timeout, socket.write_all(body))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))??;
    }
    Ok(())
}
