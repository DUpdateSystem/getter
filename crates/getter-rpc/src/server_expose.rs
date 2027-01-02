//! Server expose mode: configurable bind address, optional IP allowlist,
//! optional shared token, start/stop lifecycle handle, and persisted settings.
//!
//! Settings live in a plain text file `{data-dir}/etc/getter/rpc-server.conf`
//! (Portage-style `key = value` lines, `#` comments). No SQLite is used.

use crate::allowlist::{CompiledAllowlist, IpAllowlist, IpRuleError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

/// Default bind address when the server stays local-only.
pub const DEFAULT_LOCAL_BIND: &str = "127.0.0.1:7420";
/// Default bind address when server expose mode is on.
pub const DEFAULT_EXPOSED_BIND: &str = "0.0.0.0:7420";

const SETTINGS_REL_PATH: &str = "etc/getter/rpc-server.conf";
/// Default cap on concurrently served connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
/// Default per-connection read timeout (whole request frame).
pub const DEFAULT_READ_TIMEOUT_MS: u64 = 30_000;
/// Default per-connection write timeout.
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 30_000;
/// Default hard cap on one request line, enforced before JSON parsing.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Hard cap on the shared token length (configured and presented).
pub const MAX_TOKEN_BYTES: usize = 256;
/// Upper bound accepted for `max_request_bytes`.
pub const MAX_REQUEST_BYTES_LIMIT: usize = 16 * 1024 * 1024;

/// Connection hardening limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcServerLimits {
    /// Maximum concurrently served connections; excess connections are dropped
    /// right after `accept()`.
    pub max_connections: usize,
    /// Maximum time to receive one complete request line.
    pub read_timeout: Duration,
    /// Maximum time to write the response.
    pub write_timeout: Duration,
    /// Maximum request line size in bytes, checked before JSON parsing.
    pub max_request_bytes: usize,
}

impl Default for RpcServerLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            read_timeout: Duration::from_millis(DEFAULT_READ_TIMEOUT_MS),
            write_timeout: Duration::from_millis(DEFAULT_WRITE_TIMEOUT_MS),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        }
    }
}

impl RpcServerLimits {
    fn validate(&self) -> Result<(), RpcServerError> {
        if self.max_connections == 0 || self.max_connections > Semaphore::MAX_PERMITS {
            return Err(RpcServerError::Settings(format!(
                "max_connections must be between 1 and {}",
                Semaphore::MAX_PERMITS
            )));
        }
        if self.read_timeout.is_zero() || self.write_timeout.is_zero() {
            return Err(RpcServerError::Settings(
                "read/write timeouts must be greater than 0".to_owned(),
            ));
        }
        if self.max_request_bytes == 0 || self.max_request_bytes > MAX_REQUEST_BYTES_LIMIT {
            return Err(RpcServerError::Settings(format!(
                "max_request_bytes must be between 1 and {MAX_REQUEST_BYTES_LIMIT}"
            )));
        }
        Ok(())
    }
}

/// Runtime configuration of one JSON-RPC server instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcServerConfig {
    /// Listen address, e.g. `127.0.0.1:7420`, `0.0.0.0:7420`, `[::]:7420`.
    /// Port `0` picks a free port (see [`RpcServerHandle::local_addr`]).
    pub bind: String,
    /// Optional peer IP allowlist.
    pub allowlist: IpAllowlist,
    /// Optional trusted reverse-proxy IPs/CIDRs whose `X-Forwarded-For`
    /// header is honored for the allowlist on HTTP requests.
    pub trusted_proxies: IpAllowlist,
    /// Optional shared token. When set, TCP requests carry `"auth": "<token>"`
    /// and HTTP `POST /rpc` requests carry `Authorization: Bearer <token>`.
    pub token: Option<String>,
    /// Optional directory of static Web UI files served over HTTP `GET`/`HEAD`.
    /// Requires a non-empty `token`.
    pub web_dir: Option<PathBuf>,
    /// When true, authenticated JSON-RPC requests are forwarded to the
    /// per-device daemon over local IPC instead of being handled in this process.
    pub forward_rpc_to_daemon: bool,
    /// Connection limits (concurrency, timeouts, request size).
    pub limits: RpcServerLimits,
}

impl Default for RpcServerConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_LOCAL_BIND.to_owned(),
            allowlist: IpAllowlist::disabled(),
            trusted_proxies: IpAllowlist::disabled(),
            token: None,
            web_dir: None,
            forward_rpc_to_daemon: false,
            limits: RpcServerLimits::default(),
        }
    }
}

impl RpcServerConfig {
    /// Local-only server on `127.0.0.1:7420`.
    pub fn local() -> Self {
        Self::default()
    }

    /// Exposed server on `0.0.0.0:7420`.
    pub fn exposed() -> Self {
        Self {
            bind: DEFAULT_EXPOSED_BIND.to_owned(),
            ..Self::default()
        }
    }
}

/// Errors from starting or configuring the server.
#[derive(Debug, thiserror::Error)]
pub enum RpcServerError {
    #[error("invalid bind address {bind:?}: {reason}")]
    InvalidBind { bind: String, reason: String },
    #[error("failed to bind JSON-RPC server at {address}: {source}")]
    Bind {
        address: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read local JSON-RPC server address: {0}")]
    LocalAddress(#[source] std::io::Error),
    #[error(transparent)]
    Allowlist(#[from] IpRuleError),
    #[error("{0}")]
    Settings(String),
}

fn validate_bind(bind: &str) -> Result<(), RpcServerError> {
    bind.parse::<SocketAddr>()
        .map(|_| ())
        .map_err(|source| RpcServerError::InvalidBind {
            bind: bind.to_owned(),
            reason: format!("{source} (expected IP:port, e.g. 0.0.0.0:7420 or [::]:7420)"),
        })
}

#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) accepted: AtomicU64,
    pub(crate) rejected: AtomicU64,
    pub(crate) unauthorized: AtomicU64,
    pub(crate) dropped_overload: AtomicU64,
    pub(crate) rejected_oversize: AtomicU64,
    pub(crate) timed_out: AtomicU64,
}

/// Handle to a running JSON-RPC server.
pub struct RpcServerHandle {
    local_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    counters: Arc<Counters>,
    allowlist_enabled: bool,
    token_required: bool,
}

impl fmt::Debug for RpcServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcServerHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl RpcServerHandle {
    /// Bind and start serving on the current Tokio runtime.
    pub async fn start(config: RpcServerConfig, data_dir: PathBuf) -> Result<Self, RpcServerError> {
        validate_bind(&config.bind)?;
        config.limits.validate()?;
        let token = config.token.clone().filter(|token| !token.is_empty());
        if let Some(token) = token.as_deref() {
            validate_token(token)?;
        }
        let canonical_web_dir = match &config.web_dir {
            Some(dir) => {
                if token.is_none() {
                    return Err(RpcServerError::Settings(
                        "web_dir requires a non-empty auth token (--token)".to_owned(),
                    ));
                }
                let canon = std::fs::canonicalize(dir).map_err(|source| {
                    RpcServerError::Settings(format!("invalid web_dir {}: {source}", dir.display()))
                })?;
                if !canon.is_dir() {
                    return Err(RpcServerError::Settings(format!(
                        "web_dir {} is not a directory",
                        dir.display()
                    )));
                }
                Some(canon)
            }
            None => None,
        };
        let listener = TcpListener::bind(config.bind.as_str())
            .await
            .map_err(|source| RpcServerError::Bind {
                address: config.bind.clone(),
                source,
            })?;
        let local_addr = listener
            .local_addr()
            .map_err(RpcServerError::LocalAddress)?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let counters = Arc::new(Counters::default());
        let state = Arc::new(ServerState {
            data_dir,
            allowlist: Arc::new(config.allowlist.compile()),
            trusted_proxies: Arc::new(config.trusted_proxies.compile()),
            token_digest: token.map(|token| sha256(token.as_bytes())),
            web_dir: canonical_web_dir,
            forward_rpc_to_daemon: config.forward_rpc_to_daemon,
            limits: config.limits,
            semaphore: Arc::new(Semaphore::new(config.limits.max_connections)),
            counters: counters.clone(),
        });
        let task = tokio::spawn(accept_loop(listener, state, shutdown_rx));
        Ok(Self {
            local_addr,
            shutdown,
            task: Some(task),
            counters,
            allowlist_enabled: config.allowlist.enabled,
            token_required: config.token.as_deref().is_some_and(|t| !t.is_empty()),
        })
    }

    /// Bound local address (with the resolved port when `0` was requested).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Whether the accept loop is still running.
    pub fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    /// Stop accepting, close the listener (freeing the port), and wait for the
    /// accept loop to exit. In-flight connections finish on their own.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    fn status(&self) -> (bool, u64, u64, u64) {
        (
            self.is_running(),
            self.counters.accepted.load(Ordering::Relaxed),
            self.counters.rejected.load(Ordering::Relaxed),
            self.counters.unauthorized.load(Ordering::Relaxed),
        )
    }
}

impl Drop for RpcServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub(crate) struct ServerState {
    pub(crate) data_dir: PathBuf,
    pub(crate) allowlist: Arc<CompiledAllowlist>,
    pub(crate) trusted_proxies: Arc<CompiledAllowlist>,
    /// SHA-256 of the configured token, computed once at startup.
    pub(crate) token_digest: Option<[u8; 32]>,
    pub(crate) web_dir: Option<PathBuf>,
    pub(crate) forward_rpc_to_daemon: bool,
    pub(crate) limits: RpcServerLimits,
    semaphore: Arc<Semaphore>,
    pub(crate) counters: Arc<Counters>,
}

/// Validate a configured shared token.
pub fn validate_token(token: &str) -> Result<(), RpcServerError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(RpcServerError::Settings(format!(
            "token must be at most {MAX_TOKEN_BYTES} bytes, got {}",
            token.len()
        )));
    }
    if token.contains('\n') || token.contains('\n') {
        return Err(RpcServerError::Settings(
            "token must not contain line breaks".to_owned(),
        ));
    }
    Ok(())
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ServerState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let Ok((socket, peer)) = accepted else {
                    continue;
                };
                // Pre-spawn, allocation-free allowlist check on compiled rules.
                // Trusted HTTP proxies are admitted here and checked against the
                // allowlist using X-Forwarded-For once HTTP headers arrive.
                let peer_allowed = state.allowlist.allows(peer.ip());
                let from_trusted_proxy =
                    state.trusted_proxies.enabled() && state.trusted_proxies.allows(peer.ip());
                if !peer_allowed && !from_trusted_proxy {
                    state.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    drop(socket);
                    continue;
                }
                // Bounded concurrency: drop immediately when all slots are busy.
                let Ok(permit) = state.semaphore.clone().try_acquire_owned() else {
                    state
                        .counters
                        .dropped_overload
                        .fetch_add(1, Ordering::Relaxed);
                    drop(socket);
                    continue;
                };
                state.counters.accepted.fetch_add(1, Ordering::Relaxed);
                let state = state.clone();
                let peer_ip = peer.ip();
                tokio::spawn(async move {
                    let _permit: OwnedSemaphorePermit = permit;
                    serve_connection(socket, peer_ip, peer_allowed, state).await;
                });
            }
        }
    }
    drop(listener);
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn rpc_error_line(id: Value, code: i64, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

enum FrameError {
    TooLarge,
    NoNewline,
    Io,
}

/// Read one request line with a hard byte cap. Never buffers more than
/// `max_request_bytes + 1` bytes.
async fn read_frame_with_prefix(
    socket: &mut TcpStream,
    initial: Vec<u8>,
    max_request_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    let mut buf: Vec<u8> = Vec::with_capacity(max_request_bytes.min(8 * 1024) + 1);
    buf.extend_from_slice(&initial);
    let mut chunk = [0u8; 8 * 1024];
    loop {
        if let Some(pos) = buf.iter().position(|byte| *byte == b'\n') {
            if pos > max_request_bytes {
                return Err(FrameError::TooLarge);
            }
            buf.truncate(pos);
            if buf.last() == Some(&b'\n') {
                buf.pop();
            }
            return Ok(buf);
        }
        if buf.len() > max_request_bytes {
            return Err(FrameError::TooLarge);
        }
        let remaining = max_request_bytes + 1 - buf.len();
        let want = remaining.min(chunk.len());
        match socket.read(&mut chunk[..want]).await {
            Ok(0) => return Err(FrameError::NoNewline),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(FrameError::Io),
        }
    }
}

/// Minimal JSON string unescape for the `auth` value (only needed before the
/// full parse). Returns `None` on malformed escapes.
fn unescape_json_string(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        i += 1;
        let esc = *raw.get(i)?;
        i += 1;
        match esc {
            b'"' => out.push(b'"'),
            b'\\' => out.push(b'\\'),
            b'/' => out.push(b'/'),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'u' => {
                let hex = raw.get(i..i + 4)?;
                let code = u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                i += 4;
                let ch = char::from_u32(code)?;
                let mut tmp = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Extract the top-level `auth` member without building a JSON tree.
/// `Ok(None)` means no usable `auth` string is present.
fn extract_auth(frame: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0;
    let mut depth = 0usize;
    while i < frame.len() {
        match frame[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                let mut j = start;
                while j < frame.len() && frame[j] != b'"' {
                    if frame[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                if j >= frame.len() {
                    return None;
                }
                let content = &frame[start..j];
                i = j + 1;
                if depth == 1 && content == b"auth" {
                    let mut k = i;
                    while k < frame.len() && frame[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if frame.get(k) != Some(&b':') {
                        continue;
                    }
                    k += 1;
                    while k < frame.len() && frame[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if frame.get(k) != Some(&b'"') {
                        return None;
                    }
                    let vstart = k + 1;
                    let mut m = vstart;
                    while m < frame.len() && frame[m] != b'"' {
                        if frame[m] == b'\\' {
                            m += 1;
                        }
                        m += 1;
                    }
                    if m >= frame.len() {
                        return None;
                    }
                    return unescape_json_string(&frame[vstart..m]);
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Verify a candidate bearer/auth token against the server's configured
/// SHA-256 digest in constant time, enforcing `MAX_TOKEN_BYTES`.
pub(crate) fn verify_token(state: &ServerState, provided: &[u8]) -> bool {
    let Some(expected) = state.token_digest.as_ref() else {
        return false;
    };
    if provided.len() > MAX_TOKEN_BYTES {
        return false;
    }
    bool::from(sha256(provided).ct_eq(expected))
}

fn local_only_method(method: &str) -> bool {
    method.starts_with("build.")
        || matches!(
            method,
            "core.bridge"
                | "daemon.cli"
                | "local.settings"
                | "rpc.server.start"
                | "rpc.server.stop"
                | "rpc.server.status"
        )
}

#[test]
fn web_forwarding_excludes_build_and_cli() {
    for method in ["build.preview", "build.start", "daemon.cli"] {
        assert!(local_only_method(method));
    }
    assert!(!local_only_method("runtime.logs"));
}

/// Dispatch an already-authenticated JSON-RPC payload.
pub(crate) fn dispatch_authenticated(state: &ServerState, frame: &[u8]) -> Option<String> {
    let Ok(line) = std::str::from_utf8(frame) else {
        return Some(rpc_error_line(Value::Null, -32700, "parse error"));
    };
    if let Some(blocked) = getter_operations::permissions::reject_remote_local_only_rpc(line) {
        return Some(blocked);
    }
    let parsed = serde_json::from_str::<Value>(line).ok();
    if state.forward_rpc_to_daemon {
        // A Web UI request is not a native desktop or CLI invocation. Forward one parsed
        // envelope only, never the daemon's local control wrappers or local settings.
        let Some(request) = parsed else {
            return Some(rpc_error_line(Value::Null, -32700, "parse error"));
        };
        if request["method"].as_str().is_some_and(local_only_method) {
            return Some(rpc_error_line(
                request["id"].clone(),
                -32601,
                "method not found",
            ));
        }
        return Some(
            crate::local_ipc::request_blocking(&state.data_dir, &request.to_string(), "webui")
                .unwrap_or_else(|error| {
                    rpc_error_line(
                        Value::Null,
                        -32603,
                        &format!("getter daemon unavailable: {error}"),
                    )
                }),
        );
    }
    if let Some(response) = config_rpc(&state.data_dir, parsed.as_ref()) {
        return Some(response);
    }
    Some(crate::handle_json_rpc_at(&state.data_dir, line))
}

/// Dispatch one bounded request frame. Token enforcement happens before any
/// JSON deserialization.
fn dispatch(state: &ServerState, frame: &[u8]) -> Option<String> {
    if state.token_digest.is_some() {
        let provided = extract_auth(frame);
        let authorized = provided
            .as_deref()
            .is_some_and(|token| verify_token(state, token));
        if !authorized {
            state.counters.unauthorized.fetch_add(1, Ordering::Relaxed);
            return Some(rpc_error_line(
                Value::Null,
                -32001,
                "unauthorized: missing, invalid, or oversized auth token",
            ));
        }
    }
    if state.token_digest.is_none() {
        if let Some(rejection) = reject_unauthenticated_consent_grant(frame) {
            return Some(rejection);
        }
    }
    dispatch_authenticated(state, frame)
}

/// Native-extension download consent may only be granted by the local host
/// (in-process FFI, CLI, or same-user IPC) or by a remote caller that
/// authenticated with the server token. A network server started without a
/// token must not let unauthenticated remote callers grant consent.
fn reject_unauthenticated_consent_grant(frame: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<Value>(frame).ok()?;
    let requests: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    let grants = requests
        .iter()
        .any(|req| req.get("method").and_then(Value::as_str) == Some("ext.consent.grant"));
    if !grants {
        return None;
    }
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    Some(rpc_error_line(
        id,
        -32001,
        "unauthorized: ext.consent.grant from a remote caller requires an authenticated server token",
    ))
}

async fn serve_connection(
    mut socket: TcpStream,
    peer_ip: IpAddr,
    peer_allowed: bool,
    state: Arc<ServerState>,
) {
    let mut initial = Vec::with_capacity(64);
    let mut probe = [0u8; 64];
    match tokio::time::timeout(state.limits.read_timeout, socket.read(&mut probe)).await {
        Ok(Ok(0)) | Ok(Err(_)) => return,
        Ok(Ok(n)) => initial.extend_from_slice(&probe[..n]),
        Err(_) => {
            state.counters.timed_out.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    if crate::http::is_http_prefix(&initial) {
        crate::http::serve_http_connection(socket, peer_ip, initial, state).await;
        return;
    }

    // Non-HTTP TCP traffic must be directly allowed by the allowlist.
    if !peer_allowed {
        state.counters.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let frame = match tokio::time::timeout(
        state.limits.read_timeout,
        read_frame_with_prefix(&mut socket, initial, state.limits.max_request_bytes),
    )
    .await
    {
        Ok(Ok(frame)) => frame,
        Ok(Err(FrameError::TooLarge)) => {
            state
                .counters
                .rejected_oversize
                .fetch_add(1, Ordering::Relaxed);
            // Close without parsing or responding.
            return;
        }
        Ok(Err(FrameError::NoNewline)) | Ok(Err(FrameError::Io)) => return,
        Err(_) => {
            state.counters.timed_out.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let Some(response) = dispatch(&state, &frame) else {
        return;
    };
    let write = async {
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.write_all(b"\n").await;
        let _ = socket.shutdown().await;
    };
    let _ = tokio::time::timeout(state.limits.write_timeout, write).await;
}

// ---------------------------------------------------------------------------
// Persisted settings
// ---------------------------------------------------------------------------

/// Persisted server expose settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpcServerSettings {
    /// Server expose mode. When on and `bind` is unset, binds `0.0.0.0:7420`.
    pub expose: bool,
    /// Explicit bind address override.
    pub bind: Option<String>,
    /// Whether the IP allowlist is enforced.
    pub allowlist_enabled: bool,
    /// Allowlist entries (single IPs or CIDR subnets).
    pub allow_ips: Vec<String>,
    /// Optional trusted reverse-proxy IPs/CIDRs whose `X-Forwarded-For`
    /// header is honored for the allowlist on HTTP requests.
    pub trusted_proxies: Vec<String>,
    /// Optional shared token (at most `MAX_TOKEN_BYTES` bytes).
    pub token: Option<String>,
    /// Optional static Web UI directory served over HTTP. Requires `token`.
    pub web_dir: Option<PathBuf>,
    /// Maximum concurrent connections (default 64).
    pub max_connections: Option<usize>,
    /// Read timeout in milliseconds (default 30000).
    pub read_timeout_ms: Option<u64>,
    /// Write timeout in milliseconds (default 30000).
    pub write_timeout_ms: Option<u64>,
    /// Maximum request line bytes (default 65536).
    pub max_request_bytes: Option<usize>,
}

impl RpcServerSettings {
    /// Effective limits with defaults filled in.
    pub fn limits(&self) -> RpcServerLimits {
        let defaults = RpcServerLimits::default();
        RpcServerLimits {
            max_connections: self.max_connections.unwrap_or(defaults.max_connections),
            read_timeout: self
                .read_timeout_ms
                .map(Duration::from_millis)
                .unwrap_or(defaults.read_timeout),
            write_timeout: self
                .write_timeout_ms
                .map(Duration::from_millis)
                .unwrap_or(defaults.write_timeout),
            max_request_bytes: self.max_request_bytes.unwrap_or(defaults.max_request_bytes),
        }
    }

    /// Effective bind address.
    pub fn effective_bind(&self) -> String {
        match &self.bind {
            Some(bind) if !bind.trim().is_empty() => bind.trim().to_owned(),
            _ if self.expose => DEFAULT_EXPOSED_BIND.to_owned(),
            _ => DEFAULT_LOCAL_BIND.to_owned(),
        }
    }

    /// Validate and convert to a runtime config.
    pub fn to_config(&self) -> Result<RpcServerConfig, RpcServerError> {
        let bind = self.effective_bind();
        validate_bind(&bind)?;
        let allowlist = IpAllowlist::parse(self.allowlist_enabled, &self.allow_ips)?;
        let trusted_proxies =
            IpAllowlist::parse(!self.trusted_proxies.is_empty(), &self.trusted_proxies)?;
        let token = self.token.clone().filter(|token| !token.is_empty());
        if let Some(token) = token.as_deref() {
            validate_token(token)?;
        }
        if self.web_dir.is_some() && token.is_none() {
            return Err(RpcServerError::Settings(
                "web_dir requires a non-empty auth token (--token)".to_owned(),
            ));
        }
        let limits = self.limits();
        limits.validate()?;
        Ok(RpcServerConfig {
            bind,
            allowlist,
            trusted_proxies,
            token,
            web_dir: self.web_dir.clone(),
            forward_rpc_to_daemon: false,
            limits,
        })
    }

    /// JSON view. The token value is never included, only `token_set`.
    pub fn to_json(&self) -> Value {
        json!({
            "expose": self.expose,
            "bind": self.bind,
            "effective_bind": self.effective_bind(),
            "allowlist_enabled": self.allowlist_enabled,
            "allow_ips": self.allow_ips,
            "trusted_proxies": self.trusted_proxies,
            "web_dir": self.web_dir,
            "token_set": self.token.as_deref().is_some_and(|t| !t.is_empty()),
            "max_connections": self.limits().max_connections,
            "read_timeout_ms": self.limits().read_timeout.as_millis() as u64,
            "write_timeout_ms": self.limits().write_timeout.as_millis() as u64,
            "max_request_bytes": self.limits().max_request_bytes,
        })
    }

    fn render(&self) -> String {
        let mut out = String::from(
            "# getter JSON-RPC server expose settings\n# allow_ip accepts single IPs (192.168.1.10, ::1) or CIDR subnets (192.168.1.0/24, fe80::/10)\n",
        );
        out.push_str(&format!("expose = {}\n", self.expose));
        if let Some(bind) = &self.bind {
            out.push_str(&format!("bind = {bind}\n"));
        }
        out.push_str(&format!("allowlist_enabled = {}\n", self.allowlist_enabled));
        for entry in &self.allow_ips {
            out.push_str(&format!("allow_ip = {entry}\n"));
        }
        for entry in &self.trusted_proxies {
            out.push_str(&format!("trusted_proxy = {entry}\n"));
        }
        if let Some(web_dir) = &self.web_dir {
            out.push_str(&format!("web_dir = {}\n", web_dir.display()));
        }
        if let Some(token) = self.token.as_deref().filter(|t| !t.is_empty()) {
            out.push_str(&format!("token = {token}\n"));
        }
        if let Some(v) = self.max_connections {
            out.push_str(&format!("max_connections = {v}\n"));
        }
        if let Some(v) = self.read_timeout_ms {
            out.push_str(&format!("read_timeout_ms = {v}\n"));
        }
        if let Some(v) = self.write_timeout_ms {
            out.push_str(&format!("write_timeout_ms = {v}\n"));
        }
        if let Some(v) = self.max_request_bytes {
            out.push_str(&format!("max_request_bytes = {v}\n"));
        }
        out
    }
}

/// Path of the persisted settings file.
pub fn rpc_server_settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SETTINGS_REL_PATH)
}

fn parse_bool(key: &str, value: &str, line: usize) -> Result<bool, RpcServerError> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(RpcServerError::Settings(format!(
            "line {line}: {key} must be true or false, got {value:?}"
        ))),
    }
}

fn parse_number<T: std::str::FromStr>(
    key: &str,
    value: &str,
    line: usize,
) -> Result<T, RpcServerError> {
    value.parse::<T>().map_err(|_| {
        RpcServerError::Settings(format!(
            "line {line}: {key} must be a non-negative integer, got {value:?}"
        ))
    })
}

/// Load settings; a missing file yields defaults (local-only, allowlist off).
pub fn load_rpc_server_settings(data_dir: &Path) -> Result<RpcServerSettings, RpcServerError> {
    let path = rpc_server_settings_path(data_dir);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RpcServerSettings::default())
        }
        Err(source) => {
            return Err(RpcServerError::Settings(format!(
                "failed to read {}: {source}",
                path.display()
            )))
        }
    };
    let mut settings = RpcServerSettings::default();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(RpcServerError::Settings(format!(
                "{} line {line_no}: expected key = value",
                path.display()
            )));
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"').trim();
        match key {
            "expose" => settings.expose = parse_bool(key, value, line_no)?,
            "bind" => {
                settings.bind = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                }
            }
            "allowlist_enabled" => settings.allowlist_enabled = parse_bool(key, value, line_no)?,
            "allow_ip" => {
                if !value.is_empty() {
                    settings.allow_ips.push(value.to_owned());
                }
            }
            "trusted_proxy" => {
                if !value.is_empty() {
                    settings.trusted_proxies.push(value.to_owned());
                }
            }
            "web_dir" => {
                settings.web_dir = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                }
            }
            "token" => {
                settings.token = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                }
            }
            "max_connections" => {
                settings.max_connections = Some(parse_number(key, value, line_no)?)
            }
            "read_timeout_ms" => {
                settings.read_timeout_ms = Some(parse_number(key, value, line_no)?)
            }
            "write_timeout_ms" => {
                settings.write_timeout_ms = Some(parse_number(key, value, line_no)?)
            }
            "timeout_secs" => {
                let secs: u64 = parse_number(key, value, line_no)?;
                if secs < 1 {
                    return Err(RpcServerError::Settings(format!(
                        "line {line_no}: timeout_secs must be an integer >= 1, got {secs}"
                    )));
                }
                let ms = secs.checked_mul(1000).ok_or_else(|| {
                    RpcServerError::Settings(format!("line {line_no}: timeout_secs overflow"))
                })?;
                settings.read_timeout_ms = Some(ms);
                settings.write_timeout_ms = Some(ms);
            }
            "max_request_bytes" => {
                settings.max_request_bytes = Some(parse_number(key, value, line_no)?)
            }
            other => {
                return Err(RpcServerError::Settings(format!(
                    "{} line {line_no}: unknown key {other:?}",
                    path.display()
                )))
            }
        }
    }
    Ok(settings)
}

/// Validate and atomically save settings to the text file.
pub fn save_rpc_server_settings(
    data_dir: &Path,
    settings: &RpcServerSettings,
) -> Result<(), RpcServerError> {
    settings.to_config()?;
    for entry in &settings.allow_ips {
        crate::allowlist::IpRule::parse(entry)?;
    }
    if settings
        .token
        .as_deref()
        .is_some_and(|token| token.contains('\n') || token.contains('\r'))
    {
        return Err(RpcServerError::Settings(
            "token must not contain line breaks".to_owned(),
        ));
    }
    let path = rpc_server_settings_path(data_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| {
            RpcServerError::Settings(format!("failed to create {}: {source}", parent.display()))
        })?;
    }
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, settings.render()).map_err(|source| {
        RpcServerError::Settings(format!("failed to write {}: {source}", tmp.display()))
    })?;
    std::fs::rename(&tmp, &path).map_err(|source| {
        RpcServerError::Settings(format!("failed to replace {}: {source}", path.display()))
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON-RPC control methods
// ---------------------------------------------------------------------------

fn config_rpc(data_dir: &Path, parsed: Option<&Value>) -> Option<String> {
    let value = parsed?;
    let method = value.get("method").and_then(Value::as_str)?;
    if method != "rpc.server.config.get" && method != "rpc.server.config.set" {
        return None;
    }
    Some(config_method(data_dir, value, method))
}

fn config_method(data_dir: &Path, value: &Value, method: &str) -> String {
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let result = (|| -> Result<Value, String> {
        let mut settings = load_rpc_server_settings(data_dir).map_err(|e| e.to_string())?;
        if method == "rpc.server.config.set" {
            let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
            apply_settings_params(&mut settings, &params)?;
            save_rpc_server_settings(data_dir, &settings).map_err(|e| e.to_string())?;
        }
        let mut out = settings.to_json();
        out["path"] = json!(rpc_server_settings_path(data_dir));
        Ok(out)
    })();
    match result {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
        Err(message) => rpc_error_line(id, -32602, &message),
    }
}

fn opt_usize(key: &str, value: &Value) -> Result<Option<usize>, String> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .map(Some)
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
        _ => Err(format!("'{key}' must be a non-negative integer or null")),
    }
}

fn apply_settings_params(settings: &mut RpcServerSettings, params: &Value) -> Result<(), String> {
    let Some(params) = params.as_object() else {
        return Err("invalid params: expected object".to_owned());
    };
    for (key, value) in params {
        match key.as_str() {
            "expose" => {
                settings.expose = value
                    .as_bool()
                    .ok_or_else(|| "'expose' must be a boolean".to_owned())?
            }
            "bind" => {
                settings.bind = match value {
                    Value::Null => None,
                    Value::String(bind) if bind.trim().is_empty() => None,
                    Value::String(bind) => Some(bind.trim().to_owned()),
                    _ => return Err("'bind' must be a string or null".to_owned()),
                }
            }
            "allowlist_enabled" => {
                settings.allowlist_enabled = value
                    .as_bool()
                    .ok_or_else(|| "'allowlist_enabled' must be a boolean".to_owned())?
            }
            "allow_ips" => {
                let list = value
                    .as_array()
                    .ok_or_else(|| "'allow_ips' must be an array of strings".to_owned())?;
                let mut entries = Vec::new();
                for item in list {
                    let entry = item
                        .as_str()
                        .ok_or_else(|| "'allow_ips' must be an array of strings".to_owned())?;
                    let rule = crate::allowlist::IpRule::parse(entry).map_err(|e| e.to_string())?;
                    entries.push(rule.to_entry());
                }
                settings.allow_ips = entries;
            }
            "token" => {
                settings.token = match value {
                    Value::Null => None,
                    Value::String(token) if token.is_empty() => None,
                    Value::String(token) => Some(token.clone()),
                    _ => return Err("'token' must be a string or null".to_owned()),
                }
            }
            "max_connections" => settings.max_connections = opt_usize(key, value)?,
            "max_request_bytes" => settings.max_request_bytes = opt_usize(key, value)?,
            "read_timeout_ms" => {
                settings.read_timeout_ms = opt_usize(key, value)?.map(|v| v as u64)
            }
            "write_timeout_ms" => {
                settings.write_timeout_ms = opt_usize(key, value)?.map(|v| v as u64)
            }
            other => return Err(format!("unknown param {other:?}")),
        }
    }
    settings.to_config().map_err(|e| e.to_string())?;
    Ok(())
}

/// Status of the process-wide server started through [`control_start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcServerStatus {
    pub running: bool,
    pub local_addr: Option<SocketAddr>,
    pub allowlist_enabled: bool,
    pub token_required: bool,
    pub accepted_connections: u64,
    pub rejected_connections: u64,
    pub unauthorized_requests: u64,
}

impl RpcServerStatus {
    pub fn to_json(&self) -> Value {
        json!({
            "running": self.running,
            "local_addr": self.local_addr.map(|addr| addr.to_string()),
            "port": self.local_addr.map(|addr| addr.port()),
            "allowlist_enabled": self.allowlist_enabled,
            "token_required": self.token_required,
            "accepted_connections": self.accepted_connections,
            "rejected_connections": self.rejected_connections,
            "unauthorized_requests": self.unauthorized_requests,
        })
    }
}

struct GlobalServer {
    runtime: tokio::runtime::Runtime,
    handle: RpcServerHandle,
}

fn global_server() -> &'static Mutex<Option<GlobalServer>> {
    static SERVER: OnceLock<Mutex<Option<GlobalServer>>> = OnceLock::new();
    SERVER.get_or_init(|| Mutex::new(None))
}

fn new_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .thread_name("getter-rpc-server")
        .build()
}

/// Start the process-wide server on a dedicated background runtime.
///
/// With `settings = None`, the persisted settings are used. Starting while a
/// server is already running is an error; stop it first.
pub fn control_start(
    data_dir: &Path,
    settings: Option<RpcServerSettings>,
) -> Result<RpcServerStatus, RpcServerError> {
    let mut slot = global_server()
        .lock()
        .map_err(|_| RpcServerError::Settings("server state lock poisoned".to_owned()))?;
    if slot
        .as_ref()
        .is_some_and(|server| server.handle.is_running())
    {
        return Err(RpcServerError::Settings(
            "JSON-RPC server is already running".to_owned(),
        ));
    }
    if let Some(previous) = slot.take() {
        stop_global(previous);
    }
    let settings = match settings {
        Some(settings) => settings,
        None => load_rpc_server_settings(data_dir)?,
    };
    let config = settings.to_config()?;
    let runtime = new_runtime()
        .map_err(|source| RpcServerError::Settings(format!("failed to start runtime: {source}")))?;
    let handle = runtime.block_on(RpcServerHandle::start(config, data_dir.to_path_buf()))?;
    let status = status_of(&handle);
    *slot = Some(GlobalServer { runtime, handle });
    Ok(status)
}

fn status_of(handle: &RpcServerHandle) -> RpcServerStatus {
    let (running, accepted, rejected, unauthorized) = handle.status();
    RpcServerStatus {
        running,
        local_addr: Some(handle.local_addr()),
        allowlist_enabled: handle.allowlist_enabled,
        token_required: handle.token_required,
        accepted_connections: accepted,
        rejected_connections: rejected,
        unauthorized_requests: unauthorized,
    }
}

fn stop_global(server: GlobalServer) {
    let GlobalServer { runtime, handle } = server;
    runtime.block_on(handle.shutdown());
    runtime.shutdown_background();
}

/// Stop the process-wide server. Stopping when nothing runs is not an error.
pub fn control_stop() -> Result<RpcServerStatus, RpcServerError> {
    let mut slot = global_server()
        .lock()
        .map_err(|_| RpcServerError::Settings("server state lock poisoned".to_owned()))?;
    if let Some(server) = slot.take() {
        stop_global(server);
    }
    Ok(control_status_locked(&slot))
}

fn control_status_locked(slot: &Option<GlobalServer>) -> RpcServerStatus {
    match slot {
        Some(server) => status_of(&server.handle),
        None => RpcServerStatus {
            running: false,
            local_addr: None,
            allowlist_enabled: false,
            token_required: false,
            accepted_connections: 0,
            rejected_connections: 0,
            unauthorized_requests: 0,
        },
    }
}

/// Status of the process-wide server.
pub fn control_status() -> Result<RpcServerStatus, RpcServerError> {
    let slot = global_server()
        .lock()
        .map_err(|_| RpcServerError::Settings("server state lock poisoned".to_owned()))?;
    Ok(control_status_locked(&slot))
}

/// In-process JSON-RPC control surface for hosts (C ABI / FFI):
///
/// - `rpc.server.start` params `{}` (persisted settings) or settings overrides
///   `{ "expose"?, "bind"?, "allowlist_enabled"?, "allow_ips"?, "token"? }`
/// - `rpc.server.stop` params `{}`
/// - `rpc.server.status` params `{}`
/// - `rpc.server.config.get` params `{}`
/// - `rpc.server.config.set` params like `rpc.server.start` overrides
///
/// Returns `None` when the request is not an `rpc.server.*` method.
/// Lifecycle methods are only available in-process, never over TCP.
pub fn handle_server_control_json_rpc(data_dir: &Path, request: &str) -> Option<String> {
    let value = serde_json::from_str::<Value>(request).ok()?;
    let method = value.get("method").and_then(Value::as_str)?;
    if !method.starts_with("rpc.server.") {
        return None;
    }
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let ok = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
    let response = match method {
        "rpc.server.config.get" | "rpc.server.config.set" => {
            config_method(data_dir, &value, method)
        }
        "rpc.server.start" => {
            let result = (|| -> Result<Value, String> {
                let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
                let overrides = match &params {
                    Value::Null => false,
                    Value::Object(map) => !map.is_empty(),
                    _ => return Err("invalid params: expected object".to_owned()),
                };
                let settings = if overrides {
                    let mut settings =
                        load_rpc_server_settings(data_dir).map_err(|e| e.to_string())?;
                    apply_settings_params(&mut settings, &params)?;
                    Some(settings)
                } else {
                    None
                };
                control_start(data_dir, settings)
                    .map(|status| status.to_json())
                    .map_err(|e| e.to_string())
            })();
            match result {
                Ok(result) => ok(result),
                Err(message) => rpc_error_line(id, -32000, &message),
            }
        }
        "rpc.server.stop" => match control_stop() {
            Ok(status) => ok(status.to_json()),
            Err(error) => rpc_error_line(id, -32000, &error.to_string()),
        },
        "rpc.server.status" => match control_status() {
            Ok(status) => {
                let mut out = status.to_json();
                if let Ok(settings) = load_rpc_server_settings(data_dir) {
                    out["settings"] = settings.to_json();
                }
                ok(out)
            }
            Err(error) => rpc_error_line(id, -32000, &error.to_string()),
        },
        _ => rpc_error_line(id, -32601, "method not found"),
    };
    Some(response)
}

#[cfg(test)]
mod ext_consent_remote_tests {
    use super::*;

    #[test]
    fn unauthenticated_remote_consent_grant_is_rejected() {
        let grant = br#"{"jsonrpc":"2.0","id":1,"method":"ext.consent.grant","params":{"permission_id":"ext:download:sample:00"}}"#;
        let rejection = reject_unauthenticated_consent_grant(grant).expect("grant rejected");
        assert!(rejection.contains("-32001"), "{rejection}");
        let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"ext.consent.list"},{"jsonrpc":"2.0","id":2,"method":"ext.consent.grant","params":{}}]"#;
        assert!(reject_unauthenticated_consent_grant(batch).is_some());
        let list = br#"{"jsonrpc":"2.0","id":1,"method":"ext.consent.list","params":{}}"#;
        assert!(reject_unauthenticated_consent_grant(list).is_none());
    }
}
