//! Getter-owned runtime download executor.
//!
//! This is the first real-byte side-effect executor for ADR-0011 tasks. It is
//! deliberately current-process/task-local: it writes bytes for the submitted
//! task and updates the in-memory runtime snapshot, but it does not create a
//! durable task database, background worker, installer, or recovery mechanism.

use crate::config::{
    load_runtime_effective_config, load_runtime_effective_config_for_package, ConfigError,
    ConfigLayout, EffectiveConfig,
};
use crate::hooks::{append_runtime_log_line, resolve_portage_logdir};
use crate::http_agent::{
    getter_http_agent_for_data_dir, getter_http_agent_with_proxy, HttpProxyConfig, ProxyConfigError,
};
use getter_core::runtime::{
    DownloadedFile, GetterRuntime, RuntimeError, TaskPhaseCategory, TaskSnapshot,
};
use getter_core::{PackageId, RepositoryId};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

const RUNTIME_DOWNLOAD_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDownloadTransportRequest<'a> {
    pub url: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeDownloadTransportError {
    #[error("download transport failed: {0}")]
    Transport(String),
    #[error("download transport returned HTTP {status}: {message}")]
    HttpStatus { status: u16, message: String },
    #[error("download sink failed: {0}")]
    Sink(String),
}

pub trait RuntimeDownloadSink {
    fn set_total_bytes(&mut self, total_bytes: Option<u64>) -> Result<(), String>;
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String>;
}

pub trait RuntimeDownloadTransport {
    fn fetch(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError>;
}

pub struct UreqRuntimeDownloadTransport {
    agent: ureq::Agent,
    /// Data dir holding the persisted CoolApk guest device identity. `None`
    /// keeps that identity in process memory.
    data_dir: Option<PathBuf>,
    /// Extra hosts treated as CoolApk API hosts (loopback mock servers).
    #[cfg(test)]
    coolapk_test_hosts: Vec<String>,
}

impl Default for UreqRuntimeDownloadTransport {
    fn default() -> Self {
        Self {
            agent: crate::http_agent::getter_http_agent(Some(RUNTIME_DOWNLOAD_TRANSPORT_TIMEOUT)),
            data_dir: None,
            #[cfg(test)]
            coolapk_test_hosts: Vec::new(),
        }
    }
}

impl UreqRuntimeDownloadTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a download transport that reuses the CoolApk guest device
    /// identity persisted under `data_dir` for CoolApk download endpoints.
    pub fn with_data_dir(data_dir: &Path) -> Self {
        Self {
            data_dir: Some(data_dir.to_path_buf()),
            ..Self::default()
        }
    }

    /// Creates a download transport applying effective proxy configuration for `data_dir`.
    pub fn for_data_dir(data_dir: &Path) -> Result<Self, ProxyConfigError> {
        Ok(Self {
            agent: getter_http_agent_for_data_dir(
                data_dir,
                Some(RUNTIME_DOWNLOAD_TRANSPORT_TIMEOUT),
            )?,
            data_dir: Some(data_dir.to_path_buf()),
            #[cfg(test)]
            coolapk_test_hosts: Vec::new(),
        })
    }

    /// Creates a download transport with explicit proxy settings.
    pub fn with_proxy(proxy_config: &HttpProxyConfig) -> Result<Self, ProxyConfigError> {
        Ok(Self {
            agent: getter_http_agent_with_proxy(
                Some(RUNTIME_DOWNLOAD_TRANSPORT_TIMEOUT),
                proxy_config,
            )?,
            data_dir: None,
            #[cfg(test)]
            coolapk_test_hosts: Vec::new(),
        })
    }
}

const DOWNLOAD_USER_AGENT: &str = "UpgradeAll-getter";
const DOWNLOAD_ACCEPT: &str = "application/octet-stream, */*";
/// Redirect hop limit, matching ureq's default `max_redirects`.
const MAX_DOWNLOAD_REDIRECTS: usize = 10;
/// Upper bound on a buffered CoolApk JSON rejection body.
const MAX_REJECTION_BODY_BYTES: u64 = 64 * 1024;

/// Provider-scoped request headers that apply only to one provider's own
/// download endpoints. They are computed fresh for every download and are
/// never stored in artifacts, caches, or metadata.
#[derive(Debug, Clone)]
struct ScopedDownloadHeaders {
    headers: Vec<(&'static str, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl HttpOrigin {
    fn parse(url: &str) -> Option<Self> {
        let uri: ureq::http::Uri = url.parse().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let host = uri.host()?.trim_matches(['[', ']']).to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        Some(Self { scheme, host, port })
    }

    fn path(url: &str) -> &str {
        let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
        let path = rest.find('/').map(|idx| &rest[idx..]).unwrap_or("/");
        path.split(['?', '#']).next().unwrap_or("/")
    }
}

/// Whether `url` is a CoolApk API download endpoint that needs CoolApk client
/// headers: `api2.coolapk.com` / `api.coolapk.com` with path
/// `/v6/apk/download` or `/v6/apk/downloadHistory`. Direct CDN links such as
/// `imtt.dd.qq.com` never match.
fn is_coolapk_download_endpoint(url: &str, extra_hosts: &[String]) -> bool {
    let Some(origin) = HttpOrigin::parse(url) else {
        return false;
    };
    let host_matches = matches!(origin.host.as_str(), "api2.coolapk.com" | "api.coolapk.com")
        || extra_hosts.iter().any(|host| host == &origin.host);
    host_matches
        && matches!(
            HttpOrigin::path(url),
            "/v6/apk/download" | "/v6/apk/downloadHistory"
        )
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn authority_end(url: &str) -> Option<usize> {
    let start = url.find("://")? + 3;
    Some(
        url[start..]
            .find(['/', '?', '#'])
            .map(|idx| start + idx)
            .unwrap_or(url.len()),
    )
}

/// Resolves a redirect `Location` against the current URL. Returns `None`
/// for targets that are not HTTP(S) URLs.
fn resolve_redirect_target(current: &str, location: &str) -> Option<String> {
    let location = location.trim();
    if location.is_empty() {
        return None;
    }
    let origin = HttpOrigin::parse(current)?;
    let authority_end = authority_end(current)?;
    let base_authority = &current[..authority_end];
    let resolved = if location.contains("://") {
        let scheme = location.split("://").next()?.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        location.to_owned()
    } else if let Some(rest) = location.strip_prefix("//") {
        format!("{}://{rest}", origin.scheme)
    } else if has_non_http_scheme(location) {
        return None;
    } else if location.starts_with('/') {
        format!("{base_authority}{location}")
    } else {
        let current_no_fragment = current.split('#').next().unwrap_or(current);
        let current_no_query = current_no_fragment
            .split('?')
            .next()
            .unwrap_or(current_no_fragment);
        if location.starts_with('?') {
            format!("{current_no_query}{location}")
        } else {
            let tail_start = authority_end.min(current_no_query.len());
            match current_no_query[tail_start..].rfind('/') {
                Some(idx) => format!("{}{location}", &current_no_query[..tail_start + idx + 1]),
                None => format!("{base_authority}/{location}"),
            }
        }
    };
    HttpOrigin::parse(&resolved)?;
    Some(resolved)
}

/// `scheme:` prefix before any path, query, or fragment separator.
fn has_non_http_scheme(location: &str) -> bool {
    let Some((scheme, _)) = location.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && !scheme.contains(['/', '?', '#'])
        && scheme
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
}

fn unix_seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Resolves download concurrency from `explicit_override` or `MAKEOPTS` `-jN`.
///
/// Strictly preserves **U7**: values such as `-j32` or higher are never capped.
pub fn resolve_download_concurrency(
    data_dir: &Path,
    explicit_override: Option<usize>,
) -> Result<usize, ConfigError> {
    if let Some(jobs) = explicit_override {
        if jobs == 0 {
            return Err(ConfigError::validation(
                "<override>",
                0,
                "MAKEOPTS",
                "download concurrency override must be at least 1",
            ));
        }
        return Ok(jobs);
    }
    let cfg = load_runtime_effective_config(data_dir)?;
    download_concurrency_from_config(&cfg, None)
}

/// Pure helper extracting uncapped download concurrency from an [`EffectiveConfig`].
pub fn download_concurrency_from_config(
    cfg: &EffectiveConfig,
    explicit_override: Option<usize>,
) -> Result<usize, ConfigError> {
    if let Some(jobs) = explicit_override {
        if jobs == 0 {
            return Err(ConfigError::validation(
                "<override>",
                0,
                "MAKEOPTS",
                "download concurrency override must be at least 1",
            ));
        }
        return Ok(jobs);
    }
    Ok(cfg.makeopts.effective_jobs())
}

/// Resolves `DISTDIR` for `data_dir` from effective configuration, anchoring
/// relative paths against `data_dir`.
pub fn resolve_distdir(data_dir: &Path) -> Result<PathBuf, ConfigError> {
    let cfg = load_runtime_effective_config(data_dir)?;
    Ok(resolve_path_against(data_dir, &cfg.distdir))
}

/// Resolves package-scoped `DISTDIR` (respecting `package.env`), anchoring
/// relative paths against `data_dir`.
pub fn resolve_distdir_for_package(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    repository: Option<&RepositoryId>,
) -> Result<PathBuf, ConfigError> {
    let cfg = load_runtime_effective_config_for_package(data_dir, package_id, version, repository)?;
    Ok(resolve_path_against(data_dir, &cfg.distdir))
}

fn resolve_path_against(data_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        data_dir.join(path)
    }
}

/// Expands candidate download URLs for `original_url` using `GENTOO_MIRRORS`
/// and `etc/portage/mirrors` while strictly preserving **C2**:
/// - `github` mirror group entries are expanded as download-time candidates
///   without replacing or bypassing Lua URL rewriting.
/// - The original (Lua-produced) URL is always retained as the final fallback.
pub fn expand_download_urls(original_url: &str, cfg: &EffectiveConfig) -> Vec<String> {
    expand_download_urls_for_artifact(original_url, None, cfg)
}

/// Like [`expand_download_urls`], also expanding `GENTOO_MIRRORS` base URIs
/// with `file_name` when provided (matching `make.conf(5)`).
///
/// Strictly preserves **C2**: `github` mirror group expansion never replaces
/// or removes Lua-produced URLs.
pub fn expand_download_urls_for_artifact(
    original_url: &str,
    file_name: Option<&str>,
    cfg: &EffectiveConfig,
) -> Vec<String> {
    let trimmed = original_url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return vec![original_url.to_owned()];
    }

    let mut candidates = Vec::new();
    let mut push_unique = |candidate: String| {
        if !candidate.is_empty() && !candidates.iter().any(|existing| existing == &candidate) {
            candidates.push(candidate);
        }
    };

    if is_github_download_url(trimmed) {
        if let Some(group_mirrors) = cfg.mirror_group("github") {
            for mirror in group_mirrors {
                let prefix = mirror.trim().trim_end_matches('/');
                if !prefix.is_empty() {
                    push_unique(format!("{prefix}/{trimmed}"));
                }
            }
        }
    }

    if let Some(name) = file_name.map(safe_download_file_name) {
        for base in &cfg.gentoo_mirrors {
            let base = base.trim().trim_end_matches('/');
            if !base.is_empty() {
                push_unique(format!("{base}/{name}"));
            }
        }
    }

    // Always retain the original Lua-produced URL as the final fallback (C2).
    push_unique(trimmed.to_owned());
    candidates
}

fn is_github_download_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host_port
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        host.as_str(),
        "github.com" | "raw.githubusercontent.com" | "objects.githubusercontent.com"
    )
}

/// Resolves uncapped `MAKEOPTS` concurrency (**U7**) for `data_dir` and runs
/// `f` across `items` in input order via [`run_bounded_downloads`].
pub fn run_batch_downloads_for_data_dir<T, R, F>(
    data_dir: &Path,
    explicit_override: Option<usize>,
    items: Vec<T>,
    f: F,
) -> Result<Vec<R>, ConfigError>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    let concurrency = resolve_download_concurrency(data_dir, explicit_override)?;
    Ok(run_bounded_downloads(items, concurrency, f))
}

/// Runs `f` across `items` with up to `max_concurrency` worker threads, returning
/// results in input order.
///
/// Strictly preserves **U7**: `max_concurrency` is never truncated to a UI limit.
pub fn run_bounded_downloads<T, R, F>(items: Vec<T>, max_concurrency: usize, f: F) -> Vec<R>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    let total = items.len();
    if total == 0 {
        return Vec::new();
    }
    let worker_count = max_concurrency.max(1).min(total);
    let slots: Vec<Mutex<Option<T>>> = items
        .into_iter()
        .map(|item| Mutex::new(Some(item)))
        .collect();
    let results: Vec<Mutex<Option<R>>> = (0..total).map(|_| Mutex::new(None)).collect();
    let next_index = AtomicUsize::new(0);

    thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let idx = next_index.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                let item = slots[idx]
                    .lock()
                    .expect("slot mutex poisoned")
                    .take()
                    .expect("slot consumed once");
                let out = f(item);
                *results[idx].lock().expect("result mutex poisoned") = Some(out);
            });
        }
    });

    results
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .expect("result mutex poisoned")
                .expect("every slot processed")
        })
        .collect()
}

impl UreqRuntimeDownloadTransport {
    fn coolapk_test_hosts(&self) -> &[String] {
        #[cfg(test)]
        {
            &self.coolapk_test_hosts
        }
        #[cfg(not(test))]
        {
            &[]
        }
    }

    /// Fresh CoolApk client headers for `scheme`, signed with the persisted
    /// guest device identity.
    fn coolapk_scoped_headers(
        &self,
        scheme: crate::coolapk::CoolapkTokenScheme,
    ) -> Result<ScopedDownloadHeaders, RuntimeDownloadTransportError> {
        use crate::coolapk::{
            coolapk_app_token, coolapk_app_token_v3, coolapk_guest_device_identity,
            coolapk_headers, coolapk_headers_v3, legacy_v2_device_code, CoolapkTokenScheme,
        };
        let device = coolapk_guest_device_identity(self.data_dir.as_deref())
            .map_err(RuntimeDownloadTransportError::Transport)?;
        let now = unix_seconds_now();
        let headers = match scheme {
            CoolapkTokenScheme::V3 => {
                let token = coolapk_app_token_v3(&device, now)
                    .map_err(RuntimeDownloadTransportError::Transport)?;
                coolapk_headers_v3(&device, &token)
            }
            CoolapkTokenScheme::V2 => {
                let legacy_device = legacy_v2_device_code(&device);
                let token = coolapk_app_token(&legacy_device, now);
                coolapk_headers(&legacy_device, &token)
            }
        };
        Ok(ScopedDownloadHeaders { headers })
    }

    fn fetch_with_range(
        &self,
        url: &str,
        range: Option<&str>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError> {
        use crate::coolapk::CoolapkTokenScheme;

        if HttpOrigin::parse(url).is_none() {
            return Err(RuntimeDownloadTransportError::Transport(
                "download URL is not an HTTP(S) URL".to_owned(),
            ));
        }
        let mut current = url.to_owned();
        // Origin the provider-scoped headers were issued for. Once a redirect
        // leaves it, scoped headers stay stripped for the rest of the chain.
        let mut scoped_origin: Option<HttpOrigin> = None;
        let mut scoped_allowed = true;
        let mut scheme = CoolapkTokenScheme::V3;
        let mut fell_back_to_v2 = false;
        let mut redirects = 0usize;

        loop {
            let origin = HttpOrigin::parse(&current).ok_or_else(|| {
                RuntimeDownloadTransportError::Transport(
                    "download redirect target is not an HTTP(S) URL".to_owned(),
                )
            })?;
            if scoped_origin.is_none()
                && is_coolapk_download_endpoint(&current, self.coolapk_test_hosts())
            {
                scoped_origin = Some(origin.clone());
            }
            let scoped = if scoped_allowed
                && scoped_origin.as_ref() == Some(&origin)
                && is_coolapk_download_endpoint(&current, self.coolapk_test_hosts())
            {
                Some(self.coolapk_scoped_headers(scheme)?)
            } else {
                None
            };

            let mut builder = self
                .agent
                .get(&current)
                .config()
                .max_redirects(0)
                .http_status_as_error(false)
                .build();
            if scoped.is_none() {
                builder = builder
                    .header("Accept", DOWNLOAD_ACCEPT)
                    .header("User-Agent", DOWNLOAD_USER_AGENT);
            }
            if let Some(range) = range {
                builder = builder.header("Range", range);
            }
            if let Some(scoped) = scoped.as_ref() {
                for (name, value) in &scoped.headers {
                    builder = builder.header(*name, value);
                }
            }
            let mut response = builder.call().map_err(download_transport_error)?;
            let status = response.status().as_u16();

            if is_redirect_status(status) {
                let location: Option<String> = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                drop(response);
                let Some(location) = location else {
                    return Err(RuntimeDownloadTransportError::Transport(format!(
                        "download redirect (HTTP {status}) is missing a Location header"
                    )));
                };
                let Some(next) = resolve_redirect_target(&current, &location) else {
                    return Err(RuntimeDownloadTransportError::Transport(format!(
                        "download redirect (HTTP {status}) target is not an HTTP(S) URL"
                    )));
                };
                redirects += 1;
                if redirects > MAX_DOWNLOAD_REDIRECTS {
                    return Err(RuntimeDownloadTransportError::Transport(format!(
                        "download exceeded {MAX_DOWNLOAD_REDIRECTS} redirects"
                    )));
                }
                if let Some(issued) = scoped_origin.as_ref() {
                    if HttpOrigin::parse(&next).as_ref() != Some(issued) {
                        scoped_allowed = false;
                    }
                }
                current = next;
                continue;
            }

            if scoped.is_some() && !fell_back_to_v2 && scheme == CoolapkTokenScheme::V3 {
                let rejected = if matches!(status, 401 | 403) {
                    true
                } else if (200..300).contains(&status) && response_looks_like_json(&response) {
                    let body = read_bounded_body(&mut response)?;
                    if crate::coolapk::coolapk_token_rejected(status, &body) {
                        true
                    } else {
                        return write_bytes_to_sink(body.as_bytes(), sink);
                    }
                } else {
                    false
                };
                if rejected {
                    fell_back_to_v2 = true;
                    scheme = CoolapkTokenScheme::V2;
                    continue;
                }
            }

            if !(200..300).contains(&status) {
                return Err(RuntimeDownloadTransportError::HttpStatus {
                    status,
                    message: download_http_status_message(status).to_owned(),
                });
            }
            if scoped.is_some() && response_looks_like_json(&response) {
                // A CoolApk endpoint answering JSON instead of an APK is an
                // error body (for example a token rejection after fallback).
                let body = read_bounded_body(&mut response)?;
                if let Some(code) = coolapk_json_error_status(&body) {
                    return Err(RuntimeDownloadTransportError::Transport(format!(
                        "CoolApk download endpoint returned JSON status {code}"
                    )));
                }
                return write_bytes_to_sink(body.as_bytes(), sink);
            }

            sink.set_total_bytes(response.body().content_length())
                .map_err(RuntimeDownloadTransportError::Sink)?;
            let mut reader = response.body_mut().as_reader();
            return copy_reader_to_sink(&mut reader, sink);
        }
    }
}

fn response_looks_like_json(response: &ureq::http::Response<ureq::Body>) -> bool {
    response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("json"))
}

fn read_bounded_body(
    response: &mut ureq::http::Response<ureq::Body>,
) -> Result<String, RuntimeDownloadTransportError> {
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_REJECTION_BODY_BYTES)
        .read_to_end(&mut body)
        .map_err(|source| RuntimeDownloadTransportError::Transport(source.to_string()))?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// CoolApk JSON `status` when it is negative or a token rejection code.
fn coolapk_json_error_status(body: &str) -> Option<i64> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let status = value.get("status").and_then(serde_json::Value::as_i64)?;
    (status < 0 || (1030..=1032).contains(&status)).then_some(status)
}

fn write_bytes_to_sink(
    bytes: &[u8],
    sink: &mut dyn RuntimeDownloadSink,
) -> Result<(), RuntimeDownloadTransportError> {
    sink.set_total_bytes(Some(bytes.len() as u64))
        .map_err(RuntimeDownloadTransportError::Sink)?;
    sink.write_chunk(bytes)
        .map_err(RuntimeDownloadTransportError::Sink)
}

fn copy_reader_to_sink(
    reader: &mut dyn Read,
    sink: &mut dyn RuntimeDownloadSink,
) -> Result<(), RuntimeDownloadTransportError> {
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|source| RuntimeDownloadTransportError::Transport(source.to_string()))?;
        if read == 0 {
            break;
        }
        sink.write_chunk(&buffer[..read])
            .map_err(RuntimeDownloadTransportError::Sink)?;
    }
    Ok(())
}

impl RuntimeDownloadTransport for UreqRuntimeDownloadTransport {
    fn fetch(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError> {
        self.fetch_with_range(request.url, None, sink)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeDownloadExecutionError {
    #[error("task has no download action")]
    MissingDownloadAction,
    #[error("failed to load download configuration: {0}")]
    Config(String),
    #[error("failed to prepare download file: {0}")]
    PrepareFile(std::io::Error),
    #[error("download failed: {0}")]
    Transport(#[from] RuntimeDownloadTransportError),
    #[error("failed to finish download file: {0}")]
    FinishFile(std::io::Error),
    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),
}

impl RuntimeDownloadExecutionError {
    pub fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::MissingDownloadAction => "download.action_missing",
            Self::Config(_) => "download.config_error",
            Self::PrepareFile(_) | Self::FinishFile(_) => "download.file_error",
            Self::Transport(RuntimeDownloadTransportError::HttpStatus { .. }) => {
                "download.http_status"
            }
            Self::Transport(_) => "download.transport_error",
            Self::Runtime(error) => error.code(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeDownloadOperationError {
    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),
}

pub fn submit_action_and_download<T>(
    runtime: &mut GetterRuntime,
    data_dir: &Path,
    action_id: &str,
    transport: &T,
) -> Result<TaskSnapshot, RuntimeDownloadOperationError>
where
    T: RuntimeDownloadTransport + ?Sized,
{
    let submitted = runtime.submit_action(action_id)?;
    let task_id = submitted.task_id.clone();
    match execute_download_task(runtime, data_dir, &task_id, transport) {
        Ok(task) => Ok(task),
        Err(error) => {
            Ok(runtime.fail_download(&task_id, error.diagnostic_code(), error.to_string())?)
        }
    }
}

pub fn retry_download_task<T>(
    runtime: &mut GetterRuntime,
    data_dir: &Path,
    task_id: &str,
    transport: &T,
) -> Result<TaskSnapshot, RuntimeDownloadOperationError>
where
    T: RuntimeDownloadTransport + ?Sized,
{
    let retried = runtime.retry_task(task_id)?;
    if retried.phase.category != TaskPhaseCategory::Download {
        return Ok(retried);
    }
    match execute_download_task(runtime, data_dir, task_id, transport) {
        Ok(task) => Ok(task),
        Err(error) => {
            Ok(runtime.fail_download(task_id, error.diagnostic_code(), error.to_string())?)
        }
    }
}

pub fn execute_download_task<T>(
    runtime: &mut GetterRuntime,
    data_dir: &Path,
    task_id: &str,
    transport: &T,
) -> Result<TaskSnapshot, RuntimeDownloadExecutionError>
where
    T: RuntimeDownloadTransport + ?Sized,
{
    runtime.start_task(task_id)?;
    let download = match runtime.download_plan(task_id)? {
        Some(plan) => plan,
        None => {
            let logdir = resolve_portage_logdir(data_dir);
            append_runtime_log_line(
                &logdir,
                "downloads",
                task_id,
                "[error] download.action_missing: task has no download action",
            );
            return Err(RuntimeDownloadExecutionError::MissingDownloadAction);
        }
    };
    let effective_config = match load_runtime_effective_config(data_dir) {
        Ok(cfg) => cfg,
        Err(err) => {
            let logdir = ConfigLayout::new(data_dir).default_logdir;
            append_runtime_log_line(
                &logdir,
                "downloads",
                task_id,
                &format!("[error] download.config_error: {err}"),
            );
            return Err(RuntimeDownloadExecutionError::Config(err.to_string()));
        }
    };
    let portage_logdir = resolve_path_against(data_dir, &effective_config.portage_logdir);
    let distdir = resolve_path_against(data_dir, &effective_config.distdir);
    let file_name = safe_download_file_name(&download.file_name);
    let download_dir = distdir.join(task_id);
    if let Err(err) = fs::create_dir_all(&download_dir) {
        append_runtime_log_line(
            &portage_logdir,
            "downloads",
            task_id,
            &format!("[error] download.file_error: {err}"),
        );
        return Err(RuntimeDownloadExecutionError::PrepareFile(err));
    }
    let final_path = download_dir.join(&file_name);
    let partial_path = download_dir.join(format!(".{file_name}.part"));
    let candidates =
        expand_download_urls_for_artifact(&download.url, Some(&file_name), &effective_config);

    let mut last_error: Option<RuntimeDownloadTransportError> = None;
    let mut completed_write: Option<RuntimeFileDownloadResult> = None;
    for (idx, candidate_url) in candidates.iter().enumerate() {
        let file = match File::create(&partial_path) {
            Ok(f) => f,
            Err(err) => {
                append_runtime_log_line(
                    &portage_logdir,
                    "downloads",
                    task_id,
                    &format!("[error] download.file_error: {err}"),
                );
                return Err(RuntimeDownloadExecutionError::PrepareFile(err));
            }
        };
        let mut sink = RuntimeFileDownloadSink::new(runtime, task_id, file);
        let fetch_result = transport.fetch(
            &RuntimeDownloadTransportRequest { url: candidate_url },
            &mut sink,
        );
        let write_result = sink.finish();
        match fetch_result {
            Ok(()) => match write_result {
                Ok(written) => {
                    completed_write = Some(written);
                    break;
                }
                Err(err) => {
                    let _ = fs::remove_file(&partial_path);
                    append_runtime_log_line(
                        &portage_logdir,
                        "downloads",
                        task_id,
                        &format!("[error] download.file_error ({candidate_url}): {err}"),
                    );
                    return Err(RuntimeDownloadExecutionError::FinishFile(err));
                }
            },
            Err(error) => {
                let _ = fs::remove_file(&partial_path);
                let has_more = idx + 1 < candidates.len();
                if has_more {
                    append_runtime_log_line(
                        &portage_logdir,
                        "downloads",
                        task_id,
                        &format!("[mirror_fallback] {candidate_url}: {error}"),
                    );
                }
                last_error = Some(error);
            }
        }
    }

    let Some(written) = completed_write else {
        let err = last_error.expect("candidates always contains original_url");
        append_runtime_log_line(
            &portage_logdir,
            "downloads",
            task_id,
            &format!("[error] download failed: {err}"),
        );
        return Err(RuntimeDownloadExecutionError::Transport(err));
    };
    if let Err(err) = fs::rename(&partial_path, &final_path) {
        append_runtime_log_line(
            &portage_logdir,
            "downloads",
            task_id,
            &format!("[error] download.file_error: {err}"),
        );
        return Err(RuntimeDownloadExecutionError::FinishFile(err));
    }

    let downloaded_file = DownloadedFile {
        file_name,
        local_path: final_path.to_string_lossy().into_owned(),
        size_bytes: written.size_bytes,
        sha256: written.sha256,
    };
    Ok(runtime.complete_downloaded_file(task_id, downloaded_file)?)
}

struct RuntimeFileDownloadSink<'a> {
    runtime: &'a mut GetterRuntime,
    task_id: String,
    file: File,
    hasher: Sha256,
    size_bytes: u64,
    total_bytes: Option<u64>,
}

impl<'a> RuntimeFileDownloadSink<'a> {
    fn new(runtime: &'a mut GetterRuntime, task_id: &str, file: File) -> Self {
        Self {
            runtime,
            task_id: task_id.to_owned(),
            file,
            hasher: Sha256::new(),
            size_bytes: 0,
            total_bytes: None,
        }
    }

    fn finish(mut self) -> std::io::Result<RuntimeFileDownloadResult> {
        self.file.flush()?;
        self.file.sync_all()?;
        Ok(RuntimeFileDownloadResult {
            size_bytes: self.size_bytes,
            sha256: getter_core::hex_lower(self.hasher.finalize()),
        })
    }

    fn total_bits(&self) -> Option<u64> {
        self.total_bytes.map(|bytes| bytes.saturating_mul(8))
    }

    fn current_bits(&self) -> u64 {
        self.size_bytes.saturating_mul(8)
    }

    fn publish_progress(&mut self) -> Result<(), String> {
        self.runtime
            .set_download_progress(&self.task_id, self.current_bits(), self.total_bits())
            .map(|_| ())
            .map_err(|source| source.to_string())
    }
}

impl RuntimeDownloadSink for RuntimeFileDownloadSink<'_> {
    fn set_total_bytes(&mut self, total_bytes: Option<u64>) -> Result<(), String> {
        self.total_bytes = total_bytes;
        self.publish_progress()
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.file
            .write_all(chunk)
            .map_err(|source| source.to_string())?;
        self.hasher.update(chunk);
        self.size_bytes = self
            .size_bytes
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| "download size overflowed u64".to_owned())?;
        self.publish_progress()
    }
}

struct RuntimeFileDownloadResult {
    size_bytes: u64,
    sha256: String,
}

pub(crate) fn safe_download_file_name(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim();
    let sanitized: String = base
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '/' | '\\') {
                '_'
            } else {
                ch
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "artifact.bin".to_owned()
    } else {
        sanitized
    }
}

fn download_transport_error(source: ureq::Error) -> RuntimeDownloadTransportError {
    match source {
        ureq::Error::StatusCode(status) => RuntimeDownloadTransportError::HttpStatus {
            status,
            message: download_http_status_message(status).to_owned(),
        },
        other => RuntimeDownloadTransportError::Transport(other.to_string()),
    }
}

fn download_http_status_message(status: u16) -> &'static str {
    match status {
        401 => "download requires authentication",
        403 => "download is forbidden",
        404 => "download artifact was not found",
        429 => "download was rate limited",
        _ => "download request failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_core::runtime::{PackageVersionLuaObject, RuntimeNotification, SealedActionPlan};
    use getter_core::{PackageId, PackageKind, UpdateAction};
    use std::cell::RefCell;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    struct ChunkedDownloadTransport {
        chunks: Vec<&'static [u8]>,
        total_bytes: Option<u64>,
        requests: RefCell<Vec<String>>,
    }

    impl RuntimeDownloadTransport for ChunkedDownloadTransport {
        fn fetch(
            &self,
            request: &RuntimeDownloadTransportRequest<'_>,
            sink: &mut dyn RuntimeDownloadSink,
        ) -> Result<(), RuntimeDownloadTransportError> {
            self.requests.borrow_mut().push(request.url.to_owned());
            sink.set_total_bytes(self.total_bytes)
                .map_err(RuntimeDownloadTransportError::Sink)?;
            for chunk in &self.chunks {
                sink.write_chunk(chunk)
                    .map_err(RuntimeDownloadTransportError::Sink)?;
            }
            Ok(())
        }
    }

    #[test]
    fn submit_action_downloads_bytes_to_getter_owned_file_and_notifies_progress() {
        let temp = tempfile::tempdir().unwrap();
        let notifications = Arc::new(Mutex::new(Vec::new()));
        let sink_notifications = notifications.clone();
        let mut runtime = GetterRuntime::new();
        runtime.set_notification_sink(move |notification| {
            sink_notifications.lock().unwrap().push(notification);
        });
        let action = runtime.issue_action(download_plan("generic/example", "../app.bin"));
        let transport = ChunkedDownloadTransport {
            chunks: vec![b"hello ", b"getter"],
            total_bytes: Some(12),
            requests: RefCell::new(Vec::new()),
        };

        let task =
            submit_action_and_download(&mut runtime, temp.path(), &action.action_id, &transport)
                .unwrap();

        assert_eq!(
            transport.requests.borrow().as_slice(),
            &["https://example.invalid/app.bin"]
        );
        assert_eq!(
            task.status,
            getter_core::runtime::RuntimeTaskStatus::Completed
        );
        assert_eq!(task.downloaded_file.as_ref().unwrap().file_name, "app.bin");
        assert_eq!(task.downloaded_file.as_ref().unwrap().size_bytes, 12);
        assert_eq!(
            fs::read(&task.downloaded_file.as_ref().unwrap().local_path).unwrap(),
            b"hello getter"
        );
        assert_eq!(
            task.downloaded_file.as_ref().unwrap().sha256,
            "e20360c4483ac234e3233f2f82671d46f67dd09f8d1da753c8c81236aed04690"
        );

        let notifications = notifications.lock().unwrap();
        assert!(notifications.iter().any(|notification| matches!(
            notification,
            RuntimeNotification::TaskChanged { task }
                if task.phase.category == getter_core::runtime::TaskPhaseCategory::Download
                    && task.progress.as_ref().is_some_and(|progress| progress.current == 48 && progress.total == Some(96))
        )));
        assert!(notifications.iter().any(|notification| matches!(
            notification,
            RuntimeNotification::TaskChanged { task }
                if task.status == getter_core::runtime::RuntimeTaskStatus::Completed
                    && task.downloaded_file.is_some()
        )));
    }

    #[test]
    fn transport_failure_marks_existing_task_failed_without_restoring_action() {
        let temp = tempfile::tempdir().unwrap();
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan("generic/example", "app.bin"));
        let transport = FailingDownloadTransport;

        let task =
            submit_action_and_download(&mut runtime, temp.path(), &action.action_id, &transport)
                .unwrap();

        assert_eq!(task.status, getter_core::runtime::RuntimeTaskStatus::Failed);
        assert_eq!(
            task.current_diagnostic.as_ref().unwrap().code,
            "download.http_status"
        );
        assert_eq!(
            runtime.submit_action(&action.action_id).unwrap_err().code(),
            "action.not_found"
        );
    }

    #[test]
    fn retry_download_reuses_same_task_and_writes_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan("generic/example", "app.bin"));
        let failed = submit_action_and_download(
            &mut runtime,
            temp.path(),
            &action.action_id,
            &FailingDownloadTransport,
        )
        .unwrap();
        let transport = ChunkedDownloadTransport {
            chunks: vec![b"retry bytes"],
            total_bytes: Some(11),
            requests: RefCell::new(Vec::new()),
        };

        let retried = retry_download_task(&mut runtime, temp.path(), &failed.task_id, &transport)
            .expect("retry download");

        assert_eq!(retried.task_id, failed.task_id);
        assert_eq!(
            retried.status,
            getter_core::runtime::RuntimeTaskStatus::Completed
        );
        assert_eq!(retried.downloaded_file.as_ref().unwrap().size_bytes, 11);
        assert_eq!(
            fs::read(&retried.downloaded_file.as_ref().unwrap().local_path).unwrap(),
            b"retry bytes"
        );
    }

    struct FailingDownloadTransport;

    impl RuntimeDownloadTransport for FailingDownloadTransport {
        fn fetch(
            &self,
            _: &RuntimeDownloadTransportRequest<'_>,
            _: &mut dyn RuntimeDownloadSink,
        ) -> Result<(), RuntimeDownloadTransportError> {
            Err(RuntimeDownloadTransportError::HttpStatus {
                status: 404,
                message: "download artifact was not found".to_owned(),
            })
        }
    }

    #[test]
    fn default_transport_fetches_bytes_from_mock_http_server() {
        let temp = tempfile::tempdir().unwrap();
        let (url, handle) = serve_one_download_response(b"mock artifact bytes");
        let mut runtime = GetterRuntime::new();
        let action =
            runtime.issue_action(download_plan_with_url("generic/example", &url, "app.bin"));

        let task = submit_action_and_download(
            &mut runtime,
            temp.path(),
            &action.action_id,
            &UreqRuntimeDownloadTransport::new(),
        )
        .unwrap();
        let request = handle.join().unwrap();

        assert!(request.starts_with("GET /artifact.bin HTTP/1.1"));
        assert!(request.contains("accept: application/octet-stream, */*"));
        assert!(request.contains("user-agent: UpgradeAll-getter"));
        assert_eq!(task.downloaded_file.as_ref().unwrap().size_bytes, 19);
        assert_eq!(
            fs::read(&task.downloaded_file.as_ref().unwrap().local_path).unwrap(),
            b"mock artifact bytes"
        );
    }

    fn download_plan(package_id: &str, file_name: &str) -> SealedActionPlan {
        download_plan_with_url(package_id, "https://example.invalid/app.bin", file_name)
    }

    fn download_plan_with_url(package_id: &str, url: &str, file_name: &str) -> SealedActionPlan {
        SealedActionPlan {
            package_id: PackageId::new(PackageKind::Generic, package_id.split('/').nth(1).unwrap())
                .unwrap(),
            lua_object: PackageVersionLuaObject {
                object_id: format!("lua:{package_id}:1.0"),
                dependency_digest: "sha256-test".to_owned(),
            },
            actions: vec![UpdateAction::Download {
                url: url.to_owned(),
                file_name: file_name.to_owned(),
            }],
            android_apk_install: None,
            magisk_module_install: None,
        }
    }

    fn serve_one_download_response(body: &'static [u8]) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            loop {
                let read = stream.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(body).unwrap();
            String::from_utf8_lossy(&request).into_owned()
        });
        (format!("http://{address}/artifact.bin"), handle)
    }

    // ---- Provider-scoped download header tests (loopback mock servers) ----

    struct MockReply {
        status: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockReply {
        fn new(status: &'static str, body: &[u8]) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.to_vec(),
            }
        }

        fn header(mut self, name: &str, value: &str) -> Self {
            self.headers.push((name.to_owned(), value.to_owned()));
            self
        }
    }

    struct MockServer {
        base: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockServer {
        /// Serves `handler(index, request)` for each connection until dropped.
        fn start<F>(handler: F) -> Self
        where
            F: Fn(usize, &str) -> MockReply + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let thread_requests = Arc::clone(&requests);
            let thread_stop = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                let mut index = 0;
                while !thread_stop.load(Ordering::Relaxed) {
                    let (mut stream, _) = match listener.accept() {
                        Ok(conn) => conn,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut buffer = [0_u8; 1024];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(read) => {
                                request.extend_from_slice(&buffer[..read]);
                                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let request = String::from_utf8_lossy(&request).into_owned();
                    let reply = handler(index, &request);
                    index += 1;
                    thread_requests.lock().unwrap().push(request);
                    let mut head = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        reply.status,
                        reply.body.len()
                    );
                    for (name, value) in &reply.headers {
                        head.push_str(&format!("{name}: {value}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&reply.body);
                }
            });
            Self {
                base,
                requests,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self, path: &str) -> String {
            format!("{}{path}", self.base)
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn header_value<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn assert_coolapk_v3_headers(request: &str, device: &str) {
        assert_eq!(
            header_value(request, "x-app-version"),
            Some("16.6.5"),
            "{request}"
        );
        assert_eq!(
            header_value(request, "x-app-device"),
            Some(device),
            "{request}"
        );
        assert!(header_value(request, "x-app-token").is_some_and(|token| token.starts_with("v3")));
        assert_eq!(
            header_value(request, "x-requested-with"),
            Some("XMLHttpRequest")
        );
        assert_ne!(
            header_value(request, "user-agent"),
            Some("UpgradeAll-getter")
        );
    }

    fn assert_default_download_headers(request: &str) {
        assert_eq!(
            header_value(request, "user-agent"),
            Some("UpgradeAll-getter"),
            "{request}"
        );
        for name in [
            "x-app-token",
            "x-app-device",
            "x-requested-with",
            "x-app-id",
            "x-app-version",
        ] {
            assert_eq!(
                header_value(request, name),
                None,
                "{name} leaked: {request}"
            );
        }
    }

    fn coolapk_test_transport(data_dir: &Path) -> UreqRuntimeDownloadTransport {
        let mut transport = UreqRuntimeDownloadTransport::with_data_dir(data_dir);
        transport.coolapk_test_hosts = vec!["127.0.0.1".to_owned()];
        transport
    }

    fn persisted_device(data_dir: &Path) -> String {
        crate::coolapk::coolapk_guest_device_identity(Some(data_dir)).unwrap()
    }

    #[derive(Default)]
    struct CollectSink {
        bytes: Vec<u8>,
    }

    impl RuntimeDownloadSink for CollectSink {
        fn set_total_bytes(&mut self, _: Option<u64>) -> Result<(), String> {
            Ok(())
        }
        fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
            self.bytes.extend_from_slice(chunk);
            Ok(())
        }
    }

    const APK_BYTES: &[u8] = b"PK\x03\x04mock apk payload";

    fn apk_reply() -> MockReply {
        MockReply::new("200 OK", APK_BYTES)
            .header("Content-Type", "application/vnd.android.package-archive")
    }

    #[test]
    fn coolapk_download_history_endpoint_receives_fresh_v3_headers() {
        let temp = tempfile::tempdir().unwrap();
        let device = persisted_device(temp.path());
        let server = MockServer::start(|_, _| apk_reply());
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();

        transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &server.url(
                        "/v6/apk/downloadHistory?pn=mark.via&aid=1&versionId=2&downloadFrom=coolapk",
                    ),
                },
                &mut sink,
            )
            .unwrap();

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_coolapk_v3_headers(&requests[0], &device);
        assert_eq!(sink.bytes, APK_BYTES);
        // The persisted identity is reused, and no token is written anywhere.
        assert_eq!(persisted_device(temp.path()), device);
    }

    #[test]
    fn coolapk_download_fallback_endpoint_receives_v3_headers() {
        let temp = tempfile::tempdir().unwrap();
        let device = persisted_device(temp.path());
        let server = MockServer::start(|_, _| apk_reply());
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();
        transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &server.url("/v6/apk/download?pn=mark.via&aid=1"),
                },
                &mut sink,
            )
            .unwrap();
        assert_coolapk_v3_headers(&server.requests()[0], &device);
    }

    #[test]
    fn same_origin_redirect_keeps_coolapk_headers_and_range() {
        let temp = tempfile::tempdir().unwrap();
        let device = persisted_device(temp.path());
        let server = MockServer::start(|index, _| {
            if index == 0 {
                MockReply::new("302 Found", b"").header("Location", "/v6/apk/download?pn=x&aid=1")
            } else {
                apk_reply()
            }
        });
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();
        transport
            .fetch_with_range(
                &server.url("/v6/apk/downloadHistory?pn=x&aid=1&versionId=2"),
                Some("bytes=0-63"),
                &mut sink,
            )
            .unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert_coolapk_v3_headers(request, &device);
            assert_eq!(header_value(request, "range"), Some("bytes=0-63"));
        }
        assert_eq!(sink.bytes, APK_BYTES);
    }

    #[test]
    fn cross_origin_redirect_strips_coolapk_headers_and_keeps_range() {
        let temp = tempfile::tempdir().unwrap();
        let device = persisted_device(temp.path());
        let cdn = MockServer::start(|_, _| {
            MockReply::new("206 Partial Content", b"PK\x03\x04")
                .header("Content-Type", "application/octet-stream")
        });
        let cdn_url = cdn.url("/apk/app.apk");
        let api = MockServer::start(move |_, _| {
            MockReply::new("302 Found", b"").header("Location", &cdn_url)
        });
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();
        transport
            .fetch_with_range(
                &api.url("/v6/apk/downloadHistory?pn=mark.via&aid=1&versionId=2"),
                Some("bytes=0-63"),
                &mut sink,
            )
            .unwrap();

        let api_requests = api.requests();
        assert_eq!(api_requests.len(), 1);
        assert_coolapk_v3_headers(&api_requests[0], &device);
        assert_eq!(header_value(&api_requests[0], "range"), Some("bytes=0-63"));
        let cdn_requests = cdn.requests();
        assert_eq!(cdn_requests.len(), 1);
        assert_default_download_headers(&cdn_requests[0]);
        assert_eq!(header_value(&cdn_requests[0], "range"), Some("bytes=0-63"));
        assert_eq!(
            header_value(&cdn_requests[0], "accept"),
            Some("application/octet-stream, */*")
        );
        assert_eq!(sink.bytes, b"PK\x03\x04");
    }

    #[test]
    fn redirect_back_to_coolapk_origin_keeps_headers_stripped() {
        let temp = tempfile::tempdir().unwrap();
        let cdn_target = Arc::new(Mutex::new(String::new()));
        let api_target = Arc::new(Mutex::new(String::new()));
        let cdn_location = Arc::clone(&cdn_target);
        let api_location = Arc::clone(&api_target);
        let api = MockServer::start(move |index, _| {
            if index == 0 {
                let location = cdn_location.lock().unwrap().clone();
                MockReply::new("302 Found", b"").header("Location", &location)
            } else {
                apk_reply()
            }
        });
        let cdn = MockServer::start(move |_, _| {
            let location = api_location.lock().unwrap().clone();
            MockReply::new("302 Found", b"").header("Location", &location)
        });
        *cdn_target.lock().unwrap() = cdn.url("/bounce");
        *api_target.lock().unwrap() = api.url("/v6/apk/download?pn=x&aid=1");
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();
        transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &api.url("/v6/apk/downloadHistory?pn=x&aid=1&versionId=2"),
                },
                &mut sink,
            )
            .unwrap();
        let api_requests = api.requests();
        assert_eq!(api_requests.len(), 2);
        assert!(header_value(&api_requests[0], "x-app-token").is_some());
        assert_default_download_headers(&api_requests[1]);
        assert_default_download_headers(&cdn.requests()[0]);
        assert_eq!(sink.bytes, APK_BYTES);
    }

    #[test]
    fn non_coolapk_hosts_and_paths_never_receive_coolapk_headers() {
        let temp = tempfile::tempdir().unwrap();
        let server = MockServer::start(|_, _| apk_reply());
        // Host not treated as CoolApk.
        let plain = UreqRuntimeDownloadTransport::with_data_dir(temp.path());
        let mut sink = CollectSink::default();
        plain
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &server.url("/v6/apk/downloadHistory?pn=x&aid=1&versionId=2"),
                },
                &mut sink,
            )
            .unwrap();
        // CoolApk host, but not a download endpoint path.
        let scoped = coolapk_test_transport(temp.path());
        scoped
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &server.url("/v6/apk/detail?id=mark.via"),
                },
                &mut sink,
            )
            .unwrap();
        // Direct CDN apkfile link.
        scoped
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &server.url("/16891/apk/app.apk"),
                },
                &mut sink,
            )
            .unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 3);
        for request in &requests {
            assert_default_download_headers(request);
        }
        assert!(!temp
            .path()
            .join("var/lib/getter/coolapk/device-id")
            .exists());
    }

    #[test]
    fn production_matcher_only_matches_coolapk_download_endpoints() {
        assert!(is_coolapk_download_endpoint(
            "https://api2.coolapk.com/v6/apk/downloadHistory?pn=mark.via&aid=1&versionId=2",
            &[]
        ));
        assert!(is_coolapk_download_endpoint(
            "https://api.coolapk.com/v6/apk/download?pn=mark.via&aid=1",
            &[]
        ));
        assert!(!is_coolapk_download_endpoint(
            "https://api2.coolapk.com/v6/apk/detail?id=mark.via",
            &[]
        ));
        assert!(!is_coolapk_download_endpoint(
            "http://imtt.dd.qq.com/16891/apk/abc.apk",
            &[]
        ));
        assert!(!is_coolapk_download_endpoint(
            "https://dl.coolapk.com/v6/apk/download?pn=x",
            &[]
        ));
        assert!(!is_coolapk_download_endpoint(
            "https://api2.coolapk.com.evil.example/v6/apk/download?pn=x",
            &[]
        ));
    }

    #[test]
    fn redirect_loop_fails_cleanly() {
        let temp = tempfile::tempdir().unwrap();
        let server = MockServer::start(|_, _| {
            MockReply::new("302 Found", b"")
                .header("Location", "/v6/apk/downloadHistory?pn=x&aid=1&versionId=2")
        });
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();
        let error = transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &server.url("/v6/apk/downloadHistory?pn=x&aid=1&versionId=2"),
                },
                &mut sink,
            )
            .unwrap_err();
        assert!(
            matches!(&error, RuntimeDownloadTransportError::Transport(message) if message.contains("exceeded 10 redirects")),
            "{error}"
        );
        assert_eq!(server.requests().len(), MAX_DOWNLOAD_REDIRECTS + 1);
        assert!(sink.bytes.is_empty());
    }

    #[test]
    fn non_http_redirect_target_fails_cleanly() {
        let temp = tempfile::tempdir().unwrap();
        for location in [
            "ftp://example.invalid/app.apk",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            let location_owned = location.to_owned();
            let server = MockServer::start(move |_, _| {
                MockReply::new("302 Found", b"").header("Location", &location_owned)
            });
            let transport = coolapk_test_transport(temp.path());
            let mut sink = CollectSink::default();
            let error = transport
                .fetch(
                    &RuntimeDownloadTransportRequest {
                        url: &server.url("/v6/apk/downloadHistory?pn=x&aid=1&versionId=2"),
                    },
                    &mut sink,
                )
                .unwrap_err();
            assert!(
                matches!(&error, RuntimeDownloadTransportError::Transport(message) if message.contains("not an HTTP(S) URL")),
                "{location}: {error}"
            );
            assert_eq!(server.requests().len(), 1);
        }
    }

    #[test]
    fn coolapk_v3_token_rejection_retries_once_with_v2_headers() {
        let temp = tempfile::tempdir().unwrap();
        let device = persisted_device(temp.path());
        let cdn = MockServer::start(|_, _| apk_reply());
        let cdn_url = cdn.url("/apk/history.apk");
        let api = MockServer::start(move |index, _| {
            if index == 0 {
                MockReply::new("200 OK", br#"{"status":1031,"message":"unverified"}"#)
                    .header("Content-Type", "application/json; charset=utf-8")
            } else {
                MockReply::new("302 Found", b"").header("Location", &cdn_url)
            }
        });
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();
        transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &api.url("/v6/apk/downloadHistory?pn=x&aid=1&versionId=2"),
                },
                &mut sink,
            )
            .unwrap();
        let api_requests = api.requests();
        assert_eq!(api_requests.len(), 2);
        assert_coolapk_v3_headers(&api_requests[0], &device);
        assert_eq!(
            header_value(&api_requests[1], "x-app-version"),
            Some("12.4.2")
        );
        let legacy_device: String = device.chars().rev().collect();
        assert_eq!(
            header_value(&api_requests[1], "x-app-device"),
            Some(legacy_device.as_str())
        );
        assert!(header_value(&api_requests[1], "x-app-token").is_some_and(|t| t.starts_with("v2")));
        assert_default_download_headers(&cdn.requests()[0]);
        assert_eq!(sink.bytes, APK_BYTES);
    }

    #[test]
    fn coolapk_rejection_after_v2_fallback_fails_without_writing_json() {
        let temp = tempfile::tempdir().unwrap();
        let api = MockServer::start(|index, _| {
            if index == 0 {
                MockReply::new("403 Forbidden", b"")
            } else {
                MockReply::new("200 OK", br#"{"status":1030,"message":"bad"}"#)
                    .header("Content-Type", "application/json")
            }
        });
        let transport = coolapk_test_transport(temp.path());
        let mut sink = CollectSink::default();
        let error = transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &api.url("/v6/apk/download?pn=x&aid=1"),
                },
                &mut sink,
            )
            .unwrap_err();
        assert!(error.to_string().contains("1030"), "{error}");
        assert_eq!(api.requests().len(), 2);
        assert!(sink.bytes.is_empty());
    }

    #[test]
    fn redirect_resolution_handles_relative_locations() {
        let current = "https://api2.coolapk.com/v6/apk/downloadHistory?pn=x";
        assert_eq!(
            resolve_redirect_target(current, "/v6/other").as_deref(),
            Some("https://api2.coolapk.com/v6/other")
        );
        assert_eq!(
            resolve_redirect_target(current, "next").as_deref(),
            Some("https://api2.coolapk.com/v6/apk/next")
        );
        assert_eq!(
            resolve_redirect_target(current, "//dl.coolapk.com/a.apk").as_deref(),
            Some("https://dl.coolapk.com/a.apk")
        );
        assert_eq!(
            resolve_redirect_target(current, "http://imtt.dd.qq.com/a.apk").as_deref(),
            Some("http://imtt.dd.qq.com/a.apk")
        );
        assert_eq!(resolve_redirect_target(current, "ftp://x/a"), None);
        assert_eq!(resolve_redirect_target(current, ""), None);
        assert_ne!(
            HttpOrigin::parse("http://127.0.0.1:1/a"),
            HttpOrigin::parse("http://127.0.0.1:2/a")
        );
        assert_eq!(
            HttpOrigin::parse("https://API2.coolapk.com/a"),
            HttpOrigin::parse("https://api2.coolapk.com:443/b")
        );
    }
}
