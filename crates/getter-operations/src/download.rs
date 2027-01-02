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
    DownloadTransportSecurity, DownloadedFile, GetterRuntime, RuntimeError, TaskPhaseCategory,
    TaskSnapshot,
};
use getter_core::{PackageId, RepositoryId};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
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
    /// HTTP 416: the requested `Range` cannot be satisfied. `content_range`
    /// carries the response `Content-Range` (for example `bytes */1234`).
    #[error("download range not satisfiable (HTTP 416)")]
    RangeNotSatisfiable { content_range: Option<String> },
    /// The download was canceled or paused by the user while in progress.
    #[error("download canceled")]
    Canceled,
}

/// Response metadata reported to the sink before any body bytes are written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeDownloadResponseInfo {
    pub status: u16,
    /// `Content-Length` of this response body (remaining bytes for `206`).
    pub content_length: Option<u64>,
    pub content_range: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// Response `Content-Type` header, when present.
    pub content_type: Option<String>,
    /// Response `Content-Encoding` header, when present.
    pub content_encoding: Option<String>,
    /// RFC 9530 `Repr-Digest` header, when present.
    pub repr_digest: Option<String>,
    /// Legacy RFC 3230 `Digest` header, when present.
    pub digest: Option<String>,
    /// Base64-encoded `Content-MD5` header, when present.
    pub content_md5: Option<String>,
    /// Transport security observed across the fetched URL and every redirect hop.
    pub transport_security: DownloadTransportSecurity,
}

/// Resume request for a partially downloaded `.part` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDownloadResumeRequest<'a> {
    /// Number of bytes already present in the `.part` file.
    pub offset: u64,
    /// Validator (`ETag` or `Last-Modified`) sent as `If-Range`, when known.
    pub if_range: Option<&'a str>,
}

pub trait RuntimeDownloadSink {
    fn set_total_bytes(&mut self, total_bytes: Option<u64>) -> Result<(), String>;
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String>;

    /// Called once the final (non-redirect) response headers are known and
    /// before any body byte is written. Resume-aware sinks decide here whether
    /// to append to or truncate the `.part` file.
    fn begin_response(&mut self, _info: &RuntimeDownloadResponseInfo) -> Result<(), String> {
        Ok(())
    }

    /// Returns `true` when the download should stop because the user canceled
    /// or paused it. Checked between body chunks.
    fn is_canceled(&mut self) -> bool {
        false
    }
}

pub trait RuntimeDownloadTransport {
    fn fetch(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError>;

    /// Whether this transport honors [`RuntimeDownloadResumeRequest`] and
    /// reports response metadata through [`RuntimeDownloadSink::begin_response`].
    /// Transports that return `false` always deliver the full body from byte 0.
    fn supports_resume(&self) -> bool {
        false
    }

    /// Fetches `request`, optionally resuming from a byte offset. Returns the
    /// final response metadata.
    fn fetch_resumable(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        _resume: Option<&RuntimeDownloadResumeRequest<'_>>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
        self.fetch(request, sink)?;
        Ok(RuntimeDownloadResponseInfo {
            status: 200,
            ..RuntimeDownloadResponseInfo::default()
        })
    }

    /// `Retry-After` delay advertised by the most recent `429`/`503` response,
    /// when the server sent one.
    fn last_retry_after(&self) -> Option<Duration> {
        None
    }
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
        crate::tls_policy::set_config_data_dir(data_dir);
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
        // Prefix-style entries (`github`) come first, then origin-replacement
        // entries (`github-origin`); both keep their file order.
        for (group, origin_style) in [("github", false), (GITHUB_ORIGIN_MIRROR_GROUP, true)] {
            if let Some(group_mirrors) = cfg.mirror_group(group) {
                for mirror in group_mirrors {
                    // Non-HTTP(S) mirror entries (ftp/ftps are valid in the
                    // mirrors file) are never contacted for GitHub downloads.
                    if let Some(candidate) =
                        rewrite_github_mirror_url(mirror, trimmed, origin_style)
                    {
                        push_unique(candidate);
                    }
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

/// `etc/portage/mirrors` group whose entries replace the GitHub origin
/// (`https://github.com/o/r/...` becomes `https://mirror.example/o/r/...`).
/// Entries in the `github` group are prefix-style accelerators.
pub const GITHUB_ORIGIN_MIRROR_GROUP: &str = "github-origin";

/// Rewrites a GitHub download URL through one `github` mirror-group entry.
///
/// - Prefix style (default): `<mirror>/<original url>`, for example
///   `https://ghproxy.example/https://github.com/o/r/releases/download/v1/a.apk`.
/// - Origin-replacement style (`github-origin` group): the mirror's
///   scheme, host and path prefix replace the original scheme and host, for
///   example `https://mirror.example/` turns
///   `https://github.com/o/r/...` into `https://mirror.example/o/r/...`.
///
/// Returns `None` when the mirror is not an `http`/`https` URL with a host.
pub fn rewrite_github_mirror_url(
    mirror: &str,
    original_url: &str,
    origin_style: bool,
) -> Option<String> {
    let base = mirror.trim().trim_end_matches('/');
    HttpOrigin::parse(base)?;
    if base.contains('?') {
        return None;
    }
    if !origin_style {
        return Some(format!("{base}/{original_url}"));
    }
    let original = original_url.trim();
    let scheme_end = original.find("://")? + 3;
    let path_start = original[scheme_end..]
        .find(['/', '?', '#'])
        .map(|idx| scheme_end + idx);
    let rest = match path_start {
        Some(idx) if original.as_bytes()[idx] == b'/' => &original[idx..],
        Some(idx) => return Some(format!("{base}/{}", &original[idx..])),
        None => "/",
    };
    Some(format!("{base}{rest}"))
}

/// Host of an HTTP(S) URL, lowercased, without port.
pub fn http_url_host(url: &str) -> Option<String> {
    HttpOrigin::parse(url.trim()).map(|origin| origin.host)
}

/// Returns `true` when `github.pat` may be attached to a request for `url`:
/// only `https://github.com` and `https://api.github.com` (default ports).
/// Third-party mirror hosts, plain `http`, and other GitHub CDN hosts never
/// receive the token.
pub fn github_pat_allowed_for_url(url: &str) -> bool {
    let Some(origin) = HttpOrigin::parse(url.trim()) else {
        return false;
    };
    origin.scheme == "https"
        && origin.port == 443
        && matches!(origin.host.as_str(), "github.com" | "api.github.com")
}

fn read_direct_policy_failed(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("etc/direct-downloads.json"))
        .ok()
        .and_then(|content| {
            serde_json::from_str::<std::collections::BTreeSet<String>>(&content).ok()
        })
        .is_none()
}

fn gitlab_pat_allowed_for_url(url: &str) -> bool {
    HttpOrigin::parse(url.trim()).is_some_and(|origin| {
        origin.scheme == "https" && origin.port == 443 && origin.host == "gitlab.com"
    })
}

/// Drops GitHub mirror candidates whose host lacks a
/// `network:host:<mirror_host>` grant in `{data_dir}/etc/permissions`.
///
/// The original (Lua-produced) URL is always kept. Returns the kept
/// candidates and a diagnostic line for every skipped mirror.
pub fn filter_github_mirror_candidates_by_permission(
    data_dir: &Path,
    original_url: &str,
    candidates: Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let original = original_url.trim();
    if !is_github_download_url(original) {
        return (candidates, Vec::new());
    }
    let mut kept = Vec::new();
    let mut skipped = Vec::new();
    for candidate in candidates {
        if candidate == original || candidate == original_url {
            kept.push(candidate);
            continue;
        }
        let Some(host) = http_url_host(&candidate) else {
            skipped.push(format!(
                "[mirror_skipped] {candidate}: mirror URL is not an HTTP(S) URL"
            ));
            continue;
        };
        let permission = format!("network:host:{host}");
        match crate::permissions::require_ids(data_dir, std::slice::from_ref(&permission)) {
            Ok(()) => kept.push(candidate),
            Err(_) => skipped.push(format!(
                "[mirror_permission_denied] {candidate}: {permission} is not granted; using next candidate"
            )),
        }
    }
    (kept, skipped)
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

    /// Stored `github.pat` for this transport's data dir, if any.
    fn github_pat_header(&self) -> Option<String> {
        crate::provider_secrets::lookup_secret(
            self.data_dir.as_deref(),
            crate::provider_secrets::GITHUB_PAT_SECRET_REF,
        )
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
        self.fetch_download(url, range, None, sink).map(|_| ())
    }

    fn fetch_git_archive(
        &self,
        url: &str,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
        let parsed = crate::git::parse_git_archive_url(url)
            .map_err(|err| RuntimeDownloadTransportError::Transport(err.to_string()))?
            .ok_or_else(|| {
                RuntimeDownloadTransportError::Transport("invalid git archive URL".to_owned())
            })?;
        if sink.is_canceled() {
            return Err(RuntimeDownloadTransportError::Canceled);
        }

        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|err| {
            RuntimeDownloadTransportError::Transport(format!(
                "failed to create temp archive path: {err}"
            ))
        })?;
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let temp_zip_path = std::env::temp_dir().join(format!("getter-git-zip-{hex}.zip"));
        struct TempFileCleanup(PathBuf);
        impl Drop for TempFileCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _cleanup = TempFileCleanup(temp_zip_path.clone());

        let zip_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .open(&temp_zip_path)
            .map_err(|err| {
                RuntimeDownloadTransportError::Transport(format!(
                    "failed to create temp zip file: {err}"
                ))
            })?;

        let cancel_flag = std::sync::atomic::AtomicBool::new(false);
        let auth = crate::git::resolve_git_auth_options_for_source(
            self.data_dir.as_deref(),
            &parsed.remote_url,
            parsed.source_id.as_deref(),
            parsed.ssh_key_ref.as_deref(),
            parsed.isolated_ssh_keys,
        )
        .map_err(|err| RuntimeDownloadTransportError::Transport(err.to_string()))?;
        crate::git::archive_remote_tag_to_zip_with_auth(
            &parsed.remote_url,
            &parsed.tag,
            parsed.root_prefix.as_deref(),
            zip_file,
            Some(&cancel_flag),
            &auth,
        )
        .map_err(|err| match err {
            crate::git::GitError::Canceled => RuntimeDownloadTransportError::Canceled,
            other => RuntimeDownloadTransportError::Transport(other.to_string()),
        })?;

        if sink.is_canceled() {
            return Err(RuntimeDownloadTransportError::Canceled);
        }

        let mut reader = File::open(&temp_zip_path).map_err(|err| {
            RuntimeDownloadTransportError::Transport(format!(
                "failed to read generated git archive: {err}"
            ))
        })?;
        let total_len = reader
            .metadata()
            .map_err(|err| {
                RuntimeDownloadTransportError::Transport(format!(
                    "failed to stat generated git archive: {err}"
                ))
            })?
            .len();

        let transport_security = if parsed.remote_url.len() >= 8
            && parsed.remote_url[..8].eq_ignore_ascii_case("https://")
        {
            DownloadTransportSecurity::Https
        } else {
            DownloadTransportSecurity::NonHttps
        };
        let info = RuntimeDownloadResponseInfo {
            status: 200,
            content_length: Some(total_len),
            content_type: Some("application/zip".to_owned()),
            transport_security,
            ..RuntimeDownloadResponseInfo::default()
        };
        sink.begin_response(&info)
            .map_err(RuntimeDownloadTransportError::Sink)?;
        sink.set_total_bytes(Some(total_len))
            .map_err(RuntimeDownloadTransportError::Sink)?;

        let mut buf = [0u8; 64 * 1024];
        loop {
            if sink.is_canceled() {
                return Err(RuntimeDownloadTransportError::Canceled);
            }
            let read = reader.read(&mut buf).map_err(|err| {
                RuntimeDownloadTransportError::Transport(format!(
                    "failed to stream git archive: {err}"
                ))
            })?;
            if read == 0 {
                break;
            }
            sink.write_chunk(&buf[..read])
                .map_err(RuntimeDownloadTransportError::Sink)?;
        }
        Ok(info)
    }

    fn fetch_perforce_download(
        &self,
        url: &str,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
        let parsed = crate::perforce::parse_perforce_download_url(url)
            .map_err(|err| RuntimeDownloadTransportError::Transport(err.to_string()))?
            .ok_or_else(|| {
                RuntimeDownloadTransportError::Transport("invalid Perforce download URL".to_owned())
            })?;
        if sink.is_canceled() {
            return Err(RuntimeDownloadTransportError::Canceled);
        }
        let conn = crate::perforce::PerforceConnectionConfig {
            source_id: Some(parsed.source_id.clone()),
            transport: parsed.transport,
            ..Default::default()
        };
        let backend = crate::perforce::build_backend(self.data_dir.as_deref(), &conn)
            .map_err(|err| RuntimeDownloadTransportError::Transport(err.to_string()))?;
        let temp_dir = tempfile::Builder::new()
            .prefix("getter-p4-dl-")
            .tempdir()
            .map_err(|err| {
                RuntimeDownloadTransportError::Transport(format!(
                    "failed to create temp dir for Perforce download: {err}"
                ))
            })?;
        let dest_path = temp_dir.path().join(
            parsed
                .file_name
                .as_deref()
                .map(safe_download_file_name)
                .unwrap_or_else(|| "artifact".to_owned()),
        );
        let meta = backend
            .download_to_file(
                &parsed.depot_path,
                &parsed.revision_pin,
                parsed.archive_zip,
                &dest_path,
            )
            .map_err(|err| RuntimeDownloadTransportError::Transport(err.to_string()))?;
        if sink.is_canceled() {
            return Err(RuntimeDownloadTransportError::Canceled);
        }
        let mut reader = File::open(&dest_path).map_err(|err| {
            RuntimeDownloadTransportError::Transport(format!(
                "failed to open Perforce download file: {err}"
            ))
        })?;
        let info = RuntimeDownloadResponseInfo {
            status: 200,
            content_length: Some(meta.bytes),
            content_type: Some(meta.content_type),
            transport_security: if meta.is_https_or_tls {
                DownloadTransportSecurity::Https
            } else {
                DownloadTransportSecurity::NonHttps
            },
            ..RuntimeDownloadResponseInfo::default()
        };
        sink.begin_response(&info)
            .map_err(RuntimeDownloadTransportError::Sink)?;
        sink.set_total_bytes(Some(meta.bytes))
            .map_err(RuntimeDownloadTransportError::Sink)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            if sink.is_canceled() {
                return Err(RuntimeDownloadTransportError::Canceled);
            }
            let read = reader.read(&mut buf).map_err(|err| {
                RuntimeDownloadTransportError::Transport(format!(
                    "failed to stream Perforce download: {err}"
                ))
            })?;
            if read == 0 {
                break;
            }
            sink.write_chunk(&buf[..read])
                .map_err(RuntimeDownloadTransportError::Sink)?;
        }
        Ok(info)
    }

    fn fetch_download(
        &self,
        url: &str,
        range: Option<&str>,
        if_range: Option<&str>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
        use crate::coolapk::CoolapkTokenScheme;

        if url.starts_with(crate::git::GIT_ARCHIVE_URL_PREFIX) {
            return self.fetch_git_archive(url, sink);
        }
        if url.starts_with(crate::perforce::PERFORCE_FILE_URL_PREFIX) {
            return self.fetch_perforce_download(url, sink);
        }
        if url.starts_with(crate::telegram::TELEGRAM_FILE_URL_PREFIX) {
            let resume_offset = range
                .and_then(|r| r.strip_prefix("bytes="))
                .and_then(|r| r.split('-').next())
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);
            let data_dir = self.data_dir.as_deref().ok_or_else(|| {
                RuntimeDownloadTransportError::Transport(
                    "Telegram MTProto download requires a configured data_dir".to_owned(),
                )
            })?;
            return crate::telegram::download_telegram_file_resumable(
                data_dir,
                url,
                resume_offset,
                sink,
            );
        }

        if HttpOrigin::parse(url).is_none() {
            return Err(RuntimeDownloadTransportError::Transport(
                "download URL is not an HTTP(S) URL".to_owned(),
            ));
        }
        let mut current = url.to_owned();
        let mut all_hops_https = is_https_url(&current);
        // Origin the provider-scoped headers were issued for. Once a redirect
        // leaves it, scoped headers stay stripped for the rest of the chain.
        let mut scoped_origin: Option<HttpOrigin> = None;
        let mut scoped_allowed = true;
        let mut scheme = CoolapkTokenScheme::V3;
        let mut fell_back_to_v2 = false;
        let mut redirects = 0usize;
        set_last_retry_after(None);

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
            // Keep stored bytes identical to the representation addressed by
            // `Range`, so resumed offsets stay valid.
            builder = builder.header("Accept-Encoding", "identity");
            if let Some(range) = range {
                builder = builder.header("Range", range);
                if let Some(if_range) = if_range {
                    builder = builder.header("If-Range", if_range);
                }
            }
            if let Some(scoped) = scoped.as_ref() {
                for (name, value) in &scoped.headers {
                    builder = builder.header(*name, value);
                }
            }
            // `github.pat` is attached per hop and only to https://github.com
            // or https://api.github.com, so mirror hosts never see it.
            let github_auth = if scoped.is_none() && github_pat_allowed_for_url(&current) {
                self.github_pat_header()
            } else {
                None
            };
            if let Some(token) = github_auth.as_deref() {
                builder = builder.header("Authorization", format!("Bearer {token}"));
            }
            if scoped.is_none()
                && gitlab_pat_allowed_for_url(&current)
                && self.data_dir.as_deref().is_some_and(|dir| {
                    crate::download_direct_only(dir, url) && !read_direct_policy_failed(dir)
                })
            {
                if let Some(token) = crate::provider_secrets::lookup_secret(
                    self.data_dir.as_deref(),
                    crate::provider_secrets::GITLAB_PRIVATE_TOKEN_SECRET_REF,
                ) {
                    builder = builder.header("PRIVATE-TOKEN", token);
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
                all_hops_https &= is_https_url(&next);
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
                        // Unchanged token: this JSON body is the payload.
                        let info = RuntimeDownloadResponseInfo {
                            status,
                            content_length: Some(body.len() as u64),
                            transport_security: if all_hops_https {
                                DownloadTransportSecurity::Https
                            } else {
                                DownloadTransportSecurity::NonHttps
                            },
                            ..RuntimeDownloadResponseInfo::default()
                        };
                        sink.begin_response(&info)
                            .map_err(RuntimeDownloadTransportError::Sink)?;
                        write_bytes_to_sink(body.as_bytes(), sink)?;
                        return Ok(info);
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

            if status == 416 {
                return Err(RuntimeDownloadTransportError::RangeNotSatisfiable {
                    content_range: header_string(&response, "content-range"),
                });
            }
            if !(200..300).contains(&status) {
                if matches!(status, 429 | 503) {
                    set_last_retry_after(
                        header_string(&response, "retry-after")
                            .as_deref()
                            .and_then(parse_retry_after),
                    );
                }
                return Err(RuntimeDownloadTransportError::HttpStatus {
                    status,
                    message: download_http_status_message(status).to_owned(),
                });
            }
            let info = RuntimeDownloadResponseInfo {
                status,
                content_length: response.body().content_length(),
                content_range: header_string(&response, "content-range"),
                etag: header_string(&response, "etag"),
                last_modified: header_string(&response, "last-modified"),
                content_type: header_string(&response, "content-type"),
                content_encoding: header_string(&response, "content-encoding"),
                repr_digest: header_string(&response, "repr-digest"),
                digest: header_string(&response, "digest"),
                content_md5: header_string(&response, "content-md5"),
                transport_security: if all_hops_https {
                    DownloadTransportSecurity::Https
                } else {
                    DownloadTransportSecurity::NonHttps
                },
            };
            sink.begin_response(&info)
                .map_err(RuntimeDownloadTransportError::Sink)?;
            if scoped.is_some() && response_looks_like_json(&response) {
                // A CoolApk endpoint answering JSON instead of an APK is an
                // error body (for example a token rejection after fallback).
                let body = read_bounded_body(&mut response)?;
                if let Some(code) = coolapk_json_error_status(&body) {
                    return Err(RuntimeDownloadTransportError::Transport(format!(
                        "CoolApk download endpoint returned JSON status {code}"
                    )));
                }
                write_bytes_to_sink(body.as_bytes(), sink)?;
                return Ok(info);
            }

            let total = match parse_content_range(info.content_range.as_deref()) {
                Some(ContentRange::Bytes { total, .. }) if status == 206 => total,
                _ => info.content_length,
            };
            sink.set_total_bytes(total)
                .map_err(RuntimeDownloadTransportError::Sink)?;
            let mut reader = response.body_mut().as_reader();
            copy_reader_to_sink(&mut reader, sink)?;
            return Ok(info);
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
        if sink.is_canceled() {
            return Err(RuntimeDownloadTransportError::Canceled);
        }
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

    fn supports_resume(&self) -> bool {
        true
    }

    fn fetch_resumable(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        resume: Option<&RuntimeDownloadResumeRequest<'_>>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
        let range = resume
            .filter(|resume| resume.offset > 0)
            .map(|resume| format!("bytes={}-", resume.offset));
        let if_range = resume
            .filter(|resume| resume.offset > 0)
            .and_then(|resume| resume.if_range);
        self.fetch_download(request.url, range.as_deref(), if_range, sink)
    }

    fn last_retry_after(&self) -> Option<Duration> {
        LAST_RETRY_AFTER.with(|cell| cell.get())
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
    #[error("download integrity verification failed: {0}")]
    Integrity(String),
    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),
}

impl RuntimeDownloadExecutionError {
    pub fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::MissingDownloadAction => "download.action_missing",
            Self::Config(_) => "download.config_error",
            Self::PrepareFile(_) | Self::FinishFile(_) => "download.file_error",
            Self::Integrity(_) => "download.integrity_failed",
            Self::Transport(RuntimeDownloadTransportError::HttpStatus { .. })
            | Self::Transport(RuntimeDownloadTransportError::RangeNotSatisfiable { .. }) => {
                "download.http_status"
            }
            Self::Transport(RuntimeDownloadTransportError::Canceled) => "download.canceled",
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

/// Records a download failure unless the user already canceled or paused the
/// task, in which case the interrupted status and the `.part` file are kept.
fn finish_failed_download(
    runtime: &mut GetterRuntime,
    task_id: &str,
    error: RuntimeDownloadExecutionError,
) -> Result<TaskSnapshot, RuntimeDownloadOperationError> {
    if matches!(
        error,
        RuntimeDownloadExecutionError::Transport(RuntimeDownloadTransportError::Canceled)
    ) || task_interrupted(runtime, task_id)
    {
        return Ok(runtime.task(task_id)?);
    }
    Ok(runtime.fail_download(task_id, error.diagnostic_code(), error.to_string())?)
}

const TASK_SEQ_REL_PATH: &str = "var/lib/getter/runtime-task-seq";

fn task_seq_from_dir_name(name: &str) -> Option<u64> {
    name.strip_prefix("task-")
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
}

fn task_dirs(root: &Path) -> Vec<(u64, PathBuf)> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| {
            let seq = task_seq_from_dir_name(&entry.file_name().to_string_lossy())?;
            Some((seq, entry.path()))
        })
        .collect()
}

fn task_download_roots(data_dir: &Path) -> Vec<PathBuf> {
    let mut roots = vec![data_dir.join("downloads")];
    if let Ok(distdir) = resolve_distdir(data_dir) {
        if !roots.contains(&distdir) {
            roots.push(distdir);
        }
    }
    roots
}

/// Once per runtime (process), align task ids with what earlier processes
/// left on disk and drop their orphaned download directories.
///
/// Runtime tasks live only in memory, so after a restart no earlier task can
/// be listed, confirmed or installed any more. Their `task-N` directories are
/// unreachable leftovers, and reusing `task-1` would mix a new download into
/// an old directory. The last issued sequence number is kept in
/// `var/lib/getter/runtime-task-seq`, so ids keep increasing even after the
/// leftovers are removed.
fn prepare_task_storage(runtime: &mut GetterRuntime, data_dir: &Path) {
    if runtime.task_storage_prepared() {
        return;
    }
    let seq_path = data_dir.join(TASK_SEQ_REL_PATH);
    let mut highest = fs::read_to_string(&seq_path)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let roots = task_download_roots(data_dir);
    for root in &roots {
        for (seq, _) in task_dirs(root) {
            highest = highest.max(seq);
        }
    }
    runtime.advance_task_ids_past(highest);
    let persisted = write_task_seq(&seq_path, runtime.last_task_seq()).is_ok();
    if persisted {
        let live: Vec<String> = runtime
            .tasks()
            .into_iter()
            .map(|task| task.task_id)
            .collect();
        for root in &roots {
            for (_, dir) in task_dirs(root) {
                let name = dir.file_name().map(|n| n.to_string_lossy().into_owned());
                if name.is_some_and(|name| live.contains(&name)) {
                    continue;
                }
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }
    runtime.mark_task_storage_prepared();
}

fn write_task_seq(seq_path: &Path, seq: u64) -> std::io::Result<()> {
    if let Some(parent) = seq_path.parent() {
        getter_core::private_dirs::create_dir_all(parent)?;
    }
    fs::write(seq_path, seq.to_string())
}

fn record_task_seq(runtime: &GetterRuntime, data_dir: &Path) {
    let _ = write_task_seq(&data_dir.join(TASK_SEQ_REL_PATH), runtime.last_task_seq());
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
    prepare_task_storage(runtime, data_dir);
    let submitted = runtime.submit_action(action_id)?;
    record_task_seq(runtime, data_dir);
    let task_id = submitted.task_id.clone();
    match execute_download_task(runtime, data_dir, &task_id, transport) {
        Ok(task) => Ok(task),
        Err(error) => finish_failed_download(runtime, &task_id, error),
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
        Err(error) => finish_failed_download(runtime, task_id, error),
    }
}

/// Validator sidecar stored next to a `.part` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PartialMeta {
    url: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    transport_security: DownloadTransportSecurity,
}

impl PartialMeta {
    fn load(path: &Path) -> Option<Self> {
        let text = fs::read_to_string(path).ok()?;
        let mut meta = Self::default();
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("url=") {
                meta.url = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("etag=") {
                meta.etag = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("last-modified=") {
                meta.last_modified = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("transport-security=") {
                meta.transport_security = match value {
                    "https" => DownloadTransportSecurity::Https,
                    "non_https" => DownloadTransportSecurity::NonHttps,
                    _ => DownloadTransportSecurity::Unknown,
                };
            }
        }
        Some(meta)
    }

    fn store(&self, path: &Path) {
        let clean = |value: &str| value.replace(['\r', '\n'], "");
        let mut text = String::new();
        if let Some(url) = &self.url {
            text.push_str(&format!("url={}\n", clean(url)));
        }
        if let Some(etag) = &self.etag {
            text.push_str(&format!("etag={}\n", clean(etag)));
        }
        if let Some(last_modified) = &self.last_modified {
            text.push_str(&format!("last-modified={}\n", clean(last_modified)));
        }
        let sec = match self.transport_security {
            DownloadTransportSecurity::Https => "https",
            DownloadTransportSecurity::NonHttps => "non_https",
            DownloadTransportSecurity::Unknown => "unknown",
        };
        text.push_str(&format!("transport-security={sec}\n"));
        let _ = fs::write(path, text);
    }

    /// `If-Range` validator: a strong `ETag`, otherwise `Last-Modified`.
    fn if_range(&self) -> Option<&str> {
        self.etag
            .as_deref()
            .filter(|etag| !etag.starts_with("W/"))
            .or(self.last_modified.as_deref())
    }
}

fn partial_len(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .filter(|meta| meta.is_file())
        .map(|meta| meta.len())
        .unwrap_or(0)
}

/// Resume-aware sink writing into the `.part` file.
struct ResumeFileSink<'a> {
    runtime: &'a mut GetterRuntime,
    task_id: String,
    file: File,
    /// Offset requested with `Range` (0 when no resume was requested).
    requested_offset: u64,
    size_bytes: u64,
    total_bytes: Option<u64>,
    published_bits: u64,
    response_started: bool,
    resumed_from_partial: bool,
    validator: PartialMeta,
}

impl<'a> ResumeFileSink<'a> {
    /// Opens the `.part` file. With `keep_offset > 0` the existing bytes are
    /// kept; otherwise the file is truncated.
    fn open(
        runtime: &'a mut GetterRuntime,
        task_id: &str,
        path: &Path,
        keep_offset: u64,
        published_bits: u64,
    ) -> std::io::Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(keep_offset == 0)
            .open(path)?;
        let size_bytes = if keep_offset == 0 {
            0
        } else {
            let len = file.metadata()?.len();
            if len != keep_offset {
                file.set_len(0)?;
                0
            } else {
                file.seek(SeekFrom::End(0))?;
                len
            }
        };
        Ok(Self {
            runtime,
            task_id: task_id.to_owned(),
            file,
            requested_offset: size_bytes,
            size_bytes,
            total_bytes: None,
            published_bits,
            response_started: false,
            resumed_from_partial: false,
            validator: PartialMeta::default(),
        })
    }

    fn truncate(&mut self) -> Result<(), String> {
        self.file.set_len(0).map_err(|source| source.to_string())?;
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|source| source.to_string())?;
        self.size_bytes = 0;
        Ok(())
    }

    fn finish(mut self) -> std::io::Result<()> {
        self.file.flush()?;
        self.file.sync_all()
    }

    fn publish_progress(&mut self) -> Result<(), String> {
        // Progress never moves backwards within one download execution, even
        // when a resume attempt falls back to a clean restart from byte 0.
        self.published_bits = self.published_bits.max(self.size_bytes.saturating_mul(8));
        self.runtime
            .set_download_progress(
                &self.task_id,
                self.published_bits,
                self.total_bytes.map(|bytes| bytes.saturating_mul(8)),
            )
            .map(|_| ())
            .map_err(|source| source.to_string())
    }
}

impl RuntimeDownloadSink for ResumeFileSink<'_> {
    fn begin_response(&mut self, info: &RuntimeDownloadResponseInfo) -> Result<(), String> {
        self.response_started = true;
        self.resumed_from_partial = false;
        self.validator.etag = info.etag.clone();
        self.validator.last_modified = info.last_modified.clone();
        self.validator.transport_security = info.transport_security;
        if self.requested_offset == 0 {
            if info.status == 206 {
                // A partial response to a request without `Range` is only
                // usable when it starts at byte 0.
                match parse_content_range(info.content_range.as_deref()) {
                    Some(ContentRange::Bytes { start: 0, .. }) => {}
                    _ => return Err(RESUME_MISMATCH.to_owned()),
                }
            }
            return self.truncate();
        }
        if info.status == 206 {
            let valid = matches!(
                parse_content_range(info.content_range.as_deref()),
                Some(ContentRange::Bytes { start, end, total })
                    if start == self.requested_offset
                        && info
                            .content_length
                            .is_none_or(|length| length == end - start + 1)
                        && total.is_none_or(|total| total > self.requested_offset)
            );
            if !valid {
                return Err(RESUME_MISMATCH.to_owned());
            }
            self.resumed_from_partial = true;
            self.file
                .seek(SeekFrom::End(0))
                .map_err(|source| source.to_string())?;
            return Ok(());
        }
        // `200 OK` (no Range support, or the validator changed): start clean.
        self.truncate()
    }

    fn set_total_bytes(&mut self, total_bytes: Option<u64>) -> Result<(), String> {
        self.total_bytes = total_bytes;
        self.publish_progress()
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.file
            .write_all(chunk)
            .map_err(|source| source.to_string())?;
        self.size_bytes = self
            .size_bytes
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| "download size overflowed u64".to_owned())?;
        self.publish_progress()
    }

    fn is_canceled(&mut self) -> bool {
        task_interrupted(self.runtime, &self.task_id)
    }
}

struct CompletedCandidate {
    transport_security: DownloadTransportSecurity,
    response_info: RuntimeDownloadResponseInfo,
}

enum CandidateOutcome {
    Complete(CompletedCandidate),
    IntegrityFailed(String),
    Failed(RuntimeDownloadTransportError),
}

fn is_https_url(url: &str) -> bool {
    url.trim()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

fn combine_transport_security(
    prior: DownloadTransportSecurity,
    current: DownloadTransportSecurity,
) -> DownloadTransportSecurity {
    match (prior, current) {
        (DownloadTransportSecurity::Https, DownloadTransportSecurity::Https) => {
            DownloadTransportSecurity::Https
        }
        (DownloadTransportSecurity::NonHttps, _) | (_, DownloadTransportSecurity::NonHttps) => {
            DownloadTransportSecurity::NonHttps
        }
        _ => DownloadTransportSecurity::Unknown,
    }
}

struct DownloadContext<'a> {
    task_id: &'a str,
    partial_path: PathBuf,
    meta_path: PathBuf,
    policy: DownloadRetryPolicy,
    logdir: PathBuf,
}

fn log_download(ctx: &DownloadContext<'_>, line: &str) {
    append_runtime_log_line(&ctx.logdir, "downloads", ctx.task_id, line);
}

/// Discards the `.part` file and its validator sidecar.
fn discard_partial(ctx: &DownloadContext<'_>) {
    let _ = fs::remove_file(&ctx.partial_path);
    let _ = fs::remove_file(&ctx.meta_path);
}

/// Sleeps for `delay` in small slices so cancellation is noticed promptly.
fn backoff_sleep(runtime: &GetterRuntime, task_id: &str, delay: Duration) -> bool {
    let deadline = std::time::Instant::now() + delay;
    loop {
        if task_interrupted(runtime, task_id) {
            return false;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
}

/// Downloads one candidate URL with resume and automatic retry.
fn download_candidate<T>(
    runtime: &mut GetterRuntime,
    ctx: &DownloadContext<'_>,
    transport: &T,
    url: &str,
    published_bits: &mut u64,
) -> Result<CandidateOutcome, RuntimeDownloadExecutionError>
where
    T: RuntimeDownloadTransport + ?Sized,
{
    let resumable = ctx.policy.resume && transport.supports_resume();
    // A partial file fetched from a different URL (mirror) is never reused.
    if let Some(meta) = PartialMeta::load(&ctx.meta_path) {
        if meta.url.as_deref().is_some_and(|stored| stored != url) {
            discard_partial(ctx);
        }
    }
    if !resumable {
        discard_partial(ctx);
    }

    let mut retries = 0u32;
    let mut restarted_after_mismatch = false;
    let mut restarted_after_416 = false;
    let mut force_from_zero = false;

    loop {
        if task_interrupted(runtime, ctx.task_id) {
            return Ok(CandidateOutcome::Failed(
                RuntimeDownloadTransportError::Canceled,
            ));
        }
        let existing = if resumable && !force_from_zero {
            partial_len(&ctx.partial_path)
        } else {
            0
        };
        force_from_zero = false;
        let meta = PartialMeta::load(&ctx.meta_path).unwrap_or_default();
        let if_range = if existing > 0 {
            meta.if_range().map(str::to_owned)
        } else {
            None
        };
        let resume = (existing > 0).then_some(RuntimeDownloadResumeRequest {
            offset: existing,
            if_range: if_range.as_deref(),
        });

        let mut sink = ResumeFileSink::open(
            runtime,
            ctx.task_id,
            &ctx.partial_path,
            existing,
            *published_bits,
        )
        .map_err(RuntimeDownloadExecutionError::PrepareFile)?;
        if existing > 0 {
            let _ = sink.publish_progress();
        }
        let fetch_result = transport.fetch_resumable(
            &RuntimeDownloadTransportRequest { url },
            resume.as_ref(),
            &mut sink,
        );
        let response_started = sink.response_started;
        let resumed_from_partial = sink.resumed_from_partial;
        let validator = sink.validator.clone();
        *published_bits = sink.published_bits;
        let finish_result = sink.finish();

        let effective_security = if resumed_from_partial {
            combine_transport_security(meta.transport_security, validator.transport_security)
        } else {
            validator.transport_security
        };

        // Remember validators for the next resume attempt.
        if response_started && resumable {
            PartialMeta {
                url: Some(url.to_owned()),
                etag: validator.etag,
                last_modified: validator.last_modified,
                transport_security: effective_security,
            }
            .store(&ctx.meta_path);
        }

        let error = match fetch_result {
            Ok(info) => {
                finish_result.map_err(RuntimeDownloadExecutionError::FinishFile)?;
                let len = partial_len(&ctx.partial_path);
                let is_identity_encoding = info
                    .content_encoding
                    .as_deref()
                    .map(|enc| enc.trim().is_empty() || enc.trim().eq_ignore_ascii_case("identity"))
                    .unwrap_or(true);
                let expected_total = match parse_content_range(info.content_range.as_deref()) {
                    Some(ContentRange::Bytes { total, .. }) if info.status == 206 => total,
                    _ if info.status == 200 && is_identity_encoding => info.content_length,
                    _ => None,
                };
                match expected_total {
                    Some(total) if len < total => {
                        let msg = format!("download ended early: got {len} of {total} bytes");
                        if retries >= ctx.policy.max_retries {
                            discard_partial(ctx);
                            return Ok(CandidateOutcome::IntegrityFailed(msg));
                        }
                        RuntimeDownloadTransportError::Transport(msg)
                    }
                    Some(total) if len > total => {
                        discard_partial(ctx);
                        return Ok(CandidateOutcome::IntegrityFailed(format!(
                            "download exceeded declared size: got {len} of {total} bytes"
                        )));
                    }
                    _ => {
                        let final_security = if resumed_from_partial {
                            combine_transport_security(
                                meta.transport_security,
                                info.transport_security,
                            )
                        } else {
                            info.transport_security
                        };
                        return Ok(CandidateOutcome::Complete(CompletedCandidate {
                            transport_security: final_security,
                            response_info: info,
                        }));
                    }
                }
            }
            Err(RuntimeDownloadTransportError::Sink(message)) if message == RESUME_MISMATCH => {
                log_download(
                    ctx,
                    &format!(
                        "[resume_mismatch] {url}: server returned a mismatched partial response for offset {existing}; restarting from byte 0"
                    ),
                );
                discard_partial(ctx);
                if restarted_after_mismatch {
                    return Ok(CandidateOutcome::Failed(
                        RuntimeDownloadTransportError::Transport(
                            "server returned a mismatched Content-Range".to_owned(),
                        ),
                    ));
                }
                restarted_after_mismatch = true;
                force_from_zero = true;
                continue;
            }
            Err(RuntimeDownloadTransportError::Sink(message)) if message == CANCELED_MARKER => {
                RuntimeDownloadTransportError::Canceled
            }
            Err(RuntimeDownloadTransportError::RangeNotSatisfiable { content_range }) => {
                let len = partial_len(&ctx.partial_path);
                let total = match parse_content_range(content_range.as_deref()) {
                    Some(ContentRange::Unsatisfied { total }) => total,
                    Some(ContentRange::Bytes { total, .. }) => total,
                    None => None,
                };
                if existing > 0 && total == Some(len) {
                    log_download(
                        ctx,
                        &format!("[resume_complete] {url}: HTTP 416 and .part already holds all {len} bytes"),
                    );
                    return Ok(CandidateOutcome::Complete(CompletedCandidate {
                        transport_security: meta.transport_security,
                        response_info: RuntimeDownloadResponseInfo {
                            status: 206,
                            transport_security: meta.transport_security,
                            ..RuntimeDownloadResponseInfo::default()
                        },
                    }));
                }
                if existing > 0 && !restarted_after_416 {
                    log_download(
                        ctx,
                        &format!("[resume_rejected] {url}: HTTP 416 for offset {existing}; restarting from byte 0"),
                    );
                    restarted_after_416 = true;
                    discard_partial(ctx);
                    force_from_zero = true;
                    continue;
                }
                return Ok(CandidateOutcome::Failed(
                    RuntimeDownloadTransportError::HttpStatus {
                        status: 416,
                        message: "download range not satisfiable".to_owned(),
                    },
                ));
            }
            Err(error) => error,
        };

        if matches!(error, RuntimeDownloadTransportError::Canceled)
            || task_interrupted(runtime, ctx.task_id)
        {
            // Keep the `.part` file so a later retry can resume it.
            return Ok(CandidateOutcome::Failed(
                RuntimeDownloadTransportError::Canceled,
            ));
        }

        if is_retryable_error(&error) && retries < ctx.policy.max_retries {
            let delay = ctx
                .policy
                .backoff_delay(retries, transport.last_retry_after());
            retries += 1;
            log_download(
                ctx,
                &format!(
                    "[retry] {url}: {error}; retry {retries}/{} in {} ms (kept {} bytes)",
                    ctx.policy.max_retries,
                    delay.as_millis(),
                    partial_len(&ctx.partial_path)
                ),
            );
            if !backoff_sleep(runtime, ctx.task_id, delay) {
                return Ok(CandidateOutcome::Failed(
                    RuntimeDownloadTransportError::Canceled,
                ));
            }
            continue;
        }

        // Permanent failure (or retries exhausted). Keep the partial file only
        // when a later attempt could resume it.
        if !(resumable && is_retryable_error(&error)) {
            discard_partial(ctx);
        }
        return Ok(CandidateOutcome::Failed(error));
    }
}

struct BoundedMemorySink {
    bytes: Vec<u8>,
    max_bytes: usize,
}

impl RuntimeDownloadSink for BoundedMemorySink {
    fn set_total_bytes(&mut self, total_bytes: Option<u64>) -> Result<(), String> {
        if let Some(total) = total_bytes {
            if total > self.max_bytes as u64 {
                return Err("checksum sidecar exceeds maximum size".to_owned());
            }
        }
        Ok(())
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        if self.bytes.len().saturating_add(chunk.len()) > self.max_bytes {
            return Err("checksum sidecar exceeds maximum size".to_owned());
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }
}

/// Best-effort fetch of a companion checksum sidecar (`.sha256`, `SHA256SUMS`, etc.).
/// Returns `None` without failing the download if the sidecar is unavailable,
/// oversized, or does not list `file_name`.
fn fetch_companion_checksum_sha256<T>(
    transport: &T,
    checksum_url: &str,
    file_name: &str,
    data_dir: &Path,
    effective_config: &EffectiveConfig,
    direct_only: bool,
    ctx: &DownloadContext<'_>,
) -> Option<String>
where
    T: RuntimeDownloadTransport + ?Sized,
{
    let candidates = if direct_only {
        vec![checksum_url.trim().to_owned()]
    } else {
        let expanded = expand_download_urls_for_artifact(checksum_url, None, effective_config);
        let (filtered, _) =
            filter_github_mirror_candidates_by_permission(data_dir, checksum_url, expanded);
        filtered
    };
    let is_single_sidecar = crate::download_integrity::is_single_file_checksum_url(checksum_url);
    for candidate_url in candidates {
        let mut sink = BoundedMemorySink {
            bytes: Vec::new(),
            max_bytes: crate::download_integrity::MAX_CHECKSUM_SIDECAR_BYTES,
        };
        if transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &candidate_url,
                },
                &mut sink,
            )
            .is_ok()
        {
            if let Ok(text) = std::str::from_utf8(&sink.bytes) {
                if let Some(sha256) = crate::download_integrity::parse_sha256_checksum_text(
                    text,
                    file_name,
                    is_single_sidecar,
                ) {
                    log_download(
                        ctx,
                        &format!("[checksum_discovered] {candidate_url}: sha256={sha256}"),
                    );
                    return Some(sha256);
                }
            }
        }
    }
    log_download(
        ctx,
        &format!(
            "[checksum_unavailable] {checksum_url}: companion checksum unavailable or unmatched; falling back to format verification"
        ),
    );
    None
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
    let meta_path = download_dir.join(format!(".{file_name}.part.meta"));
    let direct_only = crate::download_direct_only(data_dir, &download.url);
    let candidates = if direct_only {
        crate::runtime_logs::record_runtime_log(
            "info",
            "getter::download",
            "skipping mirror/URL rewrite for direct-only download",
            None,
        );
        vec![download.url.trim().to_owned()]
    } else {
        expand_download_urls_for_artifact(&download.url, Some(&file_name), &effective_config)
    };
    let ctx = DownloadContext {
        task_id,
        partial_path: partial_path.clone(),
        meta_path: meta_path.clone(),
        policy: download_policy_for(&effective_config),
        logdir: portage_logdir.clone(),
    };
    // Never contact a GitHub mirror host without `network:host:<mirror_host>`.
    let (candidates, skipped_mirrors) =
        filter_github_mirror_candidates_by_permission(data_dir, &download.url, candidates);
    for line in &skipped_mirrors {
        log_download(&ctx, line);
    }

    // Layer 1: resolve expected SHA-256 from plan or best-effort companion checksum sidecar.
    let expected_sha256 = download
        .expected_sha256
        .as_deref()
        .and_then(crate::download_integrity::normalize_sha256_hex)
        .or_else(|| {
            download.checksum_url.as_deref().and_then(|checksum_url| {
                fetch_companion_checksum_sha256(
                    transport,
                    checksum_url,
                    &file_name,
                    data_dir,
                    &effective_config,
                    direct_only,
                    &ctx,
                )
            })
        });

    let mut last_error: Option<RuntimeDownloadTransportError> = None;
    let mut last_integrity_error: Option<String> = None;
    let mut verified_complete: Option<(
        DownloadTransportSecurity,
        crate::download_integrity::VerifiedDownloadFile,
    )> = None;
    let mut published_bits = 0u64;
    // AppImage updates: when a local copy exists and a `.zsync` file is
    // published next to the asset, fetch only the changed blocks. Any
    // failure falls back to the normal full download below.
    if file_name.to_ascii_lowercase().ends_with(".appimage") {
        if let Some(seed) = crate::zsync_delta::find_appimage_seed(data_dir, &file_name) {
            if let Some(zsync_url) = crate::zsync_delta::sibling_zsync_url(&download.url) {
                discard_partial(&ctx);
                match crate::zsync_delta::delta_download(
                    data_dir,
                    &zsync_url,
                    Some(&seed),
                    &partial_path,
                )
                .and_then(|delta| {
                    crate::download_integrity::verify_downloaded_file(
                        &partial_path,
                        &file_name,
                        &crate::download_integrity::HttpIntegrityHeaders::default(),
                        expected_sha256.as_deref(),
                    )
                    .map(|verified| (delta, verified))
                    .map_err(|reason| format!("zsync result rejected: {reason}"))
                }) {
                    Ok((delta, verified)) => {
                        log_download(
                            &ctx,
                            &format!(
                                "[zsync] {zsync_url}: reused blocks from {}; fetched {} of {} bytes",
                                seed.display(),
                                delta.downloaded_bytes,
                                verified.size_bytes
                            ),
                        );
                        verified_complete = Some((DownloadTransportSecurity::default(), verified));
                    }
                    Err(reason) => {
                        discard_partial(&ctx);
                        log_download(
                            &ctx,
                            &format!(
                                "[zsync_fallback] {zsync_url}: {reason}; downloading the full file"
                            ),
                        );
                    }
                }
            }
        }
    }
    for (idx, candidate_url) in candidates.iter().enumerate() {
        if verified_complete.is_some() {
            break;
        }
        let has_more = idx + 1 < candidates.len();
        match download_candidate(runtime, &ctx, transport, candidate_url, &mut published_bits)? {
            CandidateOutcome::Complete(completed) => {
                let http_headers = crate::download_integrity::HttpIntegrityHeaders {
                    status: completed.response_info.status,
                    content_type: completed.response_info.content_type.clone(),
                    repr_digest: completed.response_info.repr_digest.clone(),
                    digest: completed.response_info.digest.clone(),
                    content_md5: completed.response_info.content_md5.clone(),
                };
                match crate::download_integrity::verify_downloaded_file(
                    &partial_path,
                    &file_name,
                    &http_headers,
                    expected_sha256.as_deref(),
                ) {
                    Ok(verified) => {
                        verified_complete = Some((completed.transport_security, verified));
                        break;
                    }
                    Err(reason) => {
                        // Layer 3: quarantine/discard corrupt .part & .part.meta immediately
                        // so mirror fallback or retry always starts cleanly from byte 0.
                        discard_partial(&ctx);
                        log_download(
                            &ctx,
                            &format!("[integrity_failed] {candidate_url}: {reason}"),
                        );
                        if has_more {
                            log_download(
                                &ctx,
                                &format!("[mirror_fallback] {candidate_url}: {reason}"),
                            );
                        }
                        last_integrity_error = Some(reason);
                    }
                }
            }
            CandidateOutcome::IntegrityFailed(reason) => {
                discard_partial(&ctx);
                log_download(
                    &ctx,
                    &format!("[integrity_failed] {candidate_url}: {reason}"),
                );
                if has_more {
                    log_download(
                        &ctx,
                        &format!("[mirror_fallback] {candidate_url}: {reason}"),
                    );
                }
                last_integrity_error = Some(reason);
            }
            CandidateOutcome::Failed(RuntimeDownloadTransportError::Canceled) => {
                return Err(RuntimeDownloadExecutionError::Transport(
                    RuntimeDownloadTransportError::Canceled,
                ));
            }
            CandidateOutcome::Failed(error) => {
                if has_more {
                    log_download(&ctx, &format!("[mirror_fallback] {candidate_url}: {error}"));
                }
                last_error = Some(error);
            }
        }
    }

    let Some((transport_security, written)) = verified_complete else {
        if let Some(reason) = last_integrity_error {
            discard_partial(&ctx);
            append_runtime_log_line(
                &portage_logdir,
                "downloads",
                task_id,
                &format!("[error] download.integrity_failed: {reason}"),
            );
            return Err(RuntimeDownloadExecutionError::Integrity(reason));
        }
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
    let _ = fs::remove_file(&meta_path);

    // Old UpgradeAll appended .apk after download when the content was an APK
    // (autoAddApkExtension), whatever extension the saved name had. Do the same
    // for Android packages when the content is a valid APK and the name does
    // not already end in .apk. Package-name and signature checks still run at
    // install time.
    let mut file_name = file_name;
    let mut final_path = final_path;
    let is_android_package = runtime
        .task(task_id)
        .map(|task| task.package_id.kind() == getter_core::PackageKind::Android)
        .unwrap_or(false);
    if is_android_package
        && !file_name.trim().to_ascii_lowercase().ends_with(".apk")
        && crate::download_integrity::file_content_is_android_apk(&final_path)
    {
        let renamed_name = format!("{file_name}.apk");
        let renamed_path = download_dir.join(&renamed_name);
        if fs::rename(&final_path, &renamed_path).is_ok() {
            log_download(
                &ctx,
                &format!("[apk_extension] content is an APK; saved as {renamed_name}"),
            );
            file_name = renamed_name;
            final_path = renamed_path;
        }
    }

    let downloaded_file = DownloadedFile {
        file_name,
        local_path: final_path.to_string_lossy().into_owned(),
        size_bytes: written.size_bytes,
        sha256: written.sha256,
        transport_security,
    };
    Ok(runtime.complete_downloaded_file(task_id, downloaded_file)?)
}

#[cfg(test)]
thread_local! {
    static TEST_DOWNLOAD_POLICY: std::cell::RefCell<Option<DownloadRetryPolicy>> =
        const { std::cell::RefCell::new(None) };
}

fn download_policy_for(cfg: &EffectiveConfig) -> DownloadRetryPolicy {
    #[cfg(test)]
    if let Some(policy) = TEST_DOWNLOAD_POLICY.with(|cell| cell.borrow().clone()) {
        return policy;
    }
    DownloadRetryPolicy::from_config(cfg)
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

/// Sink error marker used when a `206` response does not continue exactly at
/// the requested offset. The executor then restarts from byte 0.
const RESUME_MISMATCH: &str = "download.resume_mismatch";
/// Sink error marker used when the task was canceled or paused mid-stream.
const CANCELED_MARKER: &str = "download.canceled";

thread_local! {
    static LAST_RETRY_AFTER: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

fn set_last_retry_after(value: Option<Duration>) {
    LAST_RETRY_AFTER.with(|cell| cell.set(value));
}

fn header_string(response: &ureq::http::Response<ureq::Body>, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_owned())
}

/// Parsed `Content-Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentRange {
    /// `bytes <start>-<end>/<total>`; `total` is `None` for `*`.
    Bytes {
        start: u64,
        end: u64,
        total: Option<u64>,
    },
    /// `bytes */<total>` (typical for `416`).
    Unsatisfied { total: Option<u64> },
}

fn parse_content_range(value: Option<&str>) -> Option<ContentRange> {
    let value = value?.trim();
    let rest = value
        .get(..6)
        .filter(|prefix| prefix.eq_ignore_ascii_case("bytes "))
        .map(|_| value[6..].trim())?;
    let (range, total) = rest.split_once('/')?;
    let total = match total.trim() {
        "*" => None,
        digits => Some(digits.parse::<u64>().ok()?),
    };
    let range = range.trim();
    if range == "*" {
        return Some(ContentRange::Unsatisfied { total });
    }
    let (start, end) = range.split_once('-')?;
    let start = start.trim().parse::<u64>().ok()?;
    let end = end.trim().parse::<u64>().ok()?;
    if end < start {
        return None;
    }
    if let Some(total) = total {
        if end >= total {
            return None;
        }
    }
    Some(ContentRange::Bytes { start, end, total })
}

/// Parses `Retry-After` (delta-seconds or HTTP-date).
fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if let Ok(secs) = value.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let target = parse_http_date(value)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some(Duration::from_secs(target.saturating_sub(now).max(0) as u64))
}

/// Parses an IMF-fixdate such as `Sun, 06 Nov 1994 08:49:37 GMT` into Unix seconds.
fn parse_http_date(value: &str) -> Option<i64> {
    let rest = value.split_once(',').map(|(_, rest)| rest).unwrap_or(value);
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day = parts[0].parse::<i64>().ok()?;
    let month = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year = parts[2].parse::<i64>().ok()?;
    let time: Vec<&str> = parts[3].split(':').collect();
    if time.len() != 3 {
        return None;
    }
    let hour = time[0].parse::<i64>().ok()?;
    let minute = time[1].parse::<i64>().ok()?;
    let second = time[2].parse::<i64>().ok()?;
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Retry and resume policy for runtime downloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadRetryPolicy {
    /// Resume existing non-empty `.part` files with HTTP `Range`.
    pub resume: bool,
    /// Automatic retries after the first attempt for one candidate URL.
    pub max_retries: u32,
    /// Base delay for exponential backoff (`base * 2^retry_index`).
    pub backoff_base: Duration,
    /// Upper bound for any backoff delay.
    pub backoff_max: Duration,
    /// Upper bound honored for a server `Retry-After` delay.
    pub retry_after_max: Duration,
}

impl Default for DownloadRetryPolicy {
    fn default() -> Self {
        Self {
            resume: true,
            max_retries: 3,
            backoff_base: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
            retry_after_max: Duration::from_secs(60),
        }
    }
}

impl DownloadRetryPolicy {
    /// Builds the policy from effective configuration:
    /// `DOWNLOAD_RESUME`, `DOWNLOAD_AUTO_RETRY_MAX_ATTEMPTS`, and
    /// `DOWNLOAD_RETRY_BACKOFF_MS`.
    pub fn from_config(cfg: &EffectiveConfig) -> Self {
        let mut policy = Self::default();
        if let Some(value) = cfg.download_resume {
            policy.resume = value;
        }
        if let Some(value) = cfg.download_auto_retry_max_attempts {
            policy.max_retries = value;
        }
        if let Some(value) = cfg.download_retry_backoff_ms {
            policy.backoff_base = Duration::from_millis(value);
        }
        policy
    }

    fn backoff_delay(&self, retry_index: u32, retry_after: Option<Duration>) -> Duration {
        if let Some(retry_after) = retry_after {
            return retry_after.min(self.retry_after_max);
        }
        let factor = 1u32.checked_shl(retry_index.min(16)).unwrap_or(u32::MAX);
        self.backoff_base
            .saturating_mul(factor)
            .min(self.backoff_max)
    }
}

fn is_retryable_error(error: &RuntimeDownloadTransportError) -> bool {
    match error {
        RuntimeDownloadTransportError::Transport(_) => true,
        RuntimeDownloadTransportError::HttpStatus { status, .. } => {
            matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
        }
        RuntimeDownloadTransportError::Sink(_)
        | RuntimeDownloadTransportError::RangeNotSatisfiable { .. }
        | RuntimeDownloadTransportError::Canceled => false,
    }
}

fn task_interrupted(runtime: &GetterRuntime, task_id: &str) -> bool {
    runtime.task(task_id).is_ok_and(|task| {
        matches!(
            task.status,
            getter_core::runtime::RuntimeTaskStatus::Canceled
                | getter_core::runtime::RuntimeTaskStatus::Paused
        )
    })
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
            expected_sha256: None,
            checksum_url: None,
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

    // ---- Range resume and automatic retry tests ----

    struct PolicyGuard;

    impl PolicyGuard {
        fn fast() -> Self {
            TEST_DOWNLOAD_POLICY.with(|cell| {
                *cell.borrow_mut() = Some(DownloadRetryPolicy {
                    backoff_base: Duration::ZERO,
                    backoff_max: Duration::ZERO,
                    ..DownloadRetryPolicy::default()
                });
            });
            Self
        }
    }

    impl Drop for PolicyGuard {
        fn drop(&mut self) {
            TEST_DOWNLOAD_POLICY.with(|cell| *cell.borrow_mut() = None);
        }
    }

    struct RawReply {
        status: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        /// Declared `Content-Length`; larger than `body.len()` simulates a
        /// mid-stream disconnect.
        declared_len: Option<usize>,
    }

    impl RawReply {
        fn new(status: &'static str, body: &[u8]) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.to_vec(),
                declared_len: None,
            }
        }

        fn header(mut self, name: &str, value: &str) -> Self {
            self.headers.push((name.to_owned(), value.to_owned()));
            self
        }

        fn truncated_after(mut self, declared_len: usize) -> Self {
            self.declared_len = Some(declared_len);
            self
        }
    }

    struct RawServer {
        base: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl RawServer {
        fn start<F>(handler: F) -> Self
        where
            F: Fn(usize, &str) -> RawReply + Send + 'static,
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
                    let declared = reply.declared_len.unwrap_or(reply.body.len());
                    let mut head = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        reply.status, declared
                    );
                    for (name, value) in &reply.headers {
                        head.push_str(&format!("{name}: {value}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&reply.body);
                    let _ = stream.flush();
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

    impl Drop for RawServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn range_start(request: &str) -> Option<usize> {
        header_value(request, "range")?
            .strip_prefix("bytes=")?
            .strip_suffix('-')?
            .parse()
            .ok()
    }

    fn payload() -> Vec<u8> {
        (0..10_000u32).map(|i| (i % 251) as u8).collect()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        getter_core::hex_lower(Sha256::digest(bytes))
    }

    fn partial_path_for(data_dir: &Path, task_id: &str, file_name: &str) -> PathBuf {
        data_dir
            .join("var/cache/distfiles")
            .join(task_id)
            .join(format!(".{file_name}.part"))
    }

    fn run_download(runtime: &mut GetterRuntime, data_dir: &Path, url: &str) -> TaskSnapshot {
        let action =
            runtime.issue_action(download_plan_with_url("generic/example", url, "app.bin"));
        let transport = UreqRuntimeDownloadTransport::new();
        submit_action_and_download(runtime, data_dir, &action.action_id, &transport).unwrap()
    }

    fn assert_completed_with(task: &TaskSnapshot, expected: &[u8]) {
        assert_eq!(
            task.status,
            getter_core::runtime::RuntimeTaskStatus::Completed,
            "diagnostic: {:?}",
            task.current_diagnostic
        );
        let file = task.downloaded_file.as_ref().unwrap();
        assert_eq!(fs::read(&file.local_path).unwrap(), expected);
        assert_eq!(file.size_bytes, expected.len() as u64);
        assert_eq!(file.sha256, sha256_hex(expected));
    }

    fn partial_reply(data: &[u8], start: usize) -> RawReply {
        RawReply::new("206 Partial Content", &data[start..])
            .header(
                "Content-Range",
                &format!("bytes {}-{}/{}", start, data.len() - 1, data.len()),
            )
            .header("ETag", "\"v1\"")
    }

    #[test]
    fn mid_stream_drop_retries_with_range_and_verifies_sha256() {
        let _policy = PolicyGuard::fast();
        let temp = tempfile::tempdir().unwrap();
        let data = payload();
        let served = data.clone();
        let server = RawServer::start(move |index, request| {
            if index == 0 {
                assert_eq!(range_start(request), None);
                RawReply::new("200 OK", &served[..4000])
                    .header("ETag", "\"v1\"")
                    .truncated_after(served.len())
            } else {
                let start = range_start(request).expect("retry resumes with Range");
                assert_eq!(start, 4000);
                assert_eq!(header_value(request, "if-range"), Some("\"v1\""));
                partial_reply(&served, start)
            }
        });
        let notifications = Arc::new(Mutex::new(Vec::new()));
        let sink = notifications.clone();
        let mut runtime = GetterRuntime::new();
        runtime.set_notification_sink(move |notification| sink.lock().unwrap().push(notification));

        let task = run_download(&mut runtime, temp.path(), &server.url("/app.bin"));

        assert_completed_with(&task, &data);
        assert_eq!(server.requests().len(), 2);
        let progress: Vec<u64> = notifications
            .lock()
            .unwrap()
            .iter()
            .filter_map(|notification| {
                let RuntimeNotification::TaskChanged { task } = notification;
                task.progress.as_ref().map(|progress| progress.current)
            })
            .collect();
        assert!(
            progress.windows(2).all(|pair| pair[0] <= pair[1]),
            "{progress:?}"
        );
        assert_eq!(progress.last().copied(), Some(data.len() as u64 * 8));
    }

    #[test]
    fn preexisting_part_file_resumes_without_redownloading_prefix() {
        let _policy = PolicyGuard::fast();
        let temp = tempfile::tempdir().unwrap();
        let data = payload();
        let served = data.clone();
        let server = RawServer::start(move |_, request| {
            let start = range_start(request).expect("resume sends Range");
            partial_reply(&served, start)
        });
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan_with_url(
            "generic/example",
            &server.url("/app.bin"),
            "app.bin",
        ));
        let submitted = runtime.submit_action(&action.action_id).unwrap();
        let part = partial_path_for(temp.path(), &submitted.task_id, "app.bin");
        fs::create_dir_all(part.parent().unwrap()).unwrap();
        fs::write(&part, &data[..2500]).unwrap();

        let transport = UreqRuntimeDownloadTransport::new();
        let task = execute_download_task(&mut runtime, temp.path(), &submitted.task_id, &transport)
            .unwrap();

        assert_completed_with(&task, &data);
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(range_start(&requests[0]), Some(2500));
        assert!(!part.exists());
    }

    #[test]
    fn server_ignoring_range_with_200_truncates_part_and_writes_clean_file() {
        let _policy = PolicyGuard::fast();
        let temp = tempfile::tempdir().unwrap();
        let data = payload();
        let served = data.clone();
        let server = RawServer::start(move |_, request| {
            assert!(range_start(request).is_some());
            RawReply::new("200 OK", &served)
        });
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan_with_url(
            "generic/example",
            &server.url("/app.bin"),
            "app.bin",
        ));
        let submitted = runtime.submit_action(&action.action_id).unwrap();
        let part = partial_path_for(temp.path(), &submitted.task_id, "app.bin");
        fs::create_dir_all(part.parent().unwrap()).unwrap();
        fs::write(&part, b"stale prefix that must be discarded").unwrap();

        let transport = UreqRuntimeDownloadTransport::new();
        let task = execute_download_task(&mut runtime, temp.path(), &submitted.task_id, &transport)
            .unwrap();

        assert_completed_with(&task, &data);
    }

    #[test]
    fn mismatched_content_range_restarts_from_zero() {
        let _policy = PolicyGuard::fast();
        let temp = tempfile::tempdir().unwrap();
        let data = payload();
        let served = data.clone();
        let server = RawServer::start(move |_, request| match range_start(request) {
            Some(_) => {
                // Claims to start at byte 0 although the client asked for 2500.
                RawReply::new("206 Partial Content", &served).header(
                    "Content-Range",
                    &format!("bytes 0-{}/{}", served.len() - 1, served.len()),
                )
            }
            None => RawReply::new("200 OK", &served),
        });
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan_with_url(
            "generic/example",
            &server.url("/app.bin"),
            "app.bin",
        ));
        let submitted = runtime.submit_action(&action.action_id).unwrap();
        let part = partial_path_for(temp.path(), &submitted.task_id, "app.bin");
        fs::create_dir_all(part.parent().unwrap()).unwrap();
        fs::write(&part, &data[..2500]).unwrap();

        let transport = UreqRuntimeDownloadTransport::new();
        let task = execute_download_task(&mut runtime, temp.path(), &submitted.task_id, &transport)
            .unwrap();

        assert_completed_with(&task, &data);
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(range_start(&requests[0]), Some(2500));
        assert_eq!(range_start(&requests[1]), None);
    }

    #[test]
    fn range_not_satisfiable_finalizes_complete_part_or_restarts() {
        let _policy = PolicyGuard::fast();
        let data = payload();

        // Complete .part: 416 with matching total finalizes and verifies.
        let temp = tempfile::tempdir().unwrap();
        let total = data.len();
        let server = RawServer::start(move |_, _| {
            RawReply::new("416 Range Not Satisfiable", b"")
                .header("Content-Range", &format!("bytes */{total}"))
        });
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan_with_url(
            "generic/example",
            &server.url("/app.bin"),
            "app.bin",
        ));
        let submitted = runtime.submit_action(&action.action_id).unwrap();
        let part = partial_path_for(temp.path(), &submitted.task_id, "app.bin");
        fs::create_dir_all(part.parent().unwrap()).unwrap();
        fs::write(&part, &data).unwrap();
        let transport = UreqRuntimeDownloadTransport::new();
        let task = execute_download_task(&mut runtime, temp.path(), &submitted.task_id, &transport)
            .unwrap();
        assert_completed_with(&task, &data);
        assert_eq!(server.requests().len(), 1);

        // Stale .part longer than the resource: 416 then clean restart.
        let temp = tempfile::tempdir().unwrap();
        let served = data.clone();
        let total = data.len();
        let server = RawServer::start(move |_, request| match range_start(request) {
            Some(_) => RawReply::new("416 Range Not Satisfiable", b"")
                .header("Content-Range", &format!("bytes */{total}")),
            None => RawReply::new("200 OK", &served),
        });
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan_with_url(
            "generic/example",
            &server.url("/app.bin"),
            "app.bin",
        ));
        let submitted = runtime.submit_action(&action.action_id).unwrap();
        let part = partial_path_for(temp.path(), &submitted.task_id, "app.bin");
        fs::create_dir_all(part.parent().unwrap()).unwrap();
        let mut stale = data.clone();
        stale.extend_from_slice(b"extra stale bytes");
        fs::write(&part, &stale).unwrap();
        let task = execute_download_task(&mut runtime, temp.path(), &submitted.task_id, &transport)
            .unwrap();
        assert_completed_with(&task, &data);
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(range_start(&requests[1]), None);
    }

    #[test]
    fn transient_status_is_retried_and_permanent_status_fails_immediately() {
        let _policy = PolicyGuard::fast();
        let data = payload();

        let served = data.clone();
        let server = RawServer::start(move |index, _| match index {
            0 => RawReply::new("503 Service Unavailable", b"").header("Retry-After", "0"),
            1 => RawReply::new("429 Too Many Requests", b""),
            _ => RawReply::new("200 OK", &served),
        });
        let temp = tempfile::tempdir().unwrap();
        let mut runtime = GetterRuntime::new();
        let task = run_download(&mut runtime, temp.path(), &server.url("/app.bin"));
        assert_completed_with(&task, &data);
        assert_eq!(server.requests().len(), 3);

        let server = RawServer::start(|_, _| RawReply::new("404 Not Found", b""));
        let temp = tempfile::tempdir().unwrap();
        let mut runtime = GetterRuntime::new();
        let task = run_download(&mut runtime, temp.path(), &server.url("/missing.bin"));
        assert_eq!(task.status, getter_core::runtime::RuntimeTaskStatus::Failed);
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn exhausted_retries_keep_part_file_for_later_resume() {
        let _policy = PolicyGuard::fast();
        TEST_DOWNLOAD_POLICY.with(|cell| {
            cell.borrow_mut().as_mut().unwrap().max_retries = 1;
        });
        let temp = tempfile::tempdir().unwrap();
        let data = payload();
        let served = data.clone();
        // First call: drop after 3000 bytes, then keep failing with 503.
        // Later manual retry (request index >= 2): serve the remainder.
        let server = RawServer::start(move |index, request| {
            if index == 0 {
                RawReply::new("200 OK", &served[..3000]).truncated_after(served.len())
            } else if index == 1 {
                RawReply::new("503 Service Unavailable", b"")
            } else {
                let start = range_start(request).expect("manual retry resumes");
                partial_reply(&served, start)
            }
        });
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan_with_url(
            "generic/example",
            &server.url("/app.bin"),
            "app.bin",
        ));
        let transport = UreqRuntimeDownloadTransport::new();
        let task =
            submit_action_and_download(&mut runtime, temp.path(), &action.action_id, &transport)
                .unwrap();
        assert_eq!(task.status, getter_core::runtime::RuntimeTaskStatus::Failed);
        assert_eq!(server.requests().len(), 2);
        let part = partial_path_for(temp.path(), &task.task_id, "app.bin");
        assert_eq!(fs::read(&part).unwrap(), &data[..3000]);

        let retried = retry_download_task(&mut runtime, temp.path(), &task.task_id, &transport)
            .expect("retry download");
        assert_completed_with(&retried, &data);
        let requests = server.requests();
        assert_eq!(requests.len(), 3);
        assert_eq!(range_start(&requests[2]), Some(3000));
    }

    #[test]
    fn cross_host_redirect_strips_scoped_headers_on_resumed_requests() {
        let _policy = PolicyGuard::fast();
        let temp = tempfile::tempdir().unwrap();
        let device = persisted_device(temp.path());
        let data = payload();
        let served = data.clone();
        let cdn = RawServer::start(move |_, request| {
            let start = range_start(request).expect("CDN sees resumed Range");
            partial_reply(&served, start)
        });
        let cdn_url = cdn.url("/apk/app.apk");
        let api = RawServer::start(move |_, _| {
            MockReply::new("302 Found", b"");
            RawReply::new("302 Found", b"").header("Location", &cdn_url)
        });
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan_with_url(
            "generic/example",
            &api.url("/v6/apk/downloadHistory?pn=mark.via&aid=1&versionId=2"),
            "app.bin",
        ));
        let submitted = runtime.submit_action(&action.action_id).unwrap();
        let part = partial_path_for(temp.path(), &submitted.task_id, "app.bin");
        fs::create_dir_all(part.parent().unwrap()).unwrap();
        fs::write(&part, &data[..1500]).unwrap();

        let transport = coolapk_test_transport(temp.path());
        let task = execute_download_task(&mut runtime, temp.path(), &submitted.task_id, &transport)
            .unwrap();

        assert_completed_with(&task, &data);
        let api_requests = api.requests();
        assert_eq!(api_requests.len(), 1);
        assert_coolapk_v3_headers(&api_requests[0], &device);
        assert_eq!(range_start(&api_requests[0]), Some(1500));
        let cdn_requests = cdn.requests();
        assert_eq!(cdn_requests.len(), 1);
        assert_default_download_headers(&cdn_requests[0]);
        assert_eq!(range_start(&cdn_requests[0]), Some(1500));
    }

    #[test]
    fn retry_policy_parses_config_and_backoff_is_bounded() {
        let policy = DownloadRetryPolicy::default();
        assert!(policy.resume);
        assert_eq!(policy.max_retries, 3);
        assert_eq!(policy.backoff_delay(0, None), Duration::from_millis(500));
        assert_eq!(policy.backoff_delay(2, None), Duration::from_millis(2000));
        assert_eq!(policy.backoff_delay(20, None), Duration::from_secs(30));
        assert_eq!(
            policy.backoff_delay(0, Some(Duration::from_secs(600))),
            Duration::from_secs(60)
        );
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_content_range(Some("bytes 10-19/20")),
            Some(ContentRange::Bytes {
                start: 10,
                end: 19,
                total: Some(20)
            })
        );
        assert_eq!(
            parse_content_range(Some("bytes */42")),
            Some(ContentRange::Unsatisfied { total: Some(42) })
        );
        assert_eq!(parse_content_range(Some("bytes 10-19/15")), None);
    }

    #[test]
    fn task_ids_and_download_dirs_stay_unique_across_runtime_restarts() {
        let temp = tempfile::tempdir().unwrap();
        let transport = ChunkedDownloadTransport {
            requests: std::cell::RefCell::new(Vec::new()),
            chunks: vec![b"bin"],
            total_bytes: Some(3),
        };
        let distfiles = temp.path().join("var/cache/distfiles");

        let mut first_process = GetterRuntime::new();
        let action = first_process.issue_action(download_plan("generic/example", "old.bin"));
        let first = submit_action_and_download(
            &mut first_process,
            temp.path(),
            &action.action_id,
            &transport,
        )
        .unwrap();
        assert_eq!(first.task_id, "task-1");
        assert!(distfiles.join("task-1/old.bin").is_file());

        // Simulated app restart: a fresh runtime starts counting at zero again.
        let mut second_process = GetterRuntime::new();
        let action = second_process.issue_action(download_plan("generic/other", "new.bin"));
        let second = submit_action_and_download(
            &mut second_process,
            temp.path(),
            &action.action_id,
            &transport,
        )
        .unwrap();
        assert_eq!(second.task_id, "task-2");
        assert!(distfiles.join("task-2/new.bin").is_file());
        // The orphaned download from the previous process is cleaned up.
        assert!(!distfiles.join("task-1").exists());

        // A task submitted earlier in the same process keeps its directory.
        let action = second_process.issue_action(download_plan("generic/third", "third.bin"));
        let third = submit_action_and_download(
            &mut second_process,
            temp.path(),
            &action.action_id,
            &transport,
        )
        .unwrap();
        assert_eq!(third.task_id, "task-3");
        assert!(distfiles.join("task-2/new.bin").is_file());

        // Even if the leftover directories and the counter file disappear, the
        // counter file alone keeps ids increasing.
        std::fs::remove_dir_all(distfiles.join("task-2")).unwrap();
        std::fs::remove_dir_all(distfiles.join("task-3")).unwrap();
        let mut third_process = GetterRuntime::new();
        let action = third_process.issue_action(download_plan("generic/fourth", "fourth.bin"));
        let fourth = submit_action_and_download(
            &mut third_process,
            temp.path(),
            &action.action_id,
            &transport,
        )
        .unwrap();
        assert_eq!(fourth.task_id, "task-4");
    }

    #[test]
    fn task_ids_skip_existing_download_dirs_without_counter_file() {
        let temp = tempfile::tempdir().unwrap();
        let legacy = temp.path().join("var/cache/distfiles/task-7");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("kept.apk"), b"old").unwrap();
        let transport = ChunkedDownloadTransport {
            requests: std::cell::RefCell::new(Vec::new()),
            chunks: vec![b"apk"],
            total_bytes: Some(3),
        };
        let mut runtime = GetterRuntime::new();
        let action = runtime.issue_action(download_plan("generic/example", "app.apk"));
        let task =
            submit_action_and_download(&mut runtime, temp.path(), &action.action_id, &transport)
                .unwrap();
        assert_eq!(task.task_id, "task-8");
    }
}

#[cfg(test)]
mod github_mirror_pat_tests {
    use super::*;
    use getter_core::provider_setup::{InMemorySecretStore, SecretStore};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    const TOKEN: &str = "github_pat_download_secret_456";

    /// Serves `replies` in order on loopback and records raw requests.
    fn serve(replies: Vec<String>) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(read) => {
                            buffer.extend_from_slice(&chunk[..read]);
                            if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                recorded
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buffer).into_owned());
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        (base, requests, handle)
    }

    fn ok_reply(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn has_authorization(request: &str) -> bool {
        request.lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("authorization"))
        })
    }

    #[derive(Default)]
    struct CollectSink(Vec<u8>);

    impl RuntimeDownloadSink for CollectSink {
        fn set_total_bytes(&mut self, _total_bytes: Option<u64>) -> Result<(), String> {
            Ok(())
        }
        fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
            self.0.extend_from_slice(chunk);
            Ok(())
        }
    }

    fn data_dir_with_pat() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store.put("github.pat", TOKEN).unwrap();
        crate::provider_secrets::register_secret_store_for_data_dir(dir.path(), store);
        dir
    }

    #[test]
    fn github_pat_is_never_sent_to_third_party_mirror_hosts() {
        let dir = data_dir_with_pat();
        let transport = UreqRuntimeDownloadTransport::with_data_dir(dir.path());
        assert_eq!(transport.github_pat_header().as_deref(), Some(TOKEN));

        // Prefix-style mirror URL and origin-replacement mirror URL, both on a
        // third-party (loopback mock) host.
        for path in [
            "/https://github.com/org/repo/releases/download/v1/app.apk",
            "/org/repo/releases/download/v1/app.apk",
        ] {
            let (base, requests, handle) = serve(vec![ok_reply("mirror-bytes")]);
            let mut sink = CollectSink::default();
            transport
                .fetch(
                    &RuntimeDownloadTransportRequest {
                        url: &format!("{base}{path}"),
                    },
                    &mut sink,
                )
                .unwrap();
            handle.join().unwrap();
            assert_eq!(sink.0, b"mirror-bytes");
            let requests = requests.lock().unwrap();
            assert!(!has_authorization(&requests[0]), "{}", requests[0]);
            assert!(!requests[0].contains(TOKEN));
        }
    }

    #[test]
    fn github_pat_scope_is_limited_to_github_https_origins() {
        assert!(github_pat_allowed_for_url(
            "https://github.com/org/repo/releases/download/v1/app.apk"
        ));
        assert!(!github_pat_allowed_for_url("http://127.0.0.1:8080/x"));
        assert!(!github_pat_allowed_for_url(
            "https://mirror.example/https://github.com/org/repo/releases/download/v1/app.apk"
        ));
    }

    #[test]
    fn mirror_redirect_to_another_third_party_host_never_carries_github_pat() {
        let dir = data_dir_with_pat();
        let transport = UreqRuntimeDownloadTransport::with_data_dir(dir.path());
        let (target, target_requests, target_handle) = serve(vec![ok_reply("final")]);
        let (mirror, mirror_requests, mirror_handle) = serve(vec![format!(
            "HTTP/1.1 302 Found\r\nLocation: {target}/org/repo/app.apk\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )]);
        let mut sink = CollectSink::default();
        transport
            .fetch(
                &RuntimeDownloadTransportRequest {
                    url: &format!(
                        "{mirror}/https://github.com/org/repo/releases/download/v1/app.apk"
                    ),
                },
                &mut sink,
            )
            .unwrap();
        mirror_handle.join().unwrap();
        target_handle.join().unwrap();
        assert_eq!(sink.0, b"final");
        assert!(!has_authorization(&mirror_requests.lock().unwrap()[0]));
        assert!(!has_authorization(&target_requests.lock().unwrap()[0]));
    }

    #[test]
    fn transport_security_helpers_require_https_on_every_hop_and_resume() {
        assert!(is_https_url("https://example.com/app.apk"));
        assert!(is_https_url("HTTPS://example.com/app.apk"));
        assert!(!is_https_url("http://example.com/app.apk"));
        assert!(!is_https_url("mock://app.apk"));

        assert_eq!(
            combine_transport_security(
                DownloadTransportSecurity::Https,
                DownloadTransportSecurity::Https
            ),
            DownloadTransportSecurity::Https
        );
        assert_eq!(
            combine_transport_security(
                DownloadTransportSecurity::Https,
                DownloadTransportSecurity::NonHttps
            ),
            DownloadTransportSecurity::NonHttps
        );
        assert_eq!(
            combine_transport_security(
                DownloadTransportSecurity::NonHttps,
                DownloadTransportSecurity::Https
            ),
            DownloadTransportSecurity::NonHttps
        );
        assert_eq!(
            combine_transport_security(
                DownloadTransportSecurity::Https,
                DownloadTransportSecurity::Unknown
            ),
            DownloadTransportSecurity::Unknown
        );
    }
}
