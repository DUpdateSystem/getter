//! Host-side lookup of credentials saved by the unified `provider.setup.*`
//! state machine, plus an origin-scoped authenticated GET for provider APIs.
//!
//! Setup hosts register their [`SecretStore`] per `data_dir`. Provider
//! transports look the store up by `data_dir` and read well-known slots such as
//! `github.pat` and `gitlab.private_token`. Raw values are only placed into
//! request headers: they are never logged, returned to Lua, cached, or included
//! in errors or diagnostics.

use getter_core::provider_setup::SecretStore;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

/// `SecretStore` slot written by `setup/github.lua`.
pub const GITHUB_PAT_SECRET_REF: &str = "github.pat";
/// `SecretStore` slot written by `setup/gitlab.lua`.
pub const GITLAB_PRIVATE_TOKEN_SECRET_REF: &str = "gitlab.private_token";
/// `SecretStore` slot written by `setup/codeberg.lua`.
pub const CODEBERG_TOKEN_SECRET_REF: &str = "codeberg.token";
/// `SecretStore` slot written by `setup/gitea.lua`.
pub const GITEA_TOKEN_SECRET_REF: &str = "gitea.token";
/// `SecretStore` slot for Git HTTPS username written by `setup/git.lua`.
pub const GIT_USERNAME_SECRET_REF: &str = "git.username";
/// `SecretStore` slot for Git HTTPS password/token written by `setup/git.lua`.
pub const GIT_PASSWORD_SECRET_REF: &str = "git.password";
/// `SecretStore` slot for Git SSH private key (PEM / OpenSSH) written by `setup/git.lua`.
pub const GIT_SSH_KEY_SECRET_REF: &str = "git.ssh_key";
/// `SecretStore` slot for optional Git SSH key passphrase written by `setup/git.lua`.
pub const GIT_SSH_PASSPHRASE_SECRET_REF: &str = "git.ssh_passphrase";

/// Redirect hop limit, matching ureq's default `max_redirects`.
const MAX_AUTH_REDIRECTS: usize = 10;

static STORES_BY_DATA_DIR: OnceLock<RwLock<BTreeMap<PathBuf, Arc<dyn SecretStore>>>> =
    OnceLock::new();

fn registry() -> &'static RwLock<BTreeMap<PathBuf, Arc<dyn SecretStore>>> {
    STORES_BY_DATA_DIR.get_or_init(|| RwLock::new(BTreeMap::new()))
}

fn registry_key(data_dir: &Path) -> PathBuf {
    // Lexical normalization only: the key must not change depending on
    // whether the directory exists yet or on symlink resolution timing.
    let absolute = std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Registers the [`SecretStore`] owned by the setup host for `data_dir`.
///
/// A later registration for the same directory replaces the earlier one.
pub fn register_secret_store_for_data_dir(data_dir: &Path, store: Arc<dyn SecretStore>) {
    if let Ok(mut map) = registry().write() {
        map.insert(registry_key(data_dir), store);
    }
}

/// Returns the `data_dir` that owns a cache database, when it is file-backed.
pub fn data_dir_for_cache_db(cache: &getter_storage::CacheDb) -> Option<PathBuf> {
    cache.path().and_then(Path::parent).map(Path::to_path_buf)
}

/// Reads a stored secret for host use. Returns `None` when no store is
/// registered, the slot is absent, the value is blank, the value is not a
/// valid HTTP header value, or the store fails. Errors are dropped so no
/// store detail can leak.
/// Returns the registered [`SecretStore`] for `data_dir`, if any.
pub fn secret_store_for_data_dir(data_dir: Option<&Path>) -> Option<Arc<dyn SecretStore>> {
    let data_dir = data_dir?;
    let map = registry().read().ok()?;
    map.get(&registry_key(data_dir)).map(Arc::clone)
}

/// Returns whether a non-empty, header-safe secret is configured for `secret_ref`.
///
/// Boolean only — never exposes secret plaintext.
pub fn has_secret(data_dir: Option<&Path>, secret_ref: &str) -> bool {
    lookup_secret(data_dir, secret_ref).is_some()
}

/// Reads a stored multi-line secret (such as an SSH private key) for host use.
/// Rejects empty values and NUL bytes. Never logged or exposed to Lua.
pub fn lookup_multiline_secret(data_dir: Option<&Path>, secret_ref: &str) -> Option<String> {
    let data_dir = data_dir?;
    let store = {
        let map = registry().read().ok()?;
        Arc::clone(map.get(&registry_key(data_dir))?)
    };
    let value = store.get_for_host(secret_ref).ok().flatten()?;
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.as_bytes().contains(&0) {
        return None;
    }
    Some(trimmed.to_owned())
}

pub fn lookup_secret(data_dir: Option<&Path>, secret_ref: &str) -> Option<String> {
    let data_dir = data_dir?;
    let store = {
        let map = registry().read().ok()?;
        Arc::clone(map.get(&registry_key(data_dir))?)
    };
    let value = store.get_for_host(secret_ref).ok().flatten()?;
    let trimmed = value.trim();
    if trimmed.is_empty() || !is_valid_header_value(trimmed) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (0x20..0x7f).contains(&byte))
}

/// A credential header bound to the origin it was issued for.
#[derive(Clone)]
pub struct ScopedAuthHeader {
    name: &'static str,
    value: String,
}

impl std::fmt::Debug for ScopedAuthHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopedAuthHeader")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl ScopedAuthHeader {
    pub fn new(name: &'static str, value: String) -> Self {
        Self { name, value }
    }
}

/// Response of [`get_with_scoped_auth`].
pub struct ScopedAuthResponse {
    pub status: u16,
    pub headers: ureq::http::HeaderMap,
    pub body: String,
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
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn has_non_http_scheme(location: &str) -> bool {
    let Some(colon) = location.find(':') else {
        return false;
    };
    let scheme = &location[..colon];
    let first_delim = location.find(['/', '?', '#']).unwrap_or(location.len());
    colon < first_delim
        && !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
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

/// Resolves a redirect `Location` against the current URL.
fn resolve_redirect_target(current: &str, location: &str) -> Option<String> {
    let location = location.trim();
    if location.is_empty() {
        return None;
    }
    let origin = HttpOrigin::parse(current)?;
    let authority_end = authority_end(current)?;
    let base_authority = &current[..authority_end];
    if location.contains("://") {
        let scheme = location.split("://").next()?.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        return Some(location.to_owned());
    }
    if let Some(rest) = location.strip_prefix("//") {
        return Some(format!("{}://{rest}", origin.scheme));
    }
    if has_non_http_scheme(location) {
        return None;
    }
    if location.starts_with('/') {
        return Some(format!("{base_authority}{location}"));
    }
    let current_no_fragment = current.split('#').next().unwrap_or(current);
    let current_no_query = current_no_fragment
        .split('?')
        .next()
        .unwrap_or(current_no_fragment);
    if location.starts_with('?') {
        return Some(format!("{current_no_query}{location}"));
    }
    let dir_end = current_no_query
        .rfind('/')
        .filter(|idx| *idx >= authority_end)
        .map(|idx| idx + 1)
        .unwrap_or(current_no_query.len());
    Some(format!("{}{location}", &current_no_query[..dir_end]))
}

/// Performs a GET that attaches `auth` only while the request stays on the
/// origin of `url`.
///
/// Redirects are followed manually. Once a redirect changes scheme, host, or
/// port, the credential header is dropped and stays dropped for the rest of
/// the chain, even if a later hop returns to the original origin. HTTP error
/// statuses are returned to the caller instead of raised.
pub fn get_with_scoped_auth(
    agent: &ureq::Agent,
    url: &str,
    headers: &[(&str, &str)],
    auth: &ScopedAuthHeader,
    timeout: Option<Duration>,
) -> Result<ScopedAuthResponse, String> {
    let issued_origin =
        HttpOrigin::parse(url).ok_or_else(|| "request URL is not an HTTP(S) URL".to_owned())?;
    let mut current = url.to_owned();
    let mut auth_allowed = true;
    let mut redirects = 0usize;
    loop {
        let origin = HttpOrigin::parse(&current)
            .ok_or_else(|| "redirect target is not an HTTP(S) URL".to_owned())?;
        let send_auth = auth_allowed && origin == issued_origin;
        let mut builder = agent
            .get(&current)
            .config()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(timeout)
            .build();
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        if send_auth {
            builder = builder.header(auth.name, auth.value.as_str());
        }
        // ureq errors can mention the URL but never request header values.
        let mut response = builder.call().map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        if is_redirect_status(status) {
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
                .ok_or_else(|| format!("redirect (HTTP {status}) is missing a Location header"))?;
            let next = resolve_redirect_target(&current, &location)
                .ok_or_else(|| format!("redirect (HTTP {status}) target is not an HTTP(S) URL"))?;
            redirects += 1;
            if redirects > MAX_AUTH_REDIRECTS {
                return Err(format!("exceeded {MAX_AUTH_REDIRECTS} redirects"));
            }
            if HttpOrigin::parse(&next).as_ref() != Some(&issued_origin) {
                auth_allowed = false;
            }
            current = next;
            continue;
        }
        let headers = response.headers().clone();
        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|error| error.to_string())?;
        return Ok(ScopedAuthResponse {
            status,
            headers,
            body,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_resolution_handles_relative_locations() {
        let current = "https://gitlab.example.org/api/v4/projects/a/releases";
        assert_eq!(
            resolve_redirect_target(current, "/api/v4/x").as_deref(),
            Some("https://gitlab.example.org/api/v4/x")
        );
        assert_eq!(
            resolve_redirect_target(current, "next").as_deref(),
            Some("https://gitlab.example.org/api/v4/projects/a/next")
        );
        assert_eq!(
            resolve_redirect_target(current, "//cdn.example.org/a").as_deref(),
            Some("https://cdn.example.org/a")
        );
        assert_eq!(
            resolve_redirect_target(current, "http://cdn.example.org/a").as_deref(),
            Some("http://cdn.example.org/a")
        );
        assert_eq!(resolve_redirect_target(current, "ftp://x/a"), None);
        assert_eq!(resolve_redirect_target(current, ""), None);
    }

    #[test]
    fn origin_compares_scheme_host_and_port() {
        assert_eq!(
            HttpOrigin::parse("https://API.github.com/x"),
            HttpOrigin::parse("https://api.github.com:443/y")
        );
        assert_ne!(
            HttpOrigin::parse("https://api.github.com/x"),
            HttpOrigin::parse("http://api.github.com/x")
        );
        assert_ne!(
            HttpOrigin::parse("http://127.0.0.1:1/x"),
            HttpOrigin::parse("http://127.0.0.1:2/x")
        );
    }

    #[test]
    fn debug_output_redacts_credential() {
        let header = ScopedAuthHeader::new("Authorization", "Bearer super-secret".to_owned());
        assert!(!format!("{header:?}").contains("super-secret"));
    }
}
