//! GitLab release cache/query operations.
//!
//! Public GitLab projects need no token. A private token, when the host has
//! one, is supplied by the caller and is not stored here.

use crate::http_agent::getter_http_agent;
use crate::provider_cache::{
    read_or_refresh_provider_response_with_provenance, source_response_sha512,
    ProviderCacheDiagnostic, ProviderCacheMode, ProviderCacheOperationError, ProviderCacheRequest,
    ProviderCacheSource, ProviderResponseRefresh,
};
use getter_providers::{
    parse_gitlab_releases_json, GitlabRelease, DEFAULT_GITLAB_WEB_BASE_URL, GITLAB_LEGACY_HUB_UUID,
    GITLAB_PROVIDER_ID,
};
use getter_storage::{CacheDb, StorageError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

pub const GITLAB_RELEASES_CACHE_VERSION: &str = "gitlab-releases-v1";
pub const DEFAULT_GITLAB_API_BASE_URL: &str = "https://gitlab.com/api/v4";
const GITLAB_RELEASE_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(60);

pub use getter_providers::{matches_gitlab_legacy_hub, GITLAB_LEGACY_HUB_UUID as LEGACY_HUB_UUID};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitlabReleaseConfig {
    pub api_base_url: String,
    pub web_base_url: String,
    pub owner: String,
    pub repo: String,
}

impl GitlabReleaseConfig {
    pub fn cache_key(&self) -> String {
        format!(
            "{GITLAB_PROVIDER_ID}:{GITLAB_RELEASES_CACHE_VERSION}:releases:{}/{}/{}",
            self.api_base_url.trim_end_matches('/'),
            self.owner,
            self.repo
        )
    }

    pub fn releases_url(&self) -> String {
        format!(
            "{}/projects/{}/releases",
            self.api_base_url.trim_end_matches('/'),
            encode_gitlab_project_path(&self.owner, &self.repo)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitlabReleaseResult {
    pub config: GitlabReleaseConfig,
    pub cache_key: String,
    pub releases: Vec<GitlabRelease>,
    pub source: ProviderCacheSource,
    pub source_response_sha512: Vec<String>,
    pub provenance_schema_version: Option<String>,
    pub diagnostics: Vec<ProviderCacheDiagnostic>,
}

pub trait GitlabReleaseTransport {
    fn fetch_releases(&self, url: &str) -> Result<String, String>;

    fn is_live_default_transport(&self) -> bool {
        false
    }
}

pub struct UreqGitlabReleaseTransport {
    agent: ureq::Agent,
    /// Data directory whose registered `SecretStore` may hold
    /// `gitlab.private_token`.
    secret_data_dir: Option<std::path::PathBuf>,
}

impl Default for UreqGitlabReleaseTransport {
    fn default() -> Self {
        Self {
            agent: getter_http_agent(Some(GITLAB_RELEASE_TRANSPORT_TIMEOUT)),
            secret_data_dir: None,
        }
    }
}

impl UreqGitlabReleaseTransport {
    /// Binds this transport to the `data_dir` whose setup `SecretStore` holds
    /// an optional `gitlab.private_token`. Without it, requests stay anonymous.
    pub fn with_data_dir(data_dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            secret_data_dir: Some(data_dir.into()),
            ..Self::default()
        }
    }

    /// Binds this transport to the `data_dir` owning `cache`, if file-backed.
    pub fn for_cache_db(cache: &CacheDb) -> Self {
        Self {
            secret_data_dir: crate::provider_secrets::data_dir_for_cache_db(cache),
            ..Self::default()
        }
    }
}

/// Builds the `PRIVATE-TOKEN` header for `data_dir`, if a token is stored.
pub(crate) fn gitlab_private_token_header(
    data_dir: Option<&std::path::Path>,
) -> Option<crate::provider_secrets::ScopedAuthHeader> {
    let token = crate::provider_secrets::lookup_secret(
        data_dir,
        crate::provider_secrets::GITLAB_PRIVATE_TOKEN_SECRET_REF,
    )?;
    Some(crate::provider_secrets::ScopedAuthHeader::new(
        "PRIVATE-TOKEN",
        token,
    ))
}

impl GitlabReleaseTransport for UreqGitlabReleaseTransport {
    fn is_live_default_transport(&self) -> bool {
        true
    }

    fn fetch_releases(&self, url: &str) -> Result<String, String> {
        if let Some(auth) = gitlab_private_token_header(self.secret_data_dir.as_deref()) {
            let response = crate::http_agent::retry_idempotent_get_message(
                GITLAB_RELEASE_TRANSPORT_TIMEOUT,
                |timeout| {
                    crate::provider_secrets::get_with_scoped_auth(
                        &self.agent,
                        url,
                        &[("User-Agent", "UpgradeAll-getter")],
                        &auth,
                        Some(timeout),
                    )
                },
            )
            .map_err(|error| format!("GitLab releases request failed: {error}"))?;
            if !(200..300).contains(&response.status) {
                return Err(format!(
                    "GitLab releases request failed: http status: {}",
                    response.status
                ));
            }
            return Ok(response.body);
        }
        crate::http_agent::retry_idempotent_get_message(
            GITLAB_RELEASE_TRANSPORT_TIMEOUT,
            |timeout| {
                self.agent
                    .get(url)
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .header("User-Agent", "UpgradeAll-getter")
                    .call()
                    .map_err(|error| format!("GitLab releases request failed: {error}"))?
                    .body_mut()
                    .read_to_string()
                    .map_err(|error| format!("GitLab releases read failed: {error}"))
            },
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GitlabReleaseOperationError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("provider cache error: {0}")]
    Cache(#[from] ProviderCacheOperationError),
    #[error("invalid GitLab release request: {0}")]
    InvalidRequest(String),
    #[error("failed to decode cached GitLab releases: {0}")]
    Decode(#[from] serde_json::Error),
    #[error(transparent)]
    Permission(#[from] crate::permissions::PermissionError),
}

pub fn read_or_refresh_gitlab_releases<F>(
    db: &CacheDb,
    config: GitlabReleaseConfig,
    mode: ProviderCacheMode,
    refresh_body: F,
) -> Result<GitlabReleaseResult, GitlabReleaseOperationError>
where
    F: FnOnce() -> Result<String, String>,
{
    let cache_key = config.cache_key();
    let cache_result = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: GITLAB_PROVIDER_ID,
            mode,
        },
        || {
            let body = refresh_body()?;
            let source_digest = source_response_sha512(body.as_bytes());
            let releases =
                parse_gitlab_releases_json(&body).map_err(|source| source.to_string())?;
            let response_json =
                serde_json::to_value(&releases).map_err(|source| source.to_string())?;
            Ok(ProviderResponseRefresh {
                response_json,
                source_response_sha512: vec![source_digest],
                freshness_json: json!({}),
            })
        },
    )?;
    let releases = serde_json::from_value(cache_result.response.response_json)?;
    Ok(GitlabReleaseResult {
        config,
        cache_key,
        releases,
        source: cache_result.source,
        source_response_sha512: cache_result.response.source_response_sha512,
        provenance_schema_version: cache_result.response.provenance_schema_version,
        diagnostics: cache_result.diagnostics,
    })
}

pub fn gitlab_releases_json(
    db: &CacheDb,
    request_json: &str,
) -> Result<Value, GitlabReleaseOperationError> {
    gitlab_releases_json_with_transport(
        db,
        request_json,
        &UreqGitlabReleaseTransport::for_cache_db(db),
    )
}

pub fn gitlab_releases_json_with_transport<T>(
    db: &CacheDb,
    request_json: &str,
    transport: &T,
) -> Result<Value, GitlabReleaseOperationError>
where
    T: GitlabReleaseTransport + ?Sized,
{
    let request: GitlabReleasesJsonRequest = serde_json::from_str(request_json)?;
    let owner = required(&request.owner, "owner")?;
    let repo = required(&request.repo, "repo")?;
    let config = GitlabReleaseConfig {
        api_base_url: nonempty(request.api_base_url)
            .unwrap_or_else(|| DEFAULT_GITLAB_API_BASE_URL.to_owned()),
        web_base_url: nonempty(request.web_base_url)
            .unwrap_or_else(|| DEFAULT_GITLAB_WEB_BASE_URL.to_owned()),
        owner,
        repo,
    };
    let mode = match request.mode.as_deref() {
        Some("force_refresh") => ProviderCacheMode::ForceRefresh,
        Some("use_cached") | None => ProviderCacheMode::UseCached,
        Some(other) => {
            return Err(GitlabReleaseOperationError::InvalidRequest(format!(
                "unknown mode '{other}'"
            )))
        }
    };
    let web_base_url = config.web_base_url.clone();
    let releases_url = config.releases_url();
    let result = if let Some(body) = nonempty(request.releases_json) {
        read_or_refresh_gitlab_releases(db, config, mode, || Ok(body))
    } else {
        {
            crate::permissions::enforce_builtin_before_live_fetch(db, "gitlab")?;
            read_or_refresh_gitlab_releases(db, config, mode, || {
                transport.fetch_releases(&releases_url)
            })
        }
    }?;
    #[cfg(feature = "lua")]
    let candidates = crate::lua_http_host::build_gitlab_release_candidates_via_lua(
        &result.releases,
        &web_base_url,
    )
    .map_err(GitlabReleaseOperationError::InvalidRequest)?;
    #[cfg(not(feature = "lua"))]
    let candidates: Vec<getter_core::UpdateCandidate> = {
        let _ = (&result, &web_base_url);
        return Err(GitlabReleaseOperationError::InvalidRequest(
            "gitlab.releases requires getter-operations built with the 'lua' feature".to_owned(),
        ));
    };
    Ok(json!({
        "operation": "gitlab.releases",
        "provider": GITLAB_PROVIDER_ID,
        "legacy_hub_uuid": GITLAB_LEGACY_HUB_UUID,
        "owner": result.config.owner,
        "repo": result.config.repo,
        "cache_key": result.cache_key,
        "source": format!("{:?}", result.source).to_lowercase(),
        "candidates": candidates,
    }))
}

#[derive(Debug, Deserialize)]
struct GitlabReleasesJsonRequest {
    #[serde(default)]
    owner: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    api_base_url: Option<String>,
    #[serde(default)]
    web_base_url: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    releases_json: Option<String>,
}

/// Percent-encodes `<owner>/<repo>` as one GitLab project path segment, so
/// nested groups (`group/subgroup`) become `%2F`-separated like GitLab expects.
fn encode_gitlab_project_path(owner: &str, repo: &str) -> String {
    let path = format!("{owner}/{repo}");
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn required(value: &str, field: &str) -> Result<String, GitlabReleaseOperationError> {
    let value = value.trim();
    if value.is_empty() {
        Err(GitlabReleaseOperationError::InvalidRequest(format!(
            "{field} is required"
        )))
    } else {
        Ok(value.to_owned())
    }
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|item| !item.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[{"tag_name":"1.2","description":"notes","project_id":7,"assets":{"links":[{"name":"app.apk","url":"https://gitlab.com/g/r/-/releases/1.2/downloads/app.apk","link_type":"other"}]}}]"#;

    #[cfg(feature = "lua")]
    #[test]
    fn fixture_refresh_is_cached_and_maps_legacy_hub() {
        let db = CacheDb::open_in_memory().unwrap();
        let request = json!({
            "owner": "group",
            "repo": "app",
            "releases_json": FIXTURE
        })
        .to_string();
        let first = gitlab_releases_json(&db, &request).unwrap();
        assert_eq!(first["legacy_hub_uuid"], GITLAB_LEGACY_HUB_UUID);
        assert_eq!(first["candidates"][0]["version"], "1.2");
        assert_eq!(first["candidates"][0]["artifacts"][0]["name"], "app.apk");
        let second =
            gitlab_releases_json(&db, &json!({"owner": "group", "repo": "app"}).to_string())
                .unwrap();
        assert_eq!(second["candidates"][0]["version"], "1.2");
        assert!(matches_gitlab_legacy_hub(LEGACY_HUB_UUID));
    }

    #[test]
    fn releases_url_encodes_nested_group_paths() {
        let config = GitlabReleaseConfig {
            api_base_url: "https://gitlab.example.org/api/v4/".to_owned(),
            web_base_url: "https://gitlab.example.org".to_owned(),
            owner: "group/subgroup".to_owned(),
            repo: "app".to_owned(),
        };
        assert_eq!(
            config.releases_url(),
            "https://gitlab.example.org/api/v4/projects/group%2Fsubgroup%2Fapp/releases"
        );
        let simple = GitlabReleaseConfig {
            owner: "AuroraOSS".to_owned(),
            repo: "AuroraStore".to_owned(),
            ..config
        };
        assert_eq!(
            simple.releases_url(),
            "https://gitlab.example.org/api/v4/projects/AuroraOSS%2FAuroraStore/releases"
        );
    }
}

#[cfg(test)]
mod private_token_tests {
    use super::*;
    use crate::provider_secrets::register_secret_store_for_data_dir;
    use getter_core::provider_setup::{InMemorySecretStore, SecretStore};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    const TOKEN: &str = "glpat-secret-value-456";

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

    fn redirect_reply(location: &str) -> String {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    fn has_header(request: &str, name: &str) -> bool {
        request.lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        })
    }

    fn store_with_token() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store.put("gitlab.private_token", TOKEN).unwrap();
        register_secret_store_for_data_dir(dir.path(), store);
        dir
    }

    #[test]
    fn anonymous_gitlab_request_sends_no_private_token() {
        let (base, requests, handle) = serve(vec![ok_reply("[]")]);
        let dir = tempfile::tempdir().unwrap();
        register_secret_store_for_data_dir(dir.path(), Arc::new(InMemorySecretStore::new()));
        let transport = UreqGitlabReleaseTransport::with_data_dir(dir.path());
        let url = format!("{base}/api/v4/projects/g%2Fr/releases");
        assert_eq!(transport.fetch_releases(&url).unwrap(), "[]");
        handle.join().unwrap();
        assert!(!has_header(&requests.lock().unwrap()[0], "private-token"));

        let (base, requests, handle) = serve(vec![ok_reply("[]")]);
        UreqGitlabReleaseTransport::default()
            .fetch_releases(&format!("{base}/api/v4/projects/g%2Fr/releases"))
            .unwrap();
        handle.join().unwrap();
        assert!(!has_header(&requests.lock().unwrap()[0], "private-token"));
    }

    #[test]
    fn stored_gitlab_token_is_sent_as_private_token_on_self_hosted_base() {
        let (base, requests, handle) = serve(vec![ok_reply("[]")]);
        let dir = store_with_token();
        let transport = UreqGitlabReleaseTransport::with_data_dir(dir.path());
        let url = format!("{base}/api/v4/projects/g%2Fr/releases");
        assert_eq!(transport.fetch_releases(&url).unwrap(), "[]");
        handle.join().unwrap();
        let requests = requests.lock().unwrap();
        assert!(requests[0]
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&format!("private-token: {TOKEN}"))));
    }

    type MockReplyBuilder = Box<dyn Fn(&str) -> String + Send>;

    /// Serves replies built lazily from the peer base URL, so two servers can
    /// redirect to each other.
    fn serve_with_peer(
        listener: TcpListener,
        peer: Arc<Mutex<String>>,
        replies: Vec<MockReplyBuilder>,
    ) -> (Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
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
                            if buffer.windows(4).any(|w| {
                                w == b"

"
                            }) {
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
                let peer = peer.lock().unwrap().clone();
                stream.write_all(reply(&peer).as_bytes()).unwrap();
            }
        });
        (requests, handle)
    }

    #[test]
    fn gitlab_cross_host_redirect_strips_private_token_permanently() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", origin_listener.local_addr().unwrap());
        let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cdn = format!("http://{}", cdn_listener.local_addr().unwrap());

        let (origin_requests, origin_handle) = serve_with_peer(
            origin_listener,
            Arc::new(Mutex::new(cdn)),
            vec![
                Box::new(|cdn| redirect_reply(&format!("{cdn}/api/v4/projects/g%2Fr/releases"))),
                Box::new(|_| ok_reply("[]")),
            ],
        );
        let (cdn_requests, cdn_handle) = serve_with_peer(
            cdn_listener,
            Arc::new(Mutex::new(origin.clone())),
            vec![Box::new(|origin| {
                redirect_reply(&format!("{origin}/api/v4/projects/g%2Fr/releases?final=1"))
            })],
        );
        let dir = store_with_token();
        let transport = UreqGitlabReleaseTransport::with_data_dir(dir.path());
        let body = transport
            .fetch_releases(&format!("{origin}/api/v4/projects/g%2Fr/releases"))
            .unwrap();
        assert_eq!(body, "[]");
        origin_handle.join().unwrap();
        cdn_handle.join().unwrap();
        let origin_requests = origin_requests.lock().unwrap();
        let cdn_requests = cdn_requests.lock().unwrap();
        assert_eq!(origin_requests.len(), 2);
        assert!(has_header(&origin_requests[0], "private-token"));
        assert!(!has_header(&cdn_requests[0], "private-token"));
        assert!(!cdn_requests[0].contains(TOKEN));
        // Back on the original origin, the token stays stripped.
        assert!(!has_header(&origin_requests[1], "private-token"));
        assert!(!origin_requests[1].contains(TOKEN));
    }

    #[test]
    fn gitlab_error_messages_do_not_leak_token() {
        let (base, _requests, handle) = serve(vec![
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                .to_owned(),
        ]);
        let dir = store_with_token();
        let transport = UreqGitlabReleaseTransport::with_data_dir(dir.path());
        let error = transport
            .fetch_releases(&format!("{base}/api/v4/projects/g%2Fr/releases"))
            .unwrap_err();
        handle.join().unwrap();
        assert!(error.contains("401"), "{error}");
        assert!(!error.contains(TOKEN));
    }
}
