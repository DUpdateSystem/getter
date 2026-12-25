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
    gitlab_release_update_candidates, parse_gitlab_releases_json, GitlabRelease,
    DEFAULT_GITLAB_WEB_BASE_URL, GITLAB_LEGACY_HUB_UUID, GITLAB_PROVIDER_ID,
};
use getter_storage::{CacheDb, StorageError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

pub const GITLAB_RELEASES_CACHE_VERSION: &str = "gitlab-releases-v1";
pub const DEFAULT_GITLAB_API_BASE_URL: &str = "https://gitlab.com/api/v4";
const GITLAB_RELEASE_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(30);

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
}

pub struct UreqGitlabReleaseTransport {
    agent: ureq::Agent,
}

impl Default for UreqGitlabReleaseTransport {
    fn default() -> Self {
        Self {
            agent: getter_http_agent(Some(GITLAB_RELEASE_TRANSPORT_TIMEOUT)),
        }
    }
}

impl GitlabReleaseTransport for UreqGitlabReleaseTransport {
    fn fetch_releases(&self, url: &str) -> Result<String, String> {
        self.agent
            .get(url)
            .header("User-Agent", "UpgradeAll-getter")
            .call()
            .map_err(|error| format!("GitLab releases request failed: {error}"))?
            .body_mut()
            .read_to_string()
            .map_err(|error| format!("GitLab releases read failed: {error}"))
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
    gitlab_releases_json_with_transport(db, request_json, &UreqGitlabReleaseTransport::default())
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
    let candidates = gitlab_release_update_candidates(&result.releases, &web_base_url);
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
