//! Latest-commit checks for the legacy GitLab Commit hub.

use crate::http_agent::getter_http_agent;
use crate::provider_cache::{
    read_or_refresh_provider_response_with_provenance, source_response_sha512, ProviderCacheMode,
    ProviderCacheOperationError, ProviderCacheRequest, ProviderResponseRefresh,
};
use getter_providers::{
    gitlab_commit_update_candidate, parse_gitlab_commits_json, GitlabCommit,
    GITLAB_COMMIT_LEGACY_HUB_UUID, GITLAB_COMMIT_PROVIDER_ID,
};
use getter_storage::{CacheDb, StorageError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

pub const DEFAULT_GITLAB_API_BASE_URL: &str = "https://gitlab.com/api/v4";
const TIMEOUT: Duration = Duration::from_secs(60);

pub trait GitlabCommitTransport {
    fn fetch_commits(&self, url: &str) -> Result<String, String>;
}

pub struct UreqGitlabCommitTransport {
    agent: ureq::Agent,
    /// Data directory whose registered `SecretStore` may hold
    /// `gitlab.private_token`.
    secret_data_dir: Option<std::path::PathBuf>,
}

impl Default for UreqGitlabCommitTransport {
    fn default() -> Self {
        Self {
            agent: getter_http_agent(Some(TIMEOUT)),
            secret_data_dir: None,
        }
    }
}

impl UreqGitlabCommitTransport {
    /// Binds this transport to the `data_dir` owning `cache`, if file-backed.
    pub fn for_cache_db(cache: &CacheDb) -> Self {
        Self {
            secret_data_dir: crate::provider_secrets::data_dir_for_cache_db(cache),
            ..Self::default()
        }
    }
}

impl GitlabCommitTransport for UreqGitlabCommitTransport {
    fn fetch_commits(&self, url: &str) -> Result<String, String> {
        if let Some(auth) =
            crate::gitlab_releases::gitlab_private_token_header(self.secret_data_dir.as_deref())
        {
            let response = crate::http_agent::retry_idempotent_get_message(TIMEOUT, |timeout| {
                crate::provider_secrets::get_with_scoped_auth(
                    &self.agent,
                    url,
                    &[("User-Agent", "UpgradeAll-getter")],
                    &auth,
                    Some(timeout),
                )
            })
            .map_err(|error| format!("GitLab commits request failed: {error}"))?;
            if !(200..300).contains(&response.status) {
                return Err(format!(
                    "GitLab commits request failed: http status: {}",
                    response.status
                ));
            }
            return Ok(response.body);
        }
        crate::http_agent::retry_idempotent_get_message(TIMEOUT, |timeout| {
            self.agent
                .get(url)
                .config()
                .timeout_global(Some(timeout))
                .build()
                .header("User-Agent", "UpgradeAll-getter")
                .call()
                .map_err(|error| format!("GitLab commits request failed: {error}"))?
                .body_mut()
                .read_to_string()
                .map_err(|error| format!("GitLab commits read failed: {error}"))
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GitlabCommitOperationError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("provider cache error: {0}")]
    Cache(#[from] ProviderCacheOperationError),
    #[error("invalid GitLab commit request: {0}")]
    InvalidRequest(String),
    #[error("{0}")]
    Provider(String),
    #[error("failed to decode cached GitLab commit: {0}")]
    Decode(#[from] serde_json::Error),
}

pub fn gitlab_commit_json(
    db: &CacheDb,
    request_json: &str,
) -> Result<Value, GitlabCommitOperationError> {
    gitlab_commit_json_with_transport(
        db,
        request_json,
        &UreqGitlabCommitTransport::for_cache_db(db),
    )
}

pub fn gitlab_commit_json_with_transport<T>(
    db: &CacheDb,
    request_json: &str,
    transport: &T,
) -> Result<Value, GitlabCommitOperationError>
where
    T: GitlabCommitTransport + ?Sized,
{
    let request: RequestJson = serde_json::from_str(request_json)?;
    let owner = required(&request.owner, "owner")?;
    let repo = required(&request.repo, "repo")?;
    let api = request
        .api_base_url
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GITLAB_API_BASE_URL.to_owned());
    let mut url = format!(
        "{}/projects/{owner}%2F{repo}/repository/commits?per_page=1",
        api.trim_end_matches('/')
    );
    if let Some(git_ref) = request.git_ref.filter(|value| !value.trim().is_empty()) {
        url.push_str("&ref_name=");
        url.push_str(&git_ref);
    }
    let mode = match request.mode.as_deref() {
        Some("force_refresh") => ProviderCacheMode::ForceRefresh,
        Some("use_cached") | None => ProviderCacheMode::UseCached,
        Some(other) => {
            return Err(GitlabCommitOperationError::InvalidRequest(format!(
                "unknown mode '{other}'"
            )))
        }
    };
    let cache_key = format!("{GITLAB_COMMIT_PROVIDER_ID}:commit-v1:{url}");
    let cached = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: GITLAB_COMMIT_PROVIDER_ID,
            mode,
        },
        || {
            let body = request
                .commits_json
                .clone()
                .map(Ok)
                .unwrap_or_else(|| transport.fetch_commits(&url))?;
            let digest = source_response_sha512(body.as_bytes());
            let commits = parse_gitlab_commits_json(&body).map_err(|source| source.to_string())?;
            let latest = commits
                .into_iter()
                .next()
                .ok_or_else(|| "GitLab commit list is empty".to_owned())?;
            Ok(ProviderResponseRefresh {
                response_json: serde_json::to_value(&latest)
                    .map_err(|source| source.to_string())?,
                source_response_sha512: vec![digest],
                freshness_json: json!({}),
            })
        },
    )?;
    let commit: GitlabCommit = serde_json::from_value(cached.response.response_json)?;
    let candidate = gitlab_commit_update_candidate(&commit)
        .map_err(|error| GitlabCommitOperationError::Provider(error.to_string()))?;
    Ok(json!({
        "operation": "gitlab.commit",
        "provider": GITLAB_COMMIT_PROVIDER_ID,
        "legacy_hub_uuid": GITLAB_COMMIT_LEGACY_HUB_UUID,
        "owner": owner,
        "repo": repo,
        "revision": commit.id,
        "candidates": [candidate],
    }))
}

#[derive(Debug, Deserialize)]
struct RequestJson {
    #[serde(default)]
    owner: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    api_base_url: Option<String>,
    #[serde(default, rename = "ref")]
    git_ref: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    commits_json: Option<String>,
}

fn required(value: &str, field: &str) -> Result<String, GitlabCommitOperationError> {
    let value = value.trim();
    if value.is_empty() {
        Err(GitlabCommitOperationError::InvalidRequest(format!(
            "{field} is required"
        )))
    } else {
        Ok(value.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_providers::matches_gitlab_commit_legacy_hub;

    #[test]
    fn fixture_commit_is_cached() {
        let db = CacheDb::open_in_memory().unwrap();
        let body = r#"[{"id":"abcdef1234567890","short_id":"abcdef12","title":"fix","web_url":"https://gitlab.com/g/r/-/commit/abcdef1234567890"}]"#;
        let first = gitlab_commit_json(
            &db,
            &json!({"owner":"g","repo":"r","commits_json": body}).to_string(),
        )
        .unwrap();
        assert_eq!(first["revision"], "abcdef1234567890");
        assert_eq!(first["candidates"][0]["version"], "abcdef12");
        assert!(matches_gitlab_commit_legacy_hub(
            GITLAB_COMMIT_LEGACY_HUB_UUID
        ));
        let second = gitlab_commit_json(&db, &json!({"owner":"g","repo":"r"}).to_string()).unwrap();
        assert_eq!(second["revision"], "abcdef1234567890");
    }
}
