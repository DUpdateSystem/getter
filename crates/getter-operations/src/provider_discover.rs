//! Provider discovery operations such as PAT-authenticated starred repositories
//! for GitHub and GitLab.
//!
//! Credentials are read from the host `SecretStore` registered for `data_dir`
//! (`github.pat` / `gitlab.private_token`). Requests use origin-scoped direct
//! HTTP (skipping mirrors) via `provider_secrets::get_with_scoped_auth`. Tokens
//! are never logged, cached, or returned in responses or errors.

use crate::http_agent::getter_http_agent;
use crate::provider_secrets::{
    self, get_with_scoped_auth, ScopedAuthHeader, CODEBERG_TOKEN_SECRET_REF,
    GITEA_TOKEN_SECRET_REF, GITHUB_PAT_SECRET_REF, GITLAB_PRIVATE_TOKEN_SECRET_REF,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";
pub const DEFAULT_GITLAB_HOST: &str = "https://gitlab.com";
pub const DEFAULT_CODEBERG_HOST: &str = "https://codeberg.org";
pub const DEFAULT_PER_PAGE: u32 = 30;
pub const MAX_PER_PAGE: u32 = 100;

/// JSON-RPC error code for upstream discovery HTTP/transport errors.
pub const DISCOVER_UPSTREAM_ERROR_CODE: i64 = -32020;
/// JSON-RPC error code when the upstream provider returns HTTP 429.
pub const DISCOVER_RATE_LIMITED_CODE: i64 = -32029;

const DISCOVER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarredRepoItem {
    pub name: String,
    pub full_name: String,
    pub owner: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub html_url: String,
    pub stars: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub is_private: bool,
    pub coordinate: String,
    pub source_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarredReposResponse {
    pub provider_id: String,
    /// `"ok"` or `"needs_auth"`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub secret_ref: String,
    pub page: u32,
    pub per_page: u32,
    pub has_more: bool,
    pub items: Vec<StarredRepoItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoverError {
    InvalidParams(String),
    RateLimited(String),
    Upstream(String),
}

impl std::fmt::Display for DiscoverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(msg) | Self::RateLimited(msg) | Self::Upstream(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for DiscoverError {}

#[derive(Debug, Clone)]
pub struct ListStarredOptions {
    pub provider_id: String,
    pub page: u32,
    pub per_page: u32,
    /// Optional GitLab host (e.g. `https://gitlab.example.com` or `gitlab.example.com`).
    pub host: Option<String>,
    /// Optional API base URL override (used for tests or custom API endpoints).
    pub api_base_url: Option<String>,
}

fn secret_ref_for_provider(provider_id: &str) -> Result<&'static str, DiscoverError> {
    match provider_id {
        "github" => Ok(GITHUB_PAT_SECRET_REF),
        "gitlab" => Ok(GITLAB_PRIVATE_TOKEN_SECRET_REF),
        "codeberg" => Ok(CODEBERG_TOKEN_SECRET_REF),
        "gitea" | "forgejo" => Ok(GITEA_TOKEN_SECRET_REF),
        other => Err(DiscoverError::InvalidParams(format!(
            "unsupported provider_id for starred repositories: '{other}' (expected 'github', 'gitlab', 'codeberg', 'gitea', or 'forgejo')"
        ))),
    }
}

fn parse_gitea_starred_items(
    body: &str,
    provider_id: &str,
    web_base: &str,
) -> Result<Vec<StarredRepoItem>, DiscoverError> {
    let parsed: Value = serde_json::from_str(body).map_err(|e| {
        DiscoverError::Upstream(format!("failed to parse {provider_id} starred JSON: {e}"))
    })?;
    let arr = parsed.as_array().ok_or_else(|| {
        DiscoverError::Upstream(format!(
            "{provider_id} starred response was not a JSON array"
        ))
    })?;
    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let full_name = entry
            .get("full_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(full_name) = full_name else {
            continue;
        };
        let (fallback_owner, fallback_repo) = split_full_name(full_name);
        let owner = entry
            .get("owner")
            .and_then(|o| o.get("login").or_else(|| o.get("username")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_owner);
        let repo = entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_repo);
        let html_url = entry
            .get("html_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}/{full_name}", web_base.trim_end_matches('/')));
        let description = entry
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let language = entry
            .get("language")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let updated_at = entry
            .get("updated_at")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let stars = entry
            .get("stars_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let is_private = entry
            .get("private")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        items.push(StarredRepoItem {
            name: repo.clone(),
            full_name: full_name.to_owned(),
            owner,
            repo,
            description,
            source_url: html_url.clone(),
            html_url,
            stars,
            language,
            updated_at,
            is_private,
            coordinate: format!("{provider_id}:{full_name}"),
        });
    }
    Ok(items)
}

fn normalize_http_base(raw: &str, default_base: &str) -> Result<String, DiscoverError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(default_base.to_owned());
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let uri: ureq::http::Uri = with_scheme
        .parse()
        .map_err(|_| DiscoverError::InvalidParams(format!("invalid host URL: '{trimmed}'")))?;
    let scheme = uri
        .scheme_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if scheme != "http" && scheme != "https" {
        return Err(DiscoverError::InvalidParams(format!(
            "host URL must use http or https: '{trimmed}'"
        )));
    }
    if uri.host().unwrap_or("").trim().is_empty() {
        return Err(DiscoverError::InvalidParams(format!(
            "host URL is missing a host: '{trimmed}'"
        )));
    }
    Ok(with_scheme)
}

fn link_header_has_next(headers: &ureq::http::HeaderMap) -> bool {
    headers
        .get("link")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|link| {
            link.split(',')
                .any(|part| part.contains("rel=\"next\"") || part.contains("rel=next"))
        })
}

fn gitlab_next_page_present(headers: &ureq::http::HeaderMap) -> bool {
    headers
        .get("x-next-page")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|next| !next.is_empty() && next != "0")
}

fn split_full_name(full_name: &str) -> (String, String) {
    if let Some((owner, repo)) = full_name.rsplit_once('/') {
        (owner.to_owned(), repo.to_owned())
    } else {
        (String::new(), full_name.to_owned())
    }
}

fn parse_github_starred_items(body: &str) -> Result<Vec<StarredRepoItem>, DiscoverError> {
    let parsed: Value = serde_json::from_str(body).map_err(|e| {
        DiscoverError::Upstream(format!("failed to parse GitHub starred JSON: {e}"))
    })?;
    let arr = parsed.as_array().ok_or_else(|| {
        DiscoverError::Upstream("GitHub starred response was not a JSON array".to_owned())
    })?;
    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let full_name = entry
            .get("full_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(full_name) = full_name else {
            continue;
        };
        let (fallback_owner, fallback_repo) = split_full_name(full_name);
        let owner = entry
            .get("owner")
            .and_then(|o| o.get("login"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_owner);
        let repo = entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_repo);
        let html_url = entry
            .get("html_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("https://github.com/{full_name}"));
        let description = entry
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let language = entry
            .get("language")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let updated_at = entry
            .get("pushed_at")
            .or_else(|| entry.get("updated_at"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let stars = entry
            .get("stargazers_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let is_private = entry
            .get("private")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        items.push(StarredRepoItem {
            name: repo.clone(),
            full_name: full_name.to_owned(),
            owner,
            repo,
            description,
            source_url: html_url.clone(),
            html_url,
            stars,
            language,
            updated_at,
            is_private,
            coordinate: format!("github:{full_name}"),
        });
    }
    Ok(items)
}

fn parse_gitlab_starred_items(
    body: &str,
    web_base: &str,
) -> Result<Vec<StarredRepoItem>, DiscoverError> {
    let parsed: Value = serde_json::from_str(body).map_err(|e| {
        DiscoverError::Upstream(format!("failed to parse GitLab starred JSON: {e}"))
    })?;
    let arr = parsed.as_array().ok_or_else(|| {
        DiscoverError::Upstream("GitLab starred response was not a JSON array".to_owned())
    })?;
    let mut items = Vec::with_capacity(arr.len());
    for entry in arr {
        let full_name = entry
            .get("path_with_namespace")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(full_name) = full_name else {
            continue;
        };
        let (fallback_owner, fallback_repo) = split_full_name(full_name);
        let owner = entry
            .get("namespace")
            .and_then(|ns| ns.get("full_path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_owner);
        let repo = entry
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_repo);
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| repo.clone());
        let html_url = entry
            .get("web_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}/{full_name}", web_base.trim_end_matches('/')));
        let description = entry
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let updated_at = entry
            .get("last_activity_at")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let stars = entry.get("star_count").and_then(Value::as_u64).unwrap_or(0);
        let is_private = entry
            .get("visibility")
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case("private"));
        items.push(StarredRepoItem {
            name,
            full_name: full_name.to_owned(),
            owner,
            repo,
            description,
            source_url: html_url.clone(),
            html_url,
            stars,
            language: None,
            updated_at,
            is_private,
            coordinate: format!("gitlab:{full_name}"),
        });
    }
    Ok(items)
}

/// Lists PAT-authenticated starred repositories for `github` or `gitlab`.
pub fn list_starred_repositories(
    data_dir: &Path,
    options: &ListStarredOptions,
) -> Result<StarredReposResponse, DiscoverError> {
    let provider_id = options.provider_id.trim().to_ascii_lowercase();
    let secret_ref = secret_ref_for_provider(&provider_id)?;
    let page = options.page.max(1);
    let per_page = options.per_page.clamp(1, MAX_PER_PAGE);

    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    let Some(token) = provider_secrets::lookup_secret(Some(data_dir), secret_ref) else {
        return Ok(StarredReposResponse {
            provider_id,
            status: "needs_auth".to_owned(),
            auth_reason: Some("missing_secret".to_owned()),
            http_status: None,
            secret_ref: secret_ref.to_owned(),
            page,
            per_page,
            has_more: false,
            items: Vec::new(),
        });
    };

    let agent = getter_http_agent(Some(DISCOVER_TIMEOUT));
    let (url, headers, auth, gitlab_web_base): (
        String,
        Vec<(&'static str, &'static str)>,
        ScopedAuthHeader,
        String,
    ) = if provider_id == "github" {
        let base = match options.api_base_url.as_deref() {
            Some(override_base) => normalize_http_base(override_base, DEFAULT_GITHUB_API_BASE_URL)?,
            None => DEFAULT_GITHUB_API_BASE_URL.to_owned(),
        };
        let url = format!(
            "{base}/user/starred?per_page={per_page}&page={page}&sort=updated&direction=desc"
        );
        (
            url,
            vec![
                ("Accept", "application/vnd.github+json"),
                ("X-GitHub-Api-Version", "2022-11-28"),
                ("User-Agent", "getter/1.0"),
            ],
            ScopedAuthHeader::new("Authorization", format!("Bearer {token}")),
            String::new(),
        )
    } else if matches!(provider_id.as_str(), "codeberg" | "gitea" | "forgejo") {
        let web_base = match options.host.as_deref() {
            Some(host) => normalize_http_base(host, DEFAULT_CODEBERG_HOST)?,
            None => DEFAULT_CODEBERG_HOST.to_owned(),
        };
        let api_base = match options.api_base_url.as_deref() {
            Some(override_base) => {
                normalize_http_base(override_base, &format!("{web_base}/api/v1"))?
            }
            None => format!("{web_base}/api/v1"),
        };
        let url = format!("{api_base}/user/starred?page={page}&limit={per_page}");
        (
            url,
            vec![("Accept", "application/json"), ("User-Agent", "getter/1.0")],
            ScopedAuthHeader::new("Authorization", format!("token {token}")),
            web_base,
        )
    } else {
        let web_base = match options.host.as_deref() {
            Some(host) => normalize_http_base(host, DEFAULT_GITLAB_HOST)?,
            None => DEFAULT_GITLAB_HOST.to_owned(),
        };
        let api_base = match options.api_base_url.as_deref() {
            Some(override_base) => {
                normalize_http_base(override_base, &format!("{web_base}/api/v4"))?
            }
            None => format!("{web_base}/api/v4"),
        };
        let url = format!(
            "{api_base}/projects?starred=true&per_page={per_page}&page={page}&order_by=last_activity_at&sort=desc"
        );
        (
            url,
            vec![("Accept", "application/json"), ("User-Agent", "getter/1.0")],
            ScopedAuthHeader::new("PRIVATE-TOKEN", token),
            web_base,
        )
    };

    let response = get_with_scoped_auth(&agent, &url, &headers, &auth, Some(DISCOVER_TIMEOUT))
        .map_err(|err| {
            DiscoverError::Upstream(format!(
                "failed to fetch {provider_id} starred repositories: {err}"
            ))
        })?;

    match response.status {
        200..=299 => {
            let (items, has_more) = if provider_id == "github" {
                let items = parse_github_starred_items(&response.body)?;
                let has_more =
                    link_header_has_next(&response.headers) || items.len() == per_page as usize;
                (items, has_more)
            } else if matches!(provider_id.as_str(), "codeberg" | "gitea" | "forgejo") {
                let items =
                    parse_gitea_starred_items(&response.body, &provider_id, &gitlab_web_base)?;
                let has_more =
                    link_header_has_next(&response.headers) || items.len() == per_page as usize;
                (items, has_more)
            } else {
                let items = parse_gitlab_starred_items(&response.body, &gitlab_web_base)?;
                let has_more =
                    gitlab_next_page_present(&response.headers) || items.len() == per_page as usize;
                (items, has_more)
            };
            Ok(StarredReposResponse {
                provider_id,
                status: "ok".to_owned(),
                auth_reason: None,
                http_status: Some(response.status),
                secret_ref: secret_ref.to_owned(),
                page,
                per_page,
                has_more,
                items,
            })
        }
        401 | 403 => Ok(StarredReposResponse {
            provider_id,
            status: "needs_auth".to_owned(),
            auth_reason: Some(
                if response.status == 401 {
                    "unauthorized"
                } else {
                    "forbidden"
                }
                .to_owned(),
            ),
            http_status: Some(response.status),
            secret_ref: secret_ref.to_owned(),
            page,
            per_page,
            has_more: false,
            items: Vec::new(),
        }),
        429 => Err(DiscoverError::RateLimited(format!(
            "{provider_id} rate limit reached (HTTP 429)"
        ))),
        status => Err(DiscoverError::Upstream(format!(
            "{provider_id} starred repositories request failed (HTTP {status})"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInspectionResponse {
    pub provider_id: String,
    /// `"ok"` or `"needs_auth"`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub secret_ref: String,
    /// `"fine_grained"`, `"classic"`, or `"gitlab_pat"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_name: Option<String>,
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starred_repos_access: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit_remaining: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InspectTokenOptions {
    pub provider_id: String,
    /// Optional GitLab host (e.g. `https://gitlab.example.com`).
    pub host: Option<String>,
    /// Optional API base URL override (used for tests or custom API endpoints).
    pub api_base_url: Option<String>,
}

fn parse_u64_header(headers: &ureq::http::HeaderMap, name: &str) -> Option<u64> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn parse_oauth_scopes_header(headers: &ureq::http::HeaderMap) -> Vec<String> {
    headers
        .get("x-oauth-scopes")
        .and_then(|v| v.to_str().ok())
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Inspects the configured GitHub or GitLab PAT (scopes, capabilities, account,
/// rate limit / expiry) without ever returning or logging the raw token.
pub fn inspect_provider_token(
    data_dir: &Path,
    options: &InspectTokenOptions,
) -> Result<TokenInspectionResponse, DiscoverError> {
    let provider_id = options.provider_id.trim().to_ascii_lowercase();
    let secret_ref = secret_ref_for_provider(&provider_id)?;

    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    let Some(token) = provider_secrets::lookup_secret(Some(data_dir), secret_ref) else {
        return Ok(TokenInspectionResponse {
            provider_id,
            status: "needs_auth".to_owned(),
            auth_reason: Some("missing_secret".to_owned()),
            http_status: None,
            secret_ref: secret_ref.to_owned(),
            token_kind: None,
            account_label: None,
            token_name: None,
            scopes: Vec::new(),
            starred_repos_access: None,
            rate_limit: None,
            rate_limit_remaining: None,
            active: None,
            revoked: None,
            expires_at: None,
        });
    };

    let agent = getter_http_agent(Some(DISCOVER_TIMEOUT));
    if provider_id == "github" {
        let token_kind = if token.starts_with("github_pat_") {
            "fine_grained"
        } else {
            "classic"
        }
        .to_owned();
        let base = match options.api_base_url.as_deref() {
            Some(override_base) => normalize_http_base(override_base, DEFAULT_GITHUB_API_BASE_URL)?,
            None => DEFAULT_GITHUB_API_BASE_URL.to_owned(),
        };
        let headers = [
            ("Accept", "application/vnd.github+json"),
            ("X-GitHub-Api-Version", "2022-11-28"),
            ("User-Agent", "getter/1.0"),
        ];
        let auth = ScopedAuthHeader::new("Authorization", format!("Bearer {token}"));

        let user_url = format!("{base}/user");
        let user_resp =
            get_with_scoped_auth(&agent, &user_url, &headers, &auth, Some(DISCOVER_TIMEOUT))
                .map_err(|err| {
                    DiscoverError::Upstream(format!("failed to inspect GitHub token: {err}"))
                })?;

        if user_resp.status == 401 {
            return Ok(TokenInspectionResponse {
                provider_id,
                status: "needs_auth".to_owned(),
                auth_reason: Some("unauthorized".to_owned()),
                http_status: Some(401),
                secret_ref: secret_ref.to_owned(),
                token_kind: Some(token_kind),
                account_label: None,
                token_name: None,
                scopes: Vec::new(),
                starred_repos_access: Some(false),
                rate_limit: parse_u64_header(&user_resp.headers, "x-ratelimit-limit"),
                rate_limit_remaining: parse_u64_header(&user_resp.headers, "x-ratelimit-remaining"),
                active: Some(false),
                revoked: None,
                expires_at: None,
            });
        }
        if user_resp.status == 429 {
            return Err(DiscoverError::RateLimited(
                "github rate limit reached (HTTP 429)".to_owned(),
            ));
        }

        let mut account_label: Option<String> = None;
        let mut scopes = parse_oauth_scopes_header(&user_resp.headers);
        let mut rate_limit = parse_u64_header(&user_resp.headers, "x-ratelimit-limit");
        let mut rate_limit_remaining =
            parse_u64_header(&user_resp.headers, "x-ratelimit-remaining");

        if (200..=299).contains(&user_resp.status) {
            if let Ok(val) = serde_json::from_str::<Value>(&user_resp.body) {
                account_label = val
                    .get("login")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
        } else if user_resp.status != 403 {
            return Err(DiscoverError::Upstream(format!(
                "github token inspection failed (HTTP {})",
                user_resp.status
            )));
        }

        // Probe starred repositories capability so fine-grained PATs (which omit
        // X-OAuth-Scopes and may return 403 on /user) still report concrete access.
        let starred_url = format!("{base}/user/starred?per_page=1");
        let starred_resp = get_with_scoped_auth(
            &agent,
            &starred_url,
            &headers,
            &auth,
            Some(DISCOVER_TIMEOUT),
        )
        .map_err(|err| {
            DiscoverError::Upstream(format!("failed to probe GitHub starred access: {err}"))
        })?;

        if starred_resp.status == 401 {
            return Ok(TokenInspectionResponse {
                provider_id,
                status: "needs_auth".to_owned(),
                auth_reason: Some("unauthorized".to_owned()),
                http_status: Some(401),
                secret_ref: secret_ref.to_owned(),
                token_kind: Some(token_kind),
                account_label,
                token_name: None,
                scopes,
                starred_repos_access: Some(false),
                rate_limit,
                rate_limit_remaining,
                active: Some(false),
                revoked: None,
                expires_at: None,
            });
        }
        if starred_resp.status == 429 {
            return Err(DiscoverError::RateLimited(
                "github rate limit reached (HTTP 429)".to_owned(),
            ));
        }

        if scopes.is_empty() {
            scopes = parse_oauth_scopes_header(&starred_resp.headers);
        }
        rate_limit =
            rate_limit.or_else(|| parse_u64_header(&starred_resp.headers, "x-ratelimit-limit"));
        rate_limit_remaining = rate_limit_remaining
            .or_else(|| parse_u64_header(&starred_resp.headers, "x-ratelimit-remaining"));

        let starred_ok = (200..=299).contains(&starred_resp.status);
        let user_ok = (200..=299).contains(&user_resp.status);

        if !user_ok && !starred_ok && user_resp.status == 403 && starred_resp.status == 403 {
            return Ok(TokenInspectionResponse {
                provider_id,
                status: "needs_auth".to_owned(),
                auth_reason: Some("forbidden".to_owned()),
                http_status: Some(403),
                secret_ref: secret_ref.to_owned(),
                token_kind: Some(token_kind),
                account_label: None,
                token_name: None,
                scopes,
                starred_repos_access: Some(false),
                rate_limit,
                rate_limit_remaining,
                active: Some(true),
                revoked: None,
                expires_at: None,
            });
        }

        return Ok(TokenInspectionResponse {
            provider_id,
            status: "ok".to_owned(),
            auth_reason: None,
            http_status: Some(if user_ok {
                user_resp.status
            } else {
                starred_resp.status
            }),
            secret_ref: secret_ref.to_owned(),
            token_kind: Some(token_kind),
            account_label,
            token_name: None,
            scopes,
            starred_repos_access: Some(starred_ok),
            rate_limit,
            rate_limit_remaining,
            active: Some(true),
            revoked: None,
            expires_at: None,
        });
    }

    if matches!(provider_id.as_str(), "codeberg" | "gitea" | "forgejo") {
        let web_base = match options.host.as_deref() {
            Some(host) => normalize_http_base(host, DEFAULT_CODEBERG_HOST)?,
            None => DEFAULT_CODEBERG_HOST.to_owned(),
        };
        let api_base = match options.api_base_url.as_deref() {
            Some(override_base) => {
                normalize_http_base(override_base, &format!("{web_base}/api/v1"))?
            }
            None => format!("{web_base}/api/v1"),
        };
        let headers = [("Accept", "application/json"), ("User-Agent", "getter/1.0")];
        let auth = ScopedAuthHeader::new("Authorization", format!("token {token}"));
        let user_url = format!("{api_base}/user");
        let user_resp =
            get_with_scoped_auth(&agent, &user_url, &headers, &auth, Some(DISCOVER_TIMEOUT))
                .map_err(|err| {
                    DiscoverError::Upstream(format!("failed to inspect {provider_id} token: {err}"))
                })?;
        if user_resp.status == 401 || user_resp.status == 403 {
            return Ok(TokenInspectionResponse {
                provider_id,
                status: "needs_auth".to_owned(),
                auth_reason: Some(
                    if user_resp.status == 401 {
                        "unauthorized"
                    } else {
                        "forbidden"
                    }
                    .to_owned(),
                ),
                http_status: Some(user_resp.status),
                secret_ref: secret_ref.to_owned(),
                token_kind: Some("gitea_pat".to_owned()),
                account_label: None,
                token_name: None,
                scopes: Vec::new(),
                starred_repos_access: Some(false),
                rate_limit: None,
                rate_limit_remaining: None,
                active: Some(false),
                revoked: None,
                expires_at: None,
            });
        }
        if user_resp.status == 429 {
            return Err(DiscoverError::RateLimited(format!(
                "{provider_id} rate limit reached (HTTP 429)"
            )));
        }
        let account_label = if (200..=299).contains(&user_resp.status) {
            serde_json::from_str::<Value>(&user_resp.body)
                .ok()
                .and_then(|v| {
                    v.get("login")
                        .or_else(|| v.get("username"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
        } else {
            return Err(DiscoverError::Upstream(format!(
                "{provider_id} token inspection failed (HTTP {})",
                user_resp.status
            )));
        };
        let starred_url = format!("{api_base}/user/starred?page=1&limit=1");
        let starred_ok = get_with_scoped_auth(
            &agent,
            &starred_url,
            &headers,
            &auth,
            Some(DISCOVER_TIMEOUT),
        )
        .ok()
        .is_some_and(|r| (200..=299).contains(&r.status));
        return Ok(TokenInspectionResponse {
            provider_id,
            status: "ok".to_owned(),
            auth_reason: None,
            http_status: Some(user_resp.status),
            secret_ref: secret_ref.to_owned(),
            token_kind: Some("gitea_pat".to_owned()),
            account_label,
            token_name: None,
            scopes: Vec::new(),
            starred_repos_access: Some(starred_ok),
            rate_limit: None,
            rate_limit_remaining: None,
            active: Some(true),
            revoked: Some(false),
            expires_at: None,
        });
    }

    // GitLab: GET /api/v4/personal_access_tokens/self
    let web_base = match options.host.as_deref() {
        Some(host) => normalize_http_base(host, DEFAULT_GITLAB_HOST)?,
        None => DEFAULT_GITLAB_HOST.to_owned(),
    };
    let api_base = match options.api_base_url.as_deref() {
        Some(override_base) => normalize_http_base(override_base, &format!("{web_base}/api/v4"))?,
        None => format!("{web_base}/api/v4"),
    };
    let url = format!("{api_base}/personal_access_tokens/self");
    let headers = [("Accept", "application/json"), ("User-Agent", "getter/1.0")];
    let auth = ScopedAuthHeader::new("PRIVATE-TOKEN", token);
    let response = get_with_scoped_auth(&agent, &url, &headers, &auth, Some(DISCOVER_TIMEOUT))
        .map_err(|err| DiscoverError::Upstream(format!("failed to inspect GitLab token: {err}")))?;

    match response.status {
        200..=299 => {
            let val: Value = serde_json::from_str(&response.body).map_err(|e| {
                DiscoverError::Upstream(format!("failed to parse GitLab token JSON: {e}"))
            })?;
            let token_name = val
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let scopes: Vec<String> = val
                .get("scopes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let active = val.get("active").and_then(Value::as_bool);
            let revoked = val.get("revoked").and_then(Value::as_bool);
            let expires_at = val
                .get("expires_at")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let starred_repos_access = Some(scopes.iter().any(|s| s == "read_api" || s == "api"));
            Ok(TokenInspectionResponse {
                provider_id,
                status: "ok".to_owned(),
                auth_reason: None,
                http_status: Some(response.status),
                secret_ref: secret_ref.to_owned(),
                token_kind: Some("gitlab_pat".to_owned()),
                account_label: token_name.clone(),
                token_name,
                scopes,
                starred_repos_access,
                rate_limit: None,
                rate_limit_remaining: None,
                active,
                revoked,
                expires_at,
            })
        }
        401 | 403 => Ok(TokenInspectionResponse {
            provider_id,
            status: "needs_auth".to_owned(),
            auth_reason: Some(
                if response.status == 401 {
                    "unauthorized"
                } else {
                    "forbidden"
                }
                .to_owned(),
            ),
            http_status: Some(response.status),
            secret_ref: secret_ref.to_owned(),
            token_kind: Some("gitlab_pat".to_owned()),
            account_label: None,
            token_name: None,
            scopes: Vec::new(),
            starred_repos_access: Some(false),
            rate_limit: None,
            rate_limit_remaining: None,
            active: Some(false),
            revoked: None,
            expires_at: None,
        }),
        429 => Err(DiscoverError::RateLimited(
            "gitlab rate limit reached (HTTP 429)".to_owned(),
        )),
        status => Err(DiscoverError::Upstream(format!(
            "gitlab token inspection failed (HTTP {status})"
        ))),
    }
}

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": { "code": code, "message": message },
    })
    .to_string()
}

/// Dispatches `provider.discover.*` JSON-RPC requests.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_error(None, -32700, "invalid JSON-RPC request");
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "provider.discover.starred" => {
            let Some(provider_id) = params
                .get("provider_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return rpc_error(id, -32602, "missing or invalid string param 'provider_id'");
            };
            let page = params
                .get("page")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(1);
            let per_page = params
                .get("per_page")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(DEFAULT_PER_PAGE);
            let host = params
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let api_base_url = params
                .get("api_base_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let options = ListStarredOptions {
                provider_id: provider_id.to_owned(),
                page,
                per_page,
                host,
                api_base_url,
            };
            match list_starred_repositories(data_dir, &options) {
                Ok(resp) => rpc_result(id, serde_json::to_value(resp).unwrap_or(Value::Null)),
                Err(DiscoverError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
                Err(DiscoverError::RateLimited(msg)) => {
                    rpc_error(id, DISCOVER_RATE_LIMITED_CODE, &msg)
                }
                Err(DiscoverError::Upstream(msg)) => {
                    rpc_error(id, DISCOVER_UPSTREAM_ERROR_CODE, &msg)
                }
            }
        }
        "provider.discover.inspect_token" => {
            let Some(provider_id) = params
                .get("provider_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return rpc_error(id, -32602, "missing or invalid string param 'provider_id'");
            };
            let host = params
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let api_base_url = params
                .get("api_base_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let options = InspectTokenOptions {
                provider_id: provider_id.to_owned(),
                host,
                api_base_url,
            };
            match inspect_provider_token(data_dir, &options) {
                Ok(resp) => rpc_result(id, serde_json::to_value(resp).unwrap_or(Value::Null)),
                Err(DiscoverError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
                Err(DiscoverError::RateLimited(msg)) => {
                    rpc_error(id, DISCOVER_RATE_LIMITED_CODE, &msg)
                }
                Err(DiscoverError::Upstream(msg)) => {
                    rpc_error(id, DISCOVER_UPSTREAM_ERROR_CODE, &msg)
                }
            }
        }
        _ => rpc_error(id, -32601, &format!("method not found: {method}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_core::provider_setup::{InMemorySecretStore, SecretStore};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    fn spawn_mock_server(
        status: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let status = status.to_owned();
        let headers: Vec<(String, String)> = extra_headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let body = body.to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = tx.send(req);
            let mut resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("\r\n");
            resp.push_str(&body);
            let _ = stream.write_all(resp.as_bytes());
        });
        (format!("http://{addr}"), rx)
    }

    #[test]
    fn missing_secret_returns_needs_auth_for_github_and_gitlab() {
        let dir = tempfile::tempdir().unwrap();
        provider_secrets::register_secret_store_for_data_dir(
            dir.path(),
            Arc::new(InMemorySecretStore::new()),
        );

        let gh = list_starred_repositories(
            dir.path(),
            &ListStarredOptions {
                provider_id: "github".to_owned(),
                page: 1,
                per_page: 20,
                host: None,
                api_base_url: None,
            },
        )
        .unwrap();
        assert_eq!(gh.status, "needs_auth");
        assert_eq!(gh.auth_reason.as_deref(), Some("missing_secret"));
        assert_eq!(gh.secret_ref, "github.pat");
        assert!(gh.items.is_empty());

        let gl = list_starred_repositories(
            dir.path(),
            &ListStarredOptions {
                provider_id: "gitlab".to_owned(),
                page: 1,
                per_page: 20,
                host: None,
                api_base_url: None,
            },
        )
        .unwrap();
        assert_eq!(gl.status, "needs_auth");
        assert_eq!(gl.auth_reason.as_deref(), Some("missing_secret"));
        assert_eq!(gl.secret_ref, "gitlab.private_token");
        assert!(gl.items.is_empty());
    }

    #[test]
    fn github_starred_sends_bearer_token_and_parses_repos() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store.put("github.pat", "ghp_test_secret_123").unwrap();
        provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

        let body = json!([
            {
                "name": "UpgradeAll",
                "full_name": "DUpdateSystem/UpgradeAll",
                "owner": { "login": "DUpdateSystem" },
                "description": "App updater",
                "html_url": "https://github.com/DUpdateSystem/UpgradeAll",
                "stargazers_count": 4200,
                "language": "Rust",
                "pushed_at": "2026-12-30T10:00:00Z",
                "private": false
            }
        ])
        .to_string();
        let (base_url, rx) = spawn_mock_server(
            "200 OK",
            &[(
                "Link",
                "<https://api.github.com/user/starred?page=2>; rel=\"next\"",
            )],
            &body,
        );

        let resp = list_starred_repositories(
            dir.path(),
            &ListStarredOptions {
                provider_id: "github".to_owned(),
                page: 1,
                per_page: 10,
                host: None,
                api_base_url: Some(base_url),
            },
        )
        .unwrap();

        let raw_req = rx.recv().unwrap();
        assert!(raw_req
            .starts_with("GET /user/starred?per_page=10&page=1&sort=updated&direction=desc "));
        assert!(raw_req
            .to_ascii_lowercase()
            .contains("authorization: bearer ghp_test_secret_123"));
        assert!(raw_req
            .to_ascii_lowercase()
            .contains("accept: application/vnd.github+json"));

        assert_eq!(resp.status, "ok");
        assert!(resp.has_more);
        assert_eq!(resp.items.len(), 1);
        let item = &resp.items[0];
        assert_eq!(item.full_name, "DUpdateSystem/UpgradeAll");
        assert_eq!(item.owner, "DUpdateSystem");
        assert_eq!(item.repo, "UpgradeAll");
        assert_eq!(item.stars, 4200);
        assert_eq!(item.language.as_deref(), Some("Rust"));
        assert_eq!(item.coordinate, "github:DUpdateSystem/UpgradeAll");
    }

    #[test]
    fn gitlab_starred_sends_private_token_and_parses_projects() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store
            .put("gitlab.private_token", "glpat_test_secret_456")
            .unwrap();
        provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

        let body = json!([
            {
                "name": "Aurora Store",
                "path": "AuroraStore",
                "path_with_namespace": "AuroraOSS/AuroraStore",
                "namespace": { "full_path": "AuroraOSS" },
                "description": "FOSS Google Play client",
                "web_url": "https://gitlab.com/AuroraOSS/AuroraStore",
                "star_count": 999,
                "last_activity_at": "2026-12-29T08:00:00Z",
                "visibility": "public"
            }
        ])
        .to_string();
        let (base_url, rx) = spawn_mock_server("200 OK", &[("x-next-page", "2")], &body);

        let resp = list_starred_repositories(
            dir.path(),
            &ListStarredOptions {
                provider_id: "gitlab".to_owned(),
                page: 1,
                per_page: 25,
                host: Some("https://gitlab.com".to_owned()),
                api_base_url: Some(base_url),
            },
        )
        .unwrap();

        let raw_req = rx.recv().unwrap();
        assert!(raw_req.starts_with(
            "GET /projects?starred=true&per_page=25&page=1&order_by=last_activity_at&sort=desc "
        ));
        assert!(raw_req
            .to_ascii_lowercase()
            .contains("private-token: glpat_test_secret_456"));

        assert_eq!(resp.status, "ok");
        assert!(resp.has_more);
        assert_eq!(resp.items.len(), 1);
        let item = &resp.items[0];
        assert_eq!(item.name, "Aurora Store");
        assert_eq!(item.full_name, "AuroraOSS/AuroraStore");
        assert_eq!(item.owner, "AuroraOSS");
        assert_eq!(item.repo, "AuroraStore");
        assert_eq!(item.stars, 999);
        assert_eq!(item.coordinate, "gitlab:AuroraOSS/AuroraStore");
    }

    #[test]
    fn unauthorized_status_returns_needs_auth_without_leaking_token() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store.put("github.pat", "ghp_super_secret_token").unwrap();
        provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

        let (base_url, _rx) =
            spawn_mock_server("401 Unauthorized", &[], r#"{"message":"Bad credentials"}"#);
        let resp_str = crate::handle_json_rpc_at(
            dir.path(),
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "provider.discover.starred",
                "params": {
                    "provider_id": "github",
                    "api_base_url": base_url
                }
            })
            .to_string(),
        );
        assert!(!resp_str.contains("ghp_super_secret_token"));
        let val: Value = serde_json::from_str(&resp_str).unwrap();
        assert_eq!(val["result"]["status"], "needs_auth");
        assert_eq!(val["result"]["auth_reason"], "unauthorized");
        assert_eq!(val["result"]["http_status"], 401);
    }

    #[test]
    fn unsupported_provider_returns_invalid_params() {
        let dir = tempfile::tempdir().unwrap();
        let resp_str = crate::handle_json_rpc_at(
            dir.path(),
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "provider.discover.starred",
                "params": { "provider_id": "fdroid" }
            })
            .to_string(),
        );
        let val: Value = serde_json::from_str(&resp_str).unwrap();
        assert_eq!(val["error"]["code"], -32602);
    }

    struct MockHttpResponse {
        status: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    fn mock_resp(status: &str, headers: &[(&str, &str)], body: &str) -> MockHttpResponse {
        MockHttpResponse {
            status: status.to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: body.to_owned(),
        }
    }

    fn spawn_multi_mock_server(
        responses: Vec<MockHttpResponse>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            for MockHttpResponse {
                status,
                headers,
                body,
            } in responses
            {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = tx.send(req);
                let mut resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                resp.push_str(&body);
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (format!("http://{addr}"), rx)
    }

    #[test]
    fn inspect_github_classic_token_reports_scopes_and_rate_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store.put("github.pat", "ghp_classic_secret_xyz").unwrap();
        provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

        let (base_url, rx) = spawn_multi_mock_server(vec![
            mock_resp(
                "200 OK",
                &[
                    ("X-OAuth-Scopes", "public_repo, read:user"),
                    ("X-RateLimit-Limit", "5000"),
                    ("X-RateLimit-Remaining", "4992"),
                ],
                r#"{"login":"xz-dev"}"#,
            ),
            mock_resp("200 OK", &[], r#"[]"#),
        ]);

        let resp_str = crate::handle_json_rpc_at(
            dir.path(),
            &json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "provider.discover.inspect_token",
                "params": {
                    "provider_id": "github",
                    "api_base_url": base_url
                }
            })
            .to_string(),
        );
        assert!(!resp_str.contains("ghp_classic_secret_xyz"));
        let val: Value = serde_json::from_str(&resp_str).unwrap();
        let res = &val["result"];
        assert_eq!(res["status"], "ok");
        assert_eq!(res["token_kind"], "classic");
        assert_eq!(res["account_label"], "xz-dev");
        assert_eq!(res["scopes"], json!(["public_repo", "read:user"]));
        assert_eq!(res["starred_repos_access"], true);
        assert_eq!(res["rate_limit"], 5000);
        assert_eq!(res["rate_limit_remaining"], 4992);
        let req1 = rx.recv().unwrap();
        let req2 = rx.recv().unwrap();
        assert!(req1.starts_with("GET /user "));
        assert!(req2.starts_with("GET /user/starred?per_page=1 "));
    }

    #[test]
    fn inspect_github_fine_grained_token_with_starring_only_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store
            .put("github.pat", "github_pat_minimal_starring")
            .unwrap();
        provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

        let (base_url, _rx) = spawn_multi_mock_server(vec![
            mock_resp(
                "403 Forbidden",
                &[
                    ("X-RateLimit-Limit", "5000"),
                    ("X-RateLimit-Remaining", "4999"),
                ],
                r#"{"message":"Resource not accessible by personal access token"}"#,
            ),
            mock_resp("200 OK", &[], r#"[]"#),
        ]);

        let resp = inspect_provider_token(
            dir.path(),
            &InspectTokenOptions {
                provider_id: "github".to_owned(),
                host: None,
                api_base_url: Some(base_url),
            },
        )
        .unwrap();
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.token_kind.as_deref(), Some("fine_grained"));
        assert_eq!(resp.starred_repos_access, Some(true));
        assert_eq!(resp.rate_limit, Some(5000));
    }

    #[test]
    fn inspect_gitlab_token_reports_scopes_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        store
            .put("gitlab.private_token", "glpat_secret_inspect")
            .unwrap();
        provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

        let (base_url, rx) = spawn_mock_server(
            "200 OK",
            &[],
            r#"{"name":"UpgradeAll","scopes":["read_api"],"active":true,"revoked":false,"expires_at":"2027-12-31"}"#,
        );

        let resp_str = crate::handle_json_rpc_at(
            dir.path(),
            &json!({
                "jsonrpc": "2.0",
                "id": 22,
                "method": "provider.discover.inspect_token",
                "params": {
                    "provider_id": "gitlab",
                    "api_base_url": base_url
                }
            })
            .to_string(),
        );
        assert!(!resp_str.contains("glpat_secret_inspect"));
        let val: Value = serde_json::from_str(&resp_str).unwrap();
        let res = &val["result"];
        assert_eq!(res["status"], "ok");
        assert_eq!(res["token_kind"], "gitlab_pat");
        assert_eq!(res["token_name"], "UpgradeAll");
        assert_eq!(res["scopes"], json!(["read_api"]));
        assert_eq!(res["starred_repos_access"], true);
        assert_eq!(res["active"], true);
        assert_eq!(res["revoked"], false);
        assert_eq!(res["expires_at"], "2027-12-31");
        let raw_req = rx.recv().unwrap();
        assert!(raw_req.starts_with("GET /personal_access_tokens/self "));
    }
}
