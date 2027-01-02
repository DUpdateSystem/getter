//! GitLab release JSON used by the legacy UpgradeAll GitLab hub.

use serde::{Deserialize, Serialize};

pub const GITLAB_PROVIDER_ID: &str = "gitlab";
/// Legacy UpgradeAll hub UUID for GitLab releases.
pub const GITLAB_LEGACY_HUB_UUID: &str = "a84e2fbe-1478-4db5-80ae-75d00454c7eb";
pub const DEFAULT_GITLAB_WEB_BASE_URL: &str = "https://gitlab.com";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitlabRelease {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tag_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub upcoming_release: bool,
    #[serde(default)]
    pub project_id: Option<u64>,
    #[serde(default)]
    pub assets: GitlabAssets,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitlabAssets {
    #[serde(default)]
    pub links: Vec<GitlabReleaseLink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitlabReleaseLink {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub link_type: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum GitlabProviderError {
    #[error("failed to parse GitLab releases JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn parse_gitlab_releases_json(json: &str) -> Result<Vec<GitlabRelease>, GitlabProviderError> {
    Ok(serde_json::from_str(json)?)
}

pub fn matches_gitlab_legacy_hub(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case(GITLAB_LEGACY_HUB_UUID)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
      {
        "name": "1.2",
        "tag_name": "1.2",
        "description": "See [extra.apk](/uploads/aabb/extra.apk)",
        "upcoming_release": false,
        "project_id": 42,
        "assets": {"links": [
          {"name": "app.apk", "url": "https://gitlab.com/group/app/-/releases/1.2/downloads/app.apk", "link_type": "other"}
        ]}
      },
      {"name": "soon", "tag_name": "9.9", "upcoming_release": true, "assets": {"links": [{"name": "nope.apk", "url": "https://example.invalid/nope.apk"}]}}
    ]"#;

    #[test]
    fn parses_gitlab_releases_json_into_provider_facts() {
        let releases = parse_gitlab_releases_json(FIXTURE).unwrap();
        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].tag_name.as_deref(), Some("1.2"));
        assert!(!releases[0].upcoming_release);
        assert_eq!(releases[0].assets.links.len(), 1);
        assert!(releases[1].upcoming_release);
    }

    #[test]
    fn legacy_hub_uuid_match_is_case_insensitive() {
        assert!(matches_gitlab_legacy_hub(
            "A84E2FBE-1478-4DB5-80AE-75D00454C7EB"
        ));
        assert!(!matches_gitlab_legacy_hub(
            "fd9b2602-62c5-4d55-bd1e-0d6537714ca0"
        ));
    }
}
