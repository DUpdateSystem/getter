//! GitLab release JSON used by the legacy UpgradeAll GitLab hub.

use getter_core::{UpdateArtifact, UpdateCandidate};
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

pub fn gitlab_release_update_candidates(
    releases: &[GitlabRelease],
    web_base_url: &str,
) -> Vec<UpdateCandidate> {
    releases
        .iter()
        .filter(|release| !release.upcoming_release)
        .filter_map(|release| gitlab_release_update_candidate(release, web_base_url))
        .collect()
}

fn gitlab_release_update_candidate(
    release: &GitlabRelease,
    web_base_url: &str,
) -> Option<UpdateCandidate> {
    let version = release
        .tag_name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .or(release
            .name
            .as_deref()
            .filter(|value| !value.trim().is_empty()))?
        .to_owned();
    let mut artifacts = release
        .assets
        .links
        .iter()
        .filter_map(|link| gitlab_link_artifact(link, release.project_id, web_base_url))
        .collect::<Vec<_>>();
    if let Some(description) = release.description.as_deref() {
        artifacts.extend(markdown_link_artifacts(
            description,
            release.project_id,
            web_base_url,
        ));
    }
    if artifacts.is_empty() {
        return None;
    }
    let checksum_entries: Vec<(String, String)> = artifacts
        .iter()
        .map(|artifact| (artifact.name.clone(), artifact.url.clone()))
        .collect();
    let checksum_refs: Vec<(&str, &str)> = checksum_entries
        .iter()
        .map(|(name, url)| (name.as_str(), url.as_str()))
        .collect();
    for artifact in &mut artifacts {
        if artifact.sha256.is_none() && artifact.checksum_url.is_none() {
            artifact.checksum_url =
                crate::find_companion_checksum_url(&checksum_refs, &artifact.name);
        }
    }
    Some(UpdateCandidate {
        version,
        version_code: None,
        changelog: release.description.clone(),
        channel: None,
        source: Some(GITLAB_PROVIDER_ID.to_owned()),
        artifacts,
        install: None,
        depends: Vec::new(),
    })
}

fn gitlab_link_artifact(
    link: &GitlabReleaseLink,
    project_id: Option<u64>,
    web_base_url: &str,
) -> Option<UpdateArtifact> {
    let url = rewrite_gitlab_upload_url(link.url.as_deref()?, project_id, web_base_url);
    let name = link
        .name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| file_name_from_url(&url))
        .to_owned();
    Some(UpdateArtifact {
        name: name.clone(),
        url,
        // link_type ("package", "other", ...) is not a MIME type.
        content_type: link.content_type.clone().or_else(|| link.mime_type.clone()),
        file_name: Some(name),
        sha256: None,
        checksum_url: None,
        size: None,
        manual_only: false,
    })
}

fn markdown_link_artifacts(
    description: &str,
    project_id: Option<u64>,
    web_base_url: &str,
) -> Vec<UpdateArtifact> {
    let bytes = description.as_bytes();
    let mut artifacts = Vec::new();
    let mut index = 0;
    while index + 4 < bytes.len() {
        if bytes[index] != b'[' {
            index += 1;
            continue;
        }
        let Some(label_end) = bytes[index + 1..].iter().position(|byte| *byte == b']') else {
            break;
        };
        let label_end = index + 1 + label_end;
        if bytes.get(label_end + 1) != Some(&b'(') {
            index += 1;
            continue;
        }
        let Some(url_end) = bytes[label_end + 2..].iter().position(|byte| *byte == b')') else {
            break;
        };
        let url_end = label_end + 2 + url_end;
        let label = &description[index + 1..label_end];
        let raw_url = &description[label_end + 2..url_end];
        if !label.is_empty() && !raw_url.is_empty() {
            let url = rewrite_gitlab_upload_url(raw_url, project_id, web_base_url);
            artifacts.push(UpdateArtifact {
                name: label.to_owned(),
                url,
                content_type: None,
                file_name: Some(label.to_owned()),
                sha256: None,
                checksum_url: None,
                size: None,
                manual_only: false,
            });
        }
        index = url_end + 1;
    }
    artifacts
}

fn rewrite_gitlab_upload_url(url: &str, project_id: Option<u64>, web_base_url: &str) -> String {
    if let Some(project_id) = project_id.filter(|_| url.starts_with("/uploads/")) {
        format!(
            "{}/-/project/{project_id}{url}",
            web_base_url.trim_end_matches('/')
        )
    } else {
        url.to_owned()
    }
}

fn file_name_from_url(url: &str) -> &str {
    url.rsplit('/')
        .next()
        .filter(|value| !value.is_empty())
        .unwrap_or(url)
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
    fn parses_release_links_and_rewrites_upload_urls() {
        let releases = parse_gitlab_releases_json(FIXTURE).unwrap();
        let candidates =
            gitlab_release_update_candidates(releases.as_slice(), "https://gitlab.com");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].version, "1.2");
        assert_eq!(candidates[0].source.as_deref(), Some("gitlab"));
        assert_eq!(candidates[0].artifacts[0].name, "app.apk");
        assert_eq!(candidates[0].artifacts[1].name, "extra.apk");
        assert_eq!(
            candidates[0].artifacts[1].url,
            "https://gitlab.com/-/project/42/uploads/aabb/extra.apk"
        );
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
