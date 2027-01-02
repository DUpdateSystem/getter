//! Latest GitLab commit, the legacy "Gitlab Commit" hub.

use getter_core::{UpdateArtifact, UpdateCandidate};
use serde::{Deserialize, Serialize};

pub const GITLAB_COMMIT_PROVIDER_ID: &str = "gitlab-commit";
/// Legacy UpgradeAll hub UUID for GitLab commit checks.
pub const GITLAB_COMMIT_LEGACY_HUB_UUID: &str = "0aacd531-ebac-44d4-92da-5dfcb70e4592";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitlabCommit {
    pub id: String,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub committed_date: Option<String>,
    #[serde(default)]
    pub web_url: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum GitlabCommitError {
    #[error("failed to parse GitLab commits JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("GitLab commit id is empty")]
    EmptyId,
}

pub fn parse_gitlab_commits_json(json: &str) -> Result<Vec<GitlabCommit>, GitlabCommitError> {
    Ok(serde_json::from_str(json)?)
}

pub fn gitlab_commit_update_candidate(
    commit: &GitlabCommit,
) -> Result<UpdateCandidate, GitlabCommitError> {
    let revision = commit.id.trim();
    if revision.is_empty() {
        return Err(GitlabCommitError::EmptyId);
    }
    let version = commit
        .short_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(revision)
        .to_owned();
    let name = format!("{version}.commit");
    Ok(UpdateCandidate {
        version,
        version_code: None,
        changelog: commit.message.clone().or(commit.title.clone()),
        channel: Some("commit".to_owned()),
        source: Some(GITLAB_COMMIT_PROVIDER_ID.to_owned()),
        artifacts: vec![UpdateArtifact {
            name: name.clone(),
            url: commit.web_url.clone().unwrap_or_default(),
            content_type: Some("text/html".to_owned()),
            file_name: Some(name),
            sha256: Some(revision.to_owned()),
            checksum_url: None,
            size: None,
            manual_only: false,
        }],
        install: None,
        depends: Vec::new(),
    })
}

pub fn matches_gitlab_commit_legacy_hub(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case(GITLAB_COMMIT_LEGACY_HUB_UUID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_commit_uses_short_id_as_version() {
        let commits = parse_gitlab_commits_json(
            r#"[{"id":"abcdef1234567890","short_id":"abcdef12","title":"fix","committed_date":"2026-01-01T00:00:00.000Z","web_url":"https://gitlab.com/g/r/-/commit/abcdef1234567890"}]"#,
        )
        .unwrap();
        let candidate = gitlab_commit_update_candidate(&commits[0]).unwrap();
        assert_eq!(candidate.version, "abcdef12");
        assert_eq!(
            candidate.artifacts[0].sha256.as_deref(),
            Some("abcdef1234567890")
        );
        assert!(matches_gitlab_commit_legacy_hub(
            "0AACD531-EBAC-44D4-92DA-5DFCB70E4592"
        ));
    }
}
