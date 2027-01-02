//! GitLab Commit provider constants and legacy hub identity.
//!
//! Fetching, caching, parsing, and candidate selection policy live in
//! `crates/getter-core/src/luaclass/gitlab_commit.lua`.

pub const GITLAB_COMMIT_PROVIDER_ID: &str = "gitlab-commit";
/// Legacy UpgradeAll hub UUID for GitLab commit checks.
pub const GITLAB_COMMIT_LEGACY_HUB_UUID: &str = "0aacd531-ebac-44d4-92da-5dfcb70e4592";

pub fn matches_gitlab_commit_legacy_hub(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case(GITLAB_COMMIT_LEGACY_HUB_UUID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_legacy_hub_uuid_case_insensitively() {
        assert!(matches_gitlab_commit_legacy_hub(
            "0AACD531-EBAC-44D4-92DA-5DFCB70E4592"
        ));
        assert!(!matches_gitlab_commit_legacy_hub(
            "00000000-0000-0000-0000-000000000000"
        ));
    }
}
