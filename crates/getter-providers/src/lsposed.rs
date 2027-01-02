//! LSPosed module repository (`modules.json`) used by the legacy hub.

use getter_core::{UpdateArtifact, UpdateCandidate};
use serde::{Deserialize, Serialize};

pub const LSPOSED_PROVIDER_ID: &str = "lsposed";
/// Legacy UpgradeAll hub UUID for the LSPosed module repository.
pub const LSPOSED_LEGACY_HUB_UUID: &str = "401e6259-2eab-46f0-8e8a-d2bfafedf5bf";
/// Canonical catalog published by the LSPosed modules site.
pub const LSPOSED_MODULES_URL: &str = "https://modules.lsposed.org/modules.json";
/// Official public JSON mirror (GitHub Pages of `Xposed-Modules-Repo/modules`,
/// served on `backup.modules.lsposed.org`). It lags production by about a week.
pub const LSPOSED_BACKUP_MODULES_URL: &str = "https://backup.modules.lsposed.org/modules.json";
pub const LSPOSED_OFFICIAL_ENDPOINT_ID: &str = "official";
pub const LSPOSED_BACKUP_ENDPOINT_ID: &str = "backup";
pub const LSPOSED_CUSTOM_ENDPOINT_ID: &str = "custom";

const APK_CONTENT_TYPE: &str = "application/vnd.android.package-archive";

/// A built-in or custom `modules.json` location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsposedEndpoint {
    pub endpoint_id: String,
    pub modules_url: String,
}

impl LsposedEndpoint {
    pub fn official() -> Self {
        Self {
            endpoint_id: LSPOSED_OFFICIAL_ENDPOINT_ID.to_owned(),
            modules_url: LSPOSED_MODULES_URL.to_owned(),
        }
    }

    pub fn backup() -> Self {
        Self {
            endpoint_id: LSPOSED_BACKUP_ENDPOINT_ID.to_owned(),
            modules_url: LSPOSED_BACKUP_MODULES_URL.to_owned(),
        }
    }

    /// True when this is the canonical catalog, which may fall back to the mirror.
    pub fn is_official(&self) -> bool {
        self.endpoint_id == LSPOSED_OFFICIAL_ENDPOINT_ID
    }
}

/// Resolves `endpoint_id` (`official`, `backup`) and/or a custom `modules_url`.
///
/// A custom URL that equals a built-in URL keeps that built-in endpoint id.
pub fn resolve_lsposed_endpoint(
    endpoint_id: Option<&str>,
    modules_url: Option<&str>,
) -> Result<LsposedEndpoint, String> {
    let modules_url = modules_url.map(str::trim).filter(|value| !value.is_empty());
    let endpoint_id = endpoint_id.map(str::trim).filter(|value| !value.is_empty());
    if let Some(url) = modules_url {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(format!(
                "LSPosed modules_url '{url}' must be an http(s) URL"
            ));
        }
        let builtin = match url {
            LSPOSED_MODULES_URL => Some(LsposedEndpoint::official()),
            LSPOSED_BACKUP_MODULES_URL => Some(LsposedEndpoint::backup()),
            _ => None,
        };
        if let Some(endpoint_id) = endpoint_id {
            let expected = builtin
                .as_ref()
                .map(|endpoint| endpoint.endpoint_id.as_str())
                .unwrap_or(LSPOSED_CUSTOM_ENDPOINT_ID);
            if endpoint_id != expected {
                return Err(format!(
                    "LSPosed endpoint_id '{endpoint_id}' does not match modules_url '{url}'"
                ));
            }
        }
        return Ok(builtin.unwrap_or_else(|| LsposedEndpoint {
            endpoint_id: LSPOSED_CUSTOM_ENDPOINT_ID.to_owned(),
            modules_url: url.to_owned(),
        }));
    }
    match endpoint_id {
        None | Some(LSPOSED_OFFICIAL_ENDPOINT_ID) => Ok(LsposedEndpoint::official()),
        Some(LSPOSED_BACKUP_ENDPOINT_ID) => Ok(LsposedEndpoint::backup()),
        Some(other) => Err(format!("LSPosed endpoint_id '{other}' is not installed")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsposedModule {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, rename = "homepageUrl")]
    pub homepage_url: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub hide: bool,
    #[serde(default)]
    pub releases: Vec<LsposedRelease>,
    #[serde(default, rename = "betaReleases")]
    pub beta_releases: Vec<LsposedRelease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsposedRelease {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, rename = "tagName")]
    pub tag_name: Option<String>,
    #[serde(default, rename = "descriptionHTML")]
    pub description_html: Option<String>,
    #[serde(default, rename = "publishedAt")]
    pub published_at: Option<String>,
    #[serde(default, rename = "isPrerelease")]
    pub is_prerelease: bool,
    #[serde(default, rename = "isDraft")]
    pub is_draft: bool,
    #[serde(default, rename = "releaseAssets")]
    pub release_assets: Vec<LsposedAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsposedAsset {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, rename = "contentType")]
    pub content_type: Option<String>,
    #[serde(default, rename = "downloadUrl")]
    pub download_url: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LsposedCandidateOptions {
    /// Include prereleases and the separate `betaReleases` list.
    pub include_prereleases: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum LsposedProviderError {
    #[error("failed to parse LSPosed modules JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("LSPosed modules JSON must be an array of modules")]
    NotAnArray,
}

pub fn parse_lsposed_modules_json(json: &str) -> Result<Vec<LsposedModule>, LsposedProviderError> {
    let value: serde_json::Value = serde_json::from_str(json)?;
    if !value.is_array() {
        return Err(LsposedProviderError::NotAnArray);
    }
    Ok(serde_json::from_value(value)?)
}

/// Finds a listed module by Android package name. Hidden modules are treated as
/// not listed, matching the repository website.
pub fn lsposed_module<'a>(
    modules: &'a [LsposedModule],
    package_name: &str,
) -> Option<&'a LsposedModule> {
    modules
        .iter()
        .find(|module| module.name == package_name && !module.hide)
}

pub fn lsposed_update_candidates(module: &LsposedModule) -> Vec<UpdateCandidate> {
    lsposed_update_candidates_with_options(module, LsposedCandidateOptions::default())
}

pub fn lsposed_update_candidates_with_options(
    module: &LsposedModule,
    options: LsposedCandidateOptions,
) -> Vec<UpdateCandidate> {
    if module.hide {
        return Vec::new();
    }
    let mut releases = module
        .releases
        .iter()
        .map(|release| (release, false))
        .collect::<Vec<_>>();
    if options.include_prereleases {
        releases.extend(module.beta_releases.iter().map(|release| (release, true)));
    }
    let mut candidates = releases
        .into_iter()
        .filter(|(release, beta)| {
            !release.is_draft && (options.include_prereleases || !(release.is_prerelease || *beta))
        })
        .filter_map(|(release, beta)| lsposed_update_candidate(release, beta))
        .collect::<Vec<_>>();
    // Newest first; releases without a publish time keep catalog order at the end.
    candidates.sort_by(|left, right| right.1.cmp(&left.1));
    candidates
        .into_iter()
        .map(|(candidate, _)| candidate)
        .collect()
}

fn lsposed_update_candidate(
    release: &LsposedRelease,
    beta: bool,
) -> Option<(UpdateCandidate, String)> {
    let version = release
        .name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .or(release
            .tag_name
            .as_deref()
            .filter(|value| !value.trim().is_empty()))?
        .to_owned();
    let artifacts = release
        .release_assets
        .iter()
        .filter_map(lsposed_apk_artifact)
        .collect::<Vec<_>>();
    if artifacts.is_empty() {
        return None;
    }
    let prerelease = beta || release.is_prerelease;
    Some((
        UpdateCandidate {
            version,
            version_code: None,
            changelog: release.description_html.clone(),
            channel: prerelease.then(|| "prerelease".to_owned()),
            source: Some(LSPOSED_PROVIDER_ID.to_owned()),
            artifacts,
            install: None,
            depends: Vec::new(),
        },
        release.published_at.clone().unwrap_or_default(),
    ))
}

/// Keeps APK assets only; releases also carry checksums, source archives, and notes.
fn lsposed_apk_artifact(asset: &LsposedAsset) -> Option<UpdateArtifact> {
    let url = asset
        .download_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())?
        .to_owned();
    let name = asset
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let is_apk = name.is_some_and(|name| name.to_ascii_lowercase().ends_with(".apk"))
        || asset
            .content_type
            .as_deref()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(APK_CONTENT_TYPE))
        || url
            .split(['?', '#'])
            .next()
            .is_some_and(|path| path.to_ascii_lowercase().ends_with(".apk"));
    if !is_apk {
        return None;
    }
    let name = name.unwrap_or("module.apk").to_owned();
    Some(UpdateArtifact {
        name: name.clone(),
        url,
        content_type: asset
            .content_type
            .clone()
            .or_else(|| Some(APK_CONTENT_TYPE.to_owned())),
        file_name: Some(name),
        sha256: None,
        checksum_url: None,
        size: asset.size,
        manual_only: false,
    })
}

pub fn matches_lsposed_legacy_hub(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case(LSPOSED_LEGACY_HUB_UUID)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[{
      "name": "com.example.module",
      "description": "Example",
      "homepageUrl": "https://example.invalid/",
      "hide": false,
      "releases": [{
        "name": "1.4",
        "tagName": "v1.4",
        "descriptionHTML": "notes",
        "publishedAt": "2026-01-02T00:00:00Z",
        "isPrerelease": false,
        "isDraft": false,
        "releaseAssets": [{
          "name": "mod.apk",
          "contentType": "application/vnd.android.package-archive",
          "downloadUrl": "https://example.invalid/mod.apk",
          "size": 4242
        }, {
          "name": "mod.apk.sha256",
          "contentType": "text/plain",
          "downloadUrl": "https://example.invalid/mod.apk.sha256",
          "size": 64
        }]
      }, {
        "name": "",
        "tagName": "1.5-beta",
        "publishedAt": "2026-02-02T00:00:00Z",
        "isPrerelease": true,
        "releaseAssets": [{"name": "beta.apk", "downloadUrl": "https://example.invalid/beta.apk"}]
      }, {
        "name": "1.6-draft",
        "isDraft": true,
        "releaseAssets": [{"name": "draft.apk", "downloadUrl": "https://example.invalid/draft.apk"}]
      }],
      "betaReleases": [{
        "name": "1.7-beta",
        "publishedAt": "2026-03-02T00:00:00Z",
        "isPrerelease": true,
        "releaseAssets": [{"name": "b.apk", "downloadUrl": "https://example.invalid/b.apk"}]
      }]
    }, {
      "name": "com.example.hidden",
      "hide": true,
      "releases": [{"name": "1.0", "releaseAssets": [{"name": "h.apk", "downloadUrl": "https://example.invalid/h.apk"}]}]
    }]"#;

    #[test]
    fn finds_module_and_builds_candidates() {
        let modules = parse_lsposed_modules_json(FIXTURE).unwrap();
        assert!(lsposed_module(&modules, "missing").is_none());
        let module = lsposed_module(&modules, "com.example.module").unwrap();
        assert_eq!(module.description.as_deref(), Some("Example"));
        let candidates = lsposed_update_candidates(module);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].version, "1.4");
        assert_eq!(candidates[0].artifacts.len(), 1);
        assert_eq!(
            candidates[0].artifacts[0].url,
            "https://example.invalid/mod.apk"
        );
        assert_eq!(candidates[0].artifacts[0].size, Some(4242));
        assert_eq!(candidates[0].changelog.as_deref(), Some("notes"));
        assert!(matches_lsposed_legacy_hub(
            "401E6259-2EAB-46F0-8E8A-D2BFAFEDF5BF"
        ));
    }

    #[test]
    fn prereleases_are_opt_in_and_drafts_and_hidden_modules_are_skipped() {
        let modules = parse_lsposed_modules_json(FIXTURE).unwrap();
        let module = lsposed_module(&modules, "com.example.module").unwrap();
        let candidates = lsposed_update_candidates_with_options(
            module,
            LsposedCandidateOptions {
                include_prereleases: true,
            },
        );
        let versions = candidates
            .iter()
            .map(|candidate| candidate.version.as_str())
            .collect::<Vec<_>>();
        assert_eq!(versions, ["1.7-beta", "1.5-beta", "1.4"]);
        assert_eq!(candidates[0].channel.as_deref(), Some("prerelease"));
        assert_eq!(candidates[2].channel, None);
        assert!(lsposed_module(&modules, "com.example.hidden").is_none());
    }

    #[test]
    fn rejects_non_array_catalogs_and_resolves_endpoints() {
        assert!(matches!(
            parse_lsposed_modules_json("<html>403</html>"),
            Err(LsposedProviderError::Json(_))
        ));
        assert!(matches!(
            parse_lsposed_modules_json("{}"),
            Err(LsposedProviderError::NotAnArray)
        ));
        assert_eq!(
            resolve_lsposed_endpoint(None, None).unwrap(),
            LsposedEndpoint::official()
        );
        assert_eq!(
            resolve_lsposed_endpoint(Some("backup"), None).unwrap(),
            LsposedEndpoint::backup()
        );
        let custom =
            resolve_lsposed_endpoint(None, Some("https://mirror.example/modules.json")).unwrap();
        assert_eq!(custom.endpoint_id, LSPOSED_CUSTOM_ENDPOINT_ID);
        assert!(resolve_lsposed_endpoint(Some("mirror"), None).is_err());
        assert!(resolve_lsposed_endpoint(None, Some("file:///etc/passwd")).is_err());
        assert!(resolve_lsposed_endpoint(Some("backup"), Some(LSPOSED_MODULES_URL)).is_err());
    }
}

#[cfg(test)]
mod repo_fixture_tests {
    use super::*;

    #[test]
    fn parses_repository_modules_json_fixture() {
        let body = include_str!("../../../tests/files/web/lsposed_modules.json");
        let modules = parse_lsposed_modules_json(body).unwrap();
        assert!(modules.len() > 400);
        let with_candidates = modules
            .iter()
            .filter(|module| !lsposed_update_candidates(module).is_empty())
            .count();
        assert!(with_candidates > 300, "{with_candidates}");
        for module in &modules {
            for candidate in lsposed_update_candidates(module) {
                for artifact in &candidate.artifacts {
                    assert!(artifact.url.starts_with("https://"), "{}", artifact.url);
                }
            }
        }
    }
}
