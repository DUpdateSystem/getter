//! LSPosed module repository (`modules.json`) used by the legacy hub.

use getter_core::{UpdateArtifact, UpdateCandidate};
use serde::{Deserialize, Serialize};

pub const LSPOSED_PROVIDER_ID: &str = "lsposed";
/// Legacy UpgradeAll hub UUID for the LSPosed module repository.
pub const LSPOSED_LEGACY_HUB_UUID: &str = "401e6259-2eab-46f0-8e8a-d2bfafedf5bf";
pub const LSPOSED_MODULES_URL: &str = "https://modules.lsposed.org/modules.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsposedModule {
    pub name: String,
    #[serde(default)]
    pub releases: Vec<LsposedRelease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsposedRelease {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, rename = "tagName")]
    pub tag_name: Option<String>,
    #[serde(default, rename = "descriptionHTML")]
    pub description_html: Option<String>,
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
}

#[derive(Debug, thiserror::Error)]
pub enum LsposedProviderError {
    #[error("failed to parse LSPosed modules JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn parse_lsposed_modules_json(json: &str) -> Result<Vec<LsposedModule>, LsposedProviderError> {
    Ok(serde_json::from_str(json)?)
}

pub fn lsposed_module<'a>(
    modules: &'a [LsposedModule],
    package_name: &str,
) -> Option<&'a LsposedModule> {
    modules.iter().find(|module| module.name == package_name)
}

pub fn lsposed_update_candidates(module: &LsposedModule) -> Vec<UpdateCandidate> {
    module
        .releases
        .iter()
        .filter_map(lsposed_update_candidate)
        .collect()
}

fn lsposed_update_candidate(release: &LsposedRelease) -> Option<UpdateCandidate> {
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
        .filter_map(|asset| {
            let url = asset.download_url.as_deref()?.to_owned();
            let name = asset
                .name
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or("module.apk")
                .to_owned();
            Some(UpdateArtifact {
                name: name.clone(),
                url,
                content_type: asset
                    .content_type
                    .clone()
                    .or_else(|| Some("application/vnd.android.package-archive".to_owned())),
                file_name: Some(name),
                sha256: None,
                size: None,
            })
        })
        .collect::<Vec<_>>();
    if artifacts.is_empty() {
        return None;
    }
    Some(UpdateCandidate {
        version,
        version_code: None,
        changelog: release.description_html.clone(),
        channel: None,
        source: Some(LSPOSED_PROVIDER_ID.to_owned()),
        artifacts,
        install: None,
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
      "releases": [{
        "name": "1.4",
        "tagName": "v1.4",
        "descriptionHTML": "notes",
        "releaseAssets": [{
          "name": "mod.apk",
          "contentType": "application/vnd.android.package-archive",
          "downloadUrl": "https://example.invalid/mod.apk"
        }]
      }]
    }]"#;

    #[test]
    fn finds_module_and_builds_candidates() {
        let modules = parse_lsposed_modules_json(FIXTURE).unwrap();
        assert!(lsposed_module(&modules, "missing").is_none());
        let module = lsposed_module(&modules, "com.example.module").unwrap();
        let candidates = lsposed_update_candidates(module);
        assert_eq!(candidates[0].version, "1.4");
        assert_eq!(
            candidates[0].artifacts[0].url,
            "https://example.invalid/mod.apk"
        );
        assert!(matches_lsposed_legacy_hub(
            "401E6259-2EAB-46F0-8E8A-D2BFAFEDF5BF"
        ));
    }
}
