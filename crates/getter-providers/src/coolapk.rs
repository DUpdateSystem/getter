//! CoolApk (酷安) detail JSON used by the legacy hub.
//!
//! The client token is generated in getter-operations. This module only
//! normalizes the public detail and version-list payloads.

use getter_core::{UpdateArtifact, UpdateCandidate};
use serde::Deserialize;
use serde_json::Value;

pub const COOLAPK_PROVIDER_ID: &str = "coolapk";
/// Legacy UpgradeAll hub UUID for 酷安.
pub const COOLAPK_LEGACY_HUB_UUID: &str = "1c010cc9-cff8-4461-8993-a86cd190d377";
pub const COOLAPK_API_BASE: &str = "https://api2.coolapk.com";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoolapkRelease {
    pub version_name: String,
    pub version_code: Option<i64>,
    pub changelog: Option<String>,
    pub download_url: String,
}

#[derive(Debug, thiserror::Error)]
pub enum CoolapkProviderError {
    #[error("failed to parse CoolApk JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("CoolApk detail is missing {0}")]
    Missing(&'static str),
}

#[derive(Debug, Deserialize)]
struct DetailEnvelope {
    #[serde(default)]
    status: Option<i64>,
    #[serde(default)]
    data: Option<DetailData>,
}

#[derive(Debug, Deserialize)]
struct DetailData {
    id: Value,
    #[serde(default)]
    apkversionname: Option<String>,
    #[serde(default)]
    apkversioncode: Option<i64>,
    #[serde(default)]
    changelog: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HistoryEnvelope {
    #[serde(default)]
    data: Vec<HistoryItem>,
}

#[derive(Debug, Deserialize)]
struct HistoryItem {
    #[serde(default, rename = "versionName")]
    version_name: Option<String>,
    #[serde(default, rename = "versionId")]
    version_id: Option<String>,
    #[serde(default, rename = "versionCode")]
    version_code: Option<i64>,
}

pub fn parse_coolapk_detail(
    package_name: &str,
    json: &str,
) -> Result<Option<CoolapkRelease>, CoolapkProviderError> {
    let envelope: DetailEnvelope = serde_json::from_str(json)?;
    if envelope.status == Some(-2) {
        return Ok(None);
    }
    let data = envelope.data.ok_or(CoolapkProviderError::Missing("data"))?;
    let version_name = data
        .apkversionname
        .filter(|value| !value.trim().is_empty())
        .ok_or(CoolapkProviderError::Missing("apkversionname"))?;
    let aid = match &data.id {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        _ => return Err(CoolapkProviderError::Missing("id")),
    };
    Ok(Some(CoolapkRelease {
        version_name,
        version_code: data.apkversioncode,
        changelog: data.changelog,
        download_url: format!("{COOLAPK_API_BASE}/v6/apk/download?pn={package_name}&aid={aid}"),
    }))
}

pub fn parse_coolapk_history(
    package_name: &str,
    aid: &str,
    json: &str,
) -> Result<Vec<CoolapkRelease>, CoolapkProviderError> {
    let envelope: HistoryEnvelope = serde_json::from_str(json)?;
    Ok(envelope
        .data
        .into_iter()
        .filter_map(|item| {
            let version_name = item.version_name.filter(|value| !value.trim().is_empty())?;
            let version_id = item.version_id.filter(|value| !value.trim().is_empty())?;
            Some(CoolapkRelease {
                version_name,
                version_code: item.version_code,
                changelog: None,
                download_url: format!(
                    "{COOLAPK_API_BASE}/v6/apk/downloadHistory?pn={package_name}&aid={aid}&versionId={version_id}&downloadFrom=coolapk"
                ),
            })
        })
        .collect())
}

pub fn coolapk_update_candidates(releases: &[CoolapkRelease]) -> Vec<UpdateCandidate> {
    releases
        .iter()
        .map(|release| UpdateCandidate {
            version: release.version_name.clone(),
            version_code: release.version_code,
            changelog: release.changelog.clone(),
            channel: None,
            source: Some(COOLAPK_PROVIDER_ID.to_owned()),
            artifacts: vec![UpdateArtifact {
                name: format!("{}.apk", release.version_name),
                url: release.download_url.clone(),
                content_type: Some("application/vnd.android.package-archive".to_owned()),
                file_name: Some(format!("{}.apk", release.version_name)),
                sha256: None,
                size: None,
            }],
            install: None,
        })
        .collect()
}

pub fn matches_coolapk_legacy_hub(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case(COOLAPK_LEGACY_HUB_UUID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_and_history_become_candidates() {
        let detail = r#"{"status":1,"data":{"id":99,"apkversionname":"3.1","apkversioncode":31,"changelog":"now"}}"#;
        let latest = parse_coolapk_detail("com.example", detail)
            .unwrap()
            .unwrap();
        assert!(latest.download_url.contains("pn=com.example&aid=99"));
        let history = parse_coolapk_history(
            "com.example",
            "99",
            r#"{"data":[{"versionName":"3.0","versionId":"7","versionCode":30}]}"#,
        )
        .unwrap();
        let candidates = coolapk_update_candidates(&[latest, history.into_iter().next().unwrap()]);
        assert_eq!(candidates[0].version, "3.1");
        assert_eq!(candidates[0].version_code, Some(31));
        assert_eq!(candidates[1].version, "3.0");
        assert!(matches_coolapk_legacy_hub(
            "1C010CC9-CFF8-4461-8993-A86CD190D377"
        ));
    }

    #[test]
    fn missing_app_is_empty() {
        let missing = parse_coolapk_detail("com.example", r#"{"status":-2}"#).unwrap();
        assert!(missing.is_none());
    }
}
