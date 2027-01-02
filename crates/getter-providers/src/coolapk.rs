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
    /// CoolApk app id (`data.id`), used to build `/v6/apk/download*` URLs.
    pub aid: String,
    /// APK byte length (`apklength`) for the latest detail release, if reported.
    pub size: Option<u64>,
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
    /// Direct APK link. Observed shape (mark.via, 2026-12-26):
    /// `http://imtt.dd.qq.com/.../<APKMD5>.apk?fsname=<pkg>_<ver>.apk&csr=<hex>`.
    /// It carries no `expires`, `auth_key`, `t` or `sign` parameter, and a plain
    /// HEAD/GET without any CoolApk header returned 200 with the APK.
    #[serde(default)]
    apkfile: Option<Value>,
    /// Byte length; CoolApk sends a number, older payloads may send a string.
    #[serde(default)]
    apklength: Option<Value>,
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
    /// CoolApk sends `versionId` as a number (observed 1815631 for mark.via);
    /// older payloads may send a string.
    #[serde(default, rename = "versionId")]
    version_id: Option<Value>,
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
    // Prefer the direct `apkfile` link: `/v6/apk/download` needs the CoolApk
    // client headers and answers HTTP 567 without them, while `apkfile` served
    // the APK to a plain GET. Fall back to the legacy endpoint URL when
    // `apkfile` is missing, blank, or not an absolute http(s) URL.
    let download_url = data
        .apkfile
        .as_ref()
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| is_http_url(value))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!("{COOLAPK_API_BASE}/v6/apk/download?pn={package_name}&aid={aid}")
        });
    Ok(Some(CoolapkRelease {
        version_name,
        version_code: data.apkversioncode,
        changelog: data.changelog,
        download_url,
        aid,
        size: parse_apk_length(data.apklength.as_ref()),
    }))
}

fn is_http_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"));
    match rest {
        Some(rest) => {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            !host.is_empty() && !rest.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

fn parse_apk_length(value: Option<&Value>) -> Option<u64> {
    let length = match value? {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    };
    length.filter(|length| *length > 0)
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
            let version_id = match item.version_id.as_ref()? {
                Value::String(value) => value.trim().to_owned(),
                Value::Number(value) => value.to_string(),
                _ => return None,
            };
            if version_id.is_empty() {
                return None;
            }
            Some(CoolapkRelease {
                version_name,
                version_code: item.version_code,
                changelog: None,
                download_url: format!(
                    "{COOLAPK_API_BASE}/v6/apk/downloadHistory?pn={package_name}&aid={aid}&versionId={version_id}&downloadFrom=coolapk"
                ),
                aid: aid.to_owned(),
                size: None,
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
                // `UpdateArtifact` only models a sha256 digest, so CoolApk's
                // `apkmd5` is intentionally not mapped onto it.
                sha256: None,
                checksum_url: None,
                size: release.size,
                manual_only: false,
            }],
            install: None,
            depends: Vec::new(),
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

    #[test]
    fn detail_prefers_direct_apkfile_and_maps_apklength() {
        let detail = r#"{"data":{"id":14736,"apkversionname":"7.7.0","apkversioncode":20261222,
            "apkfile":"http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e",
            "apkmd5":"d2cad5fcd25cb5f0475e0f2369302bcd","apklength":2707796}}"#;
        let latest = parse_coolapk_detail("mark.via", detail).unwrap().unwrap();
        assert_eq!(
            latest.download_url,
            "http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e"
        );
        assert_eq!(latest.aid, "14736");
        assert_eq!(latest.size, Some(2_707_796));
        let candidates = coolapk_update_candidates(std::slice::from_ref(&latest));
        let artifact = &candidates[0].artifacts[0];
        assert_eq!(artifact.url, latest.download_url);
        assert_eq!(artifact.size, Some(2_707_796));
        // apkmd5 must not be reported as a sha256 digest.
        assert_eq!(artifact.sha256, None);
    }

    #[test]
    fn detail_accepts_https_apkfile_and_string_apklength() {
        let detail = r#"{"data":{"id":"5","apkversionname":"1.0","apkfile":" https://dl.example.com/a.apk ","apklength":"123"}}"#;
        let latest = parse_coolapk_detail("com.example", detail)
            .unwrap()
            .unwrap();
        assert_eq!(latest.download_url, "https://dl.example.com/a.apk");
        assert_eq!(latest.size, Some(123));
    }

    #[test]
    fn detail_falls_back_when_apkfile_is_missing_or_invalid() {
        for apkfile in [
            "",
            r#""apkfile":"","#,
            r#""apkfile":"   ","#,
            r#""apkfile":"/apk/com.example.apk","#,
            r#""apkfile":"ftp://example.com/a.apk","#,
            r#""apkfile":"http://","#,
            r#""apkfile":null,"#,
            r#""apkfile":123,"#,
        ] {
            let detail = format!(
                r#"{{"status":1,"data":{{"id":99,{apkfile}"apkversionname":"3.1","apklength":0}}}}"#
            );
            let latest = parse_coolapk_detail("com.example", &detail)
                .unwrap()
                .unwrap();
            assert_eq!(
                latest.download_url,
                "https://api2.coolapk.com/v6/apk/download?pn=com.example&aid=99",
                "{detail}"
            );
            assert_eq!(latest.size, None, "{detail}");
        }
    }

    #[test]
    fn history_keeps_download_history_urls_without_size() {
        let history = parse_coolapk_history(
            "com.example",
            "99",
            r#"{"data":[{"versionName":"3.0","versionId":"7","versionCode":30}]}"#,
        )
        .unwrap();
        assert_eq!(
            history[0].download_url,
            "https://api2.coolapk.com/v6/apk/downloadHistory?pn=com.example&aid=99&versionId=7&downloadFrom=coolapk"
        );
        let candidates = coolapk_update_candidates(&history);
        assert_eq!(candidates[0].artifacts[0].size, None);
    }
}
