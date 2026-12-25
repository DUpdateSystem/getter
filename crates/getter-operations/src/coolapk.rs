//! CoolApk request token and catalog fetch.
//!
//! The token is the same client proof the legacy Kotlin hub computed locally.
//! It is not a user credential. The algorithm is the public CoolApk v2 token
//! (`$2y$` bcrypt of an app-scoped string), documented by Coolapk-UWP and
//! FuckCoolapkTokenV2 and already shipped in UpgradeAll.

use crate::http_agent::getter_http_agent;
use crate::provider_cache::{
    read_or_refresh_provider_response_with_provenance, source_response_sha512,
    ProviderCacheDiagnostic, ProviderCacheMode, ProviderCacheOperationError, ProviderCacheRequest,
    ProviderCacheSource, ProviderResponseRefresh,
};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use getter_providers::{
    coolapk_update_candidates, parse_coolapk_detail, parse_coolapk_history, COOLAPK_API_BASE,
    COOLAPK_LEGACY_HUB_UUID, COOLAPK_PROVIDER_ID,
};
use getter_storage::{CacheDb, StorageError};
use md5::{Digest, Md5};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const COOLAPK_DETAIL_CACHE_VERSION: &str = "coolapk-detail-v1";

const TIMEOUT: Duration = Duration::from_secs(30);
const BCRYPT_ALPHABET: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

pub fn coolapk_app_token(device_code: &str, unix_seconds: u64) -> String {
    let timestamp = unix_seconds.to_string();
    let b64_timestamp = STANDARD_NO_PAD.encode(timestamp.as_bytes());
    let md5_timestamp = hex_md5(timestamp.as_bytes());
    let md5_device = hex_md5(device_code.as_bytes());
    let token = format!(
        "token://com.coolapk.market/dcf01e569c1e3db93a3d0fcf191a622c?{md5_timestamp}${md5_device}&com.coolapk.market"
    );
    let b64_token = STANDARD_NO_PAD.encode(token.as_bytes());
    let md5_b64_token = hex_md5(b64_token.as_bytes());
    let md5_token = hex_md5(token.as_bytes());
    // `$2a$10$` + 22-char salt. The trailing `u` is part of that salt, matching
    // the legacy string `"$2a$10$${ts14}/${md5_6}u"`.
    let salt_body = format!(
        "{}/{}",
        &b64_timestamp[..14.min(b64_timestamp.len())],
        &md5_token[..6]
    );
    let salt_22 = format!("{salt_body}u");
    let salt_bytes = decode_bcrypt_salt(&salt_22);
    let hashed = bcrypt::hash_with_salt(md5_b64_token.as_bytes(), 10, salt_bytes)
        .expect("coolapk bcrypt salt is 16 bytes")
        .format_for_version(bcrypt::Version::TwoA);
    let rewritten = hashed.replacen("$2a$", "$2y$", 1);
    format!("v2{}", STANDARD_NO_PAD.encode(rewritten.as_bytes()))
}

pub fn coolapk_headers(device_code: &str, token: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "User-Agent",
            "Dalvik/2.1.0 (Linux; U; Android 9; MI 8 SE MIUI/9.5.9) (#Build; Xiaomi; MI 8 SE; PKQ1.181121.001; 9) +CoolMarket/12.4.2-2208241-universal".to_owned(),
        ),
        ("X-App-Id", "com.coolapk.market".to_owned()),
        ("X-Requested-With", "XMLHttpRequest".to_owned()),
        ("X-Sdk-Int", "30".to_owned()),
        ("X-App-Mode", "universal".to_owned()),
        ("X-App-Channel", "coolapk".to_owned()),
        ("X-Sdk-Locale", "zh-CN".to_owned()),
        ("X-App-Version", "12.4.2".to_owned()),
        ("X-Api-Supported", "2208241".to_owned()),
        ("X-App-Code", "2208241".to_owned()),
        ("X-Api-Version", "12".to_owned()),
        ("X-App-Device", device_code.to_owned()),
        ("X-Dark-Mode", "0".to_owned()),
        ("X-App-Token", token.to_owned()),
    ]
}

pub fn coolapk_detail_json(
    package_name: &str,
    detail_json: &str,
    history_json: Option<&str>,
) -> Result<Value, String> {
    let latest =
        parse_coolapk_detail(package_name, detail_json).map_err(|error| error.to_string())?;
    let Some(latest) = latest else {
        return Ok(json!({
            "operation": "coolapk.detail",
            "provider": COOLAPK_PROVIDER_ID,
            "legacy_hub_uuid": COOLAPK_LEGACY_HUB_UUID,
            "package_name": package_name,
            "available": false,
            "candidates": [],
        }));
    };
    // The latest download URL may now be the direct `apkfile` link, so take the
    // app id from the parsed detail instead of the URL query.
    let aid = latest.aid.clone();
    let mut releases = vec![latest];
    if let Some(history_json) = history_json {
        releases.extend(
            parse_coolapk_history(package_name, &aid, history_json)
                .map_err(|error| error.to_string())?,
        );
    }
    Ok(json!({
        "operation": "coolapk.detail",
        "provider": COOLAPK_PROVIDER_ID,
        "legacy_hub_uuid": COOLAPK_LEGACY_HUB_UUID,
        "package_name": package_name,
        "available": true,
        "candidates": coolapk_update_candidates(&releases),
    }))
}

pub struct UreqCoolapkTransport {
    agent: ureq::Agent,
}

impl Default for UreqCoolapkTransport {
    fn default() -> Self {
        Self {
            agent: getter_http_agent(Some(TIMEOUT)),
        }
    }
}

impl UreqCoolapkTransport {
    pub fn fetch_detail_with_grants(
        &self,
        data_dir: &std::path::Path,
        package_name: &str,
    ) -> Result<String, String> {
        crate::permissions::require_builtin_source(data_dir, "coolapk")
            .map_err(|error| error.to_string())?;
        self.fetch_detail(package_name)
    }

    pub fn fetch_detail(&self, package_name: &str) -> Result<String, String> {
        let device = coolapk_device_code();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let token = coolapk_app_token(&device, now);
        let url = format!("{COOLAPK_API_BASE}/v6/apk/detail?id={package_name}");
        let mut request = self.agent.get(&url);
        for (name, value) in coolapk_headers(&device, &token) {
            request = request.header(name, &value);
        }
        request
            .call()
            .map_err(|error| format!("CoolApk detail request failed: {error}"))?
            .body_mut()
            .read_to_string()
            .map_err(|error| format!("CoolApk detail read failed: {error}"))
    }
}

pub fn coolapk_detail_cache_key(package_name: &str) -> String {
    format!(
        "{COOLAPK_PROVIDER_ID}:{COOLAPK_DETAIL_CACHE_VERSION}:detail:{COOLAPK_API_BASE}:{package_name}"
    )
}

pub fn coolapk_detail_url(package_name: &str) -> String {
    format!("{COOLAPK_API_BASE}/v6/apk/detail?id={package_name}")
}

/// Cached CoolApk detail response body for one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoolapkDetailResult {
    pub package_name: String,
    pub cache_key: String,
    pub detail_json: String,
    pub source: ProviderCacheSource,
    pub source_response_sha512: Vec<String>,
    pub provenance_schema_version: Option<String>,
    pub diagnostics: Vec<ProviderCacheDiagnostic>,
}

pub trait CoolapkDetailTransport {
    fn fetch_detail(&self, package_name: &str) -> Result<String, String>;
}

impl CoolapkDetailTransport for UreqCoolapkTransport {
    fn fetch_detail(&self, package_name: &str) -> Result<String, String> {
        UreqCoolapkTransport::fetch_detail(self, package_name)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoolapkOperationError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("provider cache error: {0}")]
    Cache(#[from] ProviderCacheOperationError),
    #[error("failed to decode cached CoolApk detail: {0}")]
    Decode(#[from] serde_json::Error),
}

/// Reads the cached CoolApk detail body for `package_name`, refreshing it with
/// `refresh_body` when the cache mode asks for it. The raw detail body is
/// cached so `coolapk_detail_json` stays the single normalization path.
pub fn read_or_refresh_coolapk_detail<F>(
    db: &CacheDb,
    package_name: &str,
    mode: ProviderCacheMode,
    refresh_body: F,
) -> Result<CoolapkDetailResult, CoolapkOperationError>
where
    F: FnOnce() -> Result<String, String>,
{
    let cache_key = coolapk_detail_cache_key(package_name);
    let cache_result = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: COOLAPK_PROVIDER_ID,
            mode,
        },
        || {
            let body = refresh_body()?;
            let source_digest = source_response_sha512(body.as_bytes());
            // Validate before caching so malformed bodies are never stored.
            parse_coolapk_detail(package_name, &body).map_err(|source| source.to_string())?;
            Ok(ProviderResponseRefresh {
                response_json: Value::String(body),
                source_response_sha512: vec![source_digest],
                freshness_json: json!({}),
            })
        },
    )?;
    let detail_json = serde_json::from_value(cache_result.response.response_json)?;
    Ok(CoolapkDetailResult {
        package_name: package_name.to_owned(),
        cache_key,
        detail_json,
        source: cache_result.source,
        source_response_sha512: cache_result.response.source_response_sha512,
        provenance_schema_version: cache_result.response.provenance_schema_version,
        diagnostics: cache_result.diagnostics,
    })
}

fn coolapk_device_code() -> String {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).ok();
    let aid: String = random.iter().map(|byte| format!("{byte:02X}")).collect();
    let mac = "02:00:00:00:00:00";
    STANDARD_NO_PAD.encode(format!(
        "{aid}; ; ; {mac}; Google; Google; Pixel 5a; SQ1D.220105.007"
    ))
}

fn hex_md5(bytes: &[u8]) -> String {
    getter_core::hex_lower(Md5::digest(bytes))
}

fn decode_bcrypt_salt(encoded: &str) -> [u8; 16] {
    let mut values = Vec::with_capacity(encoded.len());
    for byte in encoded.bytes() {
        let Some(index) = BCRYPT_ALPHABET.iter().position(|item| *item == byte) else {
            return [0; 16];
        };
        values.push(index as u32);
    }
    let mut raw = [0u8; 16];
    let mut acc = 0u32;
    let mut bits = 0;
    let mut written = 0;
    for value in values {
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 && written < 16 {
            bits -= 8;
            raw[written] = ((acc >> bits) & 0xff) as u8;
            written += 1;
        }
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_providers::matches_coolapk_legacy_hub;

    #[test]
    fn token_matches_the_legacy_kotlin_vector() {
        let device = "MDAxMTIyMzM0NDU1NjY3Nzg4OTlBQUJCQ0NEREVFRkY7IDsgOyBhYTpiYjpjYzpkZDplZTpmZjsgR29vZ2xlOyBHb29nbGU7IFBpeGVsIDVhOyBTUTFELjIyMDEwNS4wMDc";
        let token = coolapk_app_token(device, 1_700_000_000);
        assert_eq!(
            token,
            "v2JDJ5JDEwJE1UY3dNREF3TURBd01BL2EwYTM4OXVHNzI2NTV5cEx4ODNCOGRDV0FsaTJXYldwTzZNLlQu"
        );
        assert!(matches_coolapk_legacy_hub(COOLAPK_LEGACY_HUB_UUID));
    }

    #[test]
    fn detail_json_lists_latest_and_history() {
        let value = coolapk_detail_json(
            "com.example",
            r#"{"status":1,"data":{"id":99,"apkversionname":"3.1","apkversioncode":31,"changelog":"now"}}"#,
            Some(r#"{"data":[{"versionName":"3.0","versionId":"7","versionCode":30}]}"#),
        )
        .unwrap();
        assert_eq!(value["candidates"][0]["version"], "3.1");
        assert_eq!(value["candidates"][1]["version"], "3.0");
        assert!(value["available"].as_bool().unwrap());
    }

    #[test]
    fn detail_json_uses_apkfile_and_keeps_history_aid() {
        let value = coolapk_detail_json(
            "mark.via",
            r#"{"data":{"id":14736,"apkversionname":"7.7.0","apkversioncode":20261222,"apkfile":"http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e","apkmd5":"d2cad5fcd25cb5f0475e0f2369302bcd","apklength":2707796}}"#,
            Some(r#"{"data":[{"versionName":"7.6.0","versionId":"7","versionCode":20261201}]}"#),
        )
        .unwrap();
        let latest = &value["candidates"][0]["artifacts"][0];
        assert_eq!(
            latest["url"],
            "http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e"
        );
        assert_eq!(latest["size"], 2_707_796);
        assert!(latest["sha256"].is_null());
        assert_eq!(
            value["candidates"][1]["artifacts"][0]["url"],
            "https://api2.coolapk.com/v6/apk/downloadHistory?pn=mark.via&aid=14736&versionId=7&downloadFrom=coolapk"
        );
    }

    #[test]
    fn detail_cache_round_trips_body_and_records_provenance() {
        let db = CacheDb::open_in_memory().unwrap();
        let body = r#"{"status":1,"data":{"id":99,"apkversionname":"3.1","apkversioncode":31}}"#;
        let first = read_or_refresh_coolapk_detail(
            &db,
            "com.example",
            ProviderCacheMode::UseCached,
            || Ok(body.to_owned()),
        )
        .unwrap();
        assert_eq!(first.source, ProviderCacheSource::Refreshed);
        assert_eq!(first.detail_json, body);
        assert_eq!(first.source_response_sha512.len(), 1);
        assert_eq!(
            first.provenance_schema_version.as_deref(),
            Some(crate::provider_cache::PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1)
        );

        let second = read_or_refresh_coolapk_detail(
            &db,
            "com.example",
            ProviderCacheMode::UseCached,
            || panic!("cache hit must not refresh"),
        )
        .unwrap();
        assert_eq!(second.source, ProviderCacheSource::Cache);
        assert_eq!(second.detail_json, body);
        assert_eq!(
            coolapk_detail_url("com.example"),
            "https://api2.coolapk.com/v6/apk/detail?id=com.example"
        );
    }

    #[test]
    fn detail_cache_rejects_malformed_bodies() {
        let db = CacheDb::open_in_memory().unwrap();
        let error = read_or_refresh_coolapk_detail(
            &db,
            "com.example",
            ProviderCacheMode::UseCached,
            || Ok("<html>blocked</html>".to_owned()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("refresh failed"), "{error}");
    }

    #[test]
    fn live_detail_requires_a_grant_before_http() {
        let temp = tempfile::tempdir().unwrap();
        let error = UreqCoolapkTransport::default()
            .fetch_detail_with_grants(temp.path(), "com.example")
            .unwrap_err();
        assert!(error.contains("permission required"));
        assert!(error.contains("source:coolapk"));
        assert!(error.contains("network:host:api2.coolapk.com"));
    }
}
