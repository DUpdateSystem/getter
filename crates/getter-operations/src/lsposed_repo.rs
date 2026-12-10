//! LSPosed module repository cache/query operations.

use crate::http_agent::getter_http_agent;
use crate::provider_cache::{
    read_or_refresh_provider_response_with_provenance, source_response_sha512, ProviderCacheMode,
    ProviderCacheOperationError, ProviderCacheRequest, ProviderResponseRefresh,
};
use getter_providers::{
    lsposed_module, lsposed_update_candidates, parse_lsposed_modules_json, LsposedModule,
    LSPOSED_LEGACY_HUB_UUID, LSPOSED_MODULES_URL, LSPOSED_PROVIDER_ID,
};
use getter_storage::{CacheDb, StorageError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

const LSPOSED_TIMEOUT: Duration = Duration::from_secs(30);

pub trait LsposedCatalogTransport {
    fn fetch_modules(&self, url: &str) -> Result<String, String>;
}

pub struct UreqLsposedCatalogTransport {
    agent: ureq::Agent,
}

impl Default for UreqLsposedCatalogTransport {
    fn default() -> Self {
        Self {
            agent: getter_http_agent(Some(LSPOSED_TIMEOUT)),
        }
    }
}

impl LsposedCatalogTransport for UreqLsposedCatalogTransport {
    fn fetch_modules(&self, url: &str) -> Result<String, String> {
        self.agent
            .get(url)
            .header("User-Agent", "UpgradeAll-getter")
            .call()
            .map_err(|error| format!("LSPosed modules request failed: {error}"))?
            .body_mut()
            .read_to_string()
            .map_err(|error| format!("LSPosed modules read failed: {error}"))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LsposedOperationError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("provider cache error: {0}")]
    Cache(#[from] ProviderCacheOperationError),
    #[error("invalid LSPosed request: {0}")]
    InvalidRequest(String),
    #[error("failed to decode cached LSPosed catalog: {0}")]
    Decode(#[from] serde_json::Error),
    #[error(transparent)]
    Permission(#[from] crate::permissions::PermissionError),
}

pub fn lsposed_modules_json(
    db: &CacheDb,
    request_json: &str,
) -> Result<Value, LsposedOperationError> {
    lsposed_modules_json_with_transport(db, request_json, &UreqLsposedCatalogTransport::default())
}

pub fn lsposed_modules_json_with_transport<T>(
    db: &CacheDb,
    request_json: &str,
    transport: &T,
) -> Result<Value, LsposedOperationError>
where
    T: LsposedCatalogTransport + ?Sized,
{
    let request: LsposedJsonRequest = serde_json::from_str(request_json)?;
    let package_name = request.package_name.trim();
    if package_name.is_empty() {
        return Err(LsposedOperationError::InvalidRequest(
            "package_name is required".to_owned(),
        ));
    }
    let url = request
        .modules_url
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| LSPOSED_MODULES_URL.to_owned());
    let mode = match request.mode.as_deref() {
        Some("force_refresh") => ProviderCacheMode::ForceRefresh,
        Some("use_cached") | None => ProviderCacheMode::UseCached,
        Some(other) => {
            return Err(LsposedOperationError::InvalidRequest(format!(
                "unknown mode '{other}'"
            )))
        }
    };
    if request.modules_json.is_none() {
        crate::permissions::enforce_builtin_before_live_fetch(db, "lsposed")?;
    }
    let cache_key = format!("{LSPOSED_PROVIDER_ID}:modules-v1:{url}");
    let cached = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: LSPOSED_PROVIDER_ID,
            mode,
        },
        || {
            let body = if let Some(body) = request.modules_json.clone() {
                body
            } else {
                transport.fetch_modules(&url)?
            };
            let digest = source_response_sha512(body.as_bytes());
            let modules = parse_lsposed_modules_json(&body).map_err(|source| source.to_string())?;
            Ok(ProviderResponseRefresh {
                response_json: serde_json::to_value(&modules)
                    .map_err(|source| source.to_string())?,
                source_response_sha512: vec![digest],
                freshness_json: json!({}),
            })
        },
    )?;
    let modules: Vec<LsposedModule> = serde_json::from_value(cached.response.response_json)?;
    let available = lsposed_module(&modules, package_name).is_some();
    let candidates = lsposed_module(&modules, package_name)
        .map(lsposed_update_candidates)
        .unwrap_or_default();
    Ok(json!({
        "operation": "lsposed.modules",
        "provider": LSPOSED_PROVIDER_ID,
        "legacy_hub_uuid": LSPOSED_LEGACY_HUB_UUID,
        "package_name": package_name,
        "available": available,
        "cache_key": cache_key,
        "candidates": candidates,
    }))
}

#[derive(Debug, Deserialize)]
struct LsposedJsonRequest {
    #[serde(default)]
    package_name: String,
    #[serde(default)]
    modules_url: Option<String>,
    #[serde(default)]
    modules_json: Option<String>,
    #[serde(default)]
    mode: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_providers::matches_lsposed_legacy_hub;

    #[test]
    fn fixture_catalog_answers_availability_and_releases() {
        let db = CacheDb::open_in_memory().unwrap();
        let modules = r#"[{"name":"com.example.module","releases":[{"name":"2.0","releaseAssets":[{"name":"m.apk","downloadUrl":"https://example.invalid/m.apk"}]}]}]"#;
        let value = lsposed_modules_json(
            &db,
            &json!({
                "package_name": "com.example.module",
                "modules_json": modules
            })
            .to_string(),
        )
        .unwrap();
        assert!(value["available"].as_bool().unwrap());
        assert_eq!(value["candidates"][0]["version"], "2.0");
        assert!(matches_lsposed_legacy_hub(LSPOSED_LEGACY_HUB_UUID));
        let missing =
            lsposed_modules_json(&db, &json!({"package_name": "com.missing"}).to_string()).unwrap();
        assert!(!missing["available"].as_bool().unwrap());
    }
}
