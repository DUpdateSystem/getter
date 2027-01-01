//! LSPosed module repository cache/query operations.
//!
//! The canonical catalog `https://modules.lsposed.org/modules.json` is fronted
//! by an edge CDN that answers some clients and egress networks with HTTP 403.
//! The official public mirror `https://backup.modules.lsposed.org/modules.json`
//! (GitHub Pages of `Xposed-Modules-Repo/modules`) serves the same schema, so a
//! failed canonical fetch falls back to the mirror when the mirror host is
//! granted. Scripts can also select `endpoint_id = "backup"` or a custom
//! `modules_url` explicitly.

use crate::http_agent::getter_http_agent;
use crate::provider_cache::{
    read_or_refresh_provider_response_with_provenance, source_response_sha512, ProviderCacheMode,
    ProviderCacheOperationError, ProviderCacheRequest, ProviderResponseRefresh,
};
use getter_providers::{
    lsposed_module, lsposed_update_candidates_with_options, parse_lsposed_modules_json,
    resolve_lsposed_endpoint, LsposedCandidateOptions, LsposedEndpoint, LsposedModule,
    LSPOSED_BACKUP_MODULES_URL, LSPOSED_LEGACY_HUB_UUID, LSPOSED_PROVIDER_ID,
};
use getter_storage::{CacheDb, StorageError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

const LSPOSED_TIMEOUT: Duration = Duration::from_secs(60);
pub const LSPOSED_USER_AGENT: &str = "UpgradeAll-getter";
pub const LSPOSED_CATALOG_CACHE_VERSION: &str = "modules-v2";
pub const LSPOSED_MIRROR_FALLBACK_CODE: &str = "provider.lsposed.mirror_fallback";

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
        // No credentials are attached: the catalog and its mirror are public.
        // Idempotent GET: retry transient transport failures within the
        // interactive retry budget.
        crate::http_agent::retry_idempotent_get_message(LSPOSED_TIMEOUT, |timeout| {
            self.agent
                .get(url)
                .config()
                .timeout_global(Some(timeout))
                .build()
                .header("User-Agent", LSPOSED_USER_AGENT)
                .header("Accept", "application/json")
                .call()
                .map_err(|error| format!("LSPosed modules request to {url} failed: {error}"))?
                .body_mut()
                .read_to_string()
                .map_err(|error| format!("LSPosed modules read from {url} failed: {error}"))
        })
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

/// Permission ids for reading the LSPosed catalog at `modules_url`.
pub fn lsposed_permission_ids(modules_url: &str) -> Vec<String> {
    let mut ids = vec![format!("source:{LSPOSED_PROVIDER_ID}")];
    if let Some(host) = url_host(modules_url) {
        ids.push(format!("network:host:{host}"));
    }
    ids
}

fn url_host(url: &str) -> Option<String> {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let host = without_scheme
        .split(['/', ':', '?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn data_dir_of(db: &CacheDb) -> Option<&Path> {
    db.path().and_then(Path::parent)
}

/// Whether the backup mirror host may be contacted from this data dir.
fn backup_mirror_granted(db: &CacheDb) -> bool {
    let Some(data_dir) = data_dir_of(db) else {
        return true;
    };
    crate::permissions::require_ids(
        data_dir,
        &lsposed_permission_ids(LSPOSED_BACKUP_MODULES_URL),
    )
    .is_ok()
}

pub fn lsposed_cache_key(modules_url: &str) -> String {
    format!("{LSPOSED_PROVIDER_ID}:{LSPOSED_CATALOG_CACHE_VERSION}:{modules_url}")
}

/// A catalog body plus the URL it was served from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsposedCatalogFetch {
    pub body: String,
    pub served_url: String,
    pub fallback_reason: Option<String>,
}

/// Fetches `endpoint`, falling back from the canonical catalog to the official
/// mirror when the canonical request fails and `allow_backup_fallback`.
pub fn fetch_lsposed_catalog<T>(
    transport: &T,
    endpoint: &LsposedEndpoint,
    allow_backup_fallback: bool,
) -> Result<LsposedCatalogFetch, String>
where
    T: LsposedCatalogTransport + ?Sized,
{
    match transport.fetch_modules(&endpoint.modules_url) {
        Ok(body) => Ok(LsposedCatalogFetch {
            body,
            served_url: endpoint.modules_url.clone(),
            fallback_reason: None,
        }),
        Err(primary) if endpoint.is_official() && allow_backup_fallback => {
            match transport.fetch_modules(LSPOSED_BACKUP_MODULES_URL) {
                Ok(body) => Ok(LsposedCatalogFetch {
                    body,
                    served_url: LSPOSED_BACKUP_MODULES_URL.to_owned(),
                    fallback_reason: Some(primary),
                }),
                Err(backup) => Err(format!("{primary}; backup mirror failed: {backup}")),
            }
        }
        Err(primary) => Err(primary),
    }
}

#[derive(Debug, Clone)]
pub struct LsposedCatalogResult {
    pub endpoint: LsposedEndpoint,
    pub cache_key: String,
    pub modules: Vec<LsposedModule>,
    pub source: crate::provider_cache::ProviderCacheSource,
    pub source_response_sha512: Vec<String>,
    pub provenance_schema_version: Option<String>,
    pub diagnostics: Vec<crate::provider_cache::ProviderCacheDiagnostic>,
    pub served_url: Option<String>,
}

/// Reads the cached catalog for `endpoint` or refreshes it with `refresh`.
///
/// `refresh` returns the body and the URL that served it.
pub fn read_or_refresh_lsposed_catalog<F>(
    db: &CacheDb,
    endpoint: LsposedEndpoint,
    mode: ProviderCacheMode,
    refresh: F,
) -> Result<LsposedCatalogResult, LsposedOperationError>
where
    F: FnOnce() -> Result<(String, String), String>,
{
    let cache_key = lsposed_cache_key(&endpoint.modules_url);
    let cached = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: LSPOSED_PROVIDER_ID,
            mode,
        },
        || {
            let (body, served_url) = refresh()?;
            let digest = source_response_sha512(body.as_bytes());
            let modules = parse_lsposed_modules_json(&body).map_err(|source| source.to_string())?;
            Ok(ProviderResponseRefresh {
                response_json: serde_json::to_value(&modules)
                    .map_err(|source| source.to_string())?,
                source_response_sha512: vec![digest],
                freshness_json: json!({ "served_url": served_url }),
            })
        },
    )?;
    let modules: Vec<LsposedModule> = serde_json::from_value(cached.response.response_json)?;
    let served_url = cached
        .response
        .freshness_json
        .get("served_url")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(LsposedCatalogResult {
        endpoint,
        cache_key,
        modules,
        source: cached.source,
        source_response_sha512: cached.response.source_response_sha512.clone(),
        provenance_schema_version: cached.response.provenance_schema_version.clone(),
        diagnostics: cached.diagnostics,
        served_url,
    })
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
    let package_name = request.package_name.trim().to_owned();
    if package_name.is_empty() {
        return Err(LsposedOperationError::InvalidRequest(
            "package_name is required".to_owned(),
        ));
    }
    let endpoint = resolve_lsposed_endpoint(
        request.endpoint_id.as_deref(),
        request.modules_url.as_deref(),
    )
    .map_err(LsposedOperationError::InvalidRequest)?;
    let mode = match request.mode.as_deref() {
        Some("force_refresh") => ProviderCacheMode::ForceRefresh,
        Some("cache_only") => ProviderCacheMode::CacheOnly,
        Some("use_cached") | None => ProviderCacheMode::UseCached,
        Some(other) => {
            return Err(LsposedOperationError::InvalidRequest(format!(
                "unknown mode '{other}'"
            )))
        }
    };
    if request.modules_json.is_none() {
        if let Some(data_dir) = data_dir_of(db) {
            crate::permissions::require_ids(
                data_dir,
                &lsposed_permission_ids(&endpoint.modules_url),
            )?;
        }
    }
    let allow_fallback = backup_mirror_granted(db);
    let fixture = request.modules_json.clone();
    let url = endpoint.modules_url.clone();
    let result = read_or_refresh_lsposed_catalog(db, endpoint.clone(), mode, || {
        if let Some(body) = fixture {
            return Ok((body, url));
        }
        let fetched = fetch_lsposed_catalog(transport, &endpoint, allow_fallback)?;
        Ok((fetched.body, fetched.served_url))
    })?;
    let module = lsposed_module(&result.modules, &package_name);
    let candidates = module
        .map(|module| {
            lsposed_update_candidates_with_options(
                module,
                LsposedCandidateOptions {
                    include_prereleases: request.include_prereleases,
                },
            )
        })
        .unwrap_or_default();
    Ok(json!({
        "operation": "lsposed.modules",
        "provider": LSPOSED_PROVIDER_ID,
        "legacy_hub_uuid": LSPOSED_LEGACY_HUB_UUID,
        "endpoint_id": result.endpoint.endpoint_id,
        "modules_url": result.endpoint.modules_url,
        "served_url": result.served_url,
        "package_name": package_name,
        "available": module.is_some(),
        "cache_key": result.cache_key,
        "candidates": candidates,
    }))
}

#[derive(Debug, Deserialize)]
struct LsposedJsonRequest {
    #[serde(default)]
    package_name: String,
    #[serde(default)]
    endpoint_id: Option<String>,
    #[serde(default)]
    modules_url: Option<String>,
    #[serde(default)]
    modules_json: Option<String>,
    #[serde(default)]
    include_prereleases: bool,
    #[serde(default)]
    mode: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_providers::matches_lsposed_legacy_hub;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    const MODULES: &str = r#"[{"name":"com.example.module","releases":[{"name":"2.0","publishedAt":"2026-01-01T00:00:00Z","releaseAssets":[{"name":"m.apk","downloadUrl":"https://example.invalid/m.apk","size":10}]}]}]"#;

    struct MapTransport {
        responses: BTreeMap<String, Result<String, String>>,
        calls: RefCell<Vec<String>>,
    }

    impl MapTransport {
        fn new(entries: &[(&str, Result<&str, &str>)]) -> Self {
            Self {
                responses: entries
                    .iter()
                    .map(|(url, result)| {
                        (
                            (*url).to_owned(),
                            result.map(str::to_owned).map_err(str::to_owned),
                        )
                    })
                    .collect(),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl LsposedCatalogTransport for MapTransport {
        fn fetch_modules(&self, url: &str) -> Result<String, String> {
            self.calls.borrow_mut().push(url.to_owned());
            self.responses
                .get(url)
                .cloned()
                .unwrap_or_else(|| Err(format!("unexpected url {url}")))
        }
    }

    #[test]
    fn fixture_catalog_answers_availability_and_releases() {
        let db = CacheDb::open_in_memory().unwrap();
        let value = lsposed_modules_json(
            &db,
            &json!({
                "package_name": "com.example.module",
                "modules_json": MODULES
            })
            .to_string(),
        )
        .unwrap();
        assert!(value["available"].as_bool().unwrap());
        assert_eq!(value["candidates"][0]["version"], "2.0");
        assert_eq!(value["candidates"][0]["artifacts"][0]["size"], 10);
        assert_eq!(value["endpoint_id"], "official");
        assert!(matches_lsposed_legacy_hub(LSPOSED_LEGACY_HUB_UUID));
        let missing = lsposed_modules_json(
            &db,
            &json!({"package_name": "com.missing", "modules_json": MODULES}).to_string(),
        )
        .unwrap();
        assert!(!missing["available"].as_bool().unwrap());
    }

    #[test]
    fn canonical_403_falls_back_to_backup_mirror_and_caches_it() {
        let db = CacheDb::open_in_memory().unwrap();
        let transport = MapTransport::new(&[
            (
                getter_providers::LSPOSED_MODULES_URL,
                Err("http status: 403"),
            ),
            (LSPOSED_BACKUP_MODULES_URL, Ok(MODULES)),
        ]);
        let request = json!({"package_name": "com.example.module"}).to_string();
        let value = lsposed_modules_json_with_transport(&db, &request, &transport).unwrap();
        assert!(value["available"].as_bool().unwrap());
        assert_eq!(value["served_url"], LSPOSED_BACKUP_MODULES_URL);
        assert_eq!(transport.calls.borrow().len(), 2);

        let cached = lsposed_modules_json_with_transport(&db, &request, &transport).unwrap();
        assert_eq!(cached["served_url"], LSPOSED_BACKUP_MODULES_URL);
        assert_eq!(transport.calls.borrow().len(), 2);
    }

    #[test]
    fn explicit_backup_endpoint_does_not_touch_canonical_host() {
        let db = CacheDb::open_in_memory().unwrap();
        let transport = MapTransport::new(&[(LSPOSED_BACKUP_MODULES_URL, Ok(MODULES))]);
        let value = lsposed_modules_json_with_transport(
            &db,
            &json!({"package_name": "com.example.module", "endpoint_id": "backup"}).to_string(),
            &transport,
        )
        .unwrap();
        assert_eq!(value["endpoint_id"], "backup");
        assert_eq!(
            transport.calls.borrow().as_slice(),
            [LSPOSED_BACKUP_MODULES_URL]
        );
    }

    #[test]
    fn both_failures_are_reported_and_permissions_gate_live_fetch() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        let db = CacheDb::open(data_dir.join("cache.db")).unwrap();
        let transport = MapTransport::new(&[
            (
                getter_providers::LSPOSED_MODULES_URL,
                Err("http status: 403"),
            ),
            (LSPOSED_BACKUP_MODULES_URL, Err("http status: 503")),
        ]);
        let request = json!({"package_name": "com.example.module"}).to_string();
        let denied = lsposed_modules_json_with_transport(&db, &request, &transport).unwrap_err();
        assert!(denied.to_string().contains("source:lsposed"), "{denied}");
        assert!(transport.calls.borrow().is_empty());

        crate::permissions::grant(data_dir, "source:lsposed").unwrap();
        crate::permissions::grant(data_dir, "network:host:modules.lsposed.org").unwrap();
        // Mirror host not granted: no fallback request is made.
        let error = lsposed_modules_json_with_transport(&db, &request, &transport).unwrap_err();
        assert!(error.to_string().contains("403"), "{error}");
        assert_eq!(transport.calls.borrow().len(), 1);

        crate::permissions::grant(data_dir, "network:host:backup.modules.lsposed.org").unwrap();
        let error = lsposed_modules_json_with_transport(&db, &request, &transport).unwrap_err();
        assert!(
            error.to_string().contains("backup mirror failed"),
            "{error}"
        );
    }
}
