//! Fixture-backed F-Droid catalog cache/query operations.
//!
//! This is the first getter-owned F-Droid operation slice after the provider
//! parser. It wires parsed catalog facts through `cache.db` refresh semantics
//! without introducing live HTTP, Flutter-owned provider parsing, or downloader
//! task state.

use crate::provider_cache::{
    read_or_refresh_provider_response_with_provenance, source_response_sha512,
    ProviderCacheDiagnostic, ProviderCacheMode, ProviderCacheOperationError, ProviderCacheRequest,
    ProviderCacheSource, ProviderResponseRefresh,
};
use getter_providers::{parse_fdroid_index_document, FdroidApp, FdroidCatalog, FdroidCatalogError};
use getter_storage::{CacheDb, StorageError};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};

pub const FDROID_PROVIDER_ID: &str = "fdroid";
pub const FDROID_CATALOG_CACHE_VERSION: &str = "fdroid-index-v1";
pub const DEFAULT_FDROID_ENDPOINT_ID: &str = "official";
pub const DEFAULT_FDROID_ENDPOINT_URL: &str = "https://f-droid.org/repo";
pub const IZZY_ON_DROID_ENDPOINT_ID: &str = "izzyondroid";
pub const IZZY_ON_DROID_ENDPOINT_URL: &str = "https://apt.izzysoft.de/fdroid/repo";

/// Which signed index format getter reads for a known F-Droid repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdroidIndexFormat {
    /// v1 `index.jar` (SHA-256 signed) carrying `index.xml`.
    V1IndexJar,
    /// v2 `entry.jar` (SHA-256 signed) carrying `entry.json`, which pins the
    /// SHA-256 and size of `index-v2.json`.
    V2EntryJar,
}

/// A built-in F-Droid-compatible repository with a pinned signing certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownFdroidEndpoint {
    pub endpoint_id: &'static str,
    pub endpoint_url: &'static str,
    pub index_format: FdroidIndexFormat,
    pub cert_sha256: &'static [u8; 32],
    /// Hub UUID used by the legacy Kotlin UpgradeAll app for this repository.
    pub legacy_hub_uuid: &'static str,
}

impl KnownFdroidEndpoint {
    pub fn config(&self) -> FdroidEndpointConfig {
        FdroidEndpointConfig {
            endpoint_id: self.endpoint_id.to_owned(),
            endpoint_url: self.endpoint_url.to_owned(),
        }
    }

    /// Legacy availability URL. Official F-Droid used `{site}/packages/{id}`.
    /// IzzyOnDroid used `{site}/index/apk/{id}/`. The site root is the
    /// repository URL without the trailing `/repo`.
    pub fn availability_url(&self, package_name: &str) -> String {
        let repo = self.endpoint_url.trim_end_matches('/');
        let site = repo.strip_suffix("/repo").unwrap_or(repo);
        if self.endpoint_id == IZZY_ON_DROID_ENDPOINT_ID {
            format!("{site}/index/apk/{package_name}/")
        } else {
            format!("{site}/packages/{package_name}")
        }
    }

    /// URL of the signed JAR getter fetches for this endpoint.
    pub fn signed_jar_url(&self) -> String {
        let base = self.endpoint_url.trim_end_matches('/');
        match self.index_format {
            FdroidIndexFormat::V1IndexJar => format!("{base}/index.jar"),
            FdroidIndexFormat::V2EntryJar => format!("{base}/entry.jar"),
        }
    }
}

pub const KNOWN_FDROID_ENDPOINTS: &[KnownFdroidEndpoint] = &[
    KnownFdroidEndpoint {
        endpoint_id: DEFAULT_FDROID_ENDPOINT_ID,
        endpoint_url: DEFAULT_FDROID_ENDPOINT_URL,
        index_format: FdroidIndexFormat::V1IndexJar,
        cert_sha256: &crate::fdroid_signed_index::OFFICIAL_CERT_SHA256,
        legacy_hub_uuid: "6a6d590b-1809-41bf-8ce3-7e3f6c8da945",
    },
    KnownFdroidEndpoint {
        endpoint_id: IZZY_ON_DROID_ENDPOINT_ID,
        endpoint_url: IZZY_ON_DROID_ENDPOINT_URL,
        index_format: FdroidIndexFormat::V2EntryJar,
        cert_sha256: &crate::fdroid_signed_index::IZZY_ON_DROID_CERT_SHA256,
        legacy_hub_uuid: "a2631981-6de7-4d31-a172-ae934f53bf51",
    },
];

pub fn known_fdroid_endpoint(endpoint_id: &str) -> Option<&'static KnownFdroidEndpoint> {
    KNOWN_FDROID_ENDPOINTS
        .iter()
        .find(|endpoint| endpoint.endpoint_id == endpoint_id)
}

pub fn known_fdroid_endpoint_by_url(endpoint_url: &str) -> Option<&'static KnownFdroidEndpoint> {
    let wanted = endpoint_url.trim_end_matches('/');
    KNOWN_FDROID_ENDPOINTS
        .iter()
        .find(|endpoint| endpoint.endpoint_url == wanted)
}

pub fn known_fdroid_endpoint_by_legacy_hub(hub_uuid: &str) -> Option<&'static KnownFdroidEndpoint> {
    KNOWN_FDROID_ENDPOINTS
        .iter()
        .find(|endpoint| endpoint.legacy_hub_uuid.eq_ignore_ascii_case(hub_uuid))
}

/// Provider id spelling accepted as an alias for the official F-Droid endpoint.
pub const FDROID_OFFICIAL_ENDPOINT_ALIAS: &str = "fdroid";

/// Resolves a requested F-Droid endpoint from an optional endpoint id and/or
/// repository URL.
///
/// Built-in endpoints from [`KNOWN_FDROID_ENDPOINTS`] fill in whichever half is
/// missing, so `endpoint_id = "izzyondroid"` alone selects the IzzyOnDroid
/// repository URL (and, through the known endpoint, its pinned signing
/// certificate and index format). `"fdroid"` is accepted as an alias for the
/// official endpoint id. A built-in id combined with a different repository URL
/// is rejected instead of silently mixing repositories. Unknown ids or URLs keep
/// the previous behavior (custom endpoints stay fixture/cache backed).
pub fn resolve_fdroid_endpoint(
    endpoint_id: Option<&str>,
    endpoint_url: Option<&str>,
) -> Result<FdroidEndpointConfig, String> {
    let endpoint_id = endpoint_id.map(str::trim).filter(|value| !value.is_empty());
    let endpoint_url = endpoint_url
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let known_by_id = endpoint_id.and_then(|id| {
        if id == FDROID_OFFICIAL_ENDPOINT_ALIAS {
            known_fdroid_endpoint(DEFAULT_FDROID_ENDPOINT_ID)
        } else {
            known_fdroid_endpoint(id)
        }
    });
    match (endpoint_id, endpoint_url) {
        (None, None) => Ok(FdroidEndpointConfig::default()),
        (Some(_), None) => Ok(match known_by_id {
            Some(known) => known.config(),
            None => FdroidEndpointConfig {
                endpoint_id: endpoint_id.unwrap_or_default().to_owned(),
                endpoint_url: DEFAULT_FDROID_ENDPOINT_URL.to_owned(),
            },
        }),
        (None, Some(url)) => Ok(match known_fdroid_endpoint_by_url(url) {
            Some(known) => known.config(),
            None => FdroidEndpointConfig {
                endpoint_id: DEFAULT_FDROID_ENDPOINT_ID.to_owned(),
                endpoint_url: url.to_owned(),
            },
        }),
        (Some(id), Some(url)) => {
            if let Some(known) = known_by_id {
                if known.endpoint_url != url.trim_end_matches('/') {
                    return Err(format!(
                        "F-Droid endpoint_id '{id}' is the built-in '{}' repository but endpoint_url '{url}' does not match '{}'",
                        known.endpoint_id, known.endpoint_url
                    ));
                }
                return Ok(known.config());
            }
            Ok(FdroidEndpointConfig {
                endpoint_id: id.to_owned(),
                endpoint_url: url.to_owned(),
            })
        }
    }
}

/// Returns the built-in endpoint matching both the id and URL of `endpoint`.
pub fn known_fdroid_endpoint_for_config(
    endpoint: &FdroidEndpointConfig,
) -> Option<&'static KnownFdroidEndpoint> {
    known_fdroid_endpoint(&endpoint.endpoint_id)
        .filter(|known| known.endpoint_url == endpoint.endpoint_url.trim_end_matches('/'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdroidEndpointConfig {
    pub endpoint_id: String,
    pub endpoint_url: String,
}

impl Default for FdroidEndpointConfig {
    fn default() -> Self {
        Self {
            endpoint_id: DEFAULT_FDROID_ENDPOINT_ID.to_owned(),
            endpoint_url: DEFAULT_FDROID_ENDPOINT_URL.to_owned(),
        }
    }
}

impl FdroidEndpointConfig {
    pub fn cache_key(&self) -> String {
        format!(
            "{FDROID_PROVIDER_ID}:{FDROID_CATALOG_CACHE_VERSION}:{}:{}",
            self.endpoint_id,
            digest_hex(&self.endpoint_url),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdroidCatalogResult {
    pub endpoint: FdroidEndpointConfig,
    pub cache_key: String,
    pub catalog: FdroidCatalog,
    pub source: ProviderCacheSource,
    pub source_response_sha512: Vec<String>,
    pub provenance_schema_version: Option<String>,
    pub diagnostics: Vec<ProviderCacheDiagnostic>,
}

impl FdroidCatalogResult {
    pub fn app(&self, package_name: &str) -> Option<&FdroidApp> {
        self.catalog.app(package_name)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FdroidCatalogOperationError {
    #[error("provider cache operation failed: {0}")]
    Cache(#[from] ProviderCacheOperationError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("F-Droid catalog parse failed: {0}")]
    Catalog(#[from] FdroidCatalogError),
    #[error("F-Droid catalog serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid F-Droid catalog request: {0}")]
    InvalidRequest(String),
}

pub fn read_or_refresh_fdroid_catalog<F>(
    db: &CacheDb,
    endpoint: FdroidEndpointConfig,
    mode: ProviderCacheMode,
    refresh_xml: F,
) -> Result<FdroidCatalogResult, FdroidCatalogOperationError>
where
    F: FnOnce() -> Result<String, String>,
{
    let cache_key = endpoint.cache_key();
    let cache_result = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: FDROID_PROVIDER_ID,
            mode,
        },
        || {
            let xml = refresh_xml()?;
            let source_digest = source_response_sha512(xml.as_bytes());
            let catalog = parse_fdroid_index_document(&xml).map_err(|source| source.to_string())?;
            let response_json =
                serde_json::to_value(catalog).map_err(|source| source.to_string())?;
            Ok(ProviderResponseRefresh {
                response_json,
                source_response_sha512: vec![source_digest],
                freshness_json: json!({}),
            })
        },
    )?;
    let response = cache_result.response;
    let catalog = serde_json::from_value(response.response_json)?;

    Ok(FdroidCatalogResult {
        endpoint,
        cache_key,
        catalog,
        source: cache_result.source,
        source_response_sha512: response.source_response_sha512,
        provenance_schema_version: response.provenance_schema_version,
        diagnostics: cache_result.diagnostics,
    })
}

pub fn fdroid_catalog_json(
    db: &CacheDb,
    request_json: &str,
) -> Result<Value, FdroidCatalogOperationError> {
    let request: FdroidCatalogJsonRequest = serde_json::from_str(request_json)?;
    let endpoint = FdroidEndpointConfig {
        endpoint_id: request
            .endpoint_id
            .unwrap_or_else(|| DEFAULT_FDROID_ENDPOINT_ID.to_owned()),
        endpoint_url: request
            .endpoint_url
            .unwrap_or_else(|| DEFAULT_FDROID_ENDPOINT_URL.to_owned()),
    };
    let mode = match request.mode.as_deref() {
        Some("force_refresh") => ProviderCacheMode::ForceRefresh,
        Some("use_cached") | None => ProviderCacheMode::UseCached,
        Some(other) => {
            return Err(FdroidCatalogOperationError::InvalidRequest(format!(
                "unknown mode '{other}'"
            )))
        }
    };
    let result = read_or_refresh_fdroid_catalog(db, endpoint, mode, || {
        request
            .index_xml
            .ok_or_else(|| "fixture-backed F-Droid catalog refresh requires index_xml".to_owned())
    })?;
    let package_matches: Vec<Value> = request
        .package_names
        .iter()
        .filter_map(|package_name| result.app(package_name))
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()?;

    Ok(json!({
        "operation": "fdroid.catalog",
        "provider": FDROID_PROVIDER_ID,
        "endpoint_id": result.endpoint.endpoint_id,
        "endpoint_url": result.endpoint.endpoint_url,
        "cache_key": result.cache_key,
        "source": provider_source_json(result.source),
        "catalog": result.catalog,
        "matches": package_matches,
        "diagnostics": result.diagnostics.iter().map(diagnostic_json).collect::<Vec<_>>(),
    }))
}

#[derive(Debug, Deserialize)]
struct FdroidCatalogJsonRequest {
    #[serde(default)]
    endpoint_id: Option<String>,
    #[serde(default)]
    endpoint_url: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    index_xml: Option<String>,
    #[serde(default)]
    package_names: Vec<String>,
}

fn provider_source_json(source: ProviderCacheSource) -> &'static str {
    match source {
        ProviderCacheSource::Cache => "cache",
        ProviderCacheSource::Refreshed => "refreshed",
        ProviderCacheSource::Stale => "stale",
    }
}

fn diagnostic_json(diagnostic: &ProviderCacheDiagnostic) -> Value {
    json!({
        "code": diagnostic.code,
        "message": diagnostic.message,
        "cache_key": diagnostic.cache_key,
        "provider": diagnostic.provider,
        "stale_fetched_at_unix": diagnostic.stale_fetched_at_unix,
    })
}

fn digest_hex(value: &str) -> String {
    let mut hasher = Sha512::new();
    hasher.update(value.as_bytes());
    getter_core::hex_lower(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider_cache::{CACHE_REFRESH_FAILED, USED_STALE_CACHE};
    use serde_json::json;
    use std::cell::Cell;

    const FDROID_FIXTURE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<fdroid>
  <repo name="F-Droid" timestamp="1700000000" url="https://f-droid.org/repo" />
  <application id="org.fdroid.fdroid">
    <name>F-Droid</name>
    <summary>App repository client</summary>
    <package>
      <version>1.20.0</version>
      <versioncode>1020000</versioncode>
      <apkname>org.fdroid.fdroid_1020000.apk</apkname>
      <hash type="sha256">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</hash>
      <size>1234567</size>
    </package>
  </application>
</fdroid>
"#;

    fn endpoint() -> FdroidEndpointConfig {
        FdroidEndpointConfig::default()
    }

    #[test]
    fn cache_miss_parses_and_stores_fixture_catalog() {
        let db = CacheDb::open_in_memory().unwrap();
        let endpoint = endpoint();
        let cache_key = endpoint.cache_key();

        let result =
            read_or_refresh_fdroid_catalog(&db, endpoint, ProviderCacheMode::UseCached, || {
                Ok(FDROID_FIXTURE.to_owned())
            })
            .unwrap();

        assert_eq!(result.source, ProviderCacheSource::Refreshed);
        assert_eq!(
            result
                .catalog
                .app("org.fdroid.fdroid")
                .unwrap()
                .packages
                .len(),
            1
        );
        let cached = db.provider_response(&cache_key).unwrap().unwrap();
        assert_eq!(cached.provider, FDROID_PROVIDER_ID);
        assert_eq!(
            cached.response_json["apps"][0]["package_name"],
            "org.fdroid.fdroid"
        );
    }

    #[test]
    fn cache_hit_avoids_refreshing_fixture_catalog() {
        let db = CacheDb::open_in_memory().unwrap();
        read_or_refresh_fdroid_catalog(&db, endpoint(), ProviderCacheMode::UseCached, || {
            Ok(FDROID_FIXTURE.to_owned())
        })
        .unwrap();
        let refreshed = Cell::new(false);

        let result =
            read_or_refresh_fdroid_catalog(&db, endpoint(), ProviderCacheMode::UseCached, || {
                refreshed.set(true);
                Err("should not refresh".to_owned())
            })
            .unwrap();

        assert!(!refreshed.get());
        assert_eq!(result.source, ProviderCacheSource::Cache);
        assert_eq!(result.catalog.endpoint.name.as_deref(), Some("F-Droid"));
    }

    #[test]
    fn forced_refresh_failure_returns_stale_catalog_with_diagnostics() {
        let db = CacheDb::open_in_memory().unwrap();
        read_or_refresh_fdroid_catalog(&db, endpoint(), ProviderCacheMode::UseCached, || {
            Ok(FDROID_FIXTURE.to_owned())
        })
        .unwrap();

        let result = read_or_refresh_fdroid_catalog(
            &db,
            endpoint(),
            ProviderCacheMode::ForceRefresh,
            || Err("HTTP 503".to_owned()),
        )
        .unwrap();

        assert_eq!(result.source, ProviderCacheSource::Stale);
        assert_eq!(
            result
                .catalog
                .app("org.fdroid.fdroid")
                .unwrap()
                .name
                .as_deref(),
            Some("F-Droid")
        );
        let codes: Vec<_> = result
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect();
        assert_eq!(codes, vec![CACHE_REFRESH_FAILED, USED_STALE_CACHE]);
    }

    #[test]
    fn json_operation_returns_package_name_matches_from_cached_catalog() {
        let db = CacheDb::open_in_memory().unwrap();
        let first = fdroid_catalog_json(
            &db,
            &json!({
                "index_xml": FDROID_FIXTURE,
                "package_names": ["org.fdroid.fdroid", "missing.package"]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(first["source"], "refreshed");

        let second = fdroid_catalog_json(
            &db,
            &json!({
                "package_names": ["org.fdroid.fdroid"]
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(second["source"], "cache");
        assert_eq!(second["matches"].as_array().unwrap().len(), 1);
        assert_eq!(second["matches"][0]["package_name"], "org.fdroid.fdroid");
    }

    #[test]
    fn known_endpoints_cover_official_and_izzy() {
        let official = known_fdroid_endpoint("official").unwrap();
        assert_eq!(official.index_format, FdroidIndexFormat::V1IndexJar);
        assert_eq!(
            official.signed_jar_url(),
            "https://f-droid.org/repo/index.jar"
        );
        assert_eq!(official.config(), FdroidEndpointConfig::default());

        let izzy = known_fdroid_endpoint_by_url("https://apt.izzysoft.de/fdroid/repo/").unwrap();
        assert_eq!(izzy.endpoint_id, IZZY_ON_DROID_ENDPOINT_ID);
        assert_eq!(izzy.index_format, FdroidIndexFormat::V2EntryJar);
        assert_eq!(
            izzy.signed_jar_url(),
            crate::fdroid_signed_index::IZZY_ON_DROID_ENTRY_JAR_URL
        );
        assert_eq!(
            known_fdroid_endpoint_by_legacy_hub("A2631981-6DE7-4D31-A172-AE934F53BF51")
                .unwrap()
                .endpoint_id,
            IZZY_ON_DROID_ENDPOINT_ID
        );
        assert!(known_fdroid_endpoint("unknown").is_none());
        assert_ne!(official.config().cache_key(), izzy.config().cache_key());
        assert_eq!(
            official.availability_url("org.fdroid.fdroid"),
            "https://f-droid.org/packages/org.fdroid.fdroid"
        );
        assert_eq!(
            izzy.availability_url("app.example"),
            "https://apt.izzysoft.de/fdroid/index/apk/app.example/"
        );
    }

    #[test]
    fn resolve_endpoint_fills_known_urls_and_ids() {
        assert_eq!(
            resolve_fdroid_endpoint(None, None).unwrap(),
            FdroidEndpointConfig::default()
        );
        let izzy = resolve_fdroid_endpoint(Some("izzyondroid"), None).unwrap();
        assert_eq!(izzy.endpoint_url, IZZY_ON_DROID_ENDPOINT_URL);
        assert!(known_fdroid_endpoint_for_config(&izzy).is_some());
        let by_url =
            resolve_fdroid_endpoint(None, Some("https://apt.izzysoft.de/fdroid/repo/")).unwrap();
        assert_eq!(by_url, izzy);
        assert_eq!(
            resolve_fdroid_endpoint(Some("fdroid"), None).unwrap(),
            FdroidEndpointConfig::default()
        );
        assert_eq!(
            resolve_fdroid_endpoint(
                Some("izzyondroid"),
                Some("https://apt.izzysoft.de/fdroid/repo")
            )
            .unwrap(),
            izzy
        );
        assert!(
            resolve_fdroid_endpoint(Some("izzyondroid"), Some(DEFAULT_FDROID_ENDPOINT_URL))
                .is_err()
        );
        let custom = resolve_fdroid_endpoint(Some("mirror"), None).unwrap();
        assert_eq!(custom.endpoint_url, DEFAULT_FDROID_ENDPOINT_URL);
        assert!(known_fdroid_endpoint_for_config(&custom).is_none());
    }

    fn catalog_refresh_accepts_v2_index_json() {
        let db = CacheDb::open_in_memory().unwrap();
        let v2 = r#"{"repo": {"address": "https://apt.izzysoft.de/fdroid/repo", "timestamp": 1},
            "packages": {"app.example": {"metadata": {"name": {"en-US": "Example"}},
            "versions": {"x": {"file": {"name": "/app.example_3.apk", "sha256": "33", "size": 3},
            "manifest": {"versionName": "3.0", "versionCode": 3}}}}}}"#;
        let result = read_or_refresh_fdroid_catalog(
            &db,
            known_fdroid_endpoint(IZZY_ON_DROID_ENDPOINT_ID)
                .unwrap()
                .config(),
            ProviderCacheMode::UseCached,
            || Ok(v2.to_owned()),
        )
        .unwrap();
        let app = result.app("app.example").unwrap();
        assert_eq!(app.packages[0].apk_name, "app.example_3.apk");
        assert_eq!(
            app.update_candidates(&result.catalog.endpoint)[0].artifacts[0].url,
            "https://apt.izzysoft.de/fdroid/repo/app.example_3.apk"
        );
    }
}
