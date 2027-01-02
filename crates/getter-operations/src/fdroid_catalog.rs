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
#[cfg(feature = "lua")]
use getter_core::{json_view::JsonView, xml_view::XmlView, UpdateCandidate};
use getter_providers::{parse_fdroid_index_document, FdroidApp, FdroidCatalog, FdroidCatalogError};
use getter_storage::{CacheDb, StorageError};
#[cfg(feature = "lua")]
use mlua::{Lua, Table, Value as LuaValue};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
#[cfg(feature = "lua")]
use std::path::Path;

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

    pub fn raw_index_cache_key(&self) -> String {
        format!(
            "{FDROID_PROVIDER_ID}:fdroid-index-raw:{}:{}",
            self.endpoint_id,
            digest_hex(&self.endpoint_url),
        )
    }

    pub fn v2_raw_cache_key(&self) -> String {
        self.raw_index_cache_key()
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

#[cfg(feature = "lua")]
fn lua_eval_fdroid_module() -> Result<(Lua, Table), String> {
    let lua = Lua::new();
    let module: Table = lua
        .load(include_str!("../../getter-core/src/luaclass/fdroid.lua"))
        .eval()
        .map_err(|e| e.to_string())?;
    Ok((lua, module))
}

#[cfg(feature = "lua")]
fn lua_value_to_json_val(value: LuaValue) -> mlua::Result<Value> {
    match value {
        LuaValue::Nil => Ok(Value::Null),
        LuaValue::Boolean(b) => Ok(Value::Bool(b)),
        LuaValue::Integer(i) => Ok(Value::Number(i.into())),
        LuaValue::Number(n) => serde_json::Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| mlua::Error::external("non-finite number")),
        LuaValue::String(s) => Ok(Value::String(s.to_str()?.to_owned())),
        LuaValue::Table(tbl) => {
            let mut int_keys = Vec::new();
            let mut is_seq = true;
            for pair in tbl.pairs::<LuaValue, LuaValue>() {
                let (k, _) = pair?;
                match k {
                    LuaValue::Integer(i) if i >= 1 => int_keys.push(i),
                    _ => {
                        is_seq = false;
                        break;
                    }
                }
            }
            if is_seq && !int_keys.is_empty() {
                int_keys.sort_unstable();
                let contiguous = int_keys
                    .iter()
                    .enumerate()
                    .all(|(idx, k)| usize::try_from(*k) == Ok(idx + 1));
                if contiguous {
                    let mut arr = Vec::with_capacity(int_keys.len());
                    for idx in 1..=int_keys.len() {
                        let v: LuaValue = tbl.raw_get(idx)?;
                        arr.push(lua_value_to_json_val(v)?);
                    }
                    return Ok(Value::Array(arr));
                }
            }
            let mut map = serde_json::Map::new();
            for pair in tbl.pairs::<LuaValue, LuaValue>() {
                let (k, v) = pair?;
                let key = match k {
                    LuaValue::String(s) => s.to_str()?.to_owned(),
                    LuaValue::Integer(i) => i.to_string(),
                    _ => continue,
                };
                map.insert(key, lua_value_to_json_val(v)?);
            }
            Ok(Value::Object(map))
        }
        _ => Ok(Value::Null),
    }
}

#[cfg(feature = "lua")]
fn normalize_empty_array_field(obj: &mut serde_json::Map<String, Value>, key: &str) {
    if matches!(obj.get(key), Some(Value::Object(m)) if m.is_empty()) {
        obj.insert(key.to_owned(), Value::Array(Vec::new()));
    }
}

/// Parses an F-Droid v2 `index-v2.json` document through `luaclass/fdroid.lua`
/// over a lazy, content-cached `JsonView`.
#[cfg(feature = "lua")]
pub fn parse_fdroid_index_v2_via_lua(json: &str) -> Result<FdroidCatalog, String> {
    let (lua, module) = lua_eval_fdroid_module()?;
    let view = JsonView::into_lua_value_cached(&lua, json.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let parse_fn: mlua::Function = module.get("parse_v2_catalog").map_err(|e| e.to_string())?;
    let val: LuaValue = parse_fn.call(view).map_err(|e| e.to_string())?;
    let mut json_val = lua_value_to_json_val(val).map_err(|e| e.to_string())?;
    if let Some(root) = json_val.as_object_mut() {
        normalize_empty_array_field(root, "apps");
        if let Some(Value::Array(apps)) = root.get_mut("apps") {
            for app in apps {
                if let Some(app_obj) = app.as_object_mut() {
                    normalize_empty_array_field(app_obj, "packages");
                }
            }
        }
    }
    serde_json::from_value(json_val).map_err(|e| e.to_string())
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq)]
pub struct FdroidLuaPackageResult {
    pub found: bool,
    pub endpoint: getter_providers::FdroidEndpoint,
    pub app: Option<FdroidApp>,
    pub candidates: Vec<UpdateCandidate>,
}

#[cfg(feature = "lua")]
fn eval_fdroid_v2_package_on_view(
    lua: &Lua,
    module: &Table,
    view: LuaValue,
    package_name: &str,
    endpoint_url: Option<&str>,
    preferred_abis: Option<&[String]>,
) -> Result<FdroidLuaPackageResult, String> {
    let options = lua.create_table().map_err(|e| e.to_string())?;
    if let Some(abis) = preferred_abis {
        let abi_tbl = lua
            .create_table_with_capacity(abis.len(), 0)
            .map_err(|e| e.to_string())?;
        for (idx, abi) in abis.iter().enumerate() {
            abi_tbl
                .raw_set(idx + 1, abi.as_str())
                .map_err(|e| e.to_string())?;
        }
        options
            .set("preferred_abis", abi_tbl)
            .map_err(|e| e.to_string())?;
    }
    let fn_ref: mlua::Function = module
        .get("update_candidates_from_v2")
        .map_err(|e| e.to_string())?;
    let val: LuaValue = fn_ref
        .call((view, package_name, endpoint_url, options))
        .map_err(|e| e.to_string())?;
    let mut json_val = lua_value_to_json_val(val).map_err(|e| e.to_string())?;
    let root = json_val
        .as_object_mut()
        .ok_or_else(|| "fdroid.update_candidates_from_v2 returned non-object".to_owned())?;
    let found = root.get("found").and_then(Value::as_bool).unwrap_or(false);
    let endpoint: getter_providers::FdroidEndpoint =
        serde_json::from_value(root.remove("endpoint").unwrap_or_else(|| json!({})))
            .map_err(|e| e.to_string())?;
    let app = match root.remove("app") {
        Some(mut app_val) if !app_val.is_null() => {
            if let Some(app_obj) = app_val.as_object_mut() {
                normalize_empty_array_field(app_obj, "packages");
            }
            Some(serde_json::from_value::<FdroidApp>(app_val).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    normalize_empty_array_field(root, "candidates");
    let candidates_val = root
        .remove("candidates")
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let candidates: Vec<UpdateCandidate> = match candidates_val {
        Value::Array(items) => items
            .into_iter()
            .map(|mut item| {
                if let Some(obj) = item.as_object_mut() {
                    normalize_empty_array_field(obj, "depends");
                    normalize_empty_array_field(obj, "artifacts");
                }
                serde_json::from_value::<UpdateCandidate>(item)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?,
        _ => Vec::new(),
    };
    Ok(FdroidLuaPackageResult {
        found,
        endpoint,
        app,
        candidates,
    })
}

/// Evaluates a single F-Droid package against a v2 JSON index file in a fresh
/// Lua VM backed by the process-wide content-cached lazy `JsonView`.
#[cfg(feature = "lua")]
pub fn fdroid_v2_update_candidates_from_file_via_lua(
    path: &Path,
    package_name: &str,
    endpoint_url: Option<&str>,
    preferred_abis: Option<&[String]>,
) -> Result<FdroidLuaPackageResult, String> {
    let (lua, module) = lua_eval_fdroid_module()?;
    let view = JsonView::into_lua_value_cached_file(&lua, path).map_err(|e| e.to_string())?;
    eval_fdroid_v2_package_on_view(
        &lua,
        &module,
        view,
        package_name,
        endpoint_url,
        preferred_abis,
    )
}

/// Evaluates a single F-Droid package against v2 JSON bytes (optionally keyed by
/// a precomputed content digest) in a fresh Lua VM backed by the process-wide
/// content-cached lazy `JsonView`.
#[cfg(feature = "lua")]
pub fn fdroid_v2_update_candidates_via_lua(
    json_bytes: &[u8],
    expected_sha256: Option<[u8; 32]>,
    package_name: &str,
    endpoint_url: Option<&str>,
    preferred_abis: Option<&[String]>,
) -> Result<FdroidLuaPackageResult, String> {
    let (lua, module) = lua_eval_fdroid_module()?;
    let view = match expected_sha256 {
        Some(sha) => {
            JsonView::into_lua_value_cached_by_sha256(&lua, sha, || Ok(json_bytes.to_vec()))
                .map_err(|e| e.to_string())?
        }
        None => {
            JsonView::into_lua_value_cached(&lua, json_bytes.to_vec()).map_err(|e| e.to_string())?
        }
    };
    eval_fdroid_v2_package_on_view(
        &lua,
        &module,
        view,
        package_name,
        endpoint_url,
        preferred_abis,
    )
}

#[cfg(feature = "lua")]
#[derive(Debug, Clone, PartialEq)]
pub struct FdroidV2PackageCheckResult {
    pub endpoint: FdroidEndpointConfig,
    pub cache_key: String,
    pub found: bool,
    pub candidates: Vec<UpdateCandidate>,
    pub source: ProviderCacheSource,
    pub source_response_sha512: Vec<String>,
    pub provenance_schema_version: Option<String>,
    pub diagnostics: Vec<ProviderCacheDiagnostic>,
}

#[cfg(feature = "lua")]
fn parse_hex_sha256(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!("invalid sha256 hex length {}", hex.len()));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

#[cfg(feature = "lua")]
fn eval_fdroid_v1_package_on_view(
    _lua: &Lua,
    module: &Table,
    view: LuaValue,
    package_name: &str,
    endpoint_url: Option<&str>,
) -> Result<FdroidLuaPackageResult, String> {
    let fn_ref: mlua::Function = module
        .get("update_candidates_from_v1")
        .map_err(|e| e.to_string())?;
    let val: LuaValue = fn_ref
        .call((view, package_name, endpoint_url))
        .map_err(|e| e.to_string())?;
    let mut json_val = lua_value_to_json_val(val).map_err(|e| e.to_string())?;
    let root = json_val
        .as_object_mut()
        .ok_or_else(|| "fdroid.update_candidates_from_v1 returned non-object".to_owned())?;
    let found = root.get("found").and_then(Value::as_bool).unwrap_or(false);
    let endpoint: getter_providers::FdroidEndpoint =
        serde_json::from_value(root.remove("endpoint").unwrap_or_else(|| json!({})))
            .map_err(|e| e.to_string())?;
    let app = match root.remove("app") {
        Some(mut app_val) if !app_val.is_null() => {
            if let Some(app_obj) = app_val.as_object_mut() {
                normalize_empty_array_field(app_obj, "packages");
            }
            Some(serde_json::from_value::<FdroidApp>(app_val).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    normalize_empty_array_field(root, "candidates");
    let candidates_val = root
        .remove("candidates")
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let candidates: Vec<UpdateCandidate> = match candidates_val {
        Value::Array(items) => items
            .into_iter()
            .map(|mut item| {
                if let Some(obj) = item.as_object_mut() {
                    normalize_empty_array_field(obj, "depends");
                    normalize_empty_array_field(obj, "artifacts");
                }
                serde_json::from_value::<UpdateCandidate>(item)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?,
        _ => Vec::new(),
    };
    Ok(FdroidLuaPackageResult {
        found,
        endpoint,
        app,
        candidates,
    })
}

#[cfg(feature = "lua")]
fn fdroid_refresh_lock(cache_key: &str) -> std::sync::Arc<std::sync::Mutex<()>> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let registry = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = match registry.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    Arc::clone(
        guard
            .entry(cache_key.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

#[cfg(feature = "lua")]
fn write_raw_index_cache_file(
    data_dir: &Path,
    cache_key: &str,
    body: &[u8],
    sha256_hex: &str,
    is_json: bool,
) -> Result<(String, String), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let cache_dir = data_dir.join("cache").join("fdroid");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|err| format!("failed to create F-Droid cache directory: {err}"))?;
    let key_hash = &digest_hex(cache_key)[..24];
    let ext = if is_json { "v2.json" } else { "v1.xml" };
    let file_name = format!("{key_hash}-{}.{ext}", &sha256_hex[..16]);
    let rel_path = format!("fdroid/{file_name}");
    let target = cache_dir.join(&file_name);
    if !target.exists() {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = cache_dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
        let write_res = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut file| {
                file.write_all(body)?;
                file.flush()
            });
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("failed to write F-Droid raw cache file: {err}"));
        }
        if let Err(err) = std::fs::rename(&tmp, &target) {
            let _ = std::fs::remove_file(&tmp);
            // Another concurrent writer may have committed the exact same content-addressed file.
            if !target.exists() {
                return Err(format!("failed to commit F-Droid raw cache file: {err}"));
            }
        }
    }
    Ok((rel_path, file_name))
}

#[cfg(feature = "lua")]
fn sweep_orphaned_raw_cache_files(data_dir: &Path, cache_key: &str, keep_file_name: &str) {
    let cache_dir = data_dir.join("cache").join("fdroid");
    let key_hash = &digest_hex(cache_key)[..24];
    let prefix = format!("{key_hash}-");
    let tmp_prefix = format!(".{key_hash}-");
    let Ok(entries) = std::fs::read_dir(&cache_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name == keep_file_name {
            continue;
        }
        if name.starts_with(&prefix) || (name.starts_with(&tmp_prefix) && name.contains(".tmp.")) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(feature = "lua")]
fn resolve_valid_raw_cache_path(
    data_dir: &Path,
    row: &getter_storage::StoredProviderResponse,
) -> Option<std::path::PathBuf> {
    let format = row.response_json.get("format").and_then(Value::as_str)?;
    if !matches!(format, "v2_raw_file" | "v1_raw_file") {
        return None;
    }
    let rel_path = row.response_json.get("rel_path").and_then(Value::as_str)?;
    let rel = Path::new(rel_path);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::RootDir
            )
        })
        || !rel_path.starts_with("fdroid/")
    {
        return None;
    }
    let cache_fdroid_root = std::fs::canonicalize(data_dir.join("cache").join("fdroid")).ok()?;
    let abs_path = std::fs::canonicalize(data_dir.join("cache").join(rel)).ok()?;
    if !abs_path.starts_with(&cache_fdroid_root) || !abs_path.is_file() {
        return None;
    }
    Some(abs_path)
}

#[cfg(feature = "lua")]
const FDROID_BATCH_FORCE_REFRESH_COALESCE_WINDOW: std::time::Duration =
    std::time::Duration::from_secs(15);

#[cfg(feature = "lua")]
type FdroidForceRefreshKey = (std::path::PathBuf, String);

#[cfg(feature = "lua")]
type FdroidForceRefreshMap =
    std::collections::HashMap<FdroidForceRefreshKey, (std::time::Instant, String)>;

#[cfg(feature = "lua")]
fn fdroid_recent_force_refreshes() -> &'static std::sync::Mutex<FdroidForceRefreshMap> {
    static RECENT: std::sync::OnceLock<std::sync::Mutex<FdroidForceRefreshMap>> =
        std::sync::OnceLock::new();
    RECENT.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(feature = "lua")]
fn coalesce_key(data_dir: &Path, cache_key: &str) -> FdroidForceRefreshKey {
    let dir = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    (dir, cache_key.to_owned())
}

#[cfg(feature = "lua")]
fn should_coalesce_batch_force_refresh(
    data_dir: &Path,
    cache_key: &str,
    package_name: &str,
) -> bool {
    let key = coalesce_key(data_dir, cache_key);
    let now = std::time::Instant::now();
    if let Ok(mut map) = fdroid_recent_force_refreshes().lock() {
        map.retain(|_, (at, _)| {
            now.saturating_duration_since(*at) < FDROID_BATCH_FORCE_REFRESH_COALESCE_WINDOW
        });
        if let Some((at, last_pkg)) = map.get(&key) {
            if now.saturating_duration_since(*at) < FDROID_BATCH_FORCE_REFRESH_COALESCE_WINDOW
                && last_pkg != package_name
            {
                return true;
            }
        }
    }
    false
}

#[cfg(feature = "lua")]
fn record_batch_force_refresh(data_dir: &Path, cache_key: &str, package_name: &str) {
    let key = coalesce_key(data_dir, cache_key);
    if let Ok(mut map) = fdroid_recent_force_refreshes().lock() {
        map.insert(key, (std::time::Instant::now(), package_name.to_owned()));
    }
}

/// Real product path for single-package F-Droid v2 update checks:
/// - Signature verification stays in Rust (`refresh_json`).
/// - Verified raw `index-v2.json` is stored on disk under `<data_dir>/cache/fdroid/`
///   with a small pointer + verified SHA-256 + provenance in `cache.db`
///   (under `endpoint.v2_raw_cache_key()`, separate from full-catalog entries).
/// - Only the requested package is parsed in Lua via `luaclass.fdroid.update_candidates_from_v2`
///   over the process-wide content-cached lazy `JsonView` (no production ABI filtering).
#[cfg(feature = "lua")]
pub fn read_or_refresh_fdroid_v2_package_via_lua<F>(
    db: &CacheDb,
    data_dir: &Path,
    endpoint: FdroidEndpointConfig,
    package_name: &str,
    mode: ProviderCacheMode,
    refresh_json: F,
) -> Result<FdroidV2PackageCheckResult, FdroidCatalogOperationError>
where
    F: FnOnce() -> Result<String, String>,
{
    read_or_refresh_fdroid_package_via_lua_conditional(
        db,
        data_dir,
        endpoint,
        package_name,
        mode,
        |_cond| {
            refresh_json().map(|body| crate::onboarding::FdroidConditionalFetch::Fresh {
                body,
                etag: None,
                last_modified: None,
            })
        },
    )
}

/// Real product path for single-package F-Droid update checks (both v1 XML via
/// `XmlView` and v2 JSON via `JsonView`):
/// - Signature verification stays 100% in Rust (`refresh`).
/// - Supports conditional refresh: v1 `If-None-Match`/`If-Modified-Since` (304)
///   and v2 verified `entry.jar` `sha256` no-op short-circuit.
/// - Verified raw index is stored under `<data_dir>/cache/fdroid/` with a small
///   pointer + verified SHA-256 + `source_response_sha512` + `freshness_json`
///   in `cache.db`.
/// - Only the requested package is parsed in Lua via `luaclass.fdroid` over the
///   shared process-wide content-cached `JsonView` / `XmlView`.
#[cfg(feature = "lua")]
pub fn read_or_refresh_fdroid_package_via_lua_conditional<F>(
    db: &CacheDb,
    data_dir: &Path,
    endpoint: FdroidEndpointConfig,
    package_name: &str,
    mode: ProviderCacheMode,
    refresh: F,
) -> Result<FdroidV2PackageCheckResult, FdroidCatalogOperationError>
where
    F: FnOnce(
        &crate::onboarding::FdroidConditionalRequest,
    ) -> Result<crate::onboarding::FdroidConditionalFetch, String>,
{
    use sha2::Sha256;

    let cache_key = endpoint.raw_index_cache_key();

    // Fast path for warm UseCached/CacheOnly hits: avoid taking the per-key
    // refresh lock when a valid pointer + raw file already exists on disk.
    let initial_row = db.provider_response(&cache_key)?;
    let initial_has_valid_file = initial_row
        .as_ref()
        .is_some_and(|row| resolve_valid_raw_cache_path(data_dir, row).is_some());
    let needs_lock = match mode {
        ProviderCacheMode::ForceRefresh => true,
        ProviderCacheMode::UseCached => !initial_has_valid_file,
        ProviderCacheMode::CacheOnly => false,
    };
    let key_lock = if needs_lock {
        Some(fdroid_refresh_lock(&cache_key))
    } else {
        None
    };
    let _refresh_guard = key_lock.as_ref().map(|lock| match lock.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    });

    // Re-read after acquiring the refresh lock so concurrent cold callers see
    // the freshly committed pointer from the winning thread.
    let existing_row = if needs_lock {
        db.provider_response(&cache_key)?
    } else {
        initial_row
    };
    let existing_file_valid = existing_row
        .as_ref()
        .is_some_and(|row| resolve_valid_raw_cache_path(data_dir, row).is_some());

    // If cache.db has a pointer row whose raw file is missing on disk:
    // - CacheOnly must report a clean CacheOnlyMiss.
    // - UseCached must escalate to ForceRefresh to self-heal from the network.
    // - Never send conditional headers (If-None-Match / cached_index_sha256)
    //   when the raw file is missing, so the server never replies 304 without
    //   local bytes to read.
    if mode == ProviderCacheMode::CacheOnly && !existing_file_valid {
        return Err(FdroidCatalogOperationError::Cache(
            ProviderCacheOperationError::CacheOnlyMiss {
                provider: FDROID_PROVIDER_ID.to_owned(),
                cache_key,
            },
        ));
    }
    let coalesced = mode == ProviderCacheMode::ForceRefresh
        && existing_file_valid
        && should_coalesce_batch_force_refresh(data_dir, &cache_key, package_name);
    let effective_mode = if coalesced {
        ProviderCacheMode::UseCached
    } else if mode == ProviderCacheMode::UseCached && existing_row.is_some() && !existing_file_valid
    {
        ProviderCacheMode::ForceRefresh
    } else {
        mode
    };
    let cond = if existing_file_valid {
        existing_row
            .as_ref()
            .map(|row| crate::onboarding::FdroidConditionalRequest {
                etag: row
                    .freshness_json
                    .get("etag")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                last_modified: row
                    .freshness_json
                    .get("last_modified")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                cached_index_sha256: row
                    .response_json
                    .get("sha256")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
            .unwrap_or_default()
    } else {
        crate::onboarding::FdroidConditionalRequest::default()
    };

    let mut fresh_eval: Option<FdroidLuaPackageResult> = None;
    let mut committed_file_name: Option<String> = None;

    let cache_result = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: FDROID_PROVIDER_ID,
            mode: effective_mode,
        },
        || match refresh(&cond)? {
            crate::onboarding::FdroidConditionalFetch::NotModified => {
                if !existing_file_valid {
                    return Err(
                        "conditional F-Droid refresh returned NotModified while local raw cache file is missing"
                            .to_owned(),
                    );
                }
                let row = existing_row.clone().ok_or_else(|| {
                    "conditional F-Droid refresh returned NotModified without a cached entry"
                        .to_owned()
                })?;
                Ok(ProviderResponseRefresh {
                    response_json: row.response_json,
                    source_response_sha512: row.source_response_sha512,
                    freshness_json: row.freshness_json,
                })
            }
            crate::onboarding::FdroidConditionalFetch::Fresh {
                body,
                etag,
                last_modified,
            } => {
                let is_json = body.trim_start().starts_with('{');
                let raw_bytes = body.into_bytes();
                let source_digest = source_response_sha512(&raw_bytes);
                let sha256_arr: [u8; 32] = Sha256::digest(&raw_bytes).into();
                let sha256_hex = getter_core::hex_lower(sha256_arr);

                // Write raw file before transferring ownership of raw_bytes into
                // the shared view cache, avoiding a second 20-80 MiB buffer copy.
                let (rel_path, file_name) = write_raw_index_cache_file(
                    data_dir,
                    &cache_key,
                    &raw_bytes,
                    &sha256_hex,
                    is_json,
                )?;

                // Validate + evaluate requested package once via Lua. On parse
                // failure, remove the newly written invalid file before returning.
                let eval_res = if is_json {
                    let (lua, module) = lua_eval_fdroid_module()?;
                    let view = JsonView::into_lua_value_cached_by_digests(
                        &lua,
                        sha256_arr,
                        Some(&source_digest),
                        move || Ok(raw_bytes),
                    )
                    .map_err(|e| e.to_string())?;
                    eval_fdroid_v2_package_on_view(
                        &lua,
                        &module,
                        view,
                        package_name,
                        Some(&endpoint.endpoint_url),
                        None,
                    )
                } else {
                    let (lua, module) = lua_eval_fdroid_module()?;
                    let view = XmlView::into_lua_value_cached_by_digests(
                        &lua,
                        sha256_arr,
                        Some(&source_digest),
                        move || Ok(raw_bytes),
                    )
                    .map_err(|e| e.to_string())?;
                    eval_fdroid_v1_package_on_view(
                        &lua,
                        &module,
                        view,
                        package_name,
                        Some(&endpoint.endpoint_url),
                    )
                };
                let pkg_res = match eval_res {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = std::fs::remove_file(
                            data_dir.join("cache").join("fdroid").join(&file_name),
                        );
                        return Err(err);
                    }
                };
                fresh_eval = Some(pkg_res);
                committed_file_name = Some(file_name);

                let format = if is_json {
                    "v2_raw_file"
                } else {
                    "v1_raw_file"
                };
                let mut freshness = serde_json::Map::new();
                if let Some(etag) = etag {
                    freshness.insert("etag".to_owned(), Value::String(etag));
                }
                if let Some(lm) = last_modified {
                    freshness.insert("last_modified".to_owned(), Value::String(lm));
                }
                Ok(ProviderResponseRefresh {
                    response_json: json!({
                        "format": format,
                        "rel_path": rel_path,
                        "sha256": sha256_hex,
                    }),
                    source_response_sha512: vec![source_digest],
                    freshness_json: Value::Object(freshness),
                })
            }
        },
    )?;

    if let Some(keep_name) = committed_file_name.as_deref() {
        sweep_orphaned_raw_cache_files(data_dir, &cache_key, keep_name);
    }
    // Release the per-key refresh lock before evaluating warm cache hits.
    drop(_refresh_guard);

    if effective_mode == ProviderCacheMode::ForceRefresh
        && cache_result.source == ProviderCacheSource::Refreshed
    {
        record_batch_force_refresh(data_dir, &cache_key, package_name);
    }
    let response = cache_result.response;
    if let (ProviderCacheSource::Refreshed, Some(pkg_res)) = (cache_result.source, fresh_eval) {
        return Ok(FdroidV2PackageCheckResult {
            endpoint,
            cache_key,
            found: pkg_res.found,
            candidates: pkg_res.candidates,
            source: cache_result.source,
            source_response_sha512: response.source_response_sha512,
            provenance_schema_version: response.provenance_schema_version,
            diagnostics: cache_result.diagnostics,
        });
    }

    let format = response.response_json.get("format").and_then(Value::as_str);
    if matches!(format, Some("v2_raw_file" | "v1_raw_file")) {
        let rel_path = response
            .response_json
            .get("rel_path")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                FdroidCatalogOperationError::InvalidRequest("missing raw_file rel_path".to_owned())
            })?;
        let sha_hex = response
            .response_json
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                FdroidCatalogOperationError::InvalidRequest("missing raw_file sha256".to_owned())
            })?;
        let expected_sha =
            parse_hex_sha256(sha_hex).map_err(FdroidCatalogOperationError::InvalidRequest)?;
        let expected_sha512 = response
            .source_response_sha512
            .first()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                FdroidCatalogOperationError::InvalidRequest(
                    "cached F-Droid pointer is missing source_response_sha512 provenance"
                        .to_owned(),
                )
            })?;
        let abs_path = resolve_valid_raw_cache_path(data_dir, &response).ok_or_else(|| {
            FdroidCatalogOperationError::InvalidRequest(format!(
                "cached F-Droid index '{rel_path}' unavailable or outside cache/fdroid"
            ))
        })?;
        let (lua, module) =
            lua_eval_fdroid_module().map_err(FdroidCatalogOperationError::InvalidRequest)?;
        let pkg_res = if format == Some("v2_raw_file") {
            let view = JsonView::into_lua_value_cached_by_digests(
                &lua,
                expected_sha,
                Some(expected_sha512),
                || {
                    std::fs::read(&abs_path).map_err(|err| {
                        mlua::Error::external(format!(
                            "failed to read cached F-Droid v2 index '{}': {err}",
                            abs_path.display()
                        ))
                    })
                },
            )
            .map_err(|err| FdroidCatalogOperationError::InvalidRequest(err.to_string()))?;
            eval_fdroid_v2_package_on_view(
                &lua,
                &module,
                view,
                package_name,
                Some(&endpoint.endpoint_url),
                None,
            )
            .map_err(FdroidCatalogOperationError::InvalidRequest)?
        } else {
            let view = XmlView::into_lua_value_cached_by_digests(
                &lua,
                expected_sha,
                Some(expected_sha512),
                || {
                    std::fs::read(&abs_path).map_err(|err| {
                        mlua::Error::external(format!(
                            "failed to read cached F-Droid v1 index '{}': {err}",
                            abs_path.display()
                        ))
                    })
                },
            )
            .map_err(|err| FdroidCatalogOperationError::InvalidRequest(err.to_string()))?;
            eval_fdroid_v1_package_on_view(
                &lua,
                &module,
                view,
                package_name,
                Some(&endpoint.endpoint_url),
            )
            .map_err(FdroidCatalogOperationError::InvalidRequest)?
        };
        return Ok(FdroidV2PackageCheckResult {
            endpoint,
            cache_key,
            found: pkg_res.found,
            candidates: pkg_res.candidates,
            source: cache_result.source,
            source_response_sha512: response.source_response_sha512,
            provenance_schema_version: response.provenance_schema_version,
            diagnostics: cache_result.diagnostics,
        });
    }

    let catalog: FdroidCatalog = serde_json::from_value(response.response_json)?;
    let (found, candidates) = match catalog.app(package_name) {
        Some(app) => {
            let ep = getter_providers::FdroidEndpoint {
                name: catalog.endpoint.name.clone(),
                url: Some(endpoint.endpoint_url.clone()),
                timestamp: catalog.endpoint.timestamp.clone(),
            };
            (true, app.update_candidates(&ep))
        }
        None => (false, Vec::new()),
    };
    Ok(FdroidV2PackageCheckResult {
        endpoint,
        cache_key,
        found,
        candidates,
        source: cache_result.source,
        source_response_sha512: response.source_response_sha512,
        provenance_schema_version: response.provenance_schema_version,
        diagnostics: cache_result.diagnostics,
    })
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

    #[cfg(feature = "lua")]
    #[test]
    fn batch_force_refresh_across_distinct_packages_coalesces_to_one_refresh() {
        use crate::onboarding::FdroidConditionalFetch;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let db = CacheDb::open(dir.path().join("cache.db")).unwrap();
        let ep = endpoint();
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<fdroid>
  <repo name="F-Droid" timestamp="1700000000" url="https://f-droid.org/repo" />
  <application id="org.app.one">
    <name>App One</name>
    <package><version>1.0</version><versioncode>1</versioncode><apkname>one.apk</apkname></package>
  </application>
  <application id="org.app.two">
    <name>App Two</name>
    <package><version>2.0</version><versioncode>2</versioncode><apkname>two.apk</apkname></package>
  </application>
  <application id="org.app.three">
    <name>App Three</name>
    <package><version>3.0</version><versioncode>3</versioncode><apkname>three.apk</apkname></package>
  </application>
</fdroid>"#;
        let fetches = AtomicUsize::new(0);
        for (pkg, expected_ver) in [
            ("org.app.one", "1.0"),
            ("org.app.two", "2.0"),
            ("org.app.three", "3.0"),
        ] {
            let res = read_or_refresh_fdroid_package_via_lua_conditional(
                &db,
                dir.path(),
                ep.clone(),
                pkg,
                ProviderCacheMode::ForceRefresh,
                |_| {
                    fetches.fetch_add(1, Ordering::SeqCst);
                    Ok(FdroidConditionalFetch::Fresh {
                        body: xml.to_owned(),
                        etag: None,
                        last_modified: None,
                    })
                },
            )
            .unwrap();
            assert!(res.found);
            assert_eq!(res.candidates[0].version, expected_ver);
        }
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "3-package ForceRefresh batch must issue only 1 repository refresh"
        );
    }

    #[cfg(feature = "lua")]
    #[test]
    fn conditional_refresh_passes_validators_and_keeps_verified_raw_file_on_not_modified() {
        use crate::onboarding::{FdroidConditionalFetch, FdroidConditionalRequest};
        use std::cell::RefCell;

        let dir = tempfile::tempdir().unwrap();
        let db = CacheDb::open(dir.path().join("cache.db")).unwrap();
        let ep = endpoint();

        // 1. First refresh stores v1 raw XML + ETag/Last-Modified validators.
        let first = read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep.clone(),
            "org.fdroid.fdroid",
            ProviderCacheMode::UseCached,
            |cond| {
                assert_eq!(cond, &FdroidConditionalRequest::default());
                Ok(FdroidConditionalFetch::Fresh {
                    body: FDROID_FIXTURE.to_owned(),
                    etag: Some(r#""etag-v1""#.to_owned()),
                    last_modified: Some("Fri, 01 Jan 2027 09:57:44 GMT".to_owned()),
                })
            },
        )
        .unwrap();
        assert!(first.found);
        assert_eq!(first.candidates[0].version, "1.20.0");

        // 2. Forced refresh receives stored etag, last_modified, and verified sha256,
        //    and NotModified preserves the cached verified index without re-downloading.
        let seen = RefCell::new(None);
        let second = read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep,
            "org.fdroid.fdroid",
            ProviderCacheMode::ForceRefresh,
            |cond| {
                *seen.borrow_mut() = Some(cond.clone());
                Ok(FdroidConditionalFetch::NotModified)
            },
        )
        .unwrap();
        let cond = seen.into_inner().unwrap();
        assert_eq!(cond.etag.as_deref(), Some(r#""etag-v1""#));
        assert_eq!(
            cond.last_modified.as_deref(),
            Some("Fri, 01 Jan 2027 09:57:44 GMT")
        );
        assert_eq!(cond.cached_index_sha256.as_deref().map(str::len), Some(64));
        assert!(second.found);
        assert_eq!(second.candidates[0].version, "1.20.0");
    }

    #[cfg(feature = "lua")]
    #[test]
    fn v2_raw_file_cache_hit_rejects_mismatched_pointer_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let db = CacheDb::open(dir.path().join("cache.db")).unwrap();
        let ep = FdroidEndpointConfig {
            endpoint_id: "izzyondroid".to_owned(),
            endpoint_url: IZZY_ON_DROID_ENDPOINT_URL.to_owned(),
        };
        // Build a > 64 KiB v2 index so it enters the process-wide JsonView cache.
        let mut big = String::from(
            r#"{"repo":{"name":{"en-US":"Izzy"},"address":"https://apt.izzysoft.de/fdroid/repo","timestamp":1700000000},"packages":{"app.demo":{"metadata":{"name":{"en-US":"Demo"}},"versions":{"v1":{"file":{"name":"/demo_1.apk","sha256":"aaa","size":10},"manifest":{"versionName":"1.0","versionCode":1}}}},"#,
        );
        for i in 0..900 {
            if i > 0 {
                big.push(',');
            }
            big.push_str(&format!(
                r#""app.pad.{i:04}":{{"metadata":{{"name":{{"en-US":"Pad {i}"}}}},"versions":{{"v1":{{"file":{{"name":"/p{i}.apk","sha256":"bbb","size":10}},"manifest":{{"versionName":"1.0","versionCode":1}}}}}}}}"#
            ));
        }
        big.push_str("}}");

        // 1. Populate cache & warm process-wide JsonView cache.
        let first = read_or_refresh_fdroid_v2_package_via_lua(
            &db,
            dir.path(),
            ep.clone(),
            "app.demo",
            ProviderCacheMode::UseCached,
            || Ok(big.clone()),
        )
        .unwrap();
        assert!(first.found);
        assert_eq!(first.candidates[0].version, "1.0");

        // 2. Tamper with cache.db row's source_response_sha512 provenance while keeping sha256 identical.
        let cache_key = ep.v2_raw_cache_key();
        let stored = db.provider_response(&cache_key).unwrap().unwrap();
        db.upsert_provider_response(&getter_storage::ProviderResponseUpsert {
            cache_key: stored.cache_key,
            provider: stored.provider,
            response_json: stored.response_json,
            source_response_sha512: vec!["0".repeat(128)],
            freshness_json: stored.freshness_json,
            provenance_schema_version: stored.provenance_schema_version,
        })
        .unwrap();

        // 3. Even with a warm JsonView cache entry for that sha256, mismatched provenance MUST fail!
        let err = read_or_refresh_fdroid_v2_package_via_lua(
            &db,
            dir.path(),
            ep,
            "app.demo",
            ProviderCacheMode::UseCached,
            || Err("should not refresh".to_owned()),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("provenance mismatch"),
            "unexpected error: {err}"
        );
    }

    #[cfg(feature = "lua")]
    #[test]
    fn lua_fdroid_v2_abi_selection_and_universal_fallback() {
        let index = r#"{
          "repo": {"name": {"en-US": "F-Droid"}, "address": "https://f-droid.org/repo", "timestamp": 1700000000},
          "packages": {
            "app.multi.abi": {
              "metadata": {"name": {"en-US": "MultiABI"}, "summary": {"en": "Test app"}},
              "versions": {
                "h_x86": {"file": {"name": "/app_20_x86.apk", "sha256": "aaa", "size": 100}, "manifest": {"versionName": "2.0", "versionCode": 20, "nativecode": ["x86_64"]}},
                "h_arm64": {"file": {"name": "/app_20_arm64.apk", "sha256": "bbb", "size": 200}, "manifest": {"versionName": "2.0", "versionCode": 20, "nativecode": ["arm64-v8a"]}},
                "h_arm32": {"file": {"name": "/app_20_arm32.apk", "sha256": "ccc", "size": 150}, "manifest": {"versionName": "2.0", "versionCode": 20, "nativecode": ["armeabi-v7a"]}},
                "h_univ": {"file": {"name": "/app_19_univ.apk", "sha256": "ddd", "size": 300}, "manifest": {"versionName": "1.9", "versionCode": 19}}
              }
            }
          }
        }"#;
        let abis = vec!["arm64-v8a".to_owned(), "armeabi-v7a".to_owned()];
        let res = fdroid_v2_update_candidates_via_lua(
            index.as_bytes(),
            None,
            "app.multi.abi",
            None,
            Some(&abis),
        )
        .unwrap();
        assert!(res.found);
        // x86_64 filtered out; arm64-v8a ranked before armeabi-v7a for versionCode 20; universal 1.9 kept
        let apk_names: Vec<&str> = res
            .candidates
            .iter()
            .map(|c| c.artifacts[0].name.as_str())
            .collect();
        assert_eq!(
            apk_names,
            vec!["app_20_arm64.apk", "app_20_arm32.apk", "app_19_univ.apk"]
        );

        // Without preferred_abis, all 4 releases are returned (full parity with Rust)
        let all = fdroid_v2_update_candidates_via_lua(
            index.as_bytes(),
            None,
            "app.multi.abi",
            None,
            None,
        )
        .unwrap();
        assert_eq!(all.candidates.len(), 4);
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

    #[cfg(feature = "lua")]
    #[test]
    fn missing_raw_file_disables_conditional_304_self_heals_use_cached_and_errors_cache_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = CacheDb::open_in_memory().unwrap();
        let ep = endpoint();

        // Initial cold populate with ETag
        let first = read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep.clone(),
            "org.fdroid.fdroid",
            ProviderCacheMode::UseCached,
            |_cond| {
                Ok(crate::onboarding::FdroidConditionalFetch::Fresh {
                    body: FDROID_FIXTURE.to_owned(),
                    etag: Some(r#""etag-1""#.to_owned()),
                    last_modified: Some("Sat, 01 Jan 2027 00:00:00 GMT".to_owned()),
                })
            },
        )
        .unwrap();
        assert!(first.found);

        // Delete all raw files from <data_dir>/cache/fdroid/ while leaving cache.db row intact
        let fdroid_dir = dir.path().join("cache").join("fdroid");
        for entry in std::fs::read_dir(&fdroid_dir).unwrap().flatten() {
            std::fs::remove_file(entry.path()).unwrap();
        }

        // 1. CacheOnly with missing raw file returns clean CacheOnlyMiss
        let cache_only_err = read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep.clone(),
            "org.fdroid.fdroid",
            ProviderCacheMode::CacheOnly,
            |_cond| Err("must not call refresh in CacheOnly".to_owned()),
        )
        .unwrap_err();
        assert!(
            matches!(
                cache_only_err,
                FdroidCatalogOperationError::Cache(
                    ProviderCacheOperationError::CacheOnlyMiss { .. }
                )
            ),
            "expected CacheOnlyMiss, got: {cache_only_err}"
        );

        // 2. ForceRefresh with missing raw file MUST NOT send conditional headers
        let mut saw_conditional = false;
        let healed = read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep.clone(),
            "org.fdroid.fdroid",
            ProviderCacheMode::ForceRefresh,
            |cond| {
                if cond.etag.is_some()
                    || cond.last_modified.is_some()
                    || cond.cached_index_sha256.is_some()
                {
                    saw_conditional = true;
                }
                Ok(crate::onboarding::FdroidConditionalFetch::Fresh {
                    body: FDROID_FIXTURE.to_owned(),
                    etag: Some(r#""etag-2""#.to_owned()),
                    last_modified: None,
                })
            },
        )
        .unwrap();
        assert!(
            !saw_conditional,
            "must not send conditional headers when raw file is missing"
        );
        assert!(healed.found);

        // Delete raw file again and verify UseCached self-heals via fresh fetch
        for entry in std::fs::read_dir(&fdroid_dir).unwrap().flatten() {
            std::fs::remove_file(entry.path()).unwrap();
        }
        let mut use_cached_refreshed = false;
        let healed2 = read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep,
            "org.fdroid.fdroid",
            ProviderCacheMode::UseCached,
            |cond| {
                assert!(cond.etag.is_none() && cond.cached_index_sha256.is_none());
                use_cached_refreshed = true;
                Ok(crate::onboarding::FdroidConditionalFetch::Fresh {
                    body: FDROID_FIXTURE.to_owned(),
                    etag: Some(r#""etag-3""#.to_owned()),
                    last_modified: None,
                })
            },
        )
        .unwrap();
        assert!(use_cached_refreshed);
        assert!(healed2.found);
    }

    #[cfg(feature = "lua")]
    #[test]
    fn raw_cache_sweeps_orphaned_files_on_index_update() {
        let dir = tempfile::tempdir().unwrap();
        let db = CacheDb::open_in_memory().unwrap();
        let ep = endpoint();

        let xml_v1 = FDROID_FIXTURE.to_owned();
        let xml_v2 = FDROID_FIXTURE.replace("1.20.0", "1.21.0");

        read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep.clone(),
            "org.fdroid.fdroid",
            ProviderCacheMode::ForceRefresh,
            |_| {
                Ok(crate::onboarding::FdroidConditionalFetch::Fresh {
                    body: xml_v1,
                    etag: None,
                    last_modified: None,
                })
            },
        )
        .unwrap();

        let fdroid_dir = dir.path().join("cache").join("fdroid");
        let files_before: Vec<_> = std::fs::read_dir(&fdroid_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files_before.len(), 1);
        assert!(files_before[0].ends_with(".v1.xml"));

        read_or_refresh_fdroid_package_via_lua_conditional(
            &db,
            dir.path(),
            ep,
            "org.fdroid.fdroid",
            ProviderCacheMode::ForceRefresh,
            |_| {
                Ok(crate::onboarding::FdroidConditionalFetch::Fresh {
                    body: xml_v2,
                    etag: None,
                    last_modified: None,
                })
            },
        )
        .unwrap();

        let files_after: Vec<_> = std::fs::read_dir(&fdroid_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            files_after.len(),
            1,
            "expected old raw file to be swept; found: {files_after:?}"
        );
        assert_ne!(files_after[0], files_before[0]);
    }

    #[cfg(feature = "lua")]
    #[test]
    fn concurrent_cold_use_cached_refreshes_deduplicate_per_cache_key() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let _init = CacheDb::open(&db_path).unwrap();
        let ep = FdroidEndpointConfig {
            endpoint_id: "concurrent-test-repo".to_owned(),
            endpoint_url: "https://concurrent.example.test/repo".to_owned(),
        };
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(4));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let db_path = db_path.clone();
            let data_dir = dir.path().to_path_buf();
            let ep = ep.clone();
            let calls = Arc::clone(&refresh_calls);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let db = CacheDb::open(&db_path).unwrap();
                barrier.wait();
                read_or_refresh_fdroid_package_via_lua_conditional(
                    &db,
                    &data_dir,
                    ep,
                    "org.fdroid.fdroid",
                    ProviderCacheMode::UseCached,
                    |_| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        Ok(crate::onboarding::FdroidConditionalFetch::Fresh {
                            body: FDROID_FIXTURE.to_owned(),
                            etag: None,
                            last_modified: None,
                        })
                    },
                )
                .unwrap()
            }));
        }

        for h in handles {
            let res = h.join().unwrap();
            assert!(res.found);
        }
        assert_eq!(
            refresh_calls.load(Ordering::SeqCst),
            1,
            "expected concurrent cold UseCached callers to refresh exactly once"
        );
    }

    #[test]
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
