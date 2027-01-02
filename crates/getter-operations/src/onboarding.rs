//! Getter-owned fresh-install setup preview and apply orchestration.

use crate::autogen::{self, AutogenAcceptance, AutogenApplySpec, AutogenOperationError};
use crate::fdroid_autogen;
use crate::fdroid_catalog::{
    known_fdroid_endpoint, FdroidIndexFormat, KnownFdroidEndpoint, DEFAULT_FDROID_ENDPOINT_ID,
};
use crate::fdroid_signed_index::{
    verify_fdroid_entry_jar_with_cert, verify_fdroid_index_jar_with_cert, MAX_ARCHIVE_BYTES,
};
use crate::http_agent::getter_http_agent;
use getter_core::autogen::{
    validate_installed_inventory, InstalledInventory, InstalledInventoryItem,
};
use getter_core::PackageId;
use getter_providers::parse_fdroid_entry_json;
use getter_storage::{CacheDb, MainDb};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Conditional refresh validators carried from the cached provider row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FdroidConditionalRequest {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// Verified SHA-256 hex digest of the cached index body (used for v2 `entry.jar`
    /// no-op short-circuiting).
    pub cached_index_sha256: Option<String>,
}

/// Outcome of a conditional F-Droid index fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdroidConditionalFetch {
    /// Remote index is unchanged (HTTP 304 on v1 `index.jar`, or verified v2
    /// `entry.jar` reports the exact same `index.sha256` as the cached copy).
    NotModified,
    /// Freshly verified index body plus optional HTTP validators for future refreshes.
    Fresh {
        body: String,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

pub trait FdroidCatalogTransport {
    fn fetch_official_index_xml(&self) -> Result<String, String>;

    /// Fetches and verifies the index document of a built-in F-Droid endpoint.
    /// Returns `index.xml` for v1 endpoints and `index-v2.json` for v2
    /// endpoints. The default only supports the official endpoint.
    fn fetch_known_endpoint_index_xml(
        &self,
        endpoint: &KnownFdroidEndpoint,
    ) -> Result<String, String> {
        if endpoint.endpoint_id == DEFAULT_FDROID_ENDPOINT_ID {
            self.fetch_official_index_xml()
        } else {
            Err(format!(
                "F-Droid endpoint '{}' is not supported by this transport",
                endpoint.endpoint_id
            ))
        }
    }

    /// Conditional variant of `fetch_known_endpoint_index_xml`. Defaults to an
    /// unconditional fetch for mock transports that don't override it.
    fn fetch_known_endpoint_index_conditional(
        &self,
        endpoint: &KnownFdroidEndpoint,
        _cond: &FdroidConditionalRequest,
    ) -> Result<FdroidConditionalFetch, String> {
        self.fetch_known_endpoint_index_xml(endpoint)
            .map(|body| FdroidConditionalFetch::Fresh {
                body,
                etag: None,
                last_modified: None,
            })
    }
}

/// Live transport. All requests share the getter TLS policy
/// ([`crate::http_agent::getter_http_agent`]), so Android embedders verify
/// certificates with the platform verifier here too.
pub struct UreqFdroidCatalogTransport;

const FDROID_CATALOG_TIMEOUT: Duration = Duration::from_secs(120);

fn read_bounded(
    agent: &ureq::Agent,
    url: &str,
    limit: usize,
    what: &str,
) -> Result<Vec<u8>, String> {
    let response = crate::http_agent::retry_idempotent_get(FDROID_CATALOG_TIMEOUT, |timeout| {
        agent
            .get(url)
            .config()
            .timeout_global(Some(timeout))
            .build()
            .call()
    })
    .map_err(|error| format!("{what} request failed: {error}"))?;
    let mut body = response.into_body().into_reader();
    let mut bytes = Vec::new();
    body.by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{what} read failed: {error}"))?;
    if bytes.len() > limit {
        return Err(format!("{what} exceeds the {limit}-byte limit"));
    }
    Ok(bytes)
}

impl FdroidCatalogTransport for UreqFdroidCatalogTransport {
    fn fetch_official_index_xml(&self) -> Result<String, String> {
        let official = known_fdroid_endpoint(DEFAULT_FDROID_ENDPOINT_ID)
            .ok_or_else(|| "official F-Droid endpoint is not registered".to_owned())?;
        self.fetch_known_endpoint_index_xml(official)
    }

    fn fetch_known_endpoint_index_xml(
        &self,
        endpoint: &KnownFdroidEndpoint,
    ) -> Result<String, String> {
        match self.fetch_known_endpoint_index_conditional(
            endpoint,
            &FdroidConditionalRequest::default(),
        )? {
            FdroidConditionalFetch::Fresh { body, .. } => Ok(body),
            FdroidConditionalFetch::NotModified => Err(format!(
                "{} returned unexpected 304 Not Modified for unconditional request",
                endpoint.endpoint_id
            )),
        }
    }

    fn fetch_known_endpoint_index_conditional(
        &self,
        endpoint: &KnownFdroidEndpoint,
        cond: &FdroidConditionalRequest,
    ) -> Result<FdroidConditionalFetch, String> {
        let agent = getter_http_agent(Some(FDROID_CATALOG_TIMEOUT));
        let id = endpoint.endpoint_id;
        let jar_url = endpoint.signed_jar_url();
        match endpoint.index_format {
            FdroidIndexFormat::V1IndexJar => {
                let response =
                    crate::http_agent::retry_idempotent_get(FDROID_CATALOG_TIMEOUT, |timeout| {
                        let mut req = agent
                            .get(&jar_url)
                            .config()
                            .timeout_global(Some(timeout))
                            .http_status_as_error(false)
                            .build();
                        if let Some(etag) = cond.etag.as_deref() {
                            req = req.header("If-None-Match", etag);
                        }
                        if let Some(lm) = cond.last_modified.as_deref() {
                            req = req.header("If-Modified-Since", lm);
                        }
                        req.call()
                    })
                    .map_err(|error| format!("F-Droid index.jar request failed: {error}"))?;
                let status = response.status().as_u16();
                if status == 304 && (cond.etag.is_some() || cond.last_modified.is_some()) {
                    return Ok(FdroidConditionalFetch::NotModified);
                }
                if !(200..300).contains(&status) {
                    return Err(format!("F-Droid index.jar request returned HTTP {status}"));
                }
                let etag = response
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let last_modified = response
                    .headers()
                    .get("last-modified")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let mut reader = response.into_body().into_reader();
                let mut jar = Vec::new();
                reader
                    .by_ref()
                    .take((MAX_ARCHIVE_BYTES + 1) as u64)
                    .read_to_end(&mut jar)
                    .map_err(|error| format!("F-Droid index.jar read failed: {error}"))?;
                if jar.len() > MAX_ARCHIVE_BYTES {
                    return Err(format!(
                        "F-Droid index.jar exceeds the {MAX_ARCHIVE_BYTES}-byte limit"
                    ));
                }
                let body = verify_fdroid_index_jar_with_cert(&jar, endpoint.cert_sha256)
                    .map_err(|error| format!("{id} index.jar verification failed: {error}"))?;
                Ok(FdroidConditionalFetch::Fresh {
                    body,
                    etag,
                    last_modified,
                })
            }
            FdroidIndexFormat::V2EntryJar => {
                // Always fetch & cryptographically verify entry.jar (2.6 KiB) against the
                // pinned certificate before deciding whether index-v2.json is unchanged.
                let jar = read_bounded(&agent, &jar_url, MAX_ARCHIVE_BYTES, "F-Droid entry.jar")?;
                let entry_json = verify_fdroid_entry_jar_with_cert(&jar, endpoint.cert_sha256)
                    .map_err(|error| format!("{id} entry.jar verification failed: {error}"))?;
                let entry = parse_fdroid_entry_json(&entry_json)
                    .map_err(|error| format!("{id} entry.json is invalid: {error}"))?;
                if let Some(cached_sha) = cond.cached_index_sha256.as_deref() {
                    if cached_sha.eq_ignore_ascii_case(&entry.index.sha256) {
                        return Ok(FdroidConditionalFetch::NotModified);
                    }
                }
                let size = usize::try_from(entry.index.size)
                    .ok()
                    .filter(|size| *size <= MAX_V2_INDEX_BYTES)
                    .ok_or_else(|| format!("{id} index-v2.json size is out of bounds"))?;
                let index_url = format!(
                    "{}{}",
                    endpoint.endpoint_url.trim_end_matches('/'),
                    entry.index.name
                );
                let index = read_bounded(&agent, &index_url, size, "F-Droid index-v2.json")?;
                verify_v2_index_bytes(&index, size, &entry.index.sha256)
                    .map_err(|error| format!("{id} {error}"))?;
                let body = String::from_utf8(index)
                    .map_err(|_| format!("{id} index-v2.json is not UTF-8"))?;
                Ok(FdroidConditionalFetch::Fresh {
                    body,
                    etag: None,
                    last_modified: None,
                })
            }
        }
    }
}

/// Upper bound for a v2 `index-v2.json` (IzzyOnDroid is ~15 MiB).
pub const MAX_V2_INDEX_BYTES: usize = 128 * 1024 * 1024;

fn verify_v2_index_bytes(index: &[u8], size: usize, sha256_hex: &str) -> Result<(), String> {
    if index.len() != size {
        return Err(format!(
            "index-v2.json size mismatch: expected {size}, got {}",
            index.len()
        ));
    }
    let actual = getter_core::hex_lower(Sha256::digest(index));
    if !actual.eq_ignore_ascii_case(sha256_hex) {
        return Err("index-v2.json SHA-256 does not match signed entry.json".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupReadiness {
    NeedsPackageSetup,
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupStatus {
    pub state: SetupReadiness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupCandidateCategory {
    Fdroid,
    InstalledFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupCandidate {
    pub package_id: String,
    pub display_name: Option<String>,
    pub category: SetupCandidateCategory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupDiagnostic {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetupPreview {
    pub format: String,
    pub version: u32,
    pub preview_id: String,
    pub candidates: Vec<SetupCandidate>,
    pub diagnostics: Vec<SetupDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct StoredSetupPreview {
    format: String,
    version: u32,
    preview_id: String,
    candidates: Vec<SetupCandidate>,
    diagnostics: Vec<SetupDiagnostic>,
    fdroid_preview: Value,
    installed_preview: Value,
    inventory: InstalledInventory,
    context_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupAcceptance {
    AcceptAll,
    Accept(Vec<PackageId>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupApplyResult {
    pub readiness: SetupReadiness,
    pub applied_package_ids: Vec<String>,
}

pub fn derive_setup_status(
    has_enabled_tracked_package: bool,
    inventory: &InstalledInventory,
) -> SetupStatus {
    SetupStatus {
        state: if !has_enabled_tracked_package && !inventory.items.is_empty() {
            SetupReadiness::NeedsPackageSetup
        } else {
            SetupReadiness::Ready
        },
    }
}

pub fn derive_setup_status_cache_only(
    data_dir: &Path,
    main_db: &MainDb,
    cache_db: &CacheDb,
    inventory: &InstalledInventory,
) -> Result<SetupStatus, AutogenOperationError> {
    if crate::text_state_store::list_tracked_packages(data_dir)
        .map_err(|error| AutogenOperationError::Repository(error.to_string()))?
        .iter()
        .any(|package| package.enabled)
    {
        return Ok(SetupStatus {
            state: SetupReadiness::Ready,
        });
    }
    let request = json!({
        "mode": "cache_only",
        "installed_inventory": inventory,
    });
    let fdroid_preview = fdroid_autogen::preview_fdroid_packages_json_with_transport(
        data_dir,
        main_db,
        cache_db,
        &request.to_string(),
        None,
    )
    .unwrap_or_else(|_| json!({ "candidates": [] }));
    let matched = fdroid_handled_android_ids(&fdroid_preview);
    let fallback = InstalledInventory::new(
        inventory
            .items
            .iter()
            .filter(|item| match item {
                InstalledInventoryItem::AndroidPackage { package_name, .. } => {
                    !matched.contains(package_name)
                }
                InstalledInventoryItem::MagiskModule { .. } => true,
            })
            .cloned()
            .collect(),
    );
    let fallback_plan = autogen::build_installed_autogen_plan(data_dir, main_db, &fallback)?;
    let actionable =
        !candidate_ids(&fdroid_preview).is_empty() || !fallback_plan.candidates.is_empty();
    Ok(SetupStatus {
        state: if actionable {
            SetupReadiness::NeedsPackageSetup
        } else {
            SetupReadiness::Ready
        },
    })
}

pub fn preview_setup_with_transport(
    data_dir: &Path,
    main_db: &MainDb,
    cache_db: &CacheDb,
    inventory: InstalledInventory,
    transport: &dyn FdroidCatalogTransport,
) -> Result<SetupPreview, AutogenOperationError> {
    validate_installed_inventory(&inventory)
        .map_err(|error| AutogenOperationError::Autogen(error.to_string()))?;
    let android_names: Vec<_> = inventory
        .items
        .iter()
        .filter_map(|item| match item {
            InstalledInventoryItem::AndroidPackage { package_name, .. } => {
                Some(package_name.clone())
            }
            InstalledInventoryItem::MagiskModule { .. } => None,
        })
        .collect();
    let refresh = transport.fetch_official_index_xml();
    let refresh_failed = refresh.is_err();
    let request = match refresh {
        Ok(xml) => {
            json!({"index_xml": xml, "mode": "force_refresh", "package_names": android_names, "installed_inventory": inventory})
        }
        Err(_) => {
            json!({"mode": "force_refresh", "package_names": android_names, "installed_inventory": inventory})
        }
    };
    let mut diagnostics = Vec::new();
    let fdroid_preview = match fdroid_autogen::preview_fdroid_packages_json(
        data_dir,
        main_db,
        cache_db,
        &request.to_string(),
    ) {
        Ok(preview) => preview,
        Err(_) if refresh_failed => {
            diagnostics.push(SetupDiagnostic { code: "setup.fdroid_unavailable".into(), message: "F-Droid catalog is unavailable; installed fallback candidates are still available".into() });
            let (target_alias, target_path, _) = autogen::generated_repository_config(data_dir)?;
            json!({
                "operation": "fdroid.autogen.preview",
                "target_repo_id": target_alias.as_str(),
                "target_repo_path": target_path,
                "candidates": [],
                "diagnostics": [],
            })
        }
        Err(error) => return Err(error),
    };
    for diagnostic in fdroid_preview
        .get("diagnostics")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        diagnostics.push(SetupDiagnostic {
            code: diagnostic
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("setup.fdroid_stale")
                .to_owned(),
            message: diagnostic
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("F-Droid catalog cache is stale")
                .to_owned(),
        });
    }
    let matched_android_ids = fdroid_handled_android_ids(&fdroid_preview);
    let fallback_inventory = InstalledInventory::new(
        inventory
            .items
            .iter()
            .filter(|item| match item {
                InstalledInventoryItem::AndroidPackage { package_name, .. } => {
                    !matched_android_ids.contains(package_name)
                }
                InstalledInventoryItem::MagiskModule { .. } => true,
            })
            .cloned()
            .collect(),
    );
    let installed_plan =
        autogen::build_installed_autogen_plan(data_dir, main_db, &fallback_inventory)?;
    let installed_preview = autogen::installed_preview_json(data_dir, &installed_plan)?;
    let mut candidates = Vec::new();
    append_candidates(
        &mut candidates,
        &fdroid_preview,
        SetupCandidateCategory::Fdroid,
    );
    append_candidates(
        &mut candidates,
        &installed_preview,
        SetupCandidateCategory::InstalledFallback,
    );
    candidates.sort_by(|a, b| a.package_id.cmp(&b.package_id));
    candidates.dedup_by(|a, b| a.package_id == b.package_id);
    let context_fingerprint = current_context_fingerprint(data_dir)?;
    let mut random = [0_u8; 32];
    getrandom::fill(&mut random).map_err(|error| {
        AutogenOperationError::Autogen(format!("failed to create setup preview id: {error}"))
    })?;
    let preview_id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let stored = StoredSetupPreview {
        format: "getter-setup-preview".into(),
        version: 1,
        preview_id: preview_id.clone(),
        candidates: candidates.clone(),
        diagnostics: diagnostics.clone(),
        fdroid_preview,
        installed_preview,
        inventory,
        context_fingerprint,
    };
    persist_setup_preview(data_dir, &stored)?;
    Ok(SetupPreview {
        format: stored.format,
        version: stored.version,
        preview_id,
        candidates,
        diagnostics,
    })
}

pub fn preview_setup(
    data_dir: &Path,
    main_db: &MainDb,
    cache_db: &CacheDb,
    inventory: InstalledInventory,
) -> Result<SetupPreview, AutogenOperationError> {
    crate::permissions::require_builtin_source(data_dir, "fdroid")?;
    preview_setup_with_transport(
        data_dir,
        main_db,
        cache_db,
        inventory,
        &UreqFdroidCatalogTransport,
    )
}

pub fn apply_setup_preview(
    data_dir: &Path,
    main_db: &MainDb,
    preview: &SetupPreview,
    acceptance: &SetupAcceptance,
) -> Result<SetupApplyResult, AutogenOperationError> {
    let (trusted, claim_path, ready_path) = claim_setup_preview(data_dir, &preview.preview_id)?;
    let prepare = (|| -> Result<_, AutogenOperationError> {
        if trusted.context_fingerprint != current_context_fingerprint(data_dir)? {
            return Err(AutogenOperationError::Autogen(
                "setup preview is stale because repository or tracked-package state changed".into(),
            ));
        }
        let known: BTreeSet<_> = trusted
            .candidates
            .iter()
            .map(|candidate| candidate.package_id.clone())
            .collect();
        let accepted: BTreeSet<_> = match acceptance {
            SetupAcceptance::AcceptAll => known.clone(),
            SetupAcceptance::Accept(ids) => ids.iter().map(ToString::to_string).collect(),
        };
        if let Some(unknown) = accepted.difference(&known).next() {
            return Err(AutogenOperationError::Autogen(format!(
                "unknown setup candidate '{unknown}'"
            )));
        }
        let accepted_for = |category| {
            trusted
                .candidates
                .iter()
                .filter(|candidate| candidate.category == category)
                .filter(|candidate| accepted.contains(&candidate.package_id))
                .map(|candidate| {
                    candidate.package_id.parse().map_err(|error| {
                        AutogenOperationError::Autogen(format!(
                            "invalid preview package id: {error}"
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map(AutogenAcceptance::Accept)
        };
        let fdroid_acceptance = accepted_for(SetupCandidateCategory::Fdroid)?;
        let fallback_acceptance = accepted_for(SetupCandidateCategory::InstalledFallback)?;
        Ok((accepted, fdroid_acceptance, fallback_acceptance))
    })();
    let (accepted, fdroid_acceptance, fallback_acceptance) = match prepare {
        Ok(prepared) => prepared,
        Err(error) => {
            restore_setup_preview_claim(&claim_path, &ready_path)?;
            return Err(error);
        }
    };
    let apply_result = autogen::apply_preview_batch(
        data_dir,
        main_db,
        &[
            AutogenApplySpec {
                preview: &trusted.fdroid_preview,
                acceptance: &fdroid_acceptance,
                expected_operation: "fdroid.autogen.preview",
                expected_generator: getter_core::autogen::FDROID_AUTOGEN_GENERATOR,
            },
            AutogenApplySpec {
                preview: &trusted.installed_preview,
                acceptance: &fallback_acceptance,
                expected_operation: "installed.preview",
                expected_generator: getter_core::autogen::INSTALLED_AUTOGEN_GENERATOR,
            },
        ],
    );
    if let Err(error) = apply_result {
        restore_setup_preview_claim(&claim_path, &ready_path)?;
        return Err(error);
    }
    // Any accepted generated package is enabled by the committed batch. Empty
    // acceptance leaves the still-actionable trusted candidate set unchanged.
    let readiness = if accepted.is_empty() && !trusted.candidates.is_empty() {
        SetupReadiness::NeedsPackageSetup
    } else {
        SetupReadiness::Ready
    };
    // Changes are committed; cleanup cannot turn success into a reported failure.
    let _ = fs::remove_file(&claim_path);
    Ok(SetupApplyResult {
        readiness,
        applied_package_ids: accepted.into_iter().collect(),
    })
}

fn append_candidates(
    output: &mut Vec<SetupCandidate>,
    preview: &Value,
    category: SetupCandidateCategory,
) {
    for candidate in preview
        .get("candidates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(package_id) = candidate.get("package_id").and_then(Value::as_str) {
            output.push(SetupCandidate {
                package_id: package_id.to_owned(),
                display_name: candidate
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                category,
            });
        }
    }
}

fn candidate_ids(preview: &Value) -> Vec<String> {
    preview
        .get("candidates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|candidate| {
            candidate
                .get("package_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}

fn fdroid_handled_android_ids(preview: &Value) -> HashSet<String> {
    let mut package_ids = candidate_ids(preview);
    package_ids.extend(
        preview
            .get("skipped")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|skip| {
                skip.get("reason").and_then(Value::as_str)
                    == Some("covered_by_higher_priority_repo")
            })
            .filter_map(|skip| {
                skip.get("package_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            }),
    );
    package_ids
        .into_iter()
        .filter_map(|id| id.strip_prefix("android/f-droid/app/").map(str::to_owned))
        .collect()
}

fn setup_preview_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("cache/setup-previews")
}

fn setup_preview_path(data_dir: &Path, preview_id: &str) -> Result<PathBuf, AutogenOperationError> {
    if preview_id.len() != 64 || !preview_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AutogenOperationError::Autogen(
            "setup preview id is invalid".into(),
        ));
    }
    Ok(setup_preview_dir(data_dir).join(format!("{preview_id}.json")))
}

fn persist_setup_preview(
    data_dir: &Path,
    preview: &StoredSetupPreview,
) -> Result<(), AutogenOperationError> {
    let dir = setup_preview_dir(data_dir);
    getter_core::private_dirs::create_dir_all(&dir).map_err(|error| {
        AutogenOperationError::Autogen(format!("failed to create setup preview store: {error}"))
    })?;
    let final_path = setup_preview_path(data_dir, &preview.preview_id)?;
    let temp_path = dir.join(format!(".{}.tmp", preview.preview_id));
    let bytes = serde_json::to_vec(preview)
        .map_err(|error| AutogenOperationError::Autogen(error.to_string()))?;
    fs::write(&temp_path, bytes).map_err(|error| {
        AutogenOperationError::Autogen(format!("failed to write setup preview: {error}"))
    })?;
    fs::rename(&temp_path, &final_path).map_err(|error| {
        let _ = fs::remove_file(&temp_path);
        AutogenOperationError::Autogen(format!("failed to commit setup preview: {error}"))
    })
}

fn claim_setup_preview(
    data_dir: &Path,
    preview_id: &str,
) -> Result<(StoredSetupPreview, PathBuf, PathBuf), AutogenOperationError> {
    let path = setup_preview_path(data_dir, preview_id)?;
    let claim_path = setup_preview_dir(data_dir).join(format!(".{preview_id}.applying"));
    fs::rename(&path, &claim_path).map_err(|_| {
        AutogenOperationError::Autogen(
            "setup preview is unknown, consumed, or already applying".into(),
        )
    })?;
    let metadata = fs::metadata(&claim_path).map_err(|error| {
        AutogenOperationError::Autogen(format!("failed to inspect claimed setup preview: {error}"))
    })?;
    let modified = metadata.modified().unwrap_or(UNIX_EPOCH);
    if SystemTime::now()
        .duration_since(modified)
        .unwrap_or_default()
        .as_secs()
        > 30 * 60
    {
        let _ = fs::remove_file(&claim_path);
        return Err(AutogenOperationError::Autogen(
            "setup preview has expired".into(),
        ));
    }
    let bytes = fs::read(&claim_path).map_err(|error| {
        AutogenOperationError::Autogen(format!("failed to read setup preview: {error}"))
    })?;
    let preview: StoredSetupPreview = serde_json::from_slice(&bytes).map_err(|error| {
        AutogenOperationError::Autogen(format!("trusted setup preview is invalid: {error}"))
    })?;
    if preview.preview_id != preview_id {
        return Err(AutogenOperationError::Autogen(
            "trusted setup preview id does not match its key".into(),
        ));
    }
    Ok((preview, claim_path, path))
}

fn restore_setup_preview_claim(
    claim_path: &Path,
    ready_path: &Path,
) -> Result<(), AutogenOperationError> {
    fs::rename(claim_path, ready_path).map_err(|error| {
        AutogenOperationError::Autogen(format!(
            "setup apply failed and its preview claim could not be restored: {error}"
        ))
    })
}

fn current_context_fingerprint(data_dir: &Path) -> Result<String, AutogenOperationError> {
    let repositories = crate::text_state_store::list_repositories(data_dir)
        .map_err(|error| AutogenOperationError::Repository(error.to_string()))?;
    let tracked = crate::text_state_store::list_tracked_packages(data_dir)
        .map_err(|error| AutogenOperationError::Repository(error.to_string()))?;
    let repository_state: Vec<_> = repositories
        .iter()
        .map(|repo| {
            json!({
                "id": repo.id.as_str(),
                "name": repo.name,
                "priority": repo.priority.value(),
                "api_version": repo.api_version,
                "path": repo.path,
                "revision": repo.revision,
            })
        })
        .collect();
    let tracked_state: Vec<_> = tracked
        .iter()
        .map(|package| {
            json!({
                "package_id": package.package_id.to_string(),
                "enabled": package.enabled,
                "favorite": package.favorite,
                "pin_version": package.pin_version,
                "repository_id": package.repository_id.as_ref().map(ToString::to_string),
                "resolution": format!("{:?}", package.package_resolution),
            })
        })
        .collect();
    let bytes = serde_json::to_vec(&json!({
        "repositories": repository_state,
        "tracked_packages": tracked_state,
    }))
    .map_err(|error| AutogenOperationError::Autogen(error.to_string()))?;
    Ok(format!(
        "sha512:{}",
        getter_core::hex_lower(Sha512::digest(bytes))
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_index_bytes_must_match_signed_size_and_digest() {
        let body = b"{}";
        let digest = getter_core::hex_lower(Sha256::digest(body));
        assert!(verify_v2_index_bytes(body, 2, &digest).is_ok());
        assert!(verify_v2_index_bytes(body, 3, &digest).is_err());
        assert!(verify_v2_index_bytes(body, 2, &"0".repeat(64)).is_err());
    }

    #[test]
    #[ignore = "live network: fetches and verifies the IzzyOnDroid v2 index"]
    fn live_izzy_index_fetch_verifies() {
        let izzy = crate::fdroid_catalog::known_fdroid_endpoint("izzyondroid").unwrap();
        let index = UreqFdroidCatalogTransport
            .fetch_known_endpoint_index_xml(izzy)
            .unwrap();
        let catalog = getter_providers::parse_fdroid_index_document(&index).unwrap();
        assert!(catalog.apps.len() > 100);
    }
}
