//! Unified Credentials Registry (`credentials.*`) for PATs, username+password,
//! and SSH private keys across official and self-hosted code forges.
//!
//! Non-secret metadata (labels, bound `source_ids`, optional `repo_regex`,
//! per-source priority ordering, and `SecretStore` slot references) is persisted
//! in `{data_dir}/etc/credentials.json`. All actual secret values stay strictly
//! in the host `SecretStore` and are never written to disk in plaintext, logged,
//! or returned over RPC.

use crate::http_agent::getter_http_agent;
use crate::provider_instances::{self, ProviderInstance};
use crate::provider_secrets::{
    self, basic_auth_header, get_with_scoped_auth, AZURE_DEVOPS_PAT_SECRET_REF,
    BITBUCKET_TOKEN_SECRET_REF, GITEE_TOKEN_SECRET_REF, GITHUB_PAT_SECRET_REF,
    GITLAB_PRIVATE_TOKEN_SECRET_REF, SAVANNAH_TOKEN_SECRET_REF,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CREDENTIALS_FILE_REL: &str = "etc/credentials.json";
const CREDENTIAL_TEST_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Pat,
    Password,
    SshKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialEntry {
    pub id: String,
    pub kind: CredentialKind,
    pub label: String,
    /// Bound `source_id`s: `["all"]` or one/more concrete `source_id`s (e.g. `["gitlab:company"]`).
    pub source_ids: Vec<String>,
    /// Optional linear-time regex restricting this credential to matching `owner/repo` or repo URLs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_regex: Option<String>,
    /// `SecretStore` slot keys (e.g. `{"token": "credentials.cred_1.token"}`). Never holds plaintext!
    pub secret_refs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_hint: Option<String>,
    #[serde(default)]
    pub legacy: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredCredentialsDoc {
    #[serde(default)]
    entries: Vec<CredentialEntry>,
    /// Explicit priority ordering per `source_id`: first `credential_id` = Priority #1.
    #[serde(default)]
    priorities: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsListResponse {
    pub credentials: Vec<CredentialEntry>,
    pub priorities: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialTestResult {
    pub id: String,
    pub valid: bool,
    /// `"valid"` | `"invalid"` | `"error"` | `"untested"`
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starred_repos_access: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    InvalidParams(String),
    NotFound(String),
    Io(String),
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(m) | Self::NotFound(m) | Self::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for CredentialError {}

struct LegacySlotSpec {
    id: &'static str,
    source_id: &'static str,
    label: &'static str,
    kind: CredentialKind,
    field: &'static str,
    secret_ref: &'static str,
}

const LEGACY_SLOTS: &[LegacySlotSpec] = &[
    LegacySlotSpec {
        id: "legacy_github_pat",
        source_id: "github",
        label: "GitHub PAT",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: GITHUB_PAT_SECRET_REF,
    },
    LegacySlotSpec {
        id: "legacy_gitlab_pat",
        source_id: "gitlab",
        label: "GitLab Private Token",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: GITLAB_PRIVATE_TOKEN_SECRET_REF,
    },
    LegacySlotSpec {
        id: "legacy_codeberg_token",
        source_id: "codeberg",
        label: "Codeberg Token",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: "codeberg.token",
    },
    LegacySlotSpec {
        id: "legacy_gitea_token",
        source_id: "gitea",
        label: "Gitea / Forgejo Token",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: "gitea.token",
    },
    LegacySlotSpec {
        id: "legacy_gitee_token",
        source_id: "gitee",
        label: "Gitee Token",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: GITEE_TOKEN_SECRET_REF,
    },
    LegacySlotSpec {
        id: "legacy_bitbucket_token",
        source_id: "bitbucket",
        label: "Bitbucket Token",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: BITBUCKET_TOKEN_SECRET_REF,
    },
    LegacySlotSpec {
        id: "legacy_azure_devops_pat",
        source_id: "azure_devops",
        label: "Azure DevOps PAT",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: AZURE_DEVOPS_PAT_SECRET_REF,
    },
    LegacySlotSpec {
        id: "legacy_savannah_token",
        source_id: "savannah",
        label: "Savannah Token",
        kind: CredentialKind::Pat,
        field: "token",
        secret_ref: SAVANNAH_TOKEN_SECRET_REF,
    },
    LegacySlotSpec {
        id: "legacy_git_ssh_key",
        source_id: "git",
        label: "Git SSH Key",
        kind: CredentialKind::SshKey,
        field: "private_key",
        secret_ref: "git.ssh_key",
    },
];

fn credentials_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CREDENTIALS_FILE_REL)
}

fn load_doc(data_dir: &Path) -> Result<StoredCredentialsDoc, CredentialError> {
    let path = credentials_path(data_dir);
    match fs::read_to_string(&path) {
        Ok(content) => serde_json::from_str(&content)
            .map_err(|e| CredentialError::Io(format!("failed to parse credentials metadata: {e}"))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok(StoredCredentialsDoc::default())
        }
        Err(err) => Err(CredentialError::Io(format!(
            "failed to read credentials metadata: {err}"
        ))),
    }
}

fn save_doc(data_dir: &Path, doc: &StoredCredentialsDoc) -> Result<(), CredentialError> {
    let path = credentials_path(data_dir);
    if let Some(parent) = path.parent() {
        getter_core::private_dirs::create_dir_all(parent)
            .map_err(|e| CredentialError::Io(format!("failed to create etc dir: {e}")))?;
    }
    let json = serde_json::to_string_pretty(doc)
        .map_err(|e| CredentialError::Io(format!("failed to serialize credentials: {e}")))?;
    fs::write(&path, json)
        .map_err(|e| CredentialError::Io(format!("failed to write credentials metadata: {e}")))
}

fn sanitize_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_owned();
    if trimmed.is_empty() {
        "cred".to_owned()
    } else if !trimmed.as_bytes()[0].is_ascii_lowercase() {
        format!("c_{trimmed}")
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn validate_repo_regex(pattern: Option<&str>) -> Result<Option<String>, CredentialError> {
    let Some(raw) = pattern.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    regex::Regex::new(raw)
        .map_err(|e| CredentialError::InvalidParams(format!("invalid repo_regex '{raw}': {e}")))?;
    Ok(Some(raw.to_owned()))
}

fn normalize_source_ids(raw: &[String]) -> Result<Vec<String>, CredentialError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw {
        let s = item.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    if out.is_empty() {
        return Err(CredentialError::InvalidParams(
            "source_ids must contain at least one source_id or 'all'".to_owned(),
        ));
    }
    Ok(out)
}

fn merge_with_legacy_entries(data_dir: &Path, doc: &StoredCredentialsDoc) -> Vec<CredentialEntry> {
    let mut result = doc.entries.clone();
    let covered_refs: BTreeSet<String> = result
        .iter()
        .flat_map(|e| e.secret_refs.values().cloned())
        .collect();

    for spec in LEGACY_SLOTS {
        if !covered_refs.contains(spec.secret_ref)
            && provider_secrets::has_secret(Some(data_dir), spec.secret_ref)
        {
            let mut refs = BTreeMap::new();
            refs.insert(spec.field.to_owned(), spec.secret_ref.to_owned());
            result.push(CredentialEntry {
                id: spec.id.to_owned(),
                kind: spec.kind,
                label: spec.label.to_owned(),
                source_ids: vec![spec.source_id.to_owned()],
                repo_regex: None,
                secret_refs: refs,
                username_hint: None,
                legacy: true,
            });
        }
    }
    result
}

/// Lists all credentials (including bridged legacy single-secret entries) and per-source priorities.
pub fn list_credentials(
    data_dir: &Path,
    source_id_filter: Option<&str>,
) -> Result<CredentialsListResponse, CredentialError> {
    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    let doc = load_doc(data_dir)?;
    let mut entries = merge_with_legacy_entries(data_dir, &doc);
    if let Some(filter) = source_id_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let f = filter.to_ascii_lowercase();
        entries.retain(|e| e.source_ids.iter().any(|s| s == &f || s == "all"));
        sort_by_priority(&mut entries, &f, &doc.priorities);
    }
    Ok(CredentialsListResponse {
        credentials: entries,
        priorities: doc.priorities,
    })
}

fn sort_by_priority(
    entries: &mut [CredentialEntry],
    source_id: &str,
    priorities: &BTreeMap<String, Vec<String>>,
) {
    let order = priorities.get(source_id);
    entries.sort_by_key(|e| {
        let explicit_rank = order
            .and_then(|list| list.iter().position(|id| id == &e.id))
            .unwrap_or(usize::MAX);
        let is_exact_source = if e.source_ids.iter().any(|s| s == source_id) {
            0usize
        } else {
            1usize
        };
        (explicit_rank, is_exact_source)
    });
}

/// Input payload for creating or updating a credential.
#[derive(Debug, Clone)]
pub struct UpsertCredentialInput {
    pub id: Option<String>,
    pub kind: CredentialKind,
    pub label: String,
    pub source_ids: Vec<String>,
    pub repo_regex: Option<String>,
    pub username_hint: Option<String>,
    /// Secret field values (e.g. `{"token": "..."}`, `{"password": "..."}`, `{"private_key": "...", "passphrase": "..."}`).
    pub secrets: BTreeMap<String, String>,
}

/// Creates or updates a credential entry, writing secret values strictly into `SecretStore`.
pub fn upsert_credential(
    data_dir: &Path,
    input: UpsertCredentialInput,
) -> Result<CredentialEntry, CredentialError> {
    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    let store = provider_secrets::secret_store_for_data_dir(Some(data_dir)).ok_or_else(|| {
        CredentialError::Io("SecretStore is not registered for data_dir".to_owned())
    })?;

    let source_ids = normalize_source_ids(&input.source_ids)?;
    let repo_regex = validate_repo_regex(input.repo_regex.as_deref())?;
    let label = input.label.trim();
    if label.is_empty() {
        return Err(CredentialError::InvalidParams(
            "label must not be empty".to_owned(),
        ));
    }

    let mut doc = load_doc(data_dir)?;
    let id = match input.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(existing) => sanitize_id(existing),
        None => {
            let base_id = format!("cred_{}", sanitize_id(label));
            let mut candidate = base_id.clone();
            let mut n = 2u32;
            while doc.entries.iter().any(|e| e.id == candidate) {
                candidate = format!("{base_id}_{n}");
                n += 1;
            }
            candidate
        }
    };

    let existing_entry = doc.entries.iter().find(|e| e.id == id).cloned();
    let mut secret_refs = existing_entry
        .as_ref()
        .map(|e| e.secret_refs.clone())
        .unwrap_or_default();

    // If this is a legacy single-source PAT/SSH key with no repo_regex and single official source,
    // reuse the canonical legacy secret_ref when appropriate so per-source Lua scripts work seamlessly.
    let single_legacy_spec = if source_ids.len() == 1 && repo_regex.is_none() {
        LEGACY_SLOTS
            .iter()
            .find(|s| s.source_id == source_ids[0] && s.kind == input.kind)
    } else {
        None
    };

    for (field, raw_val) in &input.secrets {
        let field_clean = sanitize_id(field);
        let trimmed = raw_val.trim();
        if trimmed.is_empty() {
            continue;
        }
        let slot = if let Some(slot_existing) = secret_refs.get(&field_clean) {
            slot_existing.clone()
        } else if let Some(legacy) = single_legacy_spec.filter(|s| {
            s.field == field_clean
                && (id == s.id || !provider_secrets::has_secret(Some(data_dir), s.secret_ref))
        }) {
            legacy.secret_ref.to_owned()
        } else {
            format!("credentials.{id}.{field_clean}")
        };
        store
            .put(&slot, trimmed)
            .map_err(|e| CredentialError::Io(format!("failed to store secret: {e}")))?;
        secret_refs.insert(field_clean, slot);
    }

    // Ensure at least one secret is stored for new entries
    if secret_refs.is_empty() {
        return Err(CredentialError::InvalidParams(
            "at least one non-empty secret value is required".to_owned(),
        ));
    }

    // Also sync host-scoped secret slot if this PAT binds a single self-hosted instance with no regex
    if input.kind == CredentialKind::Pat && source_ids.len() == 1 && repo_regex.is_none() {
        if let Some(token_val) = input
            .secrets
            .get("token")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if let Ok(Some(inst)) = provider_instances::find_instance(data_dir, &source_ids[0]) {
                if !inst.builtin {
                    if let Some(host) = crate::download::http_url_host(&inst.base_url) {
                        let field_name = match inst.provider_id.as_str() {
                            "gitlab" => "private_token",
                            "azure_devops" => "pat",
                            _ => "token",
                        };
                        if let Some(host_ref) = provider_secrets::host_scoped_secret_ref(
                            &inst.provider_id,
                            &host,
                            field_name,
                        ) {
                            let _ = store.put(&host_ref, token_val);
                        }
                    }
                }
            }
        }
    }

    let entry = CredentialEntry {
        id: id.clone(),
        kind: input.kind,
        label: label.to_owned(),
        source_ids,
        repo_regex,
        secret_refs,
        username_hint: input
            .username_hint
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        legacy: false,
    };

    if let Some(pos) = doc.entries.iter().position(|e| e.id == id) {
        doc.entries[pos] = entry.clone();
    } else {
        doc.entries.push(entry.clone());
    }
    save_doc(data_dir, &doc)?;
    Ok(entry)
}

/// Deletes a credential entry (including bridged legacy entries) and wipes its `SecretStore` slots.
pub fn delete_credential(data_dir: &Path, id: &str) -> Result<bool, CredentialError> {
    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    let store = provider_secrets::secret_store_for_data_dir(Some(data_dir));
    let target = id.trim();
    let mut doc = load_doc(data_dir)?;

    if let Some(pos) = doc.entries.iter().position(|e| e.id == target) {
        let removed = doc.entries.remove(pos);
        if let Some(s) = store.as_ref() {
            for slot in removed.secret_refs.values() {
                let _ = s.delete(slot);
            }
        }
        for order in doc.priorities.values_mut() {
            order.retain(|cid| cid != target);
        }
        save_doc(data_dir, &doc)?;
        return Ok(true);
    }

    // Check if deleting a bridged legacy entry
    if let Some(spec) = LEGACY_SLOTS.iter().find(|s| s.id == target) {
        if let Some(s) = store.as_ref() {
            let deleted = s.delete(spec.secret_ref).unwrap_or(false);
            return Ok(deleted);
        }
    }
    Ok(false)
}

/// Persists explicit credential priority order for a `source_id` (first = Priority #1).
pub fn set_source_priority(
    data_dir: &Path,
    source_id: &str,
    credential_ids: &[String],
) -> Result<Vec<String>, CredentialError> {
    let sid = source_id.trim().to_ascii_lowercase();
    if sid.is_empty() {
        return Err(CredentialError::InvalidParams(
            "source_id must not be empty".to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut cleaned = Vec::new();
    for cid in credential_ids {
        let c = cid.trim().to_owned();
        if !c.is_empty() && seen.insert(c.clone()) {
            cleaned.push(c);
        }
    }
    let mut doc = load_doc(data_dir)?;
    doc.priorities.insert(sid, cleaned.clone());
    save_doc(data_dir, &doc)?;
    Ok(cleaned)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn url_allowed_for_instance(target_url: &str, instance: &ProviderInstance) -> bool {
    let Some(target_host) = crate::download::http_url_host(target_url) else {
        return false;
    };
    let is_https = target_url.len() >= 8 && target_url[..8].eq_ignore_ascii_case("https://");
    if !is_https && !is_loopback_host(&target_host) {
        return false;
    }
    if is_loopback_host(&target_host) {
        return true;
    }
    let Some(inst_host) = crate::download::http_url_host(&instance.base_url) else {
        return false;
    };
    if target_host.eq_ignore_ascii_case(&inst_host) {
        return true;
    }
    // Allow official API subdomains (api.github.com for github.com, api.bitbucket.org for bitbucket.org)
    (instance.id == "github" && target_host.eq_ignore_ascii_case("api.github.com"))
        || (instance.id == "bitbucket" && target_host.eq_ignore_ascii_case("api.bitbucket.org"))
}

/// Resolves matching PAT credentials for `(source_id, target_url, repo_target)`
/// in strict priority order, enforcing host isolation and `repo_regex`.
///
/// Returns `Vec<(credential_id, secret_ref, token_value)>`.
pub fn resolve_pats_for_request(
    data_dir: &Path,
    source_id: &str,
    target_url: &str,
    repo_target: Option<&str>,
    credential_id_override: Option<&str>,
) -> Vec<(String, String, String)> {
    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    let sid = source_id.trim().to_ascii_lowercase();
    let instance = provider_instances::find_instance(data_dir, &sid)
        .ok()
        .flatten();
    if let Some(inst) = instance.as_ref() {
        if !url_allowed_for_instance(target_url, inst) {
            return Vec::new();
        }
    }

    let doc = load_doc(data_dir).unwrap_or_default();
    let mut candidates: Vec<CredentialEntry> = merge_with_legacy_entries(data_dir, &doc)
        .into_iter()
        .filter(|e| e.kind == CredentialKind::Pat)
        .filter(|e| {
            if let Some(wanted) = credential_id_override {
                return e.id == wanted;
            }
            e.source_ids.iter().any(|s| s == &sid || s == "all")
        })
        .filter(|e| match e.repo_regex.as_deref() {
            None => true,
            Some(pat) => match regex::Regex::new(pat) {
                Ok(re) => repo_target.is_some_and(|rt| re.is_match(rt)) || re.is_match(target_url),
                Err(_) => false,
            },
        })
        .collect();

    sort_by_priority(&mut candidates, &sid, &doc.priorities);

    let mut resolved = Vec::new();
    for entry in candidates {
        let Some(slot) = entry.secret_refs.get("token") else {
            continue;
        };
        if let Some(token) = provider_secrets::lookup_secret(Some(data_dir), slot) {
            resolved.push((entry.id, slot.clone(), token));
        }
    }
    resolved
}

/// Resolves the highest-priority secret explicitly bound to `source_id`
/// (strictly excluding `"all"` wildcard credentials). Used by Perforce backends
/// so unrelated tokens are never sent to a Perforce server or Swarm host.
pub fn resolve_exact_source_secret(
    data_dir: &Path,
    source_id: &str,
) -> Option<(String, String, Option<String>)> {
    crate::provider_setup_rpc::ensure_secret_store_registered(data_dir);
    let sid = source_id.trim().to_ascii_lowercase();
    if sid.is_empty() || sid == "all" {
        return None;
    }
    let doc = load_doc(data_dir).unwrap_or_default();
    let mut candidates: Vec<CredentialEntry> = doc
        .entries
        .into_iter()
        .filter(|e| e.source_ids.iter().any(|s| s == &sid))
        .collect();
    sort_by_priority(&mut candidates, &sid, &doc.priorities);
    for entry in candidates {
        for field in ["token", "password", "ticket"] {
            if let Some(slot) = entry.secret_refs.get(field) {
                if let Some(secret) = provider_secrets::lookup_secret(Some(data_dir), slot) {
                    if !secret.trim().is_empty() {
                        return Some((entry.id, secret, entry.username_hint));
                    }
                }
            }
        }
    }
    None
}

fn inspect_ssh_key_material(raw_key: &str) -> (bool, Option<String>, Option<String>, String) {
    let trimmed = raw_key.trim();
    let key_type = if trimmed.contains("BEGIN OPENSSH PRIVATE KEY")
        && trimmed.contains("END OPENSSH PRIVATE KEY")
    {
        Some("openssh".to_owned())
    } else if trimmed.contains("BEGIN RSA PRIVATE KEY") && trimmed.contains("END RSA PRIVATE KEY") {
        Some("rsa".to_owned())
    } else if trimmed.contains("BEGIN EC PRIVATE KEY") && trimmed.contains("END EC PRIVATE KEY") {
        Some("ecdsa".to_owned())
    } else if trimmed.contains("BEGIN PRIVATE KEY") && trimmed.contains("END PRIVATE KEY") {
        Some("pkcs8".to_owned())
    } else if trimmed.contains("BEGIN ENCRYPTED PRIVATE KEY")
        && trimmed.contains("END ENCRYPTED PRIVATE KEY")
    {
        Some("pkcs8_encrypted".to_owned())
    } else {
        None
    };

    match key_type {
        Some(kt) => {
            let mut hasher = Sha256::new();
            hasher.update(trimmed.as_bytes());
            let digest = hasher.finalize();
            let fp = format!(
                "SHA256:{}",
                digest
                    .iter()
                    .take(12)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            (
                true,
                Some(kt),
                Some(fp),
                "Valid private key format".to_owned(),
            )
        }
        None => (
            false,
            None,
            None,
            "Invalid SSH private key header/footer".to_owned(),
        ),
    }
}

/// Validates a single credential by `id` (never returning raw secret values).
pub fn test_credential(
    data_dir: &Path,
    id: &str,
    api_base_url_override: Option<&str>,
) -> Result<CredentialTestResult, CredentialError> {
    let list = list_credentials(data_dir, None)?;
    let entry = list
        .credentials
        .into_iter()
        .find(|e| e.id == id.trim())
        .ok_or_else(|| CredentialError::NotFound(format!("credential '{id}' not found")))?;

    match entry.kind {
        CredentialKind::SshKey => {
            let Some(slot) = entry.secret_refs.get("private_key") else {
                return Ok(CredentialTestResult {
                    id: entry.id,
                    valid: false,
                    status: "invalid".to_owned(),
                    account: None,
                    scopes: Vec::new(),
                    starred_repos_access: None,
                    token_kind: None,
                    expires_at: None,
                    key_type: None,
                    fingerprint: None,
                    message: Some("SSH private key slot is missing".to_owned()),
                });
            };
            let raw_key = provider_secrets::secret_store_for_data_dir(Some(data_dir))
                .and_then(|s| s.get_for_host(slot).ok().flatten())
                .filter(|v| !v.trim().is_empty());
            let Some(raw_key) = raw_key else {
                return Ok(CredentialTestResult {
                    id: entry.id,
                    valid: false,
                    status: "invalid".to_owned(),
                    account: None,
                    scopes: Vec::new(),
                    starred_repos_access: None,
                    token_kind: None,
                    expires_at: None,
                    key_type: None,
                    fingerprint: None,
                    message: Some("SSH private key is not stored".to_owned()),
                });
            };
            let (valid, key_type, fingerprint, msg) = inspect_ssh_key_material(&raw_key);
            Ok(CredentialTestResult {
                id: entry.id,
                valid,
                status: if valid { "valid" } else { "invalid" }.to_owned(),
                account: entry.username_hint,
                scopes: Vec::new(),
                starred_repos_access: None,
                token_kind: Some("ssh_key".to_owned()),
                expires_at: None,
                key_type,
                fingerprint,
                message: Some(msg),
            })
        }
        CredentialKind::Password => {
            let has_pw = entry
                .secret_refs
                .get("password")
                .and_then(|slot| provider_secrets::lookup_secret(Some(data_dir), slot))
                .is_some();
            if !has_pw {
                return Ok(CredentialTestResult {
                    id: entry.id,
                    valid: false,
                    status: "invalid".to_owned(),
                    account: entry.username_hint,
                    scopes: Vec::new(),
                    starred_repos_access: None,
                    token_kind: Some("password".to_owned()),
                    expires_at: None,
                    key_type: None,
                    fingerprint: None,
                    message: Some("Password is not stored".to_owned()),
                });
            }
            let first_concrete = entry.source_ids.iter().find(|s| s.as_str() != "all");
            if let (Some(sid), Some(user), Some(pw)) = (
                first_concrete,
                entry.username_hint.as_deref(),
                entry
                    .secret_refs
                    .get("password")
                    .and_then(|slot| provider_secrets::lookup_secret(Some(data_dir), slot)),
            ) {
                if let Ok(Some(inst)) = provider_instances::find_instance(data_dir, sid) {
                    let probe_url = match api_base_url_override {
                        Some(ov) => ov.trim_end_matches('/').to_owned(),
                        None => inst.base_url.clone(),
                    };
                    let agent = getter_http_agent(Some(CREDENTIAL_TEST_TIMEOUT));
                    let auth = basic_auth_header(&format!("{user}:{pw}"));
                    let headers = [("Accept", "application/json"), ("User-Agent", "getter/1.0")];
                    if let Ok(resp) = get_with_scoped_auth(
                        &agent,
                        &probe_url,
                        &headers,
                        &auth,
                        Some(CREDENTIAL_TEST_TIMEOUT),
                    ) {
                        let ok = (200..=299).contains(&resp.status);
                        return Ok(CredentialTestResult {
                            id: entry.id,
                            valid: ok,
                            status: if ok { "valid" } else { "invalid" }.to_owned(),
                            account: Some(user.to_owned()),
                            scopes: Vec::new(),
                            starred_repos_access: None,
                            token_kind: Some("password".to_owned()),
                            expires_at: None,
                            key_type: None,
                            fingerprint: None,
                            message: Some(format!("HTTP {}", resp.status)),
                        });
                    }
                }
            }
            Ok(CredentialTestResult {
                id: entry.id,
                valid: true,
                status: "untested".to_owned(),
                account: entry.username_hint,
                scopes: Vec::new(),
                starred_repos_access: None,
                token_kind: Some("password".to_owned()),
                expires_at: None,
                key_type: None,
                fingerprint: None,
                message: Some("Password stored in SecretStore".to_owned()),
            })
        }
        CredentialKind::Pat => {
            let target_sid = entry
                .source_ids
                .iter()
                .find(|s| s.as_str() != "all")
                .map(String::as_str);
            let Some(sid) = target_sid else {
                let present = entry
                    .secret_refs
                    .get("token")
                    .is_some_and(|s| provider_secrets::has_secret(Some(data_dir), s));
                return Ok(CredentialTestResult {
                    id: entry.id,
                    valid: present,
                    status: if present { "untested" } else { "invalid" }.to_owned(),
                    account: None,
                    scopes: Vec::new(),
                    starred_repos_access: None,
                    token_kind: Some("pat".to_owned()),
                    expires_at: None,
                    key_type: None,
                    fingerprint: None,
                    message: Some(if present {
                        "Bound to all sources; bind a specific source to run live validation"
                            .to_owned()
                    } else {
                        "PAT secret is missing".to_owned()
                    }),
                });
            };

            let (provider_id, host) = match provider_instances::find_instance(data_dir, sid) {
                Ok(Some(inst)) => (inst.provider_id, Some(inst.base_url)),
                _ => {
                    let prov = sid.split(':').next().unwrap_or(sid).to_owned();
                    (prov, None)
                }
            };
            let inspect_opts = crate::provider_discover::InspectTokenOptions {
                provider_id,
                host,
                api_base_url: api_base_url_override.map(str::to_owned),
                source_id: Some(sid.to_owned()),
                credential_id: Some(entry.id.clone()),
            };
            match crate::provider_discover::inspect_provider_token(data_dir, &inspect_opts) {
                Ok(resp) => {
                    let valid = resp.status == "ok";
                    Ok(CredentialTestResult {
                        id: entry.id,
                        valid,
                        status: if valid { "valid" } else { "invalid" }.to_owned(),
                        account: resp.account_label.or(resp.token_name),
                        scopes: resp.scopes,
                        starred_repos_access: resp.starred_repos_access,
                        token_kind: resp.token_kind,
                        expires_at: resp.expires_at,
                        key_type: None,
                        fingerprint: None,
                        message: resp.auth_reason,
                    })
                }
                Err(err) => Ok(CredentialTestResult {
                    id: entry.id,
                    valid: false,
                    status: "error".to_owned(),
                    account: None,
                    scopes: Vec::new(),
                    starred_repos_access: None,
                    token_kind: Some("pat".to_owned()),
                    expires_at: None,
                    key_type: None,
                    fingerprint: None,
                    message: Some(err.to_string()),
                }),
            }
        }
    }
}

/// Validates every listed credential in sequence.
pub fn test_all_credentials(data_dir: &Path) -> Result<Vec<CredentialTestResult>, CredentialError> {
    let list = list_credentials(data_dir, None)?;
    let mut results = Vec::with_capacity(list.credentials.len());
    for entry in list.credentials {
        results.push(test_credential(data_dir, &entry.id, None)?);
    }
    Ok(results)
}

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": { "code": code, "message": message },
    })
    .to_string()
}

/// Dispatches `credentials.*` JSON-RPC requests.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_error(None, -32700, "invalid JSON-RPC request");
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "credentials.list" => {
            let source_id = params.get("source_id").and_then(Value::as_str);
            match list_credentials(data_dir, source_id) {
                Ok(resp) => rpc_result(id, serde_json::to_value(resp).unwrap_or(Value::Null)),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        "credentials.upsert" => {
            let kind: CredentialKind = match params
                .get("kind")
                .cloned()
                .ok_or_else(|| "missing param 'kind'".to_owned())
                .and_then(|v| serde_json::from_value(v).map_err(|e| format!("invalid 'kind': {e}")))
            {
                Ok(k) => k,
                Err(msg) => return rpc_error(id, -32602, &msg),
            };
            let Some(label) = params.get("label").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "missing string param 'label'");
            };
            let source_ids: Vec<String> = params
                .get("source_ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let secrets: BTreeMap<String, String> = params
                .get("secrets")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                        .collect()
                })
                .unwrap_or_default();
            let input = UpsertCredentialInput {
                id: params.get("id").and_then(Value::as_str).map(str::to_owned),
                kind,
                label: label.to_owned(),
                source_ids,
                repo_regex: params
                    .get("repo_regex")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                username_hint: params
                    .get("username_hint")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                secrets,
            };
            match upsert_credential(data_dir, input) {
                Ok(entry) => rpc_result(id, json!({ "credential": entry })),
                Err(CredentialError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        "credentials.delete" => {
            let Some(cred_id) = params.get("id").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "missing string param 'id'");
            };
            match delete_credential(data_dir, cred_id) {
                Ok(deleted) => rpc_result(id, json!({ "deleted": deleted, "id": cred_id })),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        "credentials.set_priority" => {
            let Some(source_id) = params.get("source_id").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "missing string param 'source_id'");
            };
            let credential_ids: Vec<String> = params
                .get("credential_ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            match set_source_priority(data_dir, source_id, &credential_ids) {
                Ok(saved) => rpc_result(
                    id,
                    json!({ "source_id": source_id.trim().to_ascii_lowercase(), "credential_ids": saved }),
                ),
                Err(CredentialError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        "credentials.test" => {
            let Some(cred_id) = params.get("id").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "missing string param 'id'");
            };
            let api_base_url = params.get("api_base_url").and_then(Value::as_str);
            match test_credential(data_dir, cred_id, api_base_url) {
                Ok(res) => rpc_result(id, serde_json::to_value(res).unwrap_or(Value::Null)),
                Err(CredentialError::NotFound(msg)) => rpc_error(id, -32011, &msg),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        "credentials.test_all" => match test_all_credentials(data_dir) {
            Ok(results) => rpc_result(id, json!({ "results": results })),
            Err(err) => rpc_error(id, -32020, &err.to_string()),
        },
        _ => rpc_error(id, -32601, &format!("method not found: {method}")),
    }
}
