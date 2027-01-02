//! Multi-instance source registry for self-hostable code forges.
//!
//! Users can keep official forge instances (`gitlab`, `codeberg`, `savannah`,
//! `azure_devops`, etc.) AND add any number of custom self-hosted instances
//! (e.g. `gitlab:company`, `gitlab:homelab`, `gitea:nas`, `azure_devops:corp`).
//! Metadata lives in `{data_dir}/etc/provider-instances.json` and never contains
//! secrets.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const INSTANCES_FILE_REL: &str = "etc/provider-instances.json";

/// Providers that support adding arbitrary self-hosted instances.
pub const SELF_HOSTABLE_PROVIDERS: &[&str] = &[
    "gitlab",
    "gitea",
    "forgejo",
    "savannah",
    "azure_devops",
    "perforce",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderInstance {
    /// Canonical `source_id`, e.g. `"gitlab"` (official) or `"gitlab:company"` (self-hosted).
    pub id: String,
    /// Underlying forge provider family, e.g. `"gitlab"`, `"gitea"`, `"forgejo"`, `"savannah"`, `"azure_devops"`.
    pub provider_id: String,
    /// Human-readable label shown in UI.
    pub label: String,
    /// Normalized base URL, e.g. `"https://git.company.com"`.
    pub base_url: String,
    /// `true` for built-in official instances, `false` for user-added self-hosted instances.
    #[serde(default)]
    pub builtin: bool,
    /// Source category: `"code_hosting"` or `"app_store"`.
    #[serde(default = "default_category")]
    pub category: String,
    /// Perforce server address (`P4PORT`, e.g. `"ssl:perforce.corp:1666"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p4port: Option<String>,
    /// Optional Swarm / P4 Code Review HTTP(S) URL (e.g. `"https://swarm.corp"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_url: Option<String>,
    /// Optional Perforce username (`P4USER`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// When `Some(true)`, sets `P4CHARSET=utf8`; otherwise leaves `P4CHARSET` unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unicode_server: Option<bool>,
    /// Optional Perforce workspace name (`P4CLIENT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Optional explicitly trusted SSL fingerprint for `P4PORT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_fingerprint: Option<String>,
    /// Optional custom path to the `p4` CLI binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p4_path: Option<String>,
}

/// Optional Perforce-specific fields when registering a `perforce` provider instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerforceInstanceOptions {
    #[serde(default)]
    pub p4port: Option<String>,
    #[serde(default)]
    pub swarm_url: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub unicode_server: Option<bool>,
    #[serde(default)]
    pub client: Option<String>,
    #[serde(default)]
    pub ssl_fingerprint: Option<String>,
    #[serde(default)]
    pub p4_path: Option<String>,
}

fn default_category() -> String {
    "code_hosting".to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredInstancesDoc {
    #[serde(default)]
    instances: Vec<ProviderInstance>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceError {
    InvalidParams(String),
    NotFound(String),
    Io(String),
}

impl std::fmt::Display for InstanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(m) | Self::NotFound(m) | Self::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for InstanceError {}

fn instances_path(data_dir: &Path) -> PathBuf {
    data_dir.join(INSTANCES_FILE_REL)
}

/// Returns built-in official code-hosting forge instances.
pub fn builtin_official_instances() -> Vec<ProviderInstance> {
    vec![
        ProviderInstance {
            id: "github".to_owned(),
            provider_id: "github".to_owned(),
            label: "GitHub".to_owned(),
            base_url: "https://github.com".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "gitlab".to_owned(),
            provider_id: "gitlab".to_owned(),
            label: "GitLab (Official)".to_owned(),
            base_url: "https://gitlab.com".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "codeberg".to_owned(),
            provider_id: "codeberg".to_owned(),
            label: "Codeberg".to_owned(),
            base_url: "https://codeberg.org".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "gitee".to_owned(),
            provider_id: "gitee".to_owned(),
            label: "Gitee".to_owned(),
            base_url: "https://gitee.com".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "bitbucket".to_owned(),
            provider_id: "bitbucket".to_owned(),
            label: "Bitbucket".to_owned(),
            base_url: "https://bitbucket.org".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "azure_devops".to_owned(),
            provider_id: "azure_devops".to_owned(),
            label: "Azure DevOps".to_owned(),
            base_url: "https://dev.azure.com".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "sourceforge".to_owned(),
            provider_id: "sourceforge".to_owned(),
            label: "SourceForge".to_owned(),
            base_url: "https://sourceforge.net".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "savannah".to_owned(),
            provider_id: "savannah".to_owned(),
            label: "GNU Savannah".to_owned(),
            base_url: "https://savannah.gnu.org".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "launchpad".to_owned(),
            provider_id: "launchpad".to_owned(),
            label: "Launchpad".to_owned(),
            base_url: "https://launchpad.net".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
        ProviderInstance {
            id: "ourproject".to_owned(),
            provider_id: "ourproject".to_owned(),
            label: "Ourproject.org".to_owned(),
            base_url: "https://ourproject.org".to_owned(),
            builtin: true,
            category: "code_hosting".to_owned(),
            p4port: None,
            swarm_url: None,
            username: None,
            unicode_server: None,
            client: None,
            ssl_fingerprint: None,
            p4_path: None,
        },
    ]
}

fn load_custom_instances(data_dir: &Path) -> Result<Vec<ProviderInstance>, InstanceError> {
    let path = instances_path(data_dir);
    match fs::read_to_string(&path) {
        Ok(content) => {
            let doc: StoredInstancesDoc = serde_json::from_str(&content)
                .map_err(|e| InstanceError::Io(format!("failed to parse instances file: {e}")))?;
            Ok(doc
                .instances
                .into_iter()
                .map(|mut inst| {
                    inst.builtin = false;
                    if inst.category.is_empty() {
                        inst.category = "code_hosting".to_owned();
                    }
                    inst
                })
                .collect())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(InstanceError::Io(format!(
            "failed to read instances file: {err}"
        ))),
    }
}

fn save_custom_instances(
    data_dir: &Path,
    instances: &[ProviderInstance],
) -> Result<(), InstanceError> {
    let path = instances_path(data_dir);
    if let Some(parent) = path.parent() {
        getter_core::private_dirs::create_dir_all(parent)
            .map_err(|e| InstanceError::Io(format!("failed to create etc directory: {e}")))?;
    }
    let doc = StoredInstancesDoc {
        instances: instances.to_vec(),
    };
    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| InstanceError::Io(format!("failed to serialize instances: {e}")))?;
    fs::write(&path, json)
        .map_err(|e| InstanceError::Io(format!("failed to write instances file: {e}")))
}

fn normalize_base_url(raw: &str) -> Result<String, InstanceError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(InstanceError::InvalidParams(
            "base_url must not be empty".to_owned(),
        ));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let uri: ureq::http::Uri = with_scheme
        .parse()
        .map_err(|_| InstanceError::InvalidParams(format!("invalid base_url: '{trimmed}'")))?;
    let scheme = uri
        .scheme_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if scheme != "http" && scheme != "https" {
        return Err(InstanceError::InvalidParams(format!(
            "base_url must use http or https: '{trimmed}'"
        )));
    }
    let host = uri.host().unwrap_or("").trim();
    if host.is_empty() {
        return Err(InstanceError::InvalidParams(format!(
            "base_url is missing a host: '{trimmed}'"
        )));
    }
    Ok(with_scheme)
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_sep = false;
        } else if !out.is_empty() && !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('_').to_owned();
    if trimmed.is_empty() {
        "custom".to_owned()
    } else {
        trimmed.chars().take(36).collect()
    }
}

/// Lists built-in official instances plus all user-added self-hosted instances.
pub fn list_instances(
    data_dir: &Path,
    provider_filter: Option<&str>,
) -> Result<Vec<ProviderInstance>, InstanceError> {
    let mut all = builtin_official_instances();
    all.extend(load_custom_instances(data_dir)?);
    if let Some(filter) = provider_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let f = filter.to_ascii_lowercase();
        all.retain(|inst| inst.provider_id == f);
    }
    Ok(all)
}

/// Looks up a single instance by its canonical `source_id`.
pub fn find_instance(
    data_dir: &Path,
    source_id: &str,
) -> Result<Option<ProviderInstance>, InstanceError> {
    let target = source_id.trim().to_ascii_lowercase();
    let all = list_instances(data_dir, None)?;
    Ok(all.into_iter().find(|inst| inst.id == target))
}

/// Adds a new self-hosted instance for a self-hostable forge provider.
pub fn add_instance(
    data_dir: &Path,
    provider_id: &str,
    label: &str,
    base_url: &str,
    slug: Option<&str>,
) -> Result<ProviderInstance, InstanceError> {
    let provider = provider_id.trim().to_ascii_lowercase();
    if !SELF_HOSTABLE_PROVIDERS.contains(&provider.as_str()) {
        return Err(InstanceError::InvalidParams(format!(
            "provider '{provider}' does not support self-hosted instances (supported: {})",
            SELF_HOSTABLE_PROVIDERS.join(", ")
        )));
    }
    let normalized_url = normalize_base_url(base_url)?;
    let label_trimmed = label.trim();
    let final_label = if label_trimmed.is_empty() {
        crate::download::http_url_host(&normalized_url).unwrap_or_else(|| normalized_url.clone())
    } else {
        label_trimmed.to_owned()
    };

    let mut custom = load_custom_instances(data_dir)?;
    let base_slug = match slug.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => sanitize_slug(s),
        None => {
            let host = crate::download::http_url_host(&normalized_url)
                .unwrap_or_else(|| final_label.clone());
            sanitize_slug(&host)
        }
    };
    let mut candidate_id = format!("{provider}:{base_slug}");
    let mut suffix = 2u32;
    while custom.iter().any(|inst| inst.id == candidate_id) {
        candidate_id = format!("{provider}:{base_slug}_{suffix}");
        suffix += 1;
    }

    let created = ProviderInstance {
        id: candidate_id,
        provider_id: provider,
        label: final_label,
        base_url: normalized_url,
        builtin: false,
        category: "code_hosting".to_owned(),
        p4port: None,
        swarm_url: None,
        username: None,
        unicode_server: None,
        client: None,
        ssl_fingerprint: None,
        p4_path: None,
    };
    custom.push(created.clone());
    save_custom_instances(data_dir, &custom)?;
    Ok(created)
}

/// Adds a new self-hosted Perforce instance with validated `p4port` / `swarm_url` fields.
pub fn add_perforce_instance(
    data_dir: &Path,
    label: &str,
    slug: Option<&str>,
    opts: PerforceInstanceOptions,
) -> Result<ProviderInstance, InstanceError> {
    let p4port = match opts
        .p4port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            crate::perforce::validate_p4port(raw)
                .map_err(|e| InstanceError::InvalidParams(e.to_string()))?,
        ),
        None => None,
    };
    let swarm_url = match opts
        .swarm_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_base_url(raw)?),
        None => None,
    };
    if p4port.is_none() && swarm_url.is_none() {
        return Err(InstanceError::InvalidParams(
            "perforce instance requires at least 'p4port' or 'swarm_url'".to_owned(),
        ));
    }
    let clean_opt = |name: &str, v: Option<String>| -> Result<Option<String>, InstanceError> {
        match v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Ok(Some(
                crate::perforce::validate_clean_field(name, s)
                    .map_err(|e| InstanceError::InvalidParams(e.to_string()))?,
            )),
            None => Ok(None),
        }
    };
    let username = clean_opt("username", opts.username)?;
    let client = clean_opt("client", opts.client)?;
    let ssl_fingerprint = clean_opt("ssl_fingerprint", opts.ssl_fingerprint)?;
    let p4_path = clean_opt("p4_path", opts.p4_path)?;

    let base_url = swarm_url
        .clone()
        .or_else(|| p4port.clone())
        .unwrap_or_default();
    let label_trimmed = label.trim();
    let host_hint = p4port
        .as_deref()
        .and_then(crate::perforce::p4port_host)
        .or_else(|| {
            swarm_url
                .as_deref()
                .and_then(crate::download::http_url_host)
        })
        .unwrap_or_else(|| base_url.clone());
    let final_label = if label_trimmed.is_empty() {
        host_hint.clone()
    } else {
        label_trimmed.to_owned()
    };

    let mut custom = load_custom_instances(data_dir)?;
    let base_slug = match slug.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => sanitize_slug(s),
        None => sanitize_slug(&host_hint),
    };
    let mut candidate_id = format!("perforce:{base_slug}");
    let mut suffix = 2u32;
    while custom.iter().any(|inst| inst.id == candidate_id) {
        candidate_id = format!("perforce:{base_slug}_{suffix}");
        suffix += 1;
    }

    let created = ProviderInstance {
        id: candidate_id,
        provider_id: "perforce".to_owned(),
        label: final_label,
        base_url,
        builtin: false,
        category: "code_hosting".to_owned(),
        p4port,
        swarm_url,
        username,
        unicode_server: opts.unicode_server,
        client,
        ssl_fingerprint,
        p4_path,
    };
    custom.push(created.clone());
    save_custom_instances(data_dir, &custom)?;
    Ok(created)
}

/// Removes a user-added self-hosted instance by `id`.
pub fn remove_instance(data_dir: &Path, id: &str) -> Result<bool, InstanceError> {
    let target = id.trim().to_ascii_lowercase();
    if builtin_official_instances().iter().any(|i| i.id == target) {
        return Err(InstanceError::InvalidParams(format!(
            "cannot remove built-in official instance '{target}'"
        )));
    }
    let mut custom = load_custom_instances(data_dir)?;
    let before = custom.len();
    custom.retain(|inst| inst.id != target);
    if custom.len() == before {
        return Ok(false);
    }
    save_custom_instances(data_dir, &custom)?;
    Ok(true)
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

/// Dispatches `provider.instances.*` JSON-RPC requests.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_error(None, -32700, "invalid JSON-RPC request");
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "provider.instances.list" => {
            let provider_id = params.get("provider_id").and_then(Value::as_str);
            match list_instances(data_dir, provider_id) {
                Ok(instances) => rpc_result(id, json!({ "instances": instances })),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        "provider.instances.add" => {
            let Some(provider_id) = params.get("provider_id").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "missing string param 'provider_id'");
            };
            let label = params.get("label").and_then(Value::as_str).unwrap_or("");
            let slug = params.get("slug").and_then(Value::as_str);
            if provider_id.trim().eq_ignore_ascii_case("perforce") {
                let base_url_opt = params
                    .get("base_url")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let p4port = params
                    .get("p4port")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let swarm_url = params
                    .get("swarm_url")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        base_url_opt
                            .clone()
                            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                    });
                let p4port = p4port.or_else(|| {
                    base_url_opt
                        .filter(|u| !(u.starts_with("http://") || u.starts_with("https://")))
                });
                let opts = PerforceInstanceOptions {
                    p4port,
                    swarm_url,
                    username: params
                        .get("username")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    unicode_server: params.get("unicode_server").and_then(Value::as_bool),
                    client: params
                        .get("client")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    ssl_fingerprint: params
                        .get("ssl_fingerprint")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    p4_path: params
                        .get("p4_path")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                };
                return match add_perforce_instance(data_dir, label, slug, opts) {
                    Ok(instance) => rpc_result(id, json!({ "instance": instance })),
                    Err(InstanceError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
                    Err(err) => rpc_error(id, -32020, &err.to_string()),
                };
            }
            let Some(base_url) = params.get("base_url").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "missing string param 'base_url'");
            };
            match add_instance(data_dir, provider_id, label, base_url, slug) {
                Ok(instance) => rpc_result(id, json!({ "instance": instance })),
                Err(InstanceError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        "provider.instances.remove" => {
            let Some(inst_id) = params.get("id").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "missing string param 'id'");
            };
            match remove_instance(data_dir, inst_id) {
                Ok(removed) => rpc_result(id, json!({ "removed": removed, "id": inst_id })),
                Err(InstanceError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
                Err(err) => rpc_error(id, -32020, &err.to_string()),
            }
        }
        _ => rpc_error(id, -32601, &format!("method not found: {method}")),
    }
}
