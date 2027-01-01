//! Structured source `on_error(err, ctx)` remediation protocol and security validator.
//!
//! Sources (built-in or third-party Lua modules) may implement `on_error(err, ctx)`
//! to return actionable, localized remediation guidance when a provider operation
//! fails or degrades to stale cache (for example, GitHub anonymous rate limits or
//! GitLab 401/403/429 responses).
//!
//! Security guardrails enforced here (and mirrored by the Flutter client):
//! - `schema_version` must equal `1`.
//! - `links[].url` must be a valid `https://` URL with a non-empty host and no userinfo.
//! - `actions[].secret.key` and `actions[].option.key` must belong to the current
//!   source's namespace (`<source_id>.*`) and pass strict identifier validation.
//! - Secret plaintext is never passed in `ctx` or returned in remediations.

use crate::provider_setup::validate_secret_ref;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Current supported schema version for source remediation payloads.
pub const REMEDIATION_SCHEMA_VERSION: u32 = 1;
const MAX_REMEDIATION_LINKS: usize = 8;
const MAX_REMEDIATION_ACTIONS: usize = 8;

/// Structured error passed into a source's `on_error(err, ctx)` Lua hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceErrorInput {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_sec: Option<u64>,
    #[serde(default)]
    pub has_stale_cache: bool,
}

/// Read-only context passed into a source's `on_error(err, ctx)` Lua hook.
///
/// `configured_secrets` contains booleans only — never secret plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceErrorContext {
    pub source_id: String,
    #[serde(default)]
    pub configured_secrets: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Requested UI locale as a canonical BCP 47 tag (e.g. `en-US`, `zh-Hans`, `zh-Hant`).
    pub locale: Option<String>,
}

/// Text value that may be either a plain string or a map keyed by canonical
/// BCP 47 language tags (for example `{ "zh-Hans": "...", "zh-Hant": "...",
/// "en-US": "..." }`). Bare language tags such as `zh` or `en` remain valid
/// keys for compatibility, but built-in sources use explicit tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LocalizedText {
    Plain(String),
    Map(BTreeMap<String, String>),
}

impl LocalizedText {
    /// Returns true when at least one non-blank string is present.
    pub fn has_non_empty(&self) -> bool {
        match self {
            Self::Plain(value) => !value.trim().is_empty(),
            Self::Map(entries) => entries.values().any(|value| !value.trim().is_empty()),
        }
    }

    /// Resolves the best matching text for `locale` using BCP 47 fallback
    /// matching (see [`crate::locale::resolve_localized`]): exact canonical
    /// match, Chinese script inference (`zh-CN` -> `zh-Hans`, `zh-TW` ->
    /// `zh-Hant`, bare `zh` -> `zh-Hans`), progressive subtag stripping,
    /// same-language fallback, then `en-US` / `en` / any `en-*`, then the
    /// first available entry.
    pub fn resolve(&self, locale: Option<&str>) -> Option<&str> {
        match self {
            Self::Plain(value) => {
                let trimmed = value.trim();
                (!trimmed.is_empty()).then_some(trimmed)
            }
            Self::Map(entries) => crate::locale::resolve_localized(
                entries.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                locale,
            ),
        }
    }

    /// Canonicalizes locale-map keys to BCP 47 form (e.g. `pt_BR` -> `pt-BR`,
    /// `zh-TW` -> `zh-Hant-TW`, `in` -> `id`). Rejects malformed keys.
    fn canonicalize_locale_keys(&mut self, field: &str) -> Result<(), RemediationValidationError> {
        let Self::Map(entries) = self else {
            return Ok(());
        };
        let mut canonical = BTreeMap::new();
        for (key, value) in std::mem::take(entries) {
            let Some(tag) = crate::locale::canonicalize_language_tag(&key) else {
                return Err(RemediationValidationError::InvalidLocaleKey {
                    field: field.to_owned(),
                    key,
                });
            };
            canonical.entry(tag).or_insert(value);
        }
        *entries = canonical;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationLink {
    pub label: LocalizedText,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationSecretSpec {
    pub key: String,
    pub title: LocalizedText,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<LocalizedText>,
    #[serde(default)]
    pub retry_after_save: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationOptionSpec {
    pub key: String,
    pub title: LocalizedText,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<LocalizedText>,
    #[serde(default)]
    pub retry_after_save: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationPermissionSpec {
    pub permission_id: String,
    #[serde(default)]
    pub retry_after_grant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemediationAction {
    ConfigureSecret {
        #[serde(default)]
        primary: bool,
        label: LocalizedText,
        secret: RemediationSecretSpec,
    },
    ConfigureOption {
        #[serde(default)]
        primary: bool,
        label: LocalizedText,
        option: RemediationOptionSpec,
    },
    GrantPermission {
        #[serde(default)]
        primary: bool,
        label: LocalizedText,
        permission: RemediationPermissionSpec,
    },
    Retry {
        #[serde(default)]
        primary: bool,
        label: LocalizedText,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRemediation {
    pub schema_version: u32,
    pub code: String,
    pub severity: RemediationSeverity,
    pub title: LocalizedText,
    pub message: LocalizedText,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<RemediationLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<RemediationAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemediationValidationError {
    #[error("remediation payload is malformed: {0}")]
    Malformed(String),
    #[error("unsupported remediation schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion { found: u32, expected: u32 },
    #[error("remediation field '{field}' must not be empty")]
    EmptyField { field: String },
    #[error("remediation contains too many {field} ({count} > {max})")]
    TooManyItems {
        field: &'static str,
        count: usize,
        max: usize,
    },
    #[error("remediation link URL '{url}' is rejected: {reason}")]
    UnsafeLinkUrl { url: String, reason: &'static str },
    #[error("remediation field '{field}' has invalid BCP 47 locale key '{key}' (use tags such as en-US, zh-Hans, zh-Hant, pt-BR)")]
    InvalidLocaleKey { field: String, key: String },
    #[error("remediation {kind} key '{key}' is not allowed for source '{source_id}': {reason}")]
    InvalidScopedKey {
        kind: &'static str,
        key: String,
        source_id: String,
        reason: String,
    },
}

/// Validates a raw JSON remediation object returned by `source_id`'s `on_error` hook.
pub fn validate_source_remediation(
    source_id: &str,
    raw: Value,
) -> Result<SourceRemediation, RemediationValidationError> {
    let source_id = source_id.trim();
    if source_id.is_empty() {
        return Err(RemediationValidationError::EmptyField {
            field: "source_id".to_owned(),
        });
    }
    let mut remediation: SourceRemediation = serde_json::from_value(raw)
        .map_err(|source| RemediationValidationError::Malformed(source.to_string()))?;

    if remediation.schema_version != REMEDIATION_SCHEMA_VERSION {
        return Err(RemediationValidationError::UnsupportedSchemaVersion {
            found: remediation.schema_version,
            expected: REMEDIATION_SCHEMA_VERSION,
        });
    }
    if remediation.code.trim().is_empty() {
        return Err(RemediationValidationError::EmptyField {
            field: "code".to_owned(),
        });
    }
    if !remediation.title.has_non_empty() {
        return Err(RemediationValidationError::EmptyField {
            field: "title".to_owned(),
        });
    }
    if !remediation.message.has_non_empty() {
        return Err(RemediationValidationError::EmptyField {
            field: "message".to_owned(),
        });
    }
    if remediation.links.len() > MAX_REMEDIATION_LINKS {
        return Err(RemediationValidationError::TooManyItems {
            field: "links",
            count: remediation.links.len(),
            max: MAX_REMEDIATION_LINKS,
        });
    }
    if remediation.actions.len() > MAX_REMEDIATION_ACTIONS {
        return Err(RemediationValidationError::TooManyItems {
            field: "actions",
            count: remediation.actions.len(),
            max: MAX_REMEDIATION_ACTIONS,
        });
    }

    for (index, link) in remediation.links.iter().enumerate() {
        if !link.label.has_non_empty() {
            return Err(RemediationValidationError::EmptyField {
                field: format!("links[{index}].label"),
            });
        }
        validate_https_url(&link.url)?;
    }

    for (index, action) in remediation.actions.iter().enumerate() {
        match action {
            RemediationAction::ConfigureSecret { label, secret, .. } => {
                if !label.has_non_empty() {
                    return Err(RemediationValidationError::EmptyField {
                        field: format!("actions[{index}].label"),
                    });
                }
                if !secret.title.has_non_empty() {
                    return Err(RemediationValidationError::EmptyField {
                        field: format!("actions[{index}].secret.title"),
                    });
                }
                validate_scoped_key("secret", source_id, &secret.key)?;
            }
            RemediationAction::ConfigureOption { label, option, .. } => {
                if !label.has_non_empty() {
                    return Err(RemediationValidationError::EmptyField {
                        field: format!("actions[{index}].label"),
                    });
                }
                if !option.title.has_non_empty() {
                    return Err(RemediationValidationError::EmptyField {
                        field: format!("actions[{index}].option.title"),
                    });
                }
                validate_scoped_key("option", source_id, &option.key)?;
            }
            RemediationAction::GrantPermission {
                label, permission, ..
            } => {
                if !label.has_non_empty() {
                    return Err(RemediationValidationError::EmptyField {
                        field: format!("actions[{index}].label"),
                    });
                }
                if permission.permission_id.trim().is_empty() {
                    return Err(RemediationValidationError::EmptyField {
                        field: format!("actions[{index}].permission.permission_id"),
                    });
                }
            }
            RemediationAction::Retry { label, .. } => {
                if !label.has_non_empty() {
                    return Err(RemediationValidationError::EmptyField {
                        field: format!("actions[{index}].label"),
                    });
                }
            }
        }
    }

    remediation.title.canonicalize_locale_keys("title")?;
    remediation.message.canonicalize_locale_keys("message")?;
    for (index, link) in remediation.links.iter_mut().enumerate() {
        link.label
            .canonicalize_locale_keys(&format!("links[{index}].label"))?;
    }
    for (index, action) in remediation.actions.iter_mut().enumerate() {
        match action {
            RemediationAction::ConfigureSecret { label, secret, .. } => {
                label.canonicalize_locale_keys(&format!("actions[{index}].label"))?;
                secret
                    .title
                    .canonicalize_locale_keys(&format!("actions[{index}].secret.title"))?;
                if let Some(help) = secret.help.as_mut() {
                    help.canonicalize_locale_keys(&format!("actions[{index}].secret.help"))?;
                }
            }
            RemediationAction::ConfigureOption { label, option, .. } => {
                label.canonicalize_locale_keys(&format!("actions[{index}].label"))?;
                option
                    .title
                    .canonicalize_locale_keys(&format!("actions[{index}].option.title"))?;
                if let Some(help) = option.help.as_mut() {
                    help.canonicalize_locale_keys(&format!("actions[{index}].option.help"))?;
                }
            }
            RemediationAction::GrantPermission { label, .. }
            | RemediationAction::Retry { label, .. } => {
                label.canonicalize_locale_keys(&format!("actions[{index}].label"))?;
            }
        }
    }

    Ok(remediation)
}

/// Validates that `url` is a strict `https://` URL with a non-empty host and no userinfo.
pub fn validate_https_url(url: &str) -> Result<(), RemediationValidationError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed != url {
        return Err(RemediationValidationError::UnsafeLinkUrl {
            url: url.to_owned(),
            reason: "URL must not be empty or have leading/trailing whitespace",
        });
    }
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(RemediationValidationError::UnsafeLinkUrl {
            url: url.to_owned(),
            reason: "URL contains whitespace or control characters",
        });
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(RemediationValidationError::UnsafeLinkUrl {
            url: url.to_owned(),
            reason: "only https:// URLs are allowed",
        });
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(RemediationValidationError::UnsafeLinkUrl {
            url: url.to_owned(),
            reason: "URL is missing host",
        });
    }
    if authority.contains('@') {
        return Err(RemediationValidationError::UnsafeLinkUrl {
            url: url.to_owned(),
            reason: "URL must not contain userinfo",
        });
    }
    let host = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(RemediationValidationError::UnsafeLinkUrl {
                url: url.to_owned(),
                reason: "malformed IPv6 host",
            });
        };
        &authority[1..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(RemediationValidationError::UnsafeLinkUrl {
            url: url.to_owned(),
            reason: "URL host contains invalid characters",
        });
    }
    Ok(())
}

/// Validates that a secret or option key is well-formed and belongs to `<source_id>.*`.
pub fn validate_scoped_key(
    kind: &'static str,
    source_id: &str,
    key: &str,
) -> Result<(), RemediationValidationError> {
    validate_secret_ref(key).map_err(|err| RemediationValidationError::InvalidScopedKey {
        kind,
        key: key.to_owned(),
        source_id: source_id.to_owned(),
        reason: err.to_string(),
    })?;
    let expected_prefix = format!("{source_id}.");
    if !key.starts_with(&expected_prefix) || key.len() <= expected_prefix.len() {
        return Err(RemediationValidationError::InvalidScopedKey {
            kind,
            key: key.to_owned(),
            source_id: source_id.to_owned(),
            reason: format!("key must start with '{expected_prefix}'"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_github_remediation() -> Value {
        json!({
            "schema_version": 1,
            "code": "github.rate_limited_anonymous",
            "severity": "warning",
            "title": { "zh": "GitHub 匿名请求已达上限", "en": "GitHub rate limit reached" },
            "message": {
                "zh": "当前 IP 每小时最多匿名检查 60 次。配置一个只读 PAT 可提升到 5000 次/小时。",
                "en": "Anonymous requests are limited to 60/hr per IP. Add a read-only PAT to raise it to 5,000/hr."
            },
            "links": [
                {
                    "label": { "zh": "前往 GitHub 创建只读 Token", "en": "Create read-only token on GitHub" },
                    "url": "https://github.com/settings/tokens/new?description=UpgradeAll"
                }
            ],
            "actions": [
                {
                    "type": "configure_secret",
                    "primary": true,
                    "label": { "zh": "填写 GitHub PAT", "en": "Enter GitHub PAT" },
                    "secret": {
                        "key": "github.pat",
                        "title": { "zh": "GitHub Personal Access Token", "en": "GitHub Personal Access Token" },
                        "placeholder": "ghp_... / github_pat_...",
                        "help": { "zh": "公开仓库无需勾选任何权限。", "en": "No scopes needed for public repos." },
                        "retry_after_save": true
                    }
                }
            ]
        })
    }

    #[test]
    fn validates_github_pat_remediation_and_resolves_localized_text() {
        let parsed = validate_source_remediation("github", sample_github_remediation())
            .expect("valid github remediation");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.code, "github.rate_limited_anonymous");
        assert_eq!(parsed.severity, RemediationSeverity::Warning);
        assert_eq!(
            parsed.title.resolve(Some("zh_CN")),
            Some("GitHub 匿名请求已达上限")
        );
        assert_eq!(
            parsed.title.resolve(Some("fr")),
            Some("GitHub rate limit reached")
        );
        // Legacy bare `zh` / `en` keys are canonicalized but stay valid.
        match &parsed.title {
            LocalizedText::Map(entries) => {
                assert!(entries.contains_key("zh"));
                assert!(entries.contains_key("en"));
            }
            other => panic!("expected map, got {other:?}"),
        }
        let mut standard = sample_github_remediation();
        standard["title"] = json!({
            "en-US": "GitHub rate limit reached",
            "zh-Hans": "GitHub 匿名请求已达上限",
            "zh-Hant": "GitHub 匿名請求已達上限",
            "pt_BR": "Limite de taxa do GitHub atingido",
            "in": "Batas laju GitHub tercapai"
        });
        let parsed = validate_source_remediation("github", standard).expect("valid");
        match &parsed.title {
            LocalizedText::Map(entries) => {
                let keys: Vec<&str> = entries.keys().map(String::as_str).collect();
                assert_eq!(keys, vec!["en-US", "id", "pt-BR", "zh-Hans", "zh-Hant"]);
            }
            other => panic!("expected map, got {other:?}"),
        }
        assert_eq!(
            parsed.title.resolve(Some("zh-TW")),
            Some("GitHub 匿名請求已達上限")
        );
        assert_eq!(
            parsed.title.resolve(Some("zh_CN")),
            Some("GitHub 匿名请求已达上限")
        );
        assert_eq!(
            parsed.title.resolve(Some("pt-BR")),
            Some("Limite de taxa do GitHub atingido")
        );
        assert_eq!(
            parsed.title.resolve(Some("in-ID")),
            Some("Batas laju GitHub tercapai")
        );

        let mut bad = sample_github_remediation();
        bad["message"] = json!({ "en-US": "ok", "not a tag!": "bad" });
        let err = validate_source_remediation("github", bad).unwrap_err();
        assert!(matches!(
            err,
            RemediationValidationError::InvalidLocaleKey { .. }
        ));
        assert_eq!(parsed.links.len(), 1);
        assert_eq!(parsed.actions.len(), 1);
    }

    #[test]
    fn accepts_plain_string_localized_fields_and_all_action_types() {
        let payload = json!({
            "schema_version": 1,
            "code": "github.multi_action",
            "severity": "info",
            "title": "Plain title",
            "message": "Plain message",
            "actions": [
                {
                    "type": "configure_option",
                    "label": "Set mirror",
                    "option": {
                        "key": "github.api_endpoint",
                        "title": "API Endpoint",
                        "retry_after_save": true
                    }
                },
                {
                    "type": "grant_permission",
                    "label": "Grant network",
                    "permission": {
                        "permission_id": "provider.github.network",
                        "retry_after_grant": true
                    }
                },
                {
                    "type": "retry",
                    "label": "Retry now"
                }
            ]
        });
        let parsed = validate_source_remediation("github", payload).expect("valid multi-action");
        assert_eq!(parsed.title.resolve(Some("zh")), Some("Plain title"));
        assert_eq!(parsed.actions.len(), 3);
    }

    #[test]
    fn rejects_non_https_link_urls() {
        for bad_url in [
            "http://github.com/settings/tokens",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<h1>hi</h1>",
            "https://user:pass@github.com/settings/tokens",
            "https:///missing-host",
            "https://github.com/bad url",
        ] {
            let mut payload = sample_github_remediation();
            payload["links"][0]["url"] = json!(bad_url);
            let err = validate_source_remediation("github", payload).unwrap_err();
            assert!(
                matches!(err, RemediationValidationError::UnsafeLinkUrl { .. }),
                "expected UnsafeLinkUrl for {bad_url:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_cross_source_secret_and_option_keys() {
        let mut payload = sample_github_remediation();
        payload["actions"][0]["secret"]["key"] = json!("gitlab.private_token");
        let err = validate_source_remediation("github", payload).unwrap_err();
        assert!(matches!(
            err,
            RemediationValidationError::InvalidScopedKey { kind: "secret", .. }
        ));

        let option_payload = json!({
            "schema_version": 1,
            "code": "github.bad_opt",
            "severity": "error",
            "title": "Bad option",
            "message": "Should fail",
            "actions": [
                {
                    "type": "configure_option",
                    "label": "Override proxy",
                    "option": {
                        "key": "global.proxy",
                        "title": "Proxy"
                    }
                }
            ]
        });
        let err = validate_source_remediation("github", option_payload).unwrap_err();
        assert!(matches!(
            err,
            RemediationValidationError::InvalidScopedKey { kind: "option", .. }
        ));
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let mut payload = sample_github_remediation();
        payload["schema_version"] = json!(2);
        let err = validate_source_remediation("github", payload).unwrap_err();
        assert!(matches!(
            err,
            RemediationValidationError::UnsupportedSchemaVersion {
                found: 2,
                expected: 1
            }
        ));
    }
}
