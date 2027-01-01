//! Unified Lua `setup.*` finite-step state machine schema, strict validator,
//! and host `SecretStore` contract.
//!
//! Both official/built-in and third-party providers share this exact contract.
//! Lua never renders UI directly and never receives raw secret values.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Maximum allowed length for a `provider_id`.
pub const MAX_PROVIDER_ID_LEN: usize = 64;
/// Maximum allowed length for a `secret_ref`, `capability`, or `action_id`.
pub const MAX_SCOPED_ID_LEN: usize = 128;

/// Platform tags a software source can declare, in canonical display order.
pub const KNOWN_PLATFORMS: &[&str] = &["android", "linux", "windows", "macos", "freebsd"];

/// Returns [`KNOWN_PLATFORMS`] as owned strings (the default for sources that
/// do not declare `platforms`: treated as cross-platform).
pub fn all_platforms() -> Vec<String> {
    KNOWN_PLATFORMS.iter().map(|p| (*p).to_owned()).collect()
}

/// Built-in official provider setup Lua modules.
///
/// Loaded through the exact same sandboxed Lua runner and strict Rust validator
/// as third-party setup scripts.
pub const BUILTIN_SETUP_MODULES: &[(&str, &str)] = &[
    ("coolapk", include_str!("setup/coolapk.lua")),
    ("github", include_str!("setup/github.lua")),
    ("gitlab", include_str!("setup/gitlab.lua")),
    ("codeberg", include_str!("setup/codeberg.lua")),
    ("gitea", include_str!("setup/gitea.lua")),
    ("git", include_str!("setup/git.lua")),
    ("fdroid", include_str!("setup/fdroid.lua")),
    ("izzyondroid", include_str!("setup/izzyondroid.lua")),
    ("lsposed", include_str!("setup/lsposed.lua")),
    ("google_play", include_str!("setup/google_play.lua")),
    ("magisk", include_str!("setup/magisk.lua")),
    ("gitee", include_str!("setup/gitee.lua")),
    ("bitbucket", include_str!("setup/bitbucket.lua")),
    ("azure_devops", include_str!("setup/azure_devops.lua")),
    ("sourceforge", include_str!("setup/sourceforge.lua")),
    ("savannah", include_str!("setup/savannah.lua")),
    ("launchpad", include_str!("setup/launchpad.lua")),
    ("ourproject", include_str!("setup/ourproject.lua")),
    ("telegram", include_str!("setup/telegram.lua")),
    ("windows_apps", include_str!("setup/windows_apps.lua")),
    ("winget", include_str!("setup/winget.lua")),
    ("scoop", include_str!("setup/scoop.lua")),
    ("chocolatey", include_str!("setup/chocolatey.lua")),
    ("msys2", include_str!("setup/msys2.lua")),
    ("macos_apps", include_str!("setup/macos_apps.lua")),
    ("homebrew", include_str!("setup/homebrew.lua")),
    ("apt", include_str!("setup/apt.lua")),
    ("apk", include_str!("setup/apk.lua")),
    ("rpm", include_str!("setup/rpm.lua")),
    ("emerge", include_str!("setup/emerge.lua")),
    ("pacman", include_str!("setup/pacman.lua")),
    ("aur", include_str!("setup/aur.lua")),
    ("xbps", include_str!("setup/xbps.lua")),
    ("flatpak", include_str!("setup/flatpak.lua")),
    ("snap", include_str!("setup/snap.lua")),
    ("nix", include_str!("setup/nix.lua")),
    ("appman", include_str!("setup/appman.lua")),
    ("freebsd_pkg", include_str!("setup/freebsd_pkg.lua")),
    ("freebsd_ports", include_str!("setup/freebsd_ports.lua")),
];

/// Fixed set of forbidden UI-layout keys rejected on every step payload.
const FORBIDDEN_UI_KEYS: &[&str] = &[
    "widgets",
    "widget",
    "layout",
    "style",
    "styles",
    "color",
    "colors",
    "html",
    "css",
    "view",
    "views",
    "components",
    "component",
    "children",
    "render",
    "template",
    "dom",
    "jsx",
];

/// Validation failure returned by strict setup schema checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetupValidationError {
    #[error("forbidden UI layout field '{field}' at {location}; Lua setup cannot render UI")]
    ForbiddenUiField { location: String, field: String },
    #[error("invalid {kind} '{value}': {reason}")]
    InvalidIdentifier {
        kind: &'static str,
        value: String,
        reason: &'static str,
    },
    #[error("schema validation failed at {location}: {message}")]
    Schema { location: String, message: String },
    #[error("secret store error: {0}")]
    SecretStore(String),
}

/// Errors produced by a host [`SecretStore`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretStoreError {
    #[error("invalid secret_ref '{0}': {1}")]
    InvalidRef(String, &'static str),
    #[error("secret store unavailable: {0}")]
    Unavailable(String),
}

/// Host-owned secret storage boundary.
///
/// Implementations store credentials (for example in Android Keystore). Lua
/// scripts only check slot presence via `has(ref)` and never read values.
pub trait SecretStore: Send + Sync {
    /// Returns `true` if a non-empty secret is stored under `secret_ref`.
    fn has(&self, secret_ref: &str) -> Result<bool, SecretStoreError>;
    /// Persists a raw secret value directly from the host input path.
    fn put(&self, secret_ref: &str, value: &str) -> Result<(), SecretStoreError>;
    /// Deletes a stored secret. Returns `true` if a value existed.
    fn delete(&self, secret_ref: &str) -> Result<bool, SecretStoreError>;
    /// Host-only read of a stored secret, used by provider transports to
    /// attach credentials saved through `provider.setup.*`.
    ///
    /// The value must never be passed to Lua, logged, or echoed in errors or
    /// RPC responses. The default implementation reports no readable value,
    /// so stores that cannot export secrets keep requests anonymous.
    fn get_for_host(&self, secret_ref: &str) -> Result<Option<String>, SecretStoreError> {
        let _ = secret_ref;
        Ok(None)
    }
}

/// Safe in-memory [`SecretStore`] for tests and headless runs.
///
/// Debug output intentionally omits all stored values.
#[derive(Default)]
pub struct InMemorySecretStore {
    values: Mutex<BTreeMap<String, String>>,
}

impl std::fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.values.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("InMemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test/host inspection helper returning the stored value without exposing it to Lua.
    pub fn read_for_host(&self, secret_ref: &str) -> Option<String> {
        self.values
            .lock()
            .ok()
            .and_then(|map| map.get(secret_ref).cloned())
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_for_host(&self, secret_ref: &str) -> Result<Option<String>, SecretStoreError> {
        validate_secret_ref(secret_ref)
            .map_err(|_| SecretStoreError::InvalidRef(secret_ref.to_owned(), "invalid format"))?;
        let map = self
            .values
            .lock()
            .map_err(|_| SecretStoreError::Unavailable("lock poisoned".to_owned()))?;
        Ok(map.get(secret_ref).cloned())
    }

    fn has(&self, secret_ref: &str) -> Result<bool, SecretStoreError> {
        validate_secret_ref(secret_ref)
            .map_err(|_| SecretStoreError::InvalidRef(secret_ref.to_owned(), "invalid format"))?;
        let map = self
            .values
            .lock()
            .map_err(|_| SecretStoreError::Unavailable("lock poisoned".to_owned()))?;
        Ok(map.contains_key(secret_ref))
    }

    fn put(&self, secret_ref: &str, value: &str) -> Result<(), SecretStoreError> {
        validate_secret_ref(secret_ref)
            .map_err(|_| SecretStoreError::InvalidRef(secret_ref.to_owned(), "invalid format"))?;
        if value.trim().is_empty() {
            return Err(SecretStoreError::InvalidRef(
                secret_ref.to_owned(),
                "secret value must not be empty",
            ));
        }
        let mut map = self
            .values
            .lock()
            .map_err(|_| SecretStoreError::Unavailable("lock poisoned".to_owned()))?;
        map.insert(secret_ref.to_owned(), value.to_owned());
        Ok(())
    }

    fn delete(&self, secret_ref: &str) -> Result<bool, SecretStoreError> {
        validate_secret_ref(secret_ref)
            .map_err(|_| SecretStoreError::InvalidRef(secret_ref.to_owned(), "invalid format"))?;
        let mut map = self
            .values
            .lock()
            .map_err(|_| SecretStoreError::Unavailable("lock poisoned".to_owned()))?;
        Ok(map.remove(secret_ref).is_some())
    }
}

/// Privacy classification for a setup mode, ordered anonymous-first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyLevel {
    None,
    Anonymous,
    Account,
}

/// Presence summary for a single `secret_ref` slot (never carries the value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRefStatus {
    pub secret_ref: String,
    pub present: bool,
}

/// Top-level status state reported by `setup.status(ctx)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupStatusState {
    Ready,
    Unconfigured,
    NeedsReauth,
    RateLimited,
    NeedsRoot,
    Unavailable,
    Error,
}

/// Visual hint for standard step action buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupActionStyle {
    Primary,
    Secondary,
}

/// Standard button action on a setup step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupAction {
    pub id: String,
    pub label: String,
    pub style: SetupActionStyle,
}

/// Strictly typed form field kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormFieldKind {
    Text,
    Secret,
    Select,
    Toggle,
}

/// Option entry for a `select` form field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSelectOption {
    pub value: String,
    pub label: String,
}

/// Single strictly typed field inside a `form` step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormField {
    pub id: String,
    pub label: String,
    pub kind: FormFieldKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<FormSelectOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

/// Single choice option inside a `choice` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupChoice {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_level: Option<PrivacyLevel>,
    #[serde(default)]
    pub recommended: bool,
}

/// Structured provider-level error carried by an `error` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupErrorInfo {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub recoverable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_mode: Option<String>,
}

/// Mode metadata inside a [`SetupDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupModeDescriptor {
    pub id: String,
    pub title: String,
    pub privacy_level: PrivacyLevel,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default)]
    pub one_tap: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_note: Option<String>,
}

/// Static capability/mode descriptor returned by `setup.describe()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupDescriptor {
    pub provider_id: String,
    pub display_name: String,
    pub modes: Vec<SetupModeDescriptor>,
    #[serde(default)]
    pub secret_refs: Vec<String>,
    #[serde(default)]
    pub host_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advanced_config_path: Option<String>,
    /// Platforms this software source serves (`android`, `linux`, `windows`,
    /// `macos`). Always populated after validation: a descriptor that omits
    /// `platforms` is treated as cross-platform (all known platforms).
    #[serde(default)]
    pub platforms: Vec<String>,
}

/// Read-only status snapshot returned by `setup.status(ctx)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupStatus {
    pub provider_id: String,
    pub state: SetupStatusState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_label: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub secret_refs: Vec<SecretRefStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Finite set of 8 typed setup steps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SetupStep {
    AutoAction {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        action_id: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        params: BTreeMap<String, Value>,
        #[serde(default)]
        auto_proceed: bool,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
    Form {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        fields: Vec<FormField>,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
    OauthOrWeb {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        url: String,
        capability: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capture_hint: Option<String>,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
    DeviceCodeOrQr {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        user_code: String,
        verification_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        qr_payload: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        poll_interval_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in_secs: Option<u64>,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
    HostCapability {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        capability: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default)]
        optional: bool,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
    Choice {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        choices: Vec<SetupChoice>,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
    Done {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity_label: Option<String>,
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        preferences: BTreeMap<String, Value>,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
    Error {
        step_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        error: SetupErrorInfo,
        #[serde(default)]
        actions: Vec<SetupAction>,
    },
}

impl SetupStep {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::AutoAction { .. } => "auto_action",
            Self::Form { .. } => "form",
            Self::OauthOrWeb { .. } => "oauth_or_web",
            Self::DeviceCodeOrQr { .. } => "device_code_or_qr",
            Self::HostCapability { .. } => "host_capability",
            Self::Choice { .. } => "choice",
            Self::Done { .. } => "done",
            Self::Error { .. } => "error",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done { .. })
    }
}

/// Validates a `provider_id`: lowercase ASCII starting with a letter.
pub fn validate_provider_id(id: &str) -> Result<(), SetupValidationError> {
    if id.is_empty() || id.len() > MAX_PROVIDER_ID_LEN {
        return Err(SetupValidationError::InvalidIdentifier {
            kind: "provider_id",
            value: id.to_owned(),
            reason: "must be 1..=64 bytes",
        });
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return Err(SetupValidationError::InvalidIdentifier {
            kind: "provider_id",
            value: id.to_owned(),
            reason: "must not be empty",
        });
    };
    if !first.is_ascii_lowercase() {
        return Err(SetupValidationError::InvalidIdentifier {
            kind: "provider_id",
            value: id.to_owned(),
            reason: "must start with a lowercase ASCII letter",
        });
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | ':'))
    {
        return Err(SetupValidationError::InvalidIdentifier {
            kind: "provider_id",
            value: id.to_owned(),
            reason: "only [a-z0-9_:-] characters are allowed",
        });
    }
    Ok(())
}

fn validate_dotted_id(kind: &'static str, value: &str) -> Result<(), SetupValidationError> {
    if value.is_empty() || value.len() > MAX_SCOPED_ID_LEN {
        return Err(SetupValidationError::InvalidIdentifier {
            kind,
            value: value.to_owned(),
            reason: "must be 1..=128 bytes",
        });
    }
    let segments: Vec<&str> = value.split('.').collect();
    if segments.len() < 2 {
        return Err(SetupValidationError::InvalidIdentifier {
            kind,
            value: value.to_owned(),
            reason: "must contain at least two dot-separated lowercase segments",
        });
    }
    for segment in segments {
        let mut chars = segment.chars();
        let Some(first) = chars.next() else {
            return Err(SetupValidationError::InvalidIdentifier {
                kind,
                value: value.to_owned(),
                reason: "segments must not be empty",
            });
        };
        if !first.is_ascii_lowercase() {
            return Err(SetupValidationError::InvalidIdentifier {
                kind,
                value: value.to_owned(),
                reason: "each segment must start with a lowercase ASCII letter",
            });
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(SetupValidationError::InvalidIdentifier {
                kind,
                value: value.to_owned(),
                reason: "segments may only contain [a-z0-9_]",
            });
        }
    }
    Ok(())
}

/// Validates a `secret_ref` slot identifier such as `coolapk.cookie` or `github.pat`.
pub fn validate_secret_ref(secret_ref: &str) -> Result<(), SetupValidationError> {
    validate_dotted_id("secret_ref", secret_ref)
}

/// Validates a host capability identifier such as `play.anonymous_checkin`.
pub fn validate_capability_id(capability: &str) -> Result<(), SetupValidationError> {
    validate_dotted_id("capability", capability)
}

/// Validates a narrow host action identifier such as `coolapk.ensure_guest_device`.
pub fn validate_action_id(action_id: &str) -> Result<(), SetupValidationError> {
    validate_dotted_id("action_id", action_id)
}

fn is_action_item_location(location: &str) -> bool {
    let Some((prefix, idx_part)) = location.rsplit_once(".actions[") else {
        return false;
    };
    let Some(idx_str) = idx_part.strip_suffix(']') else {
        return false;
    };
    !prefix.is_empty() && !idx_str.is_empty() && idx_str.bytes().all(|b| b.is_ascii_digit())
}

/// Recursively checks JSON objects for forbidden UI layout keys.
pub fn reject_forbidden_ui_keys(value: &Value, location: &str) -> Result<(), SetupValidationError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let lowered = key.to_ascii_lowercase();
                let is_action_style = lowered == "style" && is_action_item_location(location);
                if !is_action_style && FORBIDDEN_UI_KEYS.contains(&lowered.as_str()) {
                    return Err(SetupValidationError::ForbiddenUiField {
                        location: location.to_owned(),
                        field: key.clone(),
                    });
                }
                let child_loc = format!("{location}.{key}");
                reject_forbidden_ui_keys(child, &child_loc)?;
            }
        }
        Value::Array(items) => {
            for (idx, child) in items.iter().enumerate() {
                let child_loc = format!("{location}[{idx}]");
                reject_forbidden_ui_keys(child, &child_loc)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Parses and strictly validates a [`SetupDescriptor`] from JSON.
fn normalize_empty_lua_arrays(value: &Value) -> Value {
    const LIST_KEYS: &[&str] = &[
        "modes",
        "capabilities",
        "secret_refs",
        "host_capabilities",
        "actions",
        "fields",
        "options",
        "choices",
    ];
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if LIST_KEYS.contains(&k.as_str()) {
                    if let Value::Object(inner) = v {
                        if inner.is_empty() {
                            out.insert(k.clone(), Value::Array(Vec::new()));
                            continue;
                        }
                    }
                }
                out.insert(k.clone(), normalize_empty_lua_arrays(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(normalize_empty_lua_arrays).collect()),
        other => other.clone(),
    }
}
pub fn parse_setup_descriptor_json(value: &Value) -> Result<SetupDescriptor, SetupValidationError> {
    reject_forbidden_ui_keys(value, "descriptor")?;
    let mut descriptor: SetupDescriptor = serde_json::from_value(normalize_empty_lua_arrays(value))
        .map_err(|err| SetupValidationError::Schema {
            location: "descriptor".to_owned(),
            message: err.to_string(),
        })?;
    validate_setup_descriptor(&descriptor)?;
    descriptor.platforms = normalize_platforms(&descriptor.platforms)?;
    Ok(descriptor)
}

/// Validates and canonicalizes platform tags.
///
/// Missing/empty means cross-platform. Tags are lowercased, de-duplicated and
/// returned in [`KNOWN_PLATFORMS`] order; unknown tags are rejected.
pub fn normalize_platforms(platforms: &[String]) -> Result<Vec<String>, SetupValidationError> {
    if platforms.is_empty() {
        return Ok(all_platforms());
    }
    let mut seen = BTreeSet::new();
    for (idx, platform) in platforms.iter().enumerate() {
        let tag = platform.trim().to_ascii_lowercase();
        if !KNOWN_PLATFORMS.contains(&tag.as_str()) {
            return Err(SetupValidationError::Schema {
                location: format!("descriptor.platforms[{idx}]"),
                message: format!(
                    "unknown platform '{platform}' (expected one of {})",
                    KNOWN_PLATFORMS.join(", ")
                ),
            });
        }
        seen.insert(tag);
    }
    Ok(KNOWN_PLATFORMS
        .iter()
        .filter(|p| seen.contains(**p))
        .map(|p| (*p).to_owned())
        .collect())
}

/// Validates a [`SetupDescriptor`] (modes non-empty, anonymous-first order, valid refs).
pub fn validate_setup_descriptor(descriptor: &SetupDescriptor) -> Result<(), SetupValidationError> {
    validate_provider_id(&descriptor.provider_id)?;
    if descriptor.display_name.trim().is_empty() {
        return Err(SetupValidationError::Schema {
            location: "descriptor.display_name".to_owned(),
            message: "display_name must not be empty".to_owned(),
        });
    }
    if descriptor.modes.is_empty() {
        return Err(SetupValidationError::Schema {
            location: "descriptor.modes".to_owned(),
            message: "at least one setup mode is required".to_owned(),
        });
    }
    let mut seen_modes = BTreeSet::new();
    let mut max_privacy = PrivacyLevel::None;
    for (idx, mode) in descriptor.modes.iter().enumerate() {
        if mode.id.trim().is_empty() {
            return Err(SetupValidationError::Schema {
                location: format!("descriptor.modes[{idx}].id"),
                message: "mode id must not be empty".to_owned(),
            });
        }
        if !seen_modes.insert(mode.id.as_str()) {
            return Err(SetupValidationError::Schema {
                location: format!("descriptor.modes[{idx}].id"),
                message: format!("duplicate mode id '{}'", mode.id),
            });
        }
        if mode.title.trim().is_empty() {
            return Err(SetupValidationError::Schema {
                location: format!("descriptor.modes[{idx}].title"),
                message: "mode title must not be empty".to_owned(),
            });
        }
        if mode.privacy_level < max_privacy {
            return Err(SetupValidationError::Schema {
                location: format!("descriptor.modes[{idx}].privacy_level"),
                message: "modes must be ordered anonymous-first (none -> anonymous -> account)"
                    .to_owned(),
            });
        }
        max_privacy = mode.privacy_level;
    }
    for secret_ref in &descriptor.secret_refs {
        validate_secret_ref(secret_ref)?;
    }
    for cap in &descriptor.host_capabilities {
        validate_capability_id(cap)?;
    }
    Ok(())
}

/// Parses and strictly validates a [`SetupStatus`] from JSON.
pub fn parse_setup_status_json(value: &Value) -> Result<SetupStatus, SetupValidationError> {
    reject_forbidden_ui_keys(value, "status")?;
    let status: SetupStatus =
        serde_json::from_value(normalize_empty_lua_arrays(value)).map_err(|err| {
            SetupValidationError::Schema {
                location: "status".to_owned(),
                message: err.to_string(),
            }
        })?;
    validate_setup_status(&status)?;
    Ok(status)
}

/// Validates a [`SetupStatus`].
pub fn validate_setup_status(status: &SetupStatus) -> Result<(), SetupValidationError> {
    validate_provider_id(&status.provider_id)?;
    for entry in &status.secret_refs {
        validate_secret_ref(&entry.secret_ref)?;
    }
    Ok(())
}

/// Parses and strictly validates a [`SetupStep`] from JSON.
pub fn parse_setup_step_json(value: &Value) -> Result<SetupStep, SetupValidationError> {
    reject_forbidden_ui_keys(value, "step")?;
    let step: SetupStep =
        serde_json::from_value(normalize_empty_lua_arrays(value)).map_err(|err| {
            SetupValidationError::Schema {
                location: "step".to_owned(),
                message: err.to_string(),
            }
        })?;
    validate_setup_step(&step)?;
    Ok(step)
}

/// Strictly validates a [`SetupStep`].
pub fn validate_setup_step(step: &SetupStep) -> Result<(), SetupValidationError> {
    let check_common = |step_id: &str, title: &str, actions: &[SetupAction]| {
        if step_id.trim().is_empty() {
            return Err(SetupValidationError::Schema {
                location: "step.step_id".to_owned(),
                message: "step_id must not be empty".to_owned(),
            });
        }
        if title.trim().is_empty() {
            return Err(SetupValidationError::Schema {
                location: "step.title".to_owned(),
                message: "title must not be empty".to_owned(),
            });
        }
        for (idx, action) in actions.iter().enumerate() {
            if action.id.trim().is_empty() || action.label.trim().is_empty() {
                return Err(SetupValidationError::Schema {
                    location: format!("step.actions[{idx}]"),
                    message: "action id and label must not be empty".to_owned(),
                });
            }
        }
        Ok(())
    };

    match step {
        SetupStep::AutoAction {
            step_id,
            title,
            action_id,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            validate_action_id(action_id)?;
        }
        SetupStep::Form {
            step_id,
            title,
            fields,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            if fields.is_empty() {
                return Err(SetupValidationError::Schema {
                    location: "step.fields".to_owned(),
                    message: "form step must declare at least one field".to_owned(),
                });
            }
            let mut seen_fields = BTreeSet::new();
            for (idx, field) in fields.iter().enumerate() {
                let loc = format!("step.fields[{idx}]");
                if field.id.trim().is_empty() || field.label.trim().is_empty() {
                    return Err(SetupValidationError::Schema {
                        location: loc,
                        message: "field id and label must not be empty".to_owned(),
                    });
                }
                if !seen_fields.insert(field.id.as_str()) {
                    return Err(SetupValidationError::Schema {
                        location: loc,
                        message: format!("duplicate field id '{}'", field.id),
                    });
                }
                match field.kind {
                    FormFieldKind::Secret => {
                        let Some(secret_ref) = field.secret_ref.as_deref() else {
                            return Err(SetupValidationError::Schema {
                                location: format!("{loc}.secret_ref"),
                                message: "secret form field must declare secret_ref".to_owned(),
                            });
                        };
                        validate_secret_ref(secret_ref)?;
                        if field.default_value.is_some() {
                            return Err(SetupValidationError::Schema {
                                location: format!("{loc}.default_value"),
                                message: "secret form field must not include default_value"
                                    .to_owned(),
                            });
                        }
                    }
                    FormFieldKind::Select => {
                        if field.options.is_empty() {
                            return Err(SetupValidationError::Schema {
                                location: format!("{loc}.options"),
                                message: "select form field must declare options".to_owned(),
                            });
                        }
                        if field.secret_ref.is_some() {
                            return Err(SetupValidationError::Schema {
                                location: format!("{loc}.secret_ref"),
                                message: "only secret fields may declare secret_ref".to_owned(),
                            });
                        }
                    }
                    FormFieldKind::Text | FormFieldKind::Toggle => {
                        if field.secret_ref.is_some() {
                            return Err(SetupValidationError::Schema {
                                location: format!("{loc}.secret_ref"),
                                message: "only secret fields may declare secret_ref".to_owned(),
                            });
                        }
                    }
                }
            }
        }
        SetupStep::OauthOrWeb {
            step_id,
            title,
            url,
            capability,
            secret_ref,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            if !url.starts_with("https://") {
                return Err(SetupValidationError::Schema {
                    location: "step.url".to_owned(),
                    message: "oauth_or_web url must use https://".to_owned(),
                });
            }
            validate_capability_id(capability)?;
            if let Some(secret_ref) = secret_ref.as_deref() {
                validate_secret_ref(secret_ref)?;
            }
        }
        SetupStep::DeviceCodeOrQr {
            step_id,
            title,
            user_code,
            verification_url,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            if user_code.trim().is_empty() {
                return Err(SetupValidationError::Schema {
                    location: "step.user_code".to_owned(),
                    message: "user_code must not be empty".to_owned(),
                });
            }
            if !verification_url.starts_with("https://") {
                return Err(SetupValidationError::Schema {
                    location: "step.verification_url".to_owned(),
                    message: "verification_url must use https://".to_owned(),
                });
            }
        }
        SetupStep::HostCapability {
            step_id,
            title,
            capability,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            validate_capability_id(capability)?;
        }
        SetupStep::Choice {
            step_id,
            title,
            choices,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            if choices.is_empty() {
                return Err(SetupValidationError::Schema {
                    location: "step.choices".to_owned(),
                    message: "choice step must declare at least one option".to_owned(),
                });
            }
            let mut seen_choices = BTreeSet::new();
            for (idx, choice) in choices.iter().enumerate() {
                if choice.id.trim().is_empty() || choice.label.trim().is_empty() {
                    return Err(SetupValidationError::Schema {
                        location: format!("step.choices[{idx}]"),
                        message: "choice id and label must not be empty".to_owned(),
                    });
                }
                if !seen_choices.insert(choice.id.as_str()) {
                    return Err(SetupValidationError::Schema {
                        location: format!("step.choices[{idx}].id"),
                        message: format!("duplicate choice id '{}'", choice.id),
                    });
                }
            }
        }
        SetupStep::Done {
            step_id,
            title,
            preferences,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            for key in preferences.keys() {
                let lowered = key.to_ascii_lowercase();
                if matches!(
                    lowered.as_str(),
                    "secret"
                        | "token"
                        | "password"
                        | "cookie"
                        | "aas_token"
                        | "pat"
                        | "private_token"
                ) {
                    return Err(SetupValidationError::Schema {
                        location: format!("step.preferences.{key}"),
                        message:
                            "secret values must not be emitted in done.preferences; use secret_ref"
                                .to_owned(),
                    });
                }
            }
        }
        SetupStep::Error {
            step_id,
            title,
            error,
            actions,
            ..
        } => {
            check_common(step_id, title, actions)?;
            if error.code.trim().is_empty() || error.message.trim().is_empty() {
                return Err(SetupValidationError::Schema {
                    location: "step.error".to_owned(),
                    message: "error code and message must not be empty".to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Masks a device identifier or account handle for safe display in status/steps.
pub fn mask_identity_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() {
        return "unset".to_owned();
    }
    if chars.len() <= 8 {
        return "****".to_owned();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}...{suffix}")
}

/// Extracts fields declared as `kind = "secret"` from a submitted `form` input,
/// persists non-empty raw values straight into `secret_store`, and returns a
/// sanitized JSON object safe to pass into Lua.
///
/// Raw secret values are strictly stripped and replaced with
/// `{ "secret_ref": "<ref>", "present": true|false }`.
pub fn extract_and_store_secrets(
    step: &SetupStep,
    raw_input: &Value,
    secret_store: &dyn SecretStore,
) -> Result<(Value, Vec<String>), SetupValidationError> {
    let input_obj = match raw_input {
        Value::Object(map) => map.clone(),
        Value::Null => Map::new(),
        _ => {
            return Err(SetupValidationError::Schema {
                location: "input".to_owned(),
                message: "submit input must be a JSON object".to_owned(),
            });
        }
    };

    let SetupStep::Form { fields, .. } = step else {
        return Ok((Value::Object(input_obj), Vec::new()));
    };

    let action = input_obj.get("action").and_then(Value::as_str);
    let is_back_or_cancel = matches!(action, Some("back" | "cancel" | "skip"));

    let mut sanitized = input_obj;
    let mut stored_refs = Vec::new();

    for field in fields {
        if field.kind != FormFieldKind::Secret {
            continue;
        }
        let secret_ref =
            field
                .secret_ref
                .as_deref()
                .ok_or_else(|| SetupValidationError::Schema {
                    location: format!("step.fields.{}.secret_ref", field.id),
                    message: "secret form field must declare secret_ref".to_owned(),
                })?;
        validate_secret_ref(secret_ref)?;

        let raw_val = sanitized.remove(&field.id);
        let present = match raw_val {
            Some(Value::String(secret)) if !secret.trim().is_empty() => {
                secret_store
                    .put(secret_ref, &secret)
                    .map_err(|err| SetupValidationError::SecretStore(err.to_string()))?;
                stored_refs.push(secret_ref.to_owned());
                true
            }
            Some(Value::String(_)) | Some(Value::Null) | None => {
                let already = secret_store
                    .has(secret_ref)
                    .map_err(|err| SetupValidationError::SecretStore(err.to_string()))?;
                if field.required && !already && !is_back_or_cancel {
                    return Err(SetupValidationError::Schema {
                        location: format!("input.{}", field.id),
                        message: format!("required secret field '{}' is empty", field.id),
                    });
                }
                already
            }
            Some(_) => {
                return Err(SetupValidationError::Schema {
                    location: format!("input.{}", field.id),
                    message: format!("secret field '{}' must be a string", field.id),
                });
            }
        };

        let mut marker = Map::new();
        marker.insert(
            "secret_ref".to_owned(),
            Value::String(secret_ref.to_owned()),
        );
        marker.insert("present".to_owned(), Value::Bool(present));
        sanitized.insert(field.id.clone(), Value::Object(marker));
    }

    Ok((Value::Object(sanitized), stored_refs))
}
