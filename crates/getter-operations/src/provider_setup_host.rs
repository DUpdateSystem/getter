//! Sandboxed Lua `setup.*` runtime host shared by built-in and third-party providers.
//!
//! Runs every setup script in an isolated pure sandbox (`ChunkMode::Text`, no
//! `io`/`os`/`debug`/`package`/`require`/`load`/`math.random`), enforces memory and
//! instruction/time limits, validates every returned table against the strict
//! `getter_core::provider_setup` schema, and routes secret form fields straight
//! into the host [`SecretStore`] without exposing raw values to Lua.

use crate::config_lua::{build_pure_config_env, remove_unsafe_globals};
use crate::coolapk::{
    coolapk_guest_device_identity, coolapk_peek_guest_device_identity,
    reset_coolapk_device_identity,
};
use getter_core::provider_setup::{
    extract_and_store_secrets, mask_identity_value, parse_setup_descriptor_json,
    parse_setup_status_json, parse_setup_step_json, validate_action_id, validate_capability_id,
    validate_provider_id, validate_secret_ref, InMemorySecretStore, SecretStore, SetupDescriptor,
    SetupStatus, SetupStep, SetupValidationError, BUILTIN_SETUP_MODULES,
};
use getter_core::remediation::{
    validate_scoped_key, validate_source_remediation, SourceErrorContext, SourceErrorInput,
    SourceRemediation,
};
use mlua::chunk::ChunkMode;
use mlua::{Function, HookTriggers, Lua, Table, Value, VmState};
use serde::Serialize;
use serde_json::{json, Value as JsonValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Memory ceiling for one setup Lua VM (4 MiB).
pub const MAX_SETUP_LUA_MEMORY_BYTES: usize = 4 * 1024 * 1024;
/// Instruction budget per single Lua callback invocation.
pub const MAX_SETUP_LUA_INSTRUCTIONS: u64 = 500_000;
/// Wall-clock budget per single Lua callback invocation.
pub const MAX_SETUP_LUA_WALL_TIME: Duration = Duration::from_secs(1);
/// Maximum concurrent active setup sessions per host instance.
pub const MAX_SETUP_SESSIONS: usize = 64;
/// Time-to-live for an in-memory setup session.
pub const SETUP_SESSION_TTL: Duration = Duration::from_secs(15 * 60);
/// Relative path under `data_dir` for optional third-party setup Lua scripts.
pub const THIRD_PARTY_SETUP_DIR: &str = "etc/getter/setup.d";

/// Errors returned by [`ProviderSetupHost`].
#[derive(Debug, thiserror::Error)]
pub enum ProviderSetupError {
    #[error("unknown setup provider '{0}'")]
    UnknownProvider(String),
    #[error("unknown or expired setup session '{0}'")]
    UnknownSession(String),
    #[error("invalid setup input: {0}")]
    InvalidInput(String),
    #[error("setup validation failed: {0}")]
    Validation(#[from] SetupValidationError),
    #[error("setup Lua error for '{provider_id}': {message}")]
    Lua {
        provider_id: String,
        message: String,
    },
    #[error("setup host error: {0}")]
    Host(String),
}

/// Host capability check boundary for privileged operations (root, WebView, Play bridge).
pub trait HostCapabilityProvider: Send + Sync {
    fn has_capability(&self, capability_id: &str) -> bool;
}

/// Default headless capability provider reporting no privileged Android ops available.
#[derive(Debug, Default)]
pub struct DefaultHostCapabilities;

impl HostCapabilityProvider for DefaultHostCapabilities {
    fn has_capability(&self, _capability_id: &str) -> bool {
        false
    }
}

/// Narrow host action execution boundary invoked via `ctx.run_action(action_id, params)`.
pub trait SetupActionHandler: Send + Sync {
    fn run_action(&self, data_dir: Option<&Path>, action_id: &str, params: &JsonValue)
        -> JsonValue;
}

/// Default action handler implementing CoolApk guest identity operations honestly.
#[derive(Debug, Default)]
pub struct DefaultSetupActionHandler;

impl SetupActionHandler for DefaultSetupActionHandler {
    fn run_action(
        &self,
        data_dir: Option<&Path>,
        action_id: &str,
        _params: &JsonValue,
    ) -> JsonValue {
        match action_id {
            "coolapk.ensure_guest_device" => match coolapk_guest_device_identity(data_dir) {
                Ok(device_id) => json!({
                    "ok": true,
                    "ready": true,
                    "masked_id": mask_identity_value(&device_id),
                    "persisted": data_dir.is_some(),
                }),
                Err(message) => json!({
                    "ok": false,
                    "code": "guest_device_error",
                    "message": message,
                }),
            },
            "coolapk.guest_device_status" => match coolapk_peek_guest_device_identity(data_dir) {
                Ok(Some(device_id)) => json!({
                    "ok": true,
                    "ready": true,
                    "masked_id": mask_identity_value(&device_id),
                    "persisted": data_dir.is_some(),
                }),
                Ok(None) => json!({
                    "ok": true,
                    "ready": false,
                    "persisted": data_dir.is_some(),
                }),
                Err(message) => json!({
                    "ok": false,
                    "code": "guest_device_error",
                    "message": message,
                }),
            },
            "coolapk.reset_guest_device" => match reset_coolapk_device_identity(data_dir) {
                Ok(reset) => json!({
                    "ok": true,
                    "reset": reset,
                }),
                Err(message) => json!({
                    "ok": false,
                    "code": "guest_device_reset_error",
                    "message": message,
                }),
            },
            "coolapk.probe" => {
                let device_ready = coolapk_peek_guest_device_identity(data_dir)
                    .ok()
                    .flatten()
                    .is_some();
                json!({
                    "ok": true,
                    "probe": "offline_skipped",
                    "device_ready": device_ready,
                })
            }
            _ => json!({
                "ok": false,
                "code": "action_unavailable",
                "message": format!("host action '{action_id}' is not registered"),
            }),
        }
    }
}

/// Active in-memory setup session (never persisted to SQLite or Lua config).
#[derive(Debug, Clone)]
pub struct SetupSession {
    pub session_id: String,
    pub provider_id: String,
    pub mode: String,
    pub current_step: SetupStep,
    pub state: JsonValue,
    pub created_at: Instant,
    pub updated_at: Instant,
}

/// Outcome returned by `start` and `submit`.
#[derive(Debug, Clone, Serialize)]
pub struct SetupTransitionResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub provider_id: String,
    pub mode: String,
    pub step: SetupStep,
    pub status: SetupStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stored_secret_refs: Vec<String>,
}

/// Outcome returned by `reset`.
#[derive(Debug, Clone, Serialize)]
pub struct SetupResetResult {
    pub provider_id: String,
    pub cleared_secret_refs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_result: Option<JsonValue>,
    pub status: SetupStatus,
}

#[derive(Debug, Clone)]
struct RegisteredScript {
    source_name: String,
    source: String,
    builtin: bool,
}

#[derive(Default)]
struct SessionTable {
    sessions: BTreeMap<String, SetupSession>,
}

impl SessionTable {
    fn prune_expired(&mut self, now: Instant) {
        self.sessions
            .retain(|_, s| now.duration_since(s.updated_at) <= SETUP_SESSION_TTL);
    }

    fn insert(&mut self, session: SetupSession) {
        let now = Instant::now();
        self.prune_expired(now);
        while self.sessions.len() >= MAX_SETUP_SESSIONS {
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.updated_at)
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest {
                self.sessions.remove(&key);
            } else {
                break;
            }
        }
        self.sessions.insert(session.session_id.clone(), session);
    }
}

/// Unified host executing built-in and third-party Lua `setup.*` scripts.
pub struct ProviderSetupHost {
    data_dir: Option<PathBuf>,
    secret_store: Arc<dyn SecretStore>,
    capabilities: Arc<dyn HostCapabilityProvider>,
    action_handler: Arc<dyn SetupActionHandler>,
    scripts: Mutex<BTreeMap<String, RegisteredScript>>,
    sessions: Mutex<SessionTable>,
    next_session_seq: AtomicU64,
}

impl ProviderSetupHost {
    /// The data directory this host was created for, if any.
    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    /// Creates a new host loaded with all built-in official Lua setup modules
    /// and any third-party scripts present in `{data_dir}/etc/getter/setup.d/*.lua`.
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        Self::with_services(
            data_dir,
            Arc::new(InMemorySecretStore::new()),
            Arc::new(DefaultHostCapabilities),
            Arc::new(DefaultSetupActionHandler),
        )
    }

    /// Creates a host with caller-supplied secret store, capability checker, and action handler.
    pub fn with_services(
        data_dir: Option<PathBuf>,
        secret_store: Arc<dyn SecretStore>,
        capabilities: Arc<dyn HostCapabilityProvider>,
        action_handler: Arc<dyn SetupActionHandler>,
    ) -> Self {
        let mut scripts = BTreeMap::new();
        for (provider_id, source) in BUILTIN_SETUP_MODULES {
            scripts.insert(
                (*provider_id).to_owned(),
                RegisteredScript {
                    source_name: format!("builtin:setup/{provider_id}.lua"),
                    source: (*source).to_owned(),
                    builtin: true,
                },
            );
        }

        if let Some(dir) = data_dir.as_deref() {
            let setup_dir = dir.join(THIRD_PARTY_SETUP_DIR);
            if let Ok(entries) = fs::read_dir(&setup_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("lua") {
                        continue;
                    }
                    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if validate_provider_id(stem).is_err() || scripts.contains_key(stem) {
                        continue;
                    }
                    if let Ok(source) = fs::read_to_string(&path) {
                        scripts.insert(
                            stem.to_owned(),
                            RegisteredScript {
                                source_name: path.to_string_lossy().into_owned(),
                                source,
                                builtin: false,
                            },
                        );
                    }
                }
            }
        }

        if let Some(dir) = data_dir.as_deref() {
            crate::provider_secrets::register_secret_store_for_data_dir(
                dir,
                Arc::clone(&secret_store),
            );
        }

        Self {
            data_dir,
            secret_store,
            capabilities,
            action_handler,
            scripts: Mutex::new(scripts),
            sessions: Mutex::new(SessionTable::default()),
            next_session_seq: AtomicU64::new(1),
        }
    }

    /// Returns the host's [`SecretStore`] reference.
    pub fn secret_store(&self) -> &Arc<dyn SecretStore> {
        &self.secret_store
    }

    /// Writes a secret directly into the host's [`SecretStore`], enforcing that
    /// `secret_ref` belongs to `provider_id`'s namespace (`<provider_id>.*`).
    pub fn put_secret(
        &self,
        provider_id: &str,
        secret_ref: &str,
        value: &str,
    ) -> Result<(), ProviderSetupError> {
        validate_provider_id(provider_id)?;
        validate_scoped_key("secret", provider_id, secret_ref)
            .map_err(|err| ProviderSetupError::InvalidInput(err.to_string()))?;
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(ProviderSetupError::InvalidInput(
                "secret value must not be empty".to_owned(),
            ));
        }
        if !trimmed
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..0x7f).contains(&byte))
        {
            return Err(ProviderSetupError::InvalidInput(
                "secret value contains invalid control characters".to_owned(),
            ));
        }
        self.secret_store
            .put(secret_ref, trimmed)
            .map_err(|err| ProviderSetupError::Host(err.to_string()))?;
        Ok(())
    }

    /// Checks whether a secret slot belonging to `provider_id` is populated.
    pub fn has_secret(
        &self,
        provider_id: &str,
        secret_ref: &str,
    ) -> Result<bool, ProviderSetupError> {
        validate_provider_id(provider_id)?;
        validate_scoped_key("secret", provider_id, secret_ref)
            .map_err(|err| ProviderSetupError::InvalidInput(err.to_string()))?;
        self.secret_store
            .has(secret_ref)
            .map_err(|err| ProviderSetupError::Host(err.to_string()))
    }

    /// Deletes a single secret slot belonging to `provider_id` (e.g. a host-scoped PAT).
    pub fn delete_secret(
        &self,
        provider_id: &str,
        secret_ref: &str,
    ) -> Result<bool, ProviderSetupError> {
        validate_provider_id(provider_id)?;
        validate_scoped_key("secret", provider_id, secret_ref)
            .map_err(|err| ProviderSetupError::InvalidInput(err.to_string()))?;
        self.secret_store
            .delete(secret_ref)
            .map_err(|err| ProviderSetupError::Host(err.to_string()))
    }

    /// Invokes a source's optional `on_error(err, ctx)` Lua hook and validates
    /// the returned remediation payload against security guardrails.
    ///
    /// Returns `None` when the source is unknown, does not define `on_error`,
    /// returns `nil`, or returns an invalid/unsafe remediation payload.
    pub fn evaluate_on_error(
        &self,
        source_id: &str,
        err: &SourceErrorInput,
        locale: Option<&str>,
    ) -> Option<SourceRemediation> {
        let script = self.lookup_script(source_id).ok()?;
        let mut configured_secrets = BTreeMap::new();
        if let Ok(descriptor) = self.describe(source_id) {
            for secret_ref in descriptor.secret_refs {
                let present = self.secret_store.has(&secret_ref).unwrap_or(false);
                configured_secrets.insert(secret_ref, present);
            }
        }
        let ctx = SourceErrorContext {
            source_id: source_id.to_owned(),
            configured_secrets,
            locale: canonical_ctx_locale(locale),
        };
        let err_json = serde_json::to_value(err).ok()?;
        let ctx_json = serde_json::to_value(&ctx).ok()?;
        let raw = match self.with_module(source_id, &script, |lua, module| {
            let func_val: Value = module
                .get("on_error")
                .map_err(|e| format!("failed to read on_error: {e}"))?;
            let Value::Function(func) = func_val else {
                return Ok(JsonValue::Null);
            };
            let err_lua = json_to_lua(lua, &err_json)?;
            let ctx_lua = json_to_lua(lua, &ctx_json)?;
            let result: Value = func
                .call((err_lua, ctx_lua))
                .map_err(|e| format!("on_error(err, ctx) failed: {e}"))?;
            if matches!(result, Value::Nil) {
                return Ok(JsonValue::Null);
            }
            lua_to_json(lua, result)
        }) {
            Ok(JsonValue::Null) => return None,
            Ok(value) => value,
            Err(error) => {
                crate::runtime_logs::record_runtime_log(
                    "warn",
                    "getter::remediation",
                    &format!("source '{source_id}' on_error hook failed: {error}"),
                    None,
                );
                return None;
            }
        };
        match validate_source_remediation(source_id, raw) {
            Ok(remediation) => Some(remediation),
            Err(error) => {
                crate::runtime_logs::record_runtime_log(
                    "warn",
                    "getter::remediation",
                    &format!("rejected invalid remediation from source '{source_id}': {error}"),
                    None,
                );
                None
            }
        }
    }

    /// Registers a third-party Lua setup script through the exact same runner as built-ins.
    pub fn register_script(
        &self,
        provider_id: &str,
        source_name: impl Into<String>,
        source: impl Into<String>,
    ) -> Result<(), ProviderSetupError> {
        validate_provider_id(provider_id)?;
        let mut scripts = self
            .scripts
            .lock()
            .map_err(|_| ProviderSetupError::Host("script registry lock poisoned".to_owned()))?;
        if scripts
            .get(provider_id)
            .is_some_and(|existing| existing.builtin)
        {
            return Err(ProviderSetupError::InvalidInput(format!(
                "cannot override built-in setup provider '{provider_id}'"
            )));
        }
        scripts.insert(
            provider_id.to_owned(),
            RegisteredScript {
                source_name: source_name.into(),
                source: source.into(),
                builtin: false,
            },
        );
        Ok(())
    }

    /// Lists and describes all registered setup providers (built-in and third-party).
    pub fn list(&self) -> Result<Vec<SetupDescriptor>, ProviderSetupError> {
        let ids: Vec<String> = self
            .scripts
            .lock()
            .map_err(|_| ProviderSetupError::Host("script registry lock poisoned".to_owned()))?
            .keys()
            .cloned()
            .collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.describe(&id)?);
        }
        Ok(out)
    }

    /// Runs `setup.describe()` and validates the returned descriptor.
    pub fn describe(&self, provider_id: &str) -> Result<SetupDescriptor, ProviderSetupError> {
        let script = self.lookup_script(provider_id)?;
        let raw = self.with_module(provider_id, &script, |lua, module| {
            let func: Function = module
                .get("describe")
                .map_err(|e| format!("missing describe(): {e}"))?;
            let value: Value = func
                .call(())
                .map_err(|e| format!("describe() failed: {e}"))?;
            lua_to_json(lua, value)
        })?;
        let descriptor = parse_setup_descriptor_json(&raw)?;
        if descriptor.provider_id != provider_id {
            return Err(ProviderSetupError::Validation(
                SetupValidationError::Schema {
                    location: "descriptor.provider_id".to_owned(),
                    message: format!(
                        "descriptor provider_id '{}' does not match registered id '{provider_id}'",
                        descriptor.provider_id
                    ),
                },
            ));
        }
        Ok(descriptor)
    }

    /// Runs `setup.status(ctx)` and validates the returned status.
    pub fn status(&self, provider_id: &str) -> Result<SetupStatus, ProviderSetupError> {
        let script = self.lookup_script(provider_id)?;
        let raw = self.with_module(provider_id, &script, |lua, module| {
            let ctx = self.build_ctx_table(lua, provider_id)?;
            let func: Function = module
                .get("status")
                .map_err(|e| format!("missing status(ctx): {e}"))?;
            let value: Value = func
                .call(ctx)
                .map_err(|e| format!("status(ctx) failed: {e}"))?;
            lua_to_json(lua, value)
        })?;
        let status = parse_setup_status_json(&raw)?;
        if status.provider_id != provider_id {
            return Err(ProviderSetupError::Validation(
                SetupValidationError::Schema {
                    location: "status.provider_id".to_owned(),
                    message: format!(
                        "status provider_id '{}' does not match registered id '{provider_id}'",
                        status.provider_id
                    ),
                },
            ));
        }
        Ok(status)
    }

    /// Starts a setup flow for `provider_id` using `mode` (defaults to the first mode).
    pub fn start(
        &self,
        provider_id: &str,
        mode: Option<&str>,
    ) -> Result<SetupTransitionResult, ProviderSetupError> {
        let descriptor = self.describe(provider_id)?;
        let chosen_mode = mode
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| descriptor.modes[0].id.as_str())
            .to_owned();
        let script = self.lookup_script(provider_id)?;
        let raw = self.with_module(provider_id, &script, |lua, module| {
            let ctx = self.build_ctx_table(lua, provider_id)?;
            let func: Function = module
                .get("start")
                .map_err(|e| format!("missing start(mode, ctx): {e}"))?;
            let value: Value = func
                .call((chosen_mode.as_str(), ctx))
                .map_err(|e| format!("start() failed: {e}"))?;
            lua_to_json(lua, value)
        })?;
        let (step, session_state) = unwrap_step_envelope(raw)?;
        let status = self.status(provider_id)?;

        let session_id = if step.is_terminal() {
            None
        } else {
            let id = self.allocate_session_id();
            let now = Instant::now();
            let session = SetupSession {
                session_id: id.clone(),
                provider_id: provider_id.to_owned(),
                mode: chosen_mode.clone(),
                current_step: step.clone(),
                state: session_state,
                created_at: now,
                updated_at: now,
            };
            self.sessions
                .lock()
                .map_err(|_| ProviderSetupError::Host("session table lock poisoned".to_owned()))?
                .insert(session);
            Some(id)
        };

        Ok(SetupTransitionResult {
            session_id,
            provider_id: provider_id.to_owned(),
            mode: chosen_mode,
            step,
            status,
            stored_secret_refs: Vec::new(),
        })
    }

    /// Submits user/host input for an active session.
    ///
    /// Any `form` field marked `kind = "secret"` is extracted and persisted
    /// straight into [`SecretStore`] before Lua executes. Lua only sees
    /// `{ secret_ref, present }`.
    pub fn submit(
        &self,
        session_id: &str,
        raw_input: &JsonValue,
    ) -> Result<SetupTransitionResult, ProviderSetupError> {
        let session = {
            let mut table = self
                .sessions
                .lock()
                .map_err(|_| ProviderSetupError::Host("session table lock poisoned".to_owned()))?;
            table.prune_expired(Instant::now());
            table
                .sessions
                .get(session_id)
                .cloned()
                .ok_or_else(|| ProviderSetupError::UnknownSession(session_id.to_owned()))?
        };

        let (sanitized_input, stored_secret_refs) = extract_and_store_secrets(
            &session.current_step,
            raw_input,
            self.secret_store.as_ref(),
        )?;

        let script = self.lookup_script(&session.provider_id)?;
        let session_json = json!({
            "session_id": session.session_id,
            "provider_id": session.provider_id,
            "mode": session.mode,
            "state": session.state,
            "current_step_kind": session.current_step.kind_name(),
        });

        let raw = self.with_module(&session.provider_id, &script, |lua, module| {
            let ctx = self.build_ctx_table(lua, &session.provider_id)?;
            let lua_session = json_to_lua(lua, &session_json)?;
            let lua_input = json_to_lua(lua, &sanitized_input)?;
            let func: Function = module
                .get("submit")
                .map_err(|e| format!("missing submit(session, input, ctx): {e}"))?;
            let value: Value = func
                .call((lua_session, lua_input, ctx))
                .map_err(|e| format!("submit() failed: {e}"))?;
            lua_to_json(lua, value)
        })?;

        let (next_step, next_state) = unwrap_step_envelope(raw)?;
        let next_session_id = {
            let mut table = self
                .sessions
                .lock()
                .map_err(|_| ProviderSetupError::Host("session table lock poisoned".to_owned()))?;
            if next_step.is_terminal() {
                table.sessions.remove(session_id);
                None
            } else {
                let updated = SetupSession {
                    current_step: next_step.clone(),
                    state: next_state,
                    updated_at: Instant::now(),
                    ..session.clone()
                };
                table.sessions.insert(session_id.to_owned(), updated);
                Some(session_id.to_owned())
            }
        };

        let status = self.status(&session.provider_id)?;
        Ok(SetupTransitionResult {
            session_id: next_session_id,
            provider_id: session.provider_id,
            mode: session.mode,
            step: next_step,
            status,
            stored_secret_refs,
        })
    }

    /// Cancels an active in-memory session.
    pub fn cancel(&self, session_id: &str) -> Result<bool, ProviderSetupError> {
        let mut table = self
            .sessions
            .lock()
            .map_err(|_| ProviderSetupError::Host("session table lock poisoned".to_owned()))?;
        Ok(table.sessions.remove(session_id).is_some())
    }

    /// Clears declared `secret_ref`s, cancels provider sessions, and runs the
    /// optional Lua `reset(ctx)` hook (for example rotating CoolApk guest ID).
    pub fn reset(&self, provider_id: &str) -> Result<SetupResetResult, ProviderSetupError> {
        let descriptor = self.describe(provider_id)?;
        let mut cleared_secret_refs = Vec::new();
        for secret_ref in &descriptor.secret_refs {
            let deleted = self.secret_store.delete(secret_ref).map_err(|e| {
                ProviderSetupError::Validation(SetupValidationError::SecretStore(e.to_string()))
            })?;
            if deleted {
                cleared_secret_refs.push(secret_ref.clone());
            }
        }

        if let Ok(mut table) = self.sessions.lock() {
            table.sessions.retain(|_, s| s.provider_id != provider_id);
        }

        let script = self.lookup_script(provider_id)?;
        let action_result = self.with_module(provider_id, &script, |lua, module| {
            let reset_val: Value = module
                .get("reset")
                .map_err(|e| format!("failed to inspect reset hook: {e}"))?;
            match reset_val {
                Value::Function(func) => {
                    let ctx = self.build_ctx_table(lua, provider_id)?;
                    let value: Value = func
                        .call(ctx)
                        .map_err(|e| format!("reset(ctx) failed: {e}"))?;
                    Ok(Some(lua_to_json(lua, value)?))
                }
                Value::Nil => Ok(None),
                _ => Err("reset field must be a function".to_owned()),
            }
        })?;

        let status = self.status(provider_id)?;
        Ok(SetupResetResult {
            provider_id: provider_id.to_owned(),
            cleared_secret_refs,
            action_result,
            status,
        })
    }

    fn lookup_script(&self, provider_id: &str) -> Result<RegisteredScript, ProviderSetupError> {
        validate_provider_id(provider_id)?;
        let scripts = self
            .scripts
            .lock()
            .map_err(|_| ProviderSetupError::Host("script registry lock poisoned".to_owned()))?;
        scripts
            .get(provider_id)
            .cloned()
            .ok_or_else(|| ProviderSetupError::UnknownProvider(provider_id.to_owned()))
    }

    fn allocate_session_id(&self) -> String {
        let seq = self.next_session_seq.fetch_add(1, Ordering::Relaxed);
        let mut rand = [0u8; 6];
        getrandom::fill(&mut rand).ok();
        let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        format!("setup-{seq}-{hex}")
    }

    fn build_ctx_table(&self, lua: &Lua, provider_id: &str) -> Result<Table, String> {
        let ctx = lua.create_table().map_err(|e| e.to_string())?;
        ctx.set("provider_id", provider_id)
            .map_err(|e| e.to_string())?;

        let secret_store = Arc::clone(&self.secret_store);
        let has_secret = lua
            .create_function(move |_, secret_ref: String| {
                validate_secret_ref(&secret_ref)
                    .map_err(|e| mlua::Error::external(e.to_string()))?;
                secret_store
                    .has(&secret_ref)
                    .map_err(|e| mlua::Error::external(e.to_string()))
            })
            .map_err(|e| e.to_string())?;
        ctx.set("has_secret", has_secret)
            .map_err(|e| e.to_string())?;

        let capabilities = Arc::clone(&self.capabilities);
        let has_capability = lua
            .create_function(move |_, cap: String| {
                validate_capability_id(&cap).map_err(|e| mlua::Error::external(e.to_string()))?;
                Ok(capabilities.has_capability(&cap))
            })
            .map_err(|e| e.to_string())?;
        ctx.set("has_capability", has_capability)
            .map_err(|e| e.to_string())?;

        let handler = Arc::clone(&self.action_handler);
        let data_dir = self.data_dir.clone();
        let run_action = lua
            .create_function(move |lua, (action_id, params): (String, Option<Value>)| {
                validate_action_id(&action_id).map_err(|e| mlua::Error::external(e.to_string()))?;
                let params_json = match params {
                    Some(val) if !matches!(val, Value::Nil) => {
                        lua_to_json(lua, val).map_err(mlua::Error::external)?
                    }
                    _ => JsonValue::Object(serde_json::Map::new()),
                };
                let result = handler.run_action(data_dir.as_deref(), &action_id, &params_json);
                json_to_lua(lua, &result).map_err(mlua::Error::external)
            })
            .map_err(|e| e.to_string())?;
        ctx.set("run_action", run_action)
            .map_err(|e| e.to_string())?;

        Ok(ctx)
    }

    fn with_module<T, F>(
        &self,
        provider_id: &str,
        script: &RegisteredScript,
        f: F,
    ) -> Result<T, ProviderSetupError>
    where
        F: FnOnce(&Lua, &Table) -> Result<T, String>,
    {
        let lua = Lua::new();
        // Best-effort memory ceiling (LuaJIT 64-bit may report MemoryControlNotAvailable).
        let _ = lua.set_memory_limit(MAX_SETUP_LUA_MEMORY_BYTES);

        // Turn off LuaJIT tracing before removing the jit global so instruction
        // hooks always fire even on tight loops such as `while true do end`.
        let _ = lua.load("if jit and jit.off then jit.off() end").exec();
        let _ = lua.globals().set("jit", Value::Nil);

        let env = build_pure_config_env(&lua).map_err(|e| ProviderSetupError::Lua {
            provider_id: provider_id.to_owned(),
            message: e.to_string(),
        })?;
        remove_unsafe_globals(&lua).map_err(|e| ProviderSetupError::Lua {
            provider_id: provider_id.to_owned(),
            message: e.to_string(),
        })?;

        let started = Instant::now();
        let count = Arc::new(AtomicU64::new(0));
        let count_hook = Arc::clone(&count);
        lua.set_global_hook(
            HookTriggers::new().every_nth_instruction(10_000),
            move |_lua, _debug| {
                let total = count_hook.fetch_add(10_000, Ordering::Relaxed) + 10_000;
                if total > MAX_SETUP_LUA_INSTRUCTIONS {
                    return Err(mlua::Error::external(
                        "setup Lua instruction limit exceeded",
                    ));
                }
                if started.elapsed() > MAX_SETUP_LUA_WALL_TIME {
                    return Err(mlua::Error::external("setup Lua time limit exceeded"));
                }
                Ok(VmState::Continue)
            },
        )
        .map_err(|e| ProviderSetupError::Lua {
            provider_id: provider_id.to_owned(),
            message: e.to_string(),
        })?;

        let module_value: Value = lua
            .load(&script.source)
            .set_name(&script.source_name)
            .set_mode(ChunkMode::Text)
            .set_environment(env)
            .eval()
            .map_err(|e| ProviderSetupError::Lua {
                provider_id: provider_id.to_owned(),
                message: e.to_string(),
            })?;

        let Value::Table(module) = module_value else {
            return Err(ProviderSetupError::Lua {
                provider_id: provider_id.to_owned(),
                message: "setup script must return a table".to_owned(),
            });
        };

        f(&lua, &module).map_err(|message| ProviderSetupError::Lua {
            provider_id: provider_id.to_owned(),
            message,
        })
    }
}

fn unwrap_step_envelope(raw: JsonValue) -> Result<(SetupStep, JsonValue), SetupValidationError> {
    if let Some(obj) = raw.as_object() {
        if let Some(step_val) = obj.get("step") {
            let allowed = ["step", "session_state"];
            if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
                return Err(SetupValidationError::Schema {
                    location: "step_envelope".to_owned(),
                    message: "step envelope may only contain 'step' and optional 'session_state'"
                        .to_owned(),
                });
            }
            let step = parse_setup_step_json(step_val)?;
            let state = obj
                .get("session_state")
                .cloned()
                .unwrap_or_else(|| JsonValue::Object(serde_json::Map::new()));
            return Ok((step, state));
        }
    }
    let step = parse_setup_step_json(&raw)?;
    Ok((step, JsonValue::Object(serde_json::Map::new())))
}

const MAX_LUA_JSON_DEPTH: usize = 16;

fn lua_to_json(_lua: &Lua, value: Value) -> Result<JsonValue, String> {
    lua_value_to_json(value, 0)
}

fn lua_value_to_json(value: Value, depth: usize) -> Result<JsonValue, String> {
    if depth > MAX_LUA_JSON_DEPTH {
        return Err("Lua table nesting depth exceeded".to_owned());
    }
    match value {
        Value::Nil => Ok(JsonValue::Null),
        Value::Boolean(b) => Ok(JsonValue::Bool(b)),
        Value::Integer(i) => Ok(JsonValue::Number(i.into())),
        Value::Number(n) => serde_json::Number::from_f64(n)
            .map(JsonValue::Number)
            .ok_or_else(|| "non-finite number returned from Lua".to_owned()),
        Value::String(s) => s
            .to_str()
            .map(|text| JsonValue::String(text.to_owned()))
            .map_err(|_| "non-UTF-8 string returned from Lua".to_owned()),
        Value::Table(table) => {
            let mut int_entries: Vec<(usize, JsonValue)> = Vec::new();
            let mut obj = serde_json::Map::new();
            let mut has_string_key = false;
            let mut has_int_key = false;

            for pair in table.pairs::<Value, Value>() {
                let (key, val) = pair.map_err(|e| format!("table iteration failed: {e}"))?;
                let json_val = lua_value_to_json(val, depth + 1)?;
                match key {
                    Value::Integer(i) if i >= 1 => {
                        has_int_key = true;
                        let idx = usize::try_from(i)
                            .map_err(|_| "array index out of range".to_owned())?;
                        int_entries.push((idx, json_val));
                    }
                    Value::String(s) => {
                        has_string_key = true;
                        let key_str = s
                            .to_str()
                            .map_err(|_| "non-UTF-8 table key returned from Lua".to_owned())?;
                        obj.insert(key_str.to_owned(), json_val);
                    }
                    other => {
                        return Err(format!("unsupported table key type: {}", other.type_name()));
                    }
                }
            }

            if has_int_key && has_string_key {
                return Err("mixed array/object table is not supported".to_owned());
            }
            if has_int_key {
                int_entries.sort_by_key(|(idx, _)| *idx);
                let mut arr = Vec::with_capacity(int_entries.len());
                for (expected, (actual, val)) in (1..).zip(int_entries) {
                    if actual != expected {
                        return Err("sparse array table is not supported".to_owned());
                    }
                    arr.push(val);
                }
                return Ok(JsonValue::Array(arr));
            }
            Ok(JsonValue::Object(obj))
        }
        other => Err(format!("unsupported Lua value type: {}", other.type_name())),
    }
}

fn json_to_lua(lua: &Lua, value: &JsonValue) -> Result<Value, String> {
    match value {
        JsonValue::Null => Ok(Value::Nil),
        JsonValue::Bool(b) => Ok(Value::Boolean(*b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                // `mlua::Integer` is `i32` on 32-bit targets (LuaJIT), so fall back
                // to a float when the JSON integer does not fit.
                match mlua::Integer::try_from(i) {
                    Ok(lua_int) => Ok(Value::Integer(lua_int)),
                    Err(_) => Ok(Value::Number(i as f64)),
                }
            } else if let Some(f) = n.as_f64() {
                Ok(Value::Number(f))
            } else {
                Err("unsupported JSON number".to_owned())
            }
        }
        JsonValue::String(s) => lua
            .create_string(s)
            .map(Value::String)
            .map_err(|e| format!("failed to create Lua string: {e}")),
        JsonValue::Array(items) => {
            let table = lua
                .create_table()
                .map_err(|e| format!("failed to create Lua table: {e}"))?;
            for (idx, item) in items.iter().enumerate() {
                let val = json_to_lua(lua, item)?;
                table
                    .set(idx + 1, val)
                    .map_err(|e| format!("failed to set Lua array item: {e}"))?;
            }
            Ok(Value::Table(table))
        }
        JsonValue::Object(map) => {
            let table = lua
                .create_table()
                .map_err(|e| format!("failed to create Lua table: {e}"))?;
            for (key, item) in map {
                if item.is_null() {
                    continue;
                }
                let val = json_to_lua(lua, item)?;
                table
                    .set(key.as_str(), val)
                    .map_err(|e| format!("failed to set Lua table field: {e}"))?;
            }
            Ok(Value::Table(table))
        }
    }
}

/// Evaluates a source's `on_error(err, ctx)` Lua hook using the `SecretStore`
/// registered for `data_dir` (if any) and returns the validated remediation.
pub fn evaluate_source_on_error_for_data_dir(
    data_dir: Option<&Path>,
    source_id: &str,
    err: &SourceErrorInput,
    locale: Option<&str>,
) -> Option<SourceRemediation> {
    let secret_store = crate::provider_secrets::secret_store_for_data_dir(data_dir)
        .unwrap_or_else(|| Arc::new(InMemorySecretStore::new()));
    let host = ProviderSetupHost::with_services(
        data_dir.map(Path::to_path_buf),
        secret_store,
        Arc::new(DefaultHostCapabilities),
        Arc::new(DefaultSetupActionHandler),
    );
    host.evaluate_on_error(source_id, err, locale)
}

/// Resolves a remediation by trying the package/app Lua `on_error(err, ctx)`
/// hook first (if defined as global `on_error` or `getter.on_error`), and
/// falling back to the source/repo `on_error(err, ctx)` hook when undefined
/// or returning `nil`.
///
/// Inside package `on_error(err, ctx)`, `ctx.source` is exposed with `ctx.source.on_error(err?)` (and `ctx.source:on_error(err?)`)
/// so the package maintainer can chain and extend the source remediation.
pub fn resolve_remediation_with_package_lua(
    lua: &Lua,
    data_dir: Option<&Path>,
    source_id: &str,
    err: &SourceErrorInput,
    locale: Option<&str>,
) -> Option<SourceRemediation> {
    let secret_store = crate::provider_secrets::secret_store_for_data_dir(data_dir)
        .unwrap_or_else(|| Arc::new(InMemorySecretStore::new()));
    let host = ProviderSetupHost::with_services(
        data_dir.map(Path::to_path_buf),
        secret_store,
        Arc::new(DefaultHostCapabilities),
        Arc::new(DefaultSetupActionHandler),
    );

    // Look for optional package-level on_error(err, ctx): global on_error or getter.on_error.
    let pkg_func: Option<Function> = lua
        .globals()
        .get::<Value>("on_error")
        .ok()
        .and_then(|v| match v {
            Value::Function(f) => Some(f),
            _ => None,
        })
        .or_else(|| {
            lua.globals()
                .get::<Table>("getter")
                .ok()
                .and_then(|t| t.get::<Value>("on_error").ok())
                .and_then(|v| match v {
                    Value::Function(f) => Some(f),
                    _ => None,
                })
        });

    let Some(app_on_error) = pkg_func else {
        return host.evaluate_on_error(source_id, err, locale);
    };

    let mut configured_secrets = BTreeMap::new();
    if let Ok(descriptor) = host.describe(source_id) {
        for secret_ref in descriptor.secret_refs {
            let present = host.secret_store.has(&secret_ref).unwrap_or(false);
            configured_secrets.insert(secret_ref, present);
        }
    }
    let ctx_data = SourceErrorContext {
        source_id: source_id.to_owned(),
        configured_secrets,
        locale: canonical_ctx_locale(locale),
    };
    let err_json = serde_json::to_value(err).ok()?;
    let ctx_json = serde_json::to_value(&ctx_data).ok()?;

    let err_lua = json_to_lua(lua, &err_json).ok()?;
    let ctx_lua_val = json_to_lua(lua, &ctx_json).ok()?;
    let Value::Table(ctx_table) = ctx_lua_val else {
        return host.evaluate_on_error(source_id, err, locale);
    };

    // Expose instantiated `ctx.source` object ({ id, provider_id, on_error }) so
    // package scripts can chain via `ctx.source.on_error(err)` or `ctx.source:on_error(err)`.
    // When the source does not define `on_error`, calling `ctx.source.on_error(err)`
    // cleanly returns `nil`.
    let chain_data_dir = data_dir.map(Path::to_path_buf);
    let chain_source_id = source_id.to_owned();
    let chain_default_err = err.clone();
    let chain_locale = locale.map(str::to_owned);
    if let Ok(source_table) = lua.create_table() {
        let _ = source_table.set("id", source_id);
        let _ = source_table.set("provider_id", source_id);
        if let Ok(chain_fn) = lua.create_function(
            move |lua, (first, second): (Option<Value>, Option<Value>)| {
                // Support both dot syntax `ctx.source.on_error(err)` and colon syntax
                // `ctx.source:on_error(err)` by detecting when `first` is `ctx.source`.
                let is_self_receiver = match &first {
                    Some(Value::Table(tbl)) => {
                        let matches_id = tbl.get::<Option<String>>("id").ok().flatten().as_deref()
                            == Some(chain_source_id.as_str());
                        let has_fn = matches!(tbl.get::<Value>("on_error"), Ok(Value::Function(_)));
                        matches_id && has_fn
                    }
                    _ => false,
                };
                let maybe_err = if is_self_receiver { second } else { first };
                let effective_err = match maybe_err {
                    Some(Value::Nil) | None => chain_default_err.clone(),
                    Some(val) => match lua_to_json(lua, val)
                        .ok()
                        .and_then(|j| serde_json::from_value::<SourceErrorInput>(j).ok())
                    {
                        Some(parsed) => parsed,
                        None => chain_default_err.clone(),
                    },
                };
                let Some(base_rem) = evaluate_source_on_error_for_data_dir(
                    chain_data_dir.as_deref(),
                    &chain_source_id,
                    &effective_err,
                    chain_locale.as_deref(),
                ) else {
                    return Ok(Value::Nil);
                };
                let base_json = serde_json::to_value(&base_rem).map_err(mlua::Error::external)?;
                json_to_lua(lua, &base_json).map_err(mlua::Error::external)
            },
        ) {
            let _ = source_table.set("on_error", chain_fn);
        }
        let _ = ctx_table.set("source", source_table);
    }

    match app_on_error.call::<Value>((err_lua, ctx_table)) {
        Ok(Value::Nil) => host.evaluate_on_error(source_id, err, locale),
        Ok(val) => match lua_to_json(lua, val) {
            Ok(raw) => match validate_source_remediation(source_id, raw) {
                Ok(remediation) => Some(remediation),
                Err(error) => {
                    crate::runtime_logs::record_runtime_log(
                        "warn",
                        "getter::remediation",
                        &format!(
                            "rejected invalid package on_error remediation for source '{source_id}': {error}"
                        ),
                        None,
                    );
                    None
                }
            },
            Err(error) => {
                crate::runtime_logs::record_runtime_log(
                    "warn",
                    "getter::remediation",
                    &format!(
                        "failed to serialize package on_error remediation for source '{source_id}': {error}"
                    ),
                    None,
                );
                None
            }
        },
        Err(error) => {
            crate::runtime_logs::record_runtime_log(
                "warn",
                "getter::remediation",
                &format!("package on_error hook failed for source '{source_id}': {error}"),
                None,
            );
            host.evaluate_on_error(source_id, err, locale)
        }
    }
}

/// Canonicalizes the locale passed to `on_error(err, ctx)` as `ctx.locale`
/// into BCP 47 form (e.g. `zh_CN` -> `zh-Hans-CN`, `in` -> `id`). Malformed
/// values are passed through trimmed so scripts can still inspect them.
fn canonical_ctx_locale(locale: Option<&str>) -> Option<String> {
    locale
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            getter_core::locale::canonicalize_language_tag(value)
                .unwrap_or_else(|| value.to_owned())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn convert(value: JsonValue) -> Value {
        let lua = Lua::new();
        json_to_lua(&lua, &value).expect("json_to_lua should succeed")
    }

    fn assert_integer_or_float(value: Value, expected: i64) {
        match mlua::Integer::try_from(expected) {
            Ok(lua_int) => assert_eq!(value, Value::Integer(lua_int)),
            // On 32-bit targets `mlua::Integer` cannot hold values outside `i32`.
            Err(_) => match value {
                Value::Number(n) => assert_eq!(n, expected as f64),
                other => panic!("expected float fallback, got {other:?}"),
            },
        }
    }

    #[test]
    fn json_to_lua_converts_normal_integers() {
        for i in [
            0_i64,
            1,
            -1,
            42,
            -42,
            1_000_000,
            i32::MAX as i64,
            i32::MIN as i64,
        ] {
            assert_integer_or_float(convert(json!(i)), i);
        }
    }

    #[test]
    fn json_to_lua_handles_i64_extremes() {
        assert_integer_or_float(convert(json!(i64::MAX)), i64::MAX);
        assert_integer_or_float(convert(json!(i64::MIN)), i64::MIN);
        assert_integer_or_float(convert(json!(i32::MAX as i64 + 1)), i32::MAX as i64 + 1);
        assert_integer_or_float(convert(json!(i32::MIN as i64 - 1)), i32::MIN as i64 - 1);
    }

    #[test]
    fn json_to_lua_handles_unsigned_integers() {
        // Unsigned values that fit in `i64` take the integer path.
        assert_integer_or_float(convert(json!(u32::MAX)), u32::MAX as i64);
        assert_integer_or_float(convert(json!(i64::MAX as u64)), i64::MAX);
        // Values above `i64::MAX` have no integer representation and become floats.
        for u in [i64::MAX as u64 + 1, u64::MAX] {
            match convert(json!(u)) {
                Value::Number(n) => assert_eq!(n, u as f64),
                other => panic!("expected float for {u}, got {other:?}"),
            }
        }
    }

    #[test]
    fn json_to_lua_round_trips_nested_integers() {
        let lua = Lua::new();
        let input = json!({"list": [1, i64::MAX, u64::MAX], "n": i64::MIN});
        let lua_value = json_to_lua(&lua, &input).expect("json_to_lua should succeed");
        let back = lua_to_json(&lua, lua_value).expect("lua_to_json should succeed");
        assert_eq!(back["list"][0].as_i64(), Some(1));
        assert_eq!(back["list"][1].as_f64(), Some(i64::MAX as f64));
        assert_eq!(back["list"][2].as_f64(), Some(u64::MAX as f64));
        assert_eq!(back["n"].as_f64(), Some(i64::MIN as f64));
    }
}
