//! Bounded in-memory runtime log ring buffer and the `runtime.logs` /
//! `runtime.logs.clear` JSON-RPC methods.
//!
//! getter has no `tracing`/`log` subscriber; runtime diagnostics are written as
//! plain lines under `PORTAGE_LOGDIR` (`hooks::append_runtime_log_line` and
//! `hooks::append_hook_logs_to_logdir`). Those writers mirror every line into this
//! process-wide ring buffer, so download retries/resumes, mirror fallback and
//! mirror permission denials, sync results, and hook output become visible to
//! clients such as UpgradeAll's Logs page. GitHub rate limits and provider setup
//! failures are recorded explicitly through [`record_runtime_log`].
//!
//! Every entry passes through [`redact_secrets`] before it is stored, so the
//! buffer never holds credentials even if a log line or field did.

use regex::Regex;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default number of entries kept in the ring buffer.
pub const DEFAULT_RUNTIME_LOG_CAPACITY: usize = 1000;
/// Default `limit` for `runtime.logs`.
pub const DEFAULT_RUNTIME_LOGS_LIMIT: usize = 200;
/// Maximum `limit` accepted by `runtime.logs`.
pub const MAX_RUNTIME_LOGS_LIMIT: usize = 1000;

/// Replacement text for redacted secret values.
pub const REDACTED: &str = "[REDACTED]";

/// Severity levels, ordered from least to most severe.
pub const RUNTIME_LOG_LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

/// One structured runtime log entry.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuntimeLogEntry {
    /// Strictly monotonic sequence number starting at 1. Never reused or reset,
    /// including after eviction or `runtime.logs.clear`.
    pub id: u64,
    /// RFC 3339 UTC timestamp with millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
    pub timestamp: String,
    /// One of `trace`, `debug`, `info`, `warn`, `error`.
    pub level: String,
    /// Component target, e.g. `getter::download` or `getter::provider::github`.
    pub target: String,
    /// Human-readable message (redacted).
    pub message: String,
    /// Optional structured fields (redacted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, Value>>,
}

#[derive(Debug)]
struct RingState {
    entries: VecDeque<RuntimeLogEntry>,
    capacity: usize,
    next_id: u64,
}

impl RingState {
    fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
            next_id: 1,
        }
    }

    fn push(&mut self, mut entry: RuntimeLogEntry) -> u64 {
        entry.id = self.next_id;
        self.next_id += 1;
        while self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        let id = entry.id;
        self.entries.push_back(entry);
        id
    }

    fn clear(&mut self) -> usize {
        let cleared = self.entries.len();
        self.entries.clear();
        cleared
    }

    fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        while self.entries.len() > self.capacity {
            self.entries.pop_front();
        }
    }
}

/// Thread-safe bounded ring buffer of runtime log entries.
#[derive(Debug)]
pub struct RuntimeLogBuffer {
    state: Mutex<RingState>,
}

/// Filters accepted by [`RuntimeLogBuffer::query`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeLogQuery {
    /// Only entries with `id > since_id`.
    pub since_id: Option<u64>,
    /// Minimum severity (`trace`..`error`).
    pub min_level: Option<String>,
    /// Case-sensitive substring match on `target`.
    pub target: Option<String>,
    /// Exact string match on `fields.package_id`.
    pub package_id: Option<String>,
    /// Maximum entries returned.
    pub limit: Option<usize>,
}

/// Result of [`RuntimeLogBuffer::query`]; `entries` are in chronological order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuntimeLogsPage {
    pub entries: Vec<RuntimeLogEntry>,
    /// Pass as `since_id` on the next poll to continue tailing.
    pub next_since_id: u64,
    /// Entries with `id > since_id` that are no longer buffered (evicted by
    /// capacity or removed by `runtime.logs.clear`) before this poll. Only
    /// meaningful when `since_id` was given; 0 otherwise.
    pub dropped_count: u64,
    /// Entries currently held in the buffer (before filtering).
    pub total_buffered: usize,
    /// Matching entries after the returned page that a follow-up poll with
    /// `next_since_id` will return (only when `since_id` was given).
    pub remaining: usize,
    /// Current buffer capacity.
    pub capacity: usize,
    /// Highest id assigned so far (0 when nothing was ever recorded).
    pub latest_id: u64,
}

fn level_rank(level: &str) -> Option<usize> {
    RUNTIME_LOG_LEVELS
        .iter()
        .position(|candidate| *candidate == level)
}

impl RuntimeLogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(RingState::new(capacity)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RingState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records an entry after redacting it. Returns the assigned id.
    pub fn record(
        &self,
        level: &str,
        target: &str,
        message: &str,
        fields: Option<BTreeMap<String, Value>>,
    ) -> u64 {
        let level = level.trim().to_ascii_lowercase();
        let level = match level.as_str() {
            "warning" => "warn".to_owned(),
            other if level_rank(other).is_some() => other.to_owned(),
            _ => "info".to_owned(),
        };
        let fields = fields.map(|fields| {
            fields
                .into_iter()
                .map(|(key, value)| {
                    let value = redact_field_value(&key, &value);
                    (redact_secrets(&key), value)
                })
                .collect()
        });
        let entry = RuntimeLogEntry {
            id: 0,
            timestamp: format_utc_rfc3339_millis(SystemTime::now()),
            level,
            target: redact_secrets(target),
            message: redact_secrets(message),
            fields,
        };
        self.lock().push(entry)
    }

    /// Returns matching entries in chronological (ascending id) order.
    ///
    /// With `since_id`, the oldest matching entries after `since_id` are returned
    /// (up to `limit`), and `next_since_id` is the last returned id, so repeated
    /// polls never skip entries. Without `since_id`, the newest matching entries
    /// are returned, and `next_since_id` is the latest id assigned so far.
    pub fn query(&self, query: &RuntimeLogQuery) -> RuntimeLogsPage {
        let state = self.lock();
        let limit = query
            .limit
            .unwrap_or(DEFAULT_RUNTIME_LOGS_LIMIT)
            .clamp(1, MAX_RUNTIME_LOGS_LIMIT);
        let min_rank = query.min_level.as_deref().and_then(level_rank).unwrap_or(0);
        let since = query.since_id;
        let latest_id = state.next_id - 1;

        let matches = |entry: &RuntimeLogEntry| {
            since.is_none_or(|s| entry.id > s)
                && level_rank(&entry.level).unwrap_or(2) >= min_rank
                && query
                    .target
                    .as_deref()
                    .is_none_or(|needle| entry.target.contains(needle))
                && query.package_id.as_deref().is_none_or(|package_id| {
                    entry
                        .fields
                        .as_ref()
                        .and_then(|fields| fields.get("package_id"))
                        .and_then(Value::as_str)
                        == Some(package_id)
                })
        };

        let dropped_count = match (since, state.entries.front()) {
            (Some(s), Some(front)) => front.id.saturating_sub(s + 1),
            (Some(s), None) => latest_id.saturating_sub(s),
            (None, _) => 0,
        };

        let matching: Vec<&RuntimeLogEntry> = state.entries.iter().filter(|e| matches(e)).collect();
        let (selected, remaining, next_since_id) = if let Some(s) = since {
            let take = matching.len().min(limit);
            let selected: Vec<RuntimeLogEntry> =
                matching[..take].iter().map(|e| (*e).clone()).collect();
            let next = match selected.last() {
                Some(last) if take < matching.len() => last.id,
                Some(_) | None => {
                    // Caught up: skip past buffered entries that the filters hid.
                    state.entries.back().map(|e| e.id).unwrap_or(s).max(s)
                }
            };
            (selected, matching.len() - take, next)
        } else {
            let skip = matching.len().saturating_sub(limit);
            let selected: Vec<RuntimeLogEntry> =
                matching[skip..].iter().map(|e| (*e).clone()).collect();
            (selected, 0, latest_id)
        };

        RuntimeLogsPage {
            entries: selected,
            next_since_id,
            dropped_count,
            total_buffered: state.entries.len(),
            remaining,
            capacity: state.capacity,
            latest_id,
        }
    }

    /// Drops all buffered entries and returns how many were removed. The id
    /// counter keeps advancing.
    pub fn clear(&self) -> usize {
        self.lock().clear()
    }

    /// Changes the capacity, evicting oldest entries if needed.
    pub fn set_capacity(&self, capacity: usize) {
        self.lock().set_capacity(capacity);
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

static GLOBAL_RUNTIME_LOGS: OnceLock<RuntimeLogBuffer> = OnceLock::new();

/// Process-wide runtime log buffer. Capacity comes from
/// `GETTER_RUNTIME_LOG_CAPACITY` when set to a positive integer, otherwise
/// [`DEFAULT_RUNTIME_LOG_CAPACITY`].
pub fn global_runtime_logs() -> &'static RuntimeLogBuffer {
    GLOBAL_RUNTIME_LOGS.get_or_init(|| {
        let capacity = std::env::var("GETTER_RUNTIME_LOG_CAPACITY")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_RUNTIME_LOG_CAPACITY);
        RuntimeLogBuffer::new(capacity)
    })
}

/// Records a structured runtime event in the process-wide buffer.
pub fn record_runtime_log(
    level: &str,
    target: &str,
    message: &str,
    fields: Option<BTreeMap<String, Value>>,
) -> u64 {
    global_runtime_logs().record(level, target, message, fields)
}

/// Maps a `PORTAGE_LOGDIR` category directory to a runtime log target.
fn target_for_category(category: &str) -> String {
    match category {
        "downloads" => "getter::download".to_owned(),
        "hooks" => "getter::hooks".to_owned(),
        "sync" => "getter::sync".to_owned(),
        other => format!("getter::{}", other.trim()),
    }
}

/// Infers a severity from the leading `[tag]` of a runtime log line.
fn level_for_line(line: &str) -> &'static str {
    let tag = line
        .trim_start()
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    match tag.as_str() {
        "error" | "failed" => "error",
        "warn"
        | "warning"
        | "retry"
        | "mirror_fallback"
        | "mirror_permission_denied"
        | "mirror_skipped"
        | "resume_mismatch"
        | "resume_rejected"
        | "rate_limited" => "warn",
        "debug" => "debug",
        "trace" => "trace",
        _ => {
            if line.contains("failed") {
                "warn"
            } else {
                "info"
            }
        }
    }
}

/// Mirrors one `PORTAGE_LOGDIR/{category}/{name}.log` line into the ring buffer.
pub(crate) fn capture_runtime_log_line(category: &str, name: &str, line: &str) {
    let mut fields = BTreeMap::new();
    fields.insert("category".to_owned(), Value::String(category.to_owned()));
    fields.insert("name".to_owned(), Value::String(name.to_owned()));
    // Package hooks use the unsanitized package ID as their log name.
    if category == "hooks" {
        fields.insert("package_id".to_owned(), Value::String(name.to_owned()));
    }
    record_runtime_log(
        level_for_line(line),
        &target_for_category(category),
        &line.replace(['\r', '\n'], " "),
        Some(fields),
    );
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = key
        .trim()
        .trim_matches(['"', '\''])
        .to_ascii_lowercase()
        .replace('-', "_");
    matches!(
        normalized.as_str(),
        "authorization"
            | "proxy_authorization"
            | "cookie"
            | "set_cookie"
            | "x_app_token"
            | "x_api_key"
            | "token"
            | "aas_token"
            | "auth_token"
            | "oauth_token"
            | "access_token"
            | "refresh_token"
            | "password"
            | "passwd"
            | "secret"
            | "github.pat"
            | "gitlab.pat"
            | "github_pat"
            | "gitlab_pat"
            | "pat"
    ) || normalized.ends_with("_token")
        || normalized.ends_with("_password")
        || normalized.ends_with("_secret")
}

fn redact_field_value(key: &str, value: &Value) -> Value {
    if is_sensitive_key(key) && !value.is_null() {
        return Value::String(REDACTED.to_owned());
    }
    redact_json(value)
}

fn redact_json(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(text)),
        Value::Array(items) => Value::Array(items.iter().map(redact_json).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, inner) in map {
                out.insert(redact_secrets(key), redact_field_value(key, inner));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

struct Redactors {
    header_line: Regex,
    key_value: Regex,
    scheme: Regex,
    token_literal: Regex,
    url_userinfo: Regex,
}

fn redactors() -> &'static Redactors {
    static REDACTORS: OnceLock<Redactors> = OnceLock::new();
    REDACTORS.get_or_init(|| Redactors {
        // Header-style `Name: value` where the value runs to the end of the line
        // (cookies and auth headers contain spaces, commas, and semicolons).
        header_line: Regex::new(
            r#"(?i)(^|[\s,;{"'(\[])((?:proxy-)?authorization|set-cookie|cookie)(["']?\s*:\s*)[^\r\n]*"#,
        )
        .expect("valid header redaction regex"),
        key_value: Regex::new(
            r#"(?i)(^|[^A-Za-z0-9_.\-])((?:proxy[-_])?authorization|set[-_]cookie|cookie|x[-_]app[-_]token|x[-_]api[-_]key|[a-z0-9_.\-]*token|password|passwd|[a-z0-9_.\-]*secret|github\.pat|gitlab\.pat|pat)(["']?\s*[=:]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;&"'\r\n}\])]+)"#,
        )
        .expect("valid key/value redaction regex"),
        scheme: Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]+")
            .expect("valid auth scheme redaction regex"),
        token_literal: Regex::new(
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{4,}|github_pat_[A-Za-z0-9_]{4,}|glpat-[A-Za-z0-9_\-]{4,})",
        )
        .expect("valid token literal redaction regex"),
        url_userinfo: Regex::new(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/@:]+:[^\s/@]+@")
            .expect("valid url userinfo redaction regex"),
    })
}

/// Redacts credentials from free-form text.
///
/// Covers `Authorization`/`Proxy-Authorization`/`Cookie`/`Set-Cookie` header
/// lines, key/value pairs for `X-App-Token`, `X-Api-Key`, `token`, `aas_token`,
/// `auth_token`, `oauth_token`, `password`, `secret`, `github.pat`, `gitlab.pat`,
/// `Bearer`/`Basic` credentials, GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`,
/// `ghr_`, `github_pat_`), GitLab tokens (`glpat-`), and URL userinfo passwords.
pub fn redact_secrets(input: &str) -> String {
    let r = redactors();
    let step1 = r
        .header_line
        .replace_all(input, |caps: &regex::Captures<'_>| {
            format!("{}{}{}{}", &caps[1], &caps[2], &caps[3], REDACTED)
        });
    let step2 = r
        .key_value
        .replace_all(&step1, |caps: &regex::Captures<'_>| {
            let value = &caps[4];
            let replaced = if value.starts_with('"') {
                format!("\"{REDACTED}\"")
            } else if value.starts_with('\'') {
                format!("'{REDACTED}'")
            } else {
                REDACTED.to_owned()
            };
            format!("{}{}{}{}", &caps[1], &caps[2], &caps[3], replaced)
        });
    let step3 = r.scheme.replace_all(&step2, |caps: &regex::Captures<'_>| {
        format!("{} {}", &caps[1], REDACTED)
    });
    let step4 = r.token_literal.replace_all(&step3, REDACTED);
    r.url_userinfo
        .replace_all(&step4, |caps: &regex::Captures<'_>| {
            format!("{}{}@", &caps[1], REDACTED)
        })
        .into_owned()
}

/// Formats a `SystemTime` as RFC 3339 UTC with milliseconds.
fn format_utc_rfc3339_millis(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let base = getter_storage::text_state::format_utc_rfc3339(time);
    let millis = duration.subsec_millis();
    match base.strip_suffix('Z') {
        Some(prefix) => format!("{prefix}.{millis:03}Z"),
        None => format!("{base}.{millis:03}Z"),
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC
// ---------------------------------------------------------------------------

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

fn parse_query(params: &Value) -> Result<RuntimeLogQuery, String> {
    let params = match params {
        Value::Null => return Ok(RuntimeLogQuery::default()),
        Value::Object(_) => params,
        _ => return Err("params must be an object".to_owned()),
    };
    let mut query = RuntimeLogQuery::default();
    if let Some(value) = params.get("since_id").filter(|v| !v.is_null()) {
        query.since_id = Some(
            value
                .as_u64()
                .ok_or_else(|| "'since_id' must be a non-negative integer".to_owned())?,
        );
    }
    if let Some(value) = params.get("level").filter(|v| !v.is_null()) {
        let level = value
            .as_str()
            .ok_or_else(|| "'level' must be a string".to_owned())?
            .trim()
            .to_ascii_lowercase();
        let level = if level == "warning" {
            "warn".to_owned()
        } else {
            level
        };
        if level_rank(&level).is_none() {
            return Err(format!(
                "'level' must be one of {}",
                RUNTIME_LOG_LEVELS.join(", ")
            ));
        }
        query.min_level = Some(level);
    }
    if let Some(value) = params.get("target").filter(|v| !v.is_null()) {
        let target = value
            .as_str()
            .ok_or_else(|| "'target' must be a string".to_owned())?;
        if !target.is_empty() {
            query.target = Some(target.to_owned());
        }
    }
    if let Some(value) = params.get("package_id").filter(|v| !v.is_null()) {
        let package_id = value
            .as_str()
            .ok_or_else(|| "'package_id' must be a string".to_owned())?;
        query.package_id = Some(package_id.to_owned());
    }
    if let Some(value) = params.get("limit").filter(|v| !v.is_null()) {
        let limit = value
            .as_u64()
            .filter(|limit| *limit > 0)
            .ok_or_else(|| "'limit' must be a positive integer".to_owned())?;
        query.limit = Some(usize::try_from(limit).unwrap_or(usize::MAX));
    }
    Ok(query)
}

/// Dispatches `runtime.logs` and `runtime.logs.clear` against the process-wide buffer.
pub fn handle_json_rpc(request: &str) -> String {
    handle_json_rpc_with_buffer(global_runtime_logs(), request)
}

/// Dispatches `runtime.logs` and `runtime.logs.clear` against a given buffer.
pub fn handle_json_rpc_with_buffer(buffer: &RuntimeLogBuffer, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_error(None, -32700, "parse error");
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "runtime.logs" => match parse_query(&params) {
            Ok(query) => rpc_result(
                id,
                serde_json::to_value(buffer.query(&query)).unwrap_or(Value::Null),
            ),
            Err(message) => rpc_error(id, -32602, &message),
        },
        "runtime.logs.clear" => rpc_result(id, json!({ "cleared": buffer.clear() })),
        _ => rpc_error(id, -32601, "method not found"),
    }
}
