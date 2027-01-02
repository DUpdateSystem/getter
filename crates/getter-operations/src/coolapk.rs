//! CoolApk request token, anonymous guest device identity, and catalog fetch.
//!
//! Requests are signed with the CoolApk v3 client token (CoolMarket 16.6.5,
//! bcrypt cost 4, reversed-base64 `X-App-Device`). The legacy v2 token (CoolMarket
//! 12.4.2, bcrypt cost 10) that the Kotlin hub computed locally is kept as an
//! explicit fallback when CoolApk rejects the v3 token. Neither token is a user
//! credential.
//!
//! The anonymous guest device identity is generated once and persisted under
//! `{data-dir}/var/lib/getter/coolapk/device-id` so requests reuse one device
//! fingerprint instead of minting a new one each time.

use crate::http_agent::getter_http_agent;
use crate::provider_cache::{
    read_or_refresh_provider_response_with_provenance, source_response_sha512,
    ProviderCacheDiagnostic, ProviderCacheMode, ProviderCacheOperationError, ProviderCacheRequest,
    ProviderCacheSource, ProviderResponseRefresh,
};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
#[cfg(feature = "lua")]
use getter_core::UpdateCandidate;
use getter_providers::{COOLAPK_API_BASE, COOLAPK_LEGACY_HUB_UUID, COOLAPK_PROVIDER_ID};
use getter_storage::{CacheDb, StorageError};
use md5::{Digest, Md5};
#[cfg(feature = "lua")]
use mlua::{Lua, Table, Value as LuaValue};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const COOLAPK_DETAIL_CACHE_VERSION: &str = "coolapk-detail-v1";
pub const COOLAPK_HISTORY_CACHE_VERSION: &str = "coolapk-history-v1";

/// Relative path of the persisted anonymous CoolApk guest device identity.
pub const COOLAPK_DEVICE_ID_REL_PATH: &str = "var/lib/getter/coolapk/device-id";

const TIMEOUT: Duration = Duration::from_secs(60);
const BCRYPT_ALPHABET: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

pub fn coolapk_app_token(device_code: &str, unix_seconds: u64) -> String {
    let timestamp = unix_seconds.to_string();
    let b64_timestamp = STANDARD_NO_PAD.encode(timestamp.as_bytes());
    let md5_timestamp = hex_md5(timestamp.as_bytes());
    let md5_device = hex_md5(device_code.as_bytes());
    let token = format!(
        "token://com.coolapk.market/dcf01e569c1e3db93a3d0fcf191a622c?{md5_timestamp}${md5_device}&com.coolapk.market"
    );
    let b64_token = STANDARD_NO_PAD.encode(token.as_bytes());
    let md5_b64_token = hex_md5(b64_token.as_bytes());
    let md5_token = hex_md5(token.as_bytes());
    // `$2a$10$` + 22-char salt. The trailing `u` is part of that salt, matching
    // the legacy string `"$2a$10$${ts14}/${md5_6}u"`.
    let salt_body = format!(
        "{}/{}",
        &b64_timestamp[..14.min(b64_timestamp.len())],
        &md5_token[..6]
    );
    let salt_22 = format!("{salt_body}u");
    let salt_bytes = decode_bcrypt_salt(&salt_22);
    let hashed = bcrypt::hash_with_salt(md5_b64_token.as_bytes(), 10, salt_bytes)
        .expect("coolapk bcrypt salt is 16 bytes")
        .format_for_version(bcrypt::Version::TwoA);
    let rewritten = hashed.replacen("$2a$", "$2y$", 1);
    format!("v2{}", STANDARD_NO_PAD.encode(rewritten.as_bytes()))
}

pub fn coolapk_headers(device_code: &str, token: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "User-Agent",
            "Dalvik/2.1.0 (Linux; U; Android 9; MI 8 SE MIUI/9.5.9) (#Build; Xiaomi; MI 8 SE; PKQ1.181121.001; 9) +CoolMarket/12.4.2-2208241-universal".to_owned(),
        ),
        ("X-App-Id", "com.coolapk.market".to_owned()),
        ("X-Requested-With", "XMLHttpRequest".to_owned()),
        ("X-Sdk-Int", "30".to_owned()),
        ("X-App-Mode", "universal".to_owned()),
        ("X-App-Channel", "coolapk".to_owned()),
        ("X-Sdk-Locale", "zh-CN".to_owned()),
        ("X-App-Version", "12.4.2".to_owned()),
        ("X-Api-Supported", "2208241".to_owned()),
        ("X-App-Code", "2208241".to_owned()),
        ("X-Api-Version", "12".to_owned()),
        ("X-App-Device", device_code.to_owned()),
        ("X-Dark-Mode", "0".to_owned()),
        ("X-App-Token", token.to_owned()),
    ]
}

/// CoolMarket version signed by the v3 token; must match the `X-App-Code` header.
const COOLAPK_V3_APP_CODE: u64 = 2_610_162;
const COOLAPK_APP_ID: &str = "com.coolapk.market";
const STD_BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// Password table used by the v3 signer (about 1.2 KiB, base64 text).
const COOLAPK_V3_AUTH_BLOB_B64: &str = include_str!("coolapk_auth_blob.b64");

/// Generates a CoolApk v3 `X-App-Token` for `device_code` at `unix_seconds`.
///
/// Some timestamps derive a 22-character salt containing `+` or `/`, which the
/// bcrypt alphabet cannot express; like the reference implementations this
/// probes up to 15 seconds forward for the next valid salt.
///
/// The first probe only accepts canonical salts. If none of those timestamps
/// works, a second probe discards the unused trailing bits of the last salt
/// character, as the reference implementations do for every timestamp.
pub fn coolapk_app_token_v3(device_code: &str, unix_seconds: u64) -> Result<String, String> {
    let blob = STANDARD
        .decode(COOLAPK_V3_AUTH_BLOB_B64.trim())
        .map_err(|error| format!("embedded CoolApk auth blob is invalid: {error}"))?;
    let mut last_error = String::new();
    for offset in 0..=15 {
        match coolapk_app_token_v3_at(&blob, device_code, unix_seconds + offset, false) {
            Ok(token) => return Ok(token),
            Err(error) => last_error = error,
        }
    }
    // Only reached when the strict probe fails, so tokens that the strict
    // probe already produces stay byte-identical.
    for offset in 0..=15 {
        if let Ok(token) = coolapk_app_token_v3_at(&blob, device_code, unix_seconds + offset, true)
        {
            return Ok(token);
        }
    }
    Err(format!("failed to generate CoolApk v3 token: {last_error}"))
}

fn coolapk_app_token_v3_at(
    blob: &[u8],
    device_code: &str,
    timestamp: u64,
    discard_trailing_bits: bool,
) -> Result<String, String> {
    let index = (((timestamp + COOLAPK_V3_APP_CODE) % 100) * 4 + 0x80) as usize;
    let chunk = blob
        .get(index..index + 0x80)
        .ok_or_else(|| "auth blob lookup exceeded its bounds".to_owned())?;
    let segment = STANDARD
        .decode(chunk)
        .map_err(|error| format!("invalid auth blob segment: {error}"))?;
    let plain = format!(
        "{COOLAPK_APP_ID}&{}&{}&{timestamp}&{COOLAPK_V3_APP_CODE}",
        String::from_utf8_lossy(&segment),
        hex_md5(device_code.as_bytes())
    );
    let password = hex_md5(STANDARD.encode(plain.as_bytes()).as_bytes());
    let salt_source = STANDARD
        .encode(format!("{timestamp:x}/{}", hex_md5(plain.as_bytes())))
        .trim_end_matches('=')
        .to_owned();
    let salt22 = salt_source
        .get(..22)
        .ok_or_else(|| "generated salt is too short".to_owned())?;
    let (prefix, last) = salt22.split_at(salt22.len() - 1);
    let last = last.as_bytes()[0];
    let position = STD_BASE64_ALPHABET
        .iter()
        .position(|candidate| *candidate == last)
        .ok_or_else(|| "salt contains a non-base64 character".to_owned())?;
    let shifted = (position as i32 - 5).rem_euclid(64) as usize;
    let salt22 = format!("{prefix}{}", STD_BASE64_ALPHABET[shifted] as char);
    // bcrypt uses the first 128 of the 132 bits encoded by a 22-character
    // salt. The resulting token re-encodes those 16 bytes canonically.
    // Characters outside the bcrypt alphabet are still rejected.
    let salt: [u8; 16] = match bcrypt::BASE_64.decode(salt22.as_bytes()) {
        Ok(bytes) => bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| format!("invalid bcrypt salt length: {}", bytes.len()))?,
        Err(base64::DecodeError::InvalidLastSymbol { .. }) if discard_trailing_bits => {
            decode_bcrypt_salt(&salt22)
        }
        Err(error) => return Err(format!("invalid bcrypt salt: {error}")),
    };
    let hash = bcrypt::hash_with_salt(password.as_bytes(), 4, salt)
        .map_err(|error| format!("bcrypt failed: {error}"))?
        .format_for_version(bcrypt::Version::TwoY);
    Ok(format!("v3{}", STANDARD_NO_PAD.encode(hash.as_bytes())))
}

/// CoolMarket 16.6.5 request headers carrying a v3 token.
pub fn coolapk_headers_v3(device_code: &str, token: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "User-Agent",
            "Dalvik/2.1.0 (Linux; U; Android 16; 23113RKC6C Build/AQ3A.250226.002) (#Build; Redmi; 23113RKC6C; AQ3A.250226.002; 16) +CoolMarket/16.6.5-2610162-universal".to_owned(),
        ),
        ("X-Requested-With", "XMLHttpRequest".to_owned()),
        ("X-App-Id", "com.coolapk.market".to_owned()),
        ("X-App-Version", "16.6.5".to_owned()),
        ("X-App-Code", "2610162".to_owned()),
        ("X-App-Supported", "2610162".to_owned()),
        ("X-App-Channel", "coolapk".to_owned()),
        ("X-App-Mode", "universal".to_owned()),
        ("X-Api-Version", "16".to_owned()),
        ("X-Sdk-Int", "36".to_owned()),
        ("X-Sdk-Locale", "zh-CN".to_owned()),
        ("X-Dark-Mode", "0".to_owned()),
        ("Accept", "application/json".to_owned()),
        ("X-App-Device", device_code.to_owned()),
        ("X-App-Token", token.to_owned()),
    ]
}

/// Which CoolApk client token signed a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoolapkTokenScheme {
    V3,
    V2,
}

#[cfg(feature = "lua")]
fn lua_eval_coolapk_module() -> Result<(Lua, Table), String> {
    let lua = Lua::new();
    let getter = lua.create_table().map_err(|e| e.to_string())?;
    let json_tbl = lua.create_table().map_err(|e| e.to_string())?;
    let decode = lua
        .create_function(|lua, raw: String| {
            let value: Value = serde_json::from_str(&raw).map_err(mlua::Error::external)?;
            json_to_lua_value(lua, value)
        })
        .map_err(|e| e.to_string())?;
    json_tbl.set("decode", decode).map_err(|e| e.to_string())?;
    getter.set("json", json_tbl).map_err(|e| e.to_string())?;
    lua.globals()
        .set("getter", getter)
        .map_err(|e| e.to_string())?;
    let module: Table = lua
        .load(include_str!("../../getter-core/src/luaclass/coolapk.lua"))
        .eval()
        .map_err(|e| e.to_string())?;
    Ok((lua, module))
}

#[cfg(feature = "lua")]
fn json_to_lua_value(lua: &Lua, value: Value) -> mlua::Result<LuaValue> {
    match value {
        Value::Null => Ok(LuaValue::Nil),
        Value::Bool(b) => Ok(LuaValue::Boolean(b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(mlua::Integer::try_from(i)
                    .map(LuaValue::Integer)
                    .unwrap_or(LuaValue::Number(i as f64)))
            } else {
                Ok(LuaValue::Number(n.as_f64().unwrap_or(0.0)))
            }
        }
        Value::String(s) => Ok(LuaValue::String(lua.create_string(&s)?)),
        Value::Array(items) => {
            let tbl = lua.create_table_with_capacity(items.len(), 0)?;
            for (idx, item) in items.into_iter().enumerate() {
                tbl.raw_set(idx + 1, json_to_lua_value(lua, item)?)?;
            }
            Ok(LuaValue::Table(tbl))
        }
        Value::Object(map) => {
            let tbl = lua.create_table_with_capacity(0, map.len())?;
            for (k, v) in map {
                tbl.raw_set(k, json_to_lua_value(lua, v)?)?;
            }
            Ok(LuaValue::Table(tbl))
        }
    }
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
pub fn parse_coolapk_detail_aid(
    package_name: &str,
    detail_json: &str,
) -> Result<Option<String>, String> {
    let (_lua, module) = lua_eval_coolapk_module()?;
    let parse_fn: mlua::Function = module.get("parse_detail").map_err(|e| e.to_string())?;
    let val: LuaValue = parse_fn
        .call((package_name, detail_json))
        .map_err(|e| e.to_string())?;
    match val {
        LuaValue::Nil => Ok(None),
        LuaValue::Table(tbl) => {
            let aid: String = tbl.get("aid").map_err(|e| e.to_string())?;
            Ok(Some(aid))
        }
        _ => Err("CoolApk detail parser returned unexpected value".to_owned()),
    }
}

#[cfg(feature = "lua")]
fn validate_coolapk_history_via_lua(
    package_name: &str,
    aid: &str,
    history_json: &str,
) -> Result<(), String> {
    let (_lua, module) = lua_eval_coolapk_module()?;
    let parse_fn: mlua::Function = module.get("parse_history").map_err(|e| e.to_string())?;
    let _val: LuaValue = parse_fn
        .call((package_name, aid, history_json))
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(feature = "lua")]
pub fn coolapk_detail_json(
    package_name: &str,
    detail_json: &str,
    history_json: Option<&str>,
) -> Result<Value, String> {
    let (_lua, module) = lua_eval_coolapk_module()?;
    let env_fn: mlua::Function = module.get("detail_envelope").map_err(|e| e.to_string())?;
    let val: LuaValue = env_fn
        .call((package_name, detail_json, history_json))
        .map_err(|e| e.to_string())?;
    let mut json_val = lua_value_to_json_val(val).map_err(|e| e.to_string())?;
    // Normalize empty Lua tables in candidates/depends to JSON arrays and validate UpdateCandidate schema.
    if let Some(obj) = json_val.as_object_mut() {
        let candidates_val = obj
            .get("candidates")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let candidates: Vec<UpdateCandidate> = match candidates_val {
            Value::Object(m) if m.is_empty() => Vec::new(),
            Value::Array(arr) => arr
                .into_iter()
                .map(|mut item| {
                    if let Some(cand_obj) = item.as_object_mut() {
                        if matches!(cand_obj.get("depends"), Some(Value::Object(m)) if m.is_empty())
                        {
                            cand_obj.insert("depends".to_owned(), Value::Array(Vec::new()));
                        }
                    }
                    serde_json::from_value::<UpdateCandidate>(item)
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?,
            _ => return Err("CoolApk detail_envelope returned invalid candidates".to_owned()),
        };
        obj.insert(
            "candidates".to_owned(),
            serde_json::to_value(&candidates).map_err(|e| e.to_string())?,
        );
    }
    Ok(json_val)
}

/// Process-local guest identity for callers without a data directory.
static IN_MEMORY_DEVICE_ID: Mutex<Option<String>> = Mutex::new(None);

/// Path of the persisted anonymous CoolApk guest device identity.
pub fn coolapk_device_identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join(COOLAPK_DEVICE_ID_REL_PATH)
}

/// Returns the anonymous CoolApk guest device identity (`X-App-Device`, a
/// reversed-base64 device code), creating and persisting it on first use.
///
/// With a `data_dir` the identity lives in
/// `{data-dir}/var/lib/getter/coolapk/device-id`. Without one (pure unit tests
/// or stateless callers) it is kept in process memory only, so nothing is
/// written to disk.
pub fn coolapk_guest_device_identity(data_dir: Option<&Path>) -> Result<String, String> {
    let Some(data_dir) = data_dir else {
        let mut slot = IN_MEMORY_DEVICE_ID
            .lock()
            .map_err(|_| "CoolApk device identity lock poisoned".to_owned())?;
        return Ok(slot
            .get_or_insert_with(generate_coolapk_guest_device_code)
            .clone());
    };
    let path = coolapk_device_identity_path(data_dir);
    match std::fs::read_to_string(&path) {
        Ok(stored) => {
            let stored = stored.trim();
            if is_plausible_device_code(stored) {
                return Ok(stored.to_owned());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "failed to read CoolApk device identity {}: {error}",
                path.display()
            ))
        }
    }
    let device = generate_coolapk_guest_device_code();
    getter_storage::text_state::atomic_write(&path, &format!("{device}\n")).map_err(|error| {
        format!(
            "failed to persist CoolApk device identity {}: {error}",
            path.display()
        )
    })?;
    Ok(device)
}

/// Reads the anonymous CoolApk guest device identity if one already exists,
/// without generating or persisting a new one.
pub fn coolapk_peek_guest_device_identity(
    data_dir: Option<&Path>,
) -> Result<Option<String>, String> {
    let Some(data_dir) = data_dir else {
        let slot = IN_MEMORY_DEVICE_ID
            .lock()
            .map_err(|_| "CoolApk device identity lock poisoned".to_owned())?;
        return Ok(slot.clone());
    };
    let path = coolapk_device_identity_path(data_dir);
    match std::fs::read_to_string(&path) {
        Ok(stored) => {
            let stored = stored.trim();
            if is_plausible_device_code(stored) {
                Ok(Some(stored.to_owned()))
            } else {
                Ok(None)
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "failed to read CoolApk device identity {}: {error}",
            path.display()
        )),
    }
}

/// Forgets the anonymous CoolApk guest device identity so the next request
/// generates a fresh one (the future "重置匿名身份" setup action).
///
/// Returns `true` when a stored identity existed.
pub fn reset_coolapk_device_identity(data_dir: Option<&Path>) -> Result<bool, String> {
    let Some(data_dir) = data_dir else {
        let mut slot = IN_MEMORY_DEVICE_ID
            .lock()
            .map_err(|_| "CoolApk device identity lock poisoned".to_owned())?;
        return Ok(slot.take().is_some());
    };
    let path = coolapk_device_identity_path(data_dir);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "failed to reset CoolApk device identity {}: {error}",
            path.display()
        )),
    }
}

fn is_plausible_device_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

/// Generates a guest device code: `{android_id}; ; ; ; Xiaomi; Xiaomi; {model}; {build}; `
/// encoded as standard base64, reversed, without `=` padding.
fn generate_coolapk_guest_device_code() -> String {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).ok();
    let android_id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let raw = format!("{android_id}; ; ; ; Xiaomi; Xiaomi; 23113RKC6C; UKQ1.230804.001; ");
    reverse_base64_device_code(&raw)
}

fn reverse_base64_device_code(raw: &str) -> String {
    STANDARD_NO_PAD
        .encode(raw.as_bytes())
        .chars()
        .rev()
        .collect()
}

/// The legacy v2 `X-App-Device` is plain (non-reversed) base64 of the same raw
/// device string, so reverse the stored v3 code back for v2 requests.
pub(crate) fn legacy_v2_device_code(v3_device_code: &str) -> String {
    v3_device_code.chars().rev().collect()
}

/// CoolApk JSON `status` values that mean the client token was rejected.
/// Observed 2026-12-26 on `api2.coolapk.com` (HTTP 200 bodies):
/// `1031` "请求未验证" (v3 headers, missing or bogus token), `1032`
/// "请求验证错误" (v3 headers with a v2 token), `1030` "请求方式错误(1)"
/// (v2 headers with a rejected token). `status: -2` ("应用不存在") is a
/// missing package, not an auth failure.
pub(crate) fn coolapk_token_rejected(http_status: u16, body: &str) -> bool {
    if matches!(http_status, 401 | 403) {
        return true;
    }
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    matches!(
        value.get("status").and_then(Value::as_i64),
        Some(1030..=1032)
    )
}

pub struct UreqCoolapkTransport {
    agent: ureq::Agent,
    data_dir: Option<PathBuf>,
}

impl Default for UreqCoolapkTransport {
    fn default() -> Self {
        Self::new(None)
    }
}

impl UreqCoolapkTransport {
    /// Transport that persists the guest device identity under `data_dir`
    /// (`None` keeps it in process memory).
    pub fn new(data_dir: Option<&Path>) -> Self {
        Self {
            agent: getter_http_agent(Some(TIMEOUT)),
            data_dir: data_dir.map(Path::to_path_buf),
        }
    }

    pub fn fetch_detail_with_grants(
        &self,
        data_dir: &std::path::Path,
        package_name: &str,
    ) -> Result<String, String> {
        crate::permissions::require_builtin_source(data_dir, "coolapk")
            .map_err(|error| error.to_string())?;
        Self::new(Some(data_dir)).fetch_detail(package_name)
    }

    pub fn fetch_detail(&self, package_name: &str) -> Result<String, String> {
        let url = coolapk_detail_url(package_name);
        self.get_with_token_fallback(&url, "detail")
            .map(|(_, body)| body)
    }

    pub fn fetch_history(&self, aid: &str) -> Result<String, String> {
        let url = coolapk_history_url(aid);
        self.get_with_token_fallback(&url, "history")
            .map(|(_, body)| body)
    }

    /// Sends a signed GET with the v3 token and retries once with the legacy v2
    /// token when CoolApk rejects the v3 token.
    fn get_with_token_fallback(
        &self,
        url: &str,
        what: &str,
    ) -> Result<(CoolapkTokenScheme, String), String> {
        let device = coolapk_guest_device_identity(self.data_dir.as_deref())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let token = coolapk_app_token_v3(&device, now)?;
        let (status, body) = self.get_signed(url, what, &coolapk_headers_v3(&device, &token))?;
        if !coolapk_token_rejected(status, &body) {
            return finish_response(status, body, what).map(|body| (CoolapkTokenScheme::V3, body));
        }
        let legacy_device = legacy_v2_device_code(&device);
        let legacy_token = coolapk_app_token(&legacy_device, now);
        let (status, body) =
            self.get_signed(url, what, &coolapk_headers(&legacy_device, &legacy_token))?;
        finish_response(status, body, what).map(|body| (CoolapkTokenScheme::V2, body))
    }

    fn get_signed(
        &self,
        url: &str,
        what: &str,
        headers: &[(&'static str, String)],
    ) -> Result<(u16, String), String> {
        crate::http_agent::retry_idempotent_get_message(TIMEOUT, |timeout| {
            let mut request = self
                .agent
                .get(url)
                .config()
                .timeout_global(Some(timeout))
                .build();
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let mut response = match request.call() {
                Ok(response) => response,
                Err(ureq::Error::StatusCode(status)) => return Ok((status, String::new())),
                Err(error) => return Err(format!("CoolApk {what} request failed: {error}")),
            };
            let status = response.status().as_u16();
            let body = response
                .body_mut()
                .read_to_string()
                .map_err(|error| format!("CoolApk {what} read failed: {error}"))?;
            Ok((status, body))
        })
    }
}

fn finish_response(status: u16, body: String, what: &str) -> Result<String, String> {
    if (200..300).contains(&status) {
        Ok(body)
    } else {
        Err(format!(
            "CoolApk {what} request failed: http status: {status}"
        ))
    }
}

pub fn coolapk_detail_cache_key(package_name: &str) -> String {
    format!(
        "{COOLAPK_PROVIDER_ID}:{COOLAPK_DETAIL_CACHE_VERSION}:detail:{COOLAPK_API_BASE}:{package_name}"
    )
}

pub fn coolapk_detail_url(package_name: &str) -> String {
    format!("{COOLAPK_API_BASE}/v6/apk/detail?id={package_name}")
}

/// Cached CoolApk detail response body for one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoolapkDetailResult {
    pub package_name: String,
    pub cache_key: String,
    pub detail_json: String,
    pub source: ProviderCacheSource,
    pub source_response_sha512: Vec<String>,
    pub provenance_schema_version: Option<String>,
    pub diagnostics: Vec<ProviderCacheDiagnostic>,
}

pub trait CoolapkDetailTransport {
    fn fetch_detail(&self, package_name: &str) -> Result<String, String>;

    /// Whether this transport can fetch `downloadVersionList` history.
    /// Fixture transports stay offline by default.
    fn supports_history(&self) -> bool {
        false
    }

    /// Fetches the raw `downloadVersionList` body for a CoolApk app id.
    fn fetch_history(&self, _aid: &str) -> Result<String, String> {
        Err("CoolApk history fetch is not supported by this transport".to_owned())
    }
}

impl CoolapkDetailTransport for UreqCoolapkTransport {
    fn fetch_detail(&self, package_name: &str) -> Result<String, String> {
        UreqCoolapkTransport::fetch_detail(self, package_name)
    }

    fn supports_history(&self) -> bool {
        true
    }

    fn fetch_history(&self, aid: &str) -> Result<String, String> {
        UreqCoolapkTransport::fetch_history(self, aid)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoolapkOperationError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("provider cache error: {0}")]
    Cache(#[from] ProviderCacheOperationError),
    #[error("failed to decode cached CoolApk detail: {0}")]
    Decode(#[from] serde_json::Error),
}

pub fn coolapk_history_cache_key(package_name: &str, aid: &str) -> String {
    format!(
        "{COOLAPK_PROVIDER_ID}:{COOLAPK_HISTORY_CACHE_VERSION}:history:{COOLAPK_API_BASE}:{package_name}:{aid}"
    )
}

pub fn coolapk_history_url(aid: &str) -> String {
    format!("{COOLAPK_API_BASE}/v6/apk/downloadVersionList?id={aid}")
}

/// Cached CoolApk `downloadVersionList` response body for one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoolapkHistoryResult {
    pub cache_key: String,
    pub history_json: String,
    pub source: ProviderCacheSource,
    pub source_response_sha512: Vec<String>,
    pub provenance_schema_version: Option<String>,
    pub diagnostics: Vec<ProviderCacheDiagnostic>,
}

/// Reads the cached CoolApk version-history body for `aid`, refreshing it with
/// `refresh_body` when the cache mode asks for it. Bodies whose JSON `status`
/// is negative (token rejection, errors) are never cached.
#[cfg(feature = "lua")]
pub fn read_or_refresh_coolapk_history<F>(
    db: &CacheDb,
    package_name: &str,
    aid: &str,
    mode: ProviderCacheMode,
    refresh_body: F,
) -> Result<CoolapkHistoryResult, CoolapkOperationError>
where
    F: FnOnce() -> Result<String, String>,
{
    let cache_key = coolapk_history_cache_key(package_name, aid);
    let cache_result = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: COOLAPK_PROVIDER_ID,
            mode,
        },
        || {
            let body = refresh_body()?;
            let source_digest = source_response_sha512(body.as_bytes());
            validate_coolapk_history_body(package_name, aid, &body)?;
            Ok(ProviderResponseRefresh {
                response_json: Value::String(body),
                source_response_sha512: vec![source_digest],
                freshness_json: json!({}),
            })
        },
    )?;
    let history_json = serde_json::from_value(cache_result.response.response_json)?;
    Ok(CoolapkHistoryResult {
        cache_key,
        history_json,
        source: cache_result.source,
        source_response_sha512: cache_result.response.source_response_sha512,
        provenance_schema_version: cache_result.response.provenance_schema_version,
        diagnostics: cache_result.diagnostics,
    })
}

#[cfg(feature = "lua")]
fn validate_coolapk_history_body(package_name: &str, aid: &str, body: &str) -> Result<(), String> {
    let value: Value = serde_json::from_str(body).map_err(|error| error.to_string())?;
    if let Some(status) = value.get("status").and_then(Value::as_i64) {
        if !(0..1000).contains(&status) {
            let message = value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(format!(
                "CoolApk history returned status {status}: {message}"
            ));
        }
    }
    if !value.get("data").is_some_and(Value::is_array) {
        return Err("CoolApk history response is missing data array".to_owned());
    }
    validate_coolapk_history_via_lua(package_name, aid, body)
}

/// Reads the cached CoolApk detail body for `package_name`, refreshing it with
/// `refresh_body` when the cache mode asks for it. The raw detail body is
/// cached so `coolapk_detail_json` stays the single normalization path.
#[cfg(feature = "lua")]
pub fn read_or_refresh_coolapk_detail<F>(
    db: &CacheDb,
    package_name: &str,
    mode: ProviderCacheMode,
    refresh_body: F,
) -> Result<CoolapkDetailResult, CoolapkOperationError>
where
    F: FnOnce() -> Result<String, String>,
{
    let cache_key = coolapk_detail_cache_key(package_name);
    let cache_result = read_or_refresh_provider_response_with_provenance(
        db,
        ProviderCacheRequest {
            cache_key: &cache_key,
            provider: COOLAPK_PROVIDER_ID,
            mode,
        },
        || {
            let body = refresh_body()?;
            let source_digest = source_response_sha512(body.as_bytes());
            // Validate before caching so malformed bodies are never stored.
            parse_coolapk_detail_aid(package_name, &body)?;
            Ok(ProviderResponseRefresh {
                response_json: Value::String(body),
                source_response_sha512: vec![source_digest],
                freshness_json: json!({}),
            })
        },
    )?;
    let detail_json = serde_json::from_value(cache_result.response.response_json)?;
    Ok(CoolapkDetailResult {
        package_name: package_name.to_owned(),
        cache_key,
        detail_json,
        source: cache_result.source,
        source_response_sha512: cache_result.response.source_response_sha512,
        provenance_schema_version: cache_result.response.provenance_schema_version,
        diagnostics: cache_result.diagnostics,
    })
}

fn hex_md5(bytes: &[u8]) -> String {
    getter_core::hex_lower(Md5::digest(bytes))
}

fn decode_bcrypt_salt(encoded: &str) -> [u8; 16] {
    let mut values = Vec::with_capacity(encoded.len());
    for byte in encoded.bytes() {
        let Some(index) = BCRYPT_ALPHABET.iter().position(|item| *item == byte) else {
            return [0; 16];
        };
        values.push(index as u32);
    }
    let mut raw = [0u8; 16];
    let mut acc = 0u32;
    let mut bits = 0;
    let mut written = 0;
    for value in values {
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 && written < 16 {
            bits -= 8;
            raw[written] = ((acc >> bits) & 0xff) as u8;
            written += 1;
        }
    }
    raw
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "lua")]
    #[test]
    fn lua_coolapk_detail_and_history_parity_edge_cases() {
        // 1. status == -2 -> unavailable, empty candidates
        let missing = coolapk_detail_json("com.example", r#"{"status":-2}"#, None).unwrap();
        assert_eq!(missing["available"], false);
        assert_eq!(missing["candidates"].as_array().unwrap().len(), 0);

        // 2. Direct apkfile preferred, numeric apklength preserved
        let direct_detail = r#"{
            "data": {
                "id": 18298,
                "apkversionname": "6.9.0",
                "apkversioncode": 20260409,
                "changelog": "Fix bugs",
                "apkfile": "http://imtt.dd.qq.com/16891/apk/ABC.apk?fsname=mark.via_6.9.0.apk",
                "apklength": 2354032
            }
        }"#;
        let history = r#"{
            "data": [
                {"versionName": "6.8.0", "versionId": 1815631, "versionCode": 20260301},
                {"versionName": "6.7.0", "versionId": "1700000", "versionCode": 20260201},
                {"versionName": "   ", "versionId": 123},
                {"versionName": "6.6.0", "versionId": "  "}
            ]
        }"#;
        let env = coolapk_detail_json("mark.via", direct_detail, Some(history)).unwrap();
        assert_eq!(env["available"], true);
        let cands = env["candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 3);
        assert_eq!(cands[0]["version"], "6.9.0");
        assert_eq!(cands[0]["version_code"], 20260409);
        assert_eq!(cands[0]["changelog"], "Fix bugs");
        assert_eq!(
            cands[0]["artifacts"][0]["url"],
            "http://imtt.dd.qq.com/16891/apk/ABC.apk?fsname=mark.via_6.9.0.apk"
        );
        assert_eq!(cands[0]["artifacts"][0]["size"], 2354032);
        assert_eq!(cands[1]["version"], "6.8.0");
        assert_eq!(
            cands[1]["artifacts"][0]["url"],
            "https://api2.coolapk.com/v6/apk/downloadHistory?pn=mark.via&aid=18298&versionId=1815631&downloadFrom=coolapk"
        );
        assert_eq!(cands[2]["version"], "6.7.0");
        assert_eq!(
            cands[2]["artifacts"][0]["url"],
            "https://api2.coolapk.com/v6/apk/downloadHistory?pn=mark.via&aid=18298&versionId=1700000&downloadFrom=coolapk"
        );

        // 3. Invalid/non-http apkfile falls back to /v6/apk/download; string apklength parsed; 0 -> None
        for bad_url in [
            "",
            "   ",
            "ftp://example.com/a.apk",
            "https://example.com/a b.apk",
        ] {
            let detail = format!(
                r#"{{"data":{{"id":"42","apkversionname":"1.0","apkfile":"{bad_url}","apklength":"1024"}}}}"#
            );
            let res = coolapk_detail_json("com.example", &detail, None).unwrap();
            let art = &res["candidates"][0]["artifacts"][0];
            assert_eq!(
                art["url"],
                "https://api2.coolapk.com/v6/apk/download?pn=com.example&aid=42"
            );
            assert_eq!(art["size"], 1024);
        }
    }

    use super::*;
    use getter_providers::matches_coolapk_legacy_hub;

    #[test]
    fn token_matches_the_legacy_kotlin_vector() {
        let device = "MDAxMTIyMzM0NDU1NjY3Nzg4OTlBQUJCQ0NEREVFRkY7IDsgOyBhYTpiYjpjYzpkZDplZTpmZjsgR29vZ2xlOyBHb29nbGU7IFBpeGVsIDVhOyBTUTFELjIyMDEwNS4wMDc";
        let token = coolapk_app_token(device, 1_700_000_000);
        assert_eq!(
            token,
            "v2JDJ5JDEwJE1UY3dNREF3TURBd01BL2EwYTM4OXVHNzI2NTV5cEx4ODNCOGRDV0FsaTJXYldwTzZNLlQu"
        );
        assert!(matches_coolapk_legacy_hub(COOLAPK_LEGACY_HUB_UUID));
    }

    #[cfg(feature = "lua")]
    #[test]
    fn detail_json_lists_latest_and_history() {
        let value = coolapk_detail_json(
            "com.example",
            r#"{"status":1,"data":{"id":99,"apkversionname":"3.1","apkversioncode":31,"changelog":"now"}}"#,
            Some(r#"{"data":[{"versionName":"3.0","versionId":"7","versionCode":30}]}"#),
        )
        .unwrap();
        assert_eq!(value["candidates"][0]["version"], "3.1");
        assert_eq!(value["candidates"][1]["version"], "3.0");
        assert!(value["available"].as_bool().unwrap());
    }

    #[cfg(feature = "lua")]
    #[test]
    fn detail_json_uses_apkfile_and_keeps_history_aid() {
        let value = coolapk_detail_json(
            "mark.via",
            r#"{"data":{"id":14736,"apkversionname":"7.7.0","apkversioncode":20261222,"apkfile":"http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e","apkmd5":"d2cad5fcd25cb5f0475e0f2369302bcd","apklength":2707796}}"#,
            Some(r#"{"data":[{"versionName":"7.6.0","versionId":"7","versionCode":20261201}]}"#),
        )
        .unwrap();
        let latest = &value["candidates"][0]["artifacts"][0];
        assert_eq!(
            latest["url"],
            "http://imtt.dd.qq.com/sjy/apk/D2CA.apk?fsname=mark.via_7.7.0.apk&csr=db5e"
        );
        assert_eq!(latest["size"], 2_707_796);
        assert!(latest["sha256"].is_null());
        assert_eq!(
            value["candidates"][1]["artifacts"][0]["url"],
            "https://api2.coolapk.com/v6/apk/downloadHistory?pn=mark.via&aid=14736&versionId=7&downloadFrom=coolapk"
        );
    }

    #[cfg(feature = "lua")]
    #[test]
    fn detail_cache_round_trips_body_and_records_provenance() {
        let db = CacheDb::open_in_memory().unwrap();
        let body = r#"{"status":1,"data":{"id":99,"apkversionname":"3.1","apkversioncode":31}}"#;
        let first = read_or_refresh_coolapk_detail(
            &db,
            "com.example",
            ProviderCacheMode::UseCached,
            || Ok(body.to_owned()),
        )
        .unwrap();
        assert_eq!(first.source, ProviderCacheSource::Refreshed);
        assert_eq!(first.detail_json, body);
        assert_eq!(first.source_response_sha512.len(), 1);
        assert_eq!(
            first.provenance_schema_version.as_deref(),
            Some(crate::provider_cache::PROVIDER_RESPONSE_PROVENANCE_SCHEMA_V1)
        );

        let second = read_or_refresh_coolapk_detail(
            &db,
            "com.example",
            ProviderCacheMode::UseCached,
            || panic!("cache hit must not refresh"),
        )
        .unwrap();
        assert_eq!(second.source, ProviderCacheSource::Cache);
        assert_eq!(second.detail_json, body);
        assert_eq!(
            coolapk_detail_url("com.example"),
            "https://api2.coolapk.com/v6/apk/detail?id=com.example"
        );
    }

    #[cfg(feature = "lua")]
    #[test]
    fn detail_cache_rejects_malformed_bodies() {
        let db = CacheDb::open_in_memory().unwrap();
        let error = read_or_refresh_coolapk_detail(
            &db,
            "com.example",
            ProviderCacheMode::UseCached,
            || Ok("<html>blocked</html>".to_owned()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("refresh failed"), "{error}");
    }

    #[test]
    fn live_detail_requires_a_grant_before_http() {
        let temp = tempfile::tempdir().unwrap();
        let error = UreqCoolapkTransport::default()
            .fetch_detail_with_grants(temp.path(), "com.example")
            .unwrap_err();
        assert!(error.contains("permission required"));
        assert!(error.contains("source:coolapk"));
        assert!(error.contains("network:host:api2.coolapk.com"));
    }

    #[test]
    fn v3_token_matches_reference_vectors_and_probes_invalid_salts() {
        let device = "synthetic-test-device";
        assert_eq!(
            coolapk_app_token_v3(device, 1_770_000_001).unwrap(),
            "v3JDJ5JDA0JE5qazRNREJsT0RFdk1tTmtOREpqTXVZM2RqdmxNajhwcEZ1ZzRuWmc1cEJjNjB4MHBVTEJP"
        );
        // 1770000009 derives a salt with '+', so the signer probes forward to
        // 1770000010, matching the Python reference implementation.
        assert_eq!(
            coolapk_app_token_v3(device, 1_770_000_009).unwrap(),
            coolapk_app_token_v3(device, 1_770_000_010).unwrap()
        );
        assert_eq!(
            coolapk_app_token_v3(device, 1_770_000_010).unwrap(),
            "v3JDJ5JDA0JE5qazRNREJsT0dFdk1qZzFaV1V5T09SdmRHL0x2U3dWZXRLdEdERVpFaXpvWG1oL21yZG8y"
        );
        let token = coolapk_app_token_v3(device, 1_770_000_001).unwrap();
        let decoded = String::from_utf8(
            STANDARD_NO_PAD
                .decode(token.strip_prefix("v3").unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(decoded.starts_with("$2y$04$"), "{decoded}");
    }

    #[test]
    fn v3_token_falls_back_to_discarding_noncanonical_salt_bits() {
        let device = "test-device";
        let blob = STANDARD.decode(COOLAPK_V3_AUTH_BLOB_B64.trim()).unwrap();
        // None of 1766037531..=1766037546 derives a canonical salt; most are
        // rejected only because the last character has nonzero trailing bits.
        for offset in 0..=15 {
            assert!(
                coolapk_app_token_v3_at(&blob, device, 1_766_037_531 + offset, false).is_err(),
                "offset {offset}"
            );
        }
        assert!(coolapk_app_token_v3_at(&blob, device, 1_766_037_531, false)
            .unwrap_err()
            .contains("Invalid last symbol"));
        // Expected value from the Python reference, which discards those bits.
        assert_eq!(
            coolapk_app_token_v3(device, 1_766_037_531).unwrap(),
            "v3JDJ5JDA0JE5qazBNems0TVdJdk1qSTVOREl4WXU0dUdNRXNqS2tDWllZZVFkZjhSbk1lZXRaN1Z5b3l5"
        );

        // 1770000005 also derives a noncanonical salt, but 1770000009 derives a
        // canonical one. Keep the token the strict probe previously produced.
        assert_eq!(
            coolapk_app_token_v3(device, 1_770_000_005).unwrap(),
            "v3JDJ5JDA0JE5qazRNREJsT0RrdllqVTNZekF3T08zcGtHMU1FUWZMQlNubEhZMVBWN0lPY1ZaNW5jYlRL"
        );
        // 1770000001 already derives a canonical salt.
        assert_eq!(
            coolapk_app_token_v3(device, 1_770_000_001).unwrap(),
            "v3JDJ5JDA0JE5qazRNREJsT0RFdk1XSXlNVEJtTmVWTjlVWGo2RVdHOUh4L3kyZW0uU0ZtOWltQkdaRkZX"
        );
    }

    #[test]
    fn v3_headers_use_coolmarket_16_and_reversed_device_code() {
        let raw = "0123456789abcdef; ; ; ; Xiaomi; Xiaomi; 23113RKC6C; UKQ1.230804.001; ";
        let device = reverse_base64_device_code(raw);
        let plain = STANDARD_NO_PAD.encode(raw.as_bytes());
        assert_eq!(device, plain.chars().rev().collect::<String>());
        assert_ne!(device, plain);
        assert_eq!(legacy_v2_device_code(&device), plain);
        let generated = generate_coolapk_guest_device_code();
        let decoded_reversed: String = generated.chars().rev().collect();
        let padding = (4 - decoded_reversed.len() % 4) % 4;
        let decoded = STANDARD
            .decode(format!("{decoded_reversed}{}", "=".repeat(padding)))
            .unwrap();
        let decoded = String::from_utf8(decoded).unwrap();
        assert!(decoded.ends_with("; ; ; ; Xiaomi; Xiaomi; 23113RKC6C; UKQ1.230804.001; "));

        let headers: std::collections::HashMap<_, _> =
            coolapk_headers_v3(&device, "v3token").into_iter().collect();
        assert_eq!(headers["X-App-Version"], "16.6.5");
        assert_eq!(headers["X-App-Code"], "2610162");
        assert_eq!(headers["X-App-Supported"], "2610162");
        assert_eq!(headers["X-Api-Version"], "16");
        assert_eq!(headers["X-Requested-With"], "XMLHttpRequest");
        assert_eq!(headers["X-App-Device"], device);
        assert_eq!(headers["X-App-Token"], "v3token");
        assert!(headers["User-Agent"].contains("+CoolMarket/16.6.5-2610162-universal"));
    }

    #[test]
    fn token_rejection_triggers_v2_fallback_but_missing_package_does_not() {
        // Observed bodies on api2.coolapk.com, 2026-12-26 (HTTP 200).
        assert!(coolapk_token_rejected(
            200,
            r#"{"status":1031,"error":null,"message":"请求未验证"}"#
        ));
        assert!(coolapk_token_rejected(
            200,
            r#"{"status":1032,"error":null,"message":"请求验证错误"}"#
        ));
        assert!(coolapk_token_rejected(
            200,
            r#"{"status":1030,"error":null,"message":"请求方式错误(1)"}"#
        ));
        assert!(coolapk_token_rejected(401, ""));
        assert!(coolapk_token_rejected(403, ""));
        assert!(!coolapk_token_rejected(
            200,
            r#"{"status":-2,"error":-2,"message":"应用不存在","messageStatus":-2}"#
        ));
        assert!(!coolapk_token_rejected(
            200,
            r#"{"data":{"id":14736,"apkversionname":"7.7.0"}}"#
        ));
        assert!(!coolapk_token_rejected(500, ""));
        assert!(!coolapk_token_rejected(567, "blocked"));
    }

    #[test]
    fn guest_device_identity_is_persisted_reused_and_resettable() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        let path = coolapk_device_identity_path(data_dir);
        assert!(path.ends_with("var/lib/getter/coolapk/device-id"));
        assert!(!reset_coolapk_device_identity(Some(data_dir)).unwrap());

        let first = coolapk_guest_device_identity(Some(data_dir)).unwrap();
        assert!(path.is_file());
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), first);
        let second = coolapk_guest_device_identity(Some(data_dir)).unwrap();
        assert_eq!(first, second);

        assert!(reset_coolapk_device_identity(Some(data_dir)).unwrap());
        assert!(!path.exists());
        let third = coolapk_guest_device_identity(Some(data_dir)).unwrap();
        assert_ne!(first, third);
        assert_eq!(
            coolapk_guest_device_identity(Some(data_dir)).unwrap(),
            third
        );

        // A corrupt stored value is replaced.
        std::fs::write(&path, "not a device code!\n").unwrap();
        let replaced = coolapk_guest_device_identity(Some(data_dir)).unwrap();
        assert_ne!(replaced, "not a device code!");
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), replaced);
    }

    #[test]
    fn guest_device_identity_without_data_dir_stays_in_memory() {
        let cwd_before = std::fs::read_dir(".").unwrap().count();
        let first = coolapk_guest_device_identity(None).unwrap();
        assert_eq!(coolapk_guest_device_identity(None).unwrap(), first);
        reset_coolapk_device_identity(None).unwrap();
        let regenerated = coolapk_guest_device_identity(None).unwrap();
        assert_eq!(coolapk_guest_device_identity(None).unwrap(), regenerated);
        assert_eq!(std::fs::read_dir(".").unwrap().count(), cwd_before);
        assert!(!Path::new("var/lib/getter/coolapk/device-id").exists());
    }

    #[cfg(feature = "lua")]
    #[test]
    fn history_cache_round_trips_and_rejects_error_bodies() {
        let db = CacheDb::open_in_memory().unwrap();
        let body =
            r#"{"data":[{"versionName":"7.3.3","versionId":1815631,"versionCode":20260823}]}"#;
        let first = read_or_refresh_coolapk_history(
            &db,
            "mark.via",
            "14736",
            ProviderCacheMode::UseCached,
            || Ok(body.to_owned()),
        )
        .unwrap();
        assert_eq!(first.source, ProviderCacheSource::Refreshed);
        assert_eq!(first.history_json, body);
        assert_eq!(first.source_response_sha512.len(), 1);
        assert_eq!(
            first.cache_key,
            "coolapk:coolapk-history-v1:history:https://api2.coolapk.com:mark.via:14736"
        );
        let second = read_or_refresh_coolapk_history(
            &db,
            "mark.via",
            "14736",
            ProviderCacheMode::UseCached,
            || panic!("cache hit must not refresh"),
        )
        .unwrap();
        assert_eq!(second.source, ProviderCacheSource::Cache);

        let miss = read_or_refresh_coolapk_history(
            &db,
            "mark.via",
            "1",
            ProviderCacheMode::CacheOnly,
            || panic!("cache-only must not refresh"),
        )
        .unwrap_err();
        assert!(miss.to_string().contains("cache-only miss"), "{miss}");

        let rejected = read_or_refresh_coolapk_history(
            &db,
            "other.app",
            "2",
            ProviderCacheMode::UseCached,
            || Ok(r#"{"status":1031,"message":"请求未验证"}"#.to_owned()),
        )
        .unwrap_err();
        assert!(rejected.to_string().contains("1031"), "{rejected}");
        assert_eq!(
            coolapk_history_url("14736"),
            "https://api2.coolapk.com/v6/apk/downloadVersionList?id=14736"
        );
    }
}
