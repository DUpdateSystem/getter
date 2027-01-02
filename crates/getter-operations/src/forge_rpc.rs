//! JSON-RPC endpoints that move forge URL recognition, repository existence
//! probes, and Windows self-update lookup out of UpgradeAll's Dart code.
//!
//! Policy (URL recognition, probe URLs, status mapping, installer selection)
//! lives in `luaclass.forge_url` and `luaclass.self_update`. This module only
//! runs those modules and performs HTTP requests and file writes through
//! getter's configured agent and mirror expansion.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for releases JSON, SHA256SUMS and the installer download.
const MAX_FETCH_BYTES: u64 = 512 * 1024 * 1024;

/// Architectures accepted by `self.windows_installer`. The value becomes part
/// of a file name, so only plain identifier characters are allowed.
fn valid_arch(arch: &str) -> bool {
    !arch.is_empty()
        && arch.len() <= 32
        && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A probe URL must be `https://host[:port]/...` with no userinfo, so a
/// caller-supplied host cannot smuggle credentials or change the authority.
fn probe_url_is_plain_https(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if rest.bytes().any(|b| b <= 0x20 || b == b'\\') {
        return false;
    }
    url.parse::<ureq::http::Uri>()
        .ok()
        .and_then(|uri| uri.host().map(|host| !host.is_empty()))
        .unwrap_or(false)
}

const MAX_PROBE_REDIRECTS: usize = 5;

fn probe_get(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    user_agent: &str,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    agent
        .get(url)
        .header("Accept", accept)
        .header("User-Agent", user_agent)
        .config()
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .call()
}

/// Resolves a redirect `Location` (absolute, scheme-relative or path) against
/// the current probe URL.
fn resolve_probe_redirect(current: &str, location: &str) -> Option<String> {
    let location = location.trim();
    if location.is_empty() || location.bytes().any(|b| b <= 0x20) {
        return None;
    }
    if location.starts_with("https://") || location.starts_with("http://") {
        return Some(location.to_owned());
    }
    let rest = current.strip_prefix("https://")?;
    let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let base = format!("https://{}", &rest[..authority_len]);
    if let Some(scheme_relative) = location.strip_prefix("//") {
        return Some(format!("https://{scheme_relative}"));
    }
    if location.contains("://") {
        return None;
    }
    if let Some(path) = location.strip_prefix('/') {
        return Some(format!("{base}/{path}"));
    }
    if location.starts_with('?') {
        let path = &rest[authority_len..];
        let path = path.split(['?', '#']).next().unwrap_or("");
        return Some(format!("{base}{path}{location}"));
    }
    None
}

fn https_origin(url: &str) -> Option<(String, u16)> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    if uri.scheme_str() != Some("https") {
        return None;
    }
    let host = uri.host()?.trim_matches(['[', ']']).to_ascii_lowercase();
    Some((host, uri.port_u16().unwrap_or(443)))
}

fn same_https_origin(a: &str, b: &str) -> bool {
    match (https_origin(a), https_origin(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn rpc_result(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }).to_string()
}

fn string_param(params: &Value, key: &str) -> Option<String> {
    params.get(key).and_then(Value::as_str).map(str::to_owned)
}

pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let value: Value = serde_json::from_str(request).unwrap_or(Value::Null);
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let params = value.get("params").cloned().unwrap_or(json!({}));
    match method {
        "autogen.parse_url" => {
            let Some(url) = string_param(&params, "url") else {
                return rpc_error(id, -32602, "missing string param 'url'");
            };
            match lua_policy::parse_url(&url) {
                Ok(parsed) => rpc_result(id, json!({ "parsed": parsed })),
                Err(err) => rpc_error(id, -32603, &err),
            }
        }
        "package.resolve_input" => {
            let text = string_param(&params, "text")
                .or_else(|| string_param(&params, "input"))
                .unwrap_or_default();
            match lua_policy::guess_package_input(&text) {
                Ok(guess) => rpc_result(id, json!({ "resolution": guess })),
                Err(err) => rpc_error(id, -32603, &err),
            }
        }
        "autogen.check_repository" => {
            let spec = json!({
                "forge": string_param(&params, "forge"),
                "owner": string_param(&params, "owner"),
                "repository": string_param(&params, "repository"),
                "host": string_param(&params, "host"),
                "project": string_param(&params, "project"),
            });
            match check_repository(data_dir, &spec) {
                Ok(result) => rpc_result(id, result),
                Err(err) => rpc_error(id, -32603, &err),
            }
        }
        "self.windows_installer" => {
            let Some(arch) = string_param(&params, "arch").filter(|a| !a.trim().is_empty()) else {
                return rpc_error(id, -32602, "missing string param 'arch'");
            };
            if !valid_arch(arch.trim()) {
                return rpc_error(
                    id,
                    -32602,
                    "'arch' must be 1-32 ASCII letters, digits or '_'",
                );
            }
            if params
                .get("destination")
                .is_some_and(|value| !value.is_null())
            {
                return rpc_error(
                    id,
                    -32602,
                    "'destination' is not supported; the installer is written to a new temporary directory",
                );
            }
            match windows_installer(data_dir, arch.trim()) {
                Ok(result) => rpc_result(id, result),
                Err(err) => rpc_error(id, -32603, &err),
            }
        }
        other => rpc_error(id, -32601, &format!("unknown method '{other}'")),
    }
}

fn check_repository(data_dir: &Path, spec: &Value) -> Result<Value, String> {
    let probe = lua_policy::probe_request(spec)?;
    if probe.get("skip").and_then(Value::as_bool) == Some(true) {
        return Ok(json!({ "status": "exists" }));
    }
    if probe.get("invalid").and_then(Value::as_bool) == Some(true) {
        return Ok(json!({ "status": "invalid_input" }));
    }
    let url = probe
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "luaclass.forge_url.probe_request returned no url".to_owned())?
        .to_owned();
    if !probe_url_is_plain_https(&url) {
        return Ok(
            json!({ "status": "invalid_input", "detail": "probe host is not a plain https host" }),
        );
    }
    let accept = probe
        .get("accept")
        .and_then(Value::as_str)
        .unwrap_or("application/json")
        .to_owned();
    let user_agent = probe
        .get("user_agent")
        .and_then(Value::as_str)
        .unwrap_or("UpgradeAll-Autogen")
        .to_owned();
    let agent = crate::http_agent::getter_http_agent_for_data_dir(data_dir, Some(PROBE_TIMEOUT))
        .map_err(|err| err.to_string())?;
    // Follow a bounded number of redirects only while they stay on the same
    // origin (GitHub answers 301 for renamed repositories), so a forge cannot
    // redirect the probe to another host.
    let mut current = url.clone();
    let mut response = probe_get(&agent, &current, &accept, &user_agent);
    for _ in 0..MAX_PROBE_REDIRECTS {
        let Ok(resp) = &response else { break };
        if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            break;
        }
        let Some(location) = resp
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
        else {
            break;
        };
        let Some(next) = resolve_probe_redirect(&current, location) else {
            break;
        };
        if !probe_url_is_plain_https(&next) || !same_https_origin(&current, &next) {
            break;
        }
        current = next;
        response = probe_get(&agent, &current, &accept, &user_agent);
    }
    match response {
        Ok(response) => {
            let code = response.status().as_u16();
            let status = lua_policy::probe_status(code)?;
            let mut out = json!({ "status": status, "http_status": code, "url": url });
            if status == "network_error" {
                out["detail"] = json!(format!("HTTP {code}"));
            }
            Ok(out)
        }
        Err(err) => {
            let detail = err.to_string();
            let detail = if detail.to_ascii_lowercase().contains("timed out")
                || detail.to_ascii_lowercase().contains("timeout")
            {
                "timeout".to_owned()
            } else {
                detail
            };
            Ok(json!({ "status": "network_error", "detail": detail, "url": url }))
        }
    }
}

fn fetch_bytes(
    agent: &ureq::Agent,
    data_dir: &Path,
    url: &str,
    accept: Option<&str>,
) -> Result<Vec<u8>, String> {
    let cfg =
        crate::config::load_runtime_effective_config(data_dir).map_err(|err| err.to_string())?;
    // Mirror selection matches the package downloader: URLs marked direct-only
    // skip mirror expansion, otherwise GitHub mirrors are tried first.
    let mut candidates = if crate::download_direct_only(data_dir, url) {
        vec![url.to_owned()]
    } else {
        crate::download::expand_download_urls(url, &cfg)
    };
    if candidates.is_empty() {
        candidates.push(url.to_owned());
    }
    // Same rule as package downloads: never contact a GitHub mirror host
    // without its `network:host:<mirror_host>` grant.
    let (candidates, _skipped) =
        crate::download::filter_github_mirror_candidates_by_permission(data_dir, url, candidates);
    let mut last_error = String::new();
    for candidate in candidates {
        let mut request = agent.get(&candidate).header("User-Agent", "UpgradeAll");
        if let Some(accept) = accept {
            request = request.header("Accept", accept);
        }
        match request.call() {
            Ok(mut response) if response.status().as_u16() == 200 => {
                let mut body = Vec::new();
                response
                    .body_mut()
                    .as_reader()
                    .take(MAX_FETCH_BYTES + 1)
                    .read_to_end(&mut body)
                    .map_err(|err| err.to_string())?;
                if body.len() as u64 > MAX_FETCH_BYTES {
                    last_error = format!("response larger than {MAX_FETCH_BYTES} bytes");
                    continue;
                }
                return Ok(body);
            }
            Ok(response) => last_error = format!("HTTP {}", response.status().as_u16()),
            Err(err) => last_error = err.to_string(),
        }
    }
    Err(format!("{last_error} ({url})"))
}

/// Creates a fresh private directory for the installer. `create_dir` fails if
/// the path already exists (including as a symlink), so a pre-created path in
/// the shared temp directory cannot redirect the write.
fn create_private_installer_dir() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let mut last_error = String::new();
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = base.join(format!(
            "upgradeall-install-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) => last_error = err.to_string(),
        }
    }
    Err(format!(
        "failed to create installer directory: {last_error}"
    ))
}

/// Age after which a previous self-update directory is considered stale. The
/// installer runs after the app exits, so recent directories are kept.
const STALE_INSTALLER_DIR_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Removes `upgradeall-install-*` directories in the temp directory that are
/// older than [`STALE_INSTALLER_DIR_AGE`]. Symlinks are ignored.
fn remove_stale_installer_dirs() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("upgradeall-install-") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > STALE_INSTALLER_DIR_AGE);
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn windows_installer(data_dir: &Path, arch: &str) -> Result<Value, String> {
    if !valid_arch(arch) {
        return Err("arch must be 1-32 ASCII letters, digits or '_'".to_owned());
    }
    let releases_url = lua_policy::self_update_releases_url()?;
    let agent =
        crate::http_agent::getter_http_agent_for_data_dir(data_dir, Some(Duration::from_secs(60)))
            .map_err(|err| err.to_string())?;
    let body = fetch_bytes(
        &agent,
        data_dir,
        &releases_url,
        Some("application/vnd.github+json"),
    )
    .map_err(|err| format!("failed to list UpgradeAll releases: {err}"))?;
    let releases: Value = serde_json::from_slice(&body).map_err(|err| err.to_string())?;
    let selection = lua_policy::select_windows_installer(&releases, arch)?;
    let Some(selection) = selection else {
        let asset = lua_policy::windows_installer_asset_name(arch)?;
        return Err(format!("No {asset} in the latest releases"));
    };
    let asset_name = selection["asset_name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let installer_url = selection["installer_url"]
        .as_str()
        .ok_or_else(|| "selected installer has no download URL".to_owned())?
        .to_owned();
    if asset_name.is_empty()
        || asset_name.contains(['/', '\\', ':'])
        || asset_name == "."
        || asset_name == ".."
        || Path::new(&asset_name).components().count() != 1
    {
        return Err("installer asset name is not a plain file name".to_owned());
    }
    remove_stale_installer_dirs();
    let dir = create_private_installer_dir()?;
    let target = dir.join(&asset_name);
    let installer = fetch_bytes(&agent, data_dir, &installer_url, None)
        .map_err(|err| format!("failed to download {asset_name}: {err}"))?;
    std::fs::write(&target, &installer).map_err(|err| err.to_string())?;

    let mut expected = selection
        .get("digest")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(sums_url) = selection.get("sums_url").and_then(Value::as_str) {
        if let Ok(sums) = fetch_bytes(&agent, data_dir, sums_url, None) {
            let sums = String::from_utf8_lossy(&sums).into_owned();
            if let Some(found) = lua_policy::sha256_from_sums(&sums, &asset_name)? {
                expected = Some(found);
            }
        }
    }
    let verified = verify_installer(&installer, expected.as_deref());
    if !verified {
        let _ = std::fs::remove_file(&target);
        return Err("The downloaded installer failed verification".to_owned());
    }
    Ok(json!({
        "path": target.to_string_lossy(),
        "asset_name": asset_name,
        "installer_url": installer_url,
        "sha256": expected,
    }))
}

fn verify_installer(bytes: &[u8], expected: Option<&str>) -> bool {
    use sha2::Digest;
    if bytes.len() < 2 || bytes[0] != 0x4d || bytes[1] != 0x5a {
        return false;
    }
    let expected = expected.map(str::trim).unwrap_or("").to_ascii_lowercase();
    if expected.len() != 64 {
        // Dart treated a missing checksum as "noChecksum", which is not verified.
        return false;
    }
    let actual = sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    actual == expected
}

#[cfg(feature = "lua")]
mod lua_policy {
    use mlua::{Lua, Table, Value as LuaValue};
    use serde_json::{Map, Value};

    const FORGE_URL: &str = include_str!("../../getter-core/src/luaclass/forge_url.lua");
    const SELF_UPDATE: &str = include_str!("../../getter-core/src/luaclass/self_update.lua");

    fn load(module: &str) -> Result<(Lua, Table), String> {
        let source = match module {
            "forge_url" => FORGE_URL,
            _ => SELF_UPDATE,
        };
        let lua = Lua::new();
        let table: Table = lua
            .load(source)
            .set_name(module)
            .eval()
            .map_err(|err| err.to_string())?;
        Ok((lua, table))
    }

    fn json_to_lua(lua: &Lua, value: &Value) -> Result<LuaValue, String> {
        Ok(match value {
            Value::Null => LuaValue::Nil,
            Value::Bool(b) => LuaValue::Boolean(*b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    mlua::Integer::try_from(i)
                        .map(LuaValue::Integer)
                        .unwrap_or(LuaValue::Number(i as f64))
                } else {
                    LuaValue::Number(n.as_f64().unwrap_or_default())
                }
            }
            Value::String(s) => LuaValue::String(lua.create_string(s).map_err(|e| e.to_string())?),
            Value::Array(items) => {
                let table = lua.create_table().map_err(|e| e.to_string())?;
                for (index, item) in items.iter().enumerate() {
                    table
                        .raw_set(index + 1, json_to_lua(lua, item)?)
                        .map_err(|e| e.to_string())?;
                }
                LuaValue::Table(table)
            }
            Value::Object(map) => {
                let table = lua.create_table().map_err(|e| e.to_string())?;
                for (key, item) in map {
                    if !item.is_null() {
                        table
                            .raw_set(key.as_str(), json_to_lua(lua, item)?)
                            .map_err(|e| e.to_string())?;
                    }
                }
                LuaValue::Table(table)
            }
        })
    }

    fn lua_to_json(value: LuaValue, depth: usize) -> Result<Value, String> {
        if depth > 64 {
            return Err("Lua value nested too deeply".to_owned());
        }
        Ok(match value {
            LuaValue::Nil => Value::Null,
            LuaValue::Boolean(b) => Value::Bool(b),
            LuaValue::Integer(i) => Value::from(i),
            LuaValue::Number(n) => serde_json::Number::from_f64(n)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            LuaValue::String(s) => Value::String(s.to_string_lossy()),
            LuaValue::Table(table) => {
                let len = table.raw_len();
                let mut is_array = len > 0;
                let mut count = 0usize;
                for pair in table.clone().pairs::<LuaValue, LuaValue>() {
                    let (key, _) = pair.map_err(|e| e.to_string())?;
                    count += 1;
                    if !matches!(key, LuaValue::Integer(i) if i >= 1 && (i as usize) <= len) {
                        is_array = false;
                    }
                }
                if count == 0 {
                    // An empty Lua table is an empty object; callers treat null/empty alike.
                    return Ok(Value::Null);
                }
                if is_array && count == len {
                    let mut items = Vec::with_capacity(len);
                    for index in 1..=len {
                        let item: LuaValue = table.raw_get(index).map_err(|e| e.to_string())?;
                        items.push(lua_to_json(item, depth + 1)?);
                    }
                    Value::Array(items)
                } else {
                    let mut map = Map::new();
                    for pair in table.pairs::<LuaValue, LuaValue>() {
                        let (key, item) = pair.map_err(|e| e.to_string())?;
                        let key = match key {
                            LuaValue::String(s) => s.to_string_lossy(),
                            LuaValue::Integer(i) => i.to_string(),
                            other => format!("{other:?}"),
                        };
                        map.insert(key, lua_to_json(item, depth + 1)?);
                    }
                    Value::Object(map)
                }
            }
            _ => Value::Null,
        })
    }

    fn call1(module: &str, function: &str, arg: Value) -> Result<Value, String> {
        let (lua, table) = load(module)?;
        let f: mlua::Function = table.get(function).map_err(|err| err.to_string())?;
        let arg = json_to_lua(&lua, &arg)?;
        let result: LuaValue = f.call(arg).map_err(|err| err.to_string())?;
        lua_to_json(result, 0)
    }

    fn call2(module: &str, function: &str, a: Value, b: &str) -> Result<Value, String> {
        let (lua, table) = load(module)?;
        let f: mlua::Function = table.get(function).map_err(|err| err.to_string())?;
        let a = json_to_lua(&lua, &a)?;
        let result: LuaValue = f.call((a, b)).map_err(|err| err.to_string())?;
        lua_to_json(result, 0)
    }

    pub fn parse_url(url: &str) -> Result<Value, String> {
        call1("forge_url", "parse", Value::String(url.to_owned()))
    }

    pub fn guess_package_input(text: &str) -> Result<Value, String> {
        call1(
            "forge_url",
            "guess_package_input",
            Value::String(text.to_owned()),
        )
    }

    pub fn probe_request(spec: &Value) -> Result<Value, String> {
        call1("forge_url", "probe_request", spec.clone())
    }

    pub fn probe_status(code: u16) -> Result<String, String> {
        call1("forge_url", "probe_status", Value::from(code))?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "probe_status returned no status".to_owned())
    }

    pub fn self_update_releases_url() -> Result<String, String> {
        let (_, table) = load("self_update")?;
        table.get("releases_url").map_err(|err| err.to_string())
    }

    pub fn windows_installer_asset_name(arch: &str) -> Result<String, String> {
        call1(
            "self_update",
            "windows_installer_asset_name",
            Value::String(arch.to_owned()),
        )?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "windows_installer_asset_name returned no name".to_owned())
    }

    pub fn select_windows_installer(releases: &Value, arch: &str) -> Result<Option<Value>, String> {
        let value = call2(
            "self_update",
            "select_windows_installer",
            releases.clone(),
            arch,
        )?;
        Ok(value.is_object().then_some(value))
    }

    pub fn sha256_from_sums(sums: &str, asset_name: &str) -> Result<Option<String>, String> {
        let result = call2(
            "self_update",
            "sha256_from_sums",
            Value::String(sums.to_owned()),
            asset_name,
        )?;
        Ok(result.as_str().map(str::to_owned))
    }
}

#[cfg(not(feature = "lua"))]
mod lua_policy {
    use serde_json::Value;

    const NO_LUA: &str = "this operation requires getter built with the 'lua' feature";

    pub fn parse_url(_: &str) -> Result<Value, String> {
        Err(NO_LUA.to_owned())
    }
    pub fn guess_package_input(_: &str) -> Result<Value, String> {
        Err(NO_LUA.to_owned())
    }
    pub fn probe_request(_: &Value) -> Result<Value, String> {
        Err(NO_LUA.to_owned())
    }
    pub fn probe_status(_: u16) -> Result<String, String> {
        Err(NO_LUA.to_owned())
    }
    pub fn self_update_releases_url() -> Result<String, String> {
        Err(NO_LUA.to_owned())
    }
    pub fn windows_installer_asset_name(_: &str) -> Result<String, String> {
        Err(NO_LUA.to_owned())
    }
    pub fn select_windows_installer(_: &Value, _: &str) -> Result<Option<Value>, String> {
        Err(NO_LUA.to_owned())
    }
    pub fn sha256_from_sums(_: &str, _: &str) -> Result<Option<String>, String> {
        Err(NO_LUA.to_owned())
    }
}

#[cfg(all(test, feature = "lua"))]
mod tests {
    use super::*;

    fn rpc(method: &str, params: Value) -> Value {
        let dir = std::env::temp_dir();
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        serde_json::from_str(&crate::handle_json_rpc_at(&dir, &request.to_string())).unwrap()
    }

    #[test]
    fn parse_url_matches_dart_forge_cases() {
        let cases = [
            (
                "https://github.com/DUpdateSystem/UpgradeAll/releases",
                "github",
                "DUpdateSystem",
                "UpgradeAll",
            ),
            (
                "git@github.com:DUpdateSystem/UpgradeAll.git",
                "github",
                "DUpdateSystem",
                "UpgradeAll",
            ),
            (
                "https://gitlab.com/group/subgroup/app/-/releases",
                "gitlab",
                "group/subgroup",
                "app",
            ),
            (
                "https://codeberg.org/forgejo/forgejo",
                "codeberg",
                "forgejo",
                "forgejo",
            ),
            (
                "https://dev.azure.com/myorg/myproj/_git/myrepo",
                "azure_devops",
                "myorg",
                "myrepo",
            ),
            (
                "https://sourceforge.net/projects/keepass/files",
                "sourceforge",
                "keepass",
                "keepass",
            ),
            (
                "git@git.company.internal:team/service.git",
                "git",
                "team",
                "service",
            ),
        ];
        for (url, forge, owner, repo) in cases {
            let response = rpc("autogen.parse_url", json!({ "url": url }));
            let parsed = &response["result"]["parsed"];
            assert_eq!(parsed["forge"], forge, "{url}: {response}");
            assert_eq!(parsed["owner"], owner, "{url}: {response}");
            assert_eq!(parsed["repository"], repo, "{url}: {response}");
        }
        let response = rpc(
            "autogen.parse_url",
            json!({ "url": "https://github.com/onlyowner" }),
        );
        assert!(response["result"]["parsed"].is_null(), "{response}");
        let response = rpc("autogen.parse_url", json!({}));
        assert_eq!(response["error"]["code"], -32602);
    }

    #[test]
    fn resolve_input_matches_dart_guess() {
        let response = rpc(
            "package.resolve_input",
            json!({ "text": "github.com/a/b/releases" }),
        );
        assert_eq!(
            response["result"]["resolution"]["package_id"], "github/a/b",
            "{response}"
        );
        let response = rpc(
            "package.resolve_input",
            json!({ "text": "android/app/org.fdroid.fdroid" }),
        );
        assert_eq!(
            response["result"]["resolution"]["provider_id"], "package_id",
            "{response}"
        );
        let response = rpc("package.resolve_input", json!({ "text": "plain" }));
        assert!(response["result"]["resolution"].is_null(), "{response}");
    }

    #[test]
    fn check_repository_short_circuits_without_network() {
        let response = rpc(
            "autogen.check_repository",
            json!({ "forge": "git", "owner": "team", "repository": "service" }),
        );
        assert_eq!(response["result"]["status"], "exists", "{response}");
        let response = rpc(
            "autogen.check_repository",
            json!({ "forge": "github", "owner": "", "repository": "x" }),
        );
        assert_eq!(response["result"]["status"], "invalid_input", "{response}");
    }

    #[test]
    fn probe_request_encodes_like_dart() {
        let probe = lua_policy::probe_request(&json!({
            "forge": "gitlab", "owner": "grp/sub", "repository": "app"
        }))
        .unwrap();
        assert_eq!(
            probe["url"],
            "https://gitlab.com/api/v4/projects/grp%2Fsub%2Fapp"
        );
        let probe = lua_policy::probe_request(&json!({
            "forge": "azure_devops", "owner": "myorg", "repository": "myrepo", "project": "myproj"
        }))
        .unwrap();
        assert_eq!(
            probe["url"],
            "https://dev.azure.com/myorg/myproj/_apis/git/repositories/myrepo?api-version=7.1"
        );
        assert_eq!(lua_policy::probe_status(204).unwrap(), "exists");
        assert_eq!(lua_policy::probe_status(410).unwrap(), "not_found");
        assert_eq!(lua_policy::probe_status(403).unwrap(), "network_error");
    }

    #[test]
    fn self_update_selection_skips_drafts_and_reads_sums() {
        let releases = json!([
            { "draft": true, "assets": [{ "name": "UpgradeAll-windows-x86_64.exe", "browser_download_url": "draft" }] },
            { "draft": false, "assets": [{ "name": "other.zip", "browser_download_url": "z" }] },
            { "draft": false, "assets": [
                { "name": "SHA256SUMS", "browser_download_url": "https://example/SHA256SUMS" },
                { "name": "UpgradeAll-windows-x86_64.exe", "browser_download_url": "https://example/i.exe", "digest": "sha256:ABCD" }
            ] }
        ]);
        let selected = lua_policy::select_windows_installer(&releases, "x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(selected["installer_url"], "https://example/i.exe");
        assert_eq!(selected["sums_url"], "https://example/SHA256SUMS");
        assert_eq!(selected["digest"], "ABCD");
        assert!(lua_policy::select_windows_installer(&releases, "arm64")
            .unwrap()
            .is_none());

        let hex = "A".repeat(64);
        let sums = format!(
            "{}  other.exe\n\\{} *./UpgradeAll-windows-x86_64.exe\r\n",
            "b".repeat(64),
            hex
        );
        assert_eq!(
            lua_policy::sha256_from_sums(&sums, "UpgradeAll-windows-x86_64.exe").unwrap(),
            Some("a".repeat(64))
        );
    }

    #[test]
    fn installer_verification_requires_mz_and_matching_checksum() {
        use sha2::Digest;
        let bytes = b"MZ fake installer";
        let hex = sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(verify_installer(bytes, Some(&hex.to_uppercase())));
        assert!(!verify_installer(bytes, Some(&"0".repeat(64))));
        assert!(!verify_installer(bytes, None));
        assert!(!verify_installer(b"no", Some(&hex)));
    }

    #[test]
    fn arch_and_destination_are_restricted() {
        for arch in ["../../x", "a/b", "a\\\\b", "C:", "x86 64", ""] {
            let response = rpc("self.windows_installer", json!({ "arch": arch }));
            assert_eq!(response["error"]["code"], -32602, "{arch}: {response}");
        }
        let response = rpc(
            "self.windows_installer",
            json!({ "arch": "x86_64", "destination": "/tmp" }),
        );
        assert_eq!(response["error"]["code"], -32602, "{response}");
        assert!(valid_arch("x86_64"));
        assert!(valid_arch("arm64"));
    }

    #[test]
    fn probe_url_rejects_userinfo_and_non_https() {
        assert!(probe_url_is_plain_https(
            "https://gitlab.com/api/v4/projects/a%2Fb"
        ));
        assert!(probe_url_is_plain_https(
            "https://gitlab.example:8443/api/v4/projects/a"
        ));
        assert!(!probe_url_is_plain_https(
            "https://user@127.0.0.1/api/v4/projects/a"
        ));
        assert!(!probe_url_is_plain_https(
            "http://gitlab.com/api/v4/projects/a"
        ));
        assert!(!probe_url_is_plain_https("https:///api"));
    }

    #[test]
    fn installer_dirs_are_fresh_and_distinct() {
        let a = create_private_installer_dir().unwrap();
        let b = create_private_installer_dir().unwrap();
        assert_ne!(a, b);
        assert!(a.is_dir());
        let _ = std::fs::remove_dir(&a);
        let _ = std::fs::remove_dir(&b);
    }

    #[test]
    fn probe_redirects_resolve_and_stay_on_same_origin() {
        let current = "https://api.github.com/repos/old/name";
        assert_eq!(
            resolve_probe_redirect(current, "https://api.github.com/repositories/1").as_deref(),
            Some("https://api.github.com/repositories/1")
        );
        assert_eq!(
            resolve_probe_redirect(current, "/repositories/1").as_deref(),
            Some("https://api.github.com/repositories/1")
        );
        assert_eq!(
            resolve_probe_redirect("https://gitlab.example:8443/api", "//gitlab.example:8443/x")
                .as_deref(),
            Some("https://gitlab.example:8443/x")
        );
        assert!(resolve_probe_redirect(current, "ftp://api.github.com/x").is_none());
        assert!(same_https_origin(
            current,
            "https://API.github.com/repositories/1"
        ));
        assert!(same_https_origin(
            "https://gitlab.example:8443/a",
            "https://gitlab.example:8443/b"
        ));
        assert!(!same_https_origin(current, "https://evil.example/x"));
        assert!(!same_https_origin(current, "http://api.github.com/x"));
        assert!(!same_https_origin(
            "https://gitlab.example:8443/a",
            "https://gitlab.example/b"
        ));
    }
}
