//! Deterministic offline stand-ins for the operation-installed Lua provider host.
//!
//! `repo validate` evaluates package scripts without provider caches, network
//! access, or operation policy. Built-in `luaclass` modules such as
//! `luaclass.github_android_apk`, `luaclass.gitlab_android_apk`,
//! `luaclass.coolapk_android_apk`, and `luaclass.fdroid_android` require the
//! stable `getter.provider.*` functions that `getter-operations` installs for
//! live evaluation, so offline validation installs stub functions with the same
//! names, argument checks, and response envelope shape. The stubs never read
//! caches or contact providers; they return one fixed candidate so scripts that
//! post-process candidates (for example attaching `install`) still run.

use mlua::{Lua, Table, Value};

const FDROID_PROVIDER_ID: &str = "fdroid";
const GITHUB_PROVIDER_ID: &str = "github";
const GITLAB_PROVIDER_ID: &str = "gitlab";
const COOLAPK_PROVIDER_ID: &str = "coolapk";
const GOOGLE_PLAY_PROVIDER_ID: &str = "google_play";
const LSPOSED_PROVIDER_ID: &str = "lsposed";
const DEFAULT_FDROID_ENDPOINT_ID: &str = "official";
const DEFAULT_GITHUB_ENDPOINT_ID: &str = "github";
const DEFAULT_GITLAB_ENDPOINT_ID: &str = "gitlab";
const DEFAULT_COOLAPK_ENDPOINT_ID: &str = "coolapk";
const DEFAULT_GOOGLE_PLAY_ENDPOINT_ID: &str = "google_play";
const DEFAULT_LSPOSED_ENDPOINT_ID: &str = "official";
const LSPOSED_BACKUP_ENDPOINT_ID: &str = "backup";
const LSPOSED_CUSTOM_ENDPOINT_ID: &str = "custom";
const LSPOSED_MODULES_URL: &str = "https://modules.lsposed.org/modules.json";
const LSPOSED_BACKUP_MODULES_URL: &str = "https://backup.modules.lsposed.org/modules.json";
const COOLAPK_API_BASE: &str = "https://api2.coolapk.com";
const STUB_VERSION: &str = "0.0.0-offline-validation";

/// Installs offline stub `getter.provider.*` and `getter_builtin.provider.*`
/// functions matching the stable provider host registered for live runs.
pub(crate) fn install_offline_stub_provider_host(lua: &Lua) -> mlua::Result<()> {
    let fdroid_update_candidates =
        lua.create_function(|lua, spec: Table| fdroid_stub_envelope(lua, &spec))?;
    let github_release_candidates =
        lua.create_function(|lua, spec: Table| github_stub_envelope(lua, &spec))?;
    let gitlab_release_candidates =
        lua.create_function(|lua, spec: Table| gitlab_stub_envelope(lua, &spec))?;
    let coolapk_update_candidates =
        lua.create_function(|lua, spec: Table| coolapk_stub_envelope(lua, &spec))?;
    let google_play_fetch_release =
        lua.create_function(|lua, spec: Table| google_play_stub_fetch_release(lua, &spec))?;
    let google_play_update_candidates =
        lua.create_function(|lua, spec: Table| google_play_stub_envelope(lua, &spec))?;
    let lsposed_update_candidates =
        lua.create_function(|lua, spec: Table| lsposed_stub_envelope(lua, &spec))?;

    let globals = lua.globals();
    for root in ["getter", "getter_builtin"] {
        let root = nested_table(lua, globals.clone(), root)?;
        let provider = nested_table(lua, root, "provider")?;
        nested_table(lua, provider.clone(), "fdroid")?
            .set("update_candidates", fdroid_update_candidates.clone())?;
        nested_table(lua, provider.clone(), "github")?
            .set("release_candidates", github_release_candidates.clone())?;
        nested_table(lua, provider.clone(), "gitlab")?
            .set("release_candidates", gitlab_release_candidates.clone())?;
        nested_table(lua, provider.clone(), "coolapk")?
            .set("update_candidates", coolapk_update_candidates.clone())?;
        let google_play_tbl = nested_table(lua, provider.clone(), "google_play")?;
        google_play_tbl.set("fetch_release", google_play_fetch_release.clone())?;
        google_play_tbl.set("update_candidates", google_play_update_candidates.clone())?;
        nested_table(lua, provider, "lsposed")?
            .set("update_candidates", lsposed_update_candidates.clone())?;
    }
    Ok(())
}

fn nested_table(lua: &Lua, parent: Table, key: &str) -> mlua::Result<Table> {
    match parent.get::<Value>(key)? {
        Value::Table(table) => Ok(table),
        Value::Nil => {
            let table = lua.create_table()?;
            parent.set(key, table.clone())?;
            Ok(table)
        }
        _ => Err(mlua::Error::external(format!("{key} must be a table"))),
    }
}

fn fdroid_stub_envelope(lua: &Lua, spec: &Table) -> mlua::Result<Table> {
    let package_name = required_string(spec, "package_name", "F-Droid provider host")?;
    let endpoint_id = optional_string_field(spec, "endpoint_id", "F-Droid provider host")?
        .unwrap_or_else(|| DEFAULT_FDROID_ENDPOINT_ID.to_owned());

    let envelope = lua.create_table()?;
    envelope.set("provider", FDROID_PROVIDER_ID)?;
    envelope.set("request", "catalog")?;
    envelope.set("endpoint_id", endpoint_id)?;
    envelope.set("package_name", package_name.clone())?;
    envelope.set(
        "candidates",
        stub_candidates(lua, FDROID_PROVIDER_ID, &format!("{package_name}.apk"))?,
    )?;
    envelope.set("diagnostics", lua.create_table()?)?;
    Ok(envelope)
}

fn github_stub_envelope(lua: &Lua, spec: &Table) -> mlua::Result<Table> {
    const CONTEXT: &str = "GitHub release provider host";
    let owner = required_string(spec, "owner", CONTEXT)?;
    let repo = required_string(spec, "repo", CONTEXT)?;
    check_asset_filter(spec.get::<Value>("asset")?)?;
    check_optional_bool(spec, "include_prereleases", CONTEXT)?;
    let endpoint_id = optional_string_field(spec, "endpoint_id", CONTEXT)?
        .unwrap_or_else(|| DEFAULT_GITHUB_ENDPOINT_ID.to_owned());

    let envelope = lua.create_table()?;
    envelope.set("provider", GITHUB_PROVIDER_ID)?;
    envelope.set("request", "releases")?;
    envelope.set("endpoint_id", endpoint_id)?;
    envelope.set("owner", owner)?;
    envelope.set("repo", repo)?;
    envelope.set(
        "candidates",
        stub_candidates(lua, GITHUB_PROVIDER_ID, "offline-validation.apk")?,
    )?;
    envelope.set("diagnostics", lua.create_table()?)?;
    Ok(envelope)
}

fn gitlab_stub_envelope(lua: &Lua, spec: &Table) -> mlua::Result<Table> {
    const CONTEXT: &str = "GitLab release provider host";
    let owner = required_string(spec, "owner", CONTEXT)?;
    let repo = required_string(spec, "repo", CONTEXT)?;
    check_gitlab_asset_filter(spec.get::<Value>("asset")?)?;
    optional_string_field(spec, "api_base_url", CONTEXT)?;
    optional_string_field(spec, "web_base_url", CONTEXT)?;
    let endpoint_id = optional_string_field(spec, "endpoint_id", CONTEXT)?
        .unwrap_or_else(|| DEFAULT_GITLAB_ENDPOINT_ID.to_owned());

    let envelope = lua.create_table()?;
    envelope.set("provider", GITLAB_PROVIDER_ID)?;
    envelope.set("request", "releases")?;
    envelope.set("endpoint_id", endpoint_id)?;
    envelope.set("owner", owner)?;
    envelope.set("repo", repo)?;
    envelope.set(
        "candidates",
        stub_candidates(lua, GITLAB_PROVIDER_ID, "offline-validation.apk")?,
    )?;
    envelope.set("diagnostics", lua.create_table()?)?;
    Ok(envelope)
}

fn coolapk_stub_envelope(lua: &Lua, spec: &Table) -> mlua::Result<Table> {
    const CONTEXT: &str = "CoolApk provider host";
    let package_name = required_string(spec, "package_name", CONTEXT)?;
    let endpoint_id = optional_string_field(spec, "endpoint_id", CONTEXT)?
        .unwrap_or_else(|| DEFAULT_COOLAPK_ENDPOINT_ID.to_owned());
    if endpoint_id != DEFAULT_COOLAPK_ENDPOINT_ID {
        return Err(mlua::Error::external(format!(
            "{CONTEXT} endpoint_id '{endpoint_id}' is not installed"
        )));
    }

    let envelope = lua.create_table()?;
    envelope.set("provider", COOLAPK_PROVIDER_ID)?;
    envelope.set("request", "detail")?;
    envelope.set("endpoint_id", endpoint_id)?;
    envelope.set("endpoint_url", COOLAPK_API_BASE)?;
    envelope.set("package_name", package_name.clone())?;
    envelope.set("available", true)?;
    envelope.set(
        "candidates",
        stub_candidates(lua, COOLAPK_PROVIDER_ID, &format!("{package_name}.apk"))?,
    )?;
    envelope.set("diagnostics", lua.create_table()?)?;
    Ok(envelope)
}

fn google_play_stub_fetch_release(lua: &Lua, spec: &Table) -> mlua::Result<Table> {
    const CONTEXT: &str = "Google Play provider host";
    let package_name = required_string(spec, "package_name", CONTEXT)?;
    optional_string_field(spec, "locale", CONTEXT)?;
    optional_string_field(spec, "device_profile", CONTEXT)?;
    let endpoint_id = optional_string_field(spec, "endpoint_id", CONTEXT)?
        .unwrap_or_else(|| DEFAULT_GOOGLE_PLAY_ENDPOINT_ID.to_owned());
    if endpoint_id != DEFAULT_GOOGLE_PLAY_ENDPOINT_ID {
        return Err(mlua::Error::external(format!(
            "{CONTEXT} endpoint_id '{endpoint_id}' is not installed"
        )));
    }
    let file = lua.create_table()?;
    file.set("name", "base")?;
    file.set("url", "https://example.invalid/offline-validation.apk")?;
    file.set("kind", "base")?;
    file.set("file_name", format!("{package_name}.apk"))?;
    let files = lua.create_table()?;
    files.set(1, file)?;
    let response = lua.create_table()?;
    response.set("status", "ok")?;
    response.set("version_name", STUB_VERSION)?;
    response.set("files", files)?;
    let out = lua.create_table()?;
    out.set("provider", GOOGLE_PLAY_PROVIDER_ID)?;
    out.set("endpoint_id", endpoint_id)?;
    out.set("package_name", package_name)?;
    out.set("source", "offline_stub")?;
    out.set("available_bridge", true)?;
    out.set("response", response)?;
    Ok(out)
}

/// Offline stand-in for the Google Play host bridge. It validates the same
/// arguments as the live host and never contacts a bridge or the network.
fn google_play_stub_envelope(lua: &Lua, spec: &Table) -> mlua::Result<Table> {
    const CONTEXT: &str = "Google Play provider host";
    let package_name = required_string(spec, "package_name", CONTEXT)?;
    optional_string_field(spec, "locale", CONTEXT)?;
    optional_string_field(spec, "device_profile", CONTEXT)?;
    let endpoint_id = optional_string_field(spec, "endpoint_id", CONTEXT)?
        .unwrap_or_else(|| DEFAULT_GOOGLE_PLAY_ENDPOINT_ID.to_owned());
    if endpoint_id != DEFAULT_GOOGLE_PLAY_ENDPOINT_ID {
        return Err(mlua::Error::external(format!(
            "{CONTEXT} endpoint_id '{endpoint_id}' is not installed"
        )));
    }

    let envelope = lua.create_table()?;
    envelope.set("provider", GOOGLE_PLAY_PROVIDER_ID)?;
    envelope.set("request", "details")?;
    envelope.set("endpoint_id", endpoint_id)?;
    envelope.set("package_name", package_name.clone())?;
    envelope.set("available", true)?;
    envelope.set(
        "candidates",
        stub_candidates(lua, GOOGLE_PLAY_PROVIDER_ID, &format!("{package_name}.apk"))?,
    )?;
    envelope.set("diagnostics", lua.create_table()?)?;
    Ok(envelope)
}

/// Offline stand-in for the LSPosed modules.json host. It validates the same
/// arguments and endpoint selection as the live host and never contacts the
/// catalog or its mirror.
fn lsposed_stub_envelope(lua: &Lua, spec: &Table) -> mlua::Result<Table> {
    const CONTEXT: &str = "LSPosed provider host";
    let package_name = required_string(spec, "package_name", CONTEXT)?;
    let endpoint_id = optional_string_field(spec, "endpoint_id", CONTEXT)?;
    let modules_url = optional_string_field(spec, "modules_url", CONTEXT)?;
    check_optional_bool(spec, "include_prereleases", CONTEXT)?;
    let (endpoint_id, endpoint_url) = match modules_url {
        Some(url) => {
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(mlua::Error::external(format!(
                    "{CONTEXT} LSPosed modules_url '{url}' must be an http(s) URL"
                )));
            }
            let builtin = if url == LSPOSED_MODULES_URL {
                DEFAULT_LSPOSED_ENDPOINT_ID
            } else if url == LSPOSED_BACKUP_MODULES_URL {
                LSPOSED_BACKUP_ENDPOINT_ID
            } else {
                LSPOSED_CUSTOM_ENDPOINT_ID
            };
            if let Some(endpoint_id) = &endpoint_id {
                if endpoint_id != builtin {
                    return Err(mlua::Error::external(format!(
                        "{CONTEXT} LSPosed endpoint_id '{endpoint_id}' does not match modules_url '{url}'"
                    )));
                }
            }
            (builtin.to_owned(), url)
        }
        None => match endpoint_id.as_deref() {
            None | Some(DEFAULT_LSPOSED_ENDPOINT_ID) => (
                DEFAULT_LSPOSED_ENDPOINT_ID.to_owned(),
                LSPOSED_MODULES_URL.to_owned(),
            ),
            Some(LSPOSED_BACKUP_ENDPOINT_ID) => (
                LSPOSED_BACKUP_ENDPOINT_ID.to_owned(),
                LSPOSED_BACKUP_MODULES_URL.to_owned(),
            ),
            Some(other) => {
                return Err(mlua::Error::external(format!(
                    "{CONTEXT} LSPosed endpoint_id '{other}' is not installed"
                )))
            }
        },
    };

    let envelope = lua.create_table()?;
    envelope.set("provider", LSPOSED_PROVIDER_ID)?;
    envelope.set("request", "modules")?;
    envelope.set("endpoint_id", endpoint_id)?;
    envelope.set("endpoint_url", endpoint_url.clone())?;
    envelope.set("served_url", endpoint_url)?;
    envelope.set("package_name", package_name.clone())?;
    envelope.set("available", true)?;
    envelope.set(
        "candidates",
        stub_candidates(lua, LSPOSED_PROVIDER_ID, &format!("{package_name}.apk"))?,
    )?;
    envelope.set("diagnostics", lua.create_table()?)?;
    Ok(envelope)
}

fn stub_candidates(lua: &Lua, source: &str, artifact_name: &str) -> mlua::Result<Table> {
    let artifact = lua.create_table()?;
    artifact.set("name", artifact_name)?;
    artifact.set(
        "url",
        format!("https://offline-validation.invalid/{artifact_name}"),
    )?;
    let artifacts = lua.create_table()?;
    artifacts.raw_set(1, artifact)?;

    let candidate = lua.create_table()?;
    candidate.set("version", STUB_VERSION)?;
    candidate.set("source", source)?;
    candidate.set("artifacts", artifacts)?;
    let candidates = lua.create_table()?;
    candidates.raw_set(1, candidate)?;
    Ok(candidates)
}

// Argument checks mirror `lua_provider_host.rs` so malformed provider calls
// fail offline validation the same way they would fail a live evaluation.

fn required_string(table: &Table, field: &'static str, context: &str) -> mlua::Result<String> {
    let value = match table.get::<Value>(field)? {
        Value::Nil => None,
        Value::String(value) => Some(value.to_str()?.to_owned()),
        other => {
            return Err(mlua::Error::external(format!(
                "{context} {field} must be a string, got {}",
                other.type_name()
            )))
        }
    };
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| mlua::Error::external(format!("{context} missing {field}")))
}

fn optional_string_field(
    table: &Table,
    field: &'static str,
    context: &'static str,
) -> mlua::Result<Option<String>> {
    match table.get::<Value>(field)? {
        Value::Nil => Ok(None),
        Value::String(value) => {
            let value = value.to_str()?;
            let value = value.trim();
            Ok((!value.is_empty()).then(|| value.to_owned()))
        }
        _ => Err(mlua::Error::external(format!(
            "{context} {field} must be a string"
        ))),
    }
}

fn check_optional_bool(table: &Table, field: &'static str, context: &str) -> mlua::Result<()> {
    match table.get::<Value>(field)? {
        Value::Nil | Value::Boolean(_) => Ok(()),
        _ => Err(mlua::Error::external(format!(
            "{context} {field} must be a boolean"
        ))),
    }
}

fn check_asset_filter(value: Value) -> mlua::Result<()> {
    match value {
        Value::Nil => Ok(()),
        Value::Table(table) => {
            for field in ["include", "exclude"] {
                match table.get::<Value>(field)? {
                    Value::Nil | Value::String(_) => {}
                    _ => {
                        return Err(mlua::Error::external(format!(
                            "GitHub release provider host asset.{field} must be a string"
                        )))
                    }
                }
            }
            Ok(())
        }
        _ => Err(mlua::Error::external(
            "GitHub release provider host asset must be a table",
        )),
    }
}

fn check_gitlab_asset_filter(value: Value) -> mlua::Result<()> {
    match value {
        Value::Nil => Ok(()),
        Value::Table(table) => {
            for field in ["include", "exclude"] {
                match table.get::<Value>(field)? {
                    Value::Nil | Value::String(_) => {}
                    _ => {
                        return Err(mlua::Error::external(format!(
                            "GitLab release provider host asset.{field} must be a string"
                        )))
                    }
                }
            }
            Ok(())
        }
        _ => Err(mlua::Error::external(
            "GitLab release provider host asset must be a table",
        )),
    }
}
