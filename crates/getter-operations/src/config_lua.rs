//! Pure-sandbox Lua config-pass loader for `make.conf.lua`, `make.globals.lua`,
//! `make.defaults.lua`, and early `env/<name>.lua` files.
//!
//! Per `docs/design/config.md`, the config pass is pure:
//! - No `io`, `os`, `debug`, `package`, `require`, `dofile`, `load`, `loadfile`,
//!   `loadstring`, `coroutine`, `collectgarbage`, `print`, or getter host APIs.
//! - No clock and no randomness (`os.time`, `math.random`, `math.randomseed` absent).
//! - Text mode only (`ChunkMode::Text`); binary bytecode chunks are rejected.
//! - Functions defined in a config file are recorded (`has_functions = true`) and
//!   never executed during the config pass.

use crate::config::{
    accepts_array_sugar, collect_lua_entry_files, env_layer_from_map, env_layer_from_process,
    extract_lua_error_line, is_known_variable, load_mirrors_document, load_package_env_document,
    load_package_license_document, load_package_use_document, resolve_effective_config_for_package,
    resolve_package_env_paths, shipped_globals_layer, ConfigError, ConfigLayer, ConfigLayerKind,
    ConfigLayout, ConfigRawValue, EffectiveConfig, PackageConfigInputs, BUILD_VARIABLES,
};
use getter_core::{PackageId, RepositoryId};
use mlua::chunk::ChunkMode;
use mlua::{Lua, Table, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const UNSAFE_GLOBALS: &[&str] = &[
    "os",
    "io",
    "debug",
    "package",
    "require",
    "dofile",
    "load",
    "loadfile",
    "loadstring",
    "collectgarbage",
    "coroutine",
    "module",
    "newproxy",
    "getfenv",
    "setfenv",
    "print",
    "_G",
];

const SAFE_BASE_FUNCTIONS: &[&str] = &[
    "assert", "error", "ipairs", "next", "pairs", "pcall", "select", "tonumber", "tostring",
    "type", "xpcall", "unpack",
];

const OMITTED_MATH_KEYS: &[&str] = &["random", "randomseed"];
const OMITTED_STRING_KEYS: &[&str] = &["dump"];

/// Loads and resolves the effective configuration for `data_dir` using the
/// current process environment as the highest-precedence layer.
pub fn load_effective_config(data_dir: &Path) -> Result<EffectiveConfig, ConfigError> {
    let env_layer = env_layer_from_process();
    load_effective_config_with_env_layer(data_dir, Some(&env_layer))
}

/// Loads and resolves the effective configuration for `data_dir` using an
/// explicit environment map (useful for deterministic callers and tests).
pub fn load_effective_config_with_env(
    data_dir: &Path,
    env_vars: &BTreeMap<String, String>,
) -> Result<EffectiveConfig, ConfigError> {
    let env_layer = env_layer_from_map(env_vars);
    load_effective_config_with_env_layer(data_dir, Some(&env_layer))
}

/// Loads and resolves the effective configuration for a specific package
/// (including `package.env` + `env/<name>.lua`, `package.use`,
/// `package.license`, and `etc/portage/mirrors`) using the current process
/// environment as the highest-precedence layer.
pub fn load_effective_config_for_package(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    repository: Option<&RepositoryId>,
) -> Result<EffectiveConfig, ConfigError> {
    let env_layer = env_layer_from_process();
    load_effective_config_for_package_with_env_layer(
        data_dir,
        package_id,
        version,
        repository,
        Some(&env_layer),
        BUILD,
    )
}

/// Loads and resolves the effective configuration for a specific package using
/// an explicit environment map (useful for deterministic callers and tests).
pub fn load_effective_config_for_package_with_env(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    repository: Option<&RepositoryId>,
    env_vars: &BTreeMap<String, String>,
) -> Result<EffectiveConfig, ConfigError> {
    let env_layer = env_layer_from_map(env_vars);
    load_effective_config_for_package_with_env_layer(
        data_dir,
        package_id,
        version,
        repository,
        Some(&env_layer),
        BUILD,
    )
}

/// Resolves the package stack for a source build targeting `host_os`/`host_arch`.
pub fn load_build_config(
    data_dir: &Path,
    package_id: &PackageId,
    version: &str,
    repository: &RepositoryId,
    host_os: &str,
    host_arch: &str,
    overrides: Option<&BTreeMap<String, String>>,
) -> Result<EffectiveConfig, ConfigError> {
    let mut layer = env_layer_from_process();
    if let Some(values) = overrides {
        for key in crate::config::build_override_names() {
            layer.values.remove(key);
            if let Some(value) = values.get(key) {
                layer.set_value(key, value);
            }
        }
    }
    load_effective_config_for_package_with_env_layer(
        data_dir,
        package_id,
        Some(version),
        Some(repository),
        Some(&layer),
        Platform {
            os: host_os,
            arch: host_arch,
        },
    )
}

#[derive(Clone, Copy)]
struct Platform<'a> {
    os: &'a str,
    arch: &'a str,
}

const BUILD: Platform<'static> = Platform {
    os: std::env::consts::OS,
    arch: std::env::consts::ARCH,
};

struct BaseLayers {
    profile: Vec<ConfigLayer>,
    globals: Vec<ConfigLayer>,
    make_conf: Vec<ConfigLayer>,
}

fn load_base_layers(layout: &ConfigLayout, host: Platform<'_>) -> Result<BaseLayers, ConfigError> {
    let profile = load_entry_for_host(
        host,
        ConfigLayerKind::Profile,
        &layout.profile_make_defaults,
        &layout.profile_make_defaults_dir,
    )?;

    let mut globals = vec![shipped_globals_layer()];
    if layout.make_globals.exists() {
        globals.push(load_file_for_host(
            host,
            ConfigLayerKind::Globals,
            &layout.make_globals,
        )?);
    }

    let make_conf = load_entry_for_host(
        host,
        ConfigLayerKind::MakeConf,
        &layout.make_conf,
        &layout.make_conf_dir,
    )?;

    Ok(BaseLayers {
        profile,
        globals,
        make_conf,
    })
}

fn load_effective_config_with_env_layer(
    data_dir: &Path,
    env_layer: Option<&ConfigLayer>,
) -> Result<EffectiveConfig, ConfigError> {
    let layout = ConfigLayout::new(data_dir);
    let base = load_base_layers(&layout, BUILD)?;
    let mirrors = load_mirrors_document(&layout)?.groups();
    let inputs = PackageConfigInputs {
        package_env_layers: Vec::new(),
        pkg_use_tokens: Vec::new(),
        pkg_license_tokens: Vec::new(),
        mirrors,
    };

    resolve_effective_config_for_package(
        &layout,
        &base.profile,
        &base.globals,
        &base.make_conf,
        &inputs,
        env_layer,
    )
}

fn load_effective_config_for_package_with_env_layer(
    data_dir: &Path,
    package_id: &PackageId,
    version: Option<&str>,
    repository: Option<&RepositoryId>,
    env_layer: Option<&ConfigLayer>,
    host: Platform<'_>,
) -> Result<EffectiveConfig, ConfigError> {
    let layout = ConfigLayout::new(data_dir);
    let base = load_base_layers(&layout, host)?;

    let package_env_doc = load_package_env_document(&layout)?;
    let env_paths =
        resolve_package_env_paths(&layout, &package_env_doc, package_id, version, repository)?;
    let mut package_env_layers = Vec::with_capacity(env_paths.len());
    for env_path in env_paths {
        package_env_layers.push(load_file_for_host(
            host,
            ConfigLayerKind::PackageEnv,
            &env_path,
        )?);
    }

    let package_use_doc = load_package_use_document(&layout)?;
    let pkg_use_tokens = package_use_doc.matching_action_tokens(package_id, version, repository);

    let package_license_doc = load_package_license_document(&layout)?;
    let pkg_license_tokens =
        package_license_doc.matching_action_tokens(package_id, version, repository);

    let mirrors = load_mirrors_document(&layout)?.groups();

    let inputs = PackageConfigInputs {
        package_env_layers,
        pkg_use_tokens,
        pkg_license_tokens,
        mirrors,
    };

    resolve_effective_config_for_package(
        &layout,
        &base.profile,
        &base.globals,
        &base.make_conf,
        &inputs,
        env_layer,
    )
}

/// Loads all Lua config layers from a file-or-directory entry in lexical order.
pub fn load_config_layers_for_entry(
    kind: ConfigLayerKind,
    file_path: &Path,
    dir_path: &Path,
) -> Result<Vec<ConfigLayer>, ConfigError> {
    load_entry_for_host(BUILD, kind, file_path, dir_path)
}

fn load_entry_for_host(
    host: Platform<'_>,
    kind: ConfigLayerKind,
    file_path: &Path,
    dir_path: &Path,
) -> Result<Vec<ConfigLayer>, ConfigError> {
    let files = collect_lua_entry_files(file_path, dir_path)?;
    let mut layers = Vec::with_capacity(files.len());
    for file in files {
        layers.push(load_file_for_host(host, kind, &file)?);
    }
    Ok(layers)
}

/// Reads and evaluates a single Lua config file in the pure config-pass sandbox.
pub fn load_config_layer_file(
    kind: ConfigLayerKind,
    path: &Path,
) -> Result<ConfigLayer, ConfigError> {
    load_file_for_host(BUILD, kind, path)
}

fn load_file_for_host(
    host: Platform<'_>,
    kind: ConfigLayerKind,
    path: &Path,
) -> Result<ConfigLayer, ConfigError> {
    let source = fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    evaluate_for_host(host, kind, path, &source)
}

/// Evaluates Lua config source in a pure, deterministic sandbox and returns the
/// extracted variable assignments without running any defined hook functions.
pub fn evaluate_config_lua_source(
    kind: ConfigLayerKind,
    path: &Path,
    source: &str,
) -> Result<ConfigLayer, ConfigError> {
    evaluate_for_host(BUILD, kind, path, source)
}

fn evaluate_for_host(
    host: Platform<'_>,
    kind: ConfigLayerKind,
    path: &Path,
    source: &str,
) -> Result<ConfigLayer, ConfigError> {
    let lua = Lua::new();
    let env = pure_env(&lua, Some(host)).map_err(|err| lua_error_to_parse(path, &err))?;
    remove_unsafe_globals(&lua).map_err(|err| lua_error_to_parse(path, &err))?;

    lua.load(source)
        .set_name(path.to_string_lossy().as_ref())
        .set_mode(ChunkMode::Text)
        .set_environment(env.clone())
        .exec()
        .map_err(|err| lua_error_to_parse(path, &err))?;

    extract_layer_from_env(kind, path, &env)
}

pub(crate) fn build_pure_config_env(lua: &Lua) -> mlua::Result<Table> {
    pure_env(lua, None)
}

fn pure_env(lua: &Lua, config_host: Option<Platform<'_>>) -> mlua::Result<Table> {
    let globals = lua.globals();
    let safe_stdlib = lua.create_table()?;
    if let Some(host) = config_host {
        safe_stdlib.set(
            "ctx",
            getter_core::lua::platform_context(lua, host.os, host.arch)?,
        )?;
    }

    for name in SAFE_BASE_FUNCTIONS {
        let value: Value = globals.get(*name)?;
        if !matches!(value, Value::Nil) {
            safe_stdlib.set(*name, value)?;
        }
    }

    safe_stdlib.set(
        "table",
        copy_table_filtered(lua, &globals.get::<Table>("table")?, &[])?,
    )?;
    safe_stdlib.set(
        "string",
        copy_table_filtered(lua, &globals.get::<Table>("string")?, OMITTED_STRING_KEYS)?,
    )?;
    safe_stdlib.set(
        "math",
        copy_table_filtered(lua, &globals.get::<Table>("math")?, OMITTED_MATH_KEYS)?,
    )?;

    let env = lua.create_table()?;
    let mt = lua.create_table()?;
    mt.set("__index", safe_stdlib)?;
    mt.set("__metatable", false)?;
    env.set_metatable(Some(mt))?;
    Ok(env)
}

fn copy_table_filtered(lua: &Lua, src: &Table, omit: &[&str]) -> mlua::Result<Table> {
    let dst = lua.create_table()?;
    for pair in src.clone().pairs::<Value, Value>() {
        let (key, value) = pair?;
        if let Value::String(ref key_str) = key {
            if let Ok(name) = key_str.to_str() {
                if omit.contains(&name.as_ref()) {
                    continue;
                }
            }
        }
        dst.set(key, value)?;
    }
    Ok(dst)
}

pub(crate) fn remove_unsafe_globals(lua: &Lua) -> mlua::Result<()> {
    let globals = lua.globals();
    if let Value::Table(package) = globals.get::<Value>("package")? {
        if let Value::Table(loaded) = package.get::<Value>("loaded")? {
            for name in ["os", "io", "debug"] {
                loaded.set(name, Value::Nil)?;
            }
        }
    }
    for name in UNSAFE_GLOBALS {
        globals.set(*name, Value::Nil)?;
    }
    Ok(())
}

fn extract_layer_from_env(
    kind: ConfigLayerKind,
    path: &Path,
    env: &Table,
) -> Result<ConfigLayer, ConfigError> {
    let mut layer = ConfigLayer::new(kind, Some(path.to_path_buf()));

    for pair in env.clone().pairs::<Value, Value>() {
        let (key, value) = pair.map_err(|err| lua_error_to_parse(path, &err))?;
        let key_name = match key {
            Value::String(s) => s
                .to_str()
                .map(|b| b.to_owned())
                .map_err(|err| lua_error_to_parse(path, &err))?,
            other => {
                return Err(ConfigError::validation(
                    path,
                    0,
                    "<global>",
                    format!(
                        "config variable name must be a string, got {}",
                        other.type_name()
                    ),
                ));
            }
        };

        if matches!(value, Value::Function(_)) {
            layer.has_functions = true;
            continue;
        }

        if key_name == "USE_ORDER" {
            let text = match value {
                Value::String(s) => s
                    .to_str()
                    .map(|b| b.to_owned())
                    .map_err(|err| lua_error_to_parse(path, &err))?,
                other => other.type_name().to_owned(),
            };
            layer.set_value(key_name, text);
            continue;
        }

        if is_known_variable(&key_name) || BUILD_VARIABLES.contains(&key_name.as_str()) {
            let normalized = value_to_config_string(path, &key_name, value)?;
            layer.set_value(key_name, normalized);
        } else {
            let raw = value_to_raw(path, value)?;
            layer.unknown_variables.insert(key_name, raw);
        }
    }

    Ok(layer)
}

fn value_to_config_string(
    path: &Path,
    variable: &str,
    value: Value,
) -> Result<String, ConfigError> {
    match value {
        Value::String(s) => s
            .to_str()
            .map(|b| b.to_owned())
            .map_err(|err| lua_error_to_parse(path, &err)),
        Value::Table(table) if accepts_array_sugar(variable) => {
            let items = table_to_string_array(path, variable, &table)?;
            // CA file paths may contain spaces; keep one path per line.
            let separator = if variable == "TLS_EXTRA_CA_CERTS" {
                "\n"
            } else {
                " "
            };
            Ok(items.join(separator))
        }
        Value::Table(_) => Err(ConfigError::validation(
            path,
            0,
            variable,
            format!("variable '{variable}' must be a string, not a table"),
        )),
        other => Err(ConfigError::validation(
            path,
            0,
            variable,
            format!(
                "variable '{variable}' must be a string{}, got {}",
                if accepts_array_sugar(variable) {
                    " or array of strings"
                } else {
                    ""
                },
                other.type_name()
            ),
        )),
    }
}

fn table_to_string_array(
    path: &Path,
    variable: &str,
    table: &Table,
) -> Result<Vec<String>, ConfigError> {
    let mut is_empty = true;
    let mut count = 0usize;
    let len = table.raw_len();
    for pair in table.clone().pairs::<Value, Value>() {
        is_empty = false;
        let (key, _) = pair.map_err(|err| lua_error_to_parse(path, &err))?;
        match key {
            Value::Integer(index) if index >= 1 && (index as usize) <= len => count += 1,
            _ => {
                return Err(ConfigError::validation(
                    path,
                    0,
                    variable,
                    format!(
                        "array table for '{variable}' must contain only sequential integer keys"
                    ),
                ));
            }
        }
    }
    if is_empty {
        return Ok(Vec::new());
    }
    if count != len {
        return Err(ConfigError::validation(
            path,
            0,
            variable,
            format!("array table for '{variable}' must not contain holes"),
        ));
    }

    let mut items = Vec::with_capacity(len);
    for index in 1..=len {
        let item: Value = table
            .raw_get(index)
            .map_err(|err| lua_error_to_parse(path, &err))?;
        match item {
            Value::String(s) => items.push(
                s.to_str()
                    .map(|b| b.to_owned())
                    .map_err(|err| lua_error_to_parse(path, &err))?,
            ),
            other => {
                return Err(ConfigError::validation(
                    path,
                    0,
                    variable,
                    format!(
                        "array element {index} for '{variable}' must be a string, got {}",
                        other.type_name()
                    ),
                ));
            }
        }
    }
    Ok(items)
}

fn value_to_raw(path: &Path, value: Value) -> Result<ConfigRawValue, ConfigError> {
    match value {
        Value::String(s) => Ok(ConfigRawValue::String(
            s.to_str()
                .map(|b| b.to_owned())
                .map_err(|err| lua_error_to_parse(path, &err))?,
        )),
        Value::Integer(n) => Ok(ConfigRawValue::Number(n as f64)),
        Value::Number(n) => Ok(ConfigRawValue::Number(n)),
        Value::Boolean(b) => Ok(ConfigRawValue::Bool(b)),
        Value::Table(table) => {
            if let Ok(items) = table_to_string_array(path, "<unknown>", &table) {
                Ok(ConfigRawValue::List(items))
            } else {
                Ok(ConfigRawValue::Other("table".to_owned()))
            }
        }
        other => Ok(ConfigRawValue::Other(other.type_name().to_owned())),
    }
}

fn lua_error_to_parse(path: &Path, err: &mlua::Error) -> ConfigError {
    let message = match err {
        mlua::Error::SyntaxError { message, .. } => message.clone(),
        mlua::Error::RuntimeError(message) => message.clone(),
        other => other.to_string(),
    };
    let line = extract_lua_error_line(&message).unwrap_or(0);
    ConfigError::parse(path, line, message)
}
