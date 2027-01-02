//! Minimal Lua package-file evaluation and Rust validation boundary.

use crate::repository::{
    PackageDirectory, PackageDirectoryMetadata, PackageLuaPermission, PackageTypeMetadata,
    PackageVersionScript, RepositoryLoadError, LUA_API_SHEBANG_V1, REPOSITORY_LUACLASS_DIR,
};
use crate::{
    InstalledTarget, InstallerDeclaration, PackageId, PackagePermissions, RepositoryId,
    ResolvedPackage, UpdateArtifact, UpdateCandidate,
};
use mlua::{Function, Lua, Table, Value};
use serde_json::{Map, Number, Value as JsonValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Equivalent `Manifest` (package Manifest format) for getter's built-in shared
/// `luaclass/` code, used to verify native extension downloads when the calling
/// package has no `Manifest`.
pub const BUILTIN_LUACLASS_MANIFEST: &str = include_str!("luaclass/Manifest");

const BUILTIN_LUACLASS_MODULES: &[(&str, &str)] = &[
    ("android", include_str!("luaclass/android.lua")),
    ("autogen", include_str!("luaclass/autogen.lua")),
    ("checksums", include_str!("luaclass/checksums.lua")),
    (
        "release_assets",
        include_str!("luaclass/release_assets.lua"),
    ),
    ("http_cache", include_str!("luaclass/http_cache.lua")),
    (
        "github_releases",
        include_str!("luaclass/github_releases.lua"),
    ),
    (
        "github_latest_commit",
        include_str!("luaclass/github_latest_commit.lua"),
    ),
    (
        "gitlab_releases",
        include_str!("luaclass/gitlab_releases.lua"),
    ),
    ("gitlab_commit", include_str!("luaclass/gitlab_commit.lua")),
    (
        "gitea_releases",
        include_str!("luaclass/gitea_releases.lua"),
    ),
    ("git_tags", include_str!("luaclass/git_tags.lua")),
    ("perforce", include_str!("luaclass/perforce.lua")),
    (
        "telegram_channel",
        include_str!("luaclass/telegram_channel.lua"),
    ),
    ("windows_apps", include_str!("luaclass/windows_apps.lua")),
    ("winget", include_str!("luaclass/winget.lua")),
    ("scoop", include_str!("luaclass/scoop.lua")),
    ("chocolatey", include_str!("luaclass/chocolatey.lua")),
    ("msys2", include_str!("luaclass/msys2.lua")),
    ("macos_apps", include_str!("luaclass/macos_apps.lua")),
    ("homebrew", include_str!("luaclass/homebrew.lua")),
    ("installer", include_str!("luaclass/installer.lua")),
    (
        "registry_common",
        include_str!("luaclass/registry_common.lua"),
    ),
    ("npm", include_str!("luaclass/npm.lua")),
    ("pypi", include_str!("luaclass/pypi.lua")),
    ("crates_io", include_str!("luaclass/crates_io.lua")),
    ("go_modules", include_str!("luaclass/go_modules.lua")),
    ("maven", include_str!("luaclass/maven.lua")),
    ("rubygems", include_str!("luaclass/rubygems.lua")),
    ("packagist", include_str!("luaclass/packagist.lua")),
    ("hackage", include_str!("luaclass/hackage.lua")),
    ("cpan", include_str!("luaclass/cpan.lua")),
    ("cran", include_str!("luaclass/cran.lua")),
    ("luarocks", include_str!("luaclass/luarocks.lua")),
    ("opam", include_str!("luaclass/opam.lua")),
    ("container", include_str!("luaclass/container.lua")),
    ("sparkle", include_str!("luaclass/sparkle.lua")),
    ("repology", include_str!("luaclass/repology.lua")),
    ("anitya", include_str!("luaclass/anitya.lua")),
    (
        "vscode_marketplace",
        include_str!("luaclass/vscode_marketplace.lua"),
    ),
    ("open_vsx", include_str!("luaclass/open_vsx.lua")),
    ("arch", include_str!("luaclass/arch.lua")),
    ("debian", include_str!("luaclass/debian.lua")),
    ("ubuntu", include_str!("luaclass/ubuntu.lua")),
    ("apt", include_str!("luaclass/apt.lua")),
    ("rpm", include_str!("luaclass/rpm.lua")),
    ("fdroid", include_str!("luaclass/fdroid.lua")),
    (
        "fdroid_android",
        include_str!("luaclass/fdroid_android.lua"),
    ),
    (
        "github_android_apk",
        include_str!("luaclass/github_android_apk.lua"),
    ),
    (
        "gitlab_android_apk",
        include_str!("luaclass/gitlab_android_apk.lua"),
    ),
    (
        "gitea_android_apk",
        include_str!("luaclass/gitea_android_apk.lua"),
    ),
    ("coolapk", include_str!("luaclass/coolapk.lua")),
    (
        "coolapk_android_apk",
        include_str!("luaclass/coolapk_android_apk.lua"),
    ),
    (
        "google_play_android_apk",
        include_str!("luaclass/google_play_android_apk.lua"),
    ),
    (
        "lsposed_modules",
        include_str!("luaclass/lsposed_modules.lua"),
    ),
    (
        "lsposed_android_apk",
        include_str!("luaclass/lsposed_android_apk.lua"),
    ),
    (
        "github_magisk_module",
        include_str!("luaclass/github_magisk_module.lua"),
    ),
    (
        "gitee_releases",
        include_str!("luaclass/gitee_releases.lua"),
    ),
    (
        "bitbucket_releases",
        include_str!("luaclass/bitbucket_releases.lua"),
    ),
    (
        "azure_devops_releases",
        include_str!("luaclass/azure_devops_releases.lua"),
    ),
    (
        "sourceforge_releases",
        include_str!("luaclass/sourceforge_releases.lua"),
    ),
    (
        "savannah_releases",
        include_str!("luaclass/savannah_releases.lua"),
    ),
    (
        "launchpad_releases",
        include_str!("luaclass/launchpad_releases.lua"),
    ),
    (
        "ourproject_releases",
        include_str!("luaclass/ourproject_releases.lua"),
    ),
    ("nodejs_dist", include_str!("luaclass/nodejs_dist.lua")),
];

#[derive(Debug, thiserror::Error)]
pub enum LuaPackageError {
    #[error("failed to read Lua package file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Lua runtime error in {path}: {source}")]
    Runtime {
        path: PathBuf,
        #[source]
        source: Box<mlua::Error>,
    },
    #[error("Lua package {path} did not return a table")]
    NotATable { path: PathBuf },
    #[error("Lua package {path} returned unsupported value at {location}: {value_type}")]
    UnsupportedValue {
        path: PathBuf,
        location: String,
        value_type: &'static str,
    },
    #[error("schema validation failed for {path}: {message}")]
    Schema { path: PathBuf, message: String },
    #[error("domain validation failed for {path}: {message}")]
    Domain { path: PathBuf, message: String },
    #[error("repository layout failed for {path}: {source}")]
    Repository {
        path: PathBuf,
        #[source]
        source: Box<RepositoryLoadError>,
    },
}

pub fn evaluate_package_directory_script(
    repository_id: &RepositoryId,
    package: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
) -> Result<ResolvedPackage, LuaPackageError> {
    evaluate_package_directory_script_with_host_bindings(
        repository_id,
        package,
        metadata,
        script,
        |_| Ok(()),
    )
}

/// Evaluates a package version script with caller-installed Lua host bindings.
///
/// This is an internal seam for higher-level getter operations to provide
/// getter-owned host functions while keeping `getter-core` independent from
/// provider/cache crates. It does not define a stable public Lua provider API.
pub fn evaluate_package_directory_script_with_host_bindings<F>(
    repository_id: &RepositoryId,
    package: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    install_host_bindings: F,
) -> Result<ResolvedPackage, LuaPackageError>
where
    F: FnOnce(&Lua) -> mlua::Result<()>,
{
    evaluate_package_directory_script_with_luaclass_and_host_bindings(
        repository_id,
        package,
        metadata,
        script,
        None,
        install_host_bindings,
    )
}

/// Evaluates a package directory script with an optional override directory for
/// repository `luaclass.*` modules.
///
/// This allows evaluating an isolated `src_prepare` work copy (so `script.path`,
/// `metadata.jsonc`, and `read_package_file` read from the work copy) while
/// still resolving `require("luaclass.*")` from the original repository tree.
pub fn evaluate_package_directory_script_with_luaclass_and_host_bindings<F>(
    repository_id: &RepositoryId,
    package: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    luaclass_dir_override: Option<&Path>,
    install_host_bindings: F,
) -> Result<ResolvedPackage, LuaPackageError>
where
    F: FnOnce(&Lua) -> mlua::Result<()>,
{
    evaluate_package_with_build(
        repository_id,
        package,
        metadata,
        script,
        luaclass_dir_override,
        install_host_bindings,
    )
    .map(|(package, _)| package)
}

/// Build phases live in a separate files/ script, never in cached package data.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRecipe {
    pub script: String,
    pub source: BuildSource,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub patches: Vec<String>,
    pub install: Option<InstallerDeclaration>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum BuildSource {
    Directory {
        directory: String,
    },
    Archive {
        name: String,
        url: String,
        subdir: Option<String>,
    },
}

pub fn evaluate_package_with_build<F>(
    repository_id: &RepositoryId,
    package: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    luaclass_dir_override: Option<&Path>,
    install_host_bindings: F,
) -> Result<(ResolvedPackage, Option<BuildRecipe>), LuaPackageError>
where
    F: FnOnce(&Lua) -> mlua::Result<()>,
{
    let source = fs::read_to_string(&script.path).map_err(|source| LuaPackageError::ReadFile {
        path: script.path.clone(),
        source,
    })?;
    if source.lines().next() != Some(LUA_API_SHEBANG_V1) {
        return Err(LuaPackageError::Repository {
            path: script.path.clone(),
            source: Box::new(RepositoryLoadError::MissingLuaApiShebang {
                path: script.path.clone(),
                expected: LUA_API_SHEBANG_V1,
            }),
        });
    }
    let mut json = evaluate_package_source_to_json(
        &LuaRepositoryEnvironment::PackageDirectory {
            package,
            luaclass_dir_override,
        },
        &script.path,
        &source,
        install_host_bindings,
    )?;
    let build = json
        .as_object_mut()
        .and_then(|object| object.remove("build"))
        .map(serde_json::from_value)
        .transpose()
        .map_err(|err| LuaPackageError::Schema {
            path: script.path.clone(),
            message: format!("invalid build: {err}"),
        })?;
    Ok((
        validate_package_directory_version_json(repository_id, package, metadata, script, json)?,
        build,
    ))
}

/// Read the installer declared by a package without network or cache access.
/// This also works for fresh packages whose releases have never been checked.
pub fn inspect_package_installer_offline(
    package: &PackageDirectory,
    script: &PackageVersionScript,
) -> Result<Option<InstallerDeclaration>, LuaPackageError> {
    use std::cell::RefCell;
    use std::rc::Rc;

    let source = fs::read_to_string(&script.path).map_err(|source| LuaPackageError::ReadFile {
        path: script.path.clone(),
        source,
    })?;
    if source.lines().next() != Some(LUA_API_SHEBANG_V1) {
        return Err(LuaPackageError::Repository {
            path: script.path.clone(),
            source: Box::new(RepositoryLoadError::MissingLuaApiShebang {
                path: script.path.clone(),
                expected: LUA_API_SHEBANG_V1,
            }),
        });
    }

    #[derive(Default)]
    struct Captured {
        declared_seen: bool,
        declared: Option<JsonValue>,
        constructed: Vec<JsonValue>,
    }
    let captured = Rc::new(RefCell::new(Captured::default()));
    let binding = captured.clone();
    let capture_path = script.path.clone();
    let result = evaluate_package_source_to_json(
        &LuaRepositoryEnvironment::PackageDirectory {
            package,
            luaclass_dir_override: None,
        },
        &script.path,
        &source,
        move |lua| {
            crate::offline_provider_host::install_offline_stub_provider_host(lua)?;
            let declare_state = binding.clone();
            let declare_path = capture_path.clone();
            let declare = lua.create_function(move |_, value: Value| {
                let mut state = declare_state.borrow_mut();
                if !state.declared_seen {
                    state.declared_seen = true;
                    if !matches!(value, Value::Nil) {
                        state.declared = Some(
                            lua_value_to_json(&declare_path, "$.install", value)
                                .map_err(mlua::Error::external)?,
                        );
                    }
                }
                Ok(())
            })?;
            let construct_state = binding;
            let construct = lua.create_function(move |_, value: Value| {
                let json = lua_value_to_json(&capture_path, "$.install", value)
                    .map_err(mlua::Error::external)?;
                construct_state.borrow_mut().constructed.push(json);
                Ok(())
            })?;
            let builtin = getter_builtin_table(lua)?;
            builtin.set("inspect_installer", declare)?;

            let original: Function = lua.globals().get("require")?;
            let wrapped = std::cell::Cell::new(false);
            lua.globals().set(
                "require",
                lua.create_function(move |lua, name: String| {
                    let module: Value = original.call(name.as_str())?;
                    if name == "luaclass.installer" && !wrapped.get() {
                        if let Value::Table(module) = &module {
                            wrapped.set(true);
                            for key in ["portable_archive", "node_package", "python_package"] {
                                let original_constructor: Function = module.get(key)?;
                                let construct = construct.clone();
                                module.set(
                                    key,
                                    lua.create_function(move |_, value: Value| {
                                        let out: Value = original_constructor.call(value)?;
                                        if matches!(out, Value::Table(_)) {
                                            construct.call::<()>(out.clone())?;
                                        }
                                        Ok(out)
                                    })?,
                                )?;
                            }
                        }
                    }
                    Ok(module)
                })?,
            )?;
            Ok(())
        },
    );

    let captured = captured.borrow();
    match result {
        Ok(json) => {
            if let Some(updates) = json.get("updates").and_then(JsonValue::as_array) {
                if let Some(install) = updates
                    .iter()
                    .filter_map(|candidate| candidate.get("install"))
                    .find(|install| !install.is_null())
                {
                    return Ok(Some(InstallerDeclaration::new(install.clone())));
                }
            }
            if let Some(install) = json.get("install").filter(|v| !v.is_null()) {
                return Ok(Some(InstallerDeclaration::new(install.clone())));
            }
            Ok(captured.declared.clone().map(InstallerDeclaration::new))
        }
        Err(error) => {
            if captured.declared_seen {
                return Ok(captured.declared.clone().map(InstallerDeclaration::new));
            }
            if captured.constructed.len() == 1 {
                return Ok(Some(InstallerDeclaration::new(
                    captured.constructed[0].clone(),
                )));
            }
            Err(error)
        }
    }
}

/// Facts from the executing Getter, not the node that submitted the request.
pub fn platform_context(lua: &Lua, host_os: &str, host_arch: &str) -> mlua::Result<Table> {
    let ctx = lua.create_table()?;
    for (key, os, arch) in [
        ("build", std::env::consts::OS, std::env::consts::ARCH),
        ("host", host_os, host_arch),
    ] {
        ctx.set(key, lua.create_table_from([("os", os), ("arch", arch)])?)?;
    }
    Ok(ctx)
}

fn evaluate_package_source_to_json<F>(
    environment: &LuaRepositoryEnvironment<'_>,
    path: &Path,
    source: &str,
    install_host_bindings: F,
) -> Result<JsonValue, LuaPackageError>
where
    F: FnOnce(&Lua) -> mlua::Result<()>,
{
    let path = path.to_path_buf();
    let lua = Lua::new();
    configure_package_path(&lua, environment).map_err(|source| LuaPackageError::Runtime {
        path: path.clone(),
        source: Box::new(source),
    })?;
    remove_unsafe_globals(&lua).map_err(|source| LuaPackageError::Runtime {
        path: path.clone(),
        source: Box::new(source),
    })?;
    install_helpers(&lua, environment).map_err(|source| LuaPackageError::Runtime {
        path: path.clone(),
        source: Box::new(source),
    })?;
    install_host_bindings(&lua).map_err(|source| LuaPackageError::Runtime {
        path: path.clone(),
        source: Box::new(source),
    })?;

    let value = lua
        .load(source)
        .set_name(path.to_string_lossy().as_ref())
        .eval::<Value>()
        .map_err(|source| LuaPackageError::Runtime {
            path: path.clone(),
            source: Box::new(source),
        })?;
    let table = match value {
        Value::Table(table) => table,
        _ => return Err(LuaPackageError::NotATable { path }),
    };
    lua_table_to_json(&path, "$", table)
}

enum LuaRepositoryEnvironment<'a> {
    PackageDirectory {
        package: &'a PackageDirectory,
        luaclass_dir_override: Option<&'a Path>,
    },
}

fn configure_package_path(
    lua: &Lua,
    environment: &LuaRepositoryEnvironment<'_>,
) -> mlua::Result<()> {
    let package: Table = lua.globals().get("package")?;
    package.set("cpath", "")?;
    package.set("loadlib", Value::Nil)?;
    match environment {
        LuaRepositoryEnvironment::PackageDirectory {
            package: package_dir,
            luaclass_dir_override,
        } => {
            package.set("path", "")?;
            install_builtin_luaclass_searcher(lua, &package)?;
            let luaclass_dir = luaclass_dir_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| {
                    package_directory_repository_root(package_dir).join(REPOSITORY_LUACLASS_DIR)
                });
            install_repository_luaclass_searcher(lua, &package, luaclass_dir)?;
        }
    }
    disable_native_module_searchers(&package)
}

/// Use the same repository-local and built-in modules for a separate phase VM.
pub fn build_script_lua(package: &PackageDirectory, luaclass_dir: &Path) -> mlua::Result<Lua> {
    let lua = Lua::new();
    let env = LuaRepositoryEnvironment::PackageDirectory {
        package,
        luaclass_dir_override: Some(luaclass_dir),
    };
    configure_package_path(&lua, &env)?;
    remove_unsafe_globals(&lua)?;
    install_helpers(&lua, &env)?;
    Ok(lua)
}

fn package_directory_repository_root(package: &PackageDirectory) -> PathBuf {
    let mut root = package.path.clone();
    for _ in package.id.to_string().split('/') {
        root.pop();
    }
    root
}

fn disable_native_module_searchers(package: &Table) -> mlua::Result<()> {
    let searchers = package_searchers(package)?;
    let len = searchers.raw_len();
    for index in 4..=len {
        searchers.raw_set(index, Value::Nil)?;
    }
    Ok(())
}

fn remove_unsafe_globals(lua: &Lua) -> mlua::Result<()> {
    let globals = lua.globals();
    let package: Table = globals.get("package")?;
    let loaded: Table = package.get("loaded")?;
    for name in ["os", "io", "debug"] {
        loaded.set(name, Value::Nil)?;
    }
    for name in ["os", "io", "debug", "dofile", "loadfile", "package"] {
        globals.set(name, Value::Nil)?;
    }
    Ok(())
}

fn install_repository_luaclass_searcher(
    lua: &Lua,
    package: &Table,
    luaclass_dir: PathBuf,
) -> mlua::Result<()> {
    install_searcher(
        lua,
        package,
        lua.create_function(move |lua, module: String| {
            let Some(module) = module.strip_prefix("luaclass.") else {
                return lua
                    .create_string("\n\tconstrained repository luaclass searcher only handles luaclass.* modules")
                    .map(Value::String);
            };

            let Some(relative_module) = module_to_relative_path(module) else {
                return lua
                    .create_string(format!("\n\tinvalid repository module name 'luaclass.{module}'"))
                    .map(Value::String);
            };

            let module_path = luaclass_dir.join(&relative_module).with_extension("lua");
            let init_path = luaclass_dir.join(&relative_module).join("init.lua");
            for candidate in [&module_path, &init_path] {
                if candidate.is_file() {
                    let source = fs::read_to_string(candidate).map_err(mlua::Error::external)?;
                    let chunk = lua
                        .load(&source)
                        .set_name(candidate.to_string_lossy().as_ref());
                    return chunk.into_function().map(Value::Function);
                }
            }

            lua.create_string(format!(
                "\n\tno repository module 'luaclass.{module}' in {}",
                luaclass_dir.display()
            ))
            .map(Value::String)
        })?,
    )
}

/// Installs the built-in `luaclass.*` module searcher into `package.searchers`.
/// Rendered package-directory rule returned by `luaclass.autogen.installed_rule`.
#[derive(Debug, Clone)]
pub struct RenderedInstalledAutogenRule {
    pub package_id_kind: String,
    pub package_id_slug: String,
    pub metadata: JsonValue,
    pub version_lua: String,
}

/// Renders an installed-inventory autogen rule via `luaclass.autogen.installed_rule`.
pub fn render_installed_autogen_rule_with_lua(
    installed: &crate::InstalledTarget,
    display_name: &str,
) -> Result<RenderedInstalledAutogenRule, String> {
    let spec = match installed {
        crate::InstalledTarget::AndroidPackage { package_name } => serde_json::json!({
            "kind": "android_package",
            "package_name": package_name,
            "display_name": display_name,
        }),
        crate::InstalledTarget::MagiskModule { module_id } => serde_json::json!({
            "kind": "magisk_module",
            "module_id": module_id,
            "display_name": display_name,
        }),
        crate::InstalledTarget::Generic { id } => serde_json::json!({
            "kind": "generic",
            "id": id,
            "display_name": display_name,
        }),
    };
    let run = || -> mlua::Result<RenderedInstalledAutogenRule> {
        let lua = Lua::new();
        install_builtin_luaclass_loader(&lua)?;
        let require: Function = lua.globals().get("require")?;
        let module: Table = require.call("luaclass.autogen")?;
        let rule_fn: Function = module.get("installed_rule")?;
        let spec_lua = json_value_to_lua(&lua, spec)?;
        let result: Table = rule_fn.call(spec_lua)?;
        let package_id_kind: String = result.get("package_id_kind")?;
        let package_id_slug: String = result.get("package_id_slug")?;
        let version_lua: String = result.get("version_lua")?;
        let metadata_lua: Value = result.get("metadata")?;
        let metadata = lua_value_to_json(
            Path::new("<builtin/luaclass/autogen.lua>"),
            "metadata",
            metadata_lua,
        )
        .map_err(mlua::Error::external)?;
        Ok(RenderedInstalledAutogenRule {
            package_id_kind,
            package_id_slug,
            metadata,
            version_lua,
        })
    };
    run().map_err(|err| err.to_string())
}

pub fn install_builtin_luaclass_loader(lua: &Lua) -> mlua::Result<()> {
    let package: Table = lua.globals().get("package")?;
    install_builtin_luaclass_searcher(lua, &package)
}

fn install_builtin_luaclass_searcher(lua: &Lua, package: &Table) -> mlua::Result<()> {
    install_searcher(
        lua,
        package,
        lua.create_function(move |lua, module: String| {
            let Some(module) = module.strip_prefix("luaclass.") else {
                return lua
                    .create_string("\n\tbuiltin luaclass searcher only handles luaclass.* modules")
                    .map(Value::String);
            };
            if module_to_relative_path(module).is_none() {
                return lua
                    .create_string(format!(
                        "\n\tinvalid builtin luaclass module name 'luaclass.{module}'"
                    ))
                    .map(Value::String);
            }
            let Some((_, source)) = BUILTIN_LUACLASS_MODULES
                .iter()
                .find(|(name, _)| *name == module)
            else {
                return lua
                    .create_string(format!(
                        "\n\tno builtin luaclass module 'luaclass.{module}'"
                    ))
                    .map(Value::String);
            };
            lua.load(*source)
                .set_name(format!("@builtin/luaclass/{module}.lua"))
                .into_function()
                .map(Value::Function)
        })?,
    )
}

fn install_searcher(_lua: &Lua, package: &Table, searcher: Function) -> mlua::Result<()> {
    let searchers = package_searchers(package)?;
    let len = searchers.raw_len();
    for index in (2..=len).rev() {
        let value: Value = searchers.raw_get(index)?;
        searchers.raw_set(index + 1, value)?;
    }
    searchers.raw_set(2, searcher)
}

fn package_searchers(package: &Table) -> mlua::Result<Table> {
    match package.get::<Value>("searchers")? {
        Value::Table(searchers) => Ok(searchers),
        _ => package.get("loaders"),
    }
}

fn module_to_relative_path(module: &str) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    for part in module.split('.') {
        if part.is_empty()
            || part == ".."
            || part.contains('/')
            || part.contains('\\')
            || part.contains(std::path::MAIN_SEPARATOR)
        {
            return None;
        }
        path.push(part);
    }
    if path.as_os_str().is_empty() {
        None
    } else {
        Some(path)
    }
}

thread_local! {
    static PREFERRED_ANDROID_ABIS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Runs `f` with `preferred_abis` exposed to package Lua as
/// `getter.preferred_abis`, so Lua-side Android APK/ABI ordering honours the
/// caller's explicit device ABI preference (e.g. the `preferred_abis` field of
/// `update_check_package_issue_action`). The previous value is restored
/// afterwards, including on panic.
pub fn with_preferred_android_abis<R>(preferred_abis: &[String], f: impl FnOnce() -> R) -> R {
    struct Restore(Vec<String>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = std::mem::take(&mut self.0);
            PREFERRED_ANDROID_ABIS.with(|slot| *slot.borrow_mut() = previous);
        }
    }
    let previous = PREFERRED_ANDROID_ABIS.with(|slot| slot.replace(preferred_abis.to_vec()));
    let _restore = Restore(previous);
    f()
}

/// Applies the shared Lua Android APK/ABI ordering
/// (`luaclass.release_assets.order_apk_first`) to caller-supplied offline
/// update-check fixture candidates.
///
/// Offline fixtures never run package Lua, so GitHub/GitLab release candidates
/// in them would otherwise keep the caller's artifact order and the runner
/// would pick the first artifact. This mirrors the former runner policy scope:
/// Android packages, `github`/`gitlab` sources, excluding Magisk packages and
/// candidates with a declared Magisk, command, or explicit `android_apk`
/// installer. Returns an error message if the Lua helper fails.
#[cfg(feature = "lua")]
pub fn order_offline_fixture_candidates_with_lua(
    package_id: &crate::PackageId,
    candidates: &mut [crate::UpdateCandidate],
    preferred_abis: &[String],
) -> Result<(), String> {
    if package_id.kind() != crate::PackageKind::Android
        || package_id.name.as_str().contains("/magisk/")
    {
        return Ok(());
    }
    let targets: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, candidate)| {
            if !matches!(candidate.source.as_deref(), Some("github" | "gitlab")) {
                return false;
            }
            if let Some(install) = candidate.install.as_ref() {
                if matches!(
                    install.parse(),
                    Ok(crate::Installer::MagiskModule(_)
                        | crate::Installer::Command(_)
                        | crate::Installer::AndroidApk(_))
                ) {
                    return false;
                }
            }
            candidate.artifacts.len() > 1
        })
        .map(|(index, _)| index)
        .collect();
    if targets.is_empty() {
        return Ok(());
    }

    let lua = Lua::new();
    let package: Table = lua.globals().get("package").map_err(|e| e.to_string())?;
    package.set("path", "").map_err(|e| e.to_string())?;
    package.set("cpath", "").map_err(|e| e.to_string())?;
    install_builtin_luaclass_searcher(&lua, &package).map_err(|e| e.to_string())?;
    let getter = lua.create_table().map_err(|e| e.to_string())?;
    getter
        .set("platform", std::env::consts::OS)
        .map_err(|e| e.to_string())?;
    getter
        .set("arch", std::env::consts::ARCH)
        .map_err(|e| e.to_string())?;
    let scoped = PREFERRED_ANDROID_ABIS.with(|slot| slot.borrow().clone());
    let abis: &[String] = if preferred_abis.is_empty() {
        &scoped
    } else {
        preferred_abis
    };
    if !abis.is_empty() {
        let table = lua.create_table().map_err(|e| e.to_string())?;
        for (index, abi) in abis.iter().enumerate() {
            table
                .raw_set(index + 1, abi.as_str())
                .map_err(|e| e.to_string())?;
        }
        getter
            .set("preferred_abis", table)
            .map_err(|e| e.to_string())?;
    }
    lua.globals()
        .set("getter", getter)
        .map_err(|e| e.to_string())?;
    let order: mlua::Function = lua
        .load(
            r#"
local release_assets = require("luaclass.release_assets")
return function(artifacts)
  return release_assets.order_apk_first(artifacts)
end
"#,
        )
        .eval()
        .map_err(|e| e.to_string())?;

    for index in targets {
        let artifacts = &candidates[index].artifacts;
        let input = json_value_to_lua(
            &lua,
            serde_json::to_value(artifacts).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let output: mlua::Value = order.call(input).map_err(|e| e.to_string())?;
        let json = lua_value_to_json(Path::new("<offline artifact ordering>"), "$", output)
            .map_err(|e| e.to_string())?;
        let ordered: Vec<crate::UpdateArtifact> =
            serde_json::from_value(json).map_err(|e| e.to_string())?;
        if ordered.len() == artifacts.len() {
            candidates[index].artifacts = ordered;
        }
    }
    Ok(())
}

/// Inspect an ELF binary's `PT_INTERP` segment to identify the dynamic linker's
/// C library (`"musl"` vs `"gnu"`). Pure safe Rust; returns `None` for scripts,
/// static binaries, or non-ELF inputs.
#[cfg(any(target_os = "linux", test))]
fn detect_libc_from_elf_interp(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    let class = bytes[4]; // 1 = ELF32, 2 = ELF64
    let data = bytes[5]; // 1 = little-endian, 2 = big-endian
    let le = match data {
        1 => true,
        2 => false,
        _ => return None,
    };
    let read_u16 = |off: usize| -> Option<u16> {
        let s: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        })
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let s: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(s)
        } else {
            u64::from_be_bytes(s)
        })
    };

    let (phoff, phentsize, phnum) = match class {
        1 => (
            read_u32(28)? as usize,
            read_u16(42)? as usize,
            read_u16(44)? as usize,
        ),
        2 => (
            usize::try_from(read_u64(32)?).ok()?,
            read_u16(54)? as usize,
            read_u16(56)? as usize,
        ),
        _ => return None,
    };

    const PT_INTERP: u32 = 3;
    for i in 0..phnum.min(64) {
        let base = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let p_type = read_u32(base)?;
        if p_type != PT_INTERP {
            continue;
        }
        let (off, sz) = match class {
            1 => (read_u32(base + 4)? as usize, read_u32(base + 16)? as usize),
            2 => (
                usize::try_from(read_u64(base + 8)?).ok()?,
                usize::try_from(read_u64(base + 32)?).ok()?,
            ),
            _ => return None,
        };
        let end = off.checked_add(sz.min(512))?;
        let slice = bytes.get(off..end)?;
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let interp = std::str::from_utf8(&slice[..nul]).ok()?;
        if interp.contains("ld-musl") {
            return Some("musl");
        }
        if interp.contains("ld-linux") || interp.contains("ld64.so") || interp.contains("ld.so") {
            return Some("gnu");
        }
    }
    None
}

/// Detect the Linux host C library (`"gnu"` or `"musl"`), or `None` on
/// non-Linux platforms.
///
/// Inspects the host OS's own userland binaries (`/bin/sh`, `/usr/bin/env`)
/// via ELF `PT_INTERP` first so:
/// - a static musl `getter` binary running on a glibc host still reports `"gnu"`,
/// - an Alpine/musl host with `gcompat` installed still reports `"musl"`, and
/// - a glibc host with `musl-dev` installed still reports `"gnu"`.
fn detect_host_libc() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        for probe in ["/bin/sh", "/usr/bin/env", "/bin/busybox"] {
            if let Ok(mut file) = std::fs::File::open(probe) {
                use std::io::Read;
                let mut buf = vec![0u8; 8192];
                if let Ok(n) = file.read(&mut buf) {
                    if let Some(libc) = detect_libc_from_elf_interp(&buf[..n]) {
                        return Some(libc);
                    }
                }
            }
        }
        if let Ok(os_release) = std::fs::read_to_string("/etc/os-release") {
            let lower = os_release.to_ascii_lowercase();
            if lower.contains("id=alpine")
                || lower.contains("id=\"alpine\"")
                || lower.contains("id=chimera")
                || lower.contains("id=adelie")
            {
                return Some("musl");
            }
        }
        const GLIBC_LINKERS: &[&str] = &[
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/lib/ld-linux-aarch64.so.1",
            "/lib64/ld-linux-aarch64.so.1",
            "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            "/lib/ld-linux-armhf.so.3",
            "/lib/ld-linux.so.2",
        ];
        const MUSL_LINKERS: &[&str] = &[
            "/lib/ld-musl-x86_64.so.1",
            "/lib/ld-musl-aarch64.so.1",
            "/lib/ld-musl-armhf.so.1",
            "/lib/ld-musl-i386.so.1",
        ];
        if GLIBC_LINKERS.iter().any(|path| Path::new(path).exists()) {
            return Some("gnu");
        }
        if MUSL_LINKERS.iter().any(|path| Path::new(path).exists()) {
            return Some("musl");
        }
        if cfg!(target_env = "musl") {
            Some("musl")
        } else {
            Some("gnu")
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Detect the x86/x86_64 CPU instruction-set tier (`"modern"` when both SSE4.2
/// and AVX2 are supported, matching `xz-dev/pi` / Bun's `modern` vs `baseline`
/// definition; `"baseline"` otherwise), or `None` on non-x86 architectures.
fn detect_host_cpu_variant() -> Option<&'static str> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("sse4.2")
        {
            Some("modern")
        } else {
            Some("baseline")
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        None
    }
}

fn install_helpers(lua: &Lua, environment: &LuaRepositoryEnvironment<'_>) -> mlua::Result<()> {
    lua.globals().set(
        "ctx",
        platform_context(lua, std::env::consts::OS, std::env::consts::ARCH)?,
    )?;
    let getter = lua.create_table()?;
    getter.set("platform", std::env::consts::OS)?;
    getter.set("arch", std::env::consts::ARCH)?;
    if let Some(libc) = detect_host_libc() {
        getter.set("libc", libc)?;
    }
    if let Some(cpu_variant) = detect_host_cpu_variant() {
        getter.set("cpu_variant", cpu_variant)?;
    }
    let preferred_abis = PREFERRED_ANDROID_ABIS.with(|slot| slot.borrow().clone());
    if !preferred_abis.is_empty() {
        let abis = lua.create_table_with_capacity(preferred_abis.len(), 0)?;
        for (index, abi) in preferred_abis.iter().enumerate() {
            abis.raw_set(index + 1, abi.as_str())?;
        }
        getter.set("preferred_abis", abis)?;
    }
    let has_bridge = lua.create_function(|_, _: String| Ok(false))?;
    getter.set("has_bridge", has_bridge.clone())?;

    let json_decode = lua.create_function(|lua, raw: String| {
        let value: JsonValue = serde_json::from_str(&raw).map_err(mlua::Error::external)?;
        json_value_to_lua(lua, value)
    })?;
    let json_encode = lua.create_function(|_, value: Value| {
        let json = lua_value_to_json(Path::new("<getter.json.encode>"), "$", value)
            .map_err(mlua::Error::external)?;
        serde_json::to_string(&json).map_err(mlua::Error::external)
    })?;
    let json_table = lua.create_table()?;
    json_table.set("decode", json_decode.clone())?;
    json_table.set("encode", json_encode.clone())?;
    crate::json_view::install_json_view_helpers(lua, &json_table)?;
    let xml_table = lua.create_table()?;
    crate::xml_view::install_xml_view_helpers(lua, &xml_table)?;
    getter.set("xml", xml_table)?;
    getter.set("json", json_table)?;

    let view_table = lua.create_table()?;
    crate::json_view::install_view_helpers(lua, &view_table)?;
    getter.set("view", view_table)?;

    let sha512_fn = lua.create_function(|_, input: mlua::LuaString| {
        use sha2::Digest;
        let mut hasher = sha2::Sha512::new();
        hasher.update(input.as_bytes());
        Ok(crate::hex_lower(hasher.finalize()))
    })?;
    let hash_table = lua.create_table()?;
    hash_table.set("sha512", sha512_fn.clone())?;
    getter.set("hash", hash_table)?;

    let version_compare_fn = lua.create_function(|_, (left, right): (String, String)| {
        let ord = match crate::update::compare_versions(&left, &right) {
            std::cmp::Ordering::Less => -1i8,
            std::cmp::Ordering::Equal => 0i8,
            std::cmp::Ordering::Greater => 1i8,
        };
        Ok(ord)
    })?;
    let version_table = lua.create_table()?;
    version_table.set("compare", version_compare_fn.clone())?;
    getter.set("version", version_table)?;

    let getter_builtin = getter_builtin_table(lua)?;
    getter_builtin.set("has_bridge", has_bridge)?;
    let builtin_json = lua.create_table()?;
    builtin_json.set("decode", json_decode)?;
    builtin_json.set("encode", json_encode)?;
    crate::json_view::install_json_view_helpers(lua, &builtin_json)?;
    getter_builtin.set("json", builtin_json)?;
    let builtin_view = lua.create_table()?;
    crate::json_view::install_view_helpers(lua, &builtin_view)?;
    getter_builtin.set("view", builtin_view)?;
    let builtin_hash = lua.create_table()?;
    builtin_hash.set("sha512", sha512_fn)?;
    getter_builtin.set("hash", builtin_hash)?;
    let builtin_version = lua.create_table()?;
    builtin_version.set("compare", version_compare_fn)?;
    getter_builtin.set("version", builtin_version)?;

    lua.globals().set("getter", getter)?;

    let package_fn = lua.create_function(|_, table: Table| Ok(table))?;
    lua.globals().set("package_def", package_fn.clone())?;
    lua.globals().set("package_version", package_fn.clone())?;
    lua.globals().set("android_app", package_fn.clone())?;
    lua.globals().set("magisk_module", package_fn.clone())?;
    lua.globals().set("generic_package", package_fn)?;
    let LuaRepositoryEnvironment::PackageDirectory { package, .. } = environment;
    install_package_file_helpers(lua, package)?;
    Ok(())
}

fn install_package_file_helpers(lua: &Lua, package: &PackageDirectory) -> mlua::Result<()> {
    let files_root = package.path.join("files");
    let read_package_file = lua.create_function(move |lua, requested_path: String| {
        let relative_path = package_file_relative_path(&requested_path)?;
        let path = files_root.join(relative_path);
        let metadata = fs::metadata(&path).map_err(mlua::Error::external)?;
        if !metadata.is_file() {
            return Err(mlua::Error::external(format!(
                "read_package_file target {} is not a file",
                path.display()
            )));
        }
        let bytes = fs::read(&path).map_err(mlua::Error::external)?;
        lua.create_string(&bytes)
    })?;

    let globals = lua.globals();
    let getter_builtin = getter_builtin_table(lua)?;
    getter_builtin.set("read_package_file", read_package_file.clone())?;
    globals.set("read_package_file", read_package_file)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuaHttpGetRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub cache: bool,
}

/// Installs the Lua `http_get` host seam for a caller-provided transport.
///
/// Plain package evaluation does not install this function. Higher-level
/// getter operations/runtime code must deliberately provide a handler and own
/// provider policy, permission checks, Manifest validation, and cache behavior.
pub fn install_http_get_host<F>(lua: &Lua, handler: F) -> mlua::Result<()>
where
    F: Fn(LuaHttpGetRequest) -> mlua::Result<Vec<u8>> + 'static,
{
    let http_get = lua.create_function(move |lua, args: mlua::Variadic<Value>| {
        let request = lua_http_get_request_from_args(args)?;
        let bytes = handler(request)?;
        lua.create_string(&bytes)
    })?;
    let globals = lua.globals();
    let getter_builtin = getter_builtin_table(lua)?;
    getter_builtin.set("http_get", http_get.clone())?;
    globals.set("http_get", http_get)
}

const READONLY_MARKER_KEY: &str = "__getter_readonly";

fn getter_builtin_table(lua: &Lua) -> mlua::Result<Table> {
    let globals = lua.globals();
    match globals.get::<Value>("getter_builtin")? {
        Value::Table(table) => Ok(table),
        Value::Nil => {
            let table = lua.create_table()?;
            globals.set("getter_builtin", table.clone())?;
            Ok(table)
        }
        _ => Err(mlua::Error::external("getter_builtin must be a table")),
    }
}

/// Locks the global `getter_builtin` table and any nested tables inside it
/// (such as `getter_builtin.provider.fdroid` and `getter_builtin.provider.github`)
/// behind read-only proxy tables whose metatables reject writes (`__newindex`
/// error) and hide themselves (`__metatable = false`).
///
/// Must be called after Rust host bindings finish populating `getter_builtin`
/// and before executing any user Lua hooks. Calling it more than once is a
/// safe no-op (idempotent).
pub fn freeze_getter_builtin(lua: &Lua) -> mlua::Result<()> {
    let globals = lua.globals();
    match globals.get::<Value>("getter_builtin")? {
        Value::Table(table) => {
            let mut visiting = Vec::new();
            let frozen = freeze_table_recursive(lua, table, "getter_builtin", &mut visiting)?;
            globals.set("getter_builtin", frozen)
        }
        Value::Nil => Ok(()),
        _ => Err(mlua::Error::external("getter_builtin must be a table")),
    }
}

fn freeze_table_recursive(
    lua: &Lua,
    table: Table,
    label: &str,
    visiting: &mut Vec<*const std::ffi::c_void>,
) -> mlua::Result<Table> {
    if let Some(mt) = table.metatable() {
        if mt.get::<Option<bool>>(READONLY_MARKER_KEY)? == Some(true) {
            return Ok(table);
        }
    }

    let ptr = table.to_pointer();
    if visiting.contains(&ptr) {
        return Err(mlua::Error::external(format!(
            "cannot freeze cyclic table '{label}'"
        )));
    }
    visiting.push(ptr);

    let backing = lua.create_table()?;
    let mut entries = Vec::new();
    for pair in table.pairs::<Value, Value>() {
        entries.push(pair?);
    }
    for (key, value) in entries {
        let frozen_value = match value {
            Value::Table(child) => {
                let child_label = format!("{label}.{}", format_lua_key(&key));
                Value::Table(freeze_table_recursive(lua, child, &child_label, visiting)?)
            }
            other => other,
        };
        backing.raw_set(key, frozen_value)?;
    }

    visiting.pop();

    let proxy = lua.create_table()?;
    let mt = lua.create_table()?;
    mt.set("__index", backing)?;
    let err_label = label.to_owned();
    mt.set(
        "__newindex",
        lua.create_function(
            move |_, (_t, key, _val): (Table, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::external(format!(
                    "{err_label} is read-only and cannot modify key '{}'",
                    format_lua_key(&key)
                )))
            },
        )?,
    )?;
    mt.set("__metatable", false)?;
    mt.set(READONLY_MARKER_KEY, true)?;
    proxy.set_metatable(Some(mt))?;
    Ok(proxy)
}

fn format_lua_key(key: &Value) -> String {
    match key {
        Value::String(s) => s
            .to_str()
            .map(|b| b.to_owned())
            .unwrap_or_else(|_| "<non-utf8>".to_owned()),
        Value::Integer(i) => i.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Boolean(b) => b.to_string(),
        other => other.type_name().to_owned(),
    }
}

fn lua_http_get_request_from_args(args: mlua::Variadic<Value>) -> mlua::Result<LuaHttpGetRequest> {
    if args.is_empty() || args.len() > 2 {
        return Err(mlua::Error::external(
            "http_get expects url and optional options table",
        ));
    }
    let url = match &args[0] {
        Value::String(value) => value.to_str()?.to_owned(),
        _ => return Err(mlua::Error::external("http_get url must be a string")),
    };
    if url.trim().is_empty() {
        return Err(mlua::Error::external("http_get url must not be empty"));
    }
    let mut request = LuaHttpGetRequest {
        url,
        headers: BTreeMap::new(),
        cache: false,
    };
    match args.get(1) {
        None | Some(Value::Nil) => {}
        Some(Value::Table(options)) => apply_http_get_options(&mut request, options)?,
        Some(_) => return Err(mlua::Error::external("http_get options must be a table")),
    }
    Ok(request)
}

fn apply_http_get_options(request: &mut LuaHttpGetRequest, options: &Table) -> mlua::Result<()> {
    for pair in options.clone().pairs::<Value, Value>() {
        let (key, _) = pair?;
        match key {
            Value::String(value) if matches!(value.to_str()?.as_ref(), "cache" | "headers") => {}
            Value::String(value) => {
                return Err(mlua::Error::external(format!(
                    "http_get unsupported option '{}'",
                    value.to_str()?
                )))
            }
            _ => {
                return Err(mlua::Error::external(
                    "http_get option keys must be strings",
                ))
            }
        }
    }

    match options.get::<Value>("cache")? {
        Value::Nil => {}
        Value::Boolean(value) => request.cache = value,
        _ => {
            return Err(mlua::Error::external(
                "http_get options.cache must be a boolean",
            ))
        }
    }

    match options.get::<Value>("headers")? {
        Value::Nil => {}
        Value::Table(headers) => {
            for pair in headers.pairs::<Value, Value>() {
                let (key, value) = pair?;
                let key = match key {
                    Value::String(value) => value.to_str()?.to_owned(),
                    _ => {
                        return Err(mlua::Error::external(
                            "http_get headers keys must be strings",
                        ))
                    }
                };
                let value = match value {
                    Value::String(value) => value.to_str()?.to_owned(),
                    _ => {
                        return Err(mlua::Error::external(
                            "http_get headers values must be strings",
                        ))
                    }
                };
                request.headers.insert(key, value);
            }
        }
        _ => {
            return Err(mlua::Error::external(
                "http_get options.headers must be a table",
            ))
        }
    }
    Ok(())
}

fn package_file_relative_path(path: &str) -> mlua::Result<PathBuf> {
    let mut relative = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            std::path::Component::Normal(part) => relative.push(part),
            _ => {
                return Err(mlua::Error::external(
                    "read_package_file path must be relative to files/ and must not contain special path components",
                ))
            }
        }
    }
    if relative.as_os_str().is_empty() {
        return Err(mlua::Error::external(
            "read_package_file path must not be empty",
        ));
    }
    Ok(relative)
}

fn json_value_to_lua(lua: &Lua, value: JsonValue) -> mlua::Result<Value> {
    match value {
        JsonValue::Null => Ok(Value::Nil),
        JsonValue::Bool(boolean) => Ok(Value::Boolean(boolean)),
        JsonValue::Number(number) => {
            if let Some(integer) = number.as_i64() {
                // Integer conversion is fallible on 32-bit targets and infallible on 64-bit.
                match mlua::Integer::try_from(integer) {
                    Ok(lua_int) => return Ok(Value::Integer(lua_int)),
                    #[allow(unreachable_patterns)]
                    Err(_) => return Ok(Value::Number(integer as f64)),
                }
            }
            if let Some(unsigned) = number.as_u64() {
                if let Ok(lua_int) = mlua::Integer::try_from(unsigned) {
                    return Ok(Value::Integer(lua_int));
                }
            }
            number
                .as_f64()
                .map(Value::Number)
                .ok_or_else(|| mlua::Error::external(format!("unsupported JSON number {number}")))
        }
        JsonValue::String(text) => Ok(Value::String(lua.create_string(&text)?)),
        JsonValue::Array(items) => {
            let table = lua.create_table_with_capacity(items.len(), 0)?;
            for (index, item) in items.into_iter().enumerate() {
                table.set(index + 1, json_value_to_lua(lua, item)?)?;
            }
            Ok(Value::Table(table))
        }
        JsonValue::Object(map) => {
            let table = lua.create_table_with_capacity(0, map.len())?;
            for (key, item) in map {
                table.set(key, json_value_to_lua(lua, item)?)?;
            }
            Ok(Value::Table(table))
        }
    }
}

fn lua_table_to_json(
    path: &Path,
    location: &str,
    table: Table,
) -> Result<JsonValue, LuaPackageError> {
    if is_array_table(&table).map_err(|source| LuaPackageError::Runtime {
        path: path.to_path_buf(),
        source: Box::new(source),
    })? {
        let mut array = Vec::new();
        for pair in table.sequence_values::<Value>() {
            let value = pair.map_err(|source| LuaPackageError::Runtime {
                path: path.to_path_buf(),
                source: Box::new(source),
            })?;
            array.push(lua_value_to_json(path, &format!("{location}[]"), value)?);
        }
        Ok(JsonValue::Array(array))
    } else {
        let mut object = Map::new();
        for pair in table.pairs::<Value, Value>() {
            let (key, value) = pair.map_err(|source| LuaPackageError::Runtime {
                path: path.to_path_buf(),
                source: Box::new(source),
            })?;
            let key = match key {
                Value::String(value) => value
                    .to_str()
                    .map_err(|source| LuaPackageError::Runtime {
                        path: path.to_path_buf(),
                        source: Box::new(source),
                    })?
                    .to_owned(),
                Value::Integer(value) => value.to_string(),
                _ => {
                    return Err(LuaPackageError::UnsupportedValue {
                        path: path.to_path_buf(),
                        location: format!("{location}.<key>"),
                        value_type: key.type_name(),
                    })
                }
            };
            let child_location = format!("{location}.{key}");
            object.insert(key, lua_value_to_json(path, &child_location, value)?);
        }
        Ok(JsonValue::Object(object))
    }
}

fn lua_value_to_json(
    path: &Path,
    location: &str,
    value: Value,
) -> Result<JsonValue, LuaPackageError> {
    match value {
        Value::Nil => Ok(JsonValue::Null),
        Value::Boolean(value) => Ok(JsonValue::Bool(value)),
        Value::Integer(value) => Ok(JsonValue::Number(Number::from(value))),
        Value::Number(value) => Number::from_f64(value)
            .map(JsonValue::Number)
            .ok_or_else(|| LuaPackageError::UnsupportedValue {
                path: path.to_path_buf(),
                location: location.to_owned(),
                value_type: "non-finite number",
            }),
        Value::String(value) => Ok(JsonValue::String(
            value
                .to_str()
                .map_err(|source| LuaPackageError::Runtime {
                    path: path.to_path_buf(),
                    source: Box::new(source),
                })?
                .to_owned(),
        )),
        Value::Table(table) => lua_table_to_json(path, location, table),
        Value::UserData(ud) => match crate::json_view::try_userdata_to_json(&ud) {
            Ok(Some(json)) => Ok(json),
            Ok(None) => Err(LuaPackageError::UnsupportedValue {
                path: path.to_path_buf(),
                location: location.to_owned(),
                value_type: "userdata",
            }),
            Err(err) => Err(LuaPackageError::Runtime {
                path: path.to_path_buf(),
                source: Box::new(mlua::Error::external(err)),
            }),
        },
        _ => Err(LuaPackageError::UnsupportedValue {
            path: path.to_path_buf(),
            location: location.to_owned(),
            value_type: value.type_name(),
        }),
    }
}

fn is_array_table(table: &Table) -> mlua::Result<bool> {
    let len = table.raw_len();
    if len == 0 {
        // Empty tables are accepted as objects by default. Package schemas avoid
        // ambiguous empty array/object requirements at this boundary.
        return Ok(false);
    }
    let mut count = 0usize;
    for pair in table.clone().pairs::<Value, Value>() {
        let (key, _) = pair?;
        match key {
            Value::Integer(index) if index >= 1 && (index as usize) <= len => count += 1,
            _ => return Ok(false),
        }
    }
    Ok(count == len)
}

fn validate_package_directory_version_json(
    repository_id: &RepositoryId,
    package: &PackageDirectory,
    metadata: &PackageDirectoryMetadata,
    script: &PackageVersionScript,
    value: JsonValue,
) -> Result<ResolvedPackage, LuaPackageError> {
    let object = value.as_object().ok_or_else(|| LuaPackageError::Schema {
        path: script.path.clone(),
        message: "package value must be an object".to_owned(),
    })?;
    if object.contains_key("id") {
        return Err(LuaPackageError::Schema {
            path: script.path.clone(),
            message: "field 'id' must not be declared by package version scripts; package id is derived from path".to_owned(),
        });
    }
    let name = object
        .get("name")
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| metadata.display_name_for(&package.id));
    let mut package = package_from_version_json(
        repository_id.clone(),
        package.id.clone(),
        name,
        metadata_permissions_for_script(metadata, &script.file_name),
        &script.path,
        object,
    )?;
    apply_metadata_installed_target(&mut package, metadata, &script.path)?;
    if !metadata.depends.is_empty() {
        let mut merged = metadata.depends.clone();
        for dep in package.depends {
            if !merged.contains(&dep) {
                merged.push(dep);
            }
        }
        package.depends = merged;
    }
    Ok(package)
}

fn apply_metadata_installed_target(
    package: &mut ResolvedPackage,
    metadata: &PackageDirectoryMetadata,
    path: &Path,
) -> Result<(), LuaPackageError> {
    let metadata_target = metadata_installed_target(metadata);
    if package.installed.is_empty() {
        package.installed.push(metadata_target);
        return Ok(());
    }
    if package.installed == [metadata_target] {
        return Ok(());
    }
    Err(LuaPackageError::Domain {
        path: path.to_path_buf(),
        message: "field 'installed' must match package metadata identity".to_owned(),
    })
}

/// Read the static identity even when the script cannot run without a grant.
pub fn metadata_installed_target(metadata: &PackageDirectoryMetadata) -> InstalledTarget {
    metadata_installed_target_for_platform(metadata, std::env::consts::OS)
}

pub fn metadata_installed_target_for_platform(
    metadata: &PackageDirectoryMetadata,
    platform: &str,
) -> InstalledTarget {
    if let Some(package_name) = metadata.effective_android_package(platform) {
        return InstalledTarget::AndroidPackage {
            package_name: package_name.to_owned(),
        };
    }
    match &metadata.package {
        PackageTypeMetadata::AndroidApp { android } => InstalledTarget::AndroidPackage {
            package_name: android.package_name.clone(),
        },
        PackageTypeMetadata::MagiskModule { magisk } => InstalledTarget::MagiskModule {
            module_id: magisk.module_id.clone(),
        },
        PackageTypeMetadata::Generic { generic, .. } => InstalledTarget::Generic {
            id: generic.id.clone(),
        },
    }
}

fn metadata_permissions_for_script(
    metadata: &PackageDirectoryMetadata,
    file_name: &str,
) -> PackagePermissions {
    PackagePermissions {
        free_network: metadata
            .permissions_for(file_name)
            .contains(&PackageLuaPermission::AllowFreeNetwork),
    }
}

fn package_from_version_json(
    repository: RepositoryId,
    id: PackageId,
    name: String,
    default_permissions: PackagePermissions,
    path: &Path,
    object: &Map<String, JsonValue>,
) -> Result<ResolvedPackage, LuaPackageError> {
    let installed = parse_installed_targets(path, object.get("installed"))?;
    let permissions = match object.get("permissions") {
        Some(value) => parse_permissions(path, Some(value))?,
        None => default_permissions,
    };
    let source_priority =
        parse_string_array(path, "source_priority", object.get("source_priority"))?;
    let updates = parse_update_candidates(path, object.get("updates"))?;
    let depends = parse_depends_fields(path, object)?;

    Ok(ResolvedPackage {
        id,
        repository,
        name,
        installed,
        permissions,
        source_priority,
        updates,
        depends,
    })
}

fn parse_depends_fields(
    path: &Path,
    object: &Map<String, JsonValue>,
) -> Result<Vec<String>, LuaPackageError> {
    let mut merged = Vec::new();
    for field in ["depends", "dependencies"] {
        for dep in parse_string_array(path, field, object.get(field))? {
            let trimmed = dep.trim();
            if trimmed.is_empty() {
                return Err(LuaPackageError::Schema {
                    path: path.to_path_buf(),
                    message: format!("field '{field}' entries must not be empty"),
                });
            }
            if !merged.iter().any(|existing: &String| existing == trimmed) {
                merged.push(trimmed.to_owned());
            }
        }
    }
    Ok(merged)
}

fn reject_unknown_keys(
    path: &Path,
    object: &Map<String, JsonValue>,
    kind: &str,
    allowed: &[&str],
) -> Result<(), LuaPackageError> {
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(LuaPackageError::Schema {
            path: path.to_path_buf(),
            message: format!("unknown {kind} field '{key}'"),
        });
    }
    Ok(())
}

fn required_nonempty_string<'a>(
    path: &Path,
    object: &'a Map<String, JsonValue>,
    field: &str,
) -> Result<&'a str, LuaPackageError> {
    let value = required_string(path, object, field)?;
    if value.is_empty() {
        return Err(LuaPackageError::Schema {
            path: path.to_path_buf(),
            message: format!("string field '{field}' must not be empty"),
        });
    }
    Ok(value)
}

fn required_string<'a>(
    path: &Path,
    object: &'a Map<String, JsonValue>,
    field: &str,
) -> Result<&'a str, LuaPackageError> {
    object
        .get(field)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| LuaPackageError::Schema {
            path: path.to_path_buf(),
            message: format!("required string field '{field}' is missing"),
        })
}

fn parse_installed_targets(
    path: &Path,
    value: Option<&JsonValue>,
) -> Result<Vec<InstalledTarget>, LuaPackageError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let array = value.as_array().ok_or_else(|| LuaPackageError::Schema {
        path: path.to_path_buf(),
        message: "field 'installed' must be an array".to_owned(),
    })?;
    array
        .iter()
        .map(|item| {
            let object = item.as_object().ok_or_else(|| LuaPackageError::Schema {
                path: path.to_path_buf(),
                message: "installed entries must be objects".to_owned(),
            })?;
            let kind = required_string(path, object, "kind")?;
            match kind {
                "android_package" => Ok(InstalledTarget::AndroidPackage {
                    package_name: required_string(path, object, "package_name")?.to_owned(),
                }),
                "magisk_module" => Ok(InstalledTarget::MagiskModule {
                    module_id: required_string(path, object, "module_id")?.to_owned(),
                }),
                "generic" => Ok(InstalledTarget::Generic {
                    id: required_string(path, object, "id")?.to_owned(),
                }),
                other => Err(LuaPackageError::Schema {
                    path: path.to_path_buf(),
                    message: format!("unknown installed target kind '{other}'"),
                }),
            }
        })
        .collect()
}

fn parse_update_candidates(
    path: &Path,
    value: Option<&JsonValue>,
) -> Result<Vec<UpdateCandidate>, LuaPackageError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let array = value.as_array().ok_or_else(|| LuaPackageError::Schema {
        path: path.to_path_buf(),
        message: "field 'updates' must be an array".to_owned(),
    })?;
    array
        .iter()
        .map(|item| {
            let object = item.as_object().ok_or_else(|| LuaPackageError::Schema {
                path: path.to_path_buf(),
                message: "updates entries must be objects".to_owned(),
            })?;
            reject_unknown_keys(
                path,
                object,
                "update candidate",
                &[
                    "version",
                    "version_code",
                    "changelog",
                    "channel",
                    "source",
                    "artifacts",
                    "install",
                    "depends",
                    "dependencies",
                ],
            )?;
            let artifacts = parse_update_artifacts(path, object.get("artifacts"))?;
            let install = object
                .get("install")
                .cloned()
                .map(InstallerDeclaration::new);
            let depends = parse_depends_fields(path, object)?;
            Ok(UpdateCandidate {
                version: required_string(path, object, "version")?.to_owned(),
                version_code: optional_i64(path, object, "version_code")?,
                changelog: optional_string(object, "changelog"),
                channel: optional_string(object, "channel"),
                source: optional_string(object, "source"),
                artifacts,
                install,
                depends,
            })
        })
        .collect()
}

fn parse_update_artifacts(
    path: &Path,
    value: Option<&JsonValue>,
) -> Result<Vec<UpdateArtifact>, LuaPackageError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.as_object().is_some_and(serde_json::Map::is_empty) {
        return Ok(Vec::new());
    }
    let array = value.as_array().ok_or_else(|| LuaPackageError::Schema {
        path: path.to_path_buf(),
        message: "field 'artifacts' must be an array".to_owned(),
    })?;
    let artifacts = array
        .iter()
        .map(|item| {
            let object = item.as_object().ok_or_else(|| LuaPackageError::Schema {
                path: path.to_path_buf(),
                message: "artifact entries must be objects".to_owned(),
            })?;
            reject_unknown_keys(
                path,
                object,
                "artifact",
                &[
                    "name",
                    "url",
                    "content_type",
                    "file_name",
                    "sha256",
                    "checksum_url",
                    "size",
                    "manual_only",
                ],
            )?;
            let name = required_nonempty_string(path, object, "name")?.to_owned();
            let manual_only = match object.get("manual_only") {
                None | Some(JsonValue::Null) => false,
                Some(JsonValue::Bool(value)) => *value,
                Some(_) => {
                    return Err(LuaPackageError::Schema {
                        path: path.to_path_buf(),
                        message: "artifact field 'manual_only' must be a boolean".to_owned(),
                    })
                }
            };
            Ok(UpdateArtifact {
                name,
                url: required_string(path, object, "url")?.to_owned(),
                content_type: optional_string(object, "content_type"),
                file_name: optional_string(object, "file_name"),
                sha256: optional_string(object, "sha256"),
                checksum_url: optional_string(object, "checksum_url"),
                size: optional_u64(path, object, "size")?,
                manual_only,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut names = std::collections::HashSet::new();
    for artifact in &artifacts {
        if !names.insert(&artifact.name) {
            return Err(LuaPackageError::Schema {
                path: path.to_path_buf(),
                message: format!("duplicate artifact name '{}'", artifact.name),
            });
        }
    }
    Ok(artifacts)
}

fn optional_string(object: &Map<String, JsonValue>, field: &str) -> Option<String> {
    object
        .get(field)
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
}

fn optional_i64(
    path: &Path,
    object: &Map<String, JsonValue>,
    field: &str,
) -> Result<Option<i64>, LuaPackageError> {
    object
        .get(field)
        .map(|value| {
            value.as_i64().ok_or_else(|| LuaPackageError::Schema {
                path: path.to_path_buf(),
                message: format!("field '{field}' must be an integer"),
            })
        })
        .transpose()
}

fn optional_u64(
    path: &Path,
    object: &Map<String, JsonValue>,
    field: &str,
) -> Result<Option<u64>, LuaPackageError> {
    object
        .get(field)
        .map(|value| {
            value.as_u64().ok_or_else(|| LuaPackageError::Schema {
                path: path.to_path_buf(),
                message: format!("field '{field}' must be an unsigned integer"),
            })
        })
        .transpose()
}

fn parse_permissions(
    path: &Path,
    value: Option<&JsonValue>,
) -> Result<PackagePermissions, LuaPackageError> {
    let Some(value) = value else {
        return Ok(PackagePermissions::default());
    };
    let object = value.as_object().ok_or_else(|| LuaPackageError::Schema {
        path: path.to_path_buf(),
        message: "field 'permissions' must be an object".to_owned(),
    })?;
    Ok(PackagePermissions {
        free_network: object
            .get("free_network")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
    })
}

fn parse_string_array(
    path: &Path,
    field: &str,
    value: Option<&JsonValue>,
) -> Result<Vec<String>, LuaPackageError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let array = value.as_array().ok_or_else(|| LuaPackageError::Schema {
        path: path.to_path_buf(),
        message: format!("field '{field}' must be an array"),
    })?;
    array
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| LuaPackageError::Schema {
                    path: path.to_path_buf(),
                    message: format!("field '{field}' must contain only strings"),
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository::RepositoryPackageDirectoryLayout;
    use crate::RepositoryId;
    use std::fs;

    fn evaluate_single_package_directory(
        root: &Path,
        repository_id: &str,
    ) -> Result<ResolvedPackage, LuaPackageError> {
        let layout = RepositoryPackageDirectoryLayout::load(root).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();
        evaluate_package_directory_script(
            &RepositoryId::new(repository_id).unwrap(),
            package,
            &metadata,
            script,
        )
    }

    fn write_simple_android_package(root: &Path, script_source: &str) {
        let package_dir = root.join("android/app/com.example.autogen");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(package_dir.join("9999.lua"), script_source).unwrap();
    }

    #[test]
    fn android_apk_helper_emits_exact_tagged_artifact_boundary() {
        let temp = tempfile::tempdir().unwrap();
        write_simple_android_package(
            temp.path(),
            r#"#!/bin/upa-lua v1
local installer = require("luaclass.installer")
return package_version {
  updates = {{
    version = "2",
    artifacts = {{ name = "app.apk", url = "https://example.invalid/app.apk" }},
    install = installer.android_apk {
      artifact = installer.artifact("app.apk"),
    },
  }},
}"#,
        );

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();
        assert_eq!(
            package.updates[0].install.as_ref().unwrap().as_json(),
            &serde_json::json!({
                "kind": "android_apk",
                "artifact": {"artifact": "app.apk"}
            })
        );
    }

    #[test]
    fn preserves_chosen_installer_table_declaration_without_eager_validation() {
        let temp = tempfile::tempdir().unwrap();
        write_simple_android_package(
            temp.path(),
            r#"#!/bin/upa-lua v1
local installer = require("luaclass.installer")
return package_version {
  updates = {{
    version = "2",
    artifacts = {{ name = "base", url = "https://example.invalid/base.apk" }},
    install = installer.command {
      executable = "fake-installer",
      args = { "install", installer.artifact("base"), "literal $HOME;not-shell" },
    },
  }},
}"#,
        );

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();
        assert_eq!(
            package.updates[0].install.as_ref().unwrap().as_json(),
            &serde_json::json!({
                "executable": "fake-installer",
                "args": ["install", {"artifact": "base"}, "literal $HOME;not-shell"]
            })
        );
    }

    #[test]
    fn rejects_unknown_candidate_and_artifact_keys_and_invalid_artifact_names() {
        for (case, source) in [
            ("candidate", r#"updates = {{ version="2", surprise=true }}"#),
            (
                "artifact",
                r#"updates = {{ version="2", artifacts={{name="a",url="u",surprise=true}} }}"#,
            ),
            (
                "empty artifact",
                r#"updates = {{ version="2", artifacts={{name="",url="u"}} }}"#,
            ),
            (
                "duplicate artifact",
                r#"updates = {{ version="2", artifacts={{name="a",url="u"},{name="a",url="v"}} }}"#,
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_simple_android_package(
                temp.path(),
                &format!("#!/bin/upa-lua v1\nreturn package_version {{ {source} }}"),
            );
            let error = evaluate_single_package_directory(temp.path(), "official").unwrap_err();
            assert!(
                matches!(error, LuaPackageError::Schema { .. }),
                "{case}: {error}"
            );
        }
    }

    #[test]
    fn rejects_legacy_installer_candidate_field() {
        let temp = tempfile::tempdir().unwrap();
        write_simple_android_package(
            temp.path(),
            r#"#!/bin/upa-lua v1
return package_version { updates = {{ version = "2", installer = {} }} }"#,
        );
        let error = evaluate_single_package_directory(temp.path(), "official").unwrap_err();
        assert!(matches!(error, LuaPackageError::Schema { .. }));
        assert!(error
            .to_string()
            .contains("unknown update candidate field 'installer'"));
    }

    #[test]
    fn evaluates_json_like_lua_package_table() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "F-Droid",
  "android": { "package_name": "org.fdroid.fdroid" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
return package_version {
  installed = {
    { kind = "android_package", package_name = "org.fdroid.fdroid" },
  },
  source_priority = { "github", "fdroid" },
  updates = {
    {
      version = "1.2.0",
      version_code = 120,
      changelog = "Release notes from provider snapshot",
      channel = "stable",
      source = "fixture",
      artifacts = {
        {
          name = "app.apk",
          url = "https://example.invalid/app.apk",
          content_type = "application/vnd.android.package-archive",
          file_name = "fdroid.apk",
          sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          size = 12345,
        },
      },
    },
  },
}
"#,
        )
        .unwrap();

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();
        assert_eq!(package.id.to_string(), "android/app/org.fdroid.fdroid");
        assert_eq!(package.repository.as_str(), "official");
        assert_eq!(package.name, "F-Droid");
        assert_eq!(
            package.installed,
            vec![InstalledTarget::AndroidPackage {
                package_name: "org.fdroid.fdroid".to_owned()
            }]
        );
        assert!(package.permissions.free_network);
        assert_eq!(package.source_priority, vec!["github", "fdroid"]);
        assert_eq!(package.updates.len(), 1);
        assert_eq!(package.updates[0].version, "1.2.0");
        assert_eq!(package.updates[0].version_code, Some(120));
        assert_eq!(
            package.updates[0].changelog.as_deref(),
            Some("Release notes from provider snapshot")
        );
        assert_eq!(package.updates[0].channel.as_deref(), Some("stable"));
        assert_eq!(package.updates[0].source.as_deref(), Some("fixture"));
        assert_eq!(
            package.updates[0].artifacts[0].content_type.as_deref(),
            Some("application/vnd.android.package-archive")
        );
        assert_eq!(
            package.updates[0].artifacts[0].file_name.as_deref(),
            Some("fdroid.apk")
        );
        assert_eq!(
            package.updates[0].artifacts[0].sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(package.updates[0].artifacts[0].size, Some(12345));
    }

    #[test]
    fn evaluates_package_directory_version_script_from_metadata_identity() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
return package_version {
  installed = {
    { kind = "android_package", package_name = "com.example.autogen" },
  },
  updates = {
    {
      version = "1.2.0",
      artifacts = {
        { name = "app.apk", url = "https://example.invalid/app.apk", file_name = "app.apk" },
      },
    },
  },
}
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        let package = evaluate_package_directory_script(
            &RepositoryId::new("autogen").unwrap(),
            package,
            &metadata,
            script,
        )
        .unwrap();

        assert_eq!(package.id.to_string(), "android/app/com.example.autogen");
        assert_eq!(package.repository.as_str(), "autogen");
        assert_eq!(package.name, "Example Autogen");
        assert!(package.permissions.free_network);
        assert_eq!(package.installed.len(), 1);
        assert_eq!(package.updates[0].version, "1.2.0");
    }

    #[test]
    fn rejects_package_directory_installed_target_mismatch() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
return package_version {
  installed = {
    { kind = "android_package", package_name = "com.other.app" },
  },
}
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        let err = evaluate_package_directory_script(
            &RepositoryId::new("autogen").unwrap(),
            package,
            &metadata,
            script,
        )
        .unwrap_err();

        assert!(matches!(err, LuaPackageError::Domain { .. }));
        assert!(err.to_string().contains("metadata identity"));
    }

    #[test]
    fn rejects_package_directory_version_script_id_field() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
return package_version { id = "android/app/com.example.autogen" }
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        let err = evaluate_package_directory_script(
            &RepositoryId::new("autogen").unwrap(),
            package,
            &metadata,
            script,
        )
        .unwrap_err();

        assert!(matches!(err, LuaPackageError::Schema { .. }));
        assert!(err.to_string().contains("must not be declared"));
    }

    #[test]
    fn package_directory_can_load_repository_luaclass_modules() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(&package_dir).unwrap();
        fs::create_dir_all(temp.path().join("luaclass")).unwrap();
        fs::write(
            temp.path().join("luaclass/android.lua"),
            r#"
return {
  package_version = function(input)
    return {
      name = "repository module",
      installed = input.installed,
      updates = input.updates,
    }
  end
}
"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local android = require("luaclass.android")
return android.package_version {
  installed = {
    { kind = "android_package", package_name = "com.example.autogen" },
  },
}
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        let package = evaluate_package_directory_script(
            &RepositoryId::new("autogen").unwrap(),
            package,
            &metadata,
            script,
        )
        .unwrap();

        assert_eq!(package.name, "repository module");
        assert_eq!(package.installed.len(), 1);
    }

    #[test]
    fn package_directory_can_load_builtin_luaclass_modules() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local android = require("luaclass.android")
return android.package_version {
  name = "builtin module",
  installed = {
    { kind = "android_package", package_name = "com.example.autogen" },
  },
}
"#,
        )
        .unwrap();

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();

        assert_eq!(package.name, "builtin module");
        assert_eq!(package.installed.len(), 1);
    }

    #[test]
    fn gitlab_luaclass_builtin_requires_operation_installed_provider_host() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp
            .path()
            .join("android/gitlab/AuroraOSS/AuroraStore/com.aurora.store");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "com.aurora.store" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local gitlab_android = require("luaclass.gitlab_android_apk")
return gitlab_android.package {
  android_package = "com.aurora.store",
  owner = "AuroraOSS",
  repo = "AuroraStore",
}
"#,
        )
        .unwrap();

        let err = evaluate_single_package_directory(temp.path(), "official").unwrap_err();

        assert!(matches!(err, LuaPackageError::Runtime { .. }));
        assert!(err.to_string().contains(
            "luaclass.gitlab_android_apk requires operation-installed getter.provider.gitlab.release_candidates"
        ));
    }

    #[test]
    fn coolapk_luaclass_builtin_requires_operation_installed_provider_host() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/coolapk/mark.via");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "mark.via" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local coolapk_android = require("luaclass.coolapk_android_apk")
return coolapk_android.package {
  package_name = "mark.via",
}
"#,
        )
        .unwrap();

        let err = evaluate_single_package_directory(temp.path(), "official").unwrap_err();

        assert!(matches!(err, LuaPackageError::Runtime { .. }));
        assert!(err.to_string().contains(
            "luaclass.coolapk_android_apk requires operation-installed getter.provider.coolapk.update_candidates"
        ));
    }

    #[test]
    fn provider_luaclass_builtin_requires_operation_installed_provider_host() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/f-droid/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package { package_name = "org.fdroid.fdroid" }
"#,
        )
        .unwrap();

        let err = evaluate_single_package_directory(temp.path(), "official").unwrap_err();

        let message = err.to_string();
        assert!(matches!(err, LuaPackageError::Runtime { .. }));
        assert!(message.contains(
            "luaclass.fdroid_android requires operation-installed getter.provider.fdroid.update_candidates"
        ));
    }

    #[test]
    fn provider_luaclass_builtin_can_call_stable_injected_host() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/f-droid/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package { package_name = "org.fdroid.fdroid" }
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package_dir = &layout.packages[0];
        let metadata = layout.package_metadata(package_dir).unwrap();
        let script = layout.unambiguous_version_script(package_dir).unwrap();

        let package = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("official").unwrap(),
            package_dir,
            &metadata,
            script,
            |lua| {
                let candidate = lua.create_table()?;
                candidate.set("version", "1.20.0")?;
                candidate.set("source", "fdroid")?;
                let artifact = lua.create_table()?;
                artifact.set("name", "org.fdroid.fdroid.apk")?;
                artifact.set("url", "https://f-droid.org/repo/org.fdroid.fdroid.apk")?;
                let artifacts = lua.create_table()?;
                artifacts.raw_set(1, artifact)?;
                candidate.set("artifacts", artifacts)?;
                let candidates = lua.create_table()?;
                candidates.raw_set(1, candidate)?;

                let fdroid = lua.create_table()?;
                fdroid.set(
                    "update_candidates",
                    lua.create_function(move |lua, spec: Table| {
                        let package_name: String = spec.get("package_name")?;
                        if package_name != "org.fdroid.fdroid" {
                            return Err(mlua::Error::external("F-Droid package mismatch"));
                        }
                        let envelope = lua.create_table()?;
                        envelope.set("candidates", candidates.clone())?;
                        Ok(envelope)
                    })?,
                )?;
                let provider = lua.create_table()?;
                provider.set("fdroid", fdroid)?;
                let getter = lua.create_table()?;
                getter.set("provider", provider)?;
                lua.globals().set("getter", getter)
            },
        )
        .unwrap();

        assert_eq!(package.name, "android/f-droid/app/org.fdroid.fdroid");
        assert_eq!(package.source_priority, vec!["fdroid"]);
        assert_eq!(package.updates[0].version, "1.20.0");
        assert_eq!(package.updates[0].source.as_deref(), Some("fdroid"));
    }

    #[test]
    fn package_directory_can_use_repository_local_fdroid_luaclass_shape() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/f-droid/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::create_dir_all(temp.path().join("luaclass")).unwrap();
        fs::write(
            temp.path().join("luaclass/fdroid_android.lua"),
            r#"
local fdroid = {}

function fdroid.package(spec)
  if spec.package_name ~= "org.fdroid.fdroid" then
    error("F-Droid package_name fixture mismatch")
  end
  return package_version {
    updates = {
      {
        version = "1.20.0",
        version_code = 1020000,
        source = "fdroid",
        artifacts = {
          {
            name = "org.fdroid.fdroid_1020000.apk",
            url = "https://f-droid.org/repo/org.fdroid.fdroid_1020000.apk",
            file_name = "org.fdroid.fdroid_1020000.apk",
          },
        },
      },
    },
  }
end

return fdroid
"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package {
  package_name = "org.fdroid.fdroid",
}
"#,
        )
        .unwrap();

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();

        assert_eq!(
            package.id.to_string(),
            "android/f-droid/app/org.fdroid.fdroid"
        );
        assert_eq!(package.repository.as_str(), "official");
        assert_eq!(package.name, "android/f-droid/app/org.fdroid.fdroid");
        assert_eq!(
            package.installed,
            vec![InstalledTarget::AndroidPackage {
                package_name: "org.fdroid.fdroid".to_owned()
            }]
        );
        assert_eq!(package.updates.len(), 1);
        assert_eq!(package.updates[0].version, "1.20.0");
        assert_eq!(package.updates[0].version_code, Some(1020000));
        assert_eq!(package.updates[0].source.as_deref(), Some("fdroid"));
        assert_eq!(
            package.updates[0].artifacts[0].file_name.as_deref(),
            Some("org.fdroid.fdroid_1020000.apk")
        );
    }

    #[test]
    fn package_directory_can_use_repository_local_github_android_luaclass_shape() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::create_dir_all(temp.path().join("luaclass")).unwrap();
        fs::write(
            temp.path().join("luaclass/github_android_apk.lua"),
            r#"
local github_android = {}

function github_android.package(spec)
  if spec.owner ~= "f-droid" or spec.repo ~= "fdroidclient" then
    error("GitHub project fixture mismatch")
  end
  local asset_name = "F-Droid.apk"
  if spec.asset.include and not string.match(asset_name, spec.asset.include) then
    error("GitHub asset include fixture mismatch")
  end
  if spec.asset.exclude and string.match(asset_name, spec.asset.exclude) then
    error("GitHub asset exclude fixture mismatch")
  end
  return package_version {
    name = spec.name,
    installed = {
      { kind = "android_package", package_name = spec.android_package },
    },
    source_priority = { "github" },
    updates = {
      {
        version = "v1.20.0",
        source = "github",
        artifacts = {
          {
            name = asset_name,
            url = "https://github.com/f-droid/fdroidclient/releases/download/v1.20.0/F-Droid.apk",
            file_name = asset_name,
          },
        },
      },
    },
  }
end

return github_android
"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "F-Droid",
  android_package = "org.fdroid.fdroid",
  owner = "f-droid",
  repo = "fdroidclient",
  asset = {
    include = "%.apk$",
    exclude = "debug",
  },
}
"#,
        )
        .unwrap();

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();

        assert_eq!(package.id.to_string(), "android/app/org.fdroid.fdroid");
        assert_eq!(package.repository.as_str(), "official");
        assert_eq!(package.name, "F-Droid");
        assert_eq!(
            package.installed,
            vec![InstalledTarget::AndroidPackage {
                package_name: "org.fdroid.fdroid".to_owned()
            }]
        );
        assert_eq!(package.source_priority, vec!["github"]);
        assert_eq!(package.updates.len(), 1);
        assert_eq!(package.updates[0].version, "v1.20.0");
        assert_eq!(package.updates[0].source.as_deref(), Some("github"));
        assert_eq!(
            package.updates[0].artifacts[0].url,
            "https://github.com/f-droid/fdroidclient/releases/download/v1.20.0/F-Droid.apk"
        );
        assert_eq!(
            package.updates[0].artifacts[0].file_name.as_deref(),
            Some("F-Droid.apk")
        );
    }

    #[test]
    fn package_directory_luaclass_can_call_injected_provider_host() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::create_dir_all(temp.path().join("luaclass")).unwrap();
        fs::write(
            temp.path().join("luaclass/github_android_apk.lua"),
            r#"
local github_android = {}

function github_android.package(spec)
  local releases = getter_test_provider.github_releases(spec.owner, spec.repo, spec.asset)
  return package_version {
    name = spec.name,
    source_priority = { "github" },
    updates = releases,
  }
end

return github_android
"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "F-Droid",
  owner = "f-droid",
  repo = "fdroidclient",
  asset = { include = "%.apk$" },
}
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package_dir = &layout.packages[0];
        let metadata = layout.package_metadata(package_dir).unwrap();
        let script = layout.unambiguous_version_script(package_dir).unwrap();

        let package = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("official").unwrap(),
            package_dir,
            &metadata,
            script,
            |lua| {
                let provider = lua.create_table()?;
                provider.set(
                    "github_releases",
                    lua.create_function(
                        |lua, (owner, repo, asset): (String, String, Table)| {
                            if owner != "f-droid" || repo != "fdroidclient" {
                                return Err(mlua::Error::external("GitHub fixture mismatch"));
                            }
                            let include: String = asset.get("include")?;
                            if include != "%.apk$" {
                                return Err(mlua::Error::external("GitHub asset filter mismatch"));
                            }
                            let artifact = lua.create_table()?;
                            artifact.set("name", "F-Droid.apk")?;
                            artifact.set(
                                "url",
                                "https://github.com/f-droid/fdroidclient/releases/download/v1.20.0/F-Droid.apk",
                            )?;
                            artifact.set("file_name", "F-Droid.apk")?;
                            let artifacts = lua.create_table()?;
                            artifacts.raw_set(1, artifact)?;
                            let candidate = lua.create_table()?;
                            candidate.set("version", "v1.20.0")?;
                            candidate.set("source", "github")?;
                            candidate.set("artifacts", artifacts)?;
                            let candidates = lua.create_table()?;
                            candidates.raw_set(1, candidate)?;
                            Ok(candidates)
                        },
                    )?,
                )?;
                lua.globals().set("getter_test_provider", provider)
            },
        )
        .unwrap();

        assert_eq!(package.id.to_string(), "android/app/org.fdroid.fdroid");
        assert_eq!(package.repository.as_str(), "official");
        assert_eq!(package.name, "F-Droid");
        assert_eq!(
            package.installed,
            vec![InstalledTarget::AndroidPackage {
                package_name: "org.fdroid.fdroid".to_owned()
            }]
        );
        assert_eq!(package.source_priority, vec!["github"]);
        assert_eq!(package.updates.len(), 1);
        assert_eq!(package.updates[0].version, "v1.20.0");
        assert_eq!(package.updates[0].source.as_deref(), Some("github"));
        assert_eq!(
            package.updates[0].artifacts[0].file_name.as_deref(),
            Some("F-Droid.apk")
        );
    }

    #[test]
    fn package_directory_http_get_is_not_installed_by_plain_eval() {
        let temp = tempfile::tempdir().unwrap();
        write_simple_android_package(
            temp.path(),
            r#"#!/bin/upa-lua v1
local builtin_http_get = getter_builtin and getter_builtin.http_get
return package_version { name = (http_get == nil and builtin_http_get == nil) and "not installed" or "installed" }
"#,
        );

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();

        assert_eq!(package.name, "not installed");
    }

    #[test]
    fn package_directory_http_get_host_parses_request_and_defaults_cache_false() {
        let temp = tempfile::tempdir().unwrap();
        write_simple_android_package(
            temp.path(),
            r#"#!/bin/upa-lua v1
local first = http_get("https://example.invalid/a")
local second = http_get("https://example.invalid/b", {
  headers = { Accept = "application/json", ["X-Test"] = "yes" },
  cache = true,
})
return package_version { name = first .. "|" .. second }
"#,
        );
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package_dir = &layout.packages[0];
        let metadata = layout.package_metadata(package_dir).unwrap();
        let script = layout.unambiguous_version_script(package_dir).unwrap();
        let requests = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));

        let package = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("autogen").unwrap(),
            package_dir,
            &metadata,
            script,
            {
                let requests = std::rc::Rc::clone(&requests);
                move |lua| {
                    install_http_get_host(lua, move |request| {
                        let body = if request.url.ends_with("/a") {
                            b"first".to_vec()
                        } else {
                            b"second".to_vec()
                        };
                        requests.borrow_mut().push(request);
                        Ok(body)
                    })
                }
            },
        )
        .unwrap();

        assert_eq!(package.name, "first|second");
        let requests = requests.borrow();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].url, "https://example.invalid/a");
        assert!(!requests[0].cache);
        assert!(requests[0].headers.is_empty());
        assert_eq!(requests[1].url, "https://example.invalid/b");
        assert!(requests[1].cache);
        assert_eq!(
            requests[1].headers.get("Accept").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            requests[1].headers.get("X-Test").map(String::as_str),
            Some("yes")
        );
    }

    #[test]
    fn fdroid_luaclass_propagates_declared_install_to_every_candidate_without_defaulting() {
        for declared in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let install = if declared {
                r#", install = { executable = "pm", args = { "install" } }"#
            } else {
                ""
            };
            write_simple_android_package(
                temp.path(),
                &format!(
                    r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package {{ package_name = "com.example"{install} }}
"#,
                ),
            );
            let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
            let package_dir = &layout.packages[0];
            let metadata = layout.package_metadata(package_dir).unwrap();
            let script = layout.unambiguous_version_script(package_dir).unwrap();
            let package = evaluate_package_directory_script_with_host_bindings(
                &RepositoryId::new("official").unwrap(),
                package_dir,
                &metadata,
                script,
                |lua| {
                    let candidates = lua.create_table()?;
                    for index in 1..=2 {
                        let candidate = lua.create_table()?;
                        candidate.set("version", index.to_string())?;
                        candidates.raw_set(index, candidate)?;
                    }
                    let fdroid = lua.create_table()?;
                    fdroid.set(
                        "update_candidates",
                        lua.create_function(move |lua, _: Table| {
                            let result = lua.create_table()?;
                            result.set("candidates", candidates.clone())?;
                            Ok(result)
                        })?,
                    )?;
                    let provider = lua.create_table()?;
                    provider.set("fdroid", fdroid)?;
                    let getter = lua.create_table()?;
                    getter.set("provider", provider)?;
                    lua.globals().set("getter", getter)
                },
            )
            .unwrap();
            assert_eq!(package.updates.len(), 2);
            assert!(package.updates.iter().all(|candidate| {
                candidate
                    .install
                    .as_ref()
                    .map(|install| install.as_json().clone())
                    == declared.then(|| serde_json::json!({"executable":"pm","args":["install"]}))
            }));
        }
    }

    #[test]
    fn github_luaclass_propagates_declared_install_to_every_candidate_without_defaulting() {
        for declared in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let install = if declared {
                r#", install = { executable = "pm", args = { "install" } }"#
            } else {
                ""
            };
            write_simple_android_package(
                temp.path(),
                &format!(
                    r#"#!/bin/upa-lua v1
local github = require("luaclass.github_android_apk")
return github.package {{ owner = "owner", repo = "repo"{install} }}
"#,
                ),
            );
            let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
            let package_dir = &layout.packages[0];
            let metadata = layout.package_metadata(package_dir).unwrap();
            let script = layout.unambiguous_version_script(package_dir).unwrap();
            let package = evaluate_package_directory_script_with_host_bindings(
                &RepositoryId::new("official").unwrap(),
                package_dir,
                &metadata,
                script,
                |lua| {
                    let candidates = lua.create_table()?;
                    for index in 1..=2 {
                        let candidate = lua.create_table()?;
                        candidate.set("version", index.to_string())?;
                        candidates.raw_set(index, candidate)?;
                    }
                    let github = lua.create_table()?;
                    github.set(
                        "release_candidates",
                        lua.create_function(move |lua, _: Table| {
                            let result = lua.create_table()?;
                            result.set("candidates", candidates.clone())?;
                            Ok(result)
                        })?,
                    )?;
                    let provider = lua.create_table()?;
                    provider.set("github", github)?;
                    let getter = lua.create_table()?;
                    getter.set("provider", provider)?;
                    lua.globals().set("getter", getter)
                },
            )
            .unwrap();
            assert_eq!(package.updates.len(), 2);
            assert!(package.updates.iter().all(|candidate| {
                candidate
                    .install
                    .as_ref()
                    .map(|install| install.as_json().clone())
                    == declared.then(|| serde_json::json!({"executable":"pm","args":["install"]}))
            }));
        }
    }

    #[test]
    fn package_directory_http_get_rejects_unsupported_options() {
        let temp = tempfile::tempdir().unwrap();
        write_simple_android_package(
            temp.path(),
            r#"#!/bin/upa-lua v1
local extra_ok = pcall(http_get, "https://example.invalid/a", { method = "POST" })
local header_ok = pcall(http_get, "https://example.invalid/b", { headers = { Accept = 1 } })
return package_version { name = (not extra_ok and not header_ok) and "rejected" or "accepted" }
"#,
        );
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package_dir = &layout.packages[0];
        let metadata = layout.package_metadata(package_dir).unwrap();
        let script = layout.unambiguous_version_script(package_dir).unwrap();

        let package = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("autogen").unwrap(),
            package_dir,
            &metadata,
            script,
            |lua| install_http_get_host(lua, |_| Ok(Vec::new())),
        )
        .unwrap();

        assert_eq!(package.name, "rejected");
    }

    #[test]
    fn getter_builtin_exposes_http_get_for_lua_wrappers() {
        let temp = tempfile::tempdir().unwrap();
        write_simple_android_package(
            temp.path(),
            r#"#!/bin/upa-lua v1
local upstream_http_get = getter_builtin.http_get
function http_get(url, opts)
  opts = opts or {}
  opts.headers = opts.headers or {}
  opts.headers["X-Rewritten"] = "yes"
  return upstream_http_get(url .. "?mirror=1", opts)
end
return package_version { name = http_get("https://example.invalid/file", { cache = true }) }
"#,
        );
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package_dir = &layout.packages[0];
        let metadata = layout.package_metadata(package_dir).unwrap();
        let script = layout.unambiguous_version_script(package_dir).unwrap();
        let requests = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));

        let package = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("autogen").unwrap(),
            package_dir,
            &metadata,
            script,
            {
                let requests = std::rc::Rc::clone(&requests);
                move |lua| {
                    install_http_get_host(lua, move |request| {
                        requests.borrow_mut().push(request);
                        Ok(b"wrapped".to_vec())
                    })
                }
            },
        )
        .unwrap();

        assert_eq!(package.name, "wrapped");
        let requests = requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url, "https://example.invalid/file?mirror=1");
        assert!(requests[0].cache);
        assert_eq!(
            requests[0].headers.get("X-Rewritten").map(String::as_str),
            Some("yes")
        );
    }

    #[test]
    fn package_directory_can_read_package_local_files() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(package_dir.join("files/nested")).unwrap();
        fs::write(package_dir.join("files/nested/data.txt"), b"hello\xff").unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local body = read_package_file("nested/data.txt")
return package_version { name = "bytes:" .. tostring(#body) }
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        let package = evaluate_package_directory_script(
            &RepositoryId::new("autogen").unwrap(),
            package,
            &metadata,
            script,
        )
        .unwrap();

        assert_eq!(package.name, "bytes:6");
    }

    #[test]
    fn read_package_file_rejects_paths_outside_package_files() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(package_dir.join("files")).unwrap();
        fs::write(package_dir.join("outside.txt"), "outside").unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local ok = pcall(read_package_file, "../outside.txt")
return package_version { name = ok and "leaked" or "blocked" }
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        let package = evaluate_package_directory_script(
            &RepositoryId::new("autogen").unwrap(),
            package,
            &metadata,
            script,
        )
        .unwrap();

        assert_eq!(package.name, "blocked");
    }

    #[test]
    fn getter_builtin_exposes_package_file_reader_to_package_directory_lua() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/com.example.autogen");
        fs::create_dir_all(package_dir.join("files")).unwrap();
        fs::write(package_dir.join("files/name.txt"), "from builtin").unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "Example Autogen",
  "android": { "package_name": "com.example.autogen" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
return package_version { name = getter_builtin.read_package_file("name.txt") }
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        let package = evaluate_package_directory_script(
            &RepositoryId::new("autogen").unwrap(),
            package,
            &metadata,
            script,
        )
        .unwrap();

        assert_eq!(package.name, "from builtin");
    }

    #[test]
    fn lua_environment_does_not_expose_process_or_file_system_globals() {
        let temp = tempfile::tempdir().unwrap();
        let side_effect = temp.path().join("side-effect");
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "F-Droid",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            format!(
                r#"#!/bin/upa-lua v1
return package_version {{
  name = (os == nil and io == nil and debug == nil and dofile == nil and loadfile == nil and package == nil) and "F-Droid" or "leaked",
  side_effect = rawget(_G, "os") and os.execute("touch {}"),
}}
"#,
                side_effect.display()
            ),
        )
        .unwrap();

        let package = evaluate_single_package_directory(temp.path(), "official").unwrap();
        assert_eq!(package.name, "F-Droid");
        assert!(!side_effect.exists());
    }

    #[test]
    fn repository_root_is_not_exposed_even_when_cwd_is_repository_root() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("rootleak.lua"),
            r#"return { leaked = true }"#,
        )
        .unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{
  "type": "android:app",
  "display_name": "F-Droid",
  "android": { "package_name": "org.fdroid.fdroid" }
}"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
local root_ok = pcall(require, "rootleak")
local template_ok = pcall(require, "templates.android")
return package_version { name = (root_ok or template_ok) and "leaked" or "F-Droid" }
"#,
        )
        .unwrap();

        let original_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(temp.path()).unwrap();
        let result = evaluate_single_package_directory(temp.path(), "official");
        std::env::set_current_dir(original_cwd).unwrap();

        let package = result.unwrap();
        assert_eq!(package.name, "F-Droid");
    }

    #[test]
    fn freeze_getter_builtin_locks_top_level_and_nested_tables_idempotently() {
        let lua = Lua::new();
        let builtin = lua.create_table().unwrap();
        let http_get = lua
            .create_function(|_, url: String| Ok(format!("ok:{url}")))
            .unwrap();
        builtin.set("http_get", http_get).unwrap();
        let provider = lua.create_table().unwrap();
        let fdroid = lua.create_table().unwrap();
        let update_candidates = lua
            .create_function(|_, name: String| Ok(format!("cand:{name}")))
            .unwrap();
        fdroid.set("update_candidates", update_candidates).unwrap();
        provider.set("fdroid", fdroid).unwrap();
        builtin.set("provider", provider).unwrap();
        lua.globals().set("getter_builtin", builtin).unwrap();

        freeze_getter_builtin(&lua).unwrap();
        // Idempotent second call must succeed cleanly.
        freeze_getter_builtin(&lua).unwrap();

        let got: String = lua
            .load(r#"return getter_builtin.http_get("https://example.invalid")"#)
            .eval()
            .unwrap();
        assert_eq!(got, "ok:https://example.invalid");

        let cand: String = lua
            .load(r#"return getter_builtin.provider.fdroid.update_candidates("app")"#)
            .eval()
            .unwrap();
        assert_eq!(cand, "cand:app");

        let mt_hidden: bool = lua
            .load(r#"return getmetatable(getter_builtin) == false"#)
            .eval()
            .unwrap();
        assert!(mt_hidden);

        let err = lua
            .load(r#"getter_builtin.http_get = function() return "evil" end"#)
            .exec()
            .unwrap_err();
        assert!(err.to_string().contains("read-only"), "got: {err}");

        let nested_err = lua
            .load(r#"getter_builtin.provider.fdroid.update_candidates = function() return "evil" end"#)
            .exec()
            .unwrap_err();
        assert!(
            nested_err.to_string().contains("read-only"),
            "got: {nested_err}"
        );

        let mt_err = lua
            .load(r#"setmetatable(getter_builtin, {})"#)
            .exec()
            .unwrap_err();
        assert!(
            mt_err.to_string().contains("protected metatable"),
            "got: {mt_err}"
        );

        // Original function remains intact after rejected writes.
        let still: String = lua
            .load(r#"return getter_builtin.http_get("still-ok")"#)
            .eval()
            .unwrap();
        assert_eq!(still, "ok:still-ok");
    }

    #[test]
    fn unified_github_releases_select_assets_on_every_platform() {
        let script = include_str!("../tests/fixtures/unified_upgradeall.lua");
        let assets = serde_json::json!([
            "UpgradeAll_2.0.0-debug.apk",
            "UpgradeAll_2.0.0-universal.apk",
            "UpgradeAll_2.0.0-x86_64.apk",
            "UpgradeAll_2.0.0-armeabi-v7a.apk",
            "UpgradeAll_2.0.0-arm64-v8a.apk",
            "UpgradeAll-x86_64.AppImage",
            "UpgradeAll-aarch64.AppImage",
            "UpgradeAll-windows-x86_64.exe",
            "UpgradeAll-windows-arm64.exe",
            "UpgradeAll-macos-arm64.dmg",
            "UpgradeAll-macos-x86_64.dmg",
            "UpgradeAll-x86_64.AppImage.sha256",
            "UpgradeAll-windows-x86_64.exe.sha256"
        ]);
        let cases = [
            ("linux", "x86_64", Some("UpgradeAll-x86_64.AppImage")),
            ("linux", "aarch64", Some("UpgradeAll-aarch64.AppImage")),
            ("windows", "x86_64", Some("UpgradeAll-windows-x86_64.exe")),
            ("windows", "aarch64", Some("UpgradeAll-windows-arm64.exe")),
            ("macos", "x86_64", Some("UpgradeAll-macos-x86_64.dmg")),
            ("macos", "aarch64", Some("UpgradeAll-macos-arm64.dmg")),
            ("android", "aarch64", Some("UpgradeAll_2.0.0-arm64-v8a.apk")),
            ("android", "arm", Some("UpgradeAll_2.0.0-armeabi-v7a.apk")),
            ("android", "x86_64", Some("UpgradeAll_2.0.0-x86_64.apk")),
            ("android", "x86", Some("UpgradeAll_2.0.0-universal.apk")),
            ("linux", "riscv64", None),
            ("freebsd", "x86_64", None),
        ];
        for live in [true, false] {
            for (platform, arch, expected) in cases {
                let release = test_release("2.0.0", assets.clone());
                let result = evaluate_cross_platform_test(
                    script,
                    platform,
                    arch,
                    serde_json::json!([release]),
                    live,
                )
                .unwrap_or_else(|e| panic!("{platform}/{arch}/live={live}: {e:?}"));
                // Artifacts flagged manual_only stay listed for manual
                // selection; automatic selection only sees the others.
                let actual: Vec<String> = result
                    .updates
                    .iter()
                    .flat_map(|u| {
                        u.artifacts
                            .iter()
                            .filter(|a| !a.manual_only)
                            .map(|a| a.name.clone())
                    })
                    .collect();
                let expected: Vec<String> = expected.into_iter().map(str::to_owned).collect();
                assert_eq!(actual, expected, "{platform}/{arch}/live={live}");
            }
        }
    }

    #[test]
    fn unified_github_releases_fall_back_per_android_release() {
        let script = include_str!("../tests/fixtures/unified_upgradeall.lua");
        let releases = serde_json::json!([
            test_release(
                "4.0.0",
                serde_json::json!([
                    "UpgradeAll_4.0.0-debug.apk",
                    "UpgradeAll_4.0.0-x86_64.apk",
                    "UpgradeAll_4.0.0-arm64-v8a.apk.sha256"
                ])
            ),
            test_release(
                "3.0.0",
                serde_json::json!([
                    "UpgradeAll_3.0.0-armeabi-v7a.apk",
                    "UpgradeAll_3.0.0-universal.apk"
                ])
            ),
            test_release(
                "2.0.0",
                serde_json::json!(["UpgradeAll_2.0.0-armeabi-v7a.apk"])
            ),
            test_release("0.20.1", serde_json::json!(["UpgradeAll_0.20.1.apk"])),
        ]);
        for live in [true, false] {
            let result =
                evaluate_cross_platform_test(script, "android", "aarch64", releases.clone(), live)
                    .unwrap();
            let actual: Vec<(String, String)> = result
                .updates
                .iter()
                .filter(|u| u.artifacts.iter().any(|a| !a.manual_only))
                .map(|u| {
                    let automatic: Vec<_> = u.artifacts.iter().filter(|a| !a.manual_only).collect();
                    assert_eq!(automatic.len(), 1);
                    (u.version.clone(), automatic[0].name.clone())
                })
                .collect();
            assert_eq!(
                actual,
                vec![
                    ("3.0.0".into(), "UpgradeAll_3.0.0-universal.apk".into()),
                    ("2.0.0".into(), "UpgradeAll_2.0.0-armeabi-v7a.apk".into()),
                    ("0.20.1".into(), "UpgradeAll_0.20.1.apk".into()),
                ]
            );
        }

        let automatic = r#"#!/bin/upa-lua v1
local github = require("luaclass.github_releases")
return github.package {
  owner = "owner", repo = "repo",
  assets = { android = "^App-" },
}
"#;
        let result = evaluate_cross_platform_test(
            automatic,
            "android",
            "x86_64",
            serde_json::json!([test_release(
                "1.0.0",
                serde_json::json!([
                    "App-arm64-v8a.apk",
                    "App-universal.apk",
                    "App-x86_64.apk",
                    "App-x86.apk",
                    "App-x86_64.apk.sig"
                ])
            )]),
            true,
        )
        .unwrap();
        let automatic: Vec<_> = result.updates[0]
            .artifacts
            .iter()
            .filter(|a| !a.manual_only)
            .collect();
        assert_eq!(automatic.len(), 1);
        assert_eq!(automatic[0].name, "App-x86_64.apk");
    }

    #[test]
    fn unified_github_releases_preserve_desktop_and_legacy_android_rules() {
        let releases = serde_json::json!([test_release(
            "0.2.47",
            serde_json::json!([
                "Strata-0.2.47-linux-x86_64.AppImage",
                "Strata-0.2.47-macos-arm64.dmg",
                "Strata-0.2.47-windows-x64-setup.exe",
                "Strata-0.2.47.apk"
            ])
        )]);
        let strata = include_str!(
            "../../getter-operations/tests/fixtures/official_cross_platform/generic/github/Niko1221/Strata/9999.lua"
        );
        let result =
            evaluate_cross_platform_test(strata, "linux", "x86_64", releases.clone(), true)
                .unwrap();
        assert_eq!(
            result.updates[0].artifacts[0].name,
            "Strata-0.2.47-linux-x86_64.AppImage"
        );
        let result =
            evaluate_cross_platform_test(strata, "android", "aarch64", releases.clone(), true)
                .unwrap();
        assert!(result.updates.is_empty());

        let legacy = r#"#!/bin/upa-lua v1
local github = require("luaclass.github_android_apk")
return github.package {
  owner = "owner", repo = "repo", android_package = "net.xzos.upgradeall"
}
"#;
        for live in [true, false] {
            let result = evaluate_cross_platform_test(
                legacy,
                "android",
                "aarch64",
                serde_json::json!([test_release(
                    "1.0.0",
                    serde_json::json!(["app-x86_64.apk", "app-arm64-v8a.apk", "app.exe"])
                )]),
                live,
            )
            .unwrap();
            let names: Vec<_> = result.updates[0]
                .artifacts
                .iter()
                .filter(|a| !a.manual_only)
                .map(|a| a.name.as_str())
                .collect();
            // Both the Lua path and the host provider path (ordered by
            // luaclass.github_android_apk) rank the device ABI first and keep
            // incompatible-ABI APKs for manual selection only.
            let _ = live;
            assert_eq!(names, ["app-arm64-v8a.apk"]);
            let manual: Vec<_> = result.updates[0]
                .artifacts
                .iter()
                .filter(|a| a.manual_only)
                .map(|a| a.name.as_str())
                .collect();
            // The host provider path (live=false) still drops non-APK assets;
            // the Lua path keeps them flagged manual_only.
            // Incompatible-ABI APKs are manual-only; the Lua path also keeps
            // non-APK assets flagged manual_only, the host path drops them.
            if live {
                assert_eq!(manual, ["app-x86_64.apk", "app.exe"]);
            } else {
                assert_eq!(manual, ["app-x86_64.apk"]);
            }
            assert_eq!(
                result.installed,
                vec![InstalledTarget::AndroidPackage {
                    package_name: "net.xzos.upgradeall".into()
                }]
            );
        }
    }

    #[test]
    fn cross_platform_metadata_resolves_android_identity() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("metadata.jsonc");
        fs::write(
            &path,
            r#"{
              "type": "generic",
              "generic": { "id": "upgradeall" },
              "android": { "package_name": "net.xzos.upgradeall" },
              "platforms": ["android", "linux", "macos", "windows"]
            }"#,
        )
        .unwrap();
        let metadata = crate::repository::load_package_metadata(&path).unwrap();
        let android = InstalledTarget::AndroidPackage {
            package_name: "net.xzos.upgradeall".into(),
        };
        assert_eq!(
            metadata_installed_target_for_platform(&metadata, "android"),
            android
        );
        assert_eq!(
            metadata_installed_target_for_platform(&metadata, "linux"),
            InstalledTarget::Generic {
                id: "upgradeall".into()
            }
        );
        let roundtrip: PackageDirectoryMetadata =
            serde_json::from_value(serde_json::to_value(&metadata).unwrap()).unwrap();
        assert_eq!(roundtrip, metadata);

        fs::write(
            &path,
            r#"{"type":"android:app","android":{"package_name":"net.xzos.upgradeall"}}"#,
        )
        .unwrap();
        let legacy = crate::repository::load_package_metadata(&path).unwrap();
        assert_eq!(
            metadata_installed_target_for_platform(&legacy, "android"),
            android
        );

        // The evaluated script and static metadata must agree on identity.
        fs::write(
            &path,
            r#"{
              "type": "generic",
              "generic": { "id": "upgradeall" },
              "android": { "package_name": "org.other.app" }
            }"#,
        )
        .unwrap();
        let package_dir = temp.path().join("generic/upgradeall");
        fs::create_dir_all(&package_dir).unwrap();
        fs::rename(&path, package_dir.join("metadata.jsonc")).unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            r#"#!/bin/upa-lua v1
return package_version {
  name = "wrong",
  installed = { { kind = "android_package", package_name = "net.xzos.upgradeall" } }
}
"#,
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        assert_eq!(layout.packages.len(), 1);
        assert!(metadata_must_match(&layout));
    }

    fn metadata_must_match(layout: &RepositoryPackageDirectoryLayout) -> bool {
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();
        evaluate_package_directory_script(
            &RepositoryId::new("official").unwrap(),
            package,
            &metadata,
            script,
        )
        .is_err()
    }

    fn test_release(version: &str, names: serde_json::Value) -> serde_json::Value {
        let assets: Vec<_> = names
            .as_array()
            .unwrap()
            .iter()
            .map(|name| {
                let name = name.as_str().unwrap();
                serde_json::json!({
                    "name": name,
                    "browser_download_url": format!("https://github.com/owner/repo/releases/download/{version}/{name}")
                })
            })
            .collect();
        serde_json::json!({ "tag_name": version, "assets": assets })
    }

    fn evaluate_cross_platform_test(
        script: &str,
        platform: &str,
        arch: &str,
        releases: serde_json::Value,
        live: bool,
    ) -> Result<ResolvedPackage, LuaPackageError> {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("generic/upgradeall");
        fs::create_dir_all(&package_dir).unwrap();
        // Use an Android-only identity only for the Android platform evaluated
        // with the legacy class. Otherwise use the host's real metadata identity.
        let metadata_json = if script.contains("luaclass.github_android_apk") {
            if cfg!(target_os = "android") {
                r#"{"type":"generic","generic":{"id":"upgradeall"},"android":{"package_name":"net.xzos.upgradeall"}}"#
            } else {
                r#"{"type":"android:app","android":{"package_name":"net.xzos.upgradeall"}}"#
            }
        } else {
            r#"{"type":"generic","generic":{"id":"upgradeall"},"android":{"package_name":"net.xzos.upgradeall"}}"#
        };
        fs::write(package_dir.join("metadata.jsonc"), metadata_json).unwrap();

        // Tests simulate another platform inside Lua, while Rust metadata
        // resolution uses the host platform. Verify the Lua identity separately
        // and remove it before validating against the host metadata.
        let body = script.split_once('\n').unwrap().1;
        let expected_android = platform == "android";
        let must_check_identity =
            script.contains("android_package") || script.contains("luaclass.github_android_apk");
        let wrapped = format!(
            "#!/bin/upa-lua v1\nlocal result = (function()\n{body}\nend)()\n\
             if {must_check_identity} and {expected_android} then\n\
               assert(result.installed and result.installed[1].package_name == \"net.xzos.upgradeall\")\n\
             else\n\
               assert(result.installed == nil)\n\
             end\n\
             result.installed = nil\n\
             return result\n"
        );
        fs::write(package_dir.join("9999.lua"), wrapped).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(temp.path()).unwrap();
        let package = &layout.packages[0];
        let metadata = layout.package_metadata(package).unwrap();
        let script = layout.unambiguous_version_script(package).unwrap();

        evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("official").unwrap(),
            package,
            &metadata,
            script,
            |lua| {
                let getter: Table = lua.globals().get("getter")?;
                getter.set("platform", platform)?;
                getter.set("arch", arch)?;
                let decode = lua.create_function(|lua, raw: String| {
                    let value: JsonValue =
                        serde_json::from_str(&raw).map_err(mlua::Error::external)?;
                    json_value_to_lua(lua, value)
                })?;
                let json = lua.create_table()?;
                json.set("decode", decode)?;
                getter.set("json", json)?;
                let regex_fn = lua.create_function(|_, (pattern, text): (String, String)| {
                    regex::Regex::new(&pattern)
                        .map(|r| r.is_match(&text))
                        .map_err(mlua::Error::external)
                })?;
                let regex_table = lua.create_table()?;
                regex_table.set("is_match", regex_fn)?;
                getter.set("regex", regex_table)?;

                let releases = json_value_to_lua(lua, releases.clone())?;
                lua.globals().set("test_releases", releases)?;
                let mode = if live { "live" } else { "host" };
                lua.load(format!(
                    r#"
                    if "{mode}" == "live" then
                      getter.http = {{ get = function()
                        return {{ status = 200, body = "releases" }}
                      end }}
                      getter.json.decode = function() return test_releases end
                      getter.cache = {{
                        mode = function() return "refresh" end,
                        get = function() return nil end,
                        put = function() end,
                        touch = function() end,
                      }}
                    else
                      getter.provider = {{ github = {{ release_candidates = function(spec)
                        local candidates = {{}}
                        for _, release in ipairs(test_releases) do
                          local artifacts = {{}}
                          for _, asset in ipairs(release.assets) do
                            local keep = true
                            if spec.apk_only and string.lower(string.sub(asset.name, -4)) ~= ".apk" then
                              keep = false
                            end
                            local filter = spec.asset or {{}}
                            if filter.include and not getter.regex.is_match(filter.include, asset.name) then
                              keep = false
                            end
                            if filter.exclude and getter.regex.is_match(filter.exclude, asset.name) then
                              keep = false
                            end
                            if keep then
                              artifacts[#artifacts + 1] = {{
                                name = asset.name, file_name = asset.name,
                                url = asset.browser_download_url
                              }}
                            end
                          end
                          if #artifacts > 0 then
                            candidates[#candidates + 1] = {{
                              version = release.tag_name, source = "github", artifacts = artifacts
                            }}
                          end
                        end
                        return {{ candidates = candidates }}
                      end }} }}
                    end
                    "#
                ))
                .exec()
            },
        )
    }
    #[test]
    fn luaclass_git_tags_filters_ranks_and_builds_archive_urls_in_lua() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/sampletool");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"sampletool"}}"#,
        )
        .unwrap();
        let script = r#"#!/bin/upa-lua v1
local git_tags = require("luaclass.git_tags")
local res = git_tags.candidates_from_tags(
  {
    { name = "v0.9.0", oid = "111" },
    { name = "v1.2.0", oid = "222", peeled_oid = "333" },
    { name = "v2.0.0-rc1", oid = "444" },
    { name = "archive-note", oid = "555" },
    { name = "v1.10.0", oid = "666" },
  },
  {
    url = "https://example.com/org/my-tool.git",
    name = "Sample Tool",
    tag_prefix = "v",
    source_id = "my-git",
    ssh_key_ref = "deploy-key",
    isolated_ssh_keys = true,
  }
)
return package_version {
  name = res.repo_name,
  source_priority = { "git" },
  updates = res.candidates,
}
"#;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();
        let package = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("local").unwrap(),
            pkg,
            &metadata,
            script_path,
            |lua| {
                let getter: Table = lua.globals().get("getter")?;
                let regex_fn = lua.create_function(|_, (pat, text): (String, String)| {
                    let re = regex::Regex::new(&pat).map_err(mlua::Error::external)?;
                    Ok(re.is_match(&text))
                })?;
                let regex_tbl = lua.create_table()?;
                regex_tbl.set("is_match", regex_fn)?;
                getter.set("regex", regex_tbl)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(package.name, "Sample Tool");
        let versions: Vec<&str> = package.updates.iter().map(|c| c.version.as_str()).collect();
        assert_eq!(versions, vec!["1.10.0", "1.2.0", "0.9.0"]);
        let first_artifact = &package.updates[0].artifacts[0];
        assert_eq!(first_artifact.name, "Sample Tool-v1.10.0.zip");
        assert_eq!(
            first_artifact.url,
            "getter-git-archive://tag?url=https%3A%2F%2Fexample.com%2Forg%2Fmy-tool.git&tag=v1.10.0&name=Sample%20Tool-v1.10.0&source_id=my-git&ssh_key_ref=deploy-key&isolated_ssh_keys=1"
        );
    }
    #[test]
    fn luaclass_google_play_orders_artifacts_and_maps_diagnostics_in_lua() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/playapp");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"playapp"}}"#,
        )
        .unwrap();
        let script = r#"#!/bin/upa-lua v1
local gp = require("luaclass.google_play_android_apk")
local cands = gp.candidates_from_response("com.example.app", {
  status = "ok",
  version_name = "2.3.4",
  version_code = 234,
  changelog = "fixes",
  files = {
    { name = "config.arm64_v8a", url = "https://play.example.invalid/split", kind = "split", size = 10 },
    { name = "main.obb", url = "https://play.example.invalid/obb", kind = "obb", size = 20 },
    { name = "base", url = "https://play.example.invalid/base", kind = "base", size = 30, sha256 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
    { name = "base", url = "https://play.example.invalid/dup", kind = "base", size = 99 },
  },
})
local diag = gp.status_diagnostic("com.paid", { status = "requires_account" }, 0)
assert(diag ~= nil and diag.code == "provider.google_play.requires_account")
return package_version {
  name = "Play App",
  source_priority = { "google_play" },
  updates = cands,
}
"#;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();
        let package = evaluate_package_directory_script(
            &RepositoryId::new("local").unwrap(),
            pkg,
            &metadata,
            script_path,
        )
        .unwrap();
        assert_eq!(package.updates.len(), 1);
        let cand = &package.updates[0];
        assert_eq!(cand.version, "2.3.4");
        assert_eq!(cand.version_code, Some(234));
        assert_eq!(cand.source.as_deref(), Some("google_play"));
        let names: Vec<&str> = cand.artifacts.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, vec!["base", "config.arm64_v8a", "main.obb"]);
        assert_eq!(
            cand.artifacts[0].file_name.as_deref(),
            Some("com.example.app.apk")
        );
        assert_eq!(
            cand.artifacts[0].sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            cand.artifacts[2].file_name.as_deref(),
            Some("com.example.app-main.obb")
        );
        assert_eq!(
            cand.artifacts[2].content_type.as_deref(),
            Some("application/octet-stream")
        );
    }
    #[test]
    fn luaclass_perforce_builds_candidates_and_urls_in_lua() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/p4app");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"p4app"}}"#,
        )
        .unwrap();
        let script = r##"#!/bin/upa-lua v1
local perforce = require("luaclass.perforce")
local file_res = perforce.candidates_from_raw({
  transport = "p4_cli",
  source_id = "perforce:studio",
  mode = "file",
  depot_path = "//depot/releases/app.apk",
  limit = 10,
  records = {
    { depotFile = "//depot/releases/app.apk", action = "delete", rev = "4", change = "40" },
    { depotFile = "//depot/releases/app.apk", action = "edit", rev = "3", change = "30", fileSize = "1234" },
  },
}, "Studio App")
assert(#file_res.candidates == 1)
assert(file_res.candidates[1].version == "#3 (CL 30)")
assert(file_res.candidates[1].artifacts[1].size == 1234)
assert(file_res.candidates[1].artifacts[1].url == "getter-p4://depot?source_id=perforce%3Astudio&path=%2F%2Fdepot%2Freleases%2Fapp.apk&rev=%233&transport=p4_cli&file_name=app.apk")

local ch_res = perforce.candidates_from_raw({
  transport = "swarm",
  source_id = "perforce:studio",
  mode = "changes",
  depot_path = "//depot/game/...",
  artifact_path = "//depot/game/...",
  archive_zip = true,
  limit = 10,
  records = {
    { id = 500, desc = "release 1.5" },
  },
  version_by_change = { ["500"] = "1.5.0" },
}, "Game")
assert(#ch_res.candidates == 1)
assert(ch_res.candidates[1].version == "1.5.0")
assert(ch_res.candidates[1].artifacts[1].file_name == "game-500.zip")

local lbl_res = perforce.candidates_from_raw({
  transport = "p4_cli",
  source_id = "perforce:studio",
  mode = "labels",
  artifact_path = "//depot/releases/app.apk",
  archive_zip = false,
  limit = 10,
  records = {
    { label = "REL_2_0", Description = "v2" },
  },
  label_pins = { REL_2_0 = { pin = "#7", file_rev = 7, change = 77 } },
}, "Studio App")
assert(#lbl_res.candidates == 1)
assert(lbl_res.candidates[1].version == "REL_2_0")
assert(lbl_res.candidates[1].artifacts[1].url == "getter-p4://depot?source_id=perforce%3Astudio&path=%2F%2Fdepot%2Freleases%2Fapp.apk&rev=%237&transport=p4_cli&file_name=app.apk")

return package_version {
  name = file_res.name,
  source_priority = { "perforce" },
  updates = file_res.candidates,
}
"##;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();
        let package = evaluate_package_directory_script(
            &RepositoryId::new("local").unwrap(),
            pkg,
            &metadata,
            script_path,
        )
        .unwrap();
        assert_eq!(package.name, "Studio App");
        assert_eq!(package.updates.len(), 1);
        assert_eq!(package.updates[0].version, "#3 (CL 30)");
    }
    #[test]
    fn luaclass_telegram_channel_extracts_versions_and_builds_candidates_in_lua() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/tgapp");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"tgapp"}}"#,
        )
        .unwrap();
        let script = r#"#!/bin/upa-lua v1
local tg = require("luaclass.telegram_channel")
local msgs = {
  {
    message_id = 1015,
    text = "Release v2.12.0",
    post_url = "https://t.me/upallci/1015",
    document_name = "UpgradeAll-v2.12.0-arm64-v8a-release.apk",
    document_size_bytes = 5000,
    external_urls = {},
  },
  {
    message_id = 1016,
    text = "Direct mirror",
    post_url = "https://t.me/upallci/1016",
    external_urls = { "https://example.invalid/files/Tool-v3.1.4.apk" },
  },
}
local mt = tg.candidates_from_messages(msgs, {
  channel_key = "upallci",
  channel_display = "@upallci",
  active_mode = "mtproto",
  file_regex = "\\.apk$",
})
assert(#mt.candidates == 2)
assert(mt.candidates[1].version == "2.12.0")
assert(mt.candidates[1].telegram_track_only == false)
assert(mt.candidates[1].url == "telegram-file://upallci/1015/UpgradeAll-v2.12.0-arm64-v8a-release.apk")
assert(mt.candidates[2].version == "3.1.4")

local anon = tg.candidates_from_messages(msgs, {
  channel_key = "upallci",
  channel_display = "@upallci",
  active_mode = "anonymous",
  file_regex = "\\.apk$",
})
assert(#anon.candidates == 2)
assert(anon.candidates[1].telegram_track_only == true)
assert(anon.candidates[1].download_available == false)
assert(anon.candidates[2].telegram_track_only == false)

return package_version {
  name = "TG App",
  source_priority = { "telegram" },
  updates = {
    {
      version = mt.candidates[1].version,
      source = "telegram",
      artifacts = {
        { name = mt.candidates[1].filename, file_name = mt.candidates[1].filename, url = mt.candidates[1].url },
      },
    },
  },
}
"#;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();
        let package = evaluate_package_directory_script_with_host_bindings(
            &RepositoryId::new("local").unwrap(),
            pkg,
            &metadata,
            script_path,
            |lua| {
                let getter: Table = lua.globals().get("getter")?;
                let regex_tbl = lua.create_table()?;
                regex_tbl.set(
                    "is_match",
                    lua.create_function(|_, (pat, text): (String, String)| {
                        let re = regex::Regex::new(&pat).map_err(mlua::Error::external)?;
                        Ok(re.is_match(&text))
                    })?,
                )?;
                regex_tbl.set(
                    "captures",
                    lua.create_function(|lua, (pat, text): (String, String)| {
                        let re = regex::Regex::new(&pat).map_err(mlua::Error::external)?;
                        let Some(caps) = re.captures(&text) else {
                            return Ok(mlua::Value::Nil);
                        };
                        let tbl = lua.create_table()?;
                        if let Some(m0) = caps.get(0) {
                            tbl.set(0, m0.as_str())?;
                        }
                        for i in 1..caps.len() {
                            if let Some(m) = caps.get(i) {
                                tbl.set(i, m.as_str())?;
                            }
                        }
                        Ok(mlua::Value::Table(tbl))
                    })?,
                )?;
                getter.set("regex", regex_tbl)?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(package.updates.len(), 1);
        assert_eq!(package.updates[0].version, "2.12.0");
    }
    #[test]
    fn luaclass_release_assets_orders_android_apks_by_abi_in_lua() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/abiapp");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"abiapp"}}"#,
        )
        .unwrap();
        let script = r#"#!/bin/upa-lua v1
local ra = require("luaclass.release_assets")
local raw = {
  { name = "checksums.sha256", url = "https://example.invalid/checksums.sha256" },
  { name = "app-armeabi-v7a.apk", url = "https://example.invalid/app-armeabi-v7a.apk" },
  { name = "app-universal.apk", url = "https://example.invalid/app-universal.apk" },
  { name = "app-x86_64.apk", url = "https://example.invalid/app-x86_64.apk" },
  { name = "app-arm64-v8a.apk", url = "https://example.invalid/app-arm64-v8a.apk" },
}
local arm64 = ra.order_apk_first(raw, { "arm64-v8a", "armeabi-v7a" })
assert(arm64[1].name == "app-arm64-v8a.apk", arm64[1].name)
assert(arm64[2].name == "app-universal.apk", arm64[2].name)
assert(arm64[3].name == "app-armeabi-v7a.apk", arm64[3].name)
assert(arm64[4].name == "app-x86_64.apk", arm64[4].name)
assert(arm64[5].name == "checksums.sha256", arm64[5].name)

local x64 = ra.order_apk_first(raw, { "x86_64", "x86" })
assert(x64[1].name == "app-x86_64.apk", x64[1].name)
assert(x64[2].name == "app-universal.apk", x64[2].name)

local shorthand = ra.order_apk_first({
  { name = "app-v7a.apk", url = "https://example.invalid/app-v7a.apk" },
  { name = "app-v8a.apk", url = "https://example.invalid/app-v8a.apk" },
}, { "arm64-v8a" })
assert(shorthand[1].name == "app-v8a.apk", shorthand[1].name)

return package_version {
  name = "ABI App",
  source_priority = { "gitlab" },
  updates = {
    { version = "1.0.0", source = "gitlab", artifacts = arm64 },
  },
}
"#;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();
        let package = evaluate_package_directory_script(
            &RepositoryId::new("local").unwrap(),
            pkg,
            &metadata,
            script_path,
        )
        .unwrap();
        assert_eq!(package.updates[0].artifacts[0].name, "app-arm64-v8a.apk");
    }

    #[test]
    fn request_preferred_abis_reach_lua_release_asset_ordering() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/abiapp");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"abiapp"}}"#,
        )
        .unwrap();
        let script = r#"#!/bin/upa-lua v1
local ra = require("luaclass.release_assets")
local ordered = ra.order_apk_first({
  { name = "app-arm64-v8a.apk", url = "https://example.invalid/app-arm64-v8a.apk" },
  { name = "app-x86_64.apk", url = "https://example.invalid/app-x86_64.apk" },
  { name = "app-universal.apk", url = "https://example.invalid/app-universal.apk" },
})
return package_version {
  name = "ABI App",
  source_priority = { "gitlab" },
  updates = {
    { version = "1.0.0", source = "gitlab", artifacts = ordered },
  },
}
"#;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();
        let eval = || {
            evaluate_package_directory_script(
                &RepositoryId::new("local").unwrap(),
                pkg,
                &metadata,
                script_path,
            )
            .unwrap()
        };
        let package = with_preferred_android_abis(&["x86_64".to_owned(), "x86".to_owned()], eval);
        let artifacts = &package.updates[0].artifacts;
        assert_eq!(artifacts[0].name, "app-x86_64.apk");
        assert_eq!(artifacts[1].name, "app-universal.apk");
        assert!(
            artifacts[2].manual_only,
            "arm64 APK must be manual-only for x86_64"
        );

        // The preference is scoped to the closure.
        let outside = eval();
        let names: Vec<_> = outside.updates[0]
            .artifacts
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        if cfg!(not(target_os = "android")) {
            assert_eq!(names[0], "app-universal.apk");
        }
    }
    #[test]
    fn luaclass_autogen_renders_installed_github_and_fdroid_rules() {
        let lua = Lua::new();
        install_builtin_luaclass_loader(&lua).unwrap();
        let getter = lua.create_table().unwrap();
        let regex_tbl = lua.create_table().unwrap();
        regex_tbl
            .set(
                "is_match",
                lua.create_function(|_, (pattern, text): (String, String)| {
                    Ok(text.contains(pattern.trim_matches('$').trim_start_matches('^')))
                })
                .unwrap(),
            )
            .unwrap();
        getter.set("regex", regex_tbl).unwrap();
        lua.globals().set("getter", getter).unwrap();

        let script = r#"
local autogen = require("luaclass.autogen")

local inst = autogen.installed_rule({
  kind = "android_package",
  package_name = "com.example.app",
  display_name = "Example App",
})
assert(inst.package_id_kind == "android")
assert(inst.package_id_slug == "app/com.example.app")
assert(inst.metadata.type == "android:app")
assert(inst.metadata.display_name == "Example App")
assert(inst.version_lua:find('package_name = "com.example.app"', 1, true))

local fd = autogen.fdroid_android_rule({
  package_name = "org.fdroid.fdroid",
  endpoint_id = "izzyondroid",
  default_endpoint_id = "f-droid",
})
assert(fd.package_id_slug == "f-droid/app/org.fdroid.fdroid")
assert(fd.version_lua:find('endpoint_id = "izzyondroid"', 1, true))

local gh_empty = autogen.github_android_rule({
  owner = "octo",
  repo = "demo",
  android_package = "com.octo.demo",
  releases = {},
  cache_key = "k1",
})
assert(gh_empty.trackable == false)
assert(gh_empty.skip_reason == "provider_release_not_found")
assert(gh_empty.diagnostic.code == "provider.github.release_not_found")

local gh_no_apk = autogen.github_android_rule({
  owner = "octo",
  repo = "demo",
  android_package = "com.octo.demo",
  asset = { include = ".apk$" },
  releases = {
    {
      tag_name = "v1.0.0",
      draft = false,
      prerelease = false,
      assets = {
        { name = "demo.tar.gz", browser_download_url = "https://example.invalid/demo.tar.gz" },
      },
    },
  },
  cache_key = "k2",
})
assert(gh_no_apk.trackable == false)
assert(gh_no_apk.skip_reason == "provider_asset_not_found")
assert(gh_no_apk.diagnostic.code == "provider.github.asset_not_found")

local gh_ok = autogen.github_android_rule({
  owner = "octo",
  repo = "demo",
  android_package = "com.octo.demo",
  display_name = "Demo",
  asset = { apk_only = true },
  releases = {
    {
      tag_name = "v1.0.0",
      draft = false,
      prerelease = false,
      assets = {
        { name = "demo.apk", browser_download_url = "https://example.invalid/demo.apk" },
      },
    },
  },
  cache_key = "k3",
})
assert(gh_ok.trackable == true)
assert(gh_ok.package_id_slug == "github/octo/demo/com.octo.demo")
assert(gh_ok.version_lua:find('require("luaclass.github_android_apk")', 1, true))
assert(#gh_ok.candidates == 1)
"#;
        lua.load(script).exec().unwrap();
    }
    #[test]
    fn luaclass_github_releases_selects_libc_cpu_variant_and_tag_filters() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/github/xz-dev/pi");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"xz-pi"},"platforms":["linux","macos","windows","freebsd","android"]}"#,
        )
        .unwrap();
        let script = r#"#!/bin/upa-lua v1
local github_releases = require("luaclass.github_releases")
return github_releases.package {
  name = "xz-dev Pi",
  owner = "xz-dev",
  repo = "pi",
  apk_only = false,
  tag_prefix = "xz-v",
  tag_include = "^xz-v[0-9]",
  tag_exclude = "nightly",
  assets = {
    linux = {
      gnu = {
        x86_64 = {
          modern = "^pi-linux-x64-gnu-modern[.]zip$",
          baseline = "^pi-linux-x64-gnu-baseline[.]zip$",
        },
        aarch64 = "^pi-linux-arm64-gnu[.]zip$",
      },
      musl = {
        x86_64 = {
          modern = "^pi-linux-x64-musl-modern[.]zip$",
          baseline = "^pi-linux-x64-musl-baseline[.]zip$",
        },
        aarch64 = "^pi-linux-arm64-musl[.]zip$",
      },
    },
    freebsd = {
      x86_64 = "^pi-freebsd-x64[.]zip$",
    },
    android = {
      aarch64 = "^pi-android-arm64[.]zip$",
    },
  },
}
"#;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();

        let releases = serde_json::json!([
            {
                "tag_name": "xz-v1.12.0-nightly",
                "draft": false,
                "prerelease": false,
                "assets": [
                    { "name": "pi-linux-x64-gnu-modern.zip", "browser_download_url": "https://example.invalid/nightly.zip" }
                ]
            },
            {
                "tag_name": "other-v9.0.0",
                "draft": false,
                "prerelease": false,
                "assets": [
                    { "name": "pi-linux-x64-gnu-modern.zip", "browser_download_url": "https://example.invalid/other.zip" }
                ]
            },
            {
                "tag_name": "xz-v1.12.0-xz.564.1.g156fa736",
                "draft": false,
                "prerelease": false,
                "assets": [
                    { "name": "pi-linux-x64-gnu-modern.zip", "browser_download_url": "https://example.invalid/gnu-modern.zip" },
                    { "name": "pi-linux-x64-gnu-baseline.zip", "browser_download_url": "https://example.invalid/gnu-baseline.zip" },
                    { "name": "pi-linux-x64-musl-modern.zip", "browser_download_url": "https://example.invalid/musl-modern.zip" },
                    { "name": "pi-linux-x64-musl-baseline.zip", "browser_download_url": "https://example.invalid/musl-baseline.zip" },
                    { "name": "pi-freebsd-x64.zip", "browser_download_url": "https://example.invalid/freebsd-x64.zip" },
                    { "name": "pi-android-arm64.zip", "browser_download_url": "https://example.invalid/android-arm64.zip" }
                ]
            }
        ]);

        let eval = |platform: &str,
                    arch: &str,
                    libc: Option<&str>,
                    cpu: Option<&str>,
                    live: bool| {
            evaluate_package_directory_script_with_host_bindings(
                &RepositoryId::new("official").unwrap(),
                pkg,
                &metadata,
                script_path,
                |lua| {
                    let getter: Table = lua.globals().get("getter")?;
                    getter.set("platform", platform)?;
                    getter.set("arch", arch)?;
                    getter.set("libc", libc)?;
                    getter.set("cpu_variant", cpu)?;
                    let regex_fn = lua.create_function(|_, (pattern, text): (String, String)| {
                        regex::Regex::new(&pattern)
                            .map(|r| r.is_match(&text))
                            .map_err(mlua::Error::external)
                    })?;
                    let regex_table = lua.create_table()?;
                    regex_table.set("is_match", regex_fn)?;
                    getter.set("regex", regex_table)?;
                    let rels = json_value_to_lua(lua, releases.clone())?;
                    lua.globals().set("test_releases", rels)?;
                    let mode = if live { "live" } else { "host" };
                    lua.load(format!(
                        r#"
                        if "{mode}" == "live" then
                          getter.http = {{ get = function() return {{ status = 200, body = "releases" }} end }}
                          getter.json.decode = function() return test_releases end
                          getter.cache = {{
                            mode = function() return "refresh" end,
                            get = function() return nil end,
                            put = function() end,
                            touch = function() end,
                          }}
                        else
                          getter.provider = {{ github = {{ release_candidates = function(spec)
                            local candidates = {{}}
                            for _, release in ipairs(test_releases) do
                              local artifacts = {{}}
                              for _, asset in ipairs(release.assets) do
                                local keep = true
                                local filter = spec.asset or {{}}
                                if filter.include and not getter.regex.is_match(filter.include, asset.name) then
                                  keep = false
                                end
                                if keep then
                                  artifacts[#artifacts + 1] = {{
                                    name = asset.name, file_name = asset.name,
                                    url = asset.browser_download_url
                                  }}
                                end
                              end
                              if #artifacts > 0 then
                                candidates[#candidates + 1] = {{
                                  version = release.tag_name, source = "github", artifacts = artifacts
                                }}
                              end
                            end
                            return {{ candidates = candidates }}
                          end }} }}
                        end
                        "#
                    ))
                    .exec()?;
                    Ok(())
                },
            )
            .unwrap()
        };

        for live in [true, false] {
            let gnu_mod = eval("linux", "x86_64", Some("gnu"), Some("modern"), live);
            assert_eq!(gnu_mod.updates.len(), 1);
            assert_eq!(gnu_mod.updates[0].version, "1.12.0-xz.564.1.g156fa736");
            assert_eq!(
                gnu_mod.updates[0].artifacts[0].name,
                "pi-linux-x64-gnu-modern.zip"
            );

            let gnu_base = eval("linux", "x86_64", Some("gnu"), Some("baseline"), live);
            assert_eq!(
                gnu_base.updates[0].artifacts[0].name,
                "pi-linux-x64-gnu-baseline.zip"
            );

            let musl_mod = eval("linux", "x86_64", Some("musl"), Some("modern"), live);
            assert_eq!(
                musl_mod.updates[0].artifacts[0].name,
                "pi-linux-x64-musl-modern.zip"
            );

            let musl_base = eval("linux", "x86_64", Some("musl"), Some("baseline"), live);
            assert_eq!(
                musl_base.updates[0].artifacts[0].name,
                "pi-linux-x64-musl-baseline.zip"
            );

            let freebsd = eval("freebsd", "x86_64", None, Some("modern"), live);
            assert_eq!(freebsd.updates[0].artifacts[0].name, "pi-freebsd-x64.zip");

            let android = eval("android", "aarch64", None, None, live);
            assert_eq!(android.updates.len(), 1);
            assert_eq!(android.updates[0].artifacts[0].name, "pi-android-arm64.zip");
        }
    }

    #[test]
    fn luaclass_github_releases_fallback_safety_for_musl_and_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("generic/github/example/tool");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"tool"},"platforms":["linux"]}"#,
        )
        .unwrap();
        // Only gnu + modern provided: musl and baseline must NOT pick incompatible assets.
        let script = r#"#!/bin/upa-lua v1
local github_releases = require("luaclass.github_releases")
return github_releases.package {
  name = "Tool",
  owner = "example",
  repo = "tool",
  assets = {
    linux = {
      gnu = {
        x86_64 = {
          modern = "^tool-gnu-modern[.]zip$",
        },
      },
    },
  },
}
"#;
        fs::write(pkg_dir.join("9999.lua"), script).unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
        let pkg = &layout.packages[0];
        let metadata = layout.package_metadata(pkg).unwrap();
        let script_path = layout.unambiguous_version_script(pkg).unwrap();
        let eval = |libc: &str, cpu: &str| {
            evaluate_package_directory_script_with_host_bindings(
                &RepositoryId::new("official").unwrap(),
                pkg,
                &metadata,
                script_path,
                |lua| {
                    let getter: Table = lua.globals().get("getter")?;
                    getter.set("platform", "linux")?;
                    getter.set("arch", "x86_64")?;
                    getter.set("libc", libc)?;
                    getter.set("cpu_variant", cpu)?;
                    Ok(())
                },
            )
            .unwrap()
        };
        assert!(eval("musl", "modern").updates.is_empty());
        assert!(eval("gnu", "baseline").updates.is_empty());
    }

    #[test]
    fn detect_libc_from_elf_interp_distinguishes_glibc_and_musl() {
        fn make_elf64_with_interp(interp: &[u8]) -> Vec<u8> {
            let mut buf = vec![0u8; 256];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 2; // ELF64
            buf[5] = 1; // little-endian
            buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
            buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
            buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
                                                              // Program header at offset 64: PT_INTERP = 3
            buf[64..68].copy_from_slice(&3u32.to_le_bytes());
            buf[72..80].copy_from_slice(&128u64.to_le_bytes()); // p_offset = 128
            buf[96..104].copy_from_slice(&(interp.len() as u64).to_le_bytes()); // p_filesz
            buf[128..128 + interp.len()].copy_from_slice(interp);
            buf
        }

        let glibc = make_elf64_with_interp(b"/lib64/ld-linux-x86-64.so.2\0");
        assert_eq!(detect_libc_from_elf_interp(&glibc), Some("gnu"));

        let musl = make_elf64_with_interp(b"/lib/ld-musl-x86_64.so.1\0");
        assert_eq!(detect_libc_from_elf_interp(&musl), Some("musl"));

        assert_eq!(detect_libc_from_elf_interp(b"#!/bin/sh\necho hi\n"), None);
    }
}
