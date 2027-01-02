//! Source builds are explicit local operations, never side effects of package discovery.
mod executor;
mod phases;
mod unpack;

pub use executor::ContainerLease;

use crate::{app, config, config_lua, hooks, patches, permissions, runtime};
use getter_core::lua::{self, BuildSource};
use getter_core::manifest::PackageManifest;
use getter_core::repository::{load_package_metadata, package_directory_cache_key};
use getter_core::{PackageId, UpdateArtifact};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env::consts::{ARCH, OS};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn preview(
    data_dir: &Path,
    package_id: &str,
    host: Option<&str>,
) -> std::result::Result<Value, String> {
    preview_with_env(data_dir, package_id, host, None)
}

pub fn preview_with_env(
    data_dir: &Path,
    package_id: &str,
    host: Option<&str>,
    overrides: Option<&BTreeMap<String, String>>,
) -> std::result::Result<Value, String> {
    operation(data_dir, package_id, host, None, false, overrides).map_err(|e| e.to_string())
}

/// Called only in the task-owned worker. Recreate and compare the reviewed inputs before executing.
pub fn execute(
    data_dir: &Path,
    package_id: &str,
    host: Option<&str>,
    fingerprint: &str,
    install: bool,
) -> std::result::Result<Value, String> {
    operation(data_dir, package_id, host, Some(fingerprint), install, None)
        .map_err(|e| e.to_string())
}

pub(crate) fn private_dir(prefix: &'static str) -> tempfile::Builder<'static, 'static> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix).rand_bytes(24);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder
}

fn target(host: Option<&str>) -> Result<(&str, &str)> {
    let Some(host) = host else {
        return Ok((OS, ARCH));
    };
    let (os, arch) = host.split_once('-').ok_or("expected --host OS-ARCH")?;
    for part in [os, arch] {
        if part.is_empty()
            || part.len() > 64
            || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err("expected --host OS-ARCH".into());
        }
    }
    Ok((os, arch))
}

fn inside(root: &Path, name: &str) -> Result<PathBuf> {
    if name.is_empty()
        || name.contains(['\\', ':'])
        || !Path::new(name)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(format!("invalid build path: {name}").into());
    }
    let path = root.join(name);
    if !path.canonicalize()?.starts_with(root.canonicalize()?) {
        return Err(format!("build path outside root: {name}").into());
    }
    Ok(path)
}

fn environment(
    mut defaults: BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    for name in defaults.keys() {
        if !config::BUILD_VARIABLES.contains(&name.as_str()) || name == "BUILD_NODE" {
            return Err(format!("unsupported package build setting: {name}").into());
        }
    }
    if overrides.contains_key("CONTAINER_IMAGE") {
        defaults.remove("CONTAINER_FILE");
    }
    if overrides.contains_key("CONTAINER_FILE") {
        defaults.remove("CONTAINER_IMAGE");
    }
    defaults.extend(overrides.clone());
    if defaults
        .get("BUILD_NODE")
        .is_some_and(|n| !n.is_empty() && n != "local")
    {
        return Err("remote build node unavailable; refusing local fallback".into());
    }
    let executor = defaults
        .entry("BUILD_EXECUTOR".into())
        .or_insert_with(|| "native".into());
    match executor.as_str() {
        "native" => defaults.retain(|k, _| !k.starts_with("CONTAINER_")),
        "container" => {
            if defaults.get("BUILD_RUNNER").is_some_and(|r| !r.is_empty()) {
                return Err("BUILD_RUNNER requires native execution".into());
            }
            let runtime = defaults
                .entry("CONTAINER_RUNTIME".into())
                .or_insert_with(|| "podman".into());
            if !matches!(runtime.as_str(), "podman" | "docker") {
                return Err("expected podman or docker".into());
            }
            if defaults
                .get("CONTAINER_FILE")
                .is_some_and(|s| !s.is_empty())
            {
                return Err("build the Containerfile first and select CONTAINER_IMAGE".into());
            }
            if defaults.get("CONTAINER_IMAGE").is_none_or(String::is_empty) {
                return Err("missing CONTAINER_IMAGE".into());
            }
        }
        _ => return Err(format!("unsupported BUILD_EXECUTOR: {executor}").into()),
    }
    Ok(defaults)
}

fn operation(
    data_dir: &Path,
    package_id: &str,
    host: Option<&str>,
    expected: Option<&str>,
    install: bool,
    overrides: Option<&BTreeMap<String, String>>,
) -> Result<Value> {
    if !cfg!(unix) {
        return Err("local build supervision requires a Unix host".into());
    }
    let (host_os, host_arch) = target(host)?;
    let id: PackageId = package_id.parse()?;
    let root = data_dir.canonicalize()?;
    let data_dir = root.as_path();
    let repo = match app::actionable_package(data_dir, &id) {
        Ok(tracked) => tracked.repository_id,
        Err(app::AppOperationError::Untracked(_)) if !install => None,
        Err(e) => return Err(e.into()),
    };
    let location = runtime::find_registered_package_location(data_dir, &id, repo.as_ref())?;
    let mut package = location.package_directory;
    let repo = location.repository_id;
    // 9999 is a live resolver, never a comparable upstream release or a patch version.
    let [script] = package.version_scripts.as_slice() else {
        return Err(
            "source builds require exactly one version script; select one in a local overlay"
                .into(),
        );
    };
    let mut script = script.clone();
    let fixed = (script.file_name != "9999.lua").then_some(script.version.as_str());
    let cfg = config_lua::load_build_config(
        data_dir,
        &id,
        fixed.unwrap_or_default(),
        &repo,
        host_os,
        host_arch,
        overrides,
    )?;
    let tmp = data_dir.join(&cfg.portage_tmpdir);
    fs::create_dir_all(&tmp)?;
    let task = private_dir("build-").tempdir_in(tmp.canonicalize()?)?;
    let (copy, _) = patches::prepare_work_copy_with_user_patches(
        data_dir,
        &id,
        fixed,
        &package.path,
        task.path(),
    )?;
    package.path = copy.path().to_owned();
    package.metadata_path = package.path.join("metadata.jsonc");
    script.path = package.path.join(&script.file_name);
    let metadata = load_package_metadata(&package.metadata_path)?;
    permissions::require_script_permissions(data_dir, metadata.permissions_for(&script.file_name))?;
    let luaclass = task.path().join("luaclass");
    fs::create_dir(&luaclass)?;
    let modules = location.repo_root.join("luaclass");
    if modules.try_exists()? {
        patches::copy_dir_no_symlinks(&modules, &luaclass)?;
    }
    let (resolved, recipe) = lua::evaluate_package_with_build(
        &repo,
        &package,
        &metadata,
        &script,
        Some(&luaclass),
        |lua| {
            lua.globals()
                .set("ctx", lua::platform_context(lua, host_os, host_arch)?)?;
            crate::lua_runtime_hooks::load_runtime_hooks(lua, data_dir)?;
            Ok(())
        },
    )?;
    let recipe = recipe.ok_or("this package version has no source build recipe")?;
    let version = match fixed {
        Some(version) => version,
        None => match resolved.updates.as_slice() {
            [candidate] if candidate.version != "9999" && !candidate.version.trim().is_empty() => {
                &candidate.version
            }
            _ => {
                return Err(
                    "9999.lua must resolve one concrete upstream version for this build".into(),
                )
            }
        },
    };
    let cfg = if fixed.is_some() {
        cfg
    } else {
        config_lua::load_build_config(data_dir, &id, version, &repo, host_os, host_arch, overrides)?
    };
    let files = package.path.join("files");
    let script_path = inside(&files, &recipe.script)?;
    let mut env = environment(recipe.environment, &cfg.build)?;
    let image_id = if let Some(runtime) = env.get("CONTAINER_RUNTIME") {
        Some(executor::image_id(runtime, &env["CONTAINER_IMAGE"])?)
    } else {
        None
    };
    let mut inputs = BTreeMap::new();
    inputs.insert(
        "package".to_string(),
        package_directory_cache_key(&repo, &package, &script)?.package_file_hash,
    );
    inputs.insert("script".into(), recipe.script.clone());
    let mut module_paths = vec![luaclass.clone()];
    while let Some(path) = module_paths.pop() {
        for item in fs::read_dir(path)? {
            let path = item?.path();
            if path.is_dir() {
                module_paths.push(path);
            } else {
                inputs.insert(
                    path.strip_prefix(task.path())?
                        .to_string_lossy()
                        .into_owned(),
                    app::sha256_file(&path)?,
                );
            }
        }
    }
    let mut scripts = BTreeMap::new();
    for key in ["CONTAINER_INIT", "BUILD_RUNNER"] {
        if let Some(name) = env.get(key).filter(|s| !s.is_empty()) {
            let path = if cfg.build.contains_key(key) {
                inside(&data_dir.join("etc/portage"), name)?
            } else {
                inside(&files, name.strip_prefix("files/").unwrap_or(name))?
            };
            if !path.is_file() {
                return Err(format!("{key} must be a file").into());
            }
            let snapshot = task.path().join(key);
            fs::copy(path, &snapshot)?;
            inputs.insert(key.into(), app::sha256_file(&snapshot)?);
            scripts.insert(key, snapshot);
        }
    }
    let mut user_patches = Vec::new();
    for patch in patches::discover_source_patch_files(data_dir, &id, version)? {
        let text = fs::read_to_string(patch.path)?;
        inputs.insert(
            format!("patch/{}", patch.file_name),
            getter_core::hex_lower(Sha256::digest(text.as_bytes())),
        );
        user_patches.push((patch.file_name, text));
    }
    let mut hooks = Vec::new();
    for entry in hooks::discover_package_hook_files(data_dir, &id, Some(version))? {
        let source = fs::read_to_string(&entry.path)?;
        inputs.insert(
            format!("hook/{}", hooks.len()),
            getter_core::hex_lower(Sha256::digest(source.as_bytes())),
        );
        hooks.push((entry.path, source));
    }
    let archive = match &recipe.source {
        BuildSource::Archive { name, url, .. } => {
            let manifest =
                PackageManifest::parse(&fs::read_to_string(package.path.join("Manifest"))?)?;
            let artifact: UpdateArtifact = serde_json::from_value(json!({"name":name,"url":url}))?;
            let staged = app::build_source(data_dir, &cfg, &manifest, &artifact, true)?;
            inputs.insert("archive".into(), staged.sha256);
            Some((manifest, artifact))
        }
        BuildSource::Directory { directory } => {
            inside(&files, directory)?;
            None
        }
    };
    let jobs = cfg.makeopts.effective_jobs();
    let mut plan = json!({"package_id":id,"repository_id":repo.to_string(),"version":version,
        "build":{"os":OS,"arch":ARCH},"host":{"os":host_os,"arch":host_arch},
        "environment":env,"image_id":image_id,"jobs":jobs,"patches":user_patches.iter().map(|p| &p.0).collect::<Vec<_>>(),
        "source":recipe.source,"install":recipe.install,"repository_patches":recipe.patches});
    let fingerprint = getter_core::hex_lower(Sha256::digest(serde_json::to_vec(&(&plan, inputs))?));
    plan["fingerprint"] = json!(fingerprint);
    let Some(expected) = expected else {
        return Ok(plan);
    };
    if expected != fingerprint {
        return Err("build inputs changed; review a new preview".into());
    }
    if install {
        permissions::require_install(data_dir, &id)?;
        if !matches!(
            recipe
                .install
                .as_ref()
                .ok_or("missing build.install")?
                .parse()?,
            getter_core::Installer::Command(_)
        ) {
            return Err("this installer requires the destination platform".into());
        }
    }
    if let Some(image) = image_id {
        env.insert("CONTAINER_IMAGE".into(), image);
    }
    let work = task.path().join("work");
    fs::create_dir(&work)?;
    let src = work.join("src");
    fs::create_dir(&src)?;
    let source = if let Some((manifest, artifact)) = archive {
        eprintln!("Fetching {}", artifact.name);
        let staged = app::build_source(data_dir, &cfg, &manifest, &artifact, false)?;
        unpack::unpack(&staged.path, &src)?;
        match &recipe.source {
            BuildSource::Archive {
                subdir: Some(dir), ..
            } => inside(&src, dir)?,
            _ => src,
        }
    } else {
        let BuildSource::Directory { directory } = &recipe.source else {
            unreachable!()
        };
        patches::copy_dir_no_symlinks(&inside(&files, directory)?, &src)?;
        src
    };
    for dir in ["image", "temp", "files"] {
        fs::create_dir(work.join(dir))?;
    }
    patches::copy_dir_no_symlinks(&files, &work.join("files"))?;
    let vm = lua::build_script_lua(&package, &luaclass)?;
    let phases = phases::Build {
        work: &work,
        source: &source,
        files: &files,
        package_id,
        version,
        host_os,
        host_arch,
        jobs,
        runner: scripts.get("BUILD_RUNNER"),
        hooks,
        user_patches,
        repo_patches: recipe.patches,
    };
    let outputs = phases.run(&vm, &script_path, &env, scripts.get("CONTAINER_INIT"))?;
    let builds = data_dir.join("var/cache/builds");
    getter_core::private_dirs::create_dir_all(&builds)?;
    let out = private_dir("result-").tempdir_in(builds)?;
    let mut artifacts = Vec::new();
    for (name, path) in outputs {
        let path = path.canonicalize()?;
        if !path.starts_with(&work) || !path.is_file() {
            return Err("invalid build output".into());
        }
        let dest = out.path().join(&name);
        fs::copy(path, &dest)?;
        let sha256 = app::sha256_file(&dest)?;
        artifacts.push(app::StagedArtifact {
            name,
            path: dest,
            sha256,
            status: "built".into(),
            integrity_source: Some("local_build".into()),
            transport_security: None,
        });
    }
    let download = app::AppDownloadResult {
        package_id: id,
        repository_id: repo.to_string(),
        version: version.to_owned(),
        artifacts,
    };
    plan["artifacts"] = serde_json::to_value(&download.artifacts)?;
    let _ = out.keep();
    if install {
        let result = app::install_built(
            data_dir,
            download,
            recipe.install.ok_or("missing installer")?,
            &app::NoopCommandObserver,
        )?;
        plan["installed"] = json!(result.status);
    }
    Ok(plan)
}
