use super::{executor::Executor, inside, Result};
use crate::{config_lua, patches};
use getter_core::lua::platform_context;
use mlua::{chunk::ChunkMode, Function, Lua, Table, Variadic};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct Build<'a> {
    pub work: &'a Path,
    pub source: &'a Path,
    pub files: &'a Path,
    pub package_id: &'a str,
    pub version: &'a str,
    pub host_os: &'a str,
    pub host_arch: &'a str,
    pub jobs: usize,
    pub runner: Option<&'a PathBuf>,
    pub hooks: Vec<(PathBuf, String)>,
    pub user_patches: Vec<(String, String)>,
    pub repo_patches: Vec<String>,
}

fn invoke(table: &Table, name: &str, ctx: &Table) -> mlua::Result<()> {
    if let Some(f) = table.get::<Option<Function>>(name)? {
        f.call::<()>(ctx.clone())
            .map_err(|e| mlua::Error::runtime(format!("{name}: {e}")))?;
    }
    Ok(())
}

impl Build<'_> {
    pub fn run(
        &self,
        lua: &Lua,
        script: &Path,
        env: &BTreeMap<String, String>,
        init: Option<&PathBuf>,
    ) -> Result<BTreeMap<String, PathBuf>> {
        let ctx = platform_context(lua, self.host_os, self.host_arch)?;
        ctx.set("package_id", self.package_id)?;
        ctx.set("version", self.version)?;
        ctx.set("jobs", self.jobs)?;
        ctx.set("executor", env["BUILD_EXECUTOR"].as_str())?;
        ctx.set("scope", "source")?;
        let mut vars = BTreeMap::new();
        for (key, path) in [
            ("S", self.source.to_owned()),
            ("B", self.source.to_owned()),
            ("WORKDIR", self.work.to_owned()),
            ("D", self.work.join("image")),
            ("T", self.work.join("temp")),
            ("FILESDIR", self.work.join("files")),
        ] {
            let path = path.to_str().ok_or("non-UTF8 work path")?;
            vars.insert(key.to_owned(), path.to_owned());
            ctx.set(key, path)?;
        }
        lua.globals().set("ctx", ctx.clone())?;
        let recipe: Table = lua
            .load(fs::read_to_string(script)?)
            .set_name(script.to_string_lossy())
            .set_mode(ChunkMode::Text)
            .eval()?;
        let hooks = lua.create_table()?;
        for (path, text) in &self.hooks {
            let scope = config_lua::build_pure_config_env(lua)?;
            lua.load(text)
                .set_name(path.to_string_lossy())
                .set_environment(scope.clone())
                .set_mode(ChunkMode::Text)
                .exec()?;
            for def in crate::hooks::scan_hook_source(text).defs {
                if !def.disabled && def.is_function_literal {
                    hooks.set(
                        def.name.as_str(),
                        scope.raw_get::<mlua::Value>(def.name.as_str())?,
                    )?;
                }
            }
        }
        let executor = Executor::start(
            self.work,
            env.get("CONTAINER_RUNTIME").map(String::as_str),
            env.get("CONTAINER_IMAGE").map(String::as_str),
            init.map(PathBuf::as_path),
        )?;
        let vars = RefCell::new(vars);
        let outputs = RefCell::new(BTreeMap::new());
        let result = lua.scope(|scope| {
            ctx.set(
                "log",
                lua.create_function(|_, message: String| {
                    eprintln!("{message}");
                    Ok(())
                })?,
            )?;
            ctx.set(
                "die",
                lua.create_function(|_, message: String| {
                    Err::<(), _>(mlua::Error::runtime(message))
                })?,
            )?;
            ctx.set(
                "setenv",
                scope.create_function(|_, (key, value): (String, String)| {
                    if key.is_empty()
                        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(mlua::Error::runtime("invalid environment variable"));
                    }
                    vars.borrow_mut().insert(key, value);
                    Ok(())
                })?,
            )?;
            ctx.set(
                "run",
                scope.create_function(|_, args: Variadic<String>| {
                    let mut argv = args.to_vec();
                    let program = argv
                        .first()
                        .ok_or_else(|| mlua::Error::runtime("missing build command"))?;
                    eprintln!("Running {program}");
                    if let Some(runner) = self.runner {
                        argv.insert(0, runner.to_string_lossy().into_owned());
                    }
                    let status = executor
                        .run(self.source, &argv, &vars.borrow())
                        .map_err(mlua::Error::runtime)?;
                    if status != 0 {
                        return Err(mlua::Error::runtime(format!(
                            "command exited with status {status}"
                        )));
                    }
                    Ok(())
                })?,
            )?;
            let apply = |name: &str| {
                let path =
                    inside(self.files, name).map_err(|e| mlua::Error::runtime(e.to_string()))?;
                patches::apply_unified_patch_file(self.source, &path)
                    .map_err(mlua::Error::external)?;
                Ok(())
            };
            ctx.set(
                "apply_patch",
                scope.create_function(move |_, name: String| apply(&name))?,
            )?;
            ctx.set(
                "artifact",
                scope.create_function(|_, spec: Table| {
                    let id = spec.get::<String>("id")?;
                    let path = spec.get::<String>("path")?;
                    if id.is_empty()
                        || id.starts_with('.')
                        || !id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
                        || outputs.borrow().contains_key(&id)
                    {
                        return Err(mlua::Error::runtime("invalid or duplicate output id"));
                    }
                    outputs.borrow_mut().insert(id, self.source.join(path));
                    Ok(())
                })?,
            )?;
            for phase in [
                "env_init",
                "pkg_setup",
                "src_unpack",
                "src_prepare",
                "src_configure",
                "src_compile",
                "src_test",
                "src_install",
            ] {
                eprintln!("{phase}");
                ctx.set("phase_func", phase)?;
                // Legacy pre_src_prepare hooks address the recipe, never upstream source.
                let hook = if phase == "env_init" {
                    phase.to_owned()
                } else {
                    format!("build_{phase}")
                };
                invoke(&hooks, &format!("pre_{hook}"), &ctx)?;
                if phase == "env_init" && init.is_some() {
                    executor
                        .initialize(self.work)
                        .map_err(mlua::Error::runtime)?;
                }
                if phase == "src_prepare" {
                    for name in &self.repo_patches {
                        apply(name)?;
                    }
                }
                invoke(&recipe, phase, &ctx)?;
                if phase == "src_prepare" {
                    for (name, text) in &self.user_patches {
                        eprintln!("Applying user patch {name}");
                        patches::apply_unified_patch_str(self.source, Path::new(name), text)
                            .map_err(mlua::Error::external)?;
                    }
                }
                invoke(&hooks, &format!("post_{hook}"), &ctx)?;
            }
            Ok(())
        });
        executor.finish()?;
        result?;
        let outputs = outputs.into_inner();
        if outputs.is_empty() {
            return Err("build did not register any artifacts".into());
        }
        Ok(outputs)
    }
}
