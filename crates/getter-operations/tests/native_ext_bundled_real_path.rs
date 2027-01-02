//! Bundled extension loading through the real host path (no explicit bundled_dir,
//! no host override). Lives in its own test binary because it writes into the
//! directory of the running test executable.
#![cfg(feature = "lua")]

use getter_operations::lua_ext_host::{
    bundled_extension_dir_candidates, bundled_lib_filename, install_lua_ext_host,
    platform_lib_filename, LuaExtHostConfig,
};
use mlua::Lua;
use std::path::{Path, PathBuf};
use std::process::Command;

fn build_sample_ext_cdylib() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));
    let status = Command::new(env!("CARGO"))
        .current_dir(workspace_root)
        .args([
            "build",
            "--locked",
            "-p",
            "getter-plugin-api",
            "--example",
            "sample_ext",
        ])
        .status()
        .expect("failed to invoke cargo build for sample_ext");
    assert!(status.success(), "building sample_ext cdylib failed");
    let path = target_dir
        .join("debug")
        .join("examples")
        .join(platform_lib_filename("sample_ext"));
    assert!(path.is_file(), "expected sample_ext at {}", path.display());
    path
}

fn try_import(data_dir: &Path) -> (bool, String) {
    let lua = Lua::new();
    install_lua_ext_host(
        &lua,
        LuaExtHostConfig::new(Some(data_dir.to_path_buf()), None),
    )
    .unwrap();
    lua.load(
        r#"
        local ok, res = pcall(function() return getter.ext.import("sample", { min_abi = "1.0" }) end)
        if ok then return true, tostring(res.add({ a = 40, b = 2 }).sum) end
        return false, tostring(res)
        "#,
    )
    .eval::<(bool, String)>()
    .unwrap()
}

#[test]
fn bundled_extension_loads_through_real_path_only_with_getter_ext_prefix() {
    let built = build_sample_ext_cdylib();
    let exe = std::env::current_exe().unwrap();
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let exe_dir = exe.parent().unwrap().to_path_buf();
    let data = tempfile::tempdir().unwrap();

    let candidates = bundled_extension_dir_candidates(None);
    let dedicated = exe_dir.join("getter-ext");
    if cfg!(not(target_os = "android")) {
        assert!(
            candidates.contains(&dedicated),
            "expected {} among {candidates:?}",
            dedicated.display()
        );
        assert!(
            !candidates.contains(&exe_dir),
            "desktop must not trust libraries directly next to the executable"
        );
    }

    // 1. An unprefixed library next to the executable, and an unprefixed library in the
    //    dedicated directory, must not be loaded as a bundled extension.
    let sibling = exe_dir.join(platform_lib_filename("sample"));
    assert!(!sibling.exists());
    std::fs::copy(&built, &sibling).unwrap();
    std::fs::create_dir_all(&dedicated).unwrap();
    let unprefixed = dedicated.join(platform_lib_filename("sample"));
    std::fs::copy(&built, &unprefixed).unwrap();
    let (ok, msg) = try_import(data.path());
    let _ = std::fs::remove_file(&sibling);
    let _ = std::fs::remove_file(&unprefixed);
    // With `--features bundle-extensions` (included in `--all-features`) the
    // compile-time bundled directory legitimately provides the prefixed sample.
    let compiled_bundle_has_sample = getter_operations::ext_registry::COMPILED_BUNDLED_EXT_DIR
        .map(|dir| {
            Path::new(dir)
                .join(bundled_lib_filename("sample"))
                .is_file()
        })
        .unwrap_or(false);
    if !compiled_bundle_has_sample {
        assert!(
            !ok,
            "unprefixed libraries must not be loaded as bundled: {msg}"
        );
    }

    // 2. The prefixed library in the dedicated directory loads without any grant.
    let prefixed = dedicated.join(bundled_lib_filename("sample"));
    std::fs::copy(&built, &prefixed).unwrap();
    let result = try_import(data.path());
    let _ = std::fs::remove_file(&prefixed);
    let _ = std::fs::remove_dir(&dedicated);
    assert_eq!(result, (true, "42".to_owned()));
}
