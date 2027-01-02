#![cfg(feature = "lua")]

use getter_operations::lua_ext_host::{
    current_target_triple, install_lua_ext_host, platform_lib_filename, LuaExtHostConfig,
};
use getter_operations::permissions;
use mlua::Lua;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

fn build_sample_ext_cdylib() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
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
    let lib_name = platform_lib_filename("sample_ext");
    let path = workspace_root
        .join("target")
        .join("debug")
        .join("examples")
        .join(lib_name);
    assert!(path.is_file(), "expected sample_ext at {}", path.display());
    path
}

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn external_extension_requires_sha256_grant_handshakes_and_catches_panics() {
    let built_so = build_sample_ext_cdylib();
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    let ext_dir = data_dir
        .join("lib")
        .join("ext")
        .join("sample")
        .join(current_target_triple());
    std::fs::create_dir_all(&ext_dir).unwrap();
    let ext_path = ext_dir.join(platform_lib_filename("sample"));
    std::fs::copy(&built_so, &ext_path).unwrap();
    let digest = sha256_file(&ext_path);
    let perm_id = permissions::ext_permission_id("sample", &digest);

    let lua = Lua::new();
    install_lua_ext_host(
        &lua,
        LuaExtHostConfig::new(Some(data_dir.to_path_buf()), None),
    )
    .unwrap();

    // 1. Denied by default (no permission grant)
    let denied_err: String = lua
        .load(
            r#"
            local ok, err = pcall(function() return getter.ext.import("sample") end)
            assert(not ok)
            return tostring(err)
            "#,
        )
        .eval()
        .unwrap();
    assert!(
        denied_err.contains(&perm_id),
        "expected missing permission '{perm_id}', got: {denied_err}"
    );

    // 2. Wrong sha256 grant is still denied
    permissions::grant(
        data_dir,
        &permissions::ext_permission_id("sample", &"0".repeat(64)),
    )
    .unwrap();
    let wrong_hash_ok: bool = lua
        .load(r#"local ok = pcall(function() return getter.ext.import("sample") end); return ok"#)
        .eval()
        .unwrap();
    assert!(!wrong_hash_ok, "wrong sha256 grant must not authorize load");

    // 3. Exact sha256 grant succeeds; invoke functions, catch panic, check ABI mismatch
    permissions::grant(data_dir, &perm_id).unwrap();
    let outcome: String = lua
        .load(
            r#"
            local m = getter.ext.import("sample", { min_abi = "1.0" })
            assert(m._name == "sample")
            assert(m._version == "0.1.0")
            assert(m._abi == "1.0")

            local e = m.echo({ hello = "world", n = 3 })
            assert(e.echo.hello == "world" and e.echo.n == 3)

            local s = m.add({ a = 20, b = 22 })
            assert(s.sum == 42)

            -- Extension panic is caught cleanly at the FFI boundary
            local ok_panic, err_panic = pcall(function() return m.panic_test({}) end)
            assert(not ok_panic)
            assert(tostring(err_panic):find("intentional test panic"), tostring(err_panic))

            -- Higher min_abi minor/major rejected by handshake
            local ok_minor = pcall(function() return getter.ext.import("sample", { min_abi = "1.9" }) end)
            assert(not ok_minor)
            local ok_major = pcall(function() return getter.ext.import("sample", { min_abi = "2.0" }) end)
            assert(not ok_major)

            return "ok"
            "#,
        )
        .eval()
        .unwrap();
    assert_eq!(outcome, "ok");

    // 4. Replacing the source file with corrupted bytes after load fails on next import (hash mismatch)
    std::fs::write(&ext_path, b"corrupted").unwrap();
    let after_tamper_ok: bool = lua
        .load(r#"local ok = pcall(function() return getter.ext.import("sample") end); return ok"#)
        .eval()
        .unwrap();
    assert!(
        !after_tamper_ok,
        "tampered extension must fail sha256 pin check"
    );
}

#[test]
fn bundled_extension_loads_without_external_permission_grant() {
    let built_so = build_sample_ext_cdylib();
    let temp = tempfile::tempdir().unwrap();
    let bundled_dir = temp.path().join("bundled");
    std::fs::create_dir_all(&bundled_dir).unwrap();
    std::fs::copy(&built_so, bundled_dir.join(platform_lib_filename("sample"))).unwrap();

    let lua = Lua::new();
    install_lua_ext_host(&lua, LuaExtHostConfig::new(None, Some(bundled_dir))).unwrap();

    let sum: i64 = lua
        .load(
            r#"
            local m = getter.ext.import("sample", { min_abi = "1.0" })
            return m.add({ a = 100, b = 23 }).sum
            "#,
        )
        .eval()
        .unwrap();
    assert_eq!(sum, 123);
}
