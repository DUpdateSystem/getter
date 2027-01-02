#![cfg(unix)]
use getter_core::{RepositoryId, RepositoryPriority};
use getter_operations::text_state_store;
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn file(root: &Path, path: &str, body: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let repo = root.join("repo/local");
    let package = repo.join("generic/hello");
    file(
        &package,
        "metadata.jsonc",
        r#"{"type":"generic","generic":{"id":"hello"}}"#,
    );
    file(
        &package,
        "1.lua",
        r#"#!/bin/upa-lua v1
return package_version { build = {
    source = { directory = 'src' }, script = 'build.lua',
    environment = { BUILD_EXECUTOR = 'container', CONTAINER_IMAGE = 'not-used' },
} }"#,
    );
    file(
        &package,
        "files/src/hello.c",
        "#include <stdio.h>\nint main(void) { puts(\"World\"); }\n",
    );
    file(
        &package,
        "files/build.lua",
        r#"return {
        src_prepare = function(ctx) ctx.run('test', '-f', 'hello.c') end,
        src_compile = function(ctx) ctx.run('cc', 'hello.c', '-o', ctx.D .. '/hello') end,
        src_install = function(ctx) ctx.artifact { id='hello', path=ctx.D .. '/hello' } end,
    }"#,
    );
    file(root, "etc/portage/package.env", "generic/hello compiler\n");
    file(
        root,
        "etc/portage/env/compiler.lua",
        "BUILD_EXECUTOR = 'native'\n",
    );
    file(root, "etc/portage/patches/generic/hello/source/01.patch", "--- a/hello.c\n+++ b/hello.c\n@@ -2 +2 @@\n-int main(void) { puts(\"World\"); }\n+int main(void) { puts(\"UpgradeAll\"); }\n");
    text_state_store::upsert_repository(
        root,
        &RepositoryId::new("local").unwrap(),
        Some(&repo),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    temp
}

fn build(root: &Path, args: &[&str], success: bool) -> Value {
    let action = if args.contains(&"--source") {
        "install"
    } else {
        "build"
    };
    let out = Command::new(env!("CARGO_BIN_EXE_getter-cli"))
        .arg("--data-dir")
        .arg(root)
        .args(["app", action, "generic/hello"])
        .args(args)
        .output()
        .unwrap();
    let value: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    assert_eq!(
        out.status.success(),
        success,
        "{value} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    value
}

#[test]
fn plan_uses_actual_builder_and_user_override_before_any_command() {
    let temp = fixture();
    let root = temp.path();
    file(
        root,
        "etc/portage/env/compiler.lua",
        &format!(
            r#"
        if ctx.build.os == '{}' and ctx.host.os == 'android' then
            BUILD_EXECUTOR = 'native'
            BUILD_RUNNER = 'scripts/init.sh'
        else
            BUILD_EXECUTOR = 'container'
        end"#,
            std::env::consts::OS
        ),
    );
    file(root, "etc/portage/scripts/init.sh", "exit 53\n");
    let package = root.join("repo/local/generic/hello");
    file(
        &package,
        "1.lua",
        &format!(
            r#"#!/bin/upa-lua v1
assert(ctx.build.os == '{}' and ctx.host.os == 'android')
return package_version {{ build = {{script = 'build.lua',source = {{directory = 'src'}},
    environment = {{ BUILD_EXECUTOR = 'container', CONTAINER_IMAGE = 'author:1' }} }} }}"#,
            std::env::consts::OS
        ),
    );
    let result = build(root, &["--pretend", "--host", "android-arm64"], true);
    let plan = &result["data"];
    assert_eq!(plan["build"]["arch"], std::env::consts::ARCH);
    assert_eq!(plan["host"]["arch"], "arm64");
    assert_eq!(plan["environment"]["BUILD_EXECUTOR"], "native");
    assert_eq!(plan["environment"]["BUILD_RUNNER"], "scripts/init.sh");
    assert!(plan["environment"].get("CONTAINER_IMAGE").is_none());
    assert_eq!(plan["patches"], serde_json::json!(["01.patch"]));
    assert!(!root.join("var/cache/builds").exists());
    file(root, "etc/portage/scripts/init.sh", "exit 54\n");
    let error = getter_operations::build::execute(
        root,
        "generic/hello",
        Some("android-arm64"),
        plan["fingerprint"].as_str().unwrap(),
        false,
    )
    .unwrap_err();
    assert!(error.contains("inputs changed"), "{error}");
}

#[test]
fn resolved_version_controls_patch_mask_and_native_compatibility_runner() {
    use std::os::unix::fs::PermissionsExt;
    let temp = fixture();
    let root = temp.path();
    file(
        root,
        "repo/local/generic/hello/9999.lua",
        r#"#!/bin/upa-lua v1
return package_version { updates={{version='1.2.3'}}, build={source={directory='src'}, script='build.lua'} }"#,
    );
    let mixed = build(root, &["--pretend"], false);
    assert!(mixed["error"]["detail"]
        .as_str()
        .unwrap()
        .contains("exactly one version script"));
    fs::remove_file(root.join("repo/local/generic/hello/1.lua")).unwrap();
    file(
        root,
        "etc/portage/patches/generic/hello-1.2.3/source/01.patch",
        "",
    );
    file(
        root,
        "etc/portage/env/compiler.lua",
        "if ctx.host.os == 'freebsd' then BUILD_RUNNER='scripts/wrap' end",
    );
    file(
        root,
        "etc/portage/scripts/wrap",
        "#!/bin/sh\nexport WRAPPED=yes\nexec \"$@\"\n",
    );
    fs::set_permissions(
        root.join("etc/portage/scripts/wrap"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    file(
        root,
        "etc/portage/bashrc.lua",
        r#"function pre_build_src_compile(ctx)
        assert(ctx.version == '1.2.3' and ctx.host.os == 'freebsd')
        ctx.run('sh','-c','test "$WRAPPED" = yes')
    end"#,
    );
    let result = build(root, &["--confirm", "--host", "freebsd-x86_64"], true);
    assert_eq!(result["data"]["version"], "1.2.3");
    let path = result["data"]["artifacts"][0]["path"].as_str().unwrap();
    assert_eq!(Command::new(path).output().unwrap().stdout, b"World\n");
}

#[test]
fn source_install_requires_install_grant_and_consumes_only_the_built_output() {
    use getter_storage::{StoredPackageResolution, TrackedPackageUpsert};
    let temp = fixture();
    let root = temp.path();
    text_state_store::upsert_tracked_package(
        root,
        &TrackedPackageUpsert {
            package_id: "generic/hello".parse().unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    file(
        root,
        "repo/local/generic/hello/1.lua",
        &format!(
            r#"#!/bin/upa-lua v1
local installer = require('luaclass.installer')
return package_version {{build={{source={{directory='src'}},script='build.lua',install=installer.command {{
    executable='cp',args={{installer.artifact('hello'), '{}'}} }} }} }}"#,
            root.join("installed").display()
        ),
    );
    let denied = build(root, &["--source", "--confirm"], false);
    assert!(
        denied["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("install:generic/hello"),
        "{denied}"
    );
    assert!(!root.join("installed").exists());
    getter_operations::permissions::grant(root, "install:generic/hello").unwrap();
    let result = build(root, &["--source", "--confirm"], true);
    assert_eq!(result["data"]["installed"], "succeeded");
    assert_eq!(
        Command::new(root.join("installed"))
            .output()
            .unwrap()
            .stdout,
        b"UpgradeAll\n"
    );
}

#[test]
fn failed_user_patch_stops_before_compilation() {
    let temp = fixture();
    let root = temp.path();
    file(
        root,
        "etc/portage/patches/generic/hello/source/01.patch",
        "broken",
    );
    let failure = build(root, &["--confirm"], false);
    assert!(
        failure["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("01.patch"),
        "{failure}"
    );
    assert!(!root.join("var/cache/builds").exists());
}

#[test]
fn cli_settings_reach_existing_daemon_and_worker() {
    let temp = fixture();
    let root = temp.path();
    build(root, &["--pretend"], true);
    let output = Command::new(env!("CARGO_BIN_EXE_getter-cli"))
        .env("MAKEOPTS", "-j11")
        .arg("--data-dir")
        .arg(root)
        .args(["app", "build", "generic/hello", "--confirm"])
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["data"]["jobs"], 11, "{result}");
}

#[test]
fn native_build_applies_user_patch_without_mutating_source() {
    let temp = fixture();
    let root = temp.path();
    let result = build(root, &["--confirm"], true);
    let path = result["data"]["artifacts"][0]["path"].as_str().unwrap();
    assert_eq!(Command::new(path).output().unwrap().stdout, b"UpgradeAll\n");
    assert!(
        fs::read_to_string(root.join("repo/local/generic/hello/files/src/hello.c"))
            .unwrap()
            .contains("World")
    );
}
