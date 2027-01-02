use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Official native extensions compiled when `--features bundle-extensions` or
/// `GETTER_BUNDLE_EXTENSIONS=1` is enabled.
/// Tuple: (extension_name, package_name, example_name_or_none)
/// When `example_name` is `Some(ex)`, `cargo build -p <pkg> --example <ex>` is invoked;
/// when `None`, `cargo build -p <pkg> --lib` is invoked.
///
/// The `sample` extension (`getter-plugin-api` example `sample_ext`) is test-only
/// and is deliberately not listed, so production bundles never ship it.
const OFFICIAL_EXTENSIONS: &[(&str, &str, Option<&str>)] = &[];

fn main() {
    println!("cargo:rerun-if-env-changed=GETTER_HOST_APP_VERSION");
    println!("cargo:rerun-if-env-changed=GETTER_EXT_RELEASE_URL_PREFIX");
    println!("cargo:rerun-if-env-changed=CARGO_NET_OFFLINE");
    println!("cargo:rerun-if-env-changed=GETTER_BUNDLED_EXT_DIR");
    println!("cargo:rerun-if-env-changed=GETTER_BUNDLE_EXTENSIONS");

    let env_enabled = match env::var("GETTER_BUNDLE_EXTENSIONS") {
        Ok(v) => match v.as_str() {
            "1" => true,
            "" | "0" => false,
            _ => panic!(
                "GETTER_BUNDLE_EXTENSIONS must be '1' (enabled) or '0'/unset (disabled), got '{v}'"
            ),
        },
        Err(env::VarError::NotPresent) => false,
        Err(err) => panic!("invalid GETTER_BUNDLE_EXTENSIONS: {err}"),
    };
    if env::var_os("CARGO_FEATURE_BUNDLE_EXTENSIONS").is_none() && !env_enabled {
        return;
    }
    // Recorded at build time; the process environment at runtime cannot change it.
    println!("cargo:rustc-env=GETTER_COMPILED_BUNDLE_EXTENSIONS=1");

    if let Ok(prebuilt_dir) = env::var("GETTER_BUNDLED_EXT_DIR") {
        let trimmed = prebuilt_dir.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=GETTER_COMPILED_BUNDLED_EXT_DIR={trimmed}");
            return;
        }
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf();
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target = env::var("TARGET").expect("TARGET");
    let host = env::var("HOST").expect("HOST");
    let profile = env::var("PROFILE").expect("PROFILE");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    let bundled_out_dir = out_dir.join("getter-ext");
    // Start clean so extensions removed from OFFICIAL_EXTENSIONS are not left behind.
    let _ = fs::remove_dir_all(&bundled_out_dir);
    fs::create_dir_all(&bundled_out_dir).expect("create OUT_DIR/getter-ext");
    let ext_target_dir = out_dir.join("ext-target");

    // Also mirror into <cargo-target-dir>/<profile>/getter-ext so desktop packaging
    // and binaries run from target/<profile>/ find bundled extensions beside them.
    let profile_bundled_dir = out_dir
        .ancestors()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("build"))
        .and_then(Path::parent)
        .map(|profile_dir| profile_dir.join("getter-ext"));
    if let Some(dir) = &profile_bundled_dir {
        let _ = fs::remove_dir_all(dir);
        let _ = fs::create_dir_all(dir);
    }

    for &(ext_name, package, example) in OFFICIAL_EXTENSIONS {
        let mut cmd = Command::new(&cargo);
        // Nested cargo must not touch the network in offline builds (F-Droid).
        if env::var("CARGO_NET_OFFLINE")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false)
        {
            cmd.arg("--offline");
        }
        cmd.current_dir(&workspace_root)
            .arg("build")
            .arg("--locked")
            .arg("--package")
            .arg(package)
            .arg("--target-dir")
            .arg(&ext_target_dir);

        if target != host {
            cmd.arg("--target").arg(&target);
        }
        if profile == "release" {
            cmd.arg("--release");
        }
        if let Some(ex) = example {
            cmd.arg("--example").arg(ex);
        } else {
            cmd.arg("--lib");
        }

        let status = cmd.status().unwrap_or_else(|err| {
            panic!("bundle-extensions: failed to invoke cargo for '{ext_name}': {err}")
        });
        assert!(
            status.success(),
            "bundle-extensions: cargo build failed for extension '{ext_name}' (target={target}, profile={profile})"
        );

        let artifact_base = if target != host {
            ext_target_dir.join(&target).join(&profile)
        } else {
            ext_target_dir.join(&profile)
        };
        let built_stem = example.unwrap_or(package).replace('-', "_");
        let built_filename = cdylib_filename(&target_os, &built_stem);
        let built_path = if example.is_some() {
            artifact_base.join("examples").join(&built_filename)
        } else {
            artifact_base.join(&built_filename)
        };

        let bundled_filename = bundled_cdylib_filename(&target_os, ext_name);
        let dest = bundled_out_dir.join(&bundled_filename);
        fs::copy(&built_path, &dest).unwrap_or_else(|err| {
            panic!(
                "bundle-extensions: failed to copy {} to {}: {err}",
                built_path.display(),
                dest.display()
            )
        });
        if let Some(dir) = &profile_bundled_dir {
            let _ = fs::copy(&built_path, dir.join(&bundled_filename));
        }
    }

    println!(
        "cargo:rustc-env=GETTER_COMPILED_BUNDLED_EXT_DIR={}",
        bundled_out_dir.display()
    );
}

fn cdylib_filename(target_os: &str, stem: &str) -> String {
    match target_os {
        "windows" => format!("{stem}.dll"),
        "macos" => format!("lib{stem}.dylib"),
        _ => format!("lib{stem}.so"),
    }
}

fn bundled_cdylib_filename(target_os: &str, ext_name: &str) -> String {
    let prefixed = format!("getter_ext_{ext_name}");
    cdylib_filename(target_os, &prefixed)
}
