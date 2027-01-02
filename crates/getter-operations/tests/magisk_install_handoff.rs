#![cfg(feature = "lua")]

use getter_core::repository::RepositoryMetadata;
use getter_core::runtime::GetterRuntime;
use getter_core::{
    Installer, InstallerArtifactReference, InstallerDeclaration, MagiskModuleInstaller,
    RepositoryId, RepositoryPriority,
};
use getter_operations::app::{
    prepare_platform_install_for_task, prepare_platform_install_with_transports,
    PlatformInstallRequest,
};
use getter_operations::config_format::format_lua;
use getter_operations::download::{
    RuntimeDownloadSink, RuntimeDownloadTransport, RuntimeDownloadTransportError,
    RuntimeDownloadTransportRequest,
};
use getter_operations::runtime::{
    issue_action_from_registered_package_json_with_github_transport,
    submit_action_and_download_json_with_transport,
};
use getter_storage::{MainDb, StoredPackageResolution, TrackedPackageUpsert};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;

fn valid_zip_bytes(tag: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let cursor = std::io::Cursor::new(Vec::new());
    let mut zip = zip::ZipWriter::new(cursor);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("module.prop", options).unwrap();
    zip.write_all(tag).unwrap();
    zip.finish().unwrap().into_inner()
}

struct Bytes(Vec<u8>);
impl RuntimeDownloadTransport for Bytes {
    fn fetch(
        &self,
        _: &RuntimeDownloadTransportRequest,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError> {
        sink.write_chunk(&self.0)
            .map_err(RuntimeDownloadTransportError::Sink)
    }
}

fn digest(bytes: &[u8]) -> String {
    getter_core::hex_lower(Sha256::digest(bytes))
}

const MODULE_ID: &str = "zygisk-sui";
const PACKAGE_ID: &str = "android/github/RikkaApps/Sui/magisk/zygisk-sui";

fn magisk_fixture(install: &str, artifact_file: &str, bytes: &[u8]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(temp.path()).unwrap();
    let package = temp.path().join("repo/official").join(PACKAGE_ID);
    fs::create_dir_all(&package).unwrap();
    fs::write(
        package.join("metadata.jsonc"),
        format!(r#"{{"type":"magisk:module","magisk":{{"module_id":"{MODULE_ID}"}}}}"#),
    )
    .unwrap();
    fs::write(
        package.join("Manifest"),
        format!("{} {artifact_file}\n", digest(bytes)),
    )
    .unwrap();
    fs::write(
        package.join("1.lua"),
        format!(
            r#"#!/bin/upa-lua v1
local github_magisk = require("luaclass.github_magisk_module")
return package_version {{
  installed = {{{{ kind = "magisk_module", module_id = "{MODULE_ID}" }}}},
  updates = {{{{ version = "2", artifacts = {{{{ name = "module", file_name = "{artifact_file}", url = "mock://module" }}}}, install = {install} }}}},
}}
"#
        ),
    )
    .unwrap();
    getter_operations::text_state_store::upsert_repository(
        temp.path(),
        &RepositoryId::new("official").unwrap(),
        Some(&temp.path().join("repo/official")),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        temp.path(),
        &TrackedPackageUpsert {
            package_id: PACKAGE_ID.parse().unwrap(),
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
    getter_operations::permissions::grant_all_pending(temp.path()).unwrap();
    temp
}

#[test]
fn parses_magisk_module_installer_declaration() {
    let declaration = InstallerDeclaration::new(serde_json::json!({
        "kind": "magisk_module",
        "artifact": { "artifact": "sui-zygisk.zip" }
    }));
    assert_eq!(
        declaration.parse().unwrap(),
        Installer::MagiskModule(MagiskModuleInstaller {
            artifact: InstallerArtifactReference {
                artifact: "sui-zygisk.zip".into(),
            },
        })
    );
    for value in [
        serde_json::json!({"kind": "magisk_module"}),
        serde_json::json!({"kind": "magisk_module", "artifact": {"artifact": " "}}),
        serde_json::json!({
            "kind": "magisk_module",
            "artifact": {"artifact": "m.zip"},
            "surprise": true
        }),
    ] {
        assert!(InstallerDeclaration::new(value).parse().is_err());
    }
}

#[test]
fn prepares_magisk_module_handoff_from_verified_staging() {
    let bytes = b"PK module zip";
    let temp = magisk_fixture(
        r#"{kind="magisk_module",artifact={artifact="module"}}"#,
        "sui-zygisk.zip",
        bytes,
    );

    let handoff = prepare_platform_install_with_transports(
        temp.path(),
        &PACKAGE_ID.parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
    )
    .unwrap();

    assert_eq!(handoff.package_id.to_string(), PACKAGE_ID);
    let value = serde_json::to_value(&handoff).unwrap();
    assert_eq!(value["request"]["kind"], "magisk_module");
    assert_eq!(value["request"]["target"]["kind"], "magisk_module");
    assert_eq!(value["request"]["target"]["module_id"], MODULE_ID);
    let PlatformInstallRequest::MagiskModule { target, artifact } = handoff.request else {
        panic!("expected magisk_module handoff");
    };
    assert_eq!(target.module_id, MODULE_ID);
    assert_eq!(artifact.name, "module");
    assert_eq!(artifact.sha256, digest(bytes));
    assert!(artifact.path.is_absolute());
}

#[test]
fn magisk_module_handoff_rejects_non_zip_and_android_targets() {
    let bytes = b"not a zip";
    let temp = magisk_fixture(
        r#"{kind="magisk_module",artifact={artifact="module"}}"#,
        "module.apk",
        bytes,
    );
    let error = prepare_platform_install_with_transports(
        temp.path(),
        &PACKAGE_ID.parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.artifact_unsupported");

    let temp = magisk_fixture(
        r#"{kind="android_apk",artifact={artifact="module"}}"#,
        "module.zip",
        bytes,
    );
    let error = prepare_platform_install_with_transports(
        temp.path(),
        &PACKAGE_ID.parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.target_unsupported");
}

#[test]
fn task_scoped_prepare_returns_sealed_magisk_module_handoff() {
    let bytes_owned = valid_zip_bytes(b"PK module zip");
    let bytes = bytes_owned.as_slice();
    let temp = magisk_fixture(
        r#"{kind="magisk_module",artifact={artifact="module"}}"#,
        "sui-zygisk.zip",
        bytes,
    );
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": PACKAGE_ID,
            "installed_version": "1"
        })
        .to_string(),
        None,
    )
    .unwrap();
    let action_id = issued["action"]["action_id"].as_str().unwrap();
    let task = submit_action_and_download_json_with_transport(
        &mut runtime,
        temp.path(),
        &serde_json::json!({"action_id": action_id}).to_string(),
        &Bytes(bytes.to_vec()),
    )
    .unwrap();
    assert_eq!(task["phase"]["reason"], "install_handoff", "{task}");
    let task_id = task["task_id"].as_str().unwrap();
    let task_path = PathBuf::from(task["downloaded_file"]["local_path"].as_str().unwrap());

    let handoff = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap();

    assert_eq!(handoff.task_id.as_deref(), Some(task_id));
    let PlatformInstallRequest::MagiskModule { target, artifact } = handoff.request else {
        panic!("expected magisk_module handoff");
    };
    assert_eq!(target.module_id, MODULE_ID);
    assert_eq!(artifact.path, task_path);
    assert_eq!(artifact.sha256, digest(bytes));
}

#[test]
fn builtin_play_and_magisk_luaclass_files_match_u8_formatting() {
    for (name, source) in [
        (
            "google_play_android_apk",
            include_str!("../../getter-core/src/luaclass/google_play_android_apk.lua"),
        ),
        (
            "github_magisk_module",
            include_str!("../../getter-core/src/luaclass/github_magisk_module.lua"),
        ),
        (
            "installer",
            include_str!("../../getter-core/src/luaclass/installer.lua"),
        ),
    ] {
        let formatted = format_lua(source).unwrap_or_else(|diags| {
            panic!("builtin luaclass/{name}.lua failed U8 parse: {diags:?}")
        });
        assert_eq!(
            source, formatted,
            "builtin luaclass/{name}.lua is not canonical U8 format"
        );
    }
}
