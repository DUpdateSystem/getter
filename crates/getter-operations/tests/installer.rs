#![cfg(feature = "lua")]

use getter_core::repository::RepositoryMetadata;
use getter_core::runtime::{DownloadTransportSecurity, GetterRuntime};
use getter_core::{RepositoryId, RepositoryPriority};
use getter_operations::app::{
    download_app_with_transports, install_app_with_dependencies,
    install_app_with_dependencies_and_observer, prepare_platform_install_for_task,
    prepare_platform_install_for_task_with_options, prepare_platform_install_with_transports,
    CommandObserver, CommandResolver, CommandRunner, PlatformInstallRequest,
    ResolvedInstallerCommand, RunnerOutput, TaskInstallPrepareOptions,
};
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
use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

#[cfg(target_os = "linux")]
#[path = "installer/peer_apk.rs"]
mod peer_apk;

fn valid_apk_bytes(tag: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let cursor = std::io::Cursor::new(Vec::new());
    let mut zip = zip::ZipWriter::new(cursor);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("AndroidManifest.xml", options).unwrap();
    zip.write_all(b"<manifest/>").unwrap();
    zip.start_file("classes.dex", options).unwrap();
    zip.write_all(tag).unwrap();
    zip.finish().unwrap().into_inner()
}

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
struct Resolver(PathBuf);
impl CommandResolver for Resolver {
    fn resolve(&self, executable: &str) -> Option<PathBuf> {
        (executable == "fake-installer").then(|| self.0.clone())
    }
}
#[derive(Default)]
struct Runner {
    seen: RefCell<Option<ResolvedInstallerCommand>>,
}
impl CommandRunner for Runner {
    fn run(&self, command: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput> {
        *self.seen.borrow_mut() = Some(command.clone());
        Ok(RunnerOutput {
            status: 0,
            stdout: b"installed".to_vec(),
            stderr: Vec::new(),
        })
    }
}
fn digest(bytes: &[u8]) -> String {
    getter_core::hex_lower(Sha256::digest(bytes))
}

fn native_fixture(temp: &Path, name: &str, source_code: &str) -> PathBuf {
    let source = temp.join(format!("{name}.rs"));
    let executable = temp.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    fs::write(&source, source_code).unwrap();
    let status = Command::new("rustc")
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()
        .expect("rustc must be available while running Rust tests");
    assert!(status.success(), "compile platform-native fixture {name}");
    executable
}

fn fake_installer(temp: &Path) -> PathBuf {
    native_fixture(
        temp,
        "fake-installer",
        r#"fn main() {
    for argument in std::env::args().skip(1) {
        println!("{argument}");
    }
}"#,
    )
}
fn fixture_with_metadata(install: &str, bytes: &[u8], metadata: &str) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(temp.path()).unwrap();
    let package = temp.path().join("repo/official/android/com.example");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("metadata.jsonc"), metadata).unwrap();
    fs::write(
        package.join("Manifest"),
        format!("{} app.apk\n", digest(bytes)),
    )
    .unwrap();
    fs::write(package.join("1.lua"), format!(r#"#!/bin/upa-lua v1
return package_version {{ updates = {{{{ version="2", artifacts={{{{name="app",file_name="app.apk",url="mock://app"}}}}, install={install} }}}} }}"#)).unwrap();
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
            package_id: "android/com.example".parse().unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant_all_pending(temp.path()).unwrap();
    temp
}

fn fixture(install: &str, bytes: &[u8]) -> tempfile::TempDir {
    fixture_with_metadata(
        install,
        bytes,
        r#"{"type":"android:app","android":{"package_name":"com.example"}}"#,
    )
}

#[test]
fn task_scoped_prepare_uses_the_sealed_candidate_and_task_staging() {
    let bytes_owned = valid_apk_bytes(b"sealed");
    let bytes = bytes_owned.as_slice();
    let temp = fixture(r#"{kind="android_apk",artifact={artifact="app"}}"#, bytes);
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/com.example",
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
    assert_eq!(task["status"], "running");
    assert_eq!(task["phase"]["category"], "waiting_user");
    assert_eq!(task["phase"]["reason"], "install_handoff");
    let task_id = task["task_id"].as_str().unwrap();
    let task_path = PathBuf::from(task["downloaded_file"]["local_path"].as_str().unwrap());

    let package = temp.path().join("repo/official/android/com.example");
    fs::write(
        package.join("metadata.jsonc"),
        r#"{"type":"android:app","android":{"package_name":"com.changed"}}"#,
    )
    .unwrap();
    fs::write(
        package.join("Manifest"),
        format!("{} app.apk\n", digest(b"changed")),
    )
    .unwrap();
    fs::write(
        package.join("1.lua"),
        r#"#!/bin/upa-lua v1
return package_version { updates = {{ version="99", artifacts={{name="app",file_name="app.apk",url="mock://changed"}}, install={kind="android_apk",artifact={artifact="app"}} }} }"#,
    )
    .unwrap();

    let handoff = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap();

    assert_eq!(handoff.task_id.as_deref(), Some(task_id));
    assert_eq!(serde_json::to_value(&handoff).unwrap()["task_id"], task_id);
    assert_eq!(handoff.package_id.to_string(), "android/com.example");
    assert_eq!(handoff.repository_id, "official");
    assert_eq!(handoff.package_version, "2");
    let PlatformInstallRequest::AndroidApk { target, artifact } = handoff.request else {
        panic!("expected android_apk handoff");
    };
    assert_eq!(target.package_name, "com.example");
    assert_eq!(artifact.name, "app");
    assert_eq!(artifact.path, task_path);
    assert_eq!(artifact.sha256, digest(bytes));
}

#[test]
fn task_scoped_prepare_rejects_staged_bytes_changed_after_getter_download() {
    let bytes_owned = valid_apk_bytes(b"staged");
    let bytes = bytes_owned.as_slice();
    let temp = fixture(r#"{kind="android_apk",artifact={artifact="app"}}"#, bytes);
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/com.example",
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
    let task_id = task["task_id"].as_str().unwrap();
    let task_path = task["downloaded_file"]["local_path"].as_str().unwrap();
    let mut tampered = bytes.to_vec();
    tampered[0] ^= 0xff;
    fs::write(task_path, &tampered).unwrap();

    let error = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap_err();

    assert_eq!(error.code(), "artifact.sha256_mismatch");
}

#[test]
fn task_scoped_prepare_reports_missing_sealed_android_plan() {
    let bytes_owned = valid_apk_bytes(b"missing-plan");
    let bytes = bytes_owned.as_slice();
    let temp = fixture(r#"{executable="fake-installer",args={}}"#, bytes);
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/com.example",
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
    let task_id = task["task_id"].as_str().unwrap();

    let error = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap_err();

    assert_eq!(error.code(), "installer.task_plan_missing");
}

#[test]
fn prepares_android_apk_handoff_from_verified_staging() {
    let bytes = b"apk";
    let temp = fixture(r#"{kind="android_apk",artifact={artifact="app"}}"#, bytes);

    let handoff = prepare_platform_install_with_transports(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
    )
    .unwrap();

    assert_eq!(handoff.format, "getter-platform-install-handoff");
    assert_eq!(handoff.version, 1);
    assert_eq!(handoff.task_id, None);
    assert_eq!(handoff.package_id.to_string(), "android/com.example");
    assert_eq!(handoff.repository_id.as_str(), "official");
    assert_eq!(handoff.package_version, "2");
    let artifact_path = match &handoff.request {
        PlatformInstallRequest::AndroidApk { artifact, .. }
        | PlatformInstallRequest::MagiskModule { artifact, .. } => artifact.path.clone(),
    };
    assert_eq!(
        serde_json::to_value(&handoff).unwrap(),
        serde_json::json!({
            "format": "getter-platform-install-handoff",
            "version": 1,
            "package_id": "android/com.example",
            "repository_id": "official",
            "package_version": "2",
            "request": {
                "kind": "android_apk",
                "target": {
                    "kind": "android",
                    "package_name": "com.example"
                },
                "artifact": {
                    "name": "app",
                    "path": artifact_path,
                    "sha256": digest(bytes),
                    "status": "downloaded"
                }
            }
        })
    );
    let PlatformInstallRequest::AndroidApk { target, artifact } = handoff.request else {
        panic!("expected android_apk handoff");
    };
    assert_eq!(target.kind, "android");
    assert_eq!(target.package_name, "com.example");
    assert_eq!(artifact.name, "app");
    assert!(artifact.path.is_absolute());
    assert_eq!(artifact.sha256, digest(bytes));
    assert_eq!(artifact.status, "downloaded");
}

#[test]
fn platform_prepare_rejects_command_unknown_non_apk_and_malformed_declarations_stably() {
    let cases = [
        (
            r#"{executable="fake-installer",args={}}"#,
            "installer.target_unsupported",
        ),
        (
            r#"{kind="android_apk",artifact={artifact="missing"}}"#,
            "installer.artifact_unknown",
        ),
        (
            r#"{kind="android_apk",artifact={artifact="app"},surprise=true}"#,
            "installer.schema_invalid",
        ),
    ];
    for (install, expected_code) in cases {
        let bytes = b"apk";
        let temp = fixture(install, bytes);
        let error = prepare_platform_install_with_transports(
            temp.path(),
            &"android/com.example".parse().unwrap(),
            None,
            Rc::new(Bytes(bytes.to_vec())),
        )
        .unwrap_err();
        assert_eq!(error.code(), expected_code);
    }

    let bytes = b"not apk";
    let temp = fixture(r#"{kind="android_apk",artifact={artifact="app"}}"#, bytes);
    let package = temp.path().join("repo/official/android/com.example");
    fs::write(
        package.join("Manifest"),
        format!("{} payload.zip\n", digest(bytes)),
    )
    .unwrap();
    fs::write(package.join("1.lua"), r#"#!/bin/upa-lua v1
return package_version { updates = {{ version="2", artifacts={{name="app",file_name="payload.zip",url="mock://app"}}, install={kind="android_apk",artifact={artifact="app"}} }} }"#).unwrap();
    let error = prepare_platform_install_with_transports(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.artifact_unsupported");
}

#[test]
fn platform_prepare_requires_exactly_one_nonempty_android_package_target() {
    let bytes = b"apk";
    for metadata in [
        r#"{"type":"generic","generic":{"id":"com.example"}}"#,
        r#"{"type":"android:app","android":{"package_name":""}}"#,
    ] {
        let temp = fixture_with_metadata(
            r#"{kind="android_apk",artifact={artifact="app"}}"#,
            bytes,
            metadata,
        );
        let error = prepare_platform_install_with_transports(
            temp.path(),
            &"android/com.example".parse().unwrap(),
            None,
            Rc::new(Bytes(bytes.to_vec())),
        )
        .unwrap_err();
        assert_eq!(error.code(), "installer.target_unsupported");
    }
}

#[test]
fn direct_command_install_rejects_android_apk_without_resolving_or_running() {
    let bytes = b"apk";
    let temp = fixture(r#"{kind="android_apk",artifact={artifact="app"}}"#, bytes);
    let runner = Runner::default();
    let error = install_app_with_dependencies(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &runner,
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.target_unsupported");
    assert!(runner.seen.borrow().is_none());
}

#[test]
fn malformed_installer_does_not_block_download_but_fails_install_after_staging() {
    let bytes = b"apk";
    let temp = fixture(
        r#"{executable="fake-installer", args={}, surprise=true}"#,
        bytes,
    );
    let download = download_app_with_transports(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
    )
    .unwrap();
    assert!(download.artifacts[0].path.exists());

    let error = install_app_with_dependencies(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &Runner::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.schema_invalid");
    assert!(download.artifacts[0].path.exists());
}

#[test]
fn resolves_artifact_to_staged_absolute_path_and_preserves_literal_argv() {
    let bytes = b"apk";
    let temp = fixture(
        r#"{executable="fake-installer",args={"install",{artifact="app"},"$HOME;literal"}}"#,
        bytes,
    );
    let runner = Runner::default();
    let result = install_app_with_dependencies(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &runner,
    )
    .unwrap();
    let command = runner.seen.borrow().clone().unwrap();
    assert_eq!(command.executable, PathBuf::from("/fake/bin/installer"));
    assert_eq!(command.args[0], "install");
    assert!(Path::new(&command.args[1]).is_absolute());
    assert_eq!(command.args[1], result.artifacts[0].path.to_string_lossy());
    assert_eq!(command.args[2], "$HOME;literal");
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, "installed");
}

#[test]
fn observer_runs_immediately_before_runner() {
    struct Ordered {
        events: Rc<RefCell<Vec<&'static str>>>,
    }
    impl CommandObserver for Ordered {
        fn before_execute(&self, _: &ResolvedInstallerCommand) -> std::io::Result<()> {
            self.events.borrow_mut().push("observed");
            Ok(())
        }
    }
    impl CommandRunner for Ordered {
        fn run(&self, _: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput> {
            self.events.borrow_mut().push("ran");
            Ok(RunnerOutput {
                status: 0,
                stdout: vec![],
                stderr: vec![],
            })
        }
    }
    let bytes = b"apk";
    let temp = fixture(r#"{executable="fake-installer",args={}}"#, bytes);
    let events = Rc::new(RefCell::new(Vec::new()));
    let ordered = Ordered {
        events: events.clone(),
    };
    install_app_with_dependencies_and_observer(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &ordered,
        &ordered,
    )
    .unwrap();
    assert_eq!(&*events.borrow(), &["observed", "ran"]);
}

#[test]
fn rejects_unknown_reference_after_preserving_staged_file() {
    let bytes = b"apk";
    let temp = fixture(
        r#"{executable="fake-installer",args={{artifact="missing"}}}"#,
        bytes,
    );
    let error = install_app_with_dependencies(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &Runner::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.artifact_unknown");
    assert!(temp
        .path()
        .join("var/cache/distfiles")
        .read_dir()
        .unwrap()
        .next()
        .is_some());
}

#[test]
fn process_runner_executes_fake_file_with_exact_argv_without_shell_expansion() {
    let bytes = b"apk";
    let temp = fixture(
        r#"{executable="fake-installer",args={"install",{artifact="app"},"$HOME;literal"}}"#,
        bytes,
    );
    let executable = fake_installer(temp.path());
    let result = install_app_with_dependencies(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(executable),
        &getter_operations::app::ProcessCommandRunner,
    )
    .unwrap();
    let lines: Vec<_> = result.stdout.lines().collect();
    assert_eq!(lines[0], "install");
    assert_eq!(lines[1], result.artifacts[0].path.to_string_lossy());
    assert_eq!(lines[2], "$HOME;literal");
}

#[test]
fn process_runner_bounds_and_concurrently_drains_both_output_streams() {
    const CAPTURE_LIMIT: usize = 64 * 1024;

    let temp = tempfile::tempdir().unwrap();
    let executable = native_fixture(
        temp.path(),
        "large-output",
        r#"use std::io::{self, Write};
fn main() {
    let stdout = vec![b'o'; 2 * 1024 * 1024];
    let stderr = vec![b'e'; 2 * 1024 * 1024];
    let stdout_thread = std::thread::spawn(move || io::stdout().write_all(&stdout).unwrap());
    io::stderr().write_all(&stderr).unwrap();
    stdout_thread.join().unwrap();
}"#,
    );
    let output = getter_operations::app::ProcessCommandRunner
        .run(&ResolvedInstallerCommand {
            executable,
            args: Vec::new(),
        })
        .unwrap();

    assert_eq!(output.status, 0);
    assert_eq!(output.stdout.len(), CAPTURE_LIMIT);
    assert_eq!(output.stderr.len(), CAPTURE_LIMIT);
    assert!(output.stdout.iter().all(|byte| *byte == b'o'));
    assert!(output.stderr.iter().all(|byte| *byte == b'e'));
}

#[test]
fn command_not_found_is_stable_and_preserves_staged_file() {
    let bytes = b"apk";
    let temp = fixture(r#"{executable="absent",args={}}"#, bytes);
    let error = install_app_with_dependencies(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/unused")),
        &Runner::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.command_not_found", "{error:?}");
    assert!(temp
        .path()
        .join("var/cache/distfiles")
        .read_dir()
        .unwrap()
        .next()
        .is_some());
}

#[test]
fn runner_io_error_is_stable_and_observer_precedes_attempt() {
    struct Ordered {
        events: Rc<RefCell<Vec<&'static str>>>,
    }
    impl CommandObserver for Ordered {
        fn before_execute(&self, _: &ResolvedInstallerCommand) -> std::io::Result<()> {
            self.events.borrow_mut().push("observed");
            Ok(())
        }
    }
    impl CommandRunner for Ordered {
        fn run(&self, _: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput> {
            self.events.borrow_mut().push("ran");
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "fixture spawn failed",
            ))
        }
    }
    let bytes = b"apk";
    let temp = fixture(r#"{executable="fake-installer",args={}}"#, bytes);
    let events = Rc::new(RefCell::new(Vec::new()));
    let ordered = Ordered {
        events: events.clone(),
    };
    let error = install_app_with_dependencies_and_observer(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &ordered,
        &ordered,
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.command_spawn_failed");
    assert_eq!(&*events.borrow(), &["observed", "ran"]);
}

#[test]
fn nonzero_child_is_stable_and_observer_precedes_failure() {
    struct Failed {
        events: Rc<RefCell<Vec<&'static str>>>,
    }
    impl CommandObserver for Failed {
        fn before_execute(&self, _: &ResolvedInstallerCommand) -> std::io::Result<()> {
            self.events.borrow_mut().push("observed");
            Ok(())
        }
    }
    impl CommandRunner for Failed {
        fn run(&self, _: &ResolvedInstallerCommand) -> std::io::Result<RunnerOutput> {
            self.events.borrow_mut().push("ran");
            Ok(RunnerOutput {
                status: 23,
                stdout: Vec::new(),
                stderr: b"failed".to_vec(),
            })
        }
    }
    let bytes = b"apk";
    let temp = fixture(r#"{executable="fake-installer",args={}}"#, bytes);
    let events = Rc::new(RefCell::new(Vec::new()));
    let failed = Failed {
        events: events.clone(),
    };
    let error = install_app_with_dependencies_and_observer(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &failed,
        &failed,
    )
    .unwrap_err();
    assert_eq!(error.code(), "installer.command_failed");
    assert_eq!(&*events.borrow(), &["observed", "ran"]);
    assert!(temp
        .path()
        .join("var/cache/distfiles")
        .read_dir()
        .unwrap()
        .next()
        .is_some());
}

#[test]
fn command_install_does_not_run_without_the_install_grant() {
    let bytes = b"apk";
    let temp = fixture(r#"{executable="fake-installer",args={}}"#, bytes);
    getter_operations::permissions::revoke(temp.path(), "install:android/com.example").unwrap();
    let runner = Runner::default();
    let error = install_app_with_dependencies(
        temp.path(),
        &"android/com.example".parse().unwrap(),
        None,
        Rc::new(Bytes(bytes.to_vec())),
        &Resolver(PathBuf::from("/fake/bin/installer")),
        &runner,
    )
    .unwrap_err();
    assert_eq!(error.code(), "permission_required");
    assert!(error.to_string().contains("install:android/com.example"));
    assert!(runner.seen.borrow().is_none());
}

struct StaticGithubTransport {
    body: String,
}

impl getter_operations::github_releases::GithubReleaseTransport for StaticGithubTransport {
    fn fetch_releases(
        &self,
        _request: &getter_operations::github_releases::GithubReleaseTransportRequest<'_>,
    ) -> Result<
        getter_operations::github_releases::GithubReleaseTransportResponse,
        getter_operations::github_releases::GithubReleaseTransportError,
    > {
        Ok(
            getter_operations::github_releases::GithubReleaseTransportResponse {
                body: self.body.clone(),
                etag: None,
                last_modified: None,
            },
        )
    }
}

struct SecurityBytes {
    bytes: Vec<u8>,
    security: DownloadTransportSecurity,
}

impl RuntimeDownloadTransport for SecurityBytes {
    fn fetch(
        &self,
        _: &RuntimeDownloadTransportRequest,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError> {
        sink.write_chunk(&self.bytes)
            .map_err(RuntimeDownloadTransportError::Sink)
    }

    fn fetch_resumable(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        _resume: Option<&getter_operations::download::RuntimeDownloadResumeRequest<'_>>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<
        getter_operations::download::RuntimeDownloadResponseInfo,
        RuntimeDownloadTransportError,
    > {
        let info = getter_operations::download::RuntimeDownloadResponseInfo {
            status: 200,
            content_length: Some(self.bytes.len() as u64),
            transport_security: self.security,
            ..getter_operations::download::RuntimeDownloadResponseInfo::default()
        };
        sink.begin_response(&info)
            .map_err(RuntimeDownloadTransportError::Sink)?;
        self.fetch(request, sink)?;
        Ok(info)
    }
}

fn official_github_apk_fixture(
    manifest_content: Option<&str>,
    is_autogen: bool,
) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(temp.path()).unwrap();
    let package = temp
        .path()
        .join("repo/official/android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner");
    fs::create_dir_all(&package).unwrap();
    fs::write(
        package.join("metadata.jsonc"),
        r#"{
  "type": "android:app",
  "display_name": "扫一扫",
  "android": { "package_name": "com.inklin.qrcodescanner" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#,
    )
    .unwrap();
    if let Some(manifest) = manifest_content {
        fs::write(package.join("Manifest"), manifest).unwrap();
    }
    if is_autogen {
        fs::write(
            package.join(getter_core::autogen::AUTOGEN_RECORD_FILE),
            r#"{"version":1,"generator":"test","files":{}}"#,
        )
        .unwrap();
    }
    fs::write(
        package.join("9999.lua"),
        r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")

return github_android.package {
  name = "扫一扫",
  android_package = "com.inklin.qrcodescanner",
  owner = "ekibun",
  repo = "QrCodeScanner",
}
"#,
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
            package_id: "android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner"
                .parse()
                .unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant_all_pending(temp.path()).unwrap();
    getter_operations::permissions::grant(temp.path(), "allow_free_network").unwrap();
    temp
}

#[test]
fn task_scoped_prepare_allows_no_checksum_https_by_default_and_detects_tampering() {
    let apk_bytes_owned = valid_apk_bytes(b"qrcode-scanner-apk");
    let apk_bytes = apk_bytes_owned.as_slice();
    let temp = official_github_apk_fixture(None, false);
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let transport = Rc::new(StaticGithubTransport {
        body: r#"[{"tag_name":"0.2.-1","draft":false,"prerelease":false,"assets":[{"name":"app-release.apk","digest":null,"browser_download_url":"https://example.invalid/app-release.apk"}]}]"#.to_owned(),
    });
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner",
            "installed_version": null
        })
        .to_string(),
        Some(transport),
    )
    .unwrap();
    let action_id = issued["action"]["action_id"].as_str().unwrap();
    let task = submit_action_and_download_json_with_transport(
        &mut runtime,
        temp.path(),
        &serde_json::json!({"action_id": action_id}).to_string(),
        &SecurityBytes {
            bytes: apk_bytes.to_vec(),
            security: DownloadTransportSecurity::Https,
        },
    )
    .unwrap();
    let task_id = task["task_id"].as_str().unwrap();
    assert_eq!(task["downloaded_file"]["transport_security"], "https");

    let handoff = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap();
    assert_eq!(handoff.package_version, "0.2.-1");
    let artifact_path = match &handoff.request {
        PlatformInstallRequest::AndroidApk { target, artifact } => {
            assert_eq!(target.package_name, "com.inklin.qrcodescanner");
            assert_eq!(artifact.sha256, digest(apk_bytes));
            assert_eq!(artifact.integrity_source.as_deref(), Some("download_bound"));
            assert_eq!(
                artifact.transport_security,
                Some(DownloadTransportSecurity::Https)
            );
            artifact.path.clone()
        }
        other => panic!("expected AndroidApk handoff, got {other:?}"),
    };

    // Same-length post-download tampering on disk must still fail SHA-256 verification.
    let mut tampered = apk_bytes.to_vec();
    tampered[0] ^= 0xff;
    fs::write(&artifact_path, &tampered).unwrap();
    let error = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap_err();
    assert_eq!(error.code(), "artifact.sha256_mismatch");
}

#[test]
fn task_scoped_prepare_requires_explicit_confirmation_for_no_checksum_non_https_or_unknown() {
    let apk_bytes_owned = valid_apk_bytes(b"http-apk");
    let apk_bytes = apk_bytes_owned.as_slice();
    for security in [
        DownloadTransportSecurity::NonHttps,
        DownloadTransportSecurity::Unknown,
    ] {
        let temp = official_github_apk_fixture(None, false);
        let db = MainDb::open(temp.path().join("main.db")).unwrap();
        let mut runtime = GetterRuntime::new();
        let transport = Rc::new(StaticGithubTransport {
            body: r#"[{"tag_name":"0.2.-1","draft":false,"prerelease":false,"assets":[{"name":"app-release.apk","digest":null,"browser_download_url":"http://example.invalid/app-release.apk"}]}]"#.to_owned(),
        });
        let issued = issue_action_from_registered_package_json_with_github_transport(
            &mut runtime,
            temp.path(),
            &db,
            &serde_json::json!({
                "package_id": "android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner",
                "installed_version": null
            })
            .to_string(),
            Some(transport),
        )
        .unwrap();
        let action_id = issued["action"]["action_id"].as_str().unwrap();
        let task = submit_action_and_download_json_with_transport(
            &mut runtime,
            temp.path(),
            &serde_json::json!({"action_id": action_id}).to_string(),
            &SecurityBytes {
                bytes: apk_bytes.to_vec(),
                security,
            },
        )
        .unwrap();
        let task_id = task["task_id"].as_str().unwrap();

        // Without confirmation, getter blocks handoff preparation.
        let error = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap_err();
        assert_eq!(
            error.code(),
            "installer.unverified_non_https_confirmation_required"
        );

        // With explicit per-task confirmation, handoff succeeds and exposes facts.
        let handoff = prepare_platform_install_for_task_with_options(
            &runtime,
            temp.path(),
            task_id,
            TaskInstallPrepareOptions {
                confirm_unverified_non_https: true,
            },
        )
        .unwrap();
        match &handoff.request {
            PlatformInstallRequest::AndroidApk { target, artifact } => {
                assert_eq!(target.package_name, "com.inklin.qrcodescanner");
                assert_eq!(artifact.integrity_source.as_deref(), Some("download_bound"));
                assert_eq!(artifact.transport_security, Some(security));
            }
            other => panic!("expected AndroidApk handoff, got {other:?}"),
        }
    }
}

#[test]
fn task_scoped_prepare_enforces_provider_published_sha256_even_over_non_https() {
    let expected_bytes_owned = valid_apk_bytes(b"verified-github-apk");
    let expected_bytes = expected_bytes_owned.as_slice();
    let expected_sha = digest(expected_bytes);
    let release_json = format!(
        r#"[{{"tag_name":"1.0.0","draft":false,"prerelease":false,"assets":[{{"name":"app-release.apk","digest":"sha256:{expected_sha}","browser_download_url":"http://example.invalid/app-release.apk"}}]}}]"#
    );

    // Provider-verified SHA-256 succeeds without confirmation even over NonHttps.
    let temp = official_github_apk_fixture(None, false);
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner",
            "installed_version": null
        })
        .to_string(),
        Some(Rc::new(StaticGithubTransport {
            body: release_json.clone(),
        })),
    )
    .unwrap();
    let action_id = issued["action"]["action_id"].as_str().unwrap();
    let task = submit_action_and_download_json_with_transport(
        &mut runtime,
        temp.path(),
        &serde_json::json!({"action_id": action_id}).to_string(),
        &SecurityBytes {
            bytes: expected_bytes.to_vec(),
            security: DownloadTransportSecurity::NonHttps,
        },
    )
    .unwrap();
    let task_id = task["task_id"].as_str().unwrap();
    let handoff = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap();
    match &handoff.request {
        PlatformInstallRequest::AndroidApk { artifact, .. } => {
            assert_eq!(artifact.sha256, expected_sha);
            assert_eq!(
                artifact.integrity_source.as_deref(),
                Some("provider_digest")
            );
        }
        other => panic!("expected AndroidApk handoff, got {other:?}"),
    }

    // Mismatched download is rejected before install handoff.
    let bad_temp = official_github_apk_fixture(None, false);
    let bad_db = MainDb::open(bad_temp.path().join("main.db")).unwrap();
    let mut bad_runtime = GetterRuntime::new();
    let bad_issued = issue_action_from_registered_package_json_with_github_transport(
        &mut bad_runtime,
        bad_temp.path(),
        &bad_db,
        &serde_json::json!({
            "package_id": "android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner",
            "installed_version": null
        })
        .to_string(),
        Some(Rc::new(StaticGithubTransport { body: release_json })),
    )
    .unwrap();
    let bad_action_id = bad_issued["action"]["action_id"].as_str().unwrap();
    let bad_task = submit_action_and_download_json_with_transport(
        &mut bad_runtime,
        bad_temp.path(),
        &serde_json::json!({"action_id": bad_action_id}).to_string(),
        &Bytes(valid_apk_bytes(b"tampered-apk-bytes")),
    )
    .unwrap();
    // Mismatched SHA-256 is now rejected immediately during download before rename/handoff!
    assert_eq!(bad_task["status"], "failed", "{bad_task}");
    assert_eq!(
        bad_task["current_diagnostic"]["code"], "download.integrity_failed",
        "{bad_task}"
    );
}

#[test]
fn task_scoped_prepare_handles_autogen_stale_manifest_with_provider_digest() {
    let old_sha = digest(b"old-release-apk");
    let new_bytes_owned = valid_apk_bytes(b"new-release-apk");
    let new_bytes = new_bytes_owned.as_slice();
    let new_sha = digest(new_bytes);
    let stale_manifest = format!("{old_sha} app-release.apk\n");
    let temp = official_github_apk_fixture(Some(&stale_manifest), true);
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let release_json = format!(
        r#"[{{"tag_name":"2.0.0","draft":false,"prerelease":false,"assets":[{{"name":"app-release.apk","digest":"sha256:{new_sha}","browser_download_url":"https://example.invalid/app-release.apk"}}]}}]"#
    );
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner",
            "installed_version": "1.0.0"
        })
        .to_string(),
        Some(Rc::new(StaticGithubTransport { body: release_json })),
    )
    .unwrap();
    let action_id = issued["action"]["action_id"].as_str().unwrap();
    let task = submit_action_and_download_json_with_transport(
        &mut runtime,
        temp.path(),
        &serde_json::json!({"action_id": action_id}).to_string(),
        &Bytes(new_bytes.to_vec()),
    )
    .unwrap();
    let task_id = task["task_id"].as_str().unwrap();
    let handoff = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap();
    match &handoff.request {
        PlatformInstallRequest::AndroidApk { target, artifact } => {
            assert_eq!(target.package_name, "com.inklin.qrcodescanner");
            assert_eq!(artifact.sha256, new_sha);
            assert_eq!(
                artifact.integrity_source.as_deref(),
                Some("provider_digest")
            );
        }
        other => panic!("expected AndroidApk handoff, got {other:?}"),
    }
}

#[test]
fn task_scoped_prepare_keeps_failing_for_author_written_manifest_missing_artifact() {
    let bytes = b"apk";
    let other_sha = digest(b"some-other-apk");
    let temp = fixture(r#"{kind="android_apk",artifact={artifact="app"}}"#, bytes);
    let package = temp.path().join("repo/official/android/com.example");
    // Author-written Manifest with a SHA-256 entry for a different file (no .autogen.jsonc).
    fs::write(package.join("Manifest"), format!("{other_sha} other.apk\n")).unwrap();

    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let error = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/com.example",
            "installed_version": "1"
        })
        .to_string(),
        None,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("has no matching SHA-256 Manifest entry"),
        "expected missing Manifest artifact error, got: {error}"
    );
}

#[test]
fn task_scoped_prepare_falls_through_provenance_only_manifest() {
    let apk_bytes_owned = valid_apk_bytes(b"provenance-only-apk");
    let apk_bytes = apk_bytes_owned.as_slice();
    // 128-hex SHA-512 provenance line only (zero SHA-256 artifact lines).
    let provenance_manifest = format!("{} github\n", "a".repeat(128));
    let temp = official_github_apk_fixture(Some(&provenance_manifest), false);
    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let transport = Rc::new(StaticGithubTransport {
        body: r#"[{"tag_name":"0.2.-1","draft":false,"prerelease":false,"assets":[{"name":"app-release.apk","digest":null,"browser_download_url":"https://example.invalid/app-release.apk"}]}]"#.to_owned(),
    });
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/github/ekibun/QrCodeScanner/com.inklin.qrcodescanner",
            "installed_version": null
        })
        .to_string(),
        Some(transport),
    )
    .unwrap();
    let action_id = issued["action"]["action_id"].as_str().unwrap();
    let task = submit_action_and_download_json_with_transport(
        &mut runtime,
        temp.path(),
        &serde_json::json!({"action_id": action_id}).to_string(),
        &SecurityBytes {
            bytes: apk_bytes.to_vec(),
            security: DownloadTransportSecurity::Https,
        },
    )
    .unwrap();
    let task_id = task["task_id"].as_str().unwrap();
    let handoff = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap();
    match &handoff.request {
        PlatformInstallRequest::AndroidApk { target, artifact } => {
            assert_eq!(target.package_name, "com.inklin.qrcodescanner");
            assert_eq!(artifact.sha256, digest(apk_bytes));
        }
        other => panic!("expected AndroidApk handoff, got {other:?}"),
    }
}

#[test]
fn task_scoped_prepare_does_not_implicitly_seal_non_apk_artifact() {
    let bytes_owned = valid_zip_bytes(b"zip-payload");
    let bytes = bytes_owned.as_slice();
    let temp = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(temp.path()).unwrap();
    let package = temp
        .path()
        .join("repo/official/android/com.example.archive");
    fs::create_dir_all(&package).unwrap();
    fs::write(
        package.join("metadata.jsonc"),
        r#"{"type":"android:app","android":{"package_name":"com.example.archive"}}"#,
    )
    .unwrap();
    fs::write(
        package.join("1.lua"),
        r#"#!/bin/upa-lua v1
return package_version { updates = {{ version="2", artifacts={{name="bundle",file_name="payload.zip",url="mock://bundle"}} }} }"#,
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
            package_id: "android/com.example.archive".parse().unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant_all_pending(temp.path()).unwrap();

    let db = MainDb::open(temp.path().join("main.db")).unwrap();
    let mut runtime = GetterRuntime::new();
    let issued = issue_action_from_registered_package_json_with_github_transport(
        &mut runtime,
        temp.path(),
        &db,
        &serde_json::json!({
            "package_id": "android/com.example.archive",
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
    let task_id = task["task_id"].as_str().unwrap();
    let error = prepare_platform_install_for_task(&runtime, temp.path(), task_id).unwrap_err();
    assert_eq!(error.code(), "installer.task_plan_missing");
}

#[test]
fn portable_archive_install_requires_permission_extracts_and_refuses_managed_installs() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    getter_operations::startup::bootstrap_data_dir(data_dir).unwrap();

    let pkg_id: getter_core::PackageId = "generic/github/xz-dev/pi".parse().unwrap();
    let pkg_dir = data_dir.join("repo/official/generic/github/xz-dev/pi");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{ "type": "generic", "generic": { "id": "xz-pi" }, "platforms": ["linux", "macos", "windows"] }"#,
    )
    .unwrap();

    let zip_bytes = valid_zip_bytes(b"pi-binary-v1");
    let digest: String = Sha256::digest(&zip_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(
        pkg_dir.join("Manifest"),
        format!("{digest} pi-linux-x64.zip\n"),
    )
    .unwrap();
    let custom_dest = data_dir.join("custom-pi-dir");
    fs::write(
        pkg_dir.join("9999.lua"),
        format!(
            r#"#!/bin/upa-lua v1
local installer = require("luaclass.installer")
return package_version {{
  name = "xz-dev Pi",
  updates = {{{{
    version = "1.12.0-xz.1",
    artifacts = {{{{ name = "pi-linux-x64.zip", url = "https://example.invalid/pi-linux-x64.zip" }}}},
    install = installer.portable_archive {{
      binaries = {{ "module.prop" }},
      install_dir = {:?},
      recommended_managers = {{ "scoop", "nix" }},
    }},
  }}}},
}}"#,
            custom_dest.display().to_string()
        ),
    )
    .unwrap();

    getter_operations::text_state_store::upsert_repository(
        data_dir,
        &RepositoryId::new("official").unwrap(),
        Some(&data_dir.join("repo/official")),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: pkg_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: Some(RepositoryId::new("official").unwrap()),
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();

    let resolver = Resolver(PathBuf::from("/unused"));
    let runner = Runner::default();

    // 1. Without install permission, install_app_with_dependencies must fail with permission_required.
    let err = install_app_with_dependencies(
        data_dir,
        &pkg_id,
        None,
        Rc::new(Bytes(zip_bytes.clone())),
        &resolver,
        &runner,
    )
    .unwrap_err();
    assert_eq!(
        err.code(),
        getter_operations::permissions::PERMISSION_REQUIRED_CODE,
        "unexpected error: {err}"
    );
    assert!(!custom_dest.exists());

    // 2. Grant install permission -> extracts archive, writes receipt, updates VDB.
    getter_operations::permissions::grant(
        data_dir,
        &getter_operations::permissions::install_permission_id(&pkg_id),
    )
    .unwrap();
    let result = install_app_with_dependencies(
        data_dir,
        &pkg_id,
        None,
        Rc::new(Bytes(zip_bytes.clone())),
        &resolver,
        &runner,
    )
    .unwrap();
    assert_eq!(result.status, "succeeded");
    assert_eq!(result.exit_code, 0);
    assert!(result.installed_manifest_refreshed);
    assert_eq!(
        fs::read(custom_dest.join("module.prop")).unwrap(),
        b"pi-binary-v1"
    );
    let receipt =
        getter_operations::desktop_install::read_portable_install_receipt(&custom_dest).unwrap();
    assert_eq!(receipt.version, "1.12.0-xz.1");

    // 3. If a managed-install lock marker appears, subsequent install refuses to overwrite.
    fs::write(custom_dest.join(".scoop.managed.lock"), b"").unwrap();
    let managed_err = install_app_with_dependencies(
        data_dir,
        &pkg_id,
        None,
        Rc::new(Bytes(zip_bytes)),
        &resolver,
        &runner,
    )
    .unwrap_err();
    assert_eq!(managed_err.code(), "installer.managed_by_package_manager");
}

struct PanicOnDownloadTransport;
impl RuntimeDownloadTransport for PanicOnDownloadTransport {
    fn fetch(
        &self,
        req: &RuntimeDownloadTransportRequest,
        _sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError> {
        panic!(
            "download transport must not be called when upgrade route skips archive download (url={})",
            req.url
        );
    }
}

#[test]
fn managed_upgrade_route_skips_archive_download() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    getter_operations::startup::bootstrap_data_dir(data_dir).unwrap();

    let pkg_id: getter_core::PackageId = "generic/github/xz-dev/pi-managed".parse().unwrap();
    let pkg_dir = data_dir.join("repo/official/generic/github/xz-dev/pi-managed");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{ "type": "generic", "generic": { "id": "xz-pi-managed" }, "platforms": ["linux", "macos", "windows"] }"#,
    )
    .unwrap();

    let custom_dest = data_dir.join("managed-pi-dir");
    fs::create_dir_all(&custom_dest).unwrap();
    fs::write(custom_dest.join(".scoop.managed.lock"), b"").unwrap();

    // Intentionally omit Manifest and use PanicOnDownloadTransport:
    // because the managed route is detected before download, neither Manifest nor transport is touched.
    fs::write(
        pkg_dir.join("9999.lua"),
        format!(
            r#"#!/bin/upa-lua v1
local installer = require("luaclass.installer")
return package_version {{
  name = "xz-dev Pi Managed",
  updates = {{{{
    version = "1.12.0-xz.2",
    artifacts = {{{{ name = "pi-linux-x64.zip", url = "https://example.invalid/pi-linux-x64.zip" }}}},
    install = installer.portable_archive {{
      binaries = {{ "pi" }},
      install_dir = {:?},
    }},
  }}}},
}}"#,
            custom_dest.display().to_string()
        ),
    )
    .unwrap();

    getter_operations::text_state_store::upsert_repository(
        data_dir,
        &RepositoryId::new("official").unwrap(),
        Some(&data_dir.join("repo/official")),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: pkg_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: Some(RepositoryId::new("official").unwrap()),
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant(
        data_dir,
        &getter_operations::permissions::install_permission_id(&pkg_id),
    )
    .unwrap();

    let resolver = Resolver(PathBuf::from("/unused"));
    let runner = Runner::default();
    let err = install_app_with_dependencies(
        data_dir,
        &pkg_id,
        None,
        Rc::new(PanicOnDownloadTransport),
        &resolver,
        &runner,
    )
    .unwrap_err();
    assert_eq!(err.code(), "installer.managed_by_package_manager");
}

#[test]
fn pure_node_and_python_package_installers_skip_download_and_route_directly() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path();
    getter_operations::startup::bootstrap_data_dir(data_dir).unwrap();
    getter_operations::text_state_store::upsert_repository(
        data_dir,
        &RepositoryId::new("official").unwrap(),
        Some(&data_dir.join("repo/official")),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();

    let resolver = Resolver(PathBuf::from("/unused"));
    let runner = Runner::default();

    // 1. Pure kind = "node_package" (no artifacts, no Manifest)
    let node_pkg_id: getter_core::PackageId = "generic/npm/deepseek-ai/dsh".parse().unwrap();
    let node_pkg_dir = data_dir.join("repo/official/generic/npm/deepseek-ai/dsh");
    fs::create_dir_all(&node_pkg_dir).unwrap();
    fs::write(
        node_pkg_dir.join("metadata.jsonc"),
        r#"{ "type": "generic", "generic": { "id": "dsh-npm" }, "platforms": ["linux", "macos", "windows"] }"#,
    )
    .unwrap();
    fs::write(
        node_pkg_dir.join("9999.lua"),
        r#"#!/bin/upa-lua v1
local installer = require("luaclass.installer")
return package_version {
  name = "DeepSeek Harness",
  updates = {{
    version = "0.4.0-rc.2",
    artifacts = {},
    install = installer.node_package {
      package = "@deepseek-ai/dsh",
      manager = "npm",
    },
  }},
}"#,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: node_pkg_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: Some(RepositoryId::new("official").unwrap()),
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();

    // Without install permission -> permission_required (and never touches download or Manifest)
    let err = install_app_with_dependencies(
        data_dir,
        &node_pkg_id,
        None,
        Rc::new(PanicOnDownloadTransport),
        &resolver,
        &runner,
    )
    .unwrap_err();
    assert_eq!(
        err.code(),
        getter_operations::permissions::PERMISSION_REQUIRED_CODE,
        "unexpected error: {err}"
    );

    // With install permission -> reaches node_env execution (requires exec:node-package-manager or no-env)
    getter_operations::permissions::grant(
        data_dir,
        &getter_operations::permissions::install_permission_id(&node_pkg_id),
    )
    .unwrap();
    let err = install_app_with_dependencies(
        data_dir,
        &node_pkg_id,
        None,
        Rc::new(PanicOnDownloadTransport),
        &resolver,
        &runner,
    )
    .unwrap_err();
    assert!(
        err.code() == getter_operations::permissions::PERMISSION_REQUIRED_CODE
            || err.to_string().contains("no Node.js environment"),
        "expected node exec permission or no-env error, got: {err} (code={})",
        err.code()
    );

    // 2. Pure kind = "python_package" (no artifacts, no Manifest)
    let py_pkg_id: getter_core::PackageId = "generic/pypi/astral/ruff".parse().unwrap();
    let py_pkg_dir = data_dir.join("repo/official/generic/pypi/astral/ruff");
    fs::create_dir_all(&py_pkg_dir).unwrap();
    fs::write(
        py_pkg_dir.join("metadata.jsonc"),
        r#"{ "type": "generic", "generic": { "id": "ruff-pypi" }, "platforms": ["linux", "macos", "windows"] }"#,
    )
    .unwrap();
    fs::write(
        py_pkg_dir.join("9999.lua"),
        r#"#!/bin/upa-lua v1
local installer = require("luaclass.installer")
return package_version {
  name = "Ruff",
  updates = {{
    version = "0.9.0",
    artifacts = {},
    install = installer.python_package {
      package = "ruff",
      manager = "uv_tool",
    },
  }},
}"#,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: py_pkg_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: Some(RepositoryId::new("official").unwrap()),
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant(
        data_dir,
        &getter_operations::permissions::install_permission_id(&py_pkg_id),
    )
    .unwrap();
    let err = install_app_with_dependencies(
        data_dir,
        &py_pkg_id,
        None,
        Rc::new(PanicOnDownloadTransport),
        &resolver,
        &runner,
    )
    .unwrap_err();
    assert!(
        err.code() == getter_operations::permissions::PERMISSION_REQUIRED_CODE
            || err.to_string().contains("no Python environment")
            || err.to_string().contains("PEP 668")
            || err.to_string().contains("EXTERNALLY-MANAGED"),
        "expected python exec permission / PEP 668 / no-env error, got: {err} (code={})",
        err.code()
    );

    // 3. PortableArchive with empty artifacts + manager_packages.npm -> routes to Node fresh install
    let fallback_pkg_id: getter_core::PackageId =
        "generic/npm/deepseek-ai/dsh-portable".parse().unwrap();
    let fallback_pkg_dir = data_dir.join("repo/official/generic/npm/deepseek-ai/dsh-portable");
    fs::create_dir_all(&fallback_pkg_dir).unwrap();
    fs::write(
        fallback_pkg_dir.join("metadata.jsonc"),
        r#"{ "type": "generic", "generic": { "id": "dsh-portable" }, "platforms": ["linux", "macos", "windows"] }"#,
    )
    .unwrap();
    fs::write(
        fallback_pkg_dir.join("9999.lua"),
        r#"#!/bin/upa-lua v1
local installer = require("luaclass.installer")
return package_version {
  name = "DeepSeek Harness Portable Fallback",
  updates = {{
    version = "0.4.0-rc.2",
    artifacts = {},
    install = installer.portable_archive {
      manager_packages = { npm = "@deepseek-ai/dsh" },
    },
  }},
}"#,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: fallback_pkg_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            repository_id: Some(RepositoryId::new("official").unwrap()),
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant(
        data_dir,
        &getter_operations::permissions::install_permission_id(&fallback_pkg_id),
    )
    .unwrap();
    let err = install_app_with_dependencies(
        data_dir,
        &fallback_pkg_id,
        None,
        Rc::new(PanicOnDownloadTransport),
        &resolver,
        &runner,
    )
    .unwrap_err();
    assert!(
        err.code() == getter_operations::permissions::PERMISSION_REQUIRED_CODE
            || err.to_string().contains("no Node.js environment"),
        "expected node exec permission or no-env error, got: {err} (code={})",
        err.code()
    );
}
