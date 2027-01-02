//! Tests for Runtime Slice 1:
//! - `startup.rs` `ACCEPT_KEYWORDS` C5 channel filtering
//! - `DISTDIR` staging in `download.rs` and `app.rs` (with legacy fallback)
//! - `GENTOO_MIRRORS` / `github` mirror-group expansion (**C2**)
//! - Uncapped `MAKEOPTS` batch concurrency (**U7**)
//! - `PORTAGE_LOGDIR` persistence preserving pre-error/abort hook logs (PR #83)
//! - Manifest SHA-256 verification never weakened by mirrors (**C7**)

use getter_core::runtime::{PackageVersionLuaObject, SealedActionPlan};
use getter_core::{PackageId, PackageKind, UpdateAction};
use getter_operations::config::{ConfigLayer, ConfigLayerKind, ConfigLayout};
use getter_operations::download::{
    expand_download_urls, expand_download_urls_for_artifact, run_batch_downloads_for_data_dir,
    submit_action_and_download, RuntimeDownloadSink, RuntimeDownloadTransport,
    RuntimeDownloadTransportError, RuntimeDownloadTransportRequest,
};
use getter_operations::hooks::{append_hook_logs_to_logdir, HookLogEntry, HookPhase, HookTiming};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

struct ScriptedTransport {
    responses: BTreeMap<String, Result<Vec<u8>, RuntimeDownloadTransportError>>,
    requests: RefCell<Vec<String>>,
}

impl RuntimeDownloadTransport for ScriptedTransport {
    fn fetch(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError> {
        self.requests.borrow_mut().push(request.url.to_owned());
        match self.responses.get(request.url) {
            Some(Ok(bytes)) => {
                sink.set_total_bytes(Some(bytes.len() as u64))
                    .map_err(RuntimeDownloadTransportError::Sink)?;
                sink.write_chunk(bytes)
                    .map_err(RuntimeDownloadTransportError::Sink)
            }
            Some(Err(err)) => Err(err.clone()),
            None => Err(RuntimeDownloadTransportError::HttpStatus {
                status: 404,
                message: "not found".to_owned(),
            }),
        }
    }
}

fn download_plan(url: &str, file_name: &str) -> SealedActionPlan {
    SealedActionPlan {
        package_id: PackageId::new(PackageKind::Generic, "slice1").unwrap(),
        lua_object: PackageVersionLuaObject {
            object_id: "lua:generic/slice1:1.0".to_owned(),
            dependency_digest: "sha256-test".to_owned(),
        },
        actions: vec![UpdateAction::Download {
            url: url.to_owned(),
            file_name: file_name.to_owned(),
        }],
        android_apk_install: None,
        magisk_module_install: None,
        expected_sha256: None,
        checksum_url: None,
    }
}

#[test]
fn download_task_stages_to_default_distdir_and_skips_legacy_downloads_dir() {
    let temp = tempfile::tempdir().unwrap();
    let mut runtime = getter_core::runtime::GetterRuntime::new();
    let action = runtime.issue_action(download_plan("https://example.invalid/app.apk", "app.apk"));
    let apk = valid_apk_bytes(b"distdir-bytes");
    let transport = ScriptedTransport {
        responses: BTreeMap::from([(
            "https://example.invalid/app.apk".to_owned(),
            Ok(apk.clone()),
        )]),
        requests: RefCell::new(Vec::new()),
    };

    let task = submit_action_and_download(&mut runtime, temp.path(), &action.action_id, &transport)
        .unwrap();
    let local_path = PathBuf::from(&task.downloaded_file.unwrap().local_path);
    assert!(
        local_path.starts_with(temp.path().join("var/cache/distfiles")),
        "expected DISTDIR path, got {}",
        local_path.display()
    );
    assert_eq!(fs::read(&local_path).unwrap(), apk);
    assert!(!temp.path().join("downloads").exists());
}

#[test]
fn expand_download_urls_preserves_c2_and_original_url_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let layout = ConfigLayout::new(temp.path());
    let mut make_conf = ConfigLayer::new(ConfigLayerKind::MakeConf, Some(layout.make_conf.clone()));
    make_conf.set_value(
        "GENTOO_MIRRORS",
        "https://dist1.example/distfiles/ https://dist2.example/distfiles",
    );
    let mut mirrors = BTreeMap::new();
    mirrors.insert(
        "github".to_owned(),
        vec![
            "https://ghproxy.example/".to_owned(),
            "https://mirror.example/gh".to_owned(),
        ],
    );
    let inputs = getter_operations::config::PackageConfigInputs {
        mirrors,
        ..Default::default()
    };
    let cfg = getter_operations::config::resolve_effective_config_for_package(
        &layout,
        &[],
        &[getter_operations::config::shipped_globals_layer()],
        &[make_conf],
        &inputs,
        None,
    )
    .unwrap();
    assert!(!cfg.mirrors_replace_lua_url_rewriting());

    let gh_url = "https://github.com/DUpdateSystem/getter/releases/download/v1/app.apk";
    let expanded = expand_download_urls_for_artifact(gh_url, Some("app.apk"), &cfg);
    assert_eq!(
        expanded,
        vec![
            format!("https://ghproxy.example/{gh_url}"),
            format!("https://mirror.example/gh/{gh_url}"),
            "https://dist1.example/distfiles/app.apk".to_owned(),
            "https://dist2.example/distfiles/app.apk".to_owned(),
            gh_url.to_owned(),
        ]
    );
    // Without file_name, only github mirror group + original URL appear.
    assert_eq!(
        expand_download_urls(gh_url, &cfg),
        vec![
            format!("https://ghproxy.example/{gh_url}"),
            format!("https://mirror.example/gh/{gh_url}"),
            gh_url.to_owned(),
        ]
    );
    // Non-GitHub URL skips github mirror group; original URL stays final fallback.
    let other_url = "https://example.org/files/app.apk";
    assert_eq!(
        expand_download_urls_for_artifact(other_url, Some("app.apk"), &cfg),
        vec![
            "https://dist1.example/distfiles/app.apk".to_owned(),
            "https://dist2.example/distfiles/app.apk".to_owned(),
            other_url.to_owned(),
        ]
    );
    // Non-HTTP schemes are never rewritten.
    assert_eq!(
        expand_download_urls_for_artifact("mock://app", Some("app.apk"), &cfg),
        vec!["mock://app".to_owned()]
    );
}

#[test]
fn download_task_falls_back_from_failing_mirror_and_writes_portage_log() {
    let temp = tempfile::tempdir().unwrap();
    let etc_portage = temp.path().join("etc/portage");
    fs::create_dir_all(&etc_portage).unwrap();
    fs::write(
        etc_portage.join("mirrors"),
        "github https://gh-dead.example/
",
    )
    .unwrap();
    // Mirror hosts are only contacted when `network:host:<mirror_host>` is granted.
    fs::create_dir_all(temp.path().join("etc")).unwrap();
    fs::write(
        temp.path().join("etc/permissions"),
        "network:host:gh-dead.example
",
    )
    .unwrap();

    let gh_url = "https://github.com/org/repo/releases/download/v1/app.apk";
    let mut runtime = getter_core::runtime::GetterRuntime::new();
    let action = runtime.issue_action(download_plan(gh_url, "app.apk"));
    let transport = ScriptedTransport {
        responses: BTreeMap::from([
            (
                format!("https://gh-dead.example/{gh_url}"),
                Err(RuntimeDownloadTransportError::HttpStatus {
                    status: 502,
                    message: "bad gateway".to_owned(),
                }),
            ),
            (gh_url.to_owned(), Ok(valid_apk_bytes(b"origin-bytes"))),
        ]),
        requests: RefCell::new(Vec::new()),
    };

    let task = submit_action_and_download(&mut runtime, temp.path(), &action.action_id, &transport)
        .unwrap();
    assert_eq!(
        transport.requests.borrow().as_slice(),
        &[
            // A transient 502 is retried on the same mirror (1 attempt +
            // 3 default automatic retries) before falling back.
            format!("https://gh-dead.example/{gh_url}"),
            format!("https://gh-dead.example/{gh_url}"),
            format!("https://gh-dead.example/{gh_url}"),
            format!("https://gh-dead.example/{gh_url}"),
            gh_url.to_owned()
        ]
    );
    assert_eq!(
        fs::read(&task.downloaded_file.unwrap().local_path).unwrap(),
        valid_apk_bytes(b"origin-bytes")
    );
    let log_path = temp
        .path()
        .join("var/log/portage/downloads")
        .join(format!("{}.log", task.task_id));
    let log = fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("[mirror_fallback]"));
    assert!(log.contains("gh-dead.example"));
}

#[test]
fn download_task_logs_terminal_failure_to_portage_logdir() {
    let temp = tempfile::tempdir().unwrap();
    let mut runtime = getter_core::runtime::GetterRuntime::new();
    let action = runtime.issue_action(download_plan(
        "https://example.invalid/miss.apk",
        "miss.apk",
    ));
    let transport = ScriptedTransport {
        responses: BTreeMap::new(),
        requests: RefCell::new(Vec::new()),
    };

    let task = submit_action_and_download(&mut runtime, temp.path(), &action.action_id, &transport)
        .unwrap();
    assert_eq!(task.status, getter_core::runtime::RuntimeTaskStatus::Failed);
    let log_path = temp
        .path()
        .join("var/log/portage/downloads")
        .join(format!("{}.log", task.task_id));
    let log = fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("[error] download failed:"));
}

#[test]
fn batch_downloads_uses_uncapped_override_u7() {
    let temp = tempfile::tempdir().unwrap();
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let items: Vec<usize> = (0..32).collect();

    let out = run_batch_downloads_for_data_dir(temp.path(), Some(32), items, |i| {
        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(5));
        active.fetch_sub(1, Ordering::SeqCst);
        i + 1
    })
    .unwrap();
    assert_eq!(out, (1..=32).collect::<Vec<_>>());
    assert!(peak.load(Ordering::SeqCst) >= 2);
}

#[test]
fn append_hook_logs_preserves_pre_abort_entries_and_error() {
    let temp = tempfile::tempdir().unwrap();
    let logdir = temp.path().join("custom-logs");
    let logs = vec![HookLogEntry {
        phase: HookPhase::PkgPretend,
        timing: Some(HookTiming::Pre),
        source_path: Some(PathBuf::from("etc/portage/bashrc.lua")),
        message: "before abort".to_owned(),
    }];
    let path = append_hook_logs_to_logdir(
        &logdir,
        "hooks",
        "android/com.example",
        &logs,
        Some("pre_pkg_pretend aborted by hook: stop"),
    )
    .expect("log file written");
    assert!(path.starts_with(logdir.join("hooks")));
    let body = fs::read_to_string(&path).unwrap();
    assert!(body.contains("[pre_pkg_pretend] (etc/portage/bashrc.lua) before abort"));
    assert!(body.contains("[error] pre_pkg_pretend aborted by hook: stop"));
}

#[cfg(feature = "lua")]
mod lua_wiring {
    use super::*;
    use getter_core::autogen::InstalledInventory;
    use getter_core::{RepositoryId, RepositoryPriority};
    use getter_operations::app::{
        download_app_with_transports, inspect_app, prepare_platform_install_for_task,
    };
    use getter_operations::download::resolve_download_concurrency;
    use getter_operations::hooks::RepoSyncEvent;
    use getter_operations::hooks_lua::run_sync_hooks_from_repos_conf;
    use getter_operations::startup::bootstrap_data_dir;
    use getter_operations::text_state_store::{upsert_repository, upsert_tracked_package};
    use getter_storage::{StoredPackageResolution, TrackedPackageUpsert};
    use sha2::{Digest, Sha256};
    use std::rc::Rc;

    fn sha256_hex(bytes: &[u8]) -> String {
        getter_core::hex_lower(Sha256::digest(bytes))
    }

    fn setup_pkg(script: &str, manifest: Option<&str>) -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        bootstrap_data_dir(temp.path()).unwrap();
        let pkg = temp.path().join("repo/official/android/com.example");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("metadata.jsonc"),
            r#"{"type":"android:app","display_name":"Example","android":{"package_name":"com.example"}}"#,
        )
        .unwrap();
        fs::write(pkg.join("1.lua"), script).unwrap();
        if let Some(m) = manifest {
            fs::write(pkg.join("Manifest"), m).unwrap();
        }
        upsert_repository(
            temp.path(),
            &RepositoryId::new("official").unwrap(),
            Some(&temp.path().join("repo/official")),
            Some(RepositoryPriority::new(0)),
            None,
            false,
        )
        .unwrap();
        upsert_tracked_package(
            temp.path(),
            &TrackedPackageUpsert {
                package_id: "android/com.example".parse().unwrap(),
                enabled: true,
                favorite: false,
                repository_id: None,
                package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
                pin_version: None,
                invalid_version_regex: None,
                include_version_regex: None,
            },
        )
        .unwrap();
        temp
    }

    #[test]
    fn makeopts_j32_from_make_conf_lua_is_not_truncated_u7() {
        let temp = tempfile::tempdir().unwrap();
        let etc_portage = temp.path().join("etc/portage");
        fs::create_dir_all(&etc_portage).unwrap();
        fs::write(etc_portage.join("make.conf.lua"), "MAKEOPTS = \"-j32\"\n").unwrap();
        assert_eq!(resolve_download_concurrency(temp.path(), None).unwrap(), 32);
    }

    #[test]
    fn inspect_app_filters_candidates_by_accept_keywords_c5() {
        let script = r#"#!/bin/upa-lua v1
return package_version {
  updates = {
    { version = "1.0.0", channel = "stable", artifacts = {{ name = "a", url = "mock://1" }} },
    { version = "1.1.0-beta1", channel = "~beta", artifacts = {{ name = "a", url = "mock://2" }} },
    { version = "1.2.0-rc1", channel = "~prerelease", artifacts = {{ name = "a", url = "mock://3" }} },
    { version = "0.0.1-live", channel = "live", artifacts = {{ name = "a", url = "mock://4" }} },
  }
}"#;
        let temp = setup_pkg(script, None);
        let pkg_id: PackageId = "android/com.example".parse().unwrap();

        // Default stable: filters out ~beta and ~prerelease.
        let default_res =
            inspect_app(temp.path(), InstalledInventory::new(vec![]), &pkg_id).unwrap();
        assert_eq!(default_res.latest_version.as_deref(), Some("1.0.0"));

        // package.accept_keywords enables ~prerelease only (C5: ~beta remains hidden).
        fs::write(
            temp.path().join("etc/portage/package.accept_keywords"),
            "android/com.example ~prerelease\n",
        )
        .unwrap();
        let pre_res = inspect_app(temp.path(), InstalledInventory::new(vec![]), &pkg_id).unwrap();
        assert_eq!(pre_res.latest_version.as_deref(), Some("1.2.0-rc1"));

        // make.conf.lua enables ~beta (C5: distinct from ~prerelease).
        fs::write(
            temp.path().join("etc/portage/make.conf.lua"),
            "ACCEPT_KEYWORDS = \"stable ~beta\"\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("etc/portage/package.accept_keywords"),
            "android/com.example -~prerelease\n",
        )
        .unwrap();
        let beta_res = inspect_app(temp.path(), InstalledInventory::new(vec![]), &pkg_id).unwrap();
        assert_eq!(beta_res.latest_version.as_deref(), Some("1.1.0-beta1"));

        // -* removes stable/beta/prerelease, leaving independent `live` candidate (C5).
        fs::write(
            temp.path().join("etc/portage/make.conf.lua"),
            "ACCEPT_KEYWORDS = \"-*\"\n",
        )
        .unwrap();
        fs::write(temp.path().join("etc/portage/package.accept_keywords"), "").unwrap();
        let live_res = inspect_app(temp.path(), InstalledInventory::new(vec![]), &pkg_id).unwrap();
        assert_eq!(live_res.latest_version.as_deref(), Some("0.0.1-live"));
    }

    #[test]
    fn stage_artifact_uses_github_mirror_and_enforces_manifest_sha256_c7() {
        let good = b"verified apk bytes";
        let digest = sha256_hex(good);
        let gh_url = "https://github.com/org/repo/releases/download/v2/app.apk";
        let script = format!(
            r#"#!/bin/upa-lua v1
return package_version {{ updates = {{ {{ version="2.0", artifacts={{ {{ name="app", url="{gh_url}", file_name="app.apk" }} }} }} }} }}"#
        );
        let manifest = format!("{digest} app.apk\n");
        let temp = setup_pkg(&script, Some(&manifest));
        fs::write(
            temp.path().join("etc/portage/mirrors"),
            "github https://gh-mirror.example/\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("etc/permissions"),
            "network:host:gh-mirror.example
",
        )
        .unwrap();

        // Mirror serves valid bytes -> succeeds via mirror and stages under DISTDIR.
        let ok_transport = Rc::new(ScriptedTransport {
            responses: BTreeMap::from([(
                format!("https://gh-mirror.example/{gh_url}"),
                Ok(good.to_vec()),
            )]),
            requests: RefCell::new(Vec::new()),
        });
        let result = download_app_with_transports(
            temp.path(),
            &"android/com.example".parse().unwrap(),
            None,
            ok_transport.clone(),
        )
        .unwrap();
        assert!(result.artifacts[0]
            .path
            .starts_with(temp.path().join("var/cache/distfiles")));
        assert!(!temp.path().join("downloads").exists());
        assert_eq!(
            ok_transport.requests.borrow().as_slice(),
            &[format!("https://gh-mirror.example/{gh_url}")]
        );

        // C7: tampered bytes from mirror must still fail hard with Sha256Mismatch.
        fs::remove_file(&result.artifacts[0].path).unwrap();
        let bad_transport = Rc::new(ScriptedTransport {
            responses: BTreeMap::from([(
                format!("https://gh-mirror.example/{gh_url}"),
                Ok(b"tampered bytes".to_vec()),
            )]),
            requests: RefCell::new(Vec::new()),
        });
        let err = download_app_with_transports(
            temp.path(),
            &"android/com.example".parse().unwrap(),
            None,
            bad_transport,
        )
        .unwrap_err();
        assert_eq!(err.code(), "artifact.sha256_mismatch");
    }

    #[test]
    fn package_hook_abort_flushes_prior_logs_to_custom_portage_logdir() {
        let script = r#"#!/bin/upa-lua v1
return package_version { updates = { { version="1.0", artifacts={{ name="a", url="mock://a", file_name="a.apk" }} } } }"#;
        let temp = setup_pkg(script, Some(&format!("{} a.apk\n", "0".repeat(64))));
        let custom_logdir = temp.path().join("my-portage-logs");
        fs::write(
            temp.path().join("etc/portage/make.conf.lua"),
            format!("PORTAGE_LOGDIR = {:?}\n", custom_logdir),
        )
        .unwrap();
        fs::write(
            temp.path().join("etc/portage/bashrc.lua"),
            r#"function pre_pkg_pretend(ctx)
  ctx:log("diagnostic before abort")
  ctx:abort("pretend failed")
end
"#,
        )
        .unwrap();

        let transport = Rc::new(ScriptedTransport {
            responses: BTreeMap::new(),
            requests: RefCell::new(Vec::new()),
        });
        let _err = download_app_with_transports(
            temp.path(),
            &"android/com.example".parse().unwrap(),
            None,
            transport,
        )
        .unwrap_err();

        let log_path = custom_logdir.join("hooks/android_com.example.log");
        let content = fs::read_to_string(&log_path).expect("hook log written to PORTAGE_LOGDIR");
        assert!(content.contains("diagnostic before abort"));
        assert!(content.contains("[error]"));
        assert!(content.contains("pretend failed"));
    }

    #[test]
    fn sync_hooks_flush_logs_to_custom_portage_logdir() {
        let temp = tempfile::tempdir().unwrap();
        bootstrap_data_dir(temp.path()).unwrap();
        let custom_logdir = temp.path().join("sync-logs");
        let etc_portage = temp.path().join("etc/portage");
        fs::create_dir_all(etc_portage.join("repo.postsync.d")).unwrap();
        fs::write(
            etc_portage.join("make.conf.lua"),
            format!("PORTAGE_LOGDIR = {:?}\n", custom_logdir),
        )
        .unwrap();
        fs::write(
            etc_portage.join("repos.conf"),
            "[DEFAULT]\nmain-repo = official\n\n[official]\nlocation = /tmp/official\n",
        )
        .unwrap();
        fs::write(
            etc_portage.join("repo.postsync.d/10-log.lua"),
            r#"function repo_postsync(ctx)
  ctx:log("synced " .. ctx.repo)
  ctx:abort("sync hook boom")
end
"#,
        )
        .unwrap();
        getter_operations::permissions::grant(
            temp.path(),
            getter_operations::permissions::HOOK_REPO_POSTSYNC_PERMISSION,
        )
        .unwrap();

        let outcome =
            run_sync_hooks_from_repos_conf(temp.path(), &[RepoSyncEvent::new("official", true)])
                .unwrap();
        assert!(outcome.has_error());
        let log_path = custom_logdir.join("sync/repo-official.log");
        let body = fs::read_to_string(&log_path).expect("sync hook log written");
        assert!(body.contains("synced official"));
        assert!(body.contains("sync hook boom"));
    }

    #[test]
    fn prepare_platform_install_for_task_supports_legacy_downloads_fallback() {
        let temp = tempfile::tempdir().unwrap();
        bootstrap_data_dir(temp.path()).unwrap();
        let bytes = b"legacy-apk";
        let sha = sha256_hex(bytes);
        let mut runtime = getter_core::runtime::GetterRuntime::new();
        let plan = SealedActionPlan {
            package_id: "android/com.example".parse().unwrap(),
            lua_object: PackageVersionLuaObject {
                object_id: "lua:android/com.example:1".to_owned(),
                dependency_digest: "sha256:test".to_owned(),
            },
            actions: vec![
                UpdateAction::Download {
                    url: "https://example.invalid/app.apk".to_owned(),
                    file_name: "app.apk".to_owned(),
                },
                UpdateAction::Install {
                    installer: "android_apk".to_owned(),
                    file: "app.apk".to_owned(),
                },
            ],
            android_apk_install: Some(getter_core::runtime::SealedAndroidApkInstallPlan {
                repository_id: "official".to_owned(),
                package_version: "1.0".to_owned(),
                package_name: "com.example".to_owned(),
                artifact_name: "apk".to_owned(),
                artifact_file_name: "app.apk".to_owned(),
                artifact_sha256: Some(sha.clone()),
                integrity_source: Some("manifest".to_owned()),
            }),
            magisk_module_install: None,
            expected_sha256: None,
            checksum_url: None,
        };
        let action = runtime.issue_action(plan);
        let task = runtime.submit_action(&action.action_id).unwrap();
        runtime.start_task(&task.task_id).unwrap();

        let legacy_path = temp
            .path()
            .join("downloads")
            .join(&task.task_id)
            .join("app.apk");
        fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();
        fs::write(&legacy_path, bytes).unwrap();
        runtime
            .complete_downloaded_file(
                &task.task_id,
                getter_core::runtime::DownloadedFile {
                    file_name: "app.apk".to_owned(),
                    local_path: legacy_path.to_string_lossy().into_owned(),
                    size_bytes: bytes.len() as u64,
                    sha256: sha,
                    transport_security: getter_core::runtime::DownloadTransportSecurity::Https,
                },
            )
            .unwrap();

        let handoff = prepare_platform_install_for_task(&runtime, temp.path(), &task.task_id)
            .expect("legacy downloads path should validate when file exists");
        assert_eq!(handoff.package_id.to_string(), "android/com.example");
    }
}

// ---------------------------------------------------------------------------
// GitHub mirror/proxy support (legacy "GitHub加速"): prefix and origin-replacement
// mirrors from the `etc/portage/mirrors` group `github` (C2: built-in mirror
// configuration, never a Lua URL rewrite), mirror-host permission checks, and
// fallback to direct github.com.
// ---------------------------------------------------------------------------

const GH_ASSET: &str = "https://github.com/org/repo/releases/download/v1/app.apk";

fn write_mirrors(data_dir: &std::path::Path, contents: &str) {
    fs::create_dir_all(data_dir.join("etc/portage")).unwrap();
    fs::write(data_dir.join("etc/portage/mirrors"), contents).unwrap();
}

fn grant(data_dir: &std::path::Path, ids: &[&str]) {
    fs::create_dir_all(data_dir.join("etc")).unwrap();
    fs::write(data_dir.join("etc/permissions"), ids.join("\n") + "\n").unwrap();
}

fn mirrors_config(data_dir: &std::path::Path) -> getter_operations::config::EffectiveConfig {
    getter_operations::config::load_runtime_effective_config(data_dir).unwrap()
}

#[test]
fn github_mirror_group_rewrites_prefix_and_origin_replacement_styles() {
    use getter_operations::download::rewrite_github_mirror_url;
    let temp = tempfile::tempdir().unwrap();
    write_mirrors(
        temp.path(),
        "github https://ghproxy.example/ https://mirror.example/gh ftp://ftp-mirror.example/\ngithub-origin https://origin-mirror.example/ https://origin-mirror.example/prefix/\n",
    );
    let cfg = mirrors_config(temp.path());
    assert!(!cfg.mirrors_replace_lua_url_rewriting());
    assert_eq!(
        expand_download_urls(GH_ASSET, &cfg),
        vec![
            format!("https://ghproxy.example/{GH_ASSET}"),
            format!("https://mirror.example/gh/{GH_ASSET}"),
            "https://origin-mirror.example/org/repo/releases/download/v1/app.apk".to_owned(),
            "https://origin-mirror.example/prefix/org/repo/releases/download/v1/app.apk".to_owned(),
            // ftp mirror entries are never used for GitHub downloads.
            GH_ASSET.to_owned(),
        ]
    );
    assert_eq!(
        rewrite_github_mirror_url("https://m.example/", GH_ASSET, true).as_deref(),
        Some("https://m.example/org/repo/releases/download/v1/app.apk")
    );
    assert_eq!(
        rewrite_github_mirror_url("file:///tmp/x", GH_ASSET, false),
        None
    );
    assert_eq!(rewrite_github_mirror_url("not a url", GH_ASSET, true), None);
    // Non-GitHub URLs are never rewritten through the github group.
    assert_eq!(
        expand_download_urls("https://example.com/app.apk", &cfg),
        vec!["https://example.com/app.apk".to_owned()]
    );
}

#[test]
fn github_mirror_config_is_parsed_from_mirrors_file_and_exposed_in_schema() {
    let temp = tempfile::tempdir().unwrap();
    write_mirrors(
        temp.path(),
        "# GitHub accelerators\ngithub https://ghproxy.example/\ngithub-origin https://origin.example/\n",
    );
    let cfg = mirrors_config(temp.path());
    assert_eq!(
        cfg.mirror_group("github"),
        Some(&["https://ghproxy.example/".to_owned()][..])
    );
    assert_eq!(
        cfg.mirror_group("github-origin"),
        Some(&["https://origin.example/".to_owned()][..])
    );
    let schema = getter_operations::config_ui_rpc::handle_json_rpc_at(
        temp.path(),
        r#"{"jsonrpc":"2.0","id":1,"method":"config.schema","params":{}}"#,
    );
    let schema: serde_json::Value = serde_json::from_str(&schema).unwrap();
    let files = schema["result"]["files"].as_array().expect("schema files");
    assert!(files
        .iter()
        .any(|file| file["id"] == "mirrors" && file["path"] == "etc/portage/mirrors"));
}

fn run_github_download(
    data_dir: &std::path::Path,
    transport: &ScriptedTransport,
) -> getter_core::runtime::TaskSnapshot {
    let mut runtime = getter_core::runtime::GetterRuntime::new();
    let action = runtime.issue_action(download_plan(GH_ASSET, "app.apk"));
    submit_action_and_download(&mut runtime, data_dir, &action.action_id, transport).unwrap()
}

fn download_log(data_dir: &std::path::Path, task_id: &str) -> String {
    fs::read_to_string(
        data_dir
            .join("var/log/portage/downloads")
            .join(format!("{task_id}.log")),
    )
    .unwrap_or_default()
}

#[test]
fn github_download_falls_back_to_direct_when_granted_mirror_fails() {
    let temp = tempfile::tempdir().unwrap();
    write_mirrors(
        temp.path(),
        "github https://ghproxy.example/\ngithub-origin https://origin.example/\n",
    );
    grant(
        temp.path(),
        &[
            "network:host:ghproxy.example",
            "network:host:origin.example",
        ],
    );
    let transport = ScriptedTransport {
        responses: BTreeMap::from([
            (
                format!("https://ghproxy.example/{GH_ASSET}"),
                Err(RuntimeDownloadTransportError::HttpStatus {
                    status: 404,
                    message: "not found".to_owned(),
                }),
            ),
            (
                "https://origin.example/org/repo/releases/download/v1/app.apk".to_owned(),
                Err(RuntimeDownloadTransportError::HttpStatus {
                    status: 403,
                    message: "forbidden".to_owned(),
                }),
            ),
            (GH_ASSET.to_owned(), Ok(valid_apk_bytes(b"direct-bytes"))),
        ]),
        requests: RefCell::new(Vec::new()),
    };
    let task = run_github_download(temp.path(), &transport);
    assert_eq!(
        transport.requests.borrow().as_slice(),
        &[
            format!("https://ghproxy.example/{GH_ASSET}"),
            "https://origin.example/org/repo/releases/download/v1/app.apk".to_owned(),
            GH_ASSET.to_owned(),
        ]
    );
    assert_eq!(
        fs::read(&task.downloaded_file.unwrap().local_path).unwrap(),
        valid_apk_bytes(b"direct-bytes")
    );
    let log = download_log(temp.path(), &task.task_id);
    assert_eq!(log.matches("[mirror_fallback]").count(), 2, "{log}");
}

#[test]
fn github_mirror_without_host_grant_is_never_contacted() {
    let temp = tempfile::tempdir().unwrap();
    write_mirrors(
        temp.path(),
        "github https://ghproxy.example/\ngithub-origin https://granted.example/\n",
    );
    // Only the origin-replacement mirror host is granted.
    grant(temp.path(), &["network:host:granted.example"]);
    let granted_url = "https://granted.example/org/repo/releases/download/v1/app.apk";
    let transport = ScriptedTransport {
        responses: BTreeMap::from([
            (
                format!("https://ghproxy.example/{GH_ASSET}"),
                Ok(b"must-not-be-used".to_vec()),
            ),
            (
                granted_url.to_owned(),
                Ok(valid_apk_bytes(b"granted-bytes")),
            ),
            (GH_ASSET.to_owned(), Ok(valid_apk_bytes(b"direct"))),
        ]),
        requests: RefCell::new(Vec::new()),
    };
    let task = run_github_download(temp.path(), &transport);
    assert_eq!(
        transport.requests.borrow().as_slice(),
        &[granted_url.to_owned()]
    );
    assert_eq!(
        fs::read(&task.downloaded_file.unwrap().local_path).unwrap(),
        valid_apk_bytes(b"granted-bytes")
    );
    let log = download_log(temp.path(), &task.task_id);
    assert!(log.contains("[mirror_permission_denied]"), "{log}");
    assert!(log.contains("network:host:ghproxy.example"), "{log}");
}

#[test]
fn github_pat_is_only_allowed_for_github_https_hosts() {
    use getter_operations::download::github_pat_allowed_for_url;
    assert!(github_pat_allowed_for_url(
        "https://github.com/o/r/releases/download/v1/a.apk"
    ));
    assert!(github_pat_allowed_for_url(
        "https://api.github.com/repos/o/r/releases"
    ));
    assert!(!github_pat_allowed_for_url("http://github.com/o/r"));
    assert!(!github_pat_allowed_for_url(
        "https://ghproxy.example/https://github.com/o/r"
    ));
    assert!(!github_pat_allowed_for_url(
        "https://github.com.evil.example/o/r"
    ));
    assert!(!github_pat_allowed_for_url(
        "https://objects.githubusercontent.com/x"
    ));
    assert!(!github_pat_allowed_for_url("https://github.com:8443/o/r"));
}
