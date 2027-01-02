//! Comprehensive tests for 3-layer download integrity verification.

use base64::Engine;
use getter_core::runtime::{
    DownloadTransportSecurity, GetterRuntime, PackageVersionLuaObject, RuntimeTaskStatus,
    SealedActionPlan,
};
use getter_core::{PackageId, PackageKind, UpdateAction};
use getter_operations::download::{
    submit_action_and_download, RuntimeDownloadResponseInfo, RuntimeDownloadSink,
    RuntimeDownloadTransport, RuntimeDownloadTransportError, RuntimeDownloadTransportRequest,
};
use getter_operations::download_integrity::{
    parse_content_md5, parse_legacy_digest_sha256, parse_repr_digest_sha256,
    parse_sha256_checksum_text, verify_downloaded_file, HttpIntegrityHeaders,
};
use getter_providers::{
    find_companion_checksum_url, parse_github_releases_json, GithubAssetFilter,
};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

fn sha256_hex(bytes: &[u8]) -> String {
    getter_core::hex_lower(Sha256::digest(bytes))
}

fn sha256_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(bytes))
}

fn md5_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(Md5::digest(bytes))
}

fn valid_apk(tag: &[u8]) -> Vec<u8> {
    let cursor = std::io::Cursor::new(Vec::new());
    let mut zip = zip::ZipWriter::new(cursor);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("AndroidManifest.xml", options).unwrap();
    zip.write_all(b"<manifest package=\"com.example.app\"/>")
        .unwrap();
    zip.start_file("classes.dex", options).unwrap();
    zip.write_all(tag).unwrap();
    zip.finish().unwrap().into_inner()
}

fn valid_zip_without_manifest(tag: &[u8]) -> Vec<u8> {
    let cursor = std::io::Cursor::new(Vec::new());
    let mut zip = zip::ZipWriter::new(cursor);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("README.txt", options).unwrap();
    zip.write_all(tag).unwrap();
    zip.finish().unwrap().into_inner()
}

fn valid_appimage() -> Vec<u8> {
    let mut bytes = vec![0u8; 128];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes
}

fn valid_exe() -> Vec<u8> {
    let mut bytes = vec![0u8; 128];
    bytes[..2].copy_from_slice(b"MZ");
    bytes
}

fn valid_gz() -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    bytes[..2].copy_from_slice(&[0x1F, 0x8B]);
    bytes
}

fn valid_xz() -> Vec<u8> {
    let mut bytes = vec![0u8; 48];
    bytes[..6].copy_from_slice(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]);
    bytes[46..48].copy_from_slice(&[0x59, 0x5A]);
    bytes
}

fn make_plan(
    url: &str,
    file_name: &str,
    expected_sha256: Option<String>,
    checksum_url: Option<String>,
) -> SealedActionPlan {
    SealedActionPlan {
        package_id: PackageId::new(PackageKind::Generic, "integrity-test").unwrap(),
        actions: vec![UpdateAction::Download {
            url: url.to_owned(),
            file_name: file_name.to_owned(),
        }],
        android_apk_install: None,
        magisk_module_install: None,
        expected_sha256,
        checksum_url,
        lua_object: PackageVersionLuaObject {
            object_id: "lua:generic/integrity-test:9999".to_owned(),
            dependency_digest: "sha256:test".to_owned(),
        },
    }
}

#[derive(Clone)]
struct MockResponse {
    bytes: Vec<u8>,
    info: RuntimeDownloadResponseInfo,
}

struct MockTransport {
    responses: BTreeMap<String, Result<MockResponse, RuntimeDownloadTransportError>>,
    requests: RefCell<Vec<String>>,
}

impl RuntimeDownloadTransport for MockTransport {
    fn fetch(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<(), RuntimeDownloadTransportError> {
        self.requests.borrow_mut().push(request.url.to_owned());
        match self.responses.get(request.url) {
            Some(Ok(resp)) => {
                sink.begin_response(&resp.info)
                    .map_err(RuntimeDownloadTransportError::Sink)?;
                sink.set_total_bytes(Some(resp.bytes.len() as u64))
                    .map_err(RuntimeDownloadTransportError::Sink)?;
                sink.write_chunk(&resp.bytes)
                    .map_err(RuntimeDownloadTransportError::Sink)
            }
            Some(Err(err)) => Err(err.clone()),
            None => Err(RuntimeDownloadTransportError::HttpStatus {
                status: 404,
                message: "not found".to_owned(),
            }),
        }
    }

    fn fetch_resumable(
        &self,
        request: &RuntimeDownloadTransportRequest<'_>,
        _resume: Option<&getter_operations::download::RuntimeDownloadResumeRequest<'_>>,
        sink: &mut dyn RuntimeDownloadSink,
    ) -> Result<RuntimeDownloadResponseInfo, RuntimeDownloadTransportError> {
        self.requests.borrow_mut().push(request.url.to_owned());
        match self.responses.get(request.url) {
            Some(Ok(resp)) => {
                sink.begin_response(&resp.info)
                    .map_err(RuntimeDownloadTransportError::Sink)?;
                sink.set_total_bytes(Some(resp.bytes.len() as u64))
                    .map_err(RuntimeDownloadTransportError::Sink)?;
                sink.write_chunk(&resp.bytes)
                    .map_err(RuntimeDownloadTransportError::Sink)?;
                Ok(resp.info.clone())
            }
            Some(Err(err)) => Err(err.clone()),
            None => Err(RuntimeDownloadTransportError::HttpStatus {
                status: 404,
                message: "not found".to_owned(),
            }),
        }
    }
}

fn ok_response(bytes: Vec<u8>) -> Result<MockResponse, RuntimeDownloadTransportError> {
    let len = bytes.len() as u64;
    Ok(MockResponse {
        bytes,
        info: RuntimeDownloadResponseInfo {
            status: 200,
            content_length: Some(len),
            transport_security: DownloadTransportSecurity::Https,
            ..RuntimeDownloadResponseInfo::default()
        },
    })
}

fn assert_no_partial_leftovers(data_dir: &Path, task_id: &str, file_name: &str) {
    let task_dir = data_dir.join("var/cache/distfiles").join(task_id);
    assert!(
        !task_dir.join(format!(".{file_name}.part")).exists(),
        "corrupt .part file must be deleted"
    );
    assert!(
        !task_dir.join(format!(".{file_name}.part.meta")).exists(),
        "corrupt .part.meta file must be deleted"
    );
    assert!(
        !task_dir.join(file_name).exists(),
        "corrupt artifact must never be atomically renamed to final path"
    );
}

#[test]
fn parses_gnu_bsd_and_bare_checksum_formats() {
    let h1 = "a".repeat(64);
    let h2 = "B".repeat(64);
    let sums = format!(
        "# comment\n{h1}  ./app-v1.apk\n{h2} *other.AppImage\nSHA256 (release/tool.exe) = {h1}\n"
    );
    assert_eq!(
        parse_sha256_checksum_text(&sums, "app-v1.apk", false).as_deref(),
        Some(h1.as_str())
    );
    assert_eq!(
        parse_sha256_checksum_text(&sums, "other.AppImage", false).as_deref(),
        Some("b".repeat(64).as_str())
    );
    assert_eq!(
        parse_sha256_checksum_text(&sums, "tool.exe", false).as_deref(),
        Some(h1.as_str())
    );
    assert_eq!(
        parse_sha256_checksum_text(&sums, "missing.apk", false),
        None
    );

    // Single-file bare .sha256 sidecar
    assert_eq!(
        parse_sha256_checksum_text(&format!("  {h2}  \n"), "app-v1.apk", true).as_deref(),
        Some("b".repeat(64).as_str())
    );
    // Single-file sidecar with sha256: prefix
    assert_eq!(
        parse_sha256_checksum_text(&format!("sha256:{h1}"), "app-v1.apk", true).as_deref(),
        Some(h1.as_str())
    );
}

#[test]
#[cfg(feature = "lua")]
fn github_provider_extracts_digest_and_companion_checksum_url() {
    let digest_hex = "c".repeat(64);
    let json = format!(
        r#"[
          {{
            "tag_name": "v2.0.0",
            "draft": false,
            "prerelease": false,
            "assets": [
              {{
                "name": "app-modern.apk",
                "browser_download_url": "https://example.invalid/app-modern.apk",
                "digest": "sha256:{digest_hex}"
              }},
              {{
                "name": "app-sidecar.apk",
                "browser_download_url": "https://example.invalid/app-sidecar.apk",
                "digest": null
              }},
              {{
                "name": "app-sidecar.apk.sha256",
                "browser_download_url": "https://example.invalid/app-sidecar.apk.sha256",
                "digest": null
              }},
              {{
                "name": "app-manifest.apk",
                "browser_download_url": "https://example.invalid/app-manifest.apk",
                "digest": null
              }},
              {{
                "name": "SHA256SUMS",
                "browser_download_url": "https://example.invalid/SHA256SUMS",
                "digest": null
              }}
            ]
          }},
          {{
            "tag_name": "v1.0.0",
            "draft": false,
            "prerelease": false,
            "assets": [
              {{
                "name": "legacy-app.apk",
                "browser_download_url": "https://example.invalid/legacy-app.apk",
                "digest": null
              }}
            ]
          }}
        ]"#
    );
    let releases = parse_github_releases_json(&json).unwrap();
    let (candidates, _) =
        getter_operations::lua_http_host::build_github_release_candidates_via_lua(
            &releases,
            false,
            &GithubAssetFilter::default(),
        )
        .unwrap();
    assert_eq!(candidates.len(), 2);

    let v2 = &candidates[0];
    let modern = v2
        .artifacts
        .iter()
        .find(|a| a.name == "app-modern.apk")
        .unwrap();
    assert_eq!(modern.sha256.as_deref(), Some(digest_hex.as_str()));
    assert_eq!(modern.checksum_url, None);

    let sidecar = v2
        .artifacts
        .iter()
        .find(|a| a.name == "app-sidecar.apk")
        .unwrap();
    assert_eq!(sidecar.sha256, None);
    assert_eq!(
        sidecar.checksum_url.as_deref(),
        Some("https://example.invalid/app-sidecar.apk.sha256")
    );

    let manifest = v2
        .artifacts
        .iter()
        .find(|a| a.name == "app-manifest.apk")
        .unwrap();
    assert_eq!(manifest.sha256, None);
    assert_eq!(
        manifest.checksum_url.as_deref(),
        Some("https://example.invalid/SHA256SUMS")
    );

    // Old release with no digest and no companion checksums: gracefully None!
    let v1 = &candidates[1];
    let legacy = &v1.artifacts[0];
    assert_eq!(legacy.sha256, None);
    assert_eq!(legacy.checksum_url, None);

    // Direct helper check: never matches a checksum file to itself
    let entries = [
        ("app.apk", "https://example.invalid/app.apk"),
        ("SHA256SUMS", "https://example.invalid/SHA256SUMS"),
    ];
    assert_eq!(find_companion_checksum_url(&entries, "SHA256SUMS"), None);
}

#[test]
fn explicit_sha256_match_and_mismatch_delete_part() {
    let apk = valid_apk(b"v1-good");
    let expected = sha256_hex(&apk);

    // Match succeeds
    let temp = tempfile::tempdir().unwrap();
    let mut rt = GetterRuntime::new();
    let action = rt.issue_action(make_plan(
        "https://example.invalid/app.apk",
        "app.apk",
        Some(expected.clone()),
        None,
    ));
    let transport = MockTransport {
        responses: BTreeMap::from([(
            "https://example.invalid/app.apk".to_owned(),
            ok_response(apk.clone()),
        )]),
        requests: RefCell::new(Vec::new()),
    };
    let task =
        submit_action_and_download(&mut rt, temp.path(), &action.action_id, &transport).unwrap();
    assert_eq!(task.status, RuntimeTaskStatus::Completed);
    assert_eq!(task.downloaded_file.unwrap().sha256, expected);

    // Mismatch fails with download.integrity_failed and deletes .part
    let temp_bad = tempfile::tempdir().unwrap();
    let mut rt_bad = GetterRuntime::new();
    let action_bad = rt_bad.issue_action(make_plan(
        "https://example.invalid/app.apk",
        "app.apk",
        Some(expected),
        None,
    ));
    let transport_bad = MockTransport {
        responses: BTreeMap::from([(
            "https://example.invalid/app.apk".to_owned(),
            ok_response(valid_apk(b"v1-tampered")),
        )]),
        requests: RefCell::new(Vec::new()),
    };
    let failed = submit_action_and_download(
        &mut rt_bad,
        temp_bad.path(),
        &action_bad.action_id,
        &transport_bad,
    )
    .unwrap();
    assert_eq!(failed.status, RuntimeTaskStatus::Failed);
    let diag = failed.current_diagnostic.unwrap();
    assert_eq!(diag.code, "download.integrity_failed");
    assert!(
        diag.message.contains("SHA-256 digest mismatch"),
        "{}",
        diag.message
    );
    assert_no_partial_leftovers(temp_bad.path(), &failed.task_id, "app.apk");
}

#[test]
fn companion_checksum_sidecar_match_mismatch_and_graceful_skip() {
    let apk = valid_apk(b"sidecar-payload");
    let expected = sha256_hex(&apk);
    let sums_body = format!("{expected}  app.apk\n").into_bytes();

    // 1. Companion SHA256SUMS matches -> succeeds
    let temp = tempfile::tempdir().unwrap();
    let mut rt = GetterRuntime::new();
    let action = rt.issue_action(make_plan(
        "https://example.invalid/app.apk",
        "app.apk",
        None,
        Some("https://example.invalid/SHA256SUMS".to_owned()),
    ));
    let transport = MockTransport {
        responses: BTreeMap::from([
            (
                "https://example.invalid/SHA256SUMS".to_owned(),
                ok_response(sums_body.clone()),
            ),
            (
                "https://example.invalid/app.apk".to_owned(),
                ok_response(apk.clone()),
            ),
        ]),
        requests: RefCell::new(Vec::new()),
    };
    let task =
        submit_action_and_download(&mut rt, temp.path(), &action.action_id, &transport).unwrap();
    assert_eq!(task.status, RuntimeTaskStatus::Completed);

    // 2. Companion SHA256SUMS mismatches -> fails with download.integrity_failed
    let temp_bad = tempfile::tempdir().unwrap();
    let mut rt_bad = GetterRuntime::new();
    let action_bad = rt_bad.issue_action(make_plan(
        "https://example.invalid/app.apk",
        "app.apk",
        None,
        Some("https://example.invalid/SHA256SUMS".to_owned()),
    ));
    let transport_bad = MockTransport {
        responses: BTreeMap::from([
            (
                "https://example.invalid/SHA256SUMS".to_owned(),
                ok_response(sums_body),
            ),
            (
                "https://example.invalid/app.apk".to_owned(),
                ok_response(valid_apk(b"wrong-bytes")),
            ),
        ]),
        requests: RefCell::new(Vec::new()),
    };
    let failed = submit_action_and_download(
        &mut rt_bad,
        temp_bad.path(),
        &action_bad.action_id,
        &transport_bad,
    )
    .unwrap();
    assert_eq!(failed.status, RuntimeTaskStatus::Failed);
    assert_eq!(
        failed.current_diagnostic.unwrap().code,
        "download.integrity_failed"
    );
    assert_no_partial_leftovers(temp_bad.path(), &failed.task_id, "app.apk");

    // 3. Companion sidecar 404s on an old repo -> gracefully falls through to Layer 2 and succeeds!
    let temp_old = tempfile::tempdir().unwrap();
    let mut rt_old = GetterRuntime::new();
    let action_old = rt_old.issue_action(make_plan(
        "https://example.invalid/app.apk",
        "app.apk",
        None,
        Some("https://example.invalid/missing.sha256".to_owned()),
    ));
    let transport_old = MockTransport {
        responses: BTreeMap::from([(
            "https://example.invalid/app.apk".to_owned(),
            ok_response(apk),
        )]),
        requests: RefCell::new(Vec::new()),
    };
    let ok_old = submit_action_and_download(
        &mut rt_old,
        temp_old.path(),
        &action_old.action_id,
        &transport_old,
    )
    .unwrap();
    assert_eq!(ok_old.status, RuntimeTaskStatus::Completed);
}

#[test]
fn http_repr_digest_content_md5_and_truncated_content_length() {
    let apk = valid_apk(b"header-check");
    let wrong_apk = valid_apk(b"wrong-header-check");

    // Header parsers
    let repr = format!("sha-256=:{}:", sha256_b64(&apk));
    assert_eq!(
        parse_repr_digest_sha256(&repr).as_deref(),
        Some(sha256_hex(&apk).as_str())
    );
    let legacy = format!("SHA-256={}", sha256_b64(&apk));
    assert_eq!(
        parse_legacy_digest_sha256(&legacy).as_deref(),
        Some(sha256_hex(&apk).as_str())
    );
    assert!(parse_content_md5(&md5_b64(&apk)).is_some());

    // Repr-Digest mismatch rejected
    let temp = tempfile::tempdir().unwrap();
    let mut rt = GetterRuntime::new();
    let action = rt.issue_action(make_plan(
        "https://example.invalid/app.apk",
        "app.apk",
        None,
        None,
    ));
    let transport = MockTransport {
        responses: BTreeMap::from([(
            "https://example.invalid/app.apk".to_owned(),
            Ok(MockResponse {
                bytes: wrong_apk.clone(),
                info: RuntimeDownloadResponseInfo {
                    status: 200,
                    content_length: Some(wrong_apk.len() as u64),
                    repr_digest: Some(repr),
                    transport_security: DownloadTransportSecurity::Https,
                    ..RuntimeDownloadResponseInfo::default()
                },
            }),
        )]),
        requests: RefCell::new(Vec::new()),
    };
    let failed =
        submit_action_and_download(&mut rt, temp.path(), &action.action_id, &transport).unwrap();
    assert_eq!(failed.status, RuntimeTaskStatus::Failed);
    let diag = failed.current_diagnostic.unwrap();
    assert_eq!(diag.code, "download.integrity_failed");
    assert!(diag.message.contains("Repr-Digest"), "{}", diag.message);
    assert_no_partial_leftovers(temp.path(), &failed.task_id, "app.apk");

    // Content-MD5 mismatch rejected
    let temp_md5 = tempfile::tempdir().unwrap();
    let mut rt_md5 = GetterRuntime::new();
    let action_md5 = rt_md5.issue_action(make_plan(
        "https://example.invalid/app.apk",
        "app.apk",
        None,
        None,
    ));
    let transport_md5 = MockTransport {
        responses: BTreeMap::from([(
            "https://example.invalid/app.apk".to_owned(),
            Ok(MockResponse {
                bytes: wrong_apk.clone(),
                info: RuntimeDownloadResponseInfo {
                    status: 200,
                    content_length: Some(wrong_apk.len() as u64),
                    content_md5: Some(md5_b64(&apk)),
                    transport_security: DownloadTransportSecurity::Https,
                    ..RuntimeDownloadResponseInfo::default()
                },
            }),
        )]),
        requests: RefCell::new(Vec::new()),
    };
    let failed_md5 = submit_action_and_download(
        &mut rt_md5,
        temp_md5.path(),
        &action_md5.action_id,
        &transport_md5,
    )
    .unwrap();
    assert_eq!(failed_md5.status, RuntimeTaskStatus::Failed);
    let diag_md5 = failed_md5.current_diagnostic.unwrap();
    assert_eq!(diag_md5.code, "download.integrity_failed");
    assert!(
        diag_md5.message.contains("Content-MD5"),
        "{}",
        diag_md5.message
    );
    assert_no_partial_leftovers(temp_md5.path(), &failed_md5.task_id, "app.apk");

    // Truncated Content-Length on HTTP 200 (declared 2000 bytes, only 100 delivered) -> rejected!
    let temp_trunc = tempfile::tempdir().unwrap();
    let mut rt_trunc = GetterRuntime::new();
    let action_trunc = rt_trunc.issue_action(make_plan(
        "https://example.invalid/payload.bin",
        "payload.bin",
        None,
        None,
    ));
    let transport_trunc = MockTransport {
        responses: BTreeMap::from([(
            "https://example.invalid/payload.bin".to_owned(),
            Ok(MockResponse {
                bytes: vec![b'A'; 100],
                info: RuntimeDownloadResponseInfo {
                    status: 200,
                    content_length: Some(2000),
                    transport_security: DownloadTransportSecurity::Https,
                    ..RuntimeDownloadResponseInfo::default()
                },
            }),
        )]),
        requests: RefCell::new(Vec::new()),
    };
    let failed_trunc = submit_action_and_download(
        &mut rt_trunc,
        temp_trunc.path(),
        &action_trunc.action_id,
        &transport_trunc,
    )
    .unwrap();
    assert_eq!(failed_trunc.status, RuntimeTaskStatus::Failed);
    let diag_trunc = failed_trunc.current_diagnostic.unwrap();
    assert_eq!(diag_trunc.code, "download.integrity_failed");
    assert!(
        diag_trunc.message.contains("100 of 2000"),
        "{}",
        diag_trunc.message
    );
    assert_no_partial_leftovers(temp_trunc.path(), &failed_trunc.task_id, "payload.bin");
}

#[test]
fn layer2_rejects_html_empty_and_corrupt_archives_and_accepts_valid_formats() {
    let dir = tempfile::tempdir().unwrap();
    let ok_headers = HttpIntegrityHeaders {
        status: 200,
        ..HttpIntegrityHeaders::default()
    };

    // 1. HTML error page disguised as .apk -> rejected
    let html_path = dir.path().join("fake.apk");
    fs::write(
        &html_path,
        b"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>",
    )
    .unwrap();
    let err = verify_downloaded_file(&html_path, "app.apk", &ok_headers, None).unwrap_err();
    assert!(err.contains("HTML/XML"), "{err}");

    // 2. Empty file -> rejected
    let empty_path = dir.path().join("empty.bin");
    fs::write(&empty_path, b"").unwrap();
    let err = verify_downloaded_file(&empty_path, "empty.bin", &ok_headers, None).unwrap_err();
    assert!(err.contains("empty"), "{err}");

    // 3. Truncated/corrupt .apk -> rejected
    let bad_apk = dir.path().join("bad.apk");
    fs::write(&bad_apk, b"PK\x03\x04truncated-garbage-no-eocd").unwrap();
    let err = verify_downloaded_file(&bad_apk, "bad.apk", &ok_headers, None).unwrap_err();
    assert!(err.contains("corrupt or truncated"), "{err}");

    // 4. Valid ZIP missing AndroidManifest.xml named .apk -> rejected
    let no_manifest = dir.path().join("nomanifest.apk");
    fs::write(&no_manifest, valid_zip_without_manifest(b"hello")).unwrap();
    let err = verify_downloaded_file(&no_manifest, "app.apk", &ok_headers, None).unwrap_err();
    assert!(err.contains("AndroidManifest.xml"), "{err}");

    // 5. Same valid ZIP named .zip -> accepted!
    assert!(verify_downloaded_file(&no_manifest, "archive.zip", &ok_headers, None).is_ok());

    // 6. Valid APK -> accepted!
    let good_apk = dir.path().join("good.apk");
    fs::write(&good_apk, valid_apk(b"dex")).unwrap();
    assert!(verify_downloaded_file(&good_apk, "app.apk", &ok_headers, None).is_ok());

    // 7. Valid AppImage & EXE & GZ & XZ -> accepted; invalid/truncated -> rejected!
    let appimage = dir.path().join("tool.AppImage");
    fs::write(&appimage, valid_appimage()).unwrap();
    assert!(verify_downloaded_file(&appimage, "tool.AppImage", &ok_headers, None).is_ok());
    fs::write(&appimage, b"not-an-elf").unwrap();
    assert!(verify_downloaded_file(&appimage, "tool.AppImage", &ok_headers, None).is_err());

    let exe = dir.path().join("setup.exe");
    fs::write(&exe, valid_exe()).unwrap();
    assert!(verify_downloaded_file(&exe, "setup.exe", &ok_headers, None).is_ok());
    fs::write(&exe, b"not-a-pe").unwrap();
    assert!(verify_downloaded_file(&exe, "setup.exe", &ok_headers, None).is_err());

    let gz = dir.path().join("pkg.tar.gz");
    fs::write(&gz, valid_gz()).unwrap();
    assert!(verify_downloaded_file(&gz, "pkg.tar.gz", &ok_headers, None).is_ok());
    fs::write(&gz, b"bad").unwrap();
    assert!(verify_downloaded_file(&gz, "pkg.tar.gz", &ok_headers, None).is_err());

    let xz = dir.path().join("pkg.tar.xz");
    fs::write(&xz, valid_xz()).unwrap();
    assert!(verify_downloaded_file(&xz, "pkg.tar.xz", &ok_headers, None).is_ok());
    let mut trunc_xz = valid_xz();
    trunc_xz.truncate(40); // removes YZ footer
    fs::write(&xz, &trunc_xz).unwrap();
    let err = verify_downloaded_file(&xz, "pkg.tar.xz", &ok_headers, None).unwrap_err();
    assert!(err.contains("truncated"), "{err}");
}

#[test]
fn layer3_html_mirror_is_quarantined_and_falls_back_cleanly_to_origin() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("etc/portage")).unwrap();
    fs::write(
        temp.path().join("etc/portage/mirrors"),
        "github https://bad-mirror.example/\n",
    )
    .unwrap();
    getter_operations::permissions::grant(temp.path(), "network:host:bad-mirror.example").unwrap();

    let origin_url = "https://github.com/org/repo/releases/download/v1/app.apk";
    let mirror_url = format!("https://bad-mirror.example/{origin_url}");
    let good_apk = valid_apk(b"clean-origin-apk");

    let mut rt = GetterRuntime::new();
    let action = rt.issue_action(make_plan(origin_url, "app.apk", None, None));
    let transport = MockTransport {
        responses: BTreeMap::from([
            (
                mirror_url.clone(),
                ok_response(b"<html><body>Captive Portal Login</body></html>".to_vec()),
            ),
            (origin_url.to_owned(), ok_response(good_apk.clone())),
        ]),
        requests: RefCell::new(Vec::new()),
    };

    let task =
        submit_action_and_download(&mut rt, temp.path(), &action.action_id, &transport).unwrap();
    assert_eq!(task.status, RuntimeTaskStatus::Completed);
    assert_eq!(
        transport.requests.borrow().as_slice(),
        &[mirror_url, origin_url.to_owned()]
    );
    let downloaded = task.downloaded_file.unwrap();
    assert_eq!(fs::read(&downloaded.local_path).unwrap(), good_apk);
}
