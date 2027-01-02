#![cfg(feature = "lua")]

use getter_core::autogen::{InstalledInventory, InstalledInventoryItem};
use getter_core::runtime::GetterRuntime;
use getter_core::{PackageId, RepositoryId, RepositoryPriority};
use getter_operations::app::check_app;
use getter_operations::config::load_runtime_effective_config;
use getter_operations::credentials_registry::{self, CredentialKind, UpsertCredentialInput};
use getter_operations::download::{
    expand_download_urls_for_artifact, RuntimeDownloadResponseInfo, RuntimeDownloadSink,
    RuntimeDownloadTransport, RuntimeDownloadTransportRequest, UreqRuntimeDownloadTransport,
};
use getter_operations::perforce::{
    self, build_perforce_download_url, parse_perforce_download_url, PerforceBackend,
    PerforceConnectionConfig, PerforceQuerySpec, PerforceTrackMode, PerforceTransportMode,
    SwarmHttpBackend, PERFORCE_FILE_URL_PREFIX,
};
use getter_operations::permissions::grant;
use getter_operations::provider_instances::{self, PerforceInstanceOptions};
use getter_operations::text_state_store;
use getter_storage::{StoredPackageResolution, TrackedPackageUpsert};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

fn rpc(data_dir: &Path, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();
    let resp = getter_operations::handle_json_rpc_at(data_dir, &req);
    serde_json::from_str(&resp).expect("valid JSON-RPC response")
}

struct VecSink {
    bytes: Vec<u8>,
    total: Option<u64>,
}

impl VecSink {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            total: None,
        }
    }
}

impl RuntimeDownloadSink for VecSink {
    fn begin_response(&mut self, _info: &RuntimeDownloadResponseInfo) -> Result<(), String> {
        Ok(())
    }
    fn set_total_bytes(&mut self, total: Option<u64>) -> Result<(), String> {
        self.total = total;
        Ok(())
    }
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }
    fn is_canceled(&mut self) -> bool {
        false
    }
}

fn register_test_package(data_dir: &Path, pkg_id_str: &str, lua_script: &str) -> PackageId {
    let repo_id = RepositoryId::new("autogen").unwrap();
    let repo_dir = data_dir.join("repo").join("autogen");
    let pkg_dir = repo_dir.join(pkg_id_str);
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{ "type": "android:app", "display_name": "Internal Tool", "android": { "package_name": "com.example.p4tool" }, "lua": { "9999.lua": { "permission": [] } } }"#,
    )
    .unwrap();
    fs::write(pkg_dir.join("9999.lua"), lua_script).unwrap();
    text_state_store::upsert_repository(
        data_dir,
        &repo_id,
        Some(&repo_dir),
        Some(RepositoryPriority::new(10)),
        None,
        false,
    )
    .unwrap();
    let pkg_id: PackageId = pkg_id_str.parse().unwrap();
    text_state_store::upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: pkg_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: Some(repo_id),
            package_resolution: StoredPackageResolution::GenerateLocalPackage,
        },
    )
    .unwrap();
    pkg_id
}

#[test]
fn provider_instances_perforce_and_git_forge_backward_compat() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path();

    let gl = provider_instances::add_instance(
        data_dir,
        "gitlab",
        "Corp GitLab",
        "https://git.corp.example",
        Some("corp"),
    )
    .unwrap();
    let gl_json = serde_json::to_value(&gl).unwrap();
    assert!(gl_json.get("p4port").is_none());
    assert!(gl_json.get("swarm_url").is_none());
    assert!(gl_json.get("unicode_server").is_none());

    let add_res = rpc(
        data_dir,
        "provider.instances.add",
        json!({
            "provider_id": "perforce",
            "label": "Game Studio P4",
            "slug": "studio",
            "p4port": "ssl:p4.studio.example:1666",
            "swarm_url": "https://swarm.studio.example",
            "username": "builder",
            "unicode_server": true,
            "client": "ws_readonly",
            "ssl_fingerprint": "AA:BB:CC:DD"
        }),
    );
    let inst = &add_res["result"]["instance"];
    assert_eq!(inst["id"], "perforce:studio");
    assert_eq!(inst["provider_id"], "perforce");
    assert_eq!(inst["p4port"], "ssl:p4.studio.example:1666");
    assert_eq!(inst["swarm_url"], "https://swarm.studio.example");
    assert_eq!(inst["unicode_server"], true);

    let bad_res = rpc(
        data_dir,
        "provider.instances.add",
        json!({
            "provider_id": "perforce",
            "label": "Bad",
            "p4port": "rsh:ssh evil p4d -i"
        }),
    );
    assert!(bad_res.get("error").is_some());

    assert!(provider_instances::add_perforce_instance(
        data_dir,
        "Empty",
        None,
        PerforceInstanceOptions::default()
    )
    .is_err());
}

#[test]
fn credentials_exact_source_binding_excludes_all_wildcard() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path();

    let mut wildcard_secrets = BTreeMap::new();
    wildcard_secrets.insert("token".to_owned(), "wildcard-gh-token".to_owned());
    credentials_registry::upsert_credential(
        data_dir,
        UpsertCredentialInput {
            id: None,
            kind: CredentialKind::Pat,
            label: "Global Token".to_owned(),
            source_ids: vec!["all".to_owned()],
            repo_regex: None,
            username_hint: Some("globaluser".to_owned()),
            secrets: wildcard_secrets,
        },
    )
    .unwrap();

    assert!(
        credentials_registry::resolve_exact_source_secret(data_dir, "perforce:studio").is_none()
    );

    let mut p4_secrets = BTreeMap::new();
    p4_secrets.insert("ticket".to_owned(), "P4TICKET_SECRET_123".to_owned());
    credentials_registry::upsert_credential(
        data_dir,
        UpsertCredentialInput {
            id: None,
            kind: CredentialKind::Pat,
            label: "Studio P4 Ticket".to_owned(),
            source_ids: vec!["perforce:studio".to_owned()],
            repo_regex: None,
            username_hint: Some("p4user".to_owned()),
            secrets: p4_secrets,
        },
    )
    .unwrap();

    let resolved = credentials_registry::resolve_exact_source_secret(data_dir, "perforce:studio")
        .expect("exact binding must resolve");
    assert_eq!(resolved.1, "P4TICKET_SECRET_123");
    assert_eq!(resolved.2.as_deref(), Some("p4user"));
    assert!(
        credentials_registry::resolve_exact_source_secret(data_dir, "perforce:other").is_none()
    );
}

#[test]
fn getter_p4_urls_skip_public_mirrors() {
    let dir = tempfile::tempdir().unwrap();
    let url = build_perforce_download_url(
        "perforce:studio",
        "//depot/main/app.bin",
        "#42",
        false,
        PerforceTransportMode::Auto,
        Some("app.bin"),
    )
    .unwrap();
    let mut cfg = load_runtime_effective_config(dir.path()).unwrap();
    cfg.gentoo_mirrors = vec!["https://mirror.example.org/distfiles".to_owned()];
    let expanded = expand_download_urls_for_artifact(&url, Some("app.bin"), &cfg);
    assert_eq!(expanded, vec![url]);
}

#[test]
fn swarm_http_backend_and_cross_origin_redirect_credential_guard() {
    let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cdn_addr = cdn_listener.local_addr().unwrap();
    let cdn_saw_auth = Arc::new(Mutex::new(false));
    let cdn_saw_auth_bg = Arc::clone(&cdn_saw_auth);
    let cdn_handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = cdn_listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            if req_text.contains("authorization:") {
                *cdn_saw_auth_bg.lock().unwrap() = true;
            }
            let body = b"BINARY_PAYLOAD_FROM_CDN";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(body);
        }
    });

    let swarm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let swarm_addr = swarm_listener.local_addr().unwrap();
    let swarm_saw_auth = Arc::new(Mutex::new(false));
    let swarm_saw_auth_bg = Arc::clone(&swarm_saw_auth);
    let cdn_url = format!("http://{cdn_addr}/artifact.bin");
    let swarm_handle = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut stream, _)) = swarm_listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            if req_text
                .to_ascii_lowercase()
                .contains("authorization: basic ")
            {
                *swarm_saw_auth_bg.lock().unwrap() = true;
            }
            let first_line = req_text.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            if path.starts_with("/api/v11/projects") {
                let body = r#"{"data":{"projects":[{"id":"proj1","name":"Proj 1"}]}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if path.starts_with("/api/v11/files/") && path.contains("version=") {
                let body = json!({
                    "data": {
                        "file": {
                            "headRev": 5,
                            "contentLink": "/redirect-to-cdn"
                        }
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if path.starts_with("/redirect-to-cdn") {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {cdn_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if path.starts_with("/api/v11/files/") {
                let body = r#"{"data":{"file":{"headRev":5,"headChange":123,"headAction":"edit","fileSize":23}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        }
    });

    let cfg = PerforceConnectionConfig {
        source_id: Some("perforce:swarmtest".to_owned()),
        swarm_url: Some(format!("http://{swarm_addr}")),
        username: Some("alice".to_owned()),
        transport: PerforceTransportMode::Swarm,
        ..Default::default()
    };
    let backend = SwarmHttpBackend::new(&cfg, Some("secret-ticket".to_owned())).unwrap();

    let conn = backend.test_connection().unwrap();
    assert!(conn.ok);
    assert_eq!(conn.transport_used, "swarm");
    assert!(conn.authenticated);

    let cands = backend
        .list_candidates(&PerforceQuerySpec {
            mode: PerforceTrackMode::File,
            depot_path: Some("//depot/main/app.bin".to_owned()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].version, "#5 (CL 123)");

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("app.bin");
    let meta = backend
        .download_to_file("//depot/main/app.bin", "#5", false, &dest)
        .unwrap();
    assert_eq!(meta.bytes, b"BINARY_PAYLOAD_FROM_CDN".len() as u64);
    assert_eq!(fs::read(&dest).unwrap(), b"BINARY_PAYLOAD_FROM_CDN");

    let _ = swarm_handle.join();
    let _ = cdn_handle.join();

    assert!(*swarm_saw_auth.lock().unwrap());
    assert!(!*cdn_saw_auth.lock().unwrap());
}

#[cfg(unix)]
#[test]
fn p4_cli_backend_and_lua_class_and_rpcs_end_to_end() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path();

    let mock_p4 = data_dir.join("mock_p4.sh");
    let env_log = data_dir.join("mock_p4_env.log");
    let script = format!(
        r#"#!/bin/sh
echo "ARGS=$* P4PORT=$P4PORT P4CHARSET=$P4CHARSET P4PASSWD=$P4PASSWD" >> "{}"
while [ "$1" = "-Mj" ] || [ "$1" = "-z" ]; do
  if [ "$1" = "-z" ]; then shift 2; else shift 1; fi
done
cmd="$1"
shift
case "$cmd" in
  info)
    echo '{{"code":"stat","serverAddress":"127.0.0.1:1666","serverVersion":"P4D/LINUX26X86_64/2025.2","userName":"alice"}}'
    ;;
  fstat)
    echo '{{"code":"stat","depotFile":"//depot/main/tools/app.bin","headRev":"17","headChange":"12345","headAction":"edit","fileSize":"12","digest":"DEADBEEF"}}'
    ;;
  files)
    echo '{{"code":"stat","depotFile":"//depot/main/tools/app.bin","rev":"17","change":"12345","action":"edit","time":"1700000000"}}'
    ;;
  changes)
    echo '{{"code":"stat","change":"12345","time":"1700000000","user":"alice","desc":"Ship v1.5.0"}}'
    ;;
  labels)
    echo '{{"code":"stat","label":"release-1.5.0","Description":"Release 1.5.0","Update":"1700000100"}}'
    ;;
  print)
    if [ "$1" = "-q" ] && [ "$2" = "-o" ]; then
      printf "HELLO_P4_BIN" > "$3"
    else
      echo "1.5.0"
    fi
    ;;
  *)
    echo '{{"code":"error","severity":3,"data":"unexpected command"}}'
    exit 1
    ;;
esac
"#,
        env_log.display()
    );
    fs::write(&mock_p4, script).unwrap();
    let mut perms = fs::metadata(&mock_p4).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_p4, perms).unwrap();

    let inst = provider_instances::add_perforce_instance(
        data_dir,
        "Local Mock P4",
        Some("mock"),
        PerforceInstanceOptions {
            p4port: Some("tcp:127.0.0.1:1666".to_owned()),
            swarm_url: None,
            username: Some("alice".to_owned()),
            unicode_server: Some(true),
            client: None,
            ssl_fingerprint: None,
            p4_path: Some(mock_p4.to_string_lossy().into_owned()),
        },
    )
    .unwrap();
    assert_eq!(inst.id, "perforce:mock");

    let test_res = rpc(
        data_dir,
        "perforce.test_connection",
        json!({ "source_id": "perforce:mock" }),
    );
    assert_eq!(test_res["result"]["ok"], true);
    assert_eq!(test_res["result"]["transport_used"], "p4_cli");

    let prev_res = rpc(
        data_dir,
        "perforce.preview_package",
        json!({
            "source_id": "perforce:mock",
            "mode": "file",
            "depot_path": "//depot/main/tools/app.bin",
            "name": "Internal Tool"
        }),
    );
    assert_eq!(prev_res["result"]["transport_used"], "p4_cli");
    assert_eq!(
        prev_res["result"]["candidates"][0]["version"],
        "#17 (CL 12345)"
    );
    let dl_url = prev_res["result"]["candidates"][0]["download_url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(dl_url.starts_with(PERFORCE_FILE_URL_PREFIX));
    let parsed_dl = parse_perforce_download_url(&dl_url).unwrap().unwrap();
    assert_eq!(parsed_dl.revision_pin, "#17");

    let save_res = rpc(
        data_dir,
        "perforce.save_package",
        json!({
            "source_id": "perforce:mock",
            "mode": "file",
            "depot_path": "//depot/main/tools/app.bin",
            "name": "Internal Tool",
            "add_to_world": false
        }),
    );
    let script_path = save_res["result"]["script_path"].as_str().unwrap();
    let saved_lua = fs::read_to_string(script_path).unwrap();
    assert!(saved_lua.contains("require(\"luaclass.perforce\")"));

    let log_text = fs::read_to_string(&env_log).unwrap();
    assert!(log_text.contains("P4CHARSET=utf8"));
    assert!(!log_text.contains(" -P "));

    // Download via UreqRuntimeDownloadTransport (getter-p4:// pipeline!)
    let transport = UreqRuntimeDownloadTransport::for_data_dir(data_dir).unwrap();
    let mut sink = VecSink::new();
    let info = transport
        .fetch_resumable(
            &RuntimeDownloadTransportRequest { url: &dl_url },
            None,
            &mut sink,
        )
        .unwrap();
    assert_eq!(info.status, 200);
    assert_eq!(sink.bytes, b"HELLO_P4_BIN");

    // Archive zip download via backend
    let backend = perforce::build_backend(
        Some(data_dir),
        &PerforceConnectionConfig {
            source_id: Some("perforce:mock".to_owned()),
            ..Default::default()
        },
    )
    .unwrap();
    let dl_zip = data_dir.join("out.zip");
    let zip_meta = backend
        .download_to_file("//depot/main/tools", "@12345", true, &dl_zip)
        .unwrap();
    assert_eq!(zip_meta.content_type, "application/zip");
    assert!(zip_meta.bytes > 0);

    // Lua luaclass.perforce smoke test via check_app + permission enforcement
    let pkg_id = register_test_package(data_dir, "android/com.example.p4tool", &saved_lua);
    let inventory = InstalledInventory::new(vec![InstalledInventoryItem::AndroidPackage {
        package_name: "com.example.p4tool".to_owned(),
        label: Some("Test".to_owned()),
        version_name: Some("0.0.1".to_owned()),
        version_code: Some(1),
    }]);
    let mut runtime = GetterRuntime::new();
    let denied = check_app(&mut runtime, data_dir, inventory.clone(), &pkg_id);
    assert!(
        denied.is_err(),
        "expected permission error before granting source:perforce"
    );

    grant(data_dir, "source:perforce").unwrap();
    let checked = check_app(&mut runtime, data_dir, inventory, &pkg_id)
        .expect("luaclass.perforce check_app should succeed after grant");
    assert_eq!(
        checked.app.latest_version.as_deref(),
        Some("#17 (CL 12345)")
    );
    assert!(checked.action.is_some());
}
