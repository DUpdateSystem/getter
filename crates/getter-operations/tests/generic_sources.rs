use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};

use getter_core::generic_source::{command_permission_id, GenericSourceSpec};
use getter_core::provider_setup::{SecretStore, SecretStoreError};
use getter_core::repository::{PackageDirectoryMetadata, RepositoryPackageDirectoryLayout};
use getter_core::{PackageId, RepositoryId};
use getter_operations::generic_source::{
    evaluate_generic_source, GenericSourceError, GenericSourceHttpResponse,
    GenericSourceHttpTransport, ResolvedHttpRequest,
};
use getter_operations::permissions::{self, PermissionError};
use getter_operations::provider_secrets::{
    host_scoped_secret_ref, register_secret_store_for_data_dir,
};
use serde_json::json;

struct MockTransport {
    responses: BTreeMap<String, GenericSourceHttpResponse>,
    recorded: Mutex<Vec<ResolvedHttpRequest>>,
}

impl MockTransport {
    fn new(responses: Vec<(&str, GenericSourceHttpResponse)>) -> Self {
        Self {
            responses: responses
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<ResolvedHttpRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl GenericSourceHttpTransport for MockTransport {
    fn send(
        &self,
        request: &ResolvedHttpRequest,
    ) -> Result<GenericSourceHttpResponse, GenericSourceError> {
        self.recorded.lock().unwrap().push(request.clone());
        self.responses
            .get(&request.url)
            .cloned()
            .ok_or_else(|| GenericSourceError::Http {
                url: request.url.clone(),
                detail: "no mock response registered".to_owned(),
            })
    }
}

struct MapSecretStore {
    entries: Mutex<BTreeMap<String, String>>,
}

impl MapSecretStore {
    fn new(entries: Vec<(&str, &str)>) -> Self {
        Self {
            entries: Mutex::new(
                entries
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
            ),
        }
    }
}

impl SecretStore for MapSecretStore {
    fn get_for_host(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        Ok(self.entries.lock().unwrap().get(key).cloned())
    }

    fn put(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        self.entries
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<bool, SecretStoreError> {
        Ok(self.entries.lock().unwrap().remove(key).is_some())
    }

    fn has(&self, key: &str) -> Result<bool, SecretStoreError> {
        Ok(self.entries.lock().unwrap().contains_key(key))
    }
}

fn sample_metadata(source_json: serde_json::Value) -> PackageDirectoryMetadata {
    let raw = json!({
        "type": "generic",
        "generic": { "id": "demo-app" },
        "display_name": "Demo App",
        "source": source_json,
    });
    serde_json::from_value(raw).expect("valid PackageDirectoryMetadata with generic source")
}

#[test]
fn metadata_jsonc_without_lua_script_loads_in_repository_layout() {
    let temp = tempfile::tempdir().unwrap();
    let pkg_dir = temp.path().join("generic").join("demo");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{
            // Declarative source with no .lua file at all
            "type": "generic",
            "generic": { "id": "demo" },
            "display_name": "Declarative Demo",
            "source": {
                "type": "regex",
                "url": "https://example.com/downloads",
                "regex": "demo-([0-9]+\\.[0-9]+\\.[0-9]+)\\.tar\\.gz"
            }
        }"#,
    )
    .unwrap();

    let layout = RepositoryPackageDirectoryLayout::load_configured(temp.path()).unwrap();
    let pkg_id: PackageId = "generic/demo".parse().unwrap();
    let pkg = layout.package(&pkg_id).expect("package discovered");
    assert!(pkg.version_scripts.is_empty());
    let meta = layout.package_metadata(pkg).unwrap();
    assert!(matches!(meta.source, Some(GenericSourceSpec::Regex { .. })));
}

#[test]
fn regex_source_filters_sorts_and_templates_artifacts() {
    let meta = sample_metadata(json!({
        "type": "regex",
        "url": "https://downloads.example.com/tool/",
        "regex": r"tool-v([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?)\.tar\.gz",
        "include_prereleases": false,
        "artifact_url_template": "https://downloads.example.com/tool/tool-v{version}.tar.gz"
    }));
    let spec = meta.source.as_ref().unwrap();
    let transport = MockTransport::new(vec![(
        "https://downloads.example.com/tool/",
        GenericSourceHttpResponse {
            status: 200,
            headers: vec![],
            body: br#"
                <a href="tool-v1.9.0.tar.gz">1.9.0</a>
                <a href="tool-v1.10.2.tar.gz">1.10.2</a>
                <a href="tool-v2.0.0-rc.1.tar.gz">2.0.0-rc.1</a>
                <a href="tool-v1.10.2.tar.gz">duplicate</a>
            "#
            .to_vec(),
        },
    )]);

    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &meta,
        spec,
        &transport,
    )
    .unwrap();

    let versions: Vec<&str> = pkg.updates.iter().map(|u| u.version.as_str()).collect();
    assert_eq!(versions, vec!["1.10.2", "1.9.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://downloads.example.com/tool/tool-v1.10.2.tar.gz"
    );
}

#[test]
fn http_header_source_uses_head_without_redirects_by_default() {
    let meta = sample_metadata(json!({
        "type": "http_header",
        "url": "https://example.com/latest",
        "regex": r"v([0-9]+\.[0-9]+\.[0-9]+)"
    }));
    let spec = meta.source.as_ref().unwrap();
    let transport = MockTransport::new(vec![(
        "https://example.com/latest",
        GenericSourceHttpResponse {
            status: 302,
            headers: vec![(
                "Location".to_owned(),
                "https://cdn.example.com/releases/app-v3.4.5-linux.tar.gz".to_owned(),
            )],
            body: Vec::new(),
        },
    )]);

    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &meta,
        spec,
        &transport,
    )
    .unwrap();

    let reqs = transport.recorded();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "HEAD");
    assert!(!reqs[0].follow_redirects);
    assert_eq!(pkg.updates.len(), 1);
    assert_eq!(pkg.updates[0].version, "3.4.5");
}

#[test]
fn html_source_supports_css_selectors_html5_xpath_and_raw_xml_xpath() {
    let html_fixture = r#"<!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Releases</title></head>
      <body>
        <ul class="releases">
          <li><a class="dl" href="/files/app-2.1.0.zip">Release 2.1.0</a><br></li>
          <li><a class="dl" href="/files/app-2.3.1.zip">Release 2.3.1</a><img src="x.png"></li>
          <li><a class="dl" href="/files/app-3.0.0-beta.1.zip">Release 3.0.0-beta.1</a></li>
        </ul>
      </body>
    </html>"#;

    let transport = MockTransport::new(vec![
        (
            "https://example.com/releases.html",
            GenericSourceHttpResponse {
                status: 200,
                headers: vec![],
                body: html_fixture.as_bytes().to_vec(),
            },
        ),
        (
            "https://example.com/feed.xml",
            GenericSourceHttpResponse {
                status: 200,
                headers: vec![],
                body: br#"<?xml version="1.0" encoding="UTF-8"?>
                    <releases>
                      <release><version>4.0.1</version></release>
                      <release><version>4.2.0</version></release>
                    </releases>"#
                    .to_vec(),
            },
        ),
    ]);

    // 1. CSS selector on href attribute + regex
    let css_meta = sample_metadata(json!({
        "type": "html",
        "url": "https://example.com/releases.html",
        "css": "ul.releases a.dl",
        "attribute": "href",
        "regex": r"app-([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?)\.zip"
    }));
    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let css_pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &css_meta,
        css_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();
    let css_versions: Vec<&str> = css_pkg.updates.iter().map(|u| u.version.as_str()).collect();
    assert_eq!(css_versions, vec!["2.3.1", "2.1.0"]);

    // 2. XPath on messy HTML5 (unclosed <meta>, <br>, <img>)
    let html_xpath_meta = sample_metadata(json!({
        "type": "html",
        "url": "https://example.com/releases.html",
        "xpath": "//ul[@class='releases']/li/a",
        "regex": r"Release ([0-9]+\.[0-9]+\.[0-9]+)",
        "include_prereleases": true
    }));
    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let xpath_pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &html_xpath_meta,
        html_xpath_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();
    let xpath_versions: Vec<&str> = xpath_pkg
        .updates
        .iter()
        .map(|u| u.version.as_str())
        .collect();
    assert_eq!(xpath_versions, vec!["3.0.0", "2.3.1", "2.1.0"]);

    // 3. XPath on raw XML (is_xml: true)
    let xml_xpath_meta = sample_metadata(json!({
        "type": "html",
        "url": "https://example.com/feed.xml",
        "xpath": "//release/version",
        "is_xml": true
    }));
    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let xml_pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &xml_xpath_meta,
        xml_xpath_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();
    let xml_versions: Vec<&str> = xml_pkg.updates.iter().map(|u| u.version.as_str()).collect();
    assert_eq!(xml_versions, vec!["4.2.0", "4.0.1"]);
}

#[test]
fn jq_source_evaluates_jaq_filter_and_orders_versions() {
    let meta = sample_metadata(json!({
        "type": "jq",
        "url": "https://api.example.com/v1/releases.json",
        "filter": "[.items[] | select(.draft == false) | .tag]",
        "prefix": "v"
    }));
    let transport = MockTransport::new(vec![(
        "https://api.example.com/v1/releases.json",
        GenericSourceHttpResponse {
            status: 200,
            headers: vec![],
            body: br#"{
                "items": [
                    { "tag": "v0.9.5", "draft": false },
                    { "tag": "v0.12.0", "draft": false },
                    { "tag": "v1.0.0", "draft": true },
                    { "tag": "v0.11.3", "draft": false }
                ]
            }"#
            .to_vec(),
        },
    )]);

    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();

    let versions: Vec<&str> = pkg.updates.iter().map(|u| u.version.as_str()).collect();
    assert_eq!(versions, vec!["0.12.0", "0.11.3", "0.9.5"]);
}

#[test]
fn secret_headers_inject_host_scoped_secret_and_reject_wrong_host() {
    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let secret_ref = host_scoped_secret_ref("custom", "api.example.com", "token").unwrap();
    register_secret_store_for_data_dir(
        temp.path(),
        Arc::new(MapSecretStore::new(vec![(
            secret_ref.as_str(),
            "s3cr3t-tok3n",
        )])),
    );

    let transport = MockTransport::new(vec![(
        "https://api.example.com/versions",
        GenericSourceHttpResponse {
            status: 200,
            headers: vec![],
            body: br#"["1.2.3"]"#.to_vec(),
        },
    )]);

    // Matching host succeeds and injects Authorization header
    let ok_meta = sample_metadata(json!({
        "type": "jq",
        "url": "https://api.example.com/versions",
        "filter": ".[]",
        "secret_headers": {
            "Authorization": {
                "secret_ref": secret_ref,
                "prefix": "Bearer "
            }
        }
    }));
    let pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &ok_meta,
        ok_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();
    assert_eq!(pkg.updates[0].version, "1.2.3");
    let reqs = transport.recorded();
    assert_eq!(
        reqs[0]
            .secret_headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer s3cr3t-tok3n")
    );
    assert!(!reqs[0].headers.contains_key("Authorization"));

    // Mismatched host is rejected before any HTTP request is sent
    let bad_meta = sample_metadata(json!({
        "type": "jq",
        "url": "https://evil.example.org/versions",
        "filter": ".[]",
        "secret_headers": {
            "Authorization": {
                "secret_ref": secret_ref,
                "prefix": "Bearer "
            }
        }
    }));
    let err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &bad_meta,
        bad_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(matches!(err, GenericSourceError::SecretHostMismatch { .. }));
}

#[test]
fn command_source_enforces_explicit_local_grant_no_shell_timeout_and_output_cap() {
    let temp = tempfile::tempdir().unwrap();
    let repo_root = temp.path().join("repo").join("local");
    let pkg_dir = repo_root.join("generic").join("cmd-demo");
    fs::create_dir_all(&pkg_dir).unwrap();

    // Pass shell metacharacters as an argument; with use_shell=false they MUST NOT be interpreted.
    let args = vec!["1.2.3 $(echo INJECTED)".to_owned()];
    let cmd_id = command_permission_id("/bin/echo", &args, false, None);
    let meta = sample_metadata(json!({
        "type": "command",
        "program": "/bin/echo",
        "args": args,
    }));
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        serde_json::to_string_pretty(&meta).unwrap(),
    )
    .unwrap();

    let transport = MockTransport::new(vec![]);

    // 1. Denied without explicit grant
    let err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        GenericSourceError::Permission(PermissionError::Required(_))
    ));

    // 2. Remote JSON-RPC permissions.grant MUST reject command:*
    let rpc_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "permissions.grant",
        "params": { "id": cmd_id }
    })
    .to_string();
    let rpc_resp: serde_json::Value =
        serde_json::from_str(&permissions::handle_json_rpc(temp.path(), &rpc_req)).unwrap();
    assert_eq!(rpc_resp["error"]["code"], -32002);

    // 3. grant_all_pending MUST skip command:* even when pending
    let _ = permissions::grant_all_pending(temp.path()).unwrap();
    let still_denied = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    );
    assert!(matches!(
        still_denied,
        Err(GenericSourceError::Permission(PermissionError::Required(_)))
    ));

    // 4. Explicit local grant allows execution, and no shell interprets $(echo INJECTED)
    permissions::grant(temp.path(), &cmd_id).unwrap();
    let pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();
    assert_eq!(pkg.updates.len(), 1);
    assert_eq!(pkg.updates[0].version, "1.2.3 $(echo INJECTED)");

    // 5. Timeout enforcement
    let sleep_args = vec!["5".to_owned()];
    let sleep_id = command_permission_id("/bin/sleep", &sleep_args, false, None);
    permissions::grant(temp.path(), &sleep_id).unwrap();
    let timeout_meta = sample_metadata(json!({
        "type": "command",
        "program": "/bin/sleep",
        "args": sleep_args,
        "timeout_secs": 1
    }));
    let timeout_err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-timeout".parse().unwrap(),
        &timeout_meta,
        timeout_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(matches!(
        timeout_err,
        GenericSourceError::CommandTimeout { timeout_secs: 1 }
    ));

    // 6. Output cap enforcement
    let seq_args = vec!["1".to_owned(), "2000".to_owned()];
    let seq_id = command_permission_id("/usr/bin/seq", &seq_args, false, None);
    permissions::grant(temp.path(), &seq_id).unwrap();
    let cap_meta = sample_metadata(json!({
        "type": "command",
        "program": "/usr/bin/seq",
        "args": seq_args,
        "max_output_bytes": 64
    }));
    let cap_err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-cap".parse().unwrap(),
        &cap_meta,
        cap_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(matches!(
        cap_err,
        GenericSourceError::CommandOutputLimit { limit_bytes: 64 }
    ));
}

#[test]
fn non_host_scoped_secret_ref_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    register_secret_store_for_data_dir(
        temp.path(),
        Arc::new(MapSecretStore::new(vec![("custom.global_token", "leaked")])),
    );
    let transport = MockTransport::new(vec![]);
    let meta = sample_metadata(json!({
        "type": "jq",
        "url": "https://api.example.com/versions",
        "filter": ".[]",
        "secret_headers": {
            "Authorization": {
                "secret_ref": "custom.global_token",
                "prefix": "Bearer "
            }
        }
    }));
    let err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        GenericSourceError::SecretNotHostScoped { .. }
    ));
}

#[test]
fn secret_headers_are_dropped_on_cross_origin_redirect() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "network:host:127.0.0.1").unwrap();
    let secret_ref = host_scoped_secret_ref("custom", "127.0.0.1", "token").unwrap();
    register_secret_store_for_data_dir(
        temp.path(),
        Arc::new(MapSecretStore::new(vec![(
            secret_ref.as_str(),
            "top-secret-value",
        )])),
    );

    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_received = Arc::new(Mutex::new(String::new()));
    let target_received_bg = Arc::clone(&target_received);
    let target_handle = std::thread::spawn(move || {
        let (mut stream, _) = target_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        *target_received_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = r#"["2.0.0"]"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_received = Arc::new(Mutex::new(String::new()));
    let origin_received_bg = Arc::clone(&origin_received);
    let origin_handle = std::thread::spawn(move || {
        let (mut stream, _) = origin_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        *origin_received_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/versions\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            target_addr
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    let meta = sample_metadata(json!({
        "type": "jq",
        "url": format!("http://{}/start", origin_addr),
        "filter": ".[]",
        "secret_headers": {
            "Authorization": {
                "secret_ref": secret_ref,
                "prefix": "Bearer "
            }
        }
    }));

    let transport =
        getter_operations::generic_source::UreqGenericSourceHttpTransport::with_data_dir(
            temp.path(),
        );
    let pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();

    origin_handle.join().unwrap();
    target_handle.join().unwrap();

    assert_eq!(pkg.updates[0].version, "2.0.0");
    let origin_req = origin_received.lock().unwrap().to_ascii_lowercase();
    let target_req = target_received.lock().unwrap().to_ascii_lowercase();
    assert!(
        origin_req.contains("authorization: bearer top-secret-value"),
        "origin must receive secret header: {origin_req}"
    );
    assert!(
        !target_req.contains("top-secret-value") && !target_req.contains("authorization:"),
        "cross-origin redirect target MUST NOT receive secret header: {target_req}"
    );
}

#[test]
fn command_source_rejects_relative_program_and_working_dir() {
    let temp = tempfile::tempdir().unwrap();
    let transport = MockTransport::new(vec![]);
    let rel_meta = sample_metadata(json!({
        "type": "command",
        "program": "./echo",
        "args": ["1.0.0"]
    }));
    let rel_id = command_permission_id("./echo", &["1.0.0".to_owned()], false, None);
    permissions::grant(temp.path(), &rel_id).unwrap();
    let err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-rel".parse().unwrap(),
        &rel_meta,
        rel_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(
        matches!(err, GenericSourceError::CommandRejected { .. }),
        "{err:?}"
    );

    let dir_meta = sample_metadata(json!({
        "type": "command",
        "program": "/bin/echo",
        "args": ["1.0.0"],
        "working_dir": "relative"
    }));
    let dir_id = command_permission_id("/bin/echo", &["1.0.0".to_owned()], false, Some("relative"));
    permissions::grant(temp.path(), &dir_id).unwrap();
    let err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-dir".parse().unwrap(),
        &dir_meta,
        dir_meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(
        matches!(err, GenericSourceError::CommandRejected { .. }),
        "{err:?}"
    );
}

#[test]
fn command_timeout_kills_shell_process_group() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("survivor");
    let script = format!("sleep 30 & echo $! > {}; wait", marker.display());
    let id = command_permission_id(&script, &[], true, None);
    permissions::grant(temp.path(), &id).unwrap();
    let meta = sample_metadata(json!({
        "type": "command",
        "program": script,
        "use_shell": true,
        "timeout_secs": 1
    }));
    let transport = MockTransport::new(vec![]);
    let err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/cmd-tree".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(
        matches!(err, GenericSourceError::CommandTimeout { .. }),
        "{err:?}"
    );
    let pid = fs::read_to_string(&marker).unwrap().trim().to_owned();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
    assert!(!alive, "background child {pid} survived timeout");
}

#[test]
fn jq_source_rejects_env_builtin() {
    let temp = tempfile::tempdir().unwrap();
    permissions::grant(temp.path(), "allow_free_network").unwrap();
    let transport = MockTransport::new(vec![(
        "https://api.example.com/versions",
        GenericSourceHttpResponse {
            status: 200,
            headers: vec![],
            body: br#"{"v":"1.0.0"}"#.to_vec(),
        },
    )]);
    let meta = sample_metadata(json!({
        "type": "jq",
        "url": "https://api.example.com/versions",
        "filter": "env.PATH"
    }));
    for filter in ["env.PATH", "$ENV.PATH", "$ENV | keys", "env"] {
        let meta = sample_metadata(json!({
            "type": "jq",
            "url": "https://api.example.com/versions",
            "filter": filter
        }));
        let err = evaluate_generic_source(
            Some(temp.path()),
            &RepositoryId::new("local").unwrap(),
            &"generic/jq-env".parse().unwrap(),
            &meta,
            meta.source.as_ref().unwrap(),
            &transport,
        )
        .unwrap_err();
        assert!(
            matches!(err, GenericSourceError::Jq(_)),
            "{filter}: {err:?}"
        );
    }
    let _ = meta;
}

#[test]
fn generic_http_source_requires_network_host_grant() {
    let temp = tempfile::tempdir().unwrap();
    let transport = MockTransport::new(vec![(
        "https://api.example.com/versions",
        GenericSourceHttpResponse {
            status: 200,
            headers: vec![],
            body: br#"["1.0.0"]"#.to_vec(),
        },
    )]);
    let meta = sample_metadata(json!({
        "type": "jq",
        "url": "https://api.example.com/versions",
        "filter": ".[]"
    }));
    let err = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/net".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap_err();
    assert!(matches!(err, GenericSourceError::Permission(_)), "{err:?}");
}

#[test]
fn loopback_generic_http_source_requires_network_grant() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let body = r#"["1.0.0"]"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let meta = sample_metadata(json!({
        "type": "jq",
        "url": format!("http://{addr}/versions"),
        "filter": ".[]"
    }));
    let transport =
        getter_operations::generic_source::UreqGenericSourceHttpTransport::with_data_dir(
            temp.path(),
        );
    let denied = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    );
    assert!(matches!(
        denied,
        Err(GenericSourceError::Permission(PermissionError::Required(_)))
    ));

    permissions::grant(temp.path(), "network:host:127.0.0.1").unwrap();
    let pkg = evaluate_generic_source(
        Some(temp.path()),
        &RepositoryId::new("local").unwrap(),
        &"generic/demo".parse().unwrap(),
        &meta,
        meta.source.as_ref().unwrap(),
        &transport,
    )
    .unwrap();
    handle.join().unwrap();
    assert_eq!(pkg.updates[0].version, "1.0.0");
}
