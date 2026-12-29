//! Tests for HTTP JSON-RPC (`POST /rpc`), trusted-proxy allowlist handling,
//! and minimal static Web UI serving (`web_dir`).

use getter_rpc::{IpAllowlist, RpcServerConfig, RpcServerHandle, RpcServerLimits};
use serde_json::Value;
use std::net::SocketAddr;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_raw(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn split_http(raw: &str) -> (&str, &str) {
    raw.split_once("\r\n\r\n").unwrap_or((raw, ""))
}

#[tokio::test]
async fn web_dir_requires_token() {
    let data_dir = TempDir::new().unwrap();
    let web_dir = TempDir::new().unwrap();
    std::fs::write(web_dir.path().join("index.html"), "<h1>hi</h1>").unwrap();

    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        web_dir: Some(web_dir.path().to_path_buf()),
        token: None,
        ..Default::default()
    };
    let err = RpcServerHandle::start(cfg, data_dir.path().to_path_buf())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("token"),
        "expected token requirement error, got: {err}"
    );
}

#[tokio::test]
async fn http_rpc_requires_bearer_token_and_rejects_oversize_and_no_cors() {
    let data_dir = TempDir::new().unwrap();
    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        token: Some("top-secret-token-123".to_owned()),
        limits: RpcServerLimits {
            max_request_bytes: 512,
            ..Default::default()
        },
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, data_dir.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"world.list","params":{}}"#;

    // 1. Missing Authorization -> 401
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    let (head, _) = split_http(&resp);
    assert!(
        head.starts_with("HTTP/1.1 401"),
        "expected 401, got: {head}"
    );
    assert!(!head
        .to_ascii_lowercase()
        .contains("access-control-allow-origin"));

    // 2. Wrong token -> 401
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 401"));

    // 3. Oversized token (> 256 bytes) -> 401
    let big_token = "a".repeat(300);
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {big_token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 401"));

    // 4. Oversized Content-Length -> 413
    let resp = http_raw(
        addr,
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-token-123\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 413"),
        "expected 413, got: {resp}"
    );

    // 5. Valid Bearer token -> 200 + JSON-RPC result + Cache-Control: no-store + no CORS
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-token-123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    let (head, resp_body) = split_http(&resp);
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "expected 200, got: {head}"
    );
    assert!(head.contains("Cache-Control: no-store"));
    assert!(!head
        .to_ascii_lowercase()
        .contains("access-control-allow-origin"));
    let parsed: Value = serde_json::from_str(resp_body).expect("valid json");
    assert_eq!(parsed["jsonrpc"], "2.0");
    assert_eq!(parsed["id"], 1);
    assert!(parsed["result"]["entries"].is_array());

    handle.shutdown().await;
}

#[tokio::test]
async fn http_rpc_refuses_when_server_has_no_token() {
    let data_dir = TempDir::new().unwrap();
    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        token: None,
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, data_dir.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"world.list","params":{}}"#;
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 401"),
        "expected 401, got: {resp}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn trusted_proxy_xff_enforces_allowlist() {
    let data_dir = TempDir::new().unwrap();
    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        token: Some("proxy-token".to_owned()),
        allowlist: IpAllowlist::parse(true, &["10.0.0.0/24".to_owned()]).unwrap(),
        trusted_proxies: IpAllowlist::parse(true, &["127.0.0.1".to_owned()]).unwrap(),
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, data_dir.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"world.list","params":{}}"#;

    // Allowed client via trusted proxy 127.0.0.1
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.0.0.42\r\nAuthorization: Bearer proxy-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200, got: {resp}"
    );

    // Disallowed client via trusted proxy -> 403
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.9\r\nAuthorization: Bearer proxy-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "expected 403, got: {resp}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn static_web_dir_serves_mime_etag_precompressed_spa_and_blocks_traversal() {
    let data_dir = TempDir::new().unwrap();
    let web_dir = TempDir::new().unwrap();
    std::fs::write(
        web_dir.path().join("index.html"),
        "<!doctype html><title>UPA</title>",
    )
    .unwrap();
    std::fs::write(
        web_dir.path().join("main.dart.deadbeef.js"),
        "console.log('hi');",
    )
    .unwrap();
    std::fs::write(
        web_dir.path().join("main.dart.deadbeef.js.gz"),
        b"fake-gz-bytes",
    )
    .unwrap();
    std::fs::create_dir_all(web_dir.path().join("canvaskit")).unwrap();
    std::fs::write(web_dir.path().join("canvaskit/canvaskit.wasm"), b"\0asm").unwrap();

    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        token: Some("web-token".to_owned()),
        web_dir: Some(web_dir.path().to_path_buf()),
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, data_dir.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();

    // 1. GET / -> index.html with no-cache & ETag
    let resp = http_raw(
        addr,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_http(&resp);
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(head.contains("Cache-Control: no-cache"));
    assert!(body.contains("UPA"));
    let etag = head
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .expect("ETag header");

    // 2. If-None-Match -> 304 Not Modified
    let resp = http_raw(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 304"),
        "expected 304, got: {resp}"
    );

    // 3. Content-hashed JS with Accept-Encoding: gzip -> immutable + .gz sidecar
    let resp = http_raw(
        addr,
        "GET /main.dart.deadbeef.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_http(&resp);
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(head.contains("Cache-Control: public, max-age=31536000, immutable"));
    assert!(head.contains("Content-Encoding: gzip"));
    assert_eq!(body, "fake-gz-bytes");

    // 4. canvaskit/*.wasm -> application/wasm and NOT immutable
    let resp = http_raw(
        addr,
        "GET /canvaskit/canvaskit.wasm HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, _) = split_http(&resp);
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(head.contains("Content-Type: application/wasm"));
    assert!(!head.contains("immutable"));

    // 5. SPA fallback for extensionless route, 404 for missing asset
    let resp = http_raw(
        addr,
        "GET /library HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"));
    assert!(resp.contains("UPA"));

    let resp = http_raw(
        addr,
        "GET /missing.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 404"));

    // 6. Path traversal rejected
    let resp = http_raw(
        addr,
        "GET /../etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 404"),
        "expected 404 on traversal, got: {resp}"
    );
    let resp = http_raw(
        addr,
        "GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 404"),
        "expected 404 on encoded traversal, got: {resp}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn http_rpc_auth_checked_before_content_length_and_rejects_smuggling() {
    let temp = TempDir::new().unwrap();
    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        token: Some("secret-token".to_owned()),
        limits: RpcServerLimits {
            max_request_bytes: 128,
            ..Default::default()
        },
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, temp.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();

    // Unauthenticated oversized Content-Length must return 401 (not 413).
    let resp = http_raw(
        addr,
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 401"),
        "expected 401, got: {resp}"
    );

    // Whitespace before colon (RFC 9112 smuggling vector) -> 400.
    let resp = http_raw(
        addr,
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length : 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "expected 400, got: {resp}"
    );

    // Duplicate Content-Length -> 400.
    let resp = http_raw(
        addr,
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "expected 400, got: {resp}"
    );

    // GET with non-zero Content-Length -> 400.
    let resp = http_raw(
        addr,
        "GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "expected 400, got: {resp}"
    );

    // repo.list over authenticated HTTP JSON-RPC works.
    let body = r#"{"jsonrpc":"2.0","id":9,"method":"repo.list","params":{}}"#;
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    let (head, resp_body) = split_http(&resp);
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "expected 200, got: {head}"
    );
    let parsed: Value = serde_json::from_str(resp_body).expect("valid json");
    assert!(parsed["result"]["repositories"].is_array());

    handle.shutdown().await;
}

#[tokio::test]
async fn xff_spoofing_takes_rightmost_untrusted_hop() {
    let temp = TempDir::new().unwrap();
    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        allowlist: IpAllowlist::parse(true, &["192.168.1.50".to_owned()]).unwrap(),
        trusted_proxies: IpAllowlist::parse(true, &["127.0.0.1".to_owned()]).unwrap(),
        token: Some("secret-token".to_owned()),
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, temp.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"world.list","params":{}}"#;

    // Attacker spoofs allowed IP on the left; proxy appends real untrusted IP on the right -> 403.
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.168.1.50, 10.99.99.99\r\nAuthorization: Bearer secret-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "expected 403, got: {resp}"
    );

    // Legitimate client behind trusted proxy, even with spoofed prefix -> rightmost untrusted is 192.168.1.50 -> 200.
    let resp = http_raw(
        addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.99.99.99, 192.168.1.50, 127.0.0.1\r\nAuthorization: Bearer secret-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200, got: {resp}"
    );

    handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_serving_blocks_symlink_escape_and_supports_head() {
    let temp = TempDir::new().unwrap();
    let web_dir = temp.path().join("web");
    std::fs::create_dir_all(&web_dir).unwrap();
    std::fs::write(web_dir.join("index.html"), "<html>ok</html>").unwrap();
    let secret = temp.path().join("outside.txt");
    std::fs::write(&secret, "top-secret").unwrap();
    std::os::unix::fs::symlink(&secret, web_dir.join("leak.txt")).unwrap();

    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        token: Some("secret-token".to_owned()),
        web_dir: Some(web_dir),
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, temp.path().join("data"))
        .await
        .unwrap();
    let addr = handle.local_addr();

    // Symlink pointing outside web_dir must return 404.
    let resp = http_raw(
        addr,
        "GET /leak.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 404"),
        "expected 404, got: {resp}"
    );
    assert!(!resp.contains("top-secret"));

    // HEAD returns 200 with Content-Length and empty body.
    let resp = http_raw(
        addr,
        "HEAD /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split_http(&resp);
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "expected 200, got: {head}"
    );
    assert!(head.contains("Content-Length: 15"));
    assert!(body.is_empty());

    handle.shutdown().await;
}

#[tokio::test]
async fn http_rpc_repo_add_rejects_local_paths_and_accepts_https() {
    let temp = TempDir::new().unwrap();
    let cfg = RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        token: Some("secret-token".to_owned()),
        ..Default::default()
    };
    let handle = RpcServerHandle::start(cfg, temp.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();

    async fn call(addr: SocketAddr, body: &str) -> Value {
        let resp = http_raw(
            addr,
            &format!(
                "POST /rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        let (_, resp_body) = split_http(&resp);
        serde_json::from_str(resp_body).expect("valid json")
    }

    // Rejects caller-supplied filesystem path
    let bad_path = call(
        addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"repo.add","params":{"id":"evil","sync_uri":"https://example.com/r.git","path":"/etc"}}"#,
    )
    .await;
    assert_eq!(bad_path["error"]["code"], -32602);

    // Rejects file:// sync_uri
    let bad_uri = call(
        addr,
        r#"{"jsonrpc":"2.0","id":2,"method":"repo.add","params":{"id":"evil","sync_uri":"file:///etc/passwd"}}"#,
    )
    .await;
    assert_eq!(bad_uri["error"]["code"], -32602);

    // Accepts valid https:// repo and registers it under data_dir/repo/<id>
    let ok = call(
        addr,
        r#"{"jsonrpc":"2.0","id":3,"method":"repo.add","params":{"id":"official","sync_uri":"https://github.com/DUpdateSystem/UpgradeAll-rules.git","priority":10}}"#,
    )
    .await;
    assert_eq!(ok["result"]["id"], "official");
    assert_eq!(ok["result"]["priority"], 10);
    assert!(temp
        .path()
        .join("etc/portage/repos.conf/official.conf")
        .is_file());

    // repo.list now returns the added repository
    let listed = call(
        addr,
        r#"{"jsonrpc":"2.0","id":4,"method":"repo.list","params":{}}"#,
    )
    .await;
    assert_eq!(listed["result"]["repositories"][0]["id"], "official");

    handle.shutdown().await;
}
