use getter_rpc::{
    load_rpc_server_settings, save_rpc_server_settings, IpAllowlist, RpcServerConfig,
    RpcServerHandle, RpcServerSettings,
};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn start(config: RpcServerConfig, dir: &std::path::Path) -> RpcServerHandle {
    RpcServerHandle::start(config, dir.to_path_buf())
        .await
        .unwrap()
}

fn loopback() -> RpcServerConfig {
    RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        ..RpcServerConfig::local()
    }
}

async fn call(addr: std::net::SocketAddr, req: &str) -> Option<String> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(b"\n").await.unwrap();
    let mut lines = BufReader::new(stream).lines();
    tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .unwrap()
        .unwrap()
}

const LIST: &str = r#"{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{}}"#;

#[tokio::test]
async fn forwarding_does_not_turn_a_web_request_into_a_local_operator() {
    use serde_json::{json, Value};
    let temp = tempfile::tempdir().unwrap();
    getter_rpc::local_ipc::write_auto_start(temp.path(), false).unwrap();
    let mut config = loopback();
    config.forward_rpc_to_daemon = true;
    let handle = start(config, temp.path()).await;
    for method in [
        "core.bridge",
        "daemon.cli",
        "local.settings",
        "rpc.server.start",
        "rpc.server.stop",
        "rpc.server.status",
    ] {
        let request = json!({"jsonrpc":"2.0", "id":19, "method":method, "params":{}});
        let reply = call(handle.local_addr(), &request.to_string())
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(value["id"], 19);
        assert_eq!(value["error"]["code"], -32601);
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn allowlist_disabled_accepts_loopback() {
    let temp = tempfile::tempdir().unwrap();
    let handle = start(loopback(), temp.path()).await;
    let response = call(handle.local_addr(), LIST).await.unwrap();
    assert!(response.contains("\"id\":7"), "{response}");
    handle.shutdown().await;
}

#[tokio::test]
async fn allowlist_enabled_with_loopback_rule_accepts_loopback() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = loopback();
    config.allowlist = IpAllowlist::parse(true, ["127.0.0.1"]).unwrap();
    let handle = start(config, temp.path()).await;
    let response = call(handle.local_addr(), LIST).await.unwrap();
    assert!(response.contains("\"id\":7"), "{response}");
    handle.shutdown().await;
}

#[tokio::test]
async fn allowlist_enabled_with_other_subnet_rejects_loopback_immediately() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = loopback();
    config.allowlist = IpAllowlist::parse(true, ["192.0.2.0/24"]).unwrap();
    let handle = start(config, temp.path()).await;
    let mut stream = TcpStream::connect(handle.local_addr()).await.unwrap();
    stream.write_all(LIST.as_bytes()).await.unwrap();
    stream.write_all(b"\n").await.unwrap();
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf)).await;
    // Closed by the server without any response (EOF or connection reset).
    match read {
        Ok(Ok(_)) => assert!(buf.is_empty(), "unexpected response: {buf:?}"),
        Ok(Err(_)) => {}
        Err(_) => panic!("server did not close the rejected connection"),
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn shutdown_frees_the_port() {
    let temp = tempfile::tempdir().unwrap();
    let handle = start(loopback(), temp.path()).await;
    let addr = handle.local_addr();
    assert!(handle.is_running());
    assert!(TcpListener::bind(addr).await.is_err());
    handle.shutdown().await;
    let rebound = TcpListener::bind(addr)
        .await
        .expect("port freed after shutdown");
    drop(rebound);

    // Dropping the handle without shutdown also frees the port.
    let handle = RpcServerHandle::start(
        RpcServerConfig {
            bind: addr.to_string(),
            ..RpcServerConfig::local()
        },
        temp.path().to_path_buf(),
    )
    .await
    .unwrap();
    drop(handle);
    let mut freed = false;
    for _ in 0..50 {
        if TcpListener::bind(addr).await.is_ok() {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(freed, "port not freed after drop");
}

#[tokio::test]
async fn invalid_bind_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let error = RpcServerHandle::start(
        RpcServerConfig {
            bind: "not-an-address".to_owned(),
            ..RpcServerConfig::local()
        },
        temp.path().to_path_buf(),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("invalid bind address"),
        "{error}"
    );
}

#[tokio::test]
async fn token_is_enforced_when_configured() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = loopback();
    config.token = Some("s3cret".to_owned());
    let handle = start(config, temp.path()).await;
    let denied = call(handle.local_addr(), LIST).await.unwrap();
    assert!(denied.contains("-32001"), "{denied}");
    let allowed = call(
        handle.local_addr(),
        r#"{"jsonrpc":"2.0","id":8,"method":"permissions.list","params":{},"auth":"s3cret"}"#,
    )
    .await
    .unwrap();
    assert!(allowed.contains("\"id\":8"), "{allowed}");
    assert!(!allowed.contains("error"), "{allowed}");
    handle.shutdown().await;
}

#[tokio::test]
async fn config_methods_round_trip_text_settings() {
    let temp = tempfile::tempdir().unwrap();
    let handle = start(loopback(), temp.path()).await;
    let set = call(
        handle.local_addr(),
        r#"{"jsonrpc":"2.0","id":1,"method":"rpc.server.config.set","params":{"expose":true,"allowlist_enabled":true,"allow_ips":["192.168.1.5/24","::1"]}}"#,
    )
    .await
    .unwrap();
    assert!(set.contains("\"effective_bind\":\"0.0.0.0:7420\""), "{set}");
    let bad = call(
        handle.local_addr(),
        r#"{"jsonrpc":"2.0","id":2,"method":"rpc.server.config.set","params":{"allow_ips":["nope"]}}"#,
    )
    .await
    .unwrap();
    assert!(bad.contains("invalid IP allowlist entry"), "{bad}");
    handle.shutdown().await;

    let settings = load_rpc_server_settings(temp.path()).unwrap();
    assert!(settings.expose);
    assert!(settings.allowlist_enabled);
    assert_eq!(settings.allow_ips, vec!["192.168.1.0/24", "::1"]);
    let text = std::fs::read_to_string(temp.path().join("etc/getter/rpc-server.conf")).unwrap();
    assert!(text.contains("allow_ip = 192.168.1.0/24"), "{text}");
}

#[test]
fn settings_defaults_and_bind_selection() {
    let temp = tempfile::tempdir().unwrap();
    let settings = load_rpc_server_settings(temp.path()).unwrap();
    assert_eq!(settings, RpcServerSettings::default());
    assert_eq!(settings.effective_bind(), "127.0.0.1:7420");
    let exposed = RpcServerSettings {
        expose: true,
        ..Default::default()
    };
    assert_eq!(exposed.effective_bind(), "0.0.0.0:7420");
    let custom = RpcServerSettings {
        expose: true,
        bind: Some("[::]:7500".to_owned()),
        allowlist_enabled: true,
        allow_ips: vec!["100.64.0.0/10".to_owned()],
        token: Some("abc".to_owned()),
        ..Default::default()
    };
    save_rpc_server_settings(temp.path(), &custom).unwrap();
    assert_eq!(load_rpc_server_settings(temp.path()).unwrap(), custom);
    let bad = RpcServerSettings {
        bind: Some("0.0.0.0:99999".to_owned()),
        ..Default::default()
    };
    assert!(save_rpc_server_settings(temp.path(), &bad).is_err());
    assert_eq!(load_rpc_server_settings(temp.path()).unwrap(), custom);
}
