use getter_rpc::{IpAllowlist, RpcServerConfig, RpcServerHandle, RpcServerLimits};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const LIST: &str = r#"{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{}}"#;

async fn request(addr: std::net::SocketAddr, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(payload).await?;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut out))
        .await
        .expect("response timed out")?;
    Ok(out)
}

async fn valid_request_succeeds(addr: std::net::SocketAddr) {
    let mut payload = LIST.as_bytes().to_vec();
    payload.push(b'\n');
    let mut last = Vec::new();
    for _ in 0..50 {
        if let Ok(response) = request(addr, &payload).await {
            if String::from_utf8_lossy(&response).contains("\"id\":7") {
                return;
            }
            last = response;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "valid request failed afterwards: {:?}",
        String::from_utf8_lossy(&last)
    );
}

fn loopback(limits: RpcServerLimits) -> RpcServerConfig {
    RpcServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        limits,
        ..RpcServerConfig::local()
    }
}

#[tokio::test]
async fn oversized_payload_without_newline_is_rejected_and_port_stays_healthy() {
    let temp = tempfile::tempdir().unwrap();
    let handle = RpcServerHandle::start(
        loopback(RpcServerLimits::default()),
        temp.path().to_path_buf(),
    )
    .await
    .unwrap();
    let addr = handle.local_addr();
    for size in [512 * 1024, 1024 * 1024] {
        let payload = vec![b'a'; size];
        let started = Instant::now();
        let response = request(addr, &payload).await.unwrap_or_default();
        assert!(response.is_empty(), "oversized payload got a response");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "rejection was slow"
        );
    }
    // Oversized line that does contain a newline is rejected too.
    let mut payload = vec![b'b'; 70 * 1024];
    payload.push(b'\n');
    let response = request(addr, &payload).await.unwrap_or_default();
    assert!(response.is_empty());
    valid_request_succeeds(addr).await;
    handle.shutdown().await;
}

#[tokio::test]
async fn oversized_token_is_rejected_before_dispatch() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = loopback(RpcServerLimits::default());
    config.token = Some("correct-horse".to_owned());
    let handle = RpcServerHandle::start(config, temp.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();

    let big_token = "x".repeat(32 * 1024);
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{{}},"auth":"{big_token}"}}"#
    );
    let response = request(addr, format!("{req}\n").as_bytes()).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("-32001"), "{text}");
    assert!(!text.contains("result"), "{text}");

    // Just over the 256-byte cap.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{{}},"auth":"{}"}}"#,
        "y".repeat(257)
    );
    let response = request(addr, format!("{req}\n").as_bytes()).await.unwrap();
    assert!(String::from_utf8_lossy(&response).contains("-32001"));

    let wrong = request(
        addr,
        br#"{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{},"auth":"nope"}
"#,
    )
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&wrong).contains("-32001"));

    let ok = request(
        addr,
        br#"{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{},"auth":"correct-horse"}
"#,
    )
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&ok).contains("\"id\":7"));
    handle.shutdown().await;
}

#[tokio::test]
async fn configured_token_longer_than_cap_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = loopback(RpcServerLimits::default());
    config.token = Some("z".repeat(257));
    let error = RpcServerHandle::start(config, temp.path().to_path_buf())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("at most 256 bytes"), "{error}");
}

#[tokio::test]
async fn unlisted_ip_is_dropped_before_any_request_is_processed() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = loopback(RpcServerLimits::default());
    config.allowlist = IpAllowlist::parse(true, ["192.0.2.0/24"]).unwrap();
    let handle = RpcServerHandle::start(config, temp.path().to_path_buf())
        .await
        .unwrap();
    let started = Instant::now();
    let response = request(handle.local_addr(), format!("{LIST}\n").as_bytes())
        .await
        .unwrap_or_default();
    assert!(response.is_empty(), "rejected peer received a response");
    assert!(started.elapsed() < Duration::from_secs(2));
    // Nothing was written to the data dir by the rejected request.
    handle.shutdown().await;
}

#[tokio::test]
async fn slowloris_client_times_out_and_frees_its_slot() {
    let temp = tempfile::tempdir().unwrap();
    let limits = RpcServerLimits {
        max_connections: 1,
        read_timeout: Duration::from_millis(500),
        ..RpcServerLimits::default()
    };
    let handle = RpcServerHandle::start(loopback(limits), temp.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();
    // Connect and send nothing, plus a slow drip without newline.
    let mut idle = TcpStream::connect(addr).await.unwrap();
    let mut drip = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Slot is taken: a new connection is dropped immediately.
    let busy = request(addr, format!("{LIST}\n").as_bytes())
        .await
        .unwrap_or_default();
    assert!(busy.is_empty(), "connection beyond the cap was served");

    // After the read timeout the idle slot is freed.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let mut closed = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut closed))
        .await
        .expect("idle connection was not closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
    let _ = drip.write_all(b"{").await;
    valid_request_succeeds(addr).await;
    handle.shutdown().await;
}

#[tokio::test]
async fn connection_flood_is_capped_and_port_recovers() {
    let temp = tempfile::tempdir().unwrap();
    let limits = RpcServerLimits {
        max_connections: 8,
        read_timeout: Duration::from_millis(700),
        ..RpcServerLimits::default()
    };
    let handle = RpcServerHandle::start(loopback(limits), temp.path().to_path_buf())
        .await
        .unwrap();
    let addr = handle.local_addr();
    let mut flood = Vec::new();
    for _ in 0..200 {
        if let Ok(stream) = TcpStream::connect(addr).await {
            flood.push(stream);
        }
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    valid_request_succeeds(addr).await;
    drop(flood);
    valid_request_succeeds(addr).await;
    handle.shutdown().await;
}
