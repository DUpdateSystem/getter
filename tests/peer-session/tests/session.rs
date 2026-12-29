use karet_jsonrpc::RpcError;
use peer_session_check::{Client, LookupResult, Pool, CALLS, FRAME_BYTES_PER_SESSION, SESSIONS};
use serde_json::json;
use std::time::Duration;
use tokio::io::duplex;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn lookup(_: Client, node: u32) -> LookupResult {
    Ok(json!({"node":node}))
}

#[tokio::test(start_paused = true)]
async fn expired_before_dispatch_does_not_retire_a_healthy_connection() {
    let pool = Pool::default();
    let (a, b) = duplex(1024);
    let caller = pool.open(a, lookup).unwrap();
    let _peer = pool
        .open(b, |_, n| async move {
            assert_eq!(n, 2, "an expired command was sent");
            Ok(json!(n))
        })
        .unwrap();
    assert!(matches!(
        caller.client.get_within(1, Duration::ZERO).await,
        Err(RpcError::Timeout)
    ));
    // Enter the command queue but don't poll the session until after expiry.
    let queued = caller.client.get_within(1, Duration::from_secs(1));
    tokio::pin!(queued);
    tokio::select! {
        biased;
        _ = &mut queued => panic!("should be queued"),
        _ = std::future::ready(()) => (),
    }
    assert_eq!(pool.available().1, CALLS - 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(matches!(queued.await, Err(RpcError::Timeout)));
    assert_eq!(caller.client.get(2).await.unwrap(), 2);
}

fn memory(label: &str) {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let rss = status.lines().find(|s| s.starts_with("VmRSS:")).unwrap();
        println!("{label}: {rss}");
    }
}

#[tokio::test]
async fn two_live_pairs_reuse_the_budget_after_each_disconnect() {
    let pool = Pool::default();
    let block = json!({"packages":(0..32).map(|i|json!({
        "package_id":format!("android/test.{i}"),"version":"1.3","text":"中\n文".repeat(160)
    })).collect::<Vec<_>>()});
    let bytes = serde_json::to_vec(&block).unwrap().len();
    assert_eq!(bytes, 42852);
    println!(
        "frame storage: {FRAME_BYTES_PER_SESSION} per endpoint, {} per pool",
        SESSIONS * FRAME_BYTES_PER_SESSION
    );
    memory("before");
    let start = std::time::Instant::now();
    for i in 1..=64 {
        let connect = || {
            let (left, right) = duplex(8192);
            let data = block.clone();
            let session = pool
                .open(left, move |_, _| std::future::ready(Ok(data.clone())))
                .unwrap();
            (session, pool.open(right, lookup).unwrap())
        };
        let ((a, b), (c, d)) = (connect(), connect());
        let (one, two, back, other) = tokio::join!(
            b.client.get(0),
            d.client.get(0),
            a.client.get(1),
            c.client.get(2)
        );
        assert_eq!(one.unwrap(), block);
        assert_eq!(two.unwrap(), block);
        assert_eq!(back.unwrap()["node"], 1);
        assert_eq!(other.unwrap()["node"], 2);
        drop((a, c));
        tokio::join!(b.finished(), d.finished());
        tokio::task::yield_now().await;
        assert_eq!(pool.available(), (SESSIONS, CALLS));
        assert_eq!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks(),
            0
        );
        if matches!(i, 1 | 8 | 64) {
            memory(&format!("round {i}"));
        }
    }
    println!(
        "128 blocks, {} payload bytes, elapsed {:?}",
        128 * bytes,
        start.elapsed()
    );
}

#[tokio::test]
async fn both_ends_can_call_while_the_dialler_waits() {
    timeout(Duration::from_secs(3), async {
        let pool = Pool::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialled = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        drop(listener);
        let c = pool.open(dialled, lookup).unwrap();
        let b = pool
            .open(accepted, |back, node| async move {
                assert_eq!(node, 1);
                let reverse = back.get(2).await.unwrap();
                Ok(json!({"via":reverse,"unknown":null,"empty":[]}))
            })
            .unwrap();
        let (outer, independent) = tokio::join!(c.client.get(1), b.client.get(3));
        assert_eq!(
            outer.unwrap(),
            json!({"via":{"node":2},"unknown":null,"empty":[]})
        );
        assert_eq!(independent.unwrap(), json!({"node":3}));
    })
    .await
    .unwrap();
}
