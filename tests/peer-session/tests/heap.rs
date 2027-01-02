//! This test binary alone links the counting allocator. Keep all work on one thread.
use allocation_counter::measure;
use peer_session_check::{Pool, CALLS, SESSIONS};
use serde_json::{json, Value};
use tokio::io::duplex;

async fn exchange(block: &Value) {
    let pool = Pool::default();
    let connect = || {
        let (left, right) = duplex(8192);
        let open = |stream| {
            let data = block.clone();
            pool.open(stream, move |_, _| std::future::ready(Ok(data.clone())))
                .unwrap()
        };
        (open(left), open(right))
    };
    let ((a, b), (c, d)) = (connect(), connect());
    assert_eq!(pool.available(), (0, CALLS));
    let results = tokio::join!(
        a.client.get(1),
        a.client.get(2),
        b.client.get(3),
        c.client.get(4),
        c.client.get(5),
        d.client.get(6),
    );
    for reply in [
        results.0, results.1, results.2, results.3, results.4, results.5,
    ] {
        assert_eq!(&reply.unwrap(), block);
    }
    drop((a, c));
    tokio::join!(b.finished(), d.finished());
    tokio::task::yield_now().await;
    assert_eq!(pool.available(), (SESSIONS, CALLS));
}

#[test]
fn heap_returns_to_baseline_after_six_concurrent_reads() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let block = json!({"packages":(0..32).map(|i|json!({
        "package_id":format!("android/test.{i}"),"version":"1.3","text":"中\n文".repeat(160)
    })).collect::<Vec<_>>()});
    let encoded = serde_json::to_vec(&block).unwrap();
    let parsing = measure(|| {
        let decoded: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, block);
    });
    assert_eq!(parsing.bytes_current, 0);
    println!(
        "single JSON decode: {} bytes on wire, {} peak Rust heap bytes",
        encoded.len(),
        parsing.bytes_max
    );
    for sample in [&Value::Null, &block] {
        // Warm up runtime-local bookkeeping before observing a steady-state window.
        runtime.block_on(exchange(sample));
        let stats = measure(|| {
            for _ in 0..16 {
                runtime.block_on(exchange(sample));
            }
        });
        println!(
            "{}: peak={} retained={} bytes",
            if sample.is_null() { "null" } else { "block" },
            stats.bytes_max,
            stats.bytes_current
        );
        assert!(stats.bytes_max < 16 * 1024 * 1024);
        assert_eq!(stats.bytes_current, 0);
    }
}
