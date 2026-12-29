use karet_jsonrpc::{OutgoingRequest, RequestId, RpcError};
use peer_session_check::{Client, End, LookupResult, Pool, Session, CALLS, PER_PEER, SESSIONS};
use serde_json::{json, Value};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{
        duplex, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream,
        ReadBuf, ReadHalf,
    },
    sync::oneshot,
    time::{timeout, Instant},
};

const SECOND: Duration = Duration::from_secs(1);

async fn echo(_: Client, node: u32) -> LookupResult {
    Ok(json!(node))
}

fn pair(pool: &Pool) -> (Session, Session) {
    let (a, b) = duplex(8192);
    (pool.open(a, echo).unwrap(), pool.open(b, echo).unwrap())
}

async fn sent_request(stream: &mut BufReader<DuplexStream>) -> i64 {
    let mut line = String::new();
    timeout(SECOND, stream.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let sent: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(sent["method"], "status.get");
    sent["id"].as_i64().unwrap()
}

async fn start_read(
    session: &Session,
    peer: &mut BufReader<DuplexStream>,
) -> tokio::task::JoinHandle<Result<Value, RpcError>> {
    let client = session.client.clone();
    let task = tokio::spawn(async move { client.get(1).await });
    sent_request(peer).await;
    task
}

// Observe permits at stream destruction, not only after the supervisor returns.
struct ObserveDrop {
    reader: ReadHalf<DuplexStream>,
    pool: Arc<Pool>,
    report: Option<oneshot::Sender<(usize, usize)>>,
}
impl AsyncRead for ObserveDrop {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}
impl Drop for ObserveDrop {
    fn drop(&mut self) {
        let _ = self.report.take().unwrap().send(self.pool.available());
    }
}
fn observed(
    pool: &Arc<Pool>,
    socket: DuplexStream,
) -> (
    impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    oneshot::Receiver<(usize, usize)>,
) {
    let (reader, writer) = tokio::io::split(socket);
    let (tx, rx) = oneshot::channel();
    let reader = ObserveDrop {
        reader,
        pool: pool.clone(),
        report: Some(tx),
    };
    (tokio::io::join(reader, writer), rx)
}

#[tokio::test(start_paused = true)]
async fn saturation_retires_only_one_session_and_returns_cancelled_call_slots() {
    let pool = Arc::new(Pool::default());
    let (healthy, reverse) = pair(&pool);
    let (socket, peer) = duplex(8192);
    let (socket, at_drop) = observed(&pool, socket);
    let busy = pool.open(socket, echo).unwrap();
    let mut peer = BufReader::new(peer);
    let lost_interest = start_read(&busy, &mut peer).await;
    lost_interest.abort();
    assert!(lost_interest.await.unwrap_err().is_cancelled());
    let waiting = start_read(&busy, &mut peer).await;
    assert_eq!(pool.available(), (SESSIONS - 3, CALLS - 2));
    assert!(matches!(busy.client.get(3).await, Err(RpcError::QueueFull)));

    // One scheduling turn, one more complete read than the inbox can accept.
    let mut reads = Vec::new();
    for id in 0..=PER_PEER {
        let request = OutgoingRequest::new(
            RequestId::Number(id as i64),
            "status.get",
            json!({"node":id}),
        );
        serde_json::to_writer(&mut reads, &request).unwrap();
        reads.push(b'\n');
    }
    peer.write_all(&reads).await.unwrap();
    assert_eq!(timeout(SECOND, busy.finished()).await.unwrap(), End::Busy);
    assert_eq!(at_drop.await.unwrap(), (SESSIONS - 3, CALLS - 2));
    assert!(matches!(waiting.await.unwrap(), Err(RpcError::Closed)));
    assert_eq!(pool.available(), (SESSIONS - 2, CALLS));
    assert_eq!(
        timeout(SECOND, peer.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    let (a, b) = tokio::join!(healthy.client.get(11), reverse.client.get(12));
    assert_eq!(a.unwrap(), 11);
    assert_eq!(b.unwrap(), 12);
    let (replacement, _peer) = pair(&pool);
    assert_eq!(replacement.client.get(13).await.unwrap(), 13);
    drop((healthy, replacement));
    tokio::join!(reverse.finished(), _peer.finished());
    tokio::task::yield_now().await;
    assert_eq!(pool.available(), (SESSIONS, CALLS));
    assert_eq!(
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn final_response_precedes_eof() {
    let pool = Pool::default();
    let (socket, peer) = duplex(1024);
    let session = pool.open(socket, echo).unwrap();
    let mut peer = BufReader::new(peer);
    let first = start_read(&session, &mut peer).await;
    let last = start_read(&session, &mut peer).await;
    peer.write_all(
        concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":42}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":41}\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    drop(peer);
    assert_eq!(session.finished().await, End::Closed);
    assert_eq!(first.await.unwrap().unwrap(), 41);
    assert_eq!(last.await.unwrap().unwrap(), 42);
}

#[tokio::test(start_paused = true)]
async fn handler_construction_failure_observes_the_same_retirement_barrier() {
    let pool = Arc::new(Pool::default());
    let (socket, mut peer) = duplex(1024);
    let (socket, at_drop) = observed(&pool, socket);
    let session = pool
        .open(socket, |_, _| -> std::future::Ready<LookupResult> {
            panic!("fixture construction failure")
        })
        .unwrap();
    peer.write_all(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status.get\",\"params\":{\"node\":1}}\n",
    )
    .await
    .unwrap();
    assert_eq!(
        timeout(SECOND, session.finished()).await.unwrap(),
        End::HandlerFailed
    );
    assert_eq!(at_drop.await.unwrap(), (SESSIONS - 1, CALLS));
    assert_eq!(pool.available(), (SESSIONS, CALLS));
}

#[tokio::test(start_paused = true)]
async fn pool_limits_apply_across_sessions_and_recover_after_disconnect() {
    let pool = Pool::default();
    let mut live = Vec::new();
    let mut reads = Vec::new();
    for _ in 0..SESSIONS {
        let (stream, peer) = duplex(8192);
        let session = pool.open(stream, echo).unwrap();
        let mut peer = BufReader::new(peer);
        for _ in 0..PER_PEER {
            if reads.len() == CALLS {
                break;
            }
            reads.push(start_read(&session, &mut peer).await);
        }
        live.push((session, peer));
    }
    assert_eq!(pool.available(), (0, 0));
    assert!(matches!(pool.open(duplex(1024).0, echo), Err(End::Busy)));
    assert!(matches!(
        live.last().unwrap().0.client.get(9).await,
        Err(RpcError::QueueFull)
    ));
    for (session, peer) in live {
        drop(peer);
        assert_eq!(
            timeout(SECOND, session.finished()).await.unwrap(),
            End::Closed
        );
    }
    for read in reads {
        assert!(matches!(read.await.unwrap(), Err(RpcError::Closed)));
    }
    assert_eq!(pool.available(), (SESSIONS, CALLS));
}

#[tokio::test(start_paused = true)]
async fn absolute_deadline_releases_the_session_without_waiting_for_a_reply() {
    let pool = Arc::new(Pool::default());
    let (socket, mut peer) = duplex(1024);
    let (socket, at_drop) = observed(&pool, socket);
    let session = pool.open(socket, echo).unwrap();
    let start = Instant::now();
    assert!(matches!(
        session.client.get_within(7, SECOND).await,
        Err(RpcError::Timeout)
    ));
    assert_eq!(session.finished().await, End::Deadline);
    assert_eq!(at_drop.await.unwrap(), (SESSIONS - 1, CALLS - 1));
    assert_eq!(start.elapsed(), SECOND);
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert!(!bytes.is_empty());
    assert_eq!(pool.available(), (SESSIONS, CALLS));
}

#[tokio::test(start_paused = true)]
async fn stalled_write_expires_while_idle_peer_remains_available() {
    let pool = Pool::default();
    let (healthy, _other) = pair(&pool);
    let (socket, _peer) = duplex(1);
    let session = pool.open(socket, echo).unwrap();
    let now = Instant::now();
    assert!(matches!(session.client.get(1).await, Err(RpcError::Closed)));
    assert_eq!(session.finished().await, End::Closed);
    // Ten seconds for the writer, then at most 50 ms to hand off final replies.
    assert!((10 * SECOND..=10 * SECOND + Duration::from_millis(50)).contains(&now.elapsed()));
    assert_eq!(pool.available(), (SESSIONS - 2, CALLS));
    assert_eq!(healthy.client.get(2).await.unwrap(), 2);
}

// Application goodput, not a TCP packet simulator. Only whole replies may be omitted.
async fn narrow_link(peer: &mut BufReader<DuplexStream>, rtt: Duration, reply: Option<Value>) {
    use tokio::time::{sleep, sleep_until};
    let mut line = String::new();
    let bytes = peer.read_line(&mut line).await.unwrap();
    let request: Value = serde_json::from_str(&line).unwrap();
    let per_byte = Duration::from_millis(8); // 1,000 bits/s
    sleep(rtt + per_byte * bytes as u32).await;
    let Some(result) = reply else { return };
    let response = format!(
        "{}\n",
        json!({"jsonrpc":"2.0","id":request["id"],"result":result})
    );
    let mut due = Instant::now();
    for chunk in response.as_bytes().chunks(25) {
        due += per_byte * chunk.len() as u32;
        sleep_until(due).await;
        peer.write_all(chunk).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_narrow_link_with_nine_missing_replies_still_accepts_a_small_tenth_reply() {
    let pool = Pool::default();
    let (socket, peer) = duplex(2048);
    let session = pool.open(socket, echo).unwrap();
    let mut peer = BufReader::new(peer);
    let start = Instant::now();
    for n in 1..=10 {
        let response = (n == 10).then(|| json!(n));
        let (result, ()) = tokio::join!(
            session.client.get(n),
            narrow_link(&mut peer, 10 * SECOND, response)
        );
        if n < 10 {
            assert!(matches!(result, Err(RpcError::Timeout)));
        } else {
            assert_eq!(result.unwrap(), 10);
        }
        assert_eq!(pool.available(), (SESSIONS - 1, CALLS));
    }
    println!(
        "9 omitted replies then one small reply: {:?} virtual",
        start.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn the_same_one_kib_reply_fits_at_low_rtt_but_not_at_ten_seconds() {
    let pool = Pool::default();
    let (socket, peer) = duplex(2048);
    let session = pool.open(socket, echo).unwrap();
    let mut peer = BufReader::new(peer);
    let data = json!("x".repeat(1024));
    for rtt in [Duration::ZERO, 10 * SECOND] {
        let start = Instant::now();
        let (result, ()) = tokio::join!(
            async {
                let result = session.client.get(1).await;
                println!(
                    "1 KiB + envelopes, RTT {rtt:?}: {:?} virtual until caller returns",
                    start.elapsed()
                );
                result
            },
            narrow_link(&mut peer, rtt, Some(data.clone()))
        );
        if rtt.is_zero() {
            assert_eq!(result.unwrap(), data);
        } else {
            assert!(matches!(result, Err(RpcError::Timeout)));
        }
    }
    let (fresh, ()) = tokio::join!(
        session.client.get(2),
        narrow_link(&mut peer, Duration::ZERO, Some(json!(2)))
    );
    assert_eq!(fresh.unwrap(), 2);
}

#[tokio::test(start_paused = true)]
async fn response_timeout_reuses_the_session_and_ignores_a_late_reply() {
    let pool = Pool::default();
    let (socket, peer) = duplex(1024);
    let session = pool.open(socket, echo).unwrap();
    let mut peer = BufReader::new(peer);
    assert!(matches!(
        session.client.get(1).await,
        Err(RpcError::Timeout)
    ));
    let late = sent_request(&mut peer).await;
    let (result, ()) = tokio::join!(session.client.get(2), async {
        let current = sent_request(&mut peer).await;
        for (id, value) in [(late, 1), (current, 2)] {
            let line = format!("{}\n", json!({"jsonrpc":"2.0","id":id,"result":value}));
            peer.write_all(line.as_bytes()).await.unwrap();
        }
    });
    assert_eq!(result.unwrap(), 2);
    assert_eq!(pool.available(), (SESSIONS - 1, CALLS));
}
