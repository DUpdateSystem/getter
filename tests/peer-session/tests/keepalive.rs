use karet_jsonrpc::RpcError;
use peer_session_check::{Client, LookupResult, Pool, Session, CALLS};
use serde_json::{json, Value};
use std::{future::Future, time::Duration};
use tokio::{
    io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader},
    time::{advance, timeout_at, Instant},
};

const RETRY: Duration = Duration::from_secs(30);
// Lab limits, independent of the required offline retry interval.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const HEARTBEAT: Duration = Duration::from_secs(30);

enum Contact {
    Unreachable,
    Unpaired,
    WrongKey,
    Verified(Session),
}

#[derive(Debug, PartialEq)]
enum Event {
    Idle,
    DialFailed,
    ConfirmIdentity,
    IdentityMismatch,
    Connected,
    Pong,
    Missed,
    Disconnected,
}
use Event::*;

enum State {
    Offline,
    Confirming,
    Blocked,
    Online { session: Session, missed: bool },
}

// One owner drives a known peer. The dial future cannot outlive its attempt.
struct Peer {
    state: State,
    next: Instant,
}
impl Peer {
    fn offline() -> Self {
        Self {
            state: State::Offline,
            next: Instant::now() + RETRY,
        }
    }
    async fn connect(&mut self, dial: impl Future<Output = Contact>) -> Event {
        let start = Instant::now();
        self.next = start + RETRY;
        let deadline = start + DIAL_TIMEOUT;
        match timeout_at(deadline, dial).await {
            // Tokio polls the result first when both it and the timer are ready.
            _ if Instant::now() >= deadline => DialFailed,
            Err(_) | Ok(Contact::Unreachable) => DialFailed,
            Ok(Contact::WrongKey) => {
                self.state = State::Blocked;
                IdentityMismatch
            }
            Ok(Contact::Unpaired) => {
                self.state = State::Confirming;
                ConfirmIdentity
            }
            Ok(Contact::Verified(session)) => {
                self.state = State::Online {
                    session,
                    missed: false,
                };
                self.next = Instant::now() + HEARTBEAT;
                Connected
            }
        }
    }
    async fn tick(&mut self, dial: impl Future<Output = Contact>) -> Event {
        if Instant::now() < self.next {
            return Idle;
        }
        self.next = Instant::now() + HEARTBEAT;
        match &mut self.state {
            State::Offline => self.connect(dial).await,
            State::Confirming | State::Blocked => Idle,
            State::Online { session, missed } => match session.client.heartbeat().await {
                Ok(value) if value == "pong" => {
                    *missed = false;
                    Pong
                }
                Err(RpcError::QueueFull) => Idle,
                Err(RpcError::Timeout) if !*missed => {
                    *missed = true;
                    Missed
                }
                _ => {
                    *self = Self::offline();
                    Disconnected
                }
            },
        }
    }
}

async fn no_inventory(_: Client, _: u32) -> LookupResult {
    panic!("heartbeat reached inventory")
}

async fn offline() -> Contact {
    Contact::Unreachable
}

async fn no_dial() -> Contact {
    panic!("unexpected dial")
}

#[tokio::test(start_paused = true)]
async fn offline_skips_missed_ticks_instead_of_bursting() {
    let mut peer = Peer::offline();
    advance(Duration::from_secs(29)).await;
    assert_eq!(peer.tick(no_dial()).await, Idle);
    advance(Duration::from_secs(1)).await;
    assert_eq!(peer.tick(offline()).await, DialFailed);
    advance(RETRY * 5).await;
    assert_eq!(peer.tick(offline()).await, DialFailed);
    assert_eq!(peer.tick(no_dial()).await, Idle);
}

#[tokio::test(start_paused = true)]
async fn a_lost_dial_result_cannot_block_the_next_offline_round() {
    let mut peer = Peer::offline();
    advance(RETRY).await;
    let start = Instant::now();
    let (send, reply) = tokio::sync::oneshot::channel();
    assert_eq!(peer.tick(async { reply.await.unwrap() }).await, DialFailed);
    assert!(send.send(Contact::Unpaired).is_err());
    assert!(start.elapsed() < RETRY);
    advance(RETRY - start.elapsed()).await;
    assert_eq!(peer.tick(offline()).await, DialFailed);
}

#[tokio::test(start_paused = true)]
async fn a_ready_result_after_the_dial_deadline_cannot_start_pairing() {
    let mut peer = Peer::offline();
    let (send, reply) = tokio::sync::oneshot::channel();
    {
        let attempt = peer.connect(async { reply.await.unwrap() });
        tokio::pin!(attempt);
        tokio::select! {
            biased;
            _ = &mut attempt => panic!("no result yet"),
            _ = std::future::ready(()) => {}
        }
        advance(DIAL_TIMEOUT + Duration::from_millis(1)).await;
        assert!(send.send(Contact::Unpaired).is_ok());
        assert_eq!(attempt.await, DialFailed);
    }
    advance(RETRY).await;
    assert_eq!(peer.tick(offline()).await, DialFailed);
}

#[tokio::test(start_paused = true)]
async fn immediate_and_deferred_contacts_prompt_once_without_starting_a_session() {
    for deferred in [false, true] {
        let mut peer = Peer::offline();
        let unpaired = async { Contact::Unpaired };
        let result = if deferred {
            assert_eq!(peer.tick(no_dial()).await, Idle);
            advance(RETRY).await;
            peer.tick(unpaired).await
        } else {
            peer.connect(unpaired).await
        };
        assert_eq!(result, ConfirmIdentity);
        advance(RETRY * 10).await;
        assert_eq!(peer.tick(no_dial()).await, Idle);
        assert!(matches!(peer.state, State::Confirming));
    }
    let mut peer = Peer::offline();
    assert_eq!(
        peer.connect(async { Contact::WrongKey }).await,
        IdentityMismatch
    );
    advance(RETRY).await;
    assert_eq!(peer.tick(no_dial()).await, Idle);
}

#[tokio::test(start_paused = true)]
async fn verified_stream_answers_without_inventory_until_disconnect() {
    let pool = Pool::default();
    let (a, b) = duplex(1024);
    let remote = pool.open(b, no_inventory).unwrap();
    let mut peer = Peer::offline();
    assert_eq!(
        peer.connect(async { Contact::Verified(pool.open(a, no_inventory).unwrap()) })
            .await,
        Connected
    );
    for elapsed in [HEARTBEAT, HEARTBEAT * 5, HEARTBEAT] {
        advance(elapsed).await;
        assert_eq!(peer.tick(no_dial()).await, Pong);
        assert_eq!(peer.tick(no_dial()).await, Idle);
        assert_eq!(pool.available().1, CALLS);
    }
    drop(remote);
    advance(HEARTBEAT).await;
    assert_eq!(peer.tick(no_dial()).await, Disconnected);
    assert_eq!(peer.tick(no_dial()).await, Idle);
    advance(RETRY).await;
    assert_eq!(peer.tick(offline()).await, DialFailed);
}

#[tokio::test(start_paused = true)]
async fn a_missed_heartbeat_does_not_decide_a_business_read() {
    let pool = Pool::default();
    let (a, b) = duplex(1024);
    let local = pool.open(a, no_inventory).unwrap();
    let client = local.client.clone();
    let mut peer = Peer::offline();
    assert_eq!(
        peer.connect(async { Contact::Verified(local) }).await,
        Connected
    );
    advance(HEARTBEAT).await;
    assert_eq!(peer.tick(no_dial()).await, Missed);
    let mut lines = BufReader::new(b).lines();
    let ping: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(ping["method"], "heartbeat");
    assert_eq!(ping["params"], json!({}));
    let (read, ()) = tokio::join!(client.get(7), async {
        let get: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(get["method"], "status.get");
        for (id, result) in [(&ping["id"], json!("pong")), (&get["id"], json!(7))] {
            let reply = json!({"jsonrpc":"2.0", "id":id, "result":result});
            lines
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
        }
    });
    assert_eq!(read.unwrap(), 7);
    assert_eq!(pool.available().1, CALLS);
}

#[tokio::test(start_paused = true)]
async fn full_call_slots_skip_a_probe_but_two_missed_replies_resume_retry() {
    let pool = Pool::default();
    let (a, _silent) = duplex(1024);
    let local = pool.open(a, no_inventory).unwrap();
    let client = local.client.clone();
    let mut peer = Peer::offline();
    assert_eq!(
        peer.connect(async { Contact::Verified(local) }).await,
        Connected
    );
    advance(HEARTBEAT).await;
    let (_, _, event) = tokio::join!(biased; client.get(1), client.get(2), peer.tick(no_dial()));
    assert_eq!(event, Idle);
    for expected in [Missed, Disconnected] {
        advance(HEARTBEAT).await;
        assert_eq!(peer.tick(no_dial()).await, expected);
    }
    advance(RETRY).await;
    assert_eq!(peer.tick(offline()).await, DialFailed);
}
