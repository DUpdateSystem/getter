//! Isolated bidirectional session experiment. No listener or product dependency.
mod chunks;
mod snapshot;
mod structure;
mod wire;

pub use chunks::Replica;
pub use snapshot::Snapshot;
pub use wire::Lookup;

use karet_jsonrpc::{Actor, OutgoingResponse, ResponseError, RpcError};
use serde_json::Value;
use std::{collections::HashMap, future::Future, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    task::{Id, JoinError, JoinHandle, JoinSet},
    time::{timeout, timeout_at, Instant},
};
use wire::{Request, Wire};

pub const SESSIONS: usize = 4;
pub const CALLS: usize = 6;
pub const PER_PEER: usize = 2;
// One partial read, one active write, one reply encoder, the writer queue,
// and the callers encoding or waiting for queue space. Counts Vec capacities.
pub const FRAME_BYTES_PER_SESSION: usize = (3 + wire::OUTBOX + PER_PEER) * wire::FRAME + 1;
const _: () = assert!(FRAME_BYTES_PER_SESSION <= 2 * 1024 * 1024);
const _: () = assert!(SESSIONS * FRAME_BYTES_PER_SESSION <= 16 * 1024 * 1024);
const DEADLINE: Duration = Duration::from_secs(15);
// Bound handoff of replies already matched by the reader when either I/O task ends.
const FINAL_REPLY_GRACE: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Closed,
    Busy,
    Invalid,
    Deadline,
    HandlerFailed,
}

pub enum Metadata {
    Permissions,
    InventoryHead,
    InventoryChanged,
}

struct Reads<F, G> {
    lookup: F,
    metadata: G,
}

pub struct Pool {
    sessions: Arc<Semaphore>,
    calls: Arc<Semaphore>,
}
impl Default for Pool {
    fn default() -> Self {
        Self {
            sessions: Arc::new(Semaphore::new(SESSIONS)),
            calls: Arc::new(Semaphore::new(CALLS)),
        }
    }
}

impl Pool {
    pub fn available(&self) -> (usize, usize) {
        (
            self.sessions.available_permits(),
            self.calls.available_permits(),
        )
    }

    pub fn open<S, F, R>(&self, stream: S, lookup: F) -> Result<Session, End>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(Client, u32) -> R + Send + Sync + 'static,
        R: Future<Output = LookupResult> + Send + 'static,
    {
        self.open_parts(stream, move |client, query| {
            let read = query.block.is_none().then(|| lookup(client, query.node));
            async move {
                match read {
                    Some(read) => read.await,
                    None => Err(ResponseError::new(-32602, "block reads unsupported")),
                }
            }
        })
    }

    pub fn open_parts<S, F, R>(&self, stream: S, lookup: F) -> Result<Session, End>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(Client, Lookup) -> R + Send + Sync + 'static,
        R: Future<Output = LookupResult> + Send + 'static,
    {
        self.open_reads(stream, lookup, |_| {
            Err(ResponseError::new(-32601, "method not found"))
        })
    }

    /// Only a paired host supplies metadata for the authenticated caller.
    pub fn open_reads<S, F, R, G>(&self, stream: S, lookup: F, metadata: G) -> Result<Session, End>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(Client, Lookup) -> R + Send + Sync + 'static,
        R: Future<Output = LookupResult> + Send + 'static,
        G: Fn(Metadata) -> LookupResult + Send + Sync + 'static,
    {
        let slot = self
            .sessions
            .clone()
            .try_acquire_owned()
            .map_err(|_| End::Busy)?;
        let (send, commands) = mpsc::channel(PER_PEER);
        let client = Client {
            send,
            local: Arc::new(Semaphore::new(PER_PEER)),
            global: self.calls.clone(),
        };
        let (shutdown, cancel) = oneshot::channel();
        let owner = client.clone();
        let task = tokio::spawn(async move {
            let _slot = slot;
            let (retired, drained) = oneshot::channel();
            let (read, write) = tokio::io::split(wire::Tracked {
                stream,
                _retired: retired,
            });
            let (reads, inbox) = mpsc::channel(PER_PEER);
            let (stop, signal) = mpsc::channel(1);
            let actor = Arc::new(Actor::start(Wire { reads, stop }, read, write));
            let handlers = Reads { lookup, metadata };
            let (reason, pending) =
                supervise(actor, owner, handlers, commands, inbox, signal, cancel).await;
            // A cancelled request future can leave its Actor registration alive.
            // Hold those tickets until both stream halves have actually dropped.
            let _ = drained.await;
            drop(pending);
            reason
        });
        Ok(Session {
            client,
            task,
            _shutdown: shutdown,
        })
    }
}

pub struct Session {
    pub client: Client,
    task: JoinHandle<End>,
    // Dropping the owner stops the session even if clients still exist.
    _shutdown: oneshot::Sender<()>,
}
impl Session {
    pub async fn finished(self) -> End {
        self.task.await.unwrap_or(End::HandlerFailed)
    }
}

#[derive(Clone)]
pub struct Client {
    send: mpsc::Sender<Call>,
    local: Arc<Semaphore>,
    global: Arc<Semaphore>,
}
pub type LookupResult = Result<Value, ResponseError>;
type Reply = Result<Value, RpcError>;
type Tickets = (OwnedSemaphorePermit, OwnedSemaphorePermit);
struct Call {
    query: Request,
    deadline: Instant,
    done: oneshot::Sender<(Reply, Tickets)>,
    tickets: Tickets,
}
impl Client {
    pub async fn get(&self, node: u32) -> Reply {
        self.get_within(node, DEADLINE).await
    }
    pub async fn get_within(&self, node: u32, budget: Duration) -> Reply {
        self.request(Lookup { node, block: None }, budget).await
    }
    async fn request(&self, query: Lookup, budget: Duration) -> Reply {
        self.call(Request::Read(query), budget).await
    }
    pub async fn permissions(&self) -> Reply {
        self.call(Request::Permissions {}, DEADLINE).await
    }
    pub async fn inventory_head(&self) -> Reply {
        self.call(Request::InventoryHead {}, DEADLINE).await
    }
    pub async fn inventory_changed(&self) -> Reply {
        self.call(Request::InventoryChanged {}, DEADLINE).await
    }
    pub async fn closed(&self) {
        self.send.closed().await;
    }
    pub async fn heartbeat(&self) -> Reply {
        self.call(Request::Heartbeat {}, DEADLINE).await
    }
    async fn call(&self, query: Request, budget: Duration) -> Reply {
        if self.send.is_closed() {
            return Err(RpcError::Closed);
        }
        if budget.is_zero() {
            return Err(RpcError::Timeout);
        }
        let deadline = Instant::now() + budget.min(DEADLINE);
        let ticket = |s: &Arc<Semaphore>| {
            s.clone()
                .try_acquire_owned()
                .map_err(|_| RpcError::QueueFull)
        };
        let tickets = (ticket(&self.local)?, ticket(&self.global)?);
        let (done, answer) = oneshot::channel();
        self.send
            .try_send(Call {
                query,
                deadline,
                done,
                tickets,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => RpcError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => RpcError::Closed,
            })?;
        // A dropped UI future cannot cancel the actor registration or free its tickets.
        match timeout_at(deadline, answer).await {
            Ok(Ok((reply, _tickets))) if Instant::now() < deadline => reply,
            Ok(Err(_)) if Instant::now() < deadline => Err(RpcError::Closed),
            _ => Err(RpcError::Timeout),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_ready_permission_reply_cannot_win_at_the_deadline() {
    let pool = Pool::default();
    let (a, b) = tokio::io::duplex(1024);
    let caller = pool.open(a, |_, _| async { unreachable!() }).unwrap();
    let _peer = pool
        .open_reads(
            b,
            |_, _| async { unreachable!() },
            |_| Ok(serde_json::json!({"revision": 1, "permissions": []})),
        )
        .unwrap();
    let reply = caller.client.permissions();
    tokio::pin!(reply);
    tokio::select! {
        biased;
        _ = &mut reply => panic!("the call should be queued"),
        _ = std::future::ready(()) => (),
    }
    // Let the actors finish, but do not poll the caller again until the deadline.
    tokio::time::sleep(DEADLINE).await;
    assert!(matches!(reply.await, Err(RpcError::Timeout)));
    assert_eq!(caller.client.heartbeat().await.unwrap(), "pong");
}

async fn execute(actor: Arc<Actor<Wire>>, query: Request, deadline: Instant) -> Result<Reply, End> {
    // Tokio polls the operation once even if its deadline has already passed.
    if Instant::now() >= deadline {
        return Ok(Err(RpcError::Timeout));
    }
    let method = query.method();
    let op = actor.request_with(method, query, Duration::from_secs(12));
    let outcome = timeout_at(deadline, op).await.map_err(|_| End::Deadline)?;
    Ok(outcome.and_then(|result| {
        result.map_err(|error| RpcError::Peer {
            method: method.into(),
            error,
        })
    }))
}

// The supervisor owns admission, including when a worker is aborted or panics.
fn deliver(
    pending: &mut HashMap<Id, Call>,
    joined: Result<(Id, Result<Reply, End>), JoinError>,
) -> Result<(), End> {
    let (id, outcome) = joined.map_err(|_| End::HandlerFailed)?;
    let reply = outcome?;
    let call = pending.remove(&id).ok_or(End::HandlerFailed)?;
    let _ = call.done.send((reply, call.tickets));
    Ok(())
}

async fn supervise<F, R, G>(
    actor: Arc<Actor<Wire>>,
    client: Client,
    handlers: Reads<F, G>,
    mut commands: mpsc::Receiver<Call>,
    mut inbox: mpsc::Receiver<(i64, Request)>,
    mut signal: mpsc::Receiver<End>,
    mut cancel: oneshot::Receiver<()>,
) -> (End, HashMap<Id, Call>)
where
    F: Fn(Client, Lookup) -> R + Send + Sync + 'static,
    R: Future<Output = LookupResult> + Send + 'static,
    G: Fn(Metadata) -> LookupResult + Send + Sync + 'static,
{
    let handlers = Arc::new(handlers);
    let mut pending = HashMap::new();
    let mut calls = JoinSet::new();
    let mut replies = JoinSet::new();
    let reason = loop {
        tokio::select! {
            biased;
            _ = &mut cancel => break End::Closed,
            Some(reason) = signal.recv() => break reason,
            _ = actor.closed() => {
                // The last reply and EOF can arrive on the same reader poll.
                commands.close();
                let _ = timeout(FINAL_REPLY_GRACE, async {
                    while let Some(result) = calls.join_next_with_id().await {
                        let _ = deliver(&mut pending, result);
                    }
                }).await;
                break End::Closed;
            },
            Some(result) = calls.join_next_with_id() => {
                if let Err(reason) = deliver(&mut pending, result) { break reason; }
            },
            Some(result) = replies.join_next() => {
                let response = match result {
                    Ok(Ok(response)) => response,
                    Ok(Err(_)) => break End::Deadline,
                    Err(_) => break End::HandlerFailed,
                };
                let Ok(frame) = wire::encode(&response) else { break End::Invalid };
                match actor.try_send(frame) {
                    Ok(()) => (),
                    Err(RpcError::QueueFull) => break End::Busy,
                    Err(_) => break End::Closed,
                }
            },
            Some(call) = commands.recv(), if calls.len() < PER_PEER => {
                if !call.done.is_closed() {
                    let worker = calls.spawn(execute(actor.clone(), call.query.clone(), call.deadline));
                    pending.insert(worker.id(), call);
                }
            },
            Some((id, query)) = inbox.recv(), if replies.len() < PER_PEER => {
                let handlers = handlers.clone();
                let client = client.clone();
                replies.spawn(async move {
                    timeout(DEADLINE, async move {
                        let result = match query {
                            Request::Read(query) => (handlers.lookup)(client, query).await,
                            Request::Permissions {} => (handlers.metadata)(Metadata::Permissions),
                            Request::InventoryHead {} => (handlers.metadata)(Metadata::InventoryHead),
                            Request::InventoryChanged {} => (handlers.metadata)(Metadata::InventoryChanged),
                            Request::Heartbeat {} => Ok(Value::from("pong")),
                        };
                        OutgoingResponse::new(id.into(), result)
                    }).await
                });
            }
        }
    };
    commands.close();
    calls.shutdown().await;
    replies.shutdown().await;
    (reason, pending)
}
