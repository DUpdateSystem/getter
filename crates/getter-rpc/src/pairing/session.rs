//! Production authenticated peer RPC session over Karet JSON-RPC.
//!
//! Runs lightweight `heartbeat` (`"pong"`, never `world.list`) and
//! `permissions.get {}` refresh via `PermissionSync` on separate schedules over
//! an already-authenticated stream. Never listens, dials, or grants local access
//! from advisory remote permission copies.

use getter_operations::local_settings::{
    addresses::{self, AddressAnnouncement, SignedAddressAnnouncement},
    grants::{PeerSession, PermissionSnapshot, PermissionSync},
    local_node_id, pairing, Error,
};
use karet_jsonrpc::{
    framing::line_delimited::LineDelimited, Actor, Classified, Envelope, Framing, Link,
    OutgoingRequest, OutgoingResponse, RequestId, ResponseError, RpcError,
};
use serde::{
    de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor},
    Serialize,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    task::{Id, JoinError, JoinHandle, JoinSet},
    time::{sleep, timeout, timeout_at, Instant},
};

pub const SESSIONS: usize = 4;
pub const CALLS: usize = 6;
pub const PER_PEER: usize = 2;
pub const FRAME: usize = 96 * 1024;
pub const OUTBOX: usize = 4;
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

const IO_LIMIT: Duration = Duration::from_secs(10);
const CALL_DEADLINE: Duration = Duration::from_secs(15);
const ACTOR_DEADLINE: Duration = Duration::from_secs(12);
const FINAL_REPLY_GRACE: Duration = Duration::from_millis(50);

const METHOD_HEARTBEAT: &str = "heartbeat";
const METHOD_PERMISSIONS: &str = "permissions.get";
const METHOD_ADDRESSES: &str = "addresses.get";

const MAX_NODES: usize = 1024;
const MAX_LEVELS: usize = 12;
const MAX_TEXT: usize = 16 * 1024;
const MAX_ITEMS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerSessionEnd {
    Closed,
    Busy,
    Invalid,
    Deadline,
    HandlerFailed,
    HeartbeatFailed,
    Unpaired,
}

/// Host-owned bounded session pool and per-peer advisory `PermissionSync` table.
#[derive(Clone)]
pub struct PeerSessions {
    sessions: Arc<Semaphore>,
    calls: Arc<Semaphore>,
    syncs: Arc<Mutex<HashMap<(String, String), PermissionSync>>>,
    advertised: Arc<Mutex<Option<SignedAddressAnnouncement>>>,
    propagation_cursor: Arc<AtomicUsize>,
}

impl Default for PeerSessions {
    fn default() -> Self {
        Self::new(SESSIONS, CALLS)
    }
}

impl PeerSessions {
    pub fn new(max_sessions: usize, max_calls: usize) -> Self {
        Self {
            sessions: Arc::new(Semaphore::new(max_sessions.max(1))),
            calls: Arc::new(Semaphore::new(max_calls.max(1))),
            syncs: Arc::new(Mutex::new(HashMap::new())),
            advertised: Arc::new(Mutex::new(None)),
            propagation_cursor: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn available(&self) -> (usize, usize) {
        (
            self.sessions.available_permits(),
            self.calls.available_permits(),
        )
    }

    /// Read the current advisory remote permission copy for an active peer session.
    /// Never consult this for local authorization.
    pub fn remote_permissions(
        &self,
        peer: &PeerSession,
    ) -> Result<Option<PermissionSnapshot>, Error> {
        let key = (peer.local_id().to_owned(), peer.peer_id().to_owned());
        let sync = {
            let guard = self.syncs.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&key).cloned()
        };
        match sync {
            Some(sync) => sync.current(peer),
            None => Ok(None),
        }
    }

    /// Read the current advisory remote permission copy by peer UUID for the
    /// active local node identity in `dir`. Never consult this for local authorization.
    pub fn remote_permissions_for_peer(
        &self,
        dir: &Path,
        peer_id: &str,
    ) -> Result<Option<PermissionSnapshot>, Error> {
        let local_id = local_node_id(dir)?.to_string();
        let peer_id = peer_id.to_ascii_lowercase();
        let sync = {
            let guard = self.syncs.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&(local_id, peer_id)).cloned()
        };
        match sync {
            Some(sync) => sync.current_active(),
            None => Ok(None),
        }
    }

    /// Configure a locally signed address announcement to advertise to
    /// authenticated peers over `addresses.get {}`. Empty by default.
    pub fn set_signed_announcement(&self, signed: Option<SignedAddressAnnouncement>) {
        let mut guard = self.advertised.lock().unwrap_or_else(|e| e.into_inner());
        *guard = signed;
    }

    /// Read the current valid, unexpired discovered address announcement for a paired peer.
    pub fn discovered_addresses_for_peer(
        &self,
        dir: &Path,
        peer_id: &str,
    ) -> Result<Option<AddressAnnouncement>, Error> {
        addresses::active_for_peer(dir, peer_id, addresses::now_unix())
    }

    fn sync_for(&self, peer: &PeerSession) -> PermissionSync {
        let key = (peer.local_id().to_owned(), peer.peer_id().to_owned());
        let mut guard = self.syncs.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entry(key)
            .or_insert_with(|| PermissionSync::new(peer))
            .clone()
    }

    /// Own an authenticated stream until disconnect, unpair, or heartbeat failure.
    ///
    /// Runs permission refresh and lightweight `heartbeat` on separate schedules
    /// without holding any lock across `.await`.
    pub async fn serve<S>(&self, stream: S, peer: Arc<PeerSession>) -> PeerSessionEnd
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Acquire the session pool slot before touching PermissionSync so a Busy
        // rejection never bumps the epoch of an already-live stream for this peer.
        let Ok(slot) = self.sessions.clone().try_acquire_owned() else {
            return PeerSessionEnd::Busy;
        };
        let sync = self.sync_for(&peer);
        let initial_bind = sync.bind(peer.clone());
        let session = self.open_with_slot(slot, stream, peer.clone());
        let client = session.client.clone();

        // Separate schedule 1: authenticated-stream permission refresh.
        // Bind once (retrying only if bind itself hit IdentityBusy), then reuse
        // that same PermissionRefresh epoch handle across transient RPC/lock-busy
        // retries so an older stream can never bump a newer stream's epoch.
        let refresh_task = tokio::spawn({
            let client = client.clone();
            let peer = peer.clone();
            let sync = sync.clone();
            async move {
                let mut backoffs = [15u64, 30, 60, 120, 200, 200].into_iter();
                let handle = {
                    let mut initial = Some(initial_bind);
                    loop {
                        let bind_result = initial.take().unwrap_or_else(|| sync.bind(peer.clone()));
                        match bind_result {
                            Ok(handle) => break handle,
                            Err(Error::Pairing(pairing::Failure::IdentityBusy)) => {
                                let Some(ms) = backoffs.next() else { return };
                                sleep(Duration::from_millis(ms)).await;
                            }
                            Err(_) => return,
                        }
                    }
                };
                loop {
                    let reply = match client.permissions().await {
                        Ok(reply) => reply,
                        Err(
                            RpcError::QueueFull
                            | RpcError::Peer {
                                error: ResponseError { code: -32603, .. },
                                ..
                            },
                        ) => {
                            let Some(ms) = backoffs.next() else { break };
                            sleep(Duration::from_millis(ms)).await;
                            continue;
                        }
                        Err(_) => break,
                    };
                    loop {
                        match handle.try_observe(reply.clone()) {
                            Ok(_) => return,
                            Err(Error::Pairing(pairing::Failure::IdentityBusy)) => {
                                let Some(ms) = backoffs.next() else { return };
                                sleep(Duration::from_millis(ms)).await;
                            }
                            Err(_) => return,
                        }
                    }
                }
            }
        });

        // Separate schedule 2: authenticated-stream discovered-address sync (pull).
        let address_sync_task = tokio::spawn({
            let client = client.clone();
            let peer = peer.clone();
            async move {
                let mut backoffs = [15u64, 30, 60, 120, 200, 200].into_iter();
                loop {
                    let reply = match client.addresses().await {
                        Ok(reply) => reply,
                        Err(
                            RpcError::QueueFull
                            | RpcError::Peer {
                                error: ResponseError { code: -32603, .. },
                                ..
                            },
                        ) => {
                            let Some(ms) = backoffs.next() else { break };
                            sleep(Duration::from_millis(ms)).await;
                            continue;
                        }
                        Err(_) => break,
                    };
                    let Some(list) = reply.get("announcements").and_then(|v| {
                        serde_json::from_value::<Vec<SignedAddressAnnouncement>>(v.clone()).ok()
                    }) else {
                        break;
                    };
                    loop {
                        match addresses::record_announcements(
                            peer.dir(),
                            &list,
                            addresses::now_unix(),
                        ) {
                            Ok(_) => return,
                            Err(Error::Pairing(pairing::Failure::IdentityBusy)) => {
                                let Some(ms) = backoffs.next() else { return };
                                sleep(Duration::from_millis(ms)).await;
                            }
                            Err(_) => return,
                        }
                    }
                }
            }
        });

        // Separate schedule 3: lightweight heartbeat on the original authenticated stream.
        let mut heartbeat_task = tokio::spawn({
            let client = client.clone();
            async move {
                let mut missed = false;
                loop {
                    sleep(HEARTBEAT_INTERVAL).await;
                    match client.heartbeat().await {
                        Ok(value) if value == "pong" => missed = false,
                        Err(RpcError::QueueFull) => (),
                        Err(RpcError::Timeout) if !missed => missed = true,
                        _ => return PeerSessionEnd::HeartbeatFailed,
                    }
                }
            }
        });

        let unpaired = peer.unpair_watch().cancelled();
        let mut session_task = session.task;
        let _shutdown = session._shutdown;

        let end = tokio::select! {
            biased;
            _ = unpaired => {
                refresh_task.abort();
                address_sync_task.abort();
                heartbeat_task.abort();
                drop(_shutdown);
                let _ = refresh_task.await;
                let _ = address_sync_task.await;
                let _ = heartbeat_task.await;
                let _ = session_task.await;
                PeerSessionEnd::Unpaired
            }
            end = &mut heartbeat_task => {
                refresh_task.abort();
                address_sync_task.abort();
                drop(_shutdown);
                let _ = refresh_task.await;
                let _ = address_sync_task.await;
                let _ = session_task.await;
                end.unwrap_or(PeerSessionEnd::HeartbeatFailed)
            }
            end = &mut session_task => {
                refresh_task.abort();
                address_sync_task.abort();
                heartbeat_task.abort();
                drop(_shutdown);
                let _ = refresh_task.await;
                let _ = address_sync_task.await;
                let _ = heartbeat_task.await;
                end.unwrap_or(PeerSessionEnd::HandlerFailed)
            }
        };
        end
    }

    fn open_with_slot<S>(
        &self,
        slot: OwnedSemaphorePermit,
        stream: S,
        peer: Arc<PeerSession>,
    ) -> LiveSession
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send, commands) = mpsc::channel(PER_PEER);
        let client = Client {
            send,
            local: Arc::new(Semaphore::new(PER_PEER)),
            global: self.calls.clone(),
        };
        let (shutdown, cancel) = oneshot::channel();
        let advertised = self.advertised.clone();
        let propagation_cursor = self.propagation_cursor.clone();
        let task = tokio::spawn(async move {
            let _slot = slot;
            let (retired, drained) = oneshot::channel();
            let (read, write) = tokio::io::split(Tracked {
                stream,
                _retired: retired,
            });
            let (reads, inbox) = mpsc::channel(PER_PEER);
            let (stop, signal) = mpsc::channel(1);
            let actor = Arc::new(Actor::start(Wire { reads, stop }, read, write));
            let (reason, pending) = supervise(
                actor,
                peer,
                advertised,
                propagation_cursor,
                commands,
                inbox,
                signal,
                cancel,
            )
            .await;
            let _ = drained.await;
            drop(pending);
            reason
        });
        LiveSession {
            client,
            task,
            _shutdown: shutdown,
        }
    }
}

struct LiveSession {
    client: Client,
    task: JoinHandle<PeerSessionEnd>,
    _shutdown: oneshot::Sender<()>,
}

#[derive(Clone)]
struct Client {
    send: mpsc::Sender<Call>,
    local: Arc<Semaphore>,
    global: Arc<Semaphore>,
}

type Reply = Result<Value, RpcError>;
type Tickets = (OwnedSemaphorePermit, OwnedSemaphorePermit);

struct Call {
    query: Request,
    deadline: Instant,
    done: oneshot::Sender<(Reply, Tickets)>,
    tickets: Tickets,
}

impl Client {
    async fn permissions(&self) -> Reply {
        self.call(Request::Permissions {}, CALL_DEADLINE).await
    }

    async fn heartbeat(&self) -> Reply {
        self.call(Request::Heartbeat {}, CALL_DEADLINE).await
    }

    async fn addresses(&self) -> Reply {
        self.call(Request::Addresses {}, CALL_DEADLINE).await
    }

    async fn call(&self, query: Request, budget: Duration) -> Reply {
        if self.send.is_closed() {
            return Err(RpcError::Closed);
        }
        if budget.is_zero() {
            return Err(RpcError::Timeout);
        }
        let deadline = Instant::now() + budget.min(CALL_DEADLINE);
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
        match timeout_at(deadline, answer).await {
            Ok(Ok((reply, _tickets))) if Instant::now() < deadline => reply,
            Ok(Err(_)) if Instant::now() < deadline => Err(RpcError::Closed),
            _ => Err(RpcError::Timeout),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(untagged)]
enum Request {
    Permissions {},
    Heartbeat {},
    Addresses {},
}

impl Request {
    fn method(&self) -> &'static str {
        match self {
            Self::Permissions {} => METHOD_PERMISSIONS,
            Self::Heartbeat {} => METHOD_HEARTBEAT,
            Self::Addresses {} => METHOD_ADDRESSES,
        }
    }
}

struct Tracked<S> {
    stream: S,
    _retired: oneshot::Sender<()>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Lines;

impl Framing for Lines {
    type Error = io::Error;

    async fn read_frame<R: AsyncBufRead + Send + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
        if r.fill_buf().await?.is_empty() {
            return Ok(None);
        }
        let mut line = Vec::with_capacity(FRAME + 1);
        timeout(
            IO_LIMIT,
            r.take((FRAME + 1) as u64).read_until(b'\n', &mut line),
        )
        .await??;
        if line.pop() != Some(b'\n') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        check_structure(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(line))
    }

    async fn write_frame<W: AsyncWrite + Send + Unpin>(w: &mut W, body: &[u8]) -> io::Result<()> {
        timeout(IO_LIMIT, LineDelimited::write_frame(w, body)).await?
    }
}

fn encode(message: &impl Serialize) -> serde_json::Result<Vec<u8>> {
    let mut bytes = vec![0; FRAME];
    let mut writer = io::Cursor::new(&mut bytes[..]);
    serde_json::to_writer(&mut writer, message)?;
    let len = writer.position() as usize;
    bytes.truncate(len);
    check_structure(&bytes)?;
    Ok(bytes)
}

struct Wire {
    reads: mpsc::Sender<(i64, Request)>,
    stop: mpsc::Sender<PeerSessionEnd>,
}

type Message = Classified<i64, Result<Value, ResponseError>, (i64, Request)>;

fn parse(mut v: Value) -> Option<Message> {
    let obj = v.as_object_mut()?;
    if obj.remove("jsonrpc")?.as_str()? != "2.0" {
        return None;
    }
    let id = obj.remove("id")?.as_i64()?;
    if let Some(method) = obj.remove("method") {
        if obj.len() != 1 {
            return None;
        }
        let params = obj.remove("params")?;
        let fields = params.as_object()?;
        if method == METHOD_HEARTBEAT && fields.is_empty() {
            return Some(Classified::Message((id, Request::Heartbeat {})));
        }
        if method == METHOD_PERMISSIONS && fields.is_empty() {
            return Some(Classified::Message((id, Request::Permissions {})));
        }
        if method == METHOD_ADDRESSES && fields.is_empty() {
            return Some(Classified::Message((id, Request::Addresses {})));
        }
        return None;
    }
    if obj.len() != 1 {
        return None;
    }
    let outcome = match obj.remove("result") {
        Some(value) => Ok(value),
        None => Err(serde_json::from_value(obj.remove("error")?).ok()?),
    };
    Some(Classified::Response { id, outcome })
}

impl Envelope for Wire {
    type Framing = Lines;
    type Id = i64;
    type Outcome = Result<Value, ResponseError>;
    type Message = (i64, Request);
    const OUTBOUND_CHANNEL_CAPACITY: usize = OUTBOX;

    fn request_id(seq: i64) -> i64 {
        seq
    }

    fn encode_request<P: Serialize>(
        &self,
        id: &i64,
        method: &str,
        params: P,
    ) -> serde_json::Result<Vec<u8>> {
        encode(&OutgoingRequest::new(
            RequestId::Number(*id),
            method,
            params,
        ))
    }

    fn classify(&self, v: Value) -> Message {
        parse(v).unwrap_or_else(|| {
            let _ = self.stop.try_send(PeerSessionEnd::Invalid);
            Classified::Malformed("outside the authenticated peer session profile")
        })
    }

    fn route(&self, read: Self::Message, _: &Link) {
        if self.reads.try_send(read).is_err() {
            let _ = self.stop.try_send(PeerSessionEnd::Busy);
        }
    }
}

async fn execute(
    actor: Arc<Actor<Wire>>,
    query: Request,
    deadline: Instant,
) -> Result<Reply, PeerSessionEnd> {
    if Instant::now() >= deadline {
        return Ok(Err(RpcError::Timeout));
    }
    let method = query.method();
    let op = actor.request_with(method, query, ACTOR_DEADLINE);
    let outcome = timeout_at(deadline, op)
        .await
        .map_err(|_| PeerSessionEnd::Deadline)?;
    Ok(outcome.and_then(|result| {
        result.map_err(|error| RpcError::Peer {
            method: method.into(),
            error,
        })
    }))
}

fn deliver(
    pending: &mut HashMap<Id, Call>,
    joined: Result<(Id, Result<Reply, PeerSessionEnd>), JoinError>,
) -> Result<(), PeerSessionEnd> {
    let (id, outcome) = joined.map_err(|_| PeerSessionEnd::HandlerFailed)?;
    let reply = outcome?;
    let call = pending.remove(&id).ok_or(PeerSessionEnd::HandlerFailed)?;
    let _ = call.done.send((reply, call.tickets));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn supervise(
    actor: Arc<Actor<Wire>>,
    peer: Arc<PeerSession>,
    advertised: Arc<Mutex<Option<SignedAddressAnnouncement>>>,
    propagation_cursor: Arc<AtomicUsize>,
    mut commands: mpsc::Receiver<Call>,
    mut inbox: mpsc::Receiver<(i64, Request)>,
    mut signal: mpsc::Receiver<PeerSessionEnd>,
    mut cancel: oneshot::Receiver<()>,
) -> (PeerSessionEnd, HashMap<Id, Call>) {
    let mut pending = HashMap::new();
    let mut calls = JoinSet::new();
    let mut replies = JoinSet::new();
    let reason = loop {
        tokio::select! {
            biased;
            _ = &mut cancel => break PeerSessionEnd::Closed,
            Some(reason) = signal.recv() => break reason,
            _ = actor.closed() => {
                commands.close();
                let _ = timeout(FINAL_REPLY_GRACE, async {
                    while let Some(result) = calls.join_next_with_id().await {
                        let _ = deliver(&mut pending, result);
                    }
                }).await;
                break PeerSessionEnd::Closed;
            }
            Some(result) = calls.join_next_with_id() => {
                if let Err(reason) = deliver(&mut pending, result) {
                    break reason;
                }
            }
            Some(result) = replies.join_next() => {
                let response = match result {
                    Ok(Ok(response)) => response,
                    Ok(Err(_)) => break PeerSessionEnd::Deadline,
                    Err(_) => break PeerSessionEnd::HandlerFailed,
                };
                let Ok(frame) = encode(&response) else {
                    break PeerSessionEnd::Invalid;
                };
                match actor.try_send(frame) {
                    Ok(()) => (),
                    Err(RpcError::QueueFull) => break PeerSessionEnd::Busy,
                    Err(_) => break PeerSessionEnd::Closed,
                }
            }
            Some(call) = commands.recv(), if calls.len() < PER_PEER => {
                if !call.done.is_closed() {
                    let worker = calls.spawn(execute(actor.clone(), call.query.clone(), call.deadline));
                    pending.insert(worker.id(), call);
                }
            }
            Some((id, query)) = inbox.recv(), if replies.len() < PER_PEER => {
                let peer = peer.clone();
                let advertised = advertised.clone();
                let cursor = propagation_cursor.clone();
                replies.spawn(async move {
                    timeout(CALL_DEADLINE, async move {
                        let result = match query {
                            Request::Heartbeat {} => Ok(Value::from("pong")),
                            Request::Permissions {} => peer
                                .granted_permissions()
                                .map(|grant| json!(grant))
                                .map_err(|_| ResponseError::new(-32603, "grant unavailable")),
                            Request::Addresses {} => handle_addresses_get(&peer, &advertised, &cursor),
                        };
                        OutgoingResponse::new(id.into(), result)
                    })
                    .await
                });
            }
        }
    };
    commands.close();
    calls.shutdown().await;
    replies.shutdown().await;
    (reason, pending)
}

const MAX_ANNOUNCEMENTS_PER_REPLY: usize = 8;
const MAX_ADDRESSES_REPLY_BYTES: usize = 64 * 1024;

fn handle_addresses_get(
    peer: &PeerSession,
    advertised: &Mutex<Option<SignedAddressAnnouncement>>,
    propagation_cursor: &AtomicUsize,
) -> Result<Value, ResponseError> {
    peer.verify_active()
        .map_err(|_| ResponseError::new(-32603, "grant unavailable"))?;
    let now = addresses::now_unix();
    let target_scope = peer.address_scope();
    let mut out: Vec<SignedAddressAnnouncement> = Vec::new();
    let mut used_bytes: usize = 32;
    let try_push = |out: &mut Vec<SignedAddressAnnouncement>,
                    used_bytes: &mut usize,
                    item: SignedAddressAnnouncement| {
        if out.len() >= MAX_ANNOUNCEMENTS_PER_REPLY {
            return;
        }
        let Ok(item_len) = serde_json::to_vec(&item).map(|v| v.len().saturating_add(1)) else {
            return;
        };
        if used_bytes.saturating_add(item_len) > MAX_ADDRESSES_REPLY_BYTES {
            return;
        }
        *used_bytes = used_bytes.saturating_add(item_len);
        out.push(item);
    };
    if let Some(own) = advertised.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        if own.announcement.peer_id == peer.local_id()
            && own.announcement.validate(now).is_ok()
            && own.announcement.scope.allows_propagation_to(target_scope)
        {
            try_push(&mut out, &mut used_bytes, own);
        }
    }
    if let Ok(mut propagated) =
        addresses::propagatable_announcements(peer.dir(), peer.peer_id(), target_scope, now)
    {
        propagated.sort_by(|a, b| a.announcement.peer_id.cmp(&b.announcement.peer_id));
        let remaining_slots = MAX_ANNOUNCEMENTS_PER_REPLY.saturating_sub(out.len());
        if propagated.len() > remaining_slots && remaining_slots > 0 {
            let start =
                propagation_cursor.fetch_add(remaining_slots, Ordering::Relaxed) % propagated.len();
            propagated.rotate_left(start);
        }
        for item in propagated {
            try_push(&mut out, &mut used_bytes, item);
        }
    }
    Ok(json!({ "announcements": out }))
}

struct Walk<'a> {
    left: &'a mut usize,
    levels: usize,
}

impl Walk<'_> {
    fn count_node<E: DeError>(&mut self) -> Result<(), E> {
        if self.levels == 0 || *self.left == 0 {
            return Err(E::custom("peer session JSON tree budget"));
        }
        *self.left -= 1;
        Ok(())
    }

    fn child(&mut self) -> Walk<'_> {
        Walk {
            left: self.left,
            levels: self.levels - 1,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(mut self, d: D) -> Result<(), D::Error> {
        self.count_node()?;
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded peer session JSON")
    }
    fn visit_unit<E: DeError>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E: DeError>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: DeError>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: DeError>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: DeError>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: DeError>(self, s: &str) -> Result<(), E> {
        if s.len() > MAX_TEXT {
            return Err(E::custom("peer session JSON text budget"));
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        let mut count = 0;
        while seq.next_element_seed(self.child())?.is_some() {
            count += 1;
            if count > MAX_ITEMS {
                return Err(A::Error::custom("peer session JSON list budget"));
            }
        }
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            self.child().count_node()?;
            if key.len() > MAX_TEXT || keys.len() == MAX_ITEMS {
                return Err(A::Error::custom("peer session JSON object budget"));
            }
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate JSON object field"));
            }
            map.next_value_seed(self.child())?;
        }
        Ok(())
    }
}

fn check_structure(bytes: &[u8]) -> serde_json::Result<()> {
    let mut left = MAX_NODES;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    Walk {
        left: &mut left,
        levels: MAX_LEVELS,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()
}
