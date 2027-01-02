//! Production authenticated peer RPC session over Karet JSON-RPC.
//!
//! Runs lightweight `heartbeat` (`"pong"`, never `world.list`) and
//! `permissions.get {}` refresh via `PermissionSync` on separate schedules over
//! an already-authenticated stream. Never listens, dials, or grants local access
//! from advisory remote permission copies.

use getter_operations::local_settings::grants::delivery::{
    self, DeliveryServeError, DELIVERY_MAX_PATH,
};
pub use getter_operations::local_settings::grants::delivery::{
    CachedCopyView, DeliveryEnvelope, DeliveryReceiptOutcome, DeliverySubmitReply, OutboxEntryView,
    OutboxState, SignedDeliveryReceipt, DELIVERY_MAX_HOPS, DELIVERY_MAX_PAYLOAD_BYTES,
    DELIVERY_MAX_PLAINTEXT_BYTES, OFFLINE_DELIVERY_DEFAULT_TTL_SECS,
    OFFLINE_DELIVERY_MAX_LIFETIME_SECS,
};
#[cfg(target_os = "linux")]
use getter_operations::local_settings::grants::{
    PendingRelayRequest, Reconciliation, RelayServeError,
};
pub use getter_operations::local_settings::grants::{
    RelayOp, RelayRequest, SealedRelayReply, RELAY_CLOCK_SKEW_SECS, RELAY_ONLINE_DEFAULT_TTL_SECS,
    RELAY_ONLINE_MAX_LIFETIME_SECS,
};
use getter_operations::local_settings::{
    addresses::{self, AddressAnnouncement, SignedAddressAnnouncement},
    grants::{
        valid_relay_nonce, InventoryLink, InventoryRuntime, InventoryStream, PeerSession,
        PermissionSnapshot, PermissionSync, RelayReplayCache, RELAY_MAX_HOPS, RELAY_MAX_PATH,
    },
    local_node_id, pairing, Error,
};
use getter_storage::PeerSnapshot;
use karet_jsonrpc::{
    Actor, Classified, Envelope, Framing, Link, OutgoingRequest, OutgoingResponse, RequestId,
    ResponseError, RpcError,
};
use serde::Deserialize;
use serde::{
    de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor},
    Serialize,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    task::{Id, JoinError, JoinHandle, JoinSet},
    time::{sleep, timeout, timeout_at, Instant},
};

pub const SESSIONS: usize = 4;
pub const CALLS: usize = 6;
pub const PER_PEER: usize = 4;
pub const FRAME: usize = 96 * 1024;
pub const OUTBOX: usize = 4;
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

const IO_LIMIT: Duration = Duration::from_secs(15);
const CALL_DEADLINE: Duration = Duration::from_secs(35);
const ACTOR_DEADLINE: Duration = Duration::from_secs(30);
const HEARTBEAT_DEADLINE: Duration = Duration::from_secs(12);
const FINAL_REPLY_GRACE: Duration = Duration::from_millis(50);

const METHOD_HEARTBEAT: &str = "heartbeat";
const METHOD_PERMISSIONS: &str = "permissions.get";
const METHOD_ADDRESSES: &str = "addresses.get";
const METHOD_INVENTORY_HEAD: &str = "inventory.head";
const METHOD_INVENTORY_CHANGED: &str = "inventory.changed";
const METHOD_STATUS_GET: &str = "status.get";
const METHOD_RELAY: &str = "relay.request";
const METHOD_DELIVERY_SUBMIT: &str = "delivery.submit";
const METHOD_DELIVERY_RECEIPT: &str = "delivery.receipt";
const METHOD_DELIVERY_TASK_STATUS: &str = "delivery.task_status";
const METHOD_DELIVERY_ENC_KEY: &str = "delivery.enc_key";

pub type LocalStateProvider =
    Arc<dyn Fn(&str) -> delivery::intent::LocalInstalledState + Send + Sync>;
const RELAY_INFLIGHT: usize = 16;
const INVENTORY_BLOCK_BYTES: usize = 64 * 1024;
const INVENTORY_SNAPSHOT_BYTES: usize = 1024 * 1024;
const INVENTORY_MAX_APPS: usize = 128;

const MAX_NODES: usize = 1024;
const MAX_LEVELS: usize = 12;
const MAX_TEXT: usize = 16 * 1024;
/// Largest relay payload (one 64 KiB inventory block) plus the AES-256-GCM tag.
const MAX_RELAY_CIPHERTEXT: usize = (65536usize + 16).div_ceil(3) * 4;
const MAX_ITEMS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryAttemptOutcome {
    /// Target authenticated the originator and returned a verified signed receipt.
    Confirmed(SignedDeliveryReceipt),
    /// A bridge persisted an offline copy because the target is currently unreachable.
    /// This is NOT a target receipt; the sender remains waiting/unconfirmed.
    CachedOffline {
        bridge: String,
        expires_at_unix: i64,
    },
    /// No receipt was received (timeout, disconnect, or transient error).
    /// Timeout does NOT imply execution failure; the request stays queued for retry.
    Unconfirmed,
}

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
    inventory: Arc<Mutex<Option<Arc<InventoryRuntime>>>>,
    /// Live authenticated streams by remote peer id, used only to pick an available next hop.
    routes: Arc<Mutex<HashMap<String, Vec<Route>>>>,
    relay_slots: Arc<Semaphore>,
    relay_replay: Arc<RelayReplayCache>,
    route_seq: Arc<AtomicUsize>,
    delivery_policy: Arc<Mutex<delivery::intent::DeliveryPolicy>>,
    target_platform: Arc<Mutex<delivery::intent::TargetPlatform>>,
    local_state_provider: Arc<Mutex<Option<LocalStateProvider>>>,
    #[cfg(target_os = "linux")]
    signing_key: Arc<Mutex<Option<Arc<tokio_rustls::rustls::sign::CertifiedKey>>>>,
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
            inventory: Arc::new(Mutex::new(None)),
            routes: Arc::new(Mutex::new(HashMap::new())),
            relay_slots: Arc::new(Semaphore::new(RELAY_INFLIGHT)),
            relay_replay: Arc::new(RelayReplayCache::new()),
            route_seq: Arc::new(AtomicUsize::new(0)),
            delivery_policy: Arc::new(Mutex::new(delivery::intent::DeliveryPolicy::default())),
            target_platform: Arc::new(Mutex::new(delivery::intent::TargetPlatform::current())),
            local_state_provider: Arc::new(Mutex::new(None)),
            #[cfg(target_os = "linux")]
            signing_key: Arc::new(Mutex::new(None)),
        }
    }

    /// Whether this host has a registered live session from `local_id` to `peer_id`.
    #[doc(hidden)]
    pub fn has_route(&self, local_id: &str, peer_id: &str) -> bool {
        self.find_route_state(local_id, peer_id, false)
    }

    /// Whether the route is registered and the initial session exchanges have finished.
    #[doc(hidden)]
    pub fn is_route_ready(&self, local_id: &str, peer_id: &str) -> bool {
        self.find_route_state(local_id, peer_id, true)
    }

    fn find_route_state(&self, local_id: &str, peer_id: &str, require_ready: bool) -> bool {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer_id)
            .is_some_and(|list| {
                list.iter().any(|r| {
                    r.local_id == local_id
                        && (!require_ready
                            || (r.startup.load(Ordering::Acquire) == 0
                                && r.client.local.available_permits() == PER_PEER))
                })
            })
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

    /// Attach or detach the process-lifetime InventoryRuntime used to serve
    /// inventory.head / status.get / inventory.changed and drive subscriber sync.
    pub fn set_inventory_runtime(&self, runtime: Option<Arc<InventoryRuntime>>) {
        *self.inventory.lock().unwrap_or_else(|e| e.into_inner()) = runtime;
    }

    /// Return the currently attached InventoryRuntime, if any.
    pub fn inventory_runtime(&self) -> Option<Arc<InventoryRuntime>> {
        self.inventory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[cfg(target_os = "linux")]
    pub fn set_signing_key(&self, key: Option<Arc<tokio_rustls::rustls::sign::CertifiedKey>>) {
        *self.signing_key.lock().unwrap_or_else(|e| e.into_inner()) = key;
    }

    #[cfg(target_os = "linux")]
    fn resolve_signing_key(
        &self,
        dir: &Path,
    ) -> Result<Arc<tokio_rustls::rustls::sign::CertifiedKey>, Error> {
        if let Some(key) = self
            .signing_key
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Ok(key);
        }
        getter_operations::local_settings::local_node_key(dir)
    }

    /// Send an end-to-end signed `relay.request` through an active authenticated bridge
    /// session (`via_peer`) toward `target`, verifying and decrypting the target's sealed reply.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn relay_request(
        &self,
        dir: &Path,
        via_peer: &str,
        target: &str,
        op: RelayOp,
        node: Option<u32>,
        block: Option<String>,
        hops_left: u8,
        ttl_secs: Option<i64>,
    ) -> Result<Value, Error> {
        let ttl_secs = ttl_secs.unwrap_or(RELAY_ONLINE_DEFAULT_TTL_SECS);
        if ttl_secs <= 0 || ttl_secs > RELAY_ONLINE_MAX_LIFETIME_SECS {
            return Err(Error::Invalid("relay expiry exceeds limit".into()));
        }
        let now = addresses::now_unix();
        let expires_at_unix = now.saturating_add(ttl_secs);
        let key = self.resolve_signing_key(dir)?;
        let pending = PendingRelayRequest::new(
            dir,
            &key,
            target,
            op,
            node,
            block,
            hops_left,
            expires_at_unix,
        )?;
        let local = pending.request().origin.clone();
        let route = {
            let table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            table
                .get(via_peer)
                .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
                .cloned()
        };
        let Some(route) = route else {
            return Err(Error::Invalid("relay bridge unavailable".into()));
        };
        let budget = Duration::from_secs(u64::try_from(ttl_secs).unwrap_or(1).clamp(1, 30));
        let raw = route
            .client
            .relay(pending.request().clone(), budget)
            .await
            .map_err(|e| Error::Storage(e.to_string()))?;
        let sealed: SealedRelayReply = serde_json::from_value(raw)
            .map_err(|_| Error::Invalid("invalid sealed relay reply".into()))?;
        pending.open_reply(dir, sealed)
    }

    #[cfg(target_os = "linux")]
    pub async fn relay_inventory_head(
        &self,
        dir: &Path,
        via_peer: &str,
        target: &str,
        hops_left: u8,
        ttl_secs: Option<i64>,
    ) -> Result<Value, Error> {
        self.relay_request(
            dir,
            via_peer,
            target,
            RelayOp::InventoryHead,
            None,
            None,
            hops_left,
            ttl_secs,
        )
        .await
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn relay_status_get(
        &self,
        dir: &Path,
        via_peer: &str,
        target: &str,
        node: u32,
        block: Option<String>,
        hops_left: u8,
        ttl_secs: Option<i64>,
    ) -> Result<Value, Error> {
        self.relay_request(
            dir,
            via_peer,
            target,
            RelayOp::StatusGet,
            Some(node),
            block,
            hops_left,
            ttl_secs,
        )
        .await
    }

    /// Reconcile a subscribed source's inventory through a bridge using `InventoryRuntime::reconcile_copy`
    /// and end-to-end authenticated, sealed `relay.request` calls.
    #[cfg(target_os = "linux")]
    pub async fn reconcile_relayed_inventory(
        &self,
        dir: &Path,
        via_peer: &str,
        target: &str,
        hops_left: u8,
        ttl_secs: Option<i64>,
    ) -> Result<Reconciliation, Error> {
        let Some(rt) = self.inventory_runtime() else {
            return Err(Error::Storage("inventory runtime unavailable".into()));
        };
        let stream = RelayedInventoryStream {
            sessions: self.clone(),
            dir: dir.to_path_buf(),
            via_peer: via_peer.to_owned(),
            target: target.to_owned(),
            hops_left,
            ttl_secs,
        };
        rt.reconcile_copy(target, &stream).await
    }

    /// Enqueue a new signed best-effort delivery request in this profile's persistent outbox
    /// (defaulting to a 3-day offline lifetime). If an unconfirmed request already exists for
    /// the same `(target, scope_key)`, this acts as an active resend: allocating a new
    /// `request_id`, `sent_at_ms`, and persistent `send_seq` while stopping automatic retries
    /// of the older request.
    /// Configure sender TTL and receiver max age for this host's delivery path.
    /// Run sliding-window expiry pruning on `delivery.db` (startup / intermittent / periodic).
    pub fn prune_delivery_store(&self, dir: &Path) -> Result<delivery::PruneReport, Error> {
        delivery::prune_delivery_store(dir, addresses::now_unix())
    }

    /// Check target execution deduplication health without mutating or re-arming a lost DB.
    pub fn check_target_dedup_state(
        &self,
        dir: &Path,
    ) -> Result<delivery::TargetDedupState, Error> {
        delivery::check_target_dedup_state(dir)
    }

    /// Recover from target execution dedup loss by rotating receiving generation and requiring
    /// every paired peer to reconfirm before delivery admission resumes.
    pub fn recover_target_dedup_loss(&self, dir: &Path) -> Result<String, Error> {
        delivery::recover_target_dedup_loss(dir)
    }

    pub fn set_delivery_policy(&self, policy: delivery::intent::DeliveryPolicy) {
        *self
            .delivery_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = policy;
    }

    pub fn delivery_policy(&self) -> delivery::intent::DeliveryPolicy {
        *self
            .delivery_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Configure local target platform (host-local only; never sender-controlled).
    pub fn set_target_platform(&self, platform: delivery::intent::TargetPlatform) {
        *self
            .target_platform
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = platform;
    }

    /// Configure local installed-state inspector for target-side idempotent re-evaluation (no execution).
    pub fn set_local_state_provider(&self, provider: Option<LocalStateProvider>) {
        *self
            .local_state_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = provider;
    }

    /// Explicitly fetch, verify (ML-DSA-65 against Book), and persist a connected peer's static X25519 key.
    #[cfg(target_os = "linux")]
    pub async fn exchange_enc_key(&self, dir: &Path, peer_id: &str) -> Result<(), Error> {
        let local = local_node_id(dir)?.to_string();
        let route = {
            let table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            table
                .get(peer_id)
                .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
                .cloned()
        };
        let Some(route) = route else {
            return Err(Error::Invalid("peer session not online".into()));
        };
        let raw = route
            .client
            .delivery_enc_key(CALL_DEADLINE)
            .await
            .map_err(|_| Error::Invalid("enc key exchange failed".into()))?;
        let ann: delivery::intent::SignedEncKeyAnnouncement = serde_json::from_value(raw)
            .map_err(|_| Error::Invalid("invalid peer encryption key announcement".into()))?;
        let mut backoffs = [15u64, 30, 60, 120, 200, 200].into_iter();
        loop {
            match delivery::intent::verify_and_register_peer_enc_key(dir, peer_id, &ann) {
                Err(Error::Pairing(pairing::Failure::IdentityBusy)) => {
                    let Some(ms) = backoffs.next() else {
                        return Err(pairing::Failure::IdentityBusy.into());
                    };
                    sleep(Duration::from_millis(ms)).await;
                }
                other => return other,
            }
        }
    }

    /// Send a target's signed ongoing task status receipt to `next_hop` (origin or bridge).
    pub async fn send_task_status(
        &self,
        dir: &Path,
        next_hop: &str,
        receipt: delivery::intent::SignedTaskStatusReceipt,
    ) -> Result<bool, Error> {
        let local = local_node_id(dir)?.to_string();
        let route = {
            let table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            table
                .get(next_hop)
                .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
                .cloned()
        };
        let Some(route) = route else {
            return Err(Error::Invalid("peer session not online".into()));
        };
        let raw = route
            .client
            .delivery_task_status(receipt, CALL_DEADLINE)
            .await
            .map_err(|_| Error::Invalid("task status delivery failed".into()))?;
        Ok(raw
            .get("accepted")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    #[cfg(target_os = "linux")]
    pub fn enqueue_delivery(
        &self,
        dir: &Path,
        target: &str,
        scope_key: &str,
        payload: &str,
        ttl_secs: Option<i64>,
    ) -> Result<DeliveryEnvelope, Error> {
        let key = self.resolve_signing_key(dir)?;
        delivery::enqueue_delivery(
            dir,
            &key,
            target,
            scope_key,
            payload,
            ttl_secs,
            addresses::now_unix(),
            delivery::now_unix_ms(),
        )
    }

    /// Submit a delivery envelope over an active authenticated peer session (`via_peer`).
    /// Missing receipts or timeouts return `Ok(DeliveryAttemptOutcome::Unconfirmed)` rather
    /// than treating timeout as execution failure.
    #[cfg(target_os = "linux")]
    pub async fn submit_delivery(
        &self,
        dir: &Path,
        via_peer: &str,
        envelope: DeliveryEnvelope,
    ) -> Result<DeliveryAttemptOutcome, Error> {
        let now = addresses::now_unix();
        let local = envelope.origin.clone();
        let route = {
            let table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            table
                .get(via_peer)
                .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
                .cloned()
        };
        let Some(route) = route else {
            let _ = delivery::mark_outbox_state(
                dir,
                &envelope.request_id,
                OutboxState::WaitingOnline,
                now,
            );
            return Ok(DeliveryAttemptOutcome::Unconfirmed);
        };
        let budget = Duration::from_secs(
            u64::try_from(envelope.expires_at_unix - now)
                .unwrap_or(1)
                .clamp(1, 30),
        );
        let raw = match route.client.delivery_submit(envelope.clone(), budget).await {
            Ok(v) => v,
            Err(_) => {
                let _ = delivery::mark_outbox_state(
                    dir,
                    &envelope.request_id,
                    OutboxState::Unconfirmed,
                    now,
                );
                return Ok(DeliveryAttemptOutcome::Unconfirmed);
            }
        };
        let reply: DeliverySubmitReply = match serde_json::from_value(raw) {
            Ok(r) => r,
            Err(_) => {
                let _ = delivery::mark_outbox_state(
                    dir,
                    &envelope.request_id,
                    OutboxState::Unconfirmed,
                    now,
                );
                return Ok(DeliveryAttemptOutcome::Unconfirmed);
            }
        };
        match reply {
            DeliverySubmitReply::Delivered { receipt } => {
                delivery::record_verified_receipt(dir, &receipt, now)?;
                Ok(DeliveryAttemptOutcome::Confirmed(receipt))
            }
            DeliverySubmitReply::CachedOffline {
                bridge,
                expires_at_unix,
            } => {
                let _ = delivery::mark_outbox_state(
                    dir,
                    &envelope.request_id,
                    OutboxState::WaitingOnline,
                    now,
                );
                Ok(DeliveryAttemptOutcome::CachedOffline {
                    bridge,
                    expires_at_unix,
                })
            }
        }
    }

    /// Automatically retry all unexpired unconfirmed outbox items for `target` over `via_peer`,
    /// preserving each request's original `request_id`, `sent_at_ms`, `send_seq`, and expiry.
    #[cfg(target_os = "linux")]
    pub async fn retry_pending_deliveries(
        &self,
        dir: &Path,
        via_peer: &str,
        target: &str,
    ) -> Result<Vec<DeliveryAttemptOutcome>, Error> {
        let pending = delivery::pending_retries(dir, target, addresses::now_unix())?;
        let mut outcomes = Vec::with_capacity(pending.len());
        for env in pending {
            outcomes.push(self.submit_delivery(dir, via_peer, env).await?);
        }
        Ok(outcomes)
    }

    /// Inspect local outbox entries, showing originator, waiting-online status, and confirmation state.
    pub fn outbox_status(&self, dir: &Path) -> Result<Vec<OutboxEntryView>, Error> {
        delivery::outbox_status(dir, addresses::now_unix())
    }

    /// Inspect offline delivery copies persisted on this bridge, showing originator and waiting-online status.
    pub fn cached_delivery_copies(&self, dir: &Path) -> Result<Vec<CachedCopyView>, Error> {
        delivery::cached_copies_view(dir, addresses::now_unix())
    }

    /// Clear local offline delivery copies on this bridge only.
    /// Does NOT broadcast, revoke, forge failure/target receipts, or alter receiving generation.
    pub fn clear_cached_delivery_copies(
        &self,
        dir: &Path,
        target: Option<&str>,
    ) -> Result<usize, Error> {
        delivery::clear_cached_copies(dir, target, addresses::now_unix())
    }

    /// Best-effort flush of persisted unexpired offline copies addressed to `target` once `target` is online.
    pub async fn flush_cached_deliveries_for_peer(
        &self,
        dir: &Path,
        target: &str,
    ) -> Result<usize, Error> {
        let now = addresses::now_unix();
        let copies = delivery::copies_for_target(dir, target, now)?;
        let pending_receipts = delivery::receipts_for_origin(dir, target, now)?;
        let pending_statuses = delivery::intent::task_statuses_for_origin(dir, target, now)?;
        if copies.is_empty() && pending_receipts.is_empty() && pending_statuses.is_empty() {
            return Ok(0);
        }
        let local = local_node_id(dir)?.to_string();
        let route = {
            let table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            table
                .get(target)
                .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
                .cloned()
        };
        let Some(route) = route else {
            return Ok(0);
        };
        let mut forwarded = 0usize;
        for env in copies {
            let budget = Duration::from_secs(
                u64::try_from(env.expires_at_unix - now)
                    .unwrap_or(1)
                    .clamp(1, 30),
            );
            if let Ok(raw) = route.client.delivery_submit(env.clone(), budget).await {
                if let Ok(DeliverySubmitReply::Delivered { receipt }) =
                    serde_json::from_value::<DeliverySubmitReply>(raw)
                {
                    let _ = delivery::remove_cached_copy(dir, &env.request_id, now);
                    forwarded += 1;
                    // Best-effort forward the signed target receipt back to origin if online.
                    let origin_route = {
                        let table = self.routes.lock().unwrap_or_else(|e| e.into_inner());
                        table
                            .get(&receipt.origin)
                            .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
                            .cloned()
                    };
                    let delivered_receipt = if let Some(origin_route) = origin_route {
                        origin_route
                            .client
                            .delivery_receipt(receipt.clone(), CALL_DEADLINE)
                            .await
                            .is_ok()
                    } else {
                        false
                    };
                    if !delivered_receipt {
                        let _ = delivery::cache_offline_receipt(
                            dir,
                            &receipt,
                            env.expires_at_unix,
                            now,
                        );
                    }
                }
            }
        }
        // Also flush any cached target receipts waiting for this peer as an origin!
        for receipt in pending_receipts {
            if route
                .client
                .delivery_receipt(receipt.clone(), CALL_DEADLINE)
                .await
                .is_ok()
            {
                let _ = delivery::remove_cached_receipt(dir, &receipt.request_id, now);
            }
        }
        for st in pending_statuses {
            if route
                .client
                .delivery_task_status(st.clone(), CALL_DEADLINE)
                .await
                .is_ok()
            {
                let _ = delivery::intent::remove_cached_task_status(
                    dir,
                    &st.request_id,
                    st.status,
                    st.updated_at_unix,
                );
            }
        }
        Ok(forwarded)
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
        let inventory_runtime = self.inventory_runtime();
        let inventory_link = inventory_runtime
            .as_ref()
            .and_then(|rt| InventoryLink::new(rt.clone(), peer.clone()).ok())
            .map(Arc::new);
        let session = self.open_with_slot(
            slot,
            stream,
            peer.clone(),
            inventory_runtime,
            inventory_link.clone(),
            self.routes.clone(),
            self.relay_slots.clone(),
            self.relay_replay.clone(),
            self.delivery_policy.clone(),
            self.target_platform.clone(),
            self.local_state_provider.clone(),
            #[cfg(target_os = "linux")]
            self.signing_key.clone(),
        );
        let client = session.client.clone();
        let route_seq = self.route_seq.fetch_add(1, Ordering::Relaxed);
        let route_peer = peer.peer_id().to_owned();
        let startup = Arc::new(AtomicUsize::new(0));
        let startup_guard = || {
            startup.fetch_add(1, Ordering::AcqRel);
            StartupGuard(startup.clone())
        };
        #[cfg(target_os = "linux")]
        let enc_startup = startup_guard();
        let flush_startup = startup_guard();
        let refresh_startup = startup_guard();
        let address_startup = startup_guard();
        let inventory_startup = inventory_link.as_ref().map(|_| startup_guard());
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(route_peer.clone())
            .or_default()
            .push(Route {
                seq: route_seq,
                client: client.clone(),
                local_id: peer.local_id().to_owned(),
                startup: startup.clone(),
            });
        let _route = RouteGuard {
            routes: self.routes.clone(),
            peer: route_peer.clone(),
            seq: route_seq,
        };
        let flush_sessions = self.clone();
        let flush_dir = peer.dir().to_path_buf();
        let flush_target = route_peer;
        #[cfg(target_os = "linux")]
        let _enc_key_task = AbortOnDrop::new(tokio::spawn({
            let client = client.clone();
            let dir = peer.dir().to_path_buf();
            let peer_id = peer.peer_id().to_owned();
            async move {
                let _startup = enc_startup;
                if let Ok(raw) = client.delivery_enc_key(CALL_DEADLINE).await {
                    if let Ok(ann) =
                        serde_json::from_value::<delivery::intent::SignedEncKeyAnnouncement>(raw)
                    {
                        let mut backoffs = [15u64, 30, 60, 120, 200, 200].into_iter();
                        while let Err(Error::Pairing(pairing::Failure::IdentityBusy)) =
                            delivery::intent::verify_and_register_peer_enc_key(&dir, &peer_id, &ann)
                        {
                            let Some(ms) = backoffs.next() else { break };
                            sleep(Duration::from_millis(ms)).await;
                        }
                    }
                }
            }
        }));
        let flush_task = tokio::spawn(async move {
            let _startup = flush_startup;
            let _ = flush_sessions
                .flush_cached_deliveries_for_peer(&flush_dir, &flush_target)
                .await;
        });

        // Separate schedule 1: authenticated-stream permission refresh.
        // Bind once (retrying only if bind itself hit IdentityBusy), then reuse
        // that same PermissionRefresh epoch handle across transient RPC/lock-busy
        // retries so an older stream can never bump a newer stream's epoch.
        let refresh_task = AbortOnDrop::new(tokio::spawn({
            let client = client.clone();
            let peer = peer.clone();
            let sync = sync.clone();
            async move {
                let _startup = refresh_startup;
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
        }));

        // Separate schedule 2: authenticated-stream discovered-address sync (pull).
        let address_sync_task = AbortOnDrop::new(tokio::spawn({
            let client = client.clone();
            let peer = peer.clone();
            async move {
                let _startup = address_startup;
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
        }));

        // Separate schedule 3: event-driven + periodic inventory sync (only when runtime attached).
        let inventory_task = inventory_link.map(|link| {
            let client = client.clone();
            AbortOnDrop::new(tokio::spawn(async move {
                let mut inventory_startup = inventory_startup;
                let adapter = SessionInventoryStream { client };
                let mut busy_retries = 0u8;
                let mut retry_timers: JoinSet<()> = JoinSet::new();
                tokio::select! {
                    biased;
                    _ = link.announce(&adapter) => (),
                    _ = link.follow(&adapter, |event| {
                        inventory_startup.take();
                        while retry_timers.try_join_next().is_some() {}
                        if matches!(event, Err(Error::Pairing(pairing::Failure::IdentityBusy)))
                            && busy_retries < 6
                        {
                            busy_retries += 1;
                            let retry_link = link.clone();
                            let delay = Duration::from_millis(15 * u64::from(busy_retries));
                            retry_timers.spawn(async move {
                                sleep(delay).await;
                                retry_link.hint_received();
                            });
                        } else if event.is_ok() {
                            busy_retries = 0;
                        }
                    }) => (),
                }
                retry_timers.shutdown().await;
            }))
        });

        // Separate schedule 4: lightweight heartbeat on the original authenticated stream.
        let mut heartbeat_task = AbortOnDrop::new(tokio::spawn({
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
        }));

        let unpaired = peer.unpair_watch().cancelled();
        let mut session_task = session.task;
        let _shutdown = session._shutdown;

        let end = tokio::select! {
            biased;
            _ = unpaired => {
                refresh_task.abort();
                address_sync_task.abort();
                if let Some(t) = &inventory_task {
                    t.abort();
                }
                heartbeat_task.abort();
                drop(_shutdown);
                let _ = refresh_task.finish().await;
                let _ = address_sync_task.finish().await;
                if let Some(t) = inventory_task {
                    let _ = t.finish().await;
                }
                let _ = heartbeat_task.finish().await;
                let _ = session_task.await;
                PeerSessionEnd::Unpaired
            }
            end = heartbeat_task.0.as_mut().expect("heartbeat task live") => {
                heartbeat_task.0 = None;
                refresh_task.abort();
                address_sync_task.abort();
                if let Some(t) = &inventory_task {
                    t.abort();
                }
                drop(_shutdown);
                let _ = refresh_task.finish().await;
                let _ = address_sync_task.finish().await;
                if let Some(t) = inventory_task {
                    let _ = t.finish().await;
                }
                let _ = session_task.await;
                end.unwrap_or(PeerSessionEnd::HeartbeatFailed)
            }
            end = &mut session_task => {
                refresh_task.abort();
                address_sync_task.abort();
                if let Some(t) = &inventory_task {
                    t.abort();
                }
                heartbeat_task.abort();
                drop(_shutdown);
                let _ = refresh_task.finish().await;
                let _ = address_sync_task.finish().await;
                if let Some(t) = inventory_task {
                    let _ = t.finish().await;
                }
                let _ = heartbeat_task.finish().await;
                end.unwrap_or(PeerSessionEnd::HandlerFailed)
            }
        };
        flush_task.abort();
        end
    }

    #[allow(clippy::too_many_arguments)]
    fn open_with_slot<S>(
        &self,
        slot: OwnedSemaphorePermit,
        stream: S,
        peer: Arc<PeerSession>,
        inventory: Option<Arc<InventoryRuntime>>,
        inventory_link: Option<Arc<InventoryLink>>,
        routes: Arc<Mutex<HashMap<String, Vec<Route>>>>,
        relay_slots: Arc<Semaphore>,
        relay_replay: Arc<RelayReplayCache>,
        delivery_policy: Arc<Mutex<delivery::intent::DeliveryPolicy>>,
        target_platform: Arc<Mutex<delivery::intent::TargetPlatform>>,
        local_state_provider: Arc<Mutex<Option<LocalStateProvider>>>,
        #[cfg(target_os = "linux")] signing_key: Arc<
            Mutex<Option<Arc<tokio_rustls::rustls::sign::CertifiedKey>>>,
        >,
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
                inventory,
                inventory_link,
                routes,
                relay_slots,
                relay_replay,
                delivery_policy,
                target_platform,
                local_state_provider,
                #[cfg(target_os = "linux")]
                signing_key,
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

/// Aborts its wrapped Tokio task if dropped before completion (e.g. when
/// `PeerSessions::serve` is cancelled by `LocalHost::stop()` or an outer `select!`).
struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn abort(&self) {
        if let Some(handle) = &self.0 {
            handle.abort();
        }
    }

    async fn finish(mut self) -> Option<Result<T, JoinError>> {
        match self.0.take() {
            Some(handle) => Some(handle.await),
            None => None,
        }
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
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
        self.call(Request::Heartbeat {}, HEARTBEAT_DEADLINE).await
    }

    async fn addresses(&self) -> Reply {
        self.call(Request::Addresses {}, CALL_DEADLINE).await
    }

    async fn inventory_head(&self) -> Reply {
        self.call(Request::InventoryHead {}, CALL_DEADLINE).await
    }

    async fn inventory_changed(&self) -> Reply {
        self.call(Request::InventoryChanged {}, CALL_DEADLINE).await
    }

    async fn status_get(&self, node: u32, block: Option<String>) -> Reply {
        self.call(Request::StatusGet(Lookup { node, block }), CALL_DEADLINE)
            .await
    }

    async fn relay(&self, relay: RelayRequest, budget: Duration) -> Reply {
        // Startup exchanges can temporarily fill the outbound queue. A local QueueFull
        // means the request was not sent, so retry only that error, within the budget.
        let started = Instant::now();
        let retry_limit = budget.min(Duration::from_secs(2));
        let mut remaining = budget;
        loop {
            match self.call(Request::Relay(relay.clone()), remaining).await {
                Err(RpcError::QueueFull) => {
                    let delay = Duration::from_millis(20);
                    if started.elapsed() + delay >= retry_limit {
                        return Err(RpcError::QueueFull);
                    }
                    sleep(delay).await;
                    remaining = budget.saturating_sub(started.elapsed());
                }
                result => return result,
            }
        }
    }

    async fn delivery_submit(&self, env: DeliveryEnvelope, budget: Duration) -> Reply {
        self.call(Request::DeliverySubmit(env), budget).await
    }

    async fn delivery_receipt(&self, receipt: SignedDeliveryReceipt, budget: Duration) -> Reply {
        self.call(Request::DeliveryReceipt(receipt), budget).await
    }

    async fn delivery_task_status(
        &self,
        receipt: delivery::intent::SignedTaskStatusReceipt,
        budget: Duration,
    ) -> Reply {
        self.call(Request::DeliveryTaskStatus(receipt), budget)
            .await
    }

    async fn delivery_enc_key(&self, budget: Duration) -> Reply {
        self.call(Request::DeliveryEncKey {}, budget).await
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

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    node: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    block: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(untagged)]
enum Request {
    Heartbeat {},
    Permissions {},
    Addresses {},
    InventoryHead {},
    InventoryChanged {},
    StatusGet(Lookup),
    Relay(RelayRequest),
    DeliverySubmit(DeliveryEnvelope),
    DeliveryReceipt(SignedDeliveryReceipt),
    DeliveryTaskStatus(delivery::intent::SignedTaskStatusReceipt),
    DeliveryEncKey {},
}

impl Request {
    fn method(&self) -> &'static str {
        match self {
            Self::Heartbeat {} => METHOD_HEARTBEAT,
            Self::Permissions {} => METHOD_PERMISSIONS,
            Self::Addresses {} => METHOD_ADDRESSES,
            Self::InventoryHead {} => METHOD_INVENTORY_HEAD,
            Self::InventoryChanged {} => METHOD_INVENTORY_CHANGED,
            Self::StatusGet(_) => METHOD_STATUS_GET,
            Self::Relay(_) => METHOD_RELAY,
            Self::DeliverySubmit(_) => METHOD_DELIVERY_SUBMIT,
            Self::DeliveryReceipt(_) => METHOD_DELIVERY_RECEIPT,
            Self::DeliveryTaskStatus(_) => METHOD_DELIVERY_TASK_STATUS,
            Self::DeliveryEncKey {} => METHOD_DELIVERY_ENC_KEY,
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
        loop {
            let chunk = timeout(IO_LIMIT, r.fill_buf()).await??;
            if chunk.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if line.len() + take > FRAME + 1 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                line.extend_from_slice(&chunk[..pos]);
                r.consume(take);
                break;
            }
            let avail = chunk.len();
            if line.len() + avail > FRAME {
                return Err(io::ErrorKind::InvalidData.into());
            }
            line.extend_from_slice(chunk);
            r.consume(avail);
        }
        check_structure(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(line))
    }

    async fn write_frame<W: AsyncWrite + Send + Unpin>(w: &mut W, body: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let mut rest = body;
        while !rest.is_empty() {
            let n = timeout(IO_LIMIT, w.write(rest)).await??;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[n..];
        }
        let mut nl: &[u8] = b"\n";
        while !nl.is_empty() {
            let n = timeout(IO_LIMIT, w.write(nl)).await??;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            nl = &nl[n..];
        }
        timeout(IO_LIMIT, w.flush()).await??;
        Ok(())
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
        if method == METHOD_INVENTORY_HEAD && fields.is_empty() {
            return Some(Classified::Message((id, Request::InventoryHead {})));
        }
        if method == METHOD_INVENTORY_CHANGED && fields.is_empty() {
            return Some(Classified::Message((id, Request::InventoryChanged {})));
        }
        if method == METHOD_RELAY {
            let relay: RelayRequest = serde_json::from_value(params).ok()?;
            if relay.block.as_deref().is_some_and(|h| !valid_sha256_hex(h)) {
                return None;
            }
            return Some(Classified::Message((id, Request::Relay(relay))));
        }
        if method == METHOD_DELIVERY_SUBMIT {
            let env: DeliveryEnvelope = serde_json::from_value(params).ok()?;
            return Some(Classified::Message((id, Request::DeliverySubmit(env))));
        }
        if method == METHOD_DELIVERY_RECEIPT {
            let receipt: SignedDeliveryReceipt = serde_json::from_value(params).ok()?;
            return Some(Classified::Message((id, Request::DeliveryReceipt(receipt))));
        }
        if method == METHOD_DELIVERY_TASK_STATUS {
            let receipt: delivery::intent::SignedTaskStatusReceipt =
                serde_json::from_value(params).ok()?;
            return Some(Classified::Message((
                id,
                Request::DeliveryTaskStatus(receipt),
            )));
        }
        if method == METHOD_DELIVERY_ENC_KEY && fields.is_empty() {
            return Some(Classified::Message((id, Request::DeliveryEncKey {})));
        }
        if method == METHOD_STATUS_GET {
            let lookup: Lookup = serde_json::from_value(params).ok()?;
            if lookup
                .block
                .as_deref()
                .is_some_and(|h| !valid_sha256_hex(h))
            {
                return None;
            }
            return Some(Classified::Message((id, Request::StatusGet(lookup))));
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
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(Err(RpcError::Timeout));
    }
    let method = query.method();
    let op = actor.request_with(method, query, remaining.min(ACTOR_DEADLINE));
    let outcome = match timeout_at(deadline, op).await {
        Ok(outcome) => outcome,
        Err(_) => return Ok(Err(RpcError::Timeout)),
    };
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
    inventory: Option<Arc<InventoryRuntime>>,
    inventory_link: Option<Arc<InventoryLink>>,
    routes: Arc<Mutex<HashMap<String, Vec<Route>>>>,
    relay_slots: Arc<Semaphore>,
    relay_replay: Arc<RelayReplayCache>,
    delivery_policy: Arc<Mutex<delivery::intent::DeliveryPolicy>>,
    target_platform: Arc<Mutex<delivery::intent::TargetPlatform>>,
    local_state_provider: Arc<Mutex<Option<LocalStateProvider>>>,
    #[cfg(target_os = "linux")] signing_key: Arc<
        Mutex<Option<Arc<tokio_rustls::rustls::sign::CertifiedKey>>>,
    >,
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
                let inventory = inventory.clone();
                let inventory_link = inventory_link.clone();
                let routes = routes.clone();
                let relay_slots = relay_slots.clone();
                let relay_replay = relay_replay.clone();
                let delivery_policy = delivery_policy.clone();
                let target_platform = target_platform.clone();
                let local_state_provider = local_state_provider.clone();
                #[cfg(target_os = "linux")]
                let signing_key = signing_key.clone();
                replies.spawn(async move {
                    timeout(CALL_DEADLINE, async move {
                        let result = match query {
                            Request::Heartbeat {} => Ok(Value::from("pong")),
                            Request::Permissions {} => peer
                                .granted_permissions()
                                .map(|grant| json!(grant))
                                .map_err(|_| ResponseError::new(-32603, "grant unavailable")),
                            Request::Addresses {} => {
                                handle_addresses_get(&peer, &advertised, &cursor)
                            }
                            Request::InventoryHead {} => match inventory_link {
                                Some(link) => match link.head() {
                                    Ok(Some(v)) => Ok(v),
                                    Ok(None) => Err(ResponseError::new(-32603, "inventory denied")),
                                    Err(_) => {
                                        Err(ResponseError::new(-32603, "inventory unavailable"))
                                    }
                                },
                                None => Err(ResponseError::new(-32603, "inventory unavailable")),
                            },
                            Request::InventoryChanged {} => match peer.verify_active() {
                                Ok(()) => {
                                    if let Some(link) = inventory_link {
                                        link.hint_received();
                                    }
                                    Ok(Value::Bool(true))
                                }
                                Err(_) => Err(ResponseError::new(-32603, "grant unavailable")),
                            },
                            Request::Relay(relay) => {
                                handle_relay(
                                    &peer,
                                    relay,
                                    inventory.as_ref(),
                                    &routes,
                                    &relay_slots,
                                    &relay_replay,
                                    #[cfg(target_os = "linux")]
                                    &signing_key,
                                )
                                .await
                            }
                            Request::DeliverySubmit(env) => {
                                handle_delivery_submit(
                                    &peer,
                                    env,
                                    &routes,
                                    &relay_slots,
                                    &delivery_policy,
                                    &target_platform,
                                    &local_state_provider,
                                    #[cfg(target_os = "linux")]
                                    &signing_key,
                                )
                                .await
                            }
                            Request::DeliveryEncKey {} => {
                                handle_delivery_enc_key(
                                    &peer,
                                    #[cfg(target_os = "linux")]
                                    &signing_key,
                                )
                                .await
                            }
                            Request::DeliveryReceipt(receipt) => {
                                handle_delivery_receipt(&peer, receipt, &routes, &relay_slots).await
                            }
                            Request::DeliveryTaskStatus(receipt) => {
                                handle_delivery_task_status(&peer, receipt, &routes).await
                            }
                            Request::StatusGet(lookup) => match inventory {
                                Some(rt) => {
                                    match rt.read(&peer, lookup.node, lookup.block.as_deref()) {
                                        Ok(Some(v)) => Ok(v),
                                        Ok(None) => {
                                            Err(ResponseError::new(-32603, "inventory denied"))
                                        }
                                        Err(Error::Invalid(_)) => {
                                            Err(ResponseError::new(-32602, "block unavailable"))
                                        }
                                        Err(_) => {
                                            Err(ResponseError::new(-32603, "inventory unavailable"))
                                        }
                                    }
                                }
                                None => Err(ResponseError::new(-32603, "inventory unavailable")),
                            },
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkScope {
    Root,
    Reply,
    Ciphertext,
    Normal,
}

struct Walk<'a> {
    left: &'a mut usize,
    levels: usize,
    scope: WalkScope,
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
            scope: WalkScope::Normal,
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
        if self.scope == WalkScope::Ciphertext && s.len() > MAX_TEXT {
            if s.len() > MAX_RELAY_CIPHERTEXT
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return Err(E::custom("peer session JSON text budget"));
            }
            return Ok(());
        }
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
            let scope = match (self.scope, key.as_str()) {
                (WalkScope::Root, "result") => WalkScope::Reply,
                (WalkScope::Reply, "ciphertext") => WalkScope::Ciphertext,
                _ => WalkScope::Normal,
            };
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate JSON object field"));
            }
            let mut child = self.child();
            child.scope = scope;
            map.next_value_seed(child)?;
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
        scope: WalkScope::Root,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InventoryManifest {
    node: u32,
    blocks: Vec<String>,
}

struct SessionInventoryStream {
    client: Client,
}

impl SessionInventoryStream {
    async fn status_get_retry(
        &self,
        node: u32,
        block: Option<String>,
        wanted: &(impl Fn() -> bool + Send + Sync),
    ) -> Result<Value, Error> {
        let mut backoffs = [15u64, 30, 60, 120].into_iter();
        loop {
            if !wanted() {
                return Err(Error::Invalid("inventory transfer cancelled".into()));
            }
            match self.client.status_get(node, block.clone()).await {
                Ok(v) => return Ok(v),
                Err(RpcError::QueueFull) => {
                    let Some(ms) = backoffs.next() else {
                        return Err(Error::Storage(RpcError::QueueFull.to_string()));
                    };
                    sleep(Duration::from_millis(ms)).await;
                }
                Err(e) => return Err(Error::Storage(e.to_string())),
            }
        }
    }
}

impl InventoryStream for SessionInventoryStream {
    async fn hint(&self) {
        let _ = self.client.inventory_changed().await;
    }

    async fn head(&self) -> Result<Value, Error> {
        let mut backoffs = [15u64, 30, 60, 120].into_iter();
        loop {
            match self.client.inventory_head().await {
                Ok(v) => return Ok(v),
                Err(RpcError::QueueFull) => {
                    let Some(ms) = backoffs.next() else {
                        return Err(Error::Storage(RpcError::QueueFull.to_string()));
                    };
                    sleep(Duration::from_millis(ms)).await;
                }
                Err(e) => return Err(Error::Storage(e.to_string())),
            }
        }
    }

    async fn blocks(
        &self,
        root: &str,
        previous: Option<PeerSnapshot>,
        wanted: impl Fn() -> bool + Send + Sync,
    ) -> Result<Vec<Value>, Error> {
        if !wanted() {
            return Err(Error::Invalid("inventory transfer cancelled".into()));
        }
        // Index verified cached blocks from the previous snapshot for delta-by-digest reuse.
        let mut cached: HashMap<String, (Value, usize)> = HashMap::new();
        if let Some(old) = previous {
            let mut old_hashes = Vec::with_capacity(old.apps.len());
            let mut old_entries = Vec::with_capacity(old.apps.len());
            let mut ok = true;
            for app in old.apps {
                let mut val = json!(app);
                val.sort_all_objects();
                match serde_json::to_vec(&val) {
                    Ok(bytes) if bytes.len() <= INVENTORY_BLOCK_BYTES => {
                        let h = sha256_hex(&bytes);
                        old_hashes.push(h.clone());
                        old_entries.push((h, val, bytes.len()));
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                let old_manifest = InventoryManifest {
                    node: 1,
                    blocks: old_hashes,
                };
                if serde_json::to_vec(&old_manifest)
                    .map(|b| sha256_hex(&b) == old.root)
                    .unwrap_or(false)
                {
                    for (h, val, len) in old_entries {
                        cached.insert(h, (val, len));
                    }
                }
            }
        }

        let manifest_val = self.status_get_retry(1, None, &wanted).await?;
        let manifest: InventoryManifest = serde_json::from_value(manifest_val)
            .map_err(|_| Error::Invalid("invalid inventory manifest".into()))?;
        if manifest.node != 1
            || manifest.blocks.len() > INVENTORY_MAX_APPS
            || manifest.blocks.iter().any(|h| !valid_sha256_hex(h))
        {
            return Err(Error::Invalid("invalid inventory manifest".into()));
        }
        let manifest_bytes =
            serde_json::to_vec(&manifest).map_err(|e| Error::Storage(e.to_string()))?;
        if sha256_hex(&manifest_bytes) != root {
            return Err(Error::Invalid("inventory manifest root mismatch".into()));
        }

        let mut total_bytes = 0usize;
        let mut seen_ids: HashSet<String> = HashSet::with_capacity(manifest.blocks.len());
        let mut out = Vec::with_capacity(manifest.blocks.len());
        for hash in manifest.blocks {
            if !wanted() {
                return Err(Error::Invalid("inventory transfer cancelled".into()));
            }
            let (block, len) = if let Some((val, len)) = cached.get(&hash) {
                (val.clone(), *len)
            } else {
                let mut val = self
                    .status_get_retry(1, Some(hash.clone()), &wanted)
                    .await?;
                val.sort_all_objects();
                let bytes = serde_json::to_vec(&val).map_err(|e| Error::Storage(e.to_string()))?;
                if bytes.len() > INVENTORY_BLOCK_BYTES || sha256_hex(&bytes) != hash {
                    return Err(Error::Invalid("inventory block hash mismatch".into()));
                }
                (val, bytes.len())
            };
            total_bytes = total_bytes
                .checked_add(len)
                .filter(|&t| t <= INVENTORY_SNAPSHOT_BYTES)
                .ok_or_else(|| Error::Invalid("inventory snapshot exceeds budget".into()))?;
            let pkg_id = block
                .get("package_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::Invalid("missing inventory package_id".into()))?;
            if !seen_ids.insert(pkg_id.to_owned()) {
                return Err(Error::Invalid("duplicate inventory package_id".into()));
            }
            out.push(block);
        }
        Ok(out)
    }
}

#[cfg(target_os = "linux")]
struct RelayedInventoryStream {
    sessions: PeerSessions,
    dir: std::path::PathBuf,
    via_peer: String,
    target: String,
    hops_left: u8,
    ttl_secs: Option<i64>,
}

#[cfg(target_os = "linux")]
impl InventoryStream for RelayedInventoryStream {
    async fn hint(&self) {}

    async fn head(&self) -> Result<Value, Error> {
        self.sessions
            .relay_inventory_head(
                &self.dir,
                &self.via_peer,
                &self.target,
                self.hops_left,
                self.ttl_secs,
            )
            .await
    }

    async fn blocks(
        &self,
        root: &str,
        previous: Option<PeerSnapshot>,
        wanted: impl Fn() -> bool + Send + Sync,
    ) -> Result<Vec<Value>, Error> {
        if !wanted() {
            return Err(Error::Invalid("inventory transfer cancelled".into()));
        }
        let manifest_val = self
            .sessions
            .relay_status_get(
                &self.dir,
                &self.via_peer,
                &self.target,
                1,
                None,
                self.hops_left,
                self.ttl_secs,
            )
            .await?;
        let manifest: InventoryManifest = serde_json::from_value(manifest_val)
            .map_err(|_| Error::Invalid("invalid inventory manifest".into()))?;
        if manifest.node != 1 || manifest.blocks.len() > INVENTORY_MAX_APPS {
            return Err(Error::Invalid("invalid inventory manifest".into()));
        }
        if manifest.blocks.iter().any(|h| !valid_sha256_hex(h)) {
            return Err(Error::Invalid("invalid inventory block hash".into()));
        }
        let manifest_bytes =
            serde_json::to_vec(&manifest).map_err(|e| Error::Storage(e.to_string()))?;
        if sha256_hex(&manifest_bytes) != root {
            return Err(Error::Invalid("inventory manifest root mismatch".into()));
        }
        let mut cached: HashMap<String, (Value, usize)> = HashMap::new();
        if let Some(prev) = previous {
            for app in prev.apps {
                let mut val = json!(app);
                val.sort_all_objects();
                if let Ok(bytes) = serde_json::to_vec(&val) {
                    cached.insert(sha256_hex(&bytes), (val, bytes.len()));
                }
            }
        }
        let mut total_bytes: usize = 0;
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut out = Vec::with_capacity(manifest.blocks.len());
        for hash in manifest.blocks {
            if !wanted() {
                return Err(Error::Invalid("inventory transfer cancelled".into()));
            }
            let (block, len) = if let Some((val, len)) = cached.get(&hash) {
                (val.clone(), *len)
            } else {
                let mut val = self
                    .sessions
                    .relay_status_get(
                        &self.dir,
                        &self.via_peer,
                        &self.target,
                        1,
                        Some(hash.clone()),
                        self.hops_left,
                        self.ttl_secs,
                    )
                    .await?;
                val.sort_all_objects();
                let bytes = serde_json::to_vec(&val).map_err(|e| Error::Storage(e.to_string()))?;
                if bytes.len() > INVENTORY_BLOCK_BYTES || sha256_hex(&bytes) != hash {
                    return Err(Error::Invalid("inventory block hash mismatch".into()));
                }
                (val, bytes.len())
            };
            total_bytes = total_bytes
                .checked_add(len)
                .filter(|&t| t <= INVENTORY_SNAPSHOT_BYTES)
                .ok_or_else(|| Error::Invalid("inventory snapshot exceeds budget".into()))?;
            let pkg_id = block
                .get("package_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::Invalid("missing inventory package_id".into()))?;
            if !seen_ids.insert(pkg_id.to_owned()) {
                return Err(Error::Invalid("duplicate inventory package_id".into()));
            }
            out.push(block);
        }
        Ok(out)
    }
}

#[derive(Clone)]
struct Route {
    seq: usize,
    client: Client,
    local_id: String,
    startup: Arc<AtomicUsize>,
}

struct StartupGuard(Arc<AtomicUsize>);

impl Drop for StartupGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct RouteGuard {
    routes: Arc<Mutex<HashMap<String, Vec<Route>>>>,
    peer: String,
    seq: usize,
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = routes.get_mut(&self.peer) {
            list.retain(|r| r.seq != self.seq);
            if list.is_empty() {
                routes.remove(&self.peer);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_relay(
    peer: &PeerSession,
    mut relay: RelayRequest,
    inventory: Option<&Arc<InventoryRuntime>>,
    routes: &Mutex<HashMap<String, Vec<Route>>>,
    relay_slots: &Semaphore,
    relay_replay: &RelayReplayCache,
    #[cfg(target_os = "linux")] signing_key: &Mutex<
        Option<Arc<tokio_rustls::rustls::sign::CertifiedKey>>,
    >,
) -> Result<Value, ResponseError> {
    peer.verify_active()
        .map_err(|_| ResponseError::new(-32603, "grant unavailable"))?;
    let _slot = relay_slots
        .try_acquire()
        .map_err(|_| ResponseError::new(-32603, "relay capacity exhausted"))?;
    let now = addresses::now_unix();
    if !valid_relay_nonce(&relay.nonce) {
        return Err(ResponseError::new(-32602, "invalid relay nonce"));
    }
    if relay.expires_at_unix <= now {
        return Err(ResponseError::new(-32602, "relay request expired"));
    }
    if relay.expires_at_unix
        > now.saturating_add(RELAY_ONLINE_MAX_LIFETIME_SECS + RELAY_CLOCK_SKEW_SECS)
    {
        return Err(ResponseError::new(-32602, "relay expiry exceeds limit"));
    }
    if relay.hops_left == 0 || relay.hops_left > RELAY_MAX_HOPS {
        return Err(ResponseError::new(-32602, "relay hop limit"));
    }
    if relay.path.len() > RELAY_MAX_PATH {
        return Err(ResponseError::new(-32602, "relay path too long"));
    }
    let local = peer.local_id().to_owned();
    let incoming = peer.peer_id().to_owned();
    if relay.target == incoming {
        // Never return a request along the path it arrived on.
        return Err(ResponseError::new(
            -32602,
            "relay target is the incoming peer",
        ));
    }
    if relay.origin == local {
        return Err(ResponseError::new(-32602, "relay loop detected"));
    }
    if relay.path.iter().any(|id| id == &local) {
        return Err(ResponseError::new(-32602, "relay loop detected"));
    }

    if relay.target == local {
        // Final target: authenticate relay.origin end to end, enforce replay protection,
        // authorize relay.origin (never the bridge), and seal the reply for relay.origin.
        #[cfg(target_os = "linux")]
        {
            let Some(rt) = inventory else {
                return Err(ResponseError::new(-32603, "inventory unavailable"));
            };
            let key = {
                let configured = signing_key
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match configured {
                    Some(k) => k,
                    None => getter_operations::local_settings::local_node_key(peer.dir())
                        .map_err(|_| ResponseError::new(-32603, "inventory unavailable"))?,
                }
            };
            return match rt.serve_relayed_request(&relay, &key, now, relay_replay) {
                Ok(sealed) => Ok(json!(sealed)),
                Err(RelayServeError::Invalid(msg)) => Err(ResponseError::new(-32602, msg)),
                Err(RelayServeError::Replay) => {
                    Err(ResponseError::new(-32602, "relay replay detected"))
                }
                Err(RelayServeError::Capacity) => {
                    Err(ResponseError::new(-32603, "relay capacity exhausted"))
                }
                Err(RelayServeError::Denied) => Err(ResponseError::new(-32603, "inventory denied")),
                Err(RelayServeError::Unavailable) => {
                    Err(ResponseError::new(-32603, "inventory unavailable"))
                }
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (inventory, relay_replay);
            return Err(ResponseError::new(-32603, "relay unavailable"));
        }
    }

    // Bridge: forward only toward the named target over an available authenticated
    // connection, without subscribing, without cache/forward grants, and without
    // reading plaintext or judging endpoint permissions.
    let next = {
        let table = routes.lock().unwrap_or_else(|e| e.into_inner());
        table
            .get(&relay.target)
            .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
            .cloned()
    };
    let Some(next) = next else {
        return Err(ResponseError::new(-32603, "relay target unreachable"));
    };
    relay.hops_left -= 1;
    if relay.hops_left == 0 {
        return Err(ResponseError::new(-32602, "relay hop limit"));
    }
    relay.path.push(incoming);
    relay.path.push(local);
    if relay.path.len() > RELAY_MAX_PATH {
        return Err(ResponseError::new(-32602, "relay path too long"));
    }
    let budget = Duration::from_secs(
        u64::try_from(relay.expires_at_unix - now)
            .unwrap_or(1)
            .clamp(1, 30),
    );
    next.client
        .relay(relay, budget)
        .await
        .map_err(|e| ResponseError::new(-32603, format!("relay forward failed: {e}")))
}

#[allow(clippy::too_many_arguments)]
async fn handle_delivery_submit(
    peer: &PeerSession,
    mut env: DeliveryEnvelope,
    routes: &Mutex<HashMap<String, Vec<Route>>>,
    relay_slots: &Semaphore,
    delivery_policy: &Mutex<delivery::intent::DeliveryPolicy>,
    target_platform: &Mutex<delivery::intent::TargetPlatform>,
    local_state_provider: &Mutex<Option<LocalStateProvider>>,
    #[cfg(target_os = "linux")] signing_key: &Mutex<
        Option<Arc<tokio_rustls::rustls::sign::CertifiedKey>>,
    >,
) -> Result<Value, ResponseError> {
    peer.verify_active()
        .map_err(|_| ResponseError::new(-32603, "grant unavailable"))?;
    let _slot = relay_slots
        .try_acquire()
        .map_err(|_| ResponseError::new(-32603, "delivery capacity exhausted"))?;
    let now = addresses::now_unix();
    if let Err(err) = delivery::validate_envelope_routing(&env, now) {
        return Err(match err {
            DeliveryServeError::Invalid(msg) => ResponseError::new(-32602, msg),
            DeliveryServeError::Expired => ResponseError::new(-32602, "delivery expired"),
            DeliveryServeError::Conflict => {
                ResponseError::new(-32602, "delivery sequence conflict")
            }
            DeliveryServeError::Capacity => {
                ResponseError::new(-32603, "delivery capacity exhausted")
            }
            DeliveryServeError::Denied => ResponseError::new(-32603, "delivery denied"),
            DeliveryServeError::ReconfirmationRequired => ResponseError::new(
                -32603,
                "delivery reconfirmation required: target dedup state lost",
            ),
            DeliveryServeError::Unavailable => ResponseError::new(-32603, "delivery unavailable"),
        });
    }
    let local = peer.local_id().to_owned();
    let incoming = peer.peer_id().to_owned();
    if env.target == incoming {
        return Err(ResponseError::new(
            -32602,
            "delivery target is the incoming peer",
        ));
    }
    if env.origin == local || env.path.iter().any(|id| id == &local) {
        return Err(ResponseError::new(-32602, "delivery loop detected"));
    }
    if env.path.is_empty() {
        if env.origin != incoming {
            return Err(ResponseError::new(
                -32602,
                "direct delivery origin must match authenticated peer",
            ));
        }
    } else if env.path.last().map(String::as_str) != Some(incoming.as_str()) {
        return Err(ResponseError::new(
            -32602,
            "relayed delivery last hop must match authenticated peer",
        ));
    }

    if env.target == local {
        #[cfg(target_os = "linux")]
        {
            let key = {
                let configured = signing_key
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match configured {
                    Some(k) => k,
                    None => getter_operations::local_settings::local_node_key(peer.dir())
                        .map_err(|_| ResponseError::new(-32603, "delivery unavailable"))?,
                }
            };
            let policy = *delivery_policy.lock().unwrap_or_else(|e| e.into_inner());
            let admission = if delivery::intent::parse_intent_scope(&env.scope_key).is_some() {
                delivery::intent::admit_intent_at_target(peer.dir(), &key, &env, policy, now)
            } else {
                delivery::admit_delivery_at_target(peer.dir(), &key, &env, now).map(|receipt| {
                    delivery::intent::IntentAdmission {
                        delivery_receipt: receipt,
                        task_status: delivery::intent::TaskStatus::Admitted,
                        superseded_request_ids: Vec::new(),
                        decrypted_payload: Vec::new(),
                    }
                })
            };
            return match admission {
                Ok(adm) => {
                    // Wire Item 6 local re-evaluation and task status receipt emission (no real execution!).
                    if adm.task_status == delivery::intent::TaskStatus::Admitted {
                        if let Ok(raw_json) = std::str::from_utf8(&adm.decrypted_payload) {
                            let platform =
                                *target_platform.lock().unwrap_or_else(|e| e.into_inner());
                            let state = {
                                let provider = local_state_provider
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .clone();
                                if let Some(p) = provider {
                                    serde_json::from_str::<delivery::intent::IntentActionPayload>(
                                        raw_json,
                                    )
                                    .ok()
                                    .map(|act| p(&act.object))
                                    .unwrap_or_default()
                                } else {
                                    delivery::intent::LocalInstalledState::default()
                                }
                            };
                            if let Ok((_act, eval_status)) =
                                delivery::intent::evaluate_intent_locally(
                                    raw_json, &state, platform, false,
                                )
                            {
                                // Never execute real installs here; record AlreadySatisfied,
                                // NeedsConfirmation, or keep Admitted (dry evaluation).
                                let emitted_status = match eval_status {
                                    delivery::intent::TaskStatus::AlreadySatisfied => {
                                        delivery::intent::TaskStatus::AlreadySatisfied
                                    }
                                    delivery::intent::TaskStatus::NeedsConfirmation => {
                                        delivery::intent::TaskStatus::NeedsConfirmation
                                    }
                                    _ => delivery::intent::TaskStatus::Admitted,
                                };
                                if let Ok(st_receipt) = delivery::intent::advance_target_task_status(
                                    peer.dir(),
                                    &key,
                                    &env.request_id,
                                    emitted_status,
                                    None,
                                    now,
                                ) {
                                    // Best-effort push status receipt to origin if directly online,
                                    // else via the incoming bridge peer so it can forward or cache it.
                                    let status_route = {
                                        let table =
                                            routes.lock().unwrap_or_else(|e| e.into_inner());
                                        table
                                            .get(&env.origin)
                                            .and_then(|l| {
                                                l.iter().rev().find(|r| r.local_id == local)
                                            })
                                            .or_else(|| {
                                                table.get(&incoming).and_then(|l| {
                                                    l.iter().rev().find(|r| r.local_id == local)
                                                })
                                            })
                                            .cloned()
                                    };
                                    if let Some(route) = status_route {
                                        tokio::spawn(async move {
                                            let _ = route
                                                .client
                                                .delivery_task_status(st_receipt, CALL_DEADLINE)
                                                .await;
                                        });
                                    }
                                }
                            }
                        }
                    }
                    Ok(json!(DeliverySubmitReply::Delivered {
                        receipt: adm.delivery_receipt,
                    }))
                }
                Err(DeliveryServeError::Invalid(msg)) => Err(ResponseError::new(-32602, msg)),
                Err(DeliveryServeError::Expired) => {
                    Err(ResponseError::new(-32602, "delivery expired"))
                }
                Err(DeliveryServeError::Conflict) => {
                    Err(ResponseError::new(-32602, "delivery sequence conflict"))
                }
                Err(DeliveryServeError::Capacity) => {
                    Err(ResponseError::new(-32603, "delivery capacity exhausted"))
                }
                Err(DeliveryServeError::Denied) => {
                    Err(ResponseError::new(-32603, "delivery denied"))
                }
                Err(DeliveryServeError::ReconfirmationRequired) => Err(ResponseError::new(
                    -32603,
                    "delivery reconfirmation required: target dedup state lost",
                )),
                Err(DeliveryServeError::Unavailable) => {
                    Err(ResponseError::new(-32603, "delivery unavailable"))
                }
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(ResponseError::new(-32603, "delivery unavailable"));
        }
    }

    // Bridge: decrement hops, record path, forward if target is online, otherwise persist
    // an offline copy with bounded expiry and capacity (never extending expiry, never judging
    // endpoint permissions, never forging a target receipt).
    env.hops_left -= 1;
    if env.hops_left == 0 {
        return Err(ResponseError::new(-32602, "delivery hop limit"));
    }
    let sender_peer = incoming;
    env.path.push(local.clone());
    if env.path.len() > DELIVERY_MAX_PATH {
        return Err(ResponseError::new(-32602, "delivery path too long"));
    }
    let next = {
        let table = routes.lock().unwrap_or_else(|e| e.into_inner());
        table
            .get(&env.target)
            .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
            .cloned()
    };
    if let Some(next) = next {
        // Keep bridge forward budget strictly shorter than the origin's 30s call deadline
        // so a stalled next hop can fall back to cache_offline_copy and reply CachedOffline.
        let budget = Duration::from_secs(
            u64::try_from(env.expires_at_unix - now)
                .unwrap_or(1)
                .clamp(1, 15),
        );
        match next.client.delivery_submit(env.clone(), budget).await {
            Ok(reply) => return Ok(reply),
            Err(RpcError::Peer { error, .. }) => return Err(error),
            Err(_) => {}
        }
    }
    match delivery::cache_offline_copy(peer.dir(), &sender_peer, &env, now) {
        Ok(()) => Ok(json!(DeliverySubmitReply::CachedOffline {
            bridge: local,
            expires_at_unix: env.expires_at_unix,
        })),
        Err(DeliveryServeError::Invalid(msg)) => Err(ResponseError::new(-32602, msg)),
        Err(DeliveryServeError::Expired) => Err(ResponseError::new(-32602, "delivery expired")),
        Err(DeliveryServeError::Conflict) => {
            Err(ResponseError::new(-32602, "delivery sequence conflict"))
        }
        Err(DeliveryServeError::Capacity) => {
            Err(ResponseError::new(-32603, "delivery capacity exhausted"))
        }
        Err(DeliveryServeError::Denied) => Err(ResponseError::new(-32603, "delivery denied")),
        Err(DeliveryServeError::ReconfirmationRequired) => Err(ResponseError::new(
            -32603,
            "delivery reconfirmation required: target dedup state lost",
        )),
        Err(DeliveryServeError::Unavailable) => {
            Err(ResponseError::new(-32603, "delivery unavailable"))
        }
    }
}

async fn handle_delivery_enc_key(
    peer: &PeerSession,
    #[cfg(target_os = "linux")] signing_key: &Mutex<
        Option<Arc<tokio_rustls::rustls::sign::CertifiedKey>>,
    >,
) -> Result<Value, ResponseError> {
    peer.verify_active()
        .map_err(|_| ResponseError::new(-32603, "grant unavailable"))?;
    #[cfg(target_os = "linux")]
    {
        let key = {
            let configured = signing_key
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            match configured {
                Some(k) => k,
                None => getter_operations::local_settings::local_node_key(peer.dir())
                    .map_err(|_| ResponseError::new(-32603, "enc key unavailable"))?,
            }
        };
        let ann = delivery::intent::sign_local_enc_key(peer.dir(), &key)
            .map_err(|_| ResponseError::new(-32603, "enc key unavailable"))?;
        Ok(json!(ann))
    }
    #[cfg(not(target_os = "linux"))]
    Err(ResponseError::new(-32603, "enc key unsupported"))
}

async fn handle_delivery_task_status(
    peer: &PeerSession,
    receipt: delivery::intent::SignedTaskStatusReceipt,
    routes: &Mutex<HashMap<String, Vec<Route>>>,
) -> Result<Value, ResponseError> {
    peer.verify_active()
        .map_err(|_| ResponseError::new(-32603, "grant unavailable"))?;
    let dir = peer.dir().to_path_buf();
    let local_id = peer.local_id().to_owned();
    let now = addresses::now_unix();
    if receipt.origin == local_id {
        #[cfg(target_os = "linux")]
        {
            let accepted = delivery::intent::record_verified_task_status(&dir, &receipt, now)
                .map_err(|_| ResponseError::new(-32602, "invalid task status receipt"))?;
            return Ok(json!({ "accepted": accepted }));
        }
        #[cfg(not(target_os = "linux"))]
        return Err(ResponseError::new(-32603, "delivery unsupported"));
    }
    // Bridge: forward to origin if online, else cache until origin reconnects.
    let origin_route = {
        let table = routes.lock().unwrap_or_else(|e| e.into_inner());
        table
            .get(&receipt.origin)
            .and_then(|list| list.iter().rev().find(|r| r.local_id == local_id))
            .cloned()
    };
    if let Some(route) = origin_route {
        if let Ok(raw) = route
            .client
            .delivery_task_status(receipt.clone(), CALL_DEADLINE)
            .await
        {
            return Ok(raw);
        }
    }
    match delivery::intent::cache_offline_task_status(&dir, peer.peer_id(), &receipt, now) {
        Ok(()) => Ok(json!({ "accepted": true, "cached": true })),
        Err(DeliveryServeError::Invalid(msg)) => Err(ResponseError::new(-32602, msg)),
        Err(DeliveryServeError::Denied) => Err(ResponseError::new(-32603, "task status denied")),
        Err(DeliveryServeError::Capacity) => Err(ResponseError::new(
            -32603,
            "task status cache capacity exhausted",
        )),
        Err(_) => Err(ResponseError::new(-32603, "task status cache unavailable")),
    }
}

async fn handle_delivery_receipt(
    peer: &PeerSession,
    receipt: SignedDeliveryReceipt,
    routes: &Mutex<HashMap<String, Vec<Route>>>,
    relay_slots: &Semaphore,
) -> Result<Value, ResponseError> {
    peer.verify_active()
        .map_err(|_| ResponseError::new(-32603, "grant unavailable"))?;
    let local = peer.local_id().to_owned();
    if receipt.origin == local {
        #[cfg(target_os = "linux")]
        {
            let now = addresses::now_unix();
            let confirmed = delivery::record_verified_receipt(peer.dir(), &receipt, now)
                .map_err(|_| ResponseError::new(-32602, "invalid delivery receipt"))?;
            return Ok(Value::Bool(confirmed));
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(ResponseError::new(-32603, "delivery unavailable"));
        }
    }
    let Ok(_slot) = relay_slots.try_acquire() else {
        return Ok(Value::Bool(false));
    };
    let next = {
        let table = routes.lock().unwrap_or_else(|e| e.into_inner());
        table
            .get(&receipt.origin)
            .and_then(|list| list.iter().rev().find(|r| r.local_id == local))
            .cloned()
    };
    if let Some(next) = next {
        if let Ok(v) = next.client.delivery_receipt(receipt, CALL_DEADLINE).await {
            return Ok(v);
        }
    }
    Ok(Value::Bool(false))
}

#[cfg(test)]
mod frame_text_limit_tests {
    use super::*;

    #[test]
    fn only_sealed_reply_ciphertext_gets_the_larger_text_budget() {
        let check = |v: Value| check_structure(&serde_json::to_vec(&v).unwrap()).is_ok();
        let max = "A".repeat(MAX_RELAY_CIPHERTEXT);
        assert!(check(json!({"result":{"ciphertext":max.clone()}})));
        assert!(!check(
            json!({"result":{"ciphertext":"A".repeat(MAX_RELAY_CIPHERTEXT + 1)}})
        ));
        assert!(!check(
            json!({"result":{"ciphertext":"!".repeat(MAX_TEXT + 1)}})
        ));
        let over = "A".repeat(MAX_TEXT + 1);
        assert!(check(json!({"result":{"name":"A".repeat(MAX_TEXT)}})));
        for v in [
            json!({"result":{"name":over.clone()}}),
            json!({"params":{"ciphertext":over.clone()},"method":"relay.request"}),
            json!({"ciphertext":over.clone()}),
            json!([{"result":{"ciphertext":over.clone()}}]),
            json!({"result":{"ciphertext":[over.clone()]}}),
            json!({"result":{"ciphertext":{"ciphertext":over.clone()}}}),
            json!({"result":{"nested":{"ciphertext":over.clone()}}}),
        ] {
            assert!(!check(v.clone()), "unexpectedly accepted oversized text");
        }
        let oversized_key = json!({"result":{(over.clone()):1}});
        assert!(!check(oversized_key));
    }
}
