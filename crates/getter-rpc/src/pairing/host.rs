//! The local caller owns the runtime. Neither a peer nor a JSON parameter selects a transport.
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::transport::{authenticate_with, Admitted, Endpoint, Identity, Socket};
use super::{
    queue::SavedHandler, session::PeerSessions, Contact, PairingInbox, SavedPeer, SavedSchedule,
};
use getter_operations::local_settings::{
    addresses::{self, AddressAnnouncement, AddressScope, SignedAddressAnnouncement},
    grants::{InventoryRuntime, PeerSession, PermissionSnapshot, PublishedInventory},
    pairing::{Action, Failure, Prompt, Review, Target},
    Error,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use sha2::Digest;
use std::{
    collections::HashMap,
    future::Future,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};
use tokio::{
    runtime::{Handle, Runtime},
    sync::{oneshot, Notify},
    task::{JoinHandle, JoinSet},
    time::{timeout_at, Instant},
};

pub enum PairingReply {
    Review(Prompt, Instant),
    Paired,
}

impl PairingReply {
    pub fn into_json(self) -> serde_json::Value {
        match self {
            Self::Review(prompt, deadline) => serde_json::json!({
                "pairing":prompt,
                "remaining_ms":deadline.saturating_duration_since(Instant::now()).as_millis().min(u64::MAX as u128) as u64,
            }),
            Self::Paired => serde_json::json!({"paired":true}),
        }
    }
}

type Answer = oneshot::Sender<Result<PairingReply, Error>>;
type Owner = Pin<Box<dyn Future<Output = ()> + Send>>;
type Connect = dyn Fn(Target, Answer) -> Owner + Send + Sync;

/// A profile-local, synchronous entry point. Invoke outside Tokio with the time driver enabled.
/// An embedded host needs a continuously driven runtime; a CLI can drive a current-thread
/// runtime during one command.
pub struct LocalHost {
    pub(crate) contacts: Arc<Contacts>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    identity: Identity,
    runtime: Runtime,
}

// IPC tasks can share the slots, but never own or drop the runtime that drives them.
#[derive(Clone)]
enum PeerInventorySource {
    /// Authoritative snapshot from a completed platform inventory scan (e.g. Android api_proxy startup).
    ScannedSnapshot(Box<getter_operations::startup::StartupSnapshot>),
    /// Inventory-less desktop startup snapshot (core_bridge startup_bridge).
    /// Never overwrites a ScannedSnapshot, PersistedInventory, or persisted disk inventory.
    DesktopStartupSnapshot(Box<getter_operations::startup::StartupSnapshot>),
    /// Authoritative persisted inventory written by `device.inventory.set`.
    PersistedInventory,
    /// Local inventory was cleared by `device.inventory.set { "clear": true }`.
    Withdrawn,
}

const MAX_CACHED_PROFILES: usize = 16;

static LATEST_PEER_SOURCES: OnceLock<Mutex<HashMap<PathBuf, PeerInventorySource>>> =
    OnceLock::new();

/// Normalize equivalent spellings of one profile directory (`/p/dir`, `/p/dir/`, `/p/./dir`,
/// relative forms) so the shared source map never splits one profile across keys.
fn peer_source_key(dir: &Path) -> PathBuf {
    use std::path::Component;
    let absolute = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut key = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => (),
            Component::ParentDir => {
                key.pop();
            }
            other => key.push(other.as_os_str()),
        }
    }
    key
}

fn latest_sources() -> &'static Mutex<HashMap<PathBuf, PeerInventorySource>> {
    LATEST_PEER_SOURCES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn insert_peer_source(dir: PathBuf, source: PeerInventorySource) {
    let dir = peer_source_key(&dir);
    let Ok(mut map) = latest_sources().lock() else {
        return;
    };
    if !map.contains_key(&dir) && map.len() >= MAX_CACHED_PROFILES {
        if let Some(evict) = map.keys().next().cloned() {
            map.remove(&evict);
        }
    }
    map.insert(dir, source);
}

fn latest_peer_source(dir: &Path) -> Option<PeerInventorySource> {
    latest_sources()
        .lock()
        .ok()?
        .get(&peer_source_key(dir))
        .cloned()
}

/// Record the latest locally completed scanned startup snapshot in peer-only in-memory state
/// (single source of truth shared across api_proxy and core_bridge) so a LocalHost started
/// later for the same profile publishes it automatically without touching installed-inventory.json.
pub fn record_local_startup_snapshot(snapshot: getter_operations::startup::StartupSnapshot) {
    let dir = snapshot.bootstrap.data_dir.clone();
    insert_peer_source(
        dir,
        PeerInventorySource::ScannedSnapshot(Box::new(snapshot)),
    );
}

/// Record an inventory-less desktop startup snapshot (from core_bridge) in peer-only in-memory
/// state without changing ordinary startup or touching installed-inventory.json.
/// Returns `false` and does NOT clobber when a real `device.inventory.set` (in-memory or on disk)
/// or a scanned platform snapshot already exists for this profile.
pub fn record_desktop_startup_snapshot(
    snapshot: getter_operations::startup::StartupSnapshot,
) -> bool {
    let dir = peer_source_key(&snapshot.bootstrap.data_dir);
    let Ok(mut map) = latest_sources().lock() else {
        return false;
    };
    if matches!(
        map.get(&dir),
        Some(PeerInventorySource::ScannedSnapshot(_) | PeerInventorySource::PersistedInventory)
    ) {
        return false;
    }
    if getter_operations::device_inventory::load_installed_inventory(&snapshot.bootstrap.data_dir)
        .is_some()
    {
        return false;
    }
    if !map.contains_key(&dir) && map.len() >= MAX_CACHED_PROFILES {
        if let Some(evict) = map.keys().next().cloned() {
            map.remove(&evict);
        }
    }
    map.insert(
        dir,
        PeerInventorySource::DesktopStartupSnapshot(Box::new(snapshot)),
    );
    true
}

/// Update the single source of truth after a successful `device.inventory.set` call.
/// Invalidates any stale in-memory startup snapshot so a newer `device.inventory.set`
/// is never shadowed on live publish or LocalHost restart.
pub fn record_device_inventory_set(dir: &Path, cleared: bool) {
    if cleared {
        // Keep an explicit tombstone so the publisher withdraws what a running host
        // already published and a later host start does not fall back to disk.
        insert_peer_source(dir.to_owned(), PeerInventorySource::Withdrawn);
    } else {
        insert_peer_source(dir.to_owned(), PeerInventorySource::PersistedInventory);
    }
}

/// Inspects a JSON-RPC request/response pair for `device.inventory.set`.
/// Returns `Some(cleared)` only when the request was `device.inventory.set` and succeeded.
pub fn device_inventory_set_outcome(request: &str, response: &str) -> Option<bool> {
    let req: serde_json::Value = serde_json::from_str(request).ok()?;
    if req.get("method").and_then(serde_json::Value::as_str) != Some("device.inventory.set") {
        return None;
    }
    let resp: serde_json::Value = serde_json::from_str(response).ok()?;
    if resp.get("error").is_some() || resp.get("result").is_none() {
        return None;
    }
    let cleared = req
        .get("params")
        .and_then(|p| p.get("clear"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Some(cleared)
}

struct PublishQueueState {
    dirty: bool,
    running: bool,
    closed: bool,
    task: Option<JoinHandle<()>>,
}

type PublishRunner = Arc<dyn Fn() + Send + Sync>;

struct RunningGuard<'a>(&'a Arc<PublishQueue>);

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        // Runs on normal exit and on panic unwind. If an enqueue marked the queue dirty
        // while this worker was unwinding, respawn so that work is not stranded.
        let respawn = {
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            state.running = false;
            state.dirty && !state.closed
        };
        if respawn {
            self.0.spawn_if_idle();
        }
    }
}

struct PublishQueue {
    state: Mutex<PublishQueueState>,
    handle: Mutex<Option<tokio::runtime::Handle>>,
    runner: Mutex<Option<PublishRunner>>,
}

impl PublishQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(PublishQueueState {
                dirty: false,
                running: false,
                closed: false,
                task: None,
            }),
            handle: Mutex::new(None),
            runner: Mutex::new(None),
        }
    }

    fn attach_runtime(&self, handle: tokio::runtime::Handle) {
        *self.handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    fn enqueue(self: &Arc<Self>, dir: &Path, inventory: &Arc<InventoryRuntime>) {
        let dir = dir.to_owned();
        let inventory = Arc::clone(inventory);
        self.enqueue_runner(move || {
            publish_latest_for_dir(&dir, &inventory);
        });
    }

    fn enqueue_runner<F>(self: &Arc<Self>, runner: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.runner.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(runner));
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return;
            }
            state.dirty = true;
        }
        self.spawn_if_idle();
    }

    fn spawn_if_idle(self: &Arc<Self>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed || state.running || !state.dirty {
            return;
        }
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(handle) = handle else {
            return;
        };
        let Some(runner) = self
            .runner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return;
        };
        state.running = true;
        let queue = Arc::clone(self);
        let jh = handle.spawn_blocking(move || {
            let _guard = RunningGuard(&queue);
            loop {
                {
                    let mut state = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.closed || !state.dirty {
                        state.running = false;
                        return;
                    }
                    state.dirty = false;
                }
                runner();
            }
        });
        state.task = Some(jh);
    }

    fn close_and_take_task(&self) -> Option<JoinHandle<()>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.dirty = false;
        state.task.take()
    }
}

fn publish_latest_for_dir(dir: &Path, inventory: &InventoryRuntime) {
    match latest_peer_source(dir) {
        Some(PeerInventorySource::Withdrawn) => {
            let _ = inventory.clear_publication();
        }
        Some(
            PeerInventorySource::ScannedSnapshot(snapshot)
            | PeerInventorySource::DesktopStartupSnapshot(snapshot),
        ) => {
            let _ = inventory.capture(|| Ok(*snapshot));
        }
        Some(PeerInventorySource::PersistedInventory) | None => {
            if let Some(persisted) =
                getter_operations::device_inventory::load_installed_inventory(dir)
            {
                let _ = inventory.capture(|| {
                    getter_operations::startup::startup(dir, persisted.inventory)
                        .map_err(|e| Error::Storage(e.to_string()))
                });
            }
        }
    }
}

const DEFAULT_DELIVERY_PRUNE_INTERVAL_MS: u64 = 60_000;

pub(crate) struct Contacts {
    dir: PathBuf,
    pub(crate) inbox: Arc<PairingInbox>,
    sessions: Arc<PeerSessions>,
    inventory: Arc<InventoryRuntime>,
    network_wake: Arc<Notify>,
    connect: Box<Connect>,
    owners: Mutex<Option<JoinSet<()>>>,
    publish_queue: Arc<PublishQueue>,
    saved_queue: Mutex<Option<JoinHandle<()>>>,
    delivery_prune_task: Mutex<Option<JoinHandle<()>>>,
    delivery_prune_interval_ms: Arc<AtomicU64>,
    delivery_prune_wake: Arc<Notify>,
    limit: usize,
}

impl LocalHost {
    /// The trusted dialer must check both keys and the binding on this exact stream, without
    /// committing the selection. The serving future must own the stream until disconnection.
    pub fn new<S, D, C, F>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        dial: impl Fn(PathBuf, Target) -> D + Send + Sync + 'static,
        serve: impl Fn(S, Arc<PeerSession>) -> F + Send + Sync + 'static,
    ) -> Self
    where
        S: Send + 'static,
        D: Future<Output = Result<Contact<(S, Arc<PeerSession>), C>, Error>> + Send + 'static,
        C: Future<Output = Result<(S, Arc<PeerSession>), Error>> + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        Self::new_with_sessions(
            dir,
            runtime,
            limit,
            dial_timeout,
            Arc::new(PeerSessions::default()),
            dial,
            serve,
        )
    }

    fn new_with_sessions<S, D, C, F>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        sessions: Arc<PeerSessions>,
        dial: impl Fn(PathBuf, Target) -> D + Send + Sync + 'static,
        serve: impl Fn(S, Arc<PeerSession>) -> F + Send + Sync + 'static,
    ) -> Self
    where
        S: Send + 'static,
        D: Future<Output = Result<Contact<(S, Arc<PeerSession>), C>, Error>> + Send + 'static,
        C: Future<Output = Result<(S, Arc<PeerSession>), Error>> + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let limit = limit.get();
        let inbox = Arc::new(PairingInbox::new(limit));
        let inventory = Arc::new(InventoryRuntime::new(dir));
        let pending = inbox.clone();
        let profile = dir.to_owned();
        let dial = Arc::new(dial);
        let serve = Arc::new(serve);
        let connect = move |target: Target, reply: Answer| -> Owner {
            let (dir, inbox, dial, serve) = (
                profile.clone(),
                pending.clone(),
                dial.clone(),
                serve.clone(),
            );
            let until = Instant::now().checked_add(dial_timeout);
            Box::pin(async move {
                let Some(until) = until else {
                    return;
                };
                let address = target.address.clone();
                let Ok(contact) = timeout_at(until, dial(dir.clone(), target)).await else {
                    return;
                };
                // A ready future can win the timer at the exact deadline. Do not commit it.
                if Instant::now() >= until {
                    return;
                }
                if let Some((stream, peer)) =
                    admit(&dir, &address, &inbox, reply, contact, false).await
                {
                    tokio::select! {
                        biased;
                        _ = peer.unpair_watch().cancelled() => (),
                        _ = async move { serve(stream, peer).await } => (),
                    }
                }
            })
        };
        // Item 7: sliding-window startup prune before accepting/serving deliveries.
        let _ = getter_operations::local_settings::grants::delivery::prune_delivery_store(
            dir,
            getter_operations::local_settings::addresses::now_unix(),
        );
        let delivery_prune_interval_ms =
            Arc::new(AtomicU64::new(DEFAULT_DELIVERY_PRUNE_INTERVAL_MS));
        let delivery_prune_wake = Arc::new(Notify::new());
        let prune_handle = {
            let prune_dir = dir.to_owned();
            let interval_ms = delivery_prune_interval_ms.clone();
            let wake = delivery_prune_wake.clone();
            let rt_handle = runtime.handle().clone();
            runtime.handle().spawn(async move {
                loop {
                    let ms = interval_ms.load(Ordering::Acquire).max(10);
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(ms)) => {}
                        _ = wake.notified() => {
                            let ms = interval_ms.load(Ordering::Acquire).max(10);
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                        }
                    }
                    let dir = prune_dir.clone();
                    let _ = rt_handle
                        .spawn_blocking(move || {
                            let _ = getter_operations::local_settings::grants::delivery::prune_delivery_store(
                                &dir,
                                getter_operations::local_settings::addresses::now_unix(),
                            );
                        })
                        .await;
                }
            })
        };
        let publish_queue = Arc::new(PublishQueue::new());
        publish_queue.attach_runtime(runtime.handle().clone());
        let contacts = Arc::new(Contacts {
            dir: dir.to_owned(),
            inbox,
            sessions: {
                sessions.set_inventory_runtime(Some(inventory.clone()));
                sessions
            },
            inventory,
            network_wake: Arc::new(Notify::new()),
            connect: Box::new(connect),
            owners: Mutex::new(Some(JoinSet::new())),
            publish_queue,
            saved_queue: Mutex::new(None),
            delivery_prune_task: Mutex::new(Some(prune_handle)),
            delivery_prune_interval_ms,
            delivery_prune_wake,
            limit,
        });
        // Publish the latest recorded peer source (in-memory or persisted on disk), if any.
        contacts.schedule_publish_latest();
        Self {
            contacts,
            #[cfg(target_os = "linux")]
            identity: Identity::Linux,
            #[cfg(target_os = "android")]
            identity: Identity::Unavailable,
            runtime,
        }
    }

    /// Both directions use the same protected identity. The caller supplies connected
    /// streams and a continuously driven multi-thread runtime, never a listening address.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn protected<S, D, F>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        vault: Arc<dyn getter_operations::local_settings::KeyProtector>,
        dial: impl Fn(String) -> D + Send + Sync + 'static,
        serve: impl Fn(Admitted) -> F + Send + Sync + 'static,
    ) -> Self
    where
        S: Socket + 'static,
        D: Future<Output = Result<S, Error>> + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let identity = Identity::Protected(vault);
        let outbound = identity.clone();
        let mut host = Self::new(
            dir,
            runtime,
            limit,
            dial_timeout,
            move |dir, target| {
                let connect = dial(target.address.clone());
                let identity = outbound.clone();
                async move {
                    authenticate_with(&identity, &dir, Endpoint::Dial(target), connect.await?).await
                }
            },
            move |stream, peer| serve((stream, peer)),
        );
        host.identity = identity;
        host
    }

    /// Production Linux host: authenticates both outbound ad-hoc contacts and the
    /// background 30s saved-peer retry queue with the local ML-DSA key, serving
    /// admitted streams via `PeerSessions` (heartbeat + `PermissionSync`).
    #[cfg(target_os = "linux")]
    pub fn with_sessions<S, D>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        dial: impl Fn(String) -> D + Send + Sync + 'static,
    ) -> Result<Self, Error>
    where
        S: Socket + 'static,
        D: Future<Output = Result<S, Error>> + Send + 'static,
    {
        Self::transport_sessions(dir, runtime, limit, dial_timeout, Identity::Linux, dial)
    }

    /// Production protected host (Android Keystore / vault): authenticates outbound
    /// contacts and the background 30s saved-peer retry queue with `vault`, serving
    /// admitted streams via `PeerSessions` (heartbeat + `PermissionSync`).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn protected_sessions<S, D>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        vault: Arc<dyn getter_operations::local_settings::KeyProtector>,
        dial: impl Fn(String) -> D + Send + Sync + 'static,
    ) -> Result<Self, Error>
    where
        S: Socket + 'static,
        D: Future<Output = Result<S, Error>> + Send + 'static,
    {
        Self::transport_sessions(
            dir,
            runtime,
            limit,
            dial_timeout,
            Identity::Protected(vault),
            dial,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn transport_sessions<S, D>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        identity: Identity,
        dial: impl Fn(String) -> D + Send + Sync + 'static,
    ) -> Result<Self, Error>
    where
        S: Socket + 'static,
        D: Future<Output = Result<S, Error>> + Send + 'static,
    {
        let sessions = Arc::new(PeerSessions::default());
        let dial = Arc::new(dial);
        let outbound_id = identity.clone();
        let outbound_dial = dial.clone();
        let outbound_sessions = sessions.clone();
        let mut host = Self::new_with_sessions(
            dir,
            runtime,
            limit,
            dial_timeout,
            sessions.clone(),
            move |dir, target| {
                let connect = outbound_dial(target.address.clone());
                let identity = outbound_id.clone();
                async move {
                    authenticate_with(&identity, &dir, Endpoint::Dial(target), connect.await?).await
                }
            },
            move |stream, peer| {
                let sessions = outbound_sessions.clone();
                async move {
                    let _ = sessions.serve(stream, peer).await;
                }
            },
        );
        host.identity = identity.clone();
        let queue_id = identity;
        let queue_dial = dial;
        let queue_sessions = sessions;
        let queue_inbox = host.contacts.inbox.clone();
        host.start_saved_queue_inner(
            dial_timeout,
            move |dir, target| {
                let connect = queue_dial(target.address.clone());
                let identity = queue_id.clone();
                async move {
                    authenticate_with(&identity, &dir, Endpoint::Dial(target), connect.await?).await
                }
            },
            move |review, deadline| {
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                Ok(queue_inbox.announce_review(review))
            },
            move |stream, peer| {
                let sessions = queue_sessions.clone();
                async move {
                    let _ = sessions.serve(stream, peer).await;
                }
            },
        )?;
        Ok(host)
    }

    /// Take this handle before passing the host to the desktop core or embedded bridge.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn incoming(&self) -> Incoming {
        Incoming {
            identity: self.identity.clone(),
            contacts: Arc::downgrade(&self.contacts),
            runtime: self.runtime.handle().clone(),
        }
    }

    /// Take a cloneable control handle before moving the host into the desktop IPC
    /// core or embedded bridge.
    pub fn control(&self) -> HostControl {
        HostControl {
            contacts: Arc::downgrade(&self.contacts),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.contacts.dir
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// Read the current advisory remote permission snapshot by peer UUID.
    /// Never consult this for local authorization.
    pub fn remote_permissions_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Option<PermissionSnapshot>, Error> {
        self.contacts.remote_permissions_for_peer(peer_id)
    }

    /// Read valid, unexpired discovered addresses for a paired peer UUID.
    pub fn discovered_addresses_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Option<AddressAnnouncement>, Error> {
        self.contacts.discovered_addresses_for_peer(peer_id)
    }

    /// Opt-in: configure and sign this host's own advertised listening address(es)
    /// with an independent monotonic revision, bounded TTL, and scope. Never
    /// called automatically; product networking stays off by default.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn advertise_addresses(
        &self,
        scope: AddressScope,
        addresses: Vec<String>,
        ttl_secs: i64,
    ) -> Result<AddressAnnouncement, Error> {
        let key = match &self.identity {
            #[cfg(target_os = "linux")]
            Identity::Linux => {
                getter_operations::local_settings::local_node_key(&self.contacts.dir)?
            }
            #[cfg(target_os = "android")]
            Identity::Unavailable => return Err(Failure::Unconfirmed.into()),
            Identity::Protected(vault) => getter_operations::local_settings::protected_node_key(
                &self.contacts.dir,
                vault.as_ref(),
            )?,
        };
        let spki = key.key.public_key().ok_or(Failure::IdentityMismatch)?;
        let fp = getter_operations::local_settings::pairing::fingerprint(
            &sha2::Sha256::digest(spki.as_ref()).into(),
        );
        let now = addresses::now_unix();
        let revision = addresses::allocate_local_revision(&self.contacts.dir)?;
        let announcement = AddressAnnouncement {
            peer_id: getter_operations::local_settings::local_node_id(&self.contacts.dir)?
                .to_string(),
            peer_fingerprint: fp,
            revision,
            expires_at_unix: now.saturating_add(ttl_secs),
            scope,
            addresses,
        };
        let signed = SignedAddressAnnouncement::sign(announcement.clone(), &key, now)?;
        self.contacts.sessions.set_signed_announcement(Some(signed));
        Ok(announcement)
    }

    /// Signal OS/host network recovery so the host's `SavedQueue` retries waiting
    /// offline registered peers early without scanning or duplicating in-flight dials.
    pub fn notify_network_recovered(&self) -> bool {
        self.contacts.notify_network_recovered()
    }

    /// Return the process-lifetime InventoryRuntime owned by this host.
    pub fn inventory_runtime(&self) -> Arc<InventoryRuntime> {
        self.contacts.inventory_runtime()
    }

    #[cfg(all(test, feature = "lua"))]
    pub(crate) fn contacts(&self) -> &Contacts {
        &self.contacts
    }

    /// Capture and publish this profile's current local startup snapshot into the
    /// host's process-lifetime InventoryRuntime, notifying interested subscribers.
    pub fn capture_inventory(&self) -> Result<Arc<PublishedInventory>, Error> {
        self.contacts.capture_inventory()
    }

    /// Best-effort non-blocking publication of a scanned local StartupSnapshot
    /// into this host's InventoryRuntime (also updating the single source of truth).
    pub fn publish_startup_snapshot(&self, snapshot: getter_operations::startup::StartupSnapshot) {
        self.contacts.schedule_publish_snapshot(snapshot);
    }

    /// Record a successful `device.inventory.set` (updating the single source of truth and
    /// invalidating any stale in-memory startup snapshot) and schedule publication if not cleared.
    pub fn record_device_inventory_set(&self, cleared: bool) {
        self.contacts.record_device_inventory_set(cleared);
    }

    /// Best-effort non-blocking background capture of the latest peer inventory source.
    pub fn schedule_inventory_capture(&self) {
        self.contacts.schedule_publish_latest();
    }

    /// Send an end-to-end authenticated `relay.request` for a target's signed inventory head
    /// through an active bridge session (`via_peer`).
    #[cfg(target_os = "linux")]
    pub async fn relay_inventory_head(
        &self,
        via_peer: &str,
        target: &str,
        hops_left: u8,
        ttl_secs: Option<i64>,
    ) -> Result<serde_json::Value, Error> {
        self.contacts
            .sessions
            .relay_inventory_head(&self.contacts.dir, via_peer, target, hops_left, ttl_secs)
            .await
    }

    /// Send an end-to-end authenticated `relay.request` for a target's status manifest or
    /// block through an active bridge session (`via_peer`).
    #[cfg(target_os = "linux")]
    pub async fn relay_status_get(
        &self,
        via_peer: &str,
        target: &str,
        node: u32,
        block: Option<String>,
        hops_left: u8,
        ttl_secs: Option<i64>,
    ) -> Result<serde_json::Value, Error> {
        self.contacts
            .sessions
            .relay_status_get(
                &self.contacts.dir,
                via_peer,
                target,
                node,
                block,
                hops_left,
                ttl_secs,
            )
            .await
    }

    /// Reconcile a subscribed target's inventory through an active bridge session (`via_peer`)
    /// using end-to-end authenticated, sealed `relay.request` calls.
    #[cfg(target_os = "linux")]
    pub async fn reconcile_relayed_inventory(
        &self,
        via_peer: &str,
        target: &str,
        hops_left: u8,
        ttl_secs: Option<i64>,
    ) -> Result<getter_operations::local_settings::grants::Reconciliation, Error> {
        self.contacts
            .sessions
            .reconcile_relayed_inventory(&self.contacts.dir, via_peer, target, hops_left, ttl_secs)
            .await
    }

    /// Enqueue a best-effort delivery request in this host's persistent outbox (3-day default TTL).
    /// Re-enqueuing for the same `(target, scope_key)` performs an active resend.
    #[cfg(target_os = "linux")]
    pub fn enqueue_delivery(
        &self,
        target: &str,
        scope_key: &str,
        payload: &str,
        ttl_secs: Option<i64>,
    ) -> Result<super::session::DeliveryEnvelope, Error> {
        self.contacts.sessions.enqueue_delivery(
            &self.contacts.dir,
            target,
            scope_key,
            payload,
            ttl_secs,
        )
    }

    /// Submit a delivery envelope through an active peer session (`via_peer`).
    #[cfg(target_os = "linux")]
    pub async fn submit_delivery(
        &self,
        via_peer: &str,
        envelope: super::session::DeliveryEnvelope,
    ) -> Result<super::session::DeliveryAttemptOutcome, Error> {
        self.contacts
            .sessions
            .submit_delivery(&self.contacts.dir, via_peer, envelope)
            .await
    }

    /// Automatically retry pending unconfirmed outbox entries for `target` over `via_peer`,
    /// preserving original `request_id`, `sent_at_ms`, `send_seq`, and expiry.
    #[cfg(target_os = "linux")]
    pub async fn retry_pending_deliveries(
        &self,
        via_peer: &str,
        target: &str,
    ) -> Result<Vec<super::session::DeliveryAttemptOutcome>, Error> {
        self.contacts
            .sessions
            .retry_pending_deliveries(&self.contacts.dir, via_peer, target)
            .await
    }

    /// Inspect local outbox entries (showing originator, waiting-online, and confirmation state).
    pub fn outbox_status(&self) -> Result<Vec<super::session::OutboxEntryView>, Error> {
        self.contacts.sessions.outbox_status(&self.contacts.dir)
    }

    /// Inspect offline delivery copies persisted on this host as a bridge.
    pub fn cached_delivery_copies(&self) -> Result<Vec<super::session::CachedCopyView>, Error> {
        self.contacts
            .sessions
            .cached_delivery_copies(&self.contacts.dir)
    }

    /// Clear local offline delivery copies on this host only (no broadcast, no revocation,
    /// no forged failure/target receipt, no receiving generation change).
    pub fn clear_cached_delivery_copies(&self, target: Option<&str>) -> Result<usize, Error> {
        self.contacts
            .sessions
            .clear_cached_delivery_copies(&self.contacts.dir, target)
    }

    pub fn set_delivery_policy(
        &self,
        policy: getter_operations::local_settings::grants::delivery::intent::DeliveryPolicy,
    ) {
        self.contacts.sessions.set_delivery_policy(policy);
    }

    pub fn delivery_policy(
        &self,
    ) -> getter_operations::local_settings::grants::delivery::intent::DeliveryPolicy {
        self.contacts.sessions.delivery_policy()
    }

    pub fn set_target_platform(
        &self,
        platform: getter_operations::local_settings::grants::delivery::intent::TargetPlatform,
    ) {
        self.contacts.sessions.set_target_platform(platform);
    }

    pub fn set_local_state_provider(&self, provider: Option<super::session::LocalStateProvider>) {
        self.contacts.sessions.set_local_state_provider(provider);
    }

    #[cfg(target_os = "linux")]
    pub async fn exchange_enc_key(&self, peer_id: &str) -> Result<(), Error> {
        self.contacts
            .sessions
            .exchange_enc_key(&self.contacts.dir, peer_id)
            .await
    }

    pub fn outbox_task_statuses(
        &self,
    ) -> Result<
        Vec<getter_operations::local_settings::grants::delivery::intent::OutboxTaskStatusRecord>,
        Error,
    > {
        getter_operations::local_settings::grants::delivery::intent::list_outbox_task_statuses(
            &self.contacts.dir,
        )
    }

    pub fn target_tasks(
        &self,
    ) -> Result<
        Vec<getter_operations::local_settings::grants::delivery::intent::TargetTaskRecord>,
        Error,
    > {
        getter_operations::local_settings::grants::delivery::intent::list_target_tasks(
            &self.contacts.dir,
        )
    }

    /// Run a sliding-window expiry prune pass on `delivery.db` immediately.
    pub fn prune_delivery_store(
        &self,
    ) -> Result<getter_operations::local_settings::grants::delivery::PruneReport, Error> {
        self.contacts
            .sessions
            .prune_delivery_store(&self.contacts.dir)
    }

    /// Inspect target execution deduplication health without mutating or re-arming a lost DB.
    pub fn check_target_dedup_state(
        &self,
    ) -> Result<getter_operations::local_settings::grants::delivery::TargetDedupState, Error> {
        self.contacts
            .sessions
            .check_target_dedup_state(&self.contacts.dir)
    }

    /// Recover from target execution dedup loss: rotate receiving generation and require
    /// every paired peer to reconfirm before delivery admission resumes.
    pub fn recover_target_dedup_loss(&self) -> Result<String, Error> {
        self.contacts
            .sessions
            .recover_target_dedup_loss(&self.contacts.dir)
    }

    /// Adjust the background runtime pruning interval (clamped to >= 10 ms).
    pub fn set_delivery_prune_interval(&self, interval: Duration) {
        let ms = u64::try_from(interval.as_millis())
            .unwrap_or(u64::MAX)
            .max(10);
        self.contacts
            .delivery_prune_interval_ms
            .store(ms, Ordering::Release);
        self.contacts.delivery_prune_wake.notify_one();
    }

    /// Best-effort flush of persisted offline copies addressed to `target`.
    pub async fn flush_cached_deliveries_for_peer(&self, target: &str) -> Result<usize, Error> {
        self.contacts
            .sessions
            .flush_cached_deliveries_for_peer(&self.contacts.dir, target)
            .await
    }

    fn start_saved_queue_inner<S, D, C, F>(
        &self,
        dial_timeout: Duration,
        dial: impl Fn(PathBuf, Target) -> D + Send + Sync + 'static,
        publish: impl Fn(&Review, Instant) -> Result<bool, Error> + Send + Sync + 'static,
        serve: impl Fn(S, Arc<PeerSession>) -> F + Send + Sync + 'static,
    ) -> Result<(), Error>
    where
        S: Send + 'static,
        D: Future<Output = Result<Contact<(S, Arc<PeerSession>), C>, Error>> + Send + 'static,
        C: Future<Output = Result<(S, Arc<PeerSession>), Error>> + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Failure::Unconfirmed.into());
        }
        let mut slot = self
            .contacts
            .saved_queue
            .lock()
            .map_err(|_| Failure::Unconfirmed)?;
        if slot.is_some()
            || self
                .contacts
                .owners
                .lock()
                .map_err(|_| Failure::Unconfirmed)?
                .is_none()
        {
            return Err(Failure::Unconfirmed.into());
        }

        type PublishReview = Arc<dyn Fn(&Review, Instant) -> Result<bool, Error> + Send + Sync>;

        struct HostSavedHandler<S, D, C, F> {
            dir: PathBuf,
            dial_timeout: Duration,
            dial: Arc<dyn Fn(PathBuf, Target) -> D + Send + Sync>,
            publish: PublishReview,
            serve: Arc<dyn Fn(S, Arc<PeerSession>) -> F + Send + Sync>,
            _marker: std::marker::PhantomData<fn() -> C>,
        }

        impl<S, D, C, F> SavedHandler for HostSavedHandler<S, D, C, F>
        where
            S: Send + 'static,
            D: Future<Output = Result<Contact<(S, Arc<PeerSession>), C>, Error>> + Send + 'static,
            C: Future<Output = Result<(S, Arc<PeerSession>), Error>> + Send + 'static,
            F: Future<Output = ()> + Send + 'static,
        {
            async fn serve(&mut self, peer: SavedPeer<'_>) -> Result<Option<SavedSchedule>, Error> {
                let dir = self.dir.clone();
                let dial = self.dial.clone();
                let publish = self.publish.clone();
                let serve = self.serve.clone();
                peer.run_turn(
                    self.dial_timeout,
                    move |target| dial(dir.clone(), target),
                    move |review, deadline| publish(review, deadline),
                    |(_, session): &(S, Arc<PeerSession>), permissions| {
                        session.admit_saved(permissions)
                    },
                    move |(stream, session), _| {
                        let serve = serve.clone();
                        async move {
                            serve(stream, session).await;
                            Ok(())
                        }
                    },
                )
                .await
            }

            fn stopped(self, _error: Error) {}
        }

        let dir = self.contacts.dir.clone();
        let dial: Arc<dyn Fn(PathBuf, Target) -> D + Send + Sync> = Arc::new(dial);
        let publish: PublishReview = Arc::new(publish);
        let serve: Arc<dyn Fn(S, Arc<PeerSession>) -> F + Send + Sync> = Arc::new(serve);
        let make_handler = move |_key: &str| HostSavedHandler {
            dir: dir.clone(),
            dial_timeout,
            dial: dial.clone(),
            publish: publish.clone(),
            serve: serve.clone(),
            _marker: std::marker::PhantomData,
        };

        let queue = self.runtime.block_on(
            self.contacts
                .inbox
                .saved_queue(&self.contacts.dir, make_handler.clone()),
        )?;
        let queue = queue.with_network_wake(self.contacts.network_wake.clone());
        let handle = self.runtime.spawn(async move {
            let _ = queue
                .run_watching(make_handler, |error| {
                    eprintln!("getter peer saved-queue reconcile error: {error}");
                })
                .await;
        });
        *slot = Some(handle);
        Ok(())
    }

    pub fn contact(&self, dir: &Path, action: Action) -> Result<PairingReply, Error> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Failure::Unconfirmed.into());
        }
        self.runtime.block_on(self.contacts.contact(dir, action))
    }

    /// The sole lifecycle owner calls this synchronously, outside Tokio, before dropping the host.
    /// Stop accepting actions, cancel contacts and wait for their drops. Do not call concurrently:
    /// only the caller that takes the task set waits for shutdown.
    pub fn stop(&self) {
        self.runtime.block_on(self.contacts.stop());
    }
}

/// Cloneable control/observer handle for a running `LocalHost`, usable after
/// moving `LocalHost` by value into `local_ipc::run_core_with_host` or an embedded bridge.
#[derive(Clone)]
pub struct HostControl {
    contacts: std::sync::Weak<Contacts>,
}

impl HostControl {
    /// Signal OS/host network recovery to the running host's `SavedQueue`.
    /// Returns `false` once the host has stopped.
    pub fn notify_network_recovered(&self) -> bool {
        let Some(contacts) = self.contacts.upgrade() else {
            return false;
        };
        contacts.notify_network_recovered()
    }

    /// Read the advisory remote permission snapshot by peer UUID for this host's profile.
    /// Never consult this for local authorization.
    pub fn remote_permissions(&self, peer_id: &str) -> Result<Option<PermissionSnapshot>, Error> {
        let Some(contacts) = self.contacts.upgrade() else {
            return Ok(None);
        };
        contacts.remote_permissions_for_peer(peer_id)
    }

    /// Read valid, unexpired discovered addresses for a paired peer UUID.
    pub fn discovered_addresses(
        &self,
        peer_id: &str,
    ) -> Result<Option<AddressAnnouncement>, Error> {
        let Some(contacts) = self.contacts.upgrade() else {
            return Ok(None);
        };
        contacts.discovered_addresses_for_peer(peer_id)
    }

    /// Return the running host's process-lifetime InventoryRuntime, if still live.
    pub fn inventory_runtime(&self) -> Option<Arc<InventoryRuntime>> {
        self.contacts.upgrade().map(|c| c.inventory_runtime())
    }

    /// Capture and publish this profile's local startup snapshot on the running host.
    pub fn capture_inventory(&self) -> Result<Arc<PublishedInventory>, Error> {
        let contacts = self.contacts.upgrade().ok_or(Failure::Unconfirmed)?;
        contacts.capture_inventory()
    }
}

/// A trusted native caller supplies an existing stream. No socket is opened here.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Clone)]
pub struct Incoming {
    identity: Identity,
    contacts: std::sync::Weak<Contacts>,
    runtime: Handle,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Incoming {
    /// Return the prompt to the local operator, not the remote peer. Only a local decision
    /// on this host can release the original stream to `serve` on first contact.
    pub async fn accept<F: Future<Output = ()> + Send + 'static>(
        &self,
        source: std::net::SocketAddr,
        socket: impl Socket + 'static,
        serve: impl FnOnce(Admitted) -> F + Send + 'static,
    ) -> Result<PairingReply, Error> {
        let identity = self.identity.clone();
        let contacts = self.contacts.upgrade().ok_or(Failure::Unconfirmed)?;
        contacts
            .start(&self.runtime, |reply| {
                let dir = contacts.dir.clone();
                let inbox = contacts.inbox.clone();
                Box::pin(async move {
                    let contact =
                        authenticate_with(&identity, &dir, Endpoint::Incoming(source), socket)
                            .await;
                    if let Some(connection) =
                        admit(&dir, &source.to_string(), &inbox, reply, contact, true).await
                    {
                        tokio::select! {
                            biased;
                            _ = connection.1.unpair_watch().cancelled() => (),
                            _ = async move { serve(connection).await } => (),
                        }
                    }
                })
            })
            .await
    }

    /// Authenticate an incoming stream and serve it on the host's `PeerSessions`
    /// (lightweight `heartbeat` + `PermissionSync` `permissions.get {}`).
    pub async fn accept_session(
        &self,
        source: std::net::SocketAddr,
        socket: impl Socket + 'static,
    ) -> Result<PairingReply, Error> {
        let contacts = self.contacts.upgrade().ok_or(Failure::Unconfirmed)?;
        let sessions = contacts.sessions.clone();
        self.accept(source, socket, move |(stream, peer)| async move {
            let _ = sessions.serve(stream, peer).await;
        })
        .await
    }
}

async fn admit<S, C>(
    dir: &Path,
    address: &str,
    inbox: &PairingInbox,
    reply: Answer,
    contact: Result<Contact<(S, Arc<PeerSession>), C>, Error>,
    incoming: bool,
) -> Option<(S, Arc<PeerSession>)>
where
    C: Future<Output = Result<(S, Arc<PeerSession>), Error>>,
{
    match contact {
        Err(error) => {
            let _ = reply.send(Err(error));
            None
        }
        Ok(Contact::Bound((stream, peer))) => {
            if let Err(error) = peer.admit_dial(dir, address, None) {
                let _ = reply.send(Err(error));
                return None;
            }
            reply.send(Ok(PairingReply::Paired)).ok()?;
            Some((stream, peer))
        }
        Ok(Contact::First {
            review,
            channel,
            deadline,
            confirm,
        }) => {
            if review.prompt().address != address {
                return None;
            }
            let slot = inbox.begin(*review, channel, deadline).ok()?;
            let prompt = slot.prompt().clone();
            if Instant::now() >= deadline {
                return None;
            }
            reply
                .send(Ok(PairingReply::Review(prompt.clone(), deadline)))
                .ok()?;
            if incoming {
                slot.announce_incoming();
            }
            slot.finish(confirm, |(_, peer), permissions| {
                peer.admit_dial(dir, address, Some((&prompt, permissions)))
            })
            .await
            .ok()
        }
    }
}

impl Contacts {
    pub(crate) fn notify_network_recovered(&self) -> bool {
        let running = self
            .owners
            .lock()
            .map(|owners| owners.is_some())
            .unwrap_or(false);
        if running {
            self.inventory.network_restored();
            self.network_wake.notify_one();
        }
        running
    }

    pub(crate) fn inventory_runtime(&self) -> Arc<InventoryRuntime> {
        self.inventory.clone()
    }

    pub(crate) fn capture_inventory(&self) -> Result<Arc<PublishedInventory>, Error> {
        let dir = self.dir.clone();
        let Some(persisted) = getter_operations::device_inventory::load_installed_inventory(&dir)
        else {
            return Err(Error::Invalid("no local device inventory available".into()));
        };
        self.inventory.capture(|| {
            getter_operations::startup::startup(&dir, persisted.inventory)
                .map_err(|err| Error::Storage(err.to_string()))
        })
    }

    pub(crate) fn schedule_publish_latest(&self) {
        self.publish_queue.enqueue(&self.dir, &self.inventory);
    }

    pub(crate) fn schedule_publish_snapshot(
        &self,
        snapshot: getter_operations::startup::StartupSnapshot,
    ) {
        if snapshot.bootstrap.data_dir != self.dir {
            return;
        }
        record_local_startup_snapshot(snapshot);
        self.publish_queue.enqueue(&self.dir, &self.inventory);
    }

    #[cfg(feature = "lua")]
    pub(crate) fn record_desktop_startup_snapshot(
        &self,
        snapshot: getter_operations::startup::StartupSnapshot,
    ) {
        if snapshot.bootstrap.data_dir != self.dir {
            return;
        }
        if record_desktop_startup_snapshot(snapshot) {
            self.publish_queue.enqueue(&self.dir, &self.inventory);
        }
    }

    pub(crate) fn record_device_inventory_set(&self, cleared: bool) {
        record_device_inventory_set(&self.dir, cleared);
        // Ordered through the single publisher: a clear withdraws after any in-flight publish.
        let _ = cleared;
        self.publish_queue.enqueue(&self.dir, &self.inventory);
    }

    pub(crate) fn remote_permissions_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Option<PermissionSnapshot>, Error> {
        self.sessions
            .remote_permissions_for_peer(&self.dir, peer_id)
    }

    pub(crate) fn discovered_addresses_for_peer(
        &self,
        peer_id: &str,
    ) -> Result<Option<AddressAnnouncement>, Error> {
        self.sessions
            .discovered_addresses_for_peer(&self.dir, peer_id)
    }

    pub(crate) async fn contact(&self, dir: &Path, action: Action) -> Result<PairingReply, Error> {
        if dir != self.dir {
            return Err(Failure::Unconfirmed.into());
        }
        let target = match action {
            Action::Connect(target) => target,
            Action::Decide(decision) => {
                if self
                    .owners
                    .lock()
                    .map_err(|_| Failure::Unconfirmed)?
                    .is_none()
                {
                    return Err(Failure::Unconfirmed.into());
                }
                self.inbox.submit(decision).await?;
                return Ok(PairingReply::Paired);
            }
        };
        self.start(&Handle::current(), |reply| (self.connect)(target, reply))
            .await
    }

    async fn start(
        &self,
        runtime: &Handle,
        build: impl FnOnce(Answer) -> Owner,
    ) -> Result<PairingReply, Error> {
        let (tx, answer) = oneshot::channel();
        {
            let mut owners = self.owners.lock().map_err(|_| Failure::Unconfirmed)?;
            let active = owners.as_mut().ok_or(Failure::Unconfirmed)?;
            while active.try_join_next().is_some() {}
            if active.len() >= self.limit {
                return Err(Failure::Unconfirmed.into());
            }
            active.spawn_on(build(tx), runtime);
        }
        answer.await.map_err(|_| Failure::Unconfirmed)?
    }

    pub(crate) async fn stop(&self) {
        let prune = self
            .delivery_prune_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = prune {
            handle.abort();
            let _ = handle.await;
        }
        let queue = self
            .saved_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = queue {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(handle) = self.publish_queue.close_and_take_task() {
            let _ = handle.await;
        }
        let tasks = self.owners.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut tasks) = tasks {
            tasks.shutdown().await;
        }
    }
}

#[cfg(test)]
mod publish_queue_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn publish_queue_recovers_after_worker_panic_and_serves_subsequent_enqueues() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let queue = Arc::new(PublishQueue::new());
        queue.attach_runtime(rt.handle().clone());

        let panicked = Arc::new(AtomicBool::new(false));
        let p_flag = Arc::clone(&panicked);
        queue.enqueue_runner(move || {
            p_flag.store(true, Ordering::SeqCst);
            panic!("simulated publish worker panic");
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !panicked.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(panicked.load(Ordering::SeqCst));

        // Wait for RunningGuard::drop to reset running = false on unwind.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !queue.state.lock().unwrap().running {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "PublishQueue stuck with running=true after worker panic"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        // Subsequent enqueue must spawn a fresh worker and run to completion.
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_clone = Arc::clone(&ran);
        queue.enqueue_runner(move || {
            ran_clone.fetch_add(1, Ordering::SeqCst);
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while ran.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ran.load(Ordering::SeqCst), 1);

        if let Some(jh) = queue.close_and_take_task() {
            let _ = rt.block_on(jh);
        }
    }
}
