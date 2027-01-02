//! Local peer policy and its read-only projection for authenticated sessions.
pub mod delivery;
mod inventory;
use super::{
    atomic_write_safe, identity_lock, identity_lock_path, node_id_locked, pairing, parse_id,
    random_id, resolve_safe_path, seeds, storage, ConfigLock, Error,
};
use crate::config_format::sha256_hex;
#[cfg(target_os = "linux")]
pub use inventory::PendingRelayRequest;
pub use inventory::{
    valid_relay_nonce, DirectInventory, InventoryLink, InventoryPlan, InventoryRuntime,
    InventoryStream, InventoryUpdate, PublishedInventory, Reconciliation, RelayOp,
    RelayReplayCache, RelayRequest, RelayServeError, SealedRelayReply, RELAY_CLOCK_SKEW_SECS,
    RELAY_MAX_HOPS, RELAY_MAX_LIFETIME_SECS, RELAY_MAX_PATH, RELAY_ONLINE_DEFAULT_TTL_SECS,
    RELAY_ONLINE_MAX_LIFETIME_SECS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, RwLock},
};
use tokio::sync::watch;

// Local edits and streams run in the same daemon or embedded host. Capture
// the sequence under the identity lock, not when a future first gets polled.
#[derive(Default)]
struct Unpaired {
    sequence: u64,
    generation: String,
    peer_id: String,
}

static UNPAIRED: LazyLock<watch::Sender<Unpaired>> = LazyLock::new(Default::default);
// Serializes in-process unpair publication (on-disk grant write + UNPAIRED
// notification) with SavedPeer::handoff's final liveness check and slot commit.
// Lock order: .identity.lock -> UNPAIR_GATE.write -> .seeds.lock -> UNPAIRED;
// handoff takes owners.lock -> UNPAIR_GATE.read -> UNPAIRED -> turn.claims.lock
// and never retakes .identity.lock or holds any lock across .await.
static UNPAIR_GATE: LazyLock<RwLock<()>> = LazyLock::new(|| RwLock::new(()));

#[derive(Clone)]
pub struct UnpairWatch {
    seen: u64,
    dir: PathBuf,
    generation: String,
    peer: Identity,
}

impl UnpairWatch {
    /// Check the admission snapshot even if no wait future has been polled yet.
    pub fn is_cancelled(&mut self) -> bool {
        let (sequence, matches) = {
            let event = UNPAIRED.borrow();
            (
                event.sequence,
                event.generation == self.generation && event.peer_id == self.peer.id,
            )
        };
        if sequence != self.seen && (matches || sequence != self.seen.wrapping_add(1)) {
            // A copied profile may share a generation, or several edits may have
            // coalesced. Require a matching snapshot without retaking the lock.
            let Ok(Some(book)) = Book::load(&self.dir) else {
                return true;
            };
            if book.generation != self.generation
                || book.lifetime(&self.peer.id) != self.peer.binding.as_ref()
            {
                return true;
            }
        }
        self.seen = sequence;
        false
    }

    /// Run `commit` while holding the process-local unpair publication gate in
    /// shared mode, after verifying this binding has not been unpaired.
    ///
    /// Returns `Ok(None)` if an in-process unpair has already been published for
    /// this binding (without invoking `commit`), or `Ok(Some(output))` once
    /// `commit` finishes before any subsequent unpair can write `grants.json`
    /// or publish `UNPAIRED`. Never retakes `.identity.lock`; `commit` must be
    /// synchronous and must not acquire `.identity.lock` or `.seeds.lock`.
    pub fn while_live<T, E>(
        &mut self,
        commit: impl FnOnce() -> Result<T, E>,
    ) -> Result<Option<T>, E> {
        let _gate = UNPAIR_GATE.read().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            return Ok(None);
        }
        commit().map(Some)
    }

    pub async fn cancelled(mut self) {
        let mut events = UNPAIRED.subscribe();
        while !self.is_cancelled() && events.changed().await.is_ok() {}
    }
}

const FILE: &str = "var/lib/getter/peer/grants.json";
const LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub(super) id: String,
    pub(super) key: [u8; 32],
    // Local to a peer binding. Never sent as proof or changed on ordinary rechecks.
    #[serde(
        default,
        deserialize_with = "present_marker",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) binding: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub(super) peer: Identity,
    #[serde(
        default,
        deserialize_with = "present_marker",
        skip_serializing_if = "Option::is_none"
    )]
    confirmation: Option<String>,
    revision: u64,
    pub(super) permissions: Vec<String>,
    #[serde(
        default,
        deserialize_with = "present_marker",
        skip_serializing_if = "Option::is_none"
    )]
    inventory_subscription: Option<String>,
    // Keep an off-state edit marker so an old enable cannot undo a later unsubscribe.
    #[serde(
        default,
        deserialize_with = "present_marker",
        skip_serializing_if = "Option::is_none"
    )]
    inventory_reset: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) manual: Vec<seeds::Seed>,
    #[serde(
        default,
        deserialize_with = "present_marker",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) confirmed_receiving_generation: Option<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

// Only an absent field is None. A null field would survive rollback to a strict reader.
fn present_marker<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Grant {
    pub(super) fn id(&self) -> &str {
        &self.peer.id
    }

    fn into_edits(self) -> pairing::ManualEdits {
        self.manual
            .into_iter()
            .map(seeds::Seed::into_edit)
            .collect()
    }

    fn set_inventory_subscription(&mut self, enabled: bool) -> Result<bool, Error> {
        if self.inventory_subscription.is_some() == enabled {
            return Ok(false);
        }
        if enabled {
            self.inventory_subscription = Some(random_id()?.to_string());
            self.inventory_reset = None;
        } else {
            self.inventory_reset = self.inventory_subscription.take();
        }
        Ok(true)
    }

    fn replace_permissions(&mut self, selected: Vec<String>) -> Result<u64, Error> {
        let permissions = pairing::checked(selected)?;
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| storage("permission revision exhausted"))?;
        self.permissions = permissions;
        Ok(self.revision)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Book {
    pub(super) generation: String,
    pub(super) owner: Identity,
    // A tombstone carries only the next local lifetime. Consume it on re-pairing.
    // A global counter would also invalidate other devices' pending decisions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retired: BTreeMap<String, String>,
    pub(super) grants: Vec<Grant>,
    #[serde(
        default,
        deserialize_with = "present_marker",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) receiving_generation: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) reconfirmation_required: bool,
}

impl Book {
    /// The caller holds the identity lock. Listing seeds must not create an ID.
    pub(super) fn active(dir: &Path) -> Result<Option<Self>, Error> {
        let Some(book) = Self::load(dir)? else {
            return Ok(None);
        };
        Ok((book.owner.id == node_id_locked(dir)?.to_string()).then_some(book))
    }

    pub(super) fn owner_key(dir: &Path) -> Result<Option<[u8; 32]>, Error> {
        Ok(Self::load(dir)?.map(|book| book.owner.key))
    }

    fn load(dir: &Path) -> Result<Option<Self>, Error> {
        let file = resolve_safe_path(dir, FILE).map_err(|e| storage(e.message()))?;
        match fs::symlink_metadata(&file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(storage(e)),
            Ok(meta) if !meta.is_file() || meta.len() > LIMIT => {
                return Err(storage("invalid peer grant file"))
            }
            Ok(_) => (),
        }
        let book: Self =
            serde_json::from_slice(&fs::read(file).map_err(storage)?).map_err(storage)?;
        let canonical_id = |value: &str| parse_id(value).is_ok_and(|id| id.to_string() == value);
        if !canonical_id(&book.owner.id)
            || !canonical_id(&book.generation)
            || book
                .receiving_generation
                .as_ref()
                .is_some_and(|id| !canonical_id(id))
            || book.owner.binding.is_some()
            || book.retired.iter().any(|(peer, next)| {
                !canonical_id(peer) || peer == &book.owner.id || !canonical_id(next)
            })
        {
            return Err(storage("invalid peer grant owner or generation"));
        }
        let mut ids = std::collections::HashSet::new();
        for grant in &book.grants {
            if grant.revision == 0
                || grant
                    .confirmation
                    .as_ref()
                    .is_some_and(|tag| !pairing::valid_digest(tag))
                || !canonical_id(&grant.peer.id)
                || grant
                    .peer
                    .binding
                    .as_ref()
                    .is_some_and(|id| !canonical_id(id))
                || grant
                    .confirmed_receiving_generation
                    .as_ref()
                    .is_some_and(|id| !canonical_id(id))
                || book.retired.contains_key(&grant.peer.id)
                || grant.peer.id == book.owner.id
                || grant.peer.key == book.owner.key
                || (grant.inventory_subscription.is_some() && grant.inventory_reset.is_some())
                || grant
                    .inventory_subscription
                    .as_ref()
                    .or(grant.inventory_reset.as_ref())
                    .is_some_and(|id| !canonical_id(id))
                || !ids.insert(&grant.peer.id)
            {
                return Err(storage("invalid peer grant"));
            }
            pairing::checked(grant.permissions.clone()).map_err(storage)?;
        }
        seeds::validate_manual(&book.grants)?;
        Ok(Some(book))
    }

    fn lifetime(&self, peer_id: &str) -> Option<&String> {
        match self.grants.iter().find(|g| g.id() == peer_id) {
            Some(grant) => grant.peer.binding.as_ref(),
            None => self.retired.get(peer_id),
        }
    }

    pub(super) fn binding(&self, grant: &Grant) -> SavedBinding {
        SavedBinding {
            unpair_sequence: UNPAIRED.borrow().sequence,
            generation: self.generation.clone(),
            owner: self.owner.clone(),
            peer: grant.peer.clone(),
            confirmation: grant.confirmation.clone(),
            revision: grant.revision,
            merged_edits: None,
        }
    }

    pub(super) fn manual(&self, key: &str) -> Option<(SavedBinding, &seeds::Seed)> {
        self.grants.iter().find_map(|grant| {
            let hint = grant.manual.iter().find(|seed| seed.key == key)?;
            Some((self.binding(grant), hint))
        })
    }

    // Caller holds the identity lock until any edit has been saved.
    fn for_peer(dir: &Path, id: &str) -> Result<(Self, usize), Error> {
        let missing = || Error::Invalid("no active binding for this peer".into());
        let book = Self::active(dir)?.ok_or_else(missing)?;
        let index = book
            .grants
            .iter()
            .position(|g| g.id() == id)
            .ok_or_else(missing)?;
        Ok((book, index))
    }

    fn subscription_hash(&self, grant: &Grant) -> String {
        let version = json!([
            self.generation,
            self.owner,
            grant.peer,
            grant.inventory_subscription,
            grant.inventory_reset
        ]);
        sha256_hex(version.to_string().as_bytes())
    }

    // A new binding can also start at revision 1. Address edits do not change the grant.
    fn base_hash(&self, grant: &Grant) -> String {
        let version = json!([
            self.generation,
            self.owner,
            grant.peer,
            grant.revision,
            grant.permissions
        ]);
        sha256_hex(version.to_string().as_bytes())
    }

    pub(super) fn save(&self, dir: &Path) -> Result<(), Error> {
        seeds::validate_manual(&self.grants)?;
        let text = serde_json::to_string(self).map_err(storage)?;
        if text.len() as u64 > LIMIT {
            return Err(storage("peer grants exceed 1 MiB"));
        }
        atomic_write_safe(dir, FILE, &text).map_err(|e| storage(e.message()))
    }

    /// Ensure the target has a persistent receiving generation bound to its execution dedup store.
    /// Returns `(generation, newly_armed)`. Never rotates an already-armed generation.
    pub(super) fn ensure_receiving_generation(dir: &Path) -> Result<(String, bool), Error> {
        let _guard = identity_lock(dir)?;
        let mut book =
            Self::active(dir)?.ok_or_else(|| Error::Invalid("no active peer grant book".into()))?;
        if let Some(gen_id) = book.receiving_generation.clone() {
            return Ok((gen_id, false));
        }
        let gen_id = random_id()?.to_string();
        book.receiving_generation = Some(gen_id.clone());
        book.save(dir)?;
        Ok((gen_id, true))
    }

    /// Rotate the target receiving generation after execution dedup loss and require
    /// every paired peer to reconfirm before target delivery/intent admission resumes.
    pub(super) fn rotate_receiving_generation_for_dedup_loss(dir: &Path) -> Result<String, Error> {
        let _guard = identity_lock(dir)?;
        let mut book =
            Self::active(dir)?.ok_or_else(|| Error::Invalid("no active peer grant book".into()))?;
        let new_gen = random_id()?.to_string();
        book.receiving_generation = Some(new_gen.clone());
        book.reconfirmation_required = true;
        for grant in &mut book.grants {
            grant.confirmed_receiving_generation = None;
            grant.confirmation = None;
        }
        book.save(dir)?;
        Ok(new_gen)
    }
}

/// A local scheduling key, not proof of the identity on a new connection.
#[derive(Clone)]
pub struct SavedBinding {
    unpair_sequence: u64,
    generation: String,
    owner: Identity,
    peer: Identity,
    // The scheduling key survives a recheck. The stream using it does not.
    confirmation: Option<String>,
    revision: u64,
    merged_edits: Option<pairing::ManualEdits>,
}

// Addresses can change without changing the authenticated scheduling key.
impl PartialEq for SavedBinding {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}

impl Eq for SavedBinding {}

impl std::hash::Hash for SavedBinding {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.identity().hash(state);
    }
}

pub(super) fn scheduling_lock(dir: &Path) -> Result<ConfigLock, Error> {
    use getter_storage::text_state::TextStateError;
    ConfigLock::try_acquire(identity_lock_path(dir)?).map_err(|error| match &error {
        TextStateError::Lock { source, .. } if source.kind() == io::ErrorKind::WouldBlock => {
            pairing::Failure::IdentityBusy.into()
        }
        _ => storage(error),
    })
}

impl SavedBinding {
    pub fn unpair_watch(&self, dir: &Path) -> UnpairWatch {
        UnpairWatch {
            seen: self.unpair_sequence,
            dir: dir.to_owned(),
            generation: self.generation.clone(),
            peer: self.peer.clone(),
        }
    }

    fn identity(&self) -> (&str, &Identity, &Identity) {
        (&self.generation, &self.owner, &self.peer)
    }

    /// Compare only admissions for the same local binding. Rechecks advance its revision;
    /// permission edits alone do not change the confirmation round.
    pub fn supersedes(&self, online: &Self) -> bool {
        self == online
            && self.confirmation != online.confirmation
            && self.revision > online.revision
    }

    /// On alias admission only, return the manual keys and versions from the merge itself.
    pub fn take_merged_edits(&mut self) -> Option<pairing::ManualEdits> {
        self.merged_edits.take()
    }

    pub fn for_key(dir: &Path, key: &str) -> Result<Option<Self>, Error> {
        // The scheduler holds the owner table. Never wait here for a local writer.
        let _guard = scheduling_lock(dir)?;
        Ok(Book::active(dir)?.and_then(|book| book.manual(key).map(|(binding, _)| binding)))
    }

    pub(super) fn peer_id(&self) -> &str {
        &self.peer.id
    }

    /// Try just one current hint per round, starting at the requested address.
    pub fn target(
        &self,
        dir: &Path,
        preferred: &str,
        previous: Option<&str>,
    ) -> Result<(String, pairing::Target), Error> {
        self.select_target(dir, preferred, previous)
            .map(|(key, target, _)| (key, target))
    }

    /// The version of every fallback belongs to the same read as the chosen address.
    pub fn select_target(
        &self,
        dir: &Path,
        preferred: &str,
        previous: Option<&str>,
    ) -> Result<(String, pairing::Target, pairing::ManualEdits), Error> {
        let _guard = scheduling_lock(dir)?;
        let book = Book::active(dir)?
            .filter(|b| b.generation == self.generation && b.owner == self.owner)
            .ok_or(pairing::Failure::BindingMismatch)?;
        let grant = book
            .grants
            .into_iter()
            .find(|g| g.peer == self.peer)
            .ok_or(pairing::Failure::BindingMismatch)?;
        let discovered = super::addresses::active_for_grant(
            dir,
            &book.generation,
            &book.owner,
            &grant.peer,
            super::addresses::now_unix(),
        );
        let mut candidates: Vec<(String, pairing::Target)> = Vec::new();
        for seed in &grant.manual {
            candidates.push((
                seed.key.clone(),
                pairing::Target::from_seed(seed, Some(self.clone()))?,
            ));
        }
        for addr in discovered {
            if grant.manual.iter().any(|s| s.address() == addr) {
                continue;
            }
            if let Ok(target) = pairing::Target::from_discovered(&addr, self.clone()) {
                candidates.push((format!("discovered:{addr}"), target));
            }
        }
        if candidates.is_empty() {
            return Err(Error::Invalid("no saved address for this peer".into()));
        }
        let position = |key: &str| candidates.iter().position(|(k, _)| k == key);
        let next = previous
            .and_then(position)
            .map(|index| (index + 1) % candidates.len())
            .or_else(|| position(preferred))
            .unwrap_or(0);
        let (key, target) = candidates.swap_remove(next);
        Ok((key, target, grant.into_edits()))
    }
}

/// Read a local copy under the current binding, even after unsubscribing or restarting.
pub(super) fn cached_inventory(dir: &Path, peer_id: &str) -> Result<Value, Error> {
    let id = parse_id(peer_id)?.to_string();
    let guard = identity_lock(dir)?;
    let (book, index) = Book::for_peer(dir, &id)?;
    let peer = &book.grants[index].peer;
    let scope = inventory::cache_scope(&book.generation, &book.owner, peer)?;
    let path = resolve_safe_path(dir, getter_core::repository::CACHE_DB_FILE)
        .map_err(|e| storage(e.message()))?;
    let saved = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(storage(e)),
        Ok(meta) if !meta.is_file() => return Err(storage("invalid peer cache file")),
        Ok(_) => getter_storage::CacheDb::read_bound_peer_snapshot(&path, &id, &scope)
            .map_err(storage)?,
    };
    drop(guard);
    let mut view = json!({
        "peer_id": id, "peer_fingerprint": pairing::fingerprint(&peer.key), "cached_inventory": null,
    });
    if let Some(snapshot) = saved {
        inventory::verify_root(&snapshot.apps, &snapshot.root).map_err(storage)?;
        view["cached_inventory"] = json!({
            "generation": snapshot.generation, "revision": snapshot.revision,
            "captured_at_unix": snapshot.captured_at_unix, "apps": snapshot.apps,
        });
    }
    Ok(view)
}

/// This device's interest in the peer's inventory, independent of either grant.
pub(super) fn subscription(
    dir: &Path,
    peer_id: &str,
    change: Option<(String, bool)>,
) -> Result<Value, Error> {
    let id = parse_id(peer_id)?.to_string();
    let _guard = identity_lock(dir)?;
    let (mut book, index) = Book::for_peer(dir, &id)?;
    if let Some((expected, enabled)) = change {
        if book.subscription_hash(&book.grants[index]) != expected {
            return Err(Error::Invalid(
                "peer binding or subscription changed; read peer subscription again".into(),
            ));
        }
        if book.grants[index].set_inventory_subscription(enabled)? {
            book.save(dir)?;
        }
    }
    let grant = &book.grants[index];
    Ok(json!({
        "peer_id": grant.id(), "peer_fingerprint": pairing::fingerprint(&grant.peer.key),
        "base_hash": book.subscription_hash(grant), "inventory": grant.inventory_subscription.is_some(),
    }))
}

pub(super) fn unpair(
    dir: &Path,
    peer_id: &str,
    expected: Option<String>,
    confirm: bool,
    keep_addresses: bool,
) -> Result<Value, Error> {
    let id = parse_id(peer_id)?.to_string();
    let _guard = identity_lock(dir)?;
    let (mut book, index) = Book::for_peer(dir, &id)?;
    let grant = &book.grants[index];
    // Include every address and edit version, not just the permission selection.
    let hash = sha256_hex(
        &serde_json::to_vec(&("unpair", &book.generation, &book.owner, grant)).map_err(storage)?,
    );
    if !confirm && expected.is_none() && !keep_addresses {
        return Ok(json!({
            "peer_id": id, "peer_fingerprint": pairing::fingerprint(&grant.peer.key),
            "base_hash": hash, "addresses": grant.manual.iter().map(seeds::Seed::address).collect::<Vec<_>>(),
        }));
    }
    if !confirm || expected.as_deref() != Some(&hash) {
        return Err(Error::Invalid(
            "confirm the current pairing before removing it".into(),
        ));
    }
    book.retired.insert(id.clone(), random_id()?.to_string());
    let generation = book.generation.clone();
    let _gate = UNPAIR_GATE.write().unwrap_or_else(|e| e.into_inner());
    let result = seeds::unpair(dir, book, index, keep_addresses)?;
    UNPAIRED.send_modify(|event| {
        event.sequence = event.sequence.wrapping_add(1);
        event.generation = generation;
        event.peer_id = id.clone();
    });
    drop(_gate);
    super::addresses::prune_for_peer(dir, &id);
    Ok(result)
}

/// Inspect or replace an existing local grant without a live session or a seed.
pub(super) fn permissions(
    dir: &Path,
    peer_id: &str,
    change: Option<(String, Vec<String>)>,
) -> Result<Value, Error> {
    let id = parse_id(peer_id)?.to_string();
    let _guard = identity_lock(dir)?;
    let (mut book, index) = Book::for_peer(dir, &id)?;
    if let Some((expected, selected)) = change {
        if book.base_hash(&book.grants[index]) != expected {
            return Err(Error::Invalid(
                "peer binding or permissions changed; read peer permissions again".into(),
            ));
        }
        book.grants[index].replace_permissions(selected)?;
        book.save(dir)?;
    }
    let grant = &book.grants[index];
    Ok(json!({
        "peer_id": grant.id(), "peer_fingerprint": pairing::fingerprint(&grant.peer.key),
        "revision": grant.revision, "base_hash": book.base_hash(grant),
        "available": pairing::AVAILABLE, "permissions": grant.permissions,
    }))
}

// A UUID can be restored after a second ID was used without opening a peer session.
// Retire only an already inactive book, before its owner UUID can become current again.
pub(super) fn before_id_change(
    dir: &Path,
    current: Option<uuid::Uuid>,
    next: &str,
) -> Result<(), Error> {
    let Some(book) = Book::load(dir)? else {
        return Ok(());
    };
    if book.owner.id == next {
        fs::remove_file(dir.join(FILE)).map_err(storage)?;
    } else if current.is_some_and(|id| id.to_string() == book.owner.id) {
        seeds::retain_hints(dir, book.grants)?;
    }
    Ok(())
}

/// Rust transport only. Both fingerprints must come from the live authenticated keys.
/// A session alone conveys no authority to call a peer method.
pub struct PeerSession {
    unpair_sequence: u64,
    dir: PathBuf,
    local: Identity,
    peer: Identity,
    generation: String,
    target: Option<pairing::Target>,
    // Only a record retained on this side can be replaced after a two-sided review.
    recheck_revision: Option<u64>,
    confirmation: Option<String>,
}

/// The only information a paired caller may read about its own grant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PermissionSnapshot {
    pub revision: u64,
    pub permissions: Vec<String>,
}

/// In-memory advice from the other device. Never consult this for local authorization.
pub struct RemotePermissions {
    local: Identity,
    peer: Identity,
    generation: String,
    confirmation: Option<String>,
    latest: Option<PermissionSnapshot>,
}

impl RemotePermissions {
    pub fn new(session: &PeerSession) -> Self {
        Self {
            local: session.local.clone(),
            peer: session.peer.clone(),
            generation: session.generation.clone(),
            confirmation: session.confirmation.clone(),
            latest: None,
        }
    }

    pub fn current(&self, session: &PeerSession) -> Result<Option<&PermissionSnapshot>, Error> {
        if self.local != session.local
            || self.peer != session.peer
            || self.generation != session.generation
            || self.confirmation != session.confirmation
        {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        session.try_grant()?;
        Ok(self.latest.as_ref())
    }

    /// The trusted host must obtain the reply on this authenticated stream.
    pub fn observe(&mut self, session: &PeerSession, reply: Value) -> Result<bool, Error> {
        // Serde also accepts a struct as a positional array. The wire contract does not.
        if !reply.is_object() {
            return Err(Error::Invalid("expected peer permission object".into()));
        }
        let mut next: PermissionSnapshot = serde_json::from_value(reply)
            .map_err(|_| Error::Invalid("invalid peer permission reply".into()))?;
        if next.revision == 0 {
            return Err(Error::Invalid("invalid peer permission revision".into()));
        }
        next.permissions = pairing::checked(next.permissions)?;
        next.permissions.sort_unstable();
        if let Some(latest) = self.current(session)? {
            if next.revision == latest.revision && next.permissions != latest.permissions {
                return Err(Error::Invalid(
                    "conflicting peer permission revision".into(),
                ));
            }
            if next.revision <= latest.revision {
                return Ok(false);
            }
        }
        self.latest = Some(next);
        Ok(true)
    }

    fn matches_session(&self, session: &PeerSession) -> bool {
        self.local == session.local
            && self.peer == session.peer
            && self.generation == session.generation
            && self.confirmation == session.confirmation
    }
}

struct PermissionSyncState {
    copy: RemotePermissions,
    session: Option<Arc<PeerSession>>,
    epoch: u64,
}

/// Reusable per-peer authenticated-stream permission refresh lifecycle.
/// Advisory only: never consult this for local authorization.
#[derive(Clone)]
pub struct PermissionSync {
    state: Arc<Mutex<PermissionSyncState>>,
}

/// One authenticated stream's handle into a `PermissionSync`.
pub struct PermissionRefresh {
    sync: PermissionSync,
    session: Arc<PeerSession>,
    epoch: u64,
}

impl PermissionSync {
    pub fn new(session: &PeerSession) -> Self {
        Self {
            state: Arc::new(Mutex::new(PermissionSyncState {
                copy: RemotePermissions::new(session),
                session: None,
                epoch: 0,
            })),
        }
    }

    /// Bind an authenticated stream to this refresh lifecycle.
    /// Same confirmation round keeps prior advice; a verified new confirmation
    /// round or re-pair rotates to a fresh `RemotePermissions` and invalidates
    /// any in-flight refresh from earlier streams.
    pub fn bind(&self, session: Arc<PeerSession>) -> Result<PermissionRefresh, Error> {
        #[cfg(test)]
        test_hooks::before_bind_lock();
        let mut state = self
            .state
            .lock()
            .map_err(|_| storage("permission sync lock poisoned"))?;
        if state.copy.local != session.local || state.copy.peer.id != session.peer.id {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        // Verify this session is still the active binding on disk under the sync
        // mutex so a stale session from an earlier round cannot pass `try_grant()`
        // before a newer round commits and then rotate `state.copy` backward or
        // invalidate the newer round's refresh epoch.
        session.try_grant()?;
        if !state.copy.matches_session(&session) {
            state.copy = RemotePermissions::new(&session);
        }
        state.session = Some(session.clone());
        state.epoch = state.epoch.wrapping_add(1);
        Ok(PermissionRefresh {
            sync: self.clone(),
            session,
            epoch: state.epoch,
        })
    }

    /// Read the current advisory snapshot for an active session.
    /// Never consult this for local authorization.
    pub fn current(&self, session: &PeerSession) -> Result<Option<PermissionSnapshot>, Error> {
        let state = self
            .state
            .lock()
            .map_err(|_| storage("permission sync lock poisoned"))?;
        Ok(state.copy.current(session)?.cloned())
    }

    /// Read the current advisory snapshot using the last bound session,
    /// re-verifying that binding on disk. Returns `Ok(None)` if no stream
    /// has bound yet or if the binding is no longer active.
    pub fn current_active(&self) -> Result<Option<PermissionSnapshot>, Error> {
        let state = self
            .state
            .lock()
            .map_err(|_| storage("permission sync lock poisoned"))?;
        let Some(session) = state.session.as_deref() else {
            return Ok(None);
        };
        if !state.copy.matches_session(session) || session.grant()?.is_none() {
            return Ok(None);
        }
        Ok(state.copy.latest.clone())
    }
}

#[derive(Debug)]
pub enum RefreshError<E> {
    Transport(E),
    Grant(Error),
}

impl<E: std::fmt::Display> std::fmt::Display for RefreshError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(err) => std::fmt::Display::fmt(err, f),
            Self::Grant(err) => std::fmt::Display::fmt(err, f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for RefreshError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            Self::Grant(err) => Some(err),
        }
    }
}

impl PermissionRefresh {
    /// Run one adapter-supplied `permissions.get {}` request on this authenticated
    /// stream without holding any lock across `.await`, then validate and record
    /// the reply if this stream is still the latest epoch.
    pub async fn refresh<E>(
        self,
        request: impl std::future::Future<Output = Result<Value, E>>,
    ) -> Result<bool, RefreshError<E>> {
        let reply = request.await.map_err(RefreshError::Transport)?;
        self.observe(reply).map_err(RefreshError::Grant)
    }

    /// Record a `permissions.get {}` reply obtained on this authenticated stream.
    pub fn observe(self, reply: Value) -> Result<bool, Error> {
        self.try_observe(reply)
    }

    /// Record a `permissions.get {}` reply without consuming this stream's epoch
    /// handle, so a caller may retry on transient `Failure::IdentityBusy` without
    /// re-binding or invalidating a newer stream's epoch.
    pub fn try_observe(&self, reply: Value) -> Result<bool, Error> {
        let mut state = self
            .sync
            .state
            .lock()
            .map_err(|_| storage("permission sync lock poisoned"))?;
        if state.epoch != self.epoch {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        state.copy.observe(&self.session, reply)
    }
}

impl PeerSession {
    pub fn from_transport(
        dir: &Path,
        local_id: &str,
        local_key: [u8; 32],
        peer_id: &str,
        peer_key: [u8; 32],
    ) -> Result<Self, Error> {
        let local = Identity {
            id: parse_id(local_id)?.to_string(),
            key: local_key,
            binding: None,
        };
        let mut peer = Identity {
            id: parse_id(peer_id)?.to_string(),
            key: peer_key,
            binding: None,
        };
        if local.id == peer.id || local.key == peer.key {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        let _guard = identity_lock(dir)?;
        if node_id_locked(dir)?.to_string() != local.id {
            return Err(Error::Invalid("local identity changed".into()));
        }
        let (generation, confirmation) = match Book::load(dir)? {
            Some(book) if book.owner.id == local.id => {
                let prior = book.grants.iter().find(|g| g.peer.id == peer.id);
                if book.owner != local || prior.is_some_and(|g| g.peer.key != peer.key) {
                    return Err(pairing::Failure::IdentityMismatch.into());
                }
                peer.binding = book.lifetime(&peer.id).cloned();
                (book.generation, prior.and_then(|g| g.confirmation.clone()))
            }
            _ => {
                let book = Book {
                    generation: random_id()?.to_string(),
                    owner: local.clone(),
                    retired: BTreeMap::new(),
                    grants: vec![],
                    receiving_generation: None,
                    reconfirmation_required: false,
                };
                book.save(dir)?;
                (book.generation, None)
            }
        };
        Ok(Self {
            unpair_sequence: UNPAIRED.borrow().sequence,
            dir: dir.to_owned(),
            local,
            peer,
            generation,
            target: None,
            recheck_revision: None,
            confirmation,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn local_id(&self) -> &str {
        &self.local.id
    }

    pub fn local_fingerprint(&self) -> String {
        pairing::fingerprint(&self.local.key)
    }

    pub fn peer_id(&self) -> &str {
        &self.peer.id
    }

    /// Classify the propagation scope of this authenticated stream from its
    /// target endpoint (defaults to Private when no socket target is attached).
    pub fn address_scope(&self) -> super::addresses::AddressScope {
        self.target
            .as_ref()
            .and_then(|t| super::addresses::AddressScope::classify_address(&t.address))
            .unwrap_or(super::addresses::AddressScope::Private)
    }

    /// Non-blocking check that this session's binding is still active on disk.
    pub fn verify_active(&self) -> Result<(), Error> {
        self.try_grant().map(drop)
    }

    pub fn unpair_watch(&self) -> UnpairWatch {
        UnpairWatch {
            seen: self.unpair_sequence,
            dir: self.dir.clone(),
            generation: self.generation.clone(),
            peer: self.peer.clone(),
        }
    }

    /// Keep the actual dial target on this stream, not in the local reply.
    pub fn with_target(mut self, target: pairing::Target) -> Self {
        self.target = Some(target);
        self
    }

    /// Check before sending our confirmation. Commit checks again under the write lock.
    pub fn check_target(&self) -> Result<(), Error> {
        let _guard = identity_lock(&self.dir)?;
        let book = self.current()?.ok_or(pairing::Failure::Unconfirmed)?;
        self.reviewed_grant(&book)?;
        if let Some(target) = &self.target {
            target.check(&self.dir, &book, &self.peer.id)?;
        }
        Ok(())
    }

    fn current(&self) -> Result<Option<Book>, Error> {
        if node_id_locked(&self.dir)?.to_string() != self.local.id {
            return Ok(None);
        }
        Ok(Book::load(&self.dir)?
            .filter(|b| b.owner == self.local && b.generation == self.generation))
    }

    fn grant(&self) -> Result<Option<Grant>, Error> {
        let _guard = identity_lock(&self.dir)?;
        self.grant_locked()
    }

    // Peer reads and best-effort refreshes must not wait behind a local edit.
    fn try_grant(&self) -> Result<Grant, Error> {
        let _guard = scheduling_lock(&self.dir)?;
        self.grant_locked()?
            .ok_or_else(|| pairing::Failure::BindingMismatch.into())
    }

    fn matches_grant(&self, grant: &Grant) -> bool {
        grant.peer == self.peer && grant.confirmation == self.confirmation
    }

    fn grant_locked(&self) -> Result<Option<Grant>, Error> {
        Ok(self.current()?.and_then(|book| {
            book.grants
                .into_iter()
                .find(|grant| self.matches_grant(grant))
        }))
    }

    fn reviewed_grant(&self, book: &Book) -> Result<Option<usize>, Error> {
        let index = book.grants.iter().position(|g| g.id() == self.peer.id);
        match (index, self.recheck_revision) {
            (None, None) if self.peer.binding.as_ref() == book.retired.get(&self.peer.id) => {
                Ok(None)
            }
            (Some(i), Some(revision))
                if book.grants[i].peer == self.peer && book.grants[i].revision == revision =>
            {
                Ok(Some(i))
            }
            _ => Err(pairing::Failure::Unconfirmed.into()),
        }
    }

    pub fn review(&self, channel: [u8; 32]) -> Result<pairing::Review, Error> {
        self.make_review(channel, false)
    }

    /// Read the local permission revision and shared confirmation marker atomically.
    pub fn pairing_record(&self) -> Result<Option<(u64, Option<String>)>, Error> {
        Ok(self
            .grant()?
            .map(|grant| (grant.revision, grant.confirmation)))
    }

    /// Only the authenticated transport can request a recheck. A peer's report never
    /// supplies the local revision or authorizes use of the stream.
    pub fn review_connection(
        mut self,
        channel: [u8; 32],
        local_revision: Option<u64>,
        recheck: bool,
    ) -> Result<(Self, pairing::Review), Error> {
        if local_revision.is_some() && !recheck {
            return Err(pairing::Failure::Unconfirmed.into());
        }
        self.recheck_revision = local_revision;
        // Both sides see the same fresh TLS binding. Never persist the exporter itself.
        self.confirmation = Some(crate::config_format::sha256_hex(&channel));
        let review = self.make_review(channel, recheck)?;
        Ok((self, review))
    }

    fn make_review(&self, channel: [u8; 32], recheck: bool) -> Result<pairing::Review, Error> {
        let target = self.target.as_ref().ok_or(pairing::Failure::Unconfirmed)?;
        let retained = {
            let _guard = identity_lock(&self.dir)?;
            let book = self.current()?.ok_or(pairing::Failure::Unconfirmed)?;
            target.check(&self.dir, &book, &self.peer.id)?;
            self.reviewed_grant(&book)?
                .map(|i| book.grants[i].permissions.clone())
        };
        let permissions =
            pairing::selection(&self.dir, retained.or_else(|| target.permissions.clone()))?;
        pairing::Review::new(
            target,
            channel,
            &self.peer.id,
            (&self.local.key, &self.peer.key),
            permissions,
            recheck,
            self.unpair_watch(),
        )
    }

    /// Distinguish an unpaired key from a confirmed peer with no permissions.
    pub fn revision(&self) -> Result<Option<u64>, Error> {
        Ok(self.grant()?.map(|grant| grant.revision))
    }

    /// Read revision and selection from the same committed record, even for an empty grant.
    pub fn granted_permissions(&self) -> Result<PermissionSnapshot, Error> {
        let grant = self.try_grant()?;
        Ok(PermissionSnapshot {
            revision: grant.revision,
            permissions: grant.permissions,
        })
    }

    /// Check at dispatch. A busy or unreadable grant never authorizes the request.
    pub fn allows(&self, permission: &str) -> Result<bool, Error> {
        match self.try_grant() {
            Ok(grant) => Ok(grant.permissions.iter().any(|p| p == permission)),
            Err(Error::Pairing(pairing::Failure::BindingMismatch)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Called only after both sides confirm this connection. A retry cannot replace a grant.
    pub fn commit_confirmed(&self, selected: Vec<String>) -> Result<u64, Error> {
        self.commit_grant(selected).map(|grant| grant.revision)
    }

    fn commit_grant(&self, selected: Vec<String>) -> Result<Grant, Error> {
        let permissions = pairing::checked(selected)?;
        let _guard = identity_lock(&self.dir)?;
        let mut book = self.current()?.ok_or(pairing::Failure::Unconfirmed)?;
        let retained = self.reviewed_grant(&book)?;
        let _seeds = seeds::lock(&self.dir)?;
        let manual = match &self.target {
            Some(target) => target.confirmed_seed(&self.dir, &book, &self.peer.id)?,
            None => None,
        };
        if let Some(i) = retained {
            book.grants[i].replace_permissions(permissions)?;
            book.grants[i].confirmation.clone_from(&self.confirmation);
            book.grants[i]
                .confirmed_receiving_generation
                .clone_from(&book.receiving_generation);
            let duplicate = manual.is_none();
            book.grants[i].manual.extend(manual);
            book.save(&self.dir)?;
            if let Some(target) = self.target.as_ref().filter(|_| duplicate) {
                // A failed cleanup leaves a pending hint, not a failed grant.
                let _ = target.discard_duplicate(&self.dir);
            }
            return Ok(book.grants.swap_remove(i));
        }
        let index = book.grants.len();
        book.retired.remove(&self.peer.id);
        book.grants.push(Grant {
            peer: self.peer.clone(),
            confirmation: self.confirmation.clone(),
            permissions,
            revision: 1,
            inventory_subscription: None,
            inventory_reset: None,
            manual: manual.into_iter().collect(),
            confirmed_receiving_generation: book.receiving_generation.clone(),
        });
        book.save(&self.dir)?;
        Ok(book.grants.swap_remove(index))
    }

    /// A local add must commit to the profile, target and identities the operator reviewed.
    pub fn admit_dial(
        &self,
        dir: &Path,
        address: &str,
        selection: Option<(&pairing::Prompt, Vec<String>)>,
    ) -> Result<(), Error> {
        if self.dir != dir
            || self
                .target
                .as_ref()
                .is_none_or(|target| target.address != address)
        {
            return Err(pairing::Failure::Unconfirmed.into());
        }
        let Some((prompt, permissions)) = selection else {
            return self.resume_bound();
        };
        if prompt.address != address
            || prompt.peer_id != self.peer.id
            || prompt.peer_fingerprint != pairing::fingerprint(&self.peer.key)
            || prompt.local_fingerprint != pairing::fingerprint(&self.local.key)
        {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        self.commit_confirmed(permissions).map(drop)
    }

    /// After the host accepts same-stream evidence, return the admitted identity even if
    /// merging a duplicate manual address removes the original saved key.
    pub fn admit_saved(&self, selection: Option<Vec<String>>) -> Result<SavedBinding, Error> {
        let grant = match selection {
            Some(permissions) => self.commit_grant(permissions)?,
            None => self.resume_grant()?,
        };
        let revision = grant.revision;
        let merged_edits = match self.target.as_ref().map(|target| &target.origin) {
            Some(seeds::Origin::Saved { peer: None, .. }) => Some(grant.into_edits()),
            _ => None,
        };
        Ok(SavedBinding {
            unpair_sequence: self.unpair_sequence,
            generation: self.generation.clone(),
            owner: self.local.clone(),
            peer: self.peer.clone(),
            confirmation: self.confirmation.clone(),
            revision,
            merged_edits,
        })
    }

    /// Both ends reported a binding on this authenticated connection. Never reapply presets.
    pub fn resume_bound(&self) -> Result<(), Error> {
        self.resume_grant().map(drop)
    }

    fn resume_grant(&self) -> Result<Grant, Error> {
        let _guard = identity_lock(&self.dir)?;
        let mut book = self.current()?.ok_or(pairing::Failure::Unconfirmed)?;
        let index = book
            .grants
            .iter()
            .position(|g| self.matches_grant(g))
            .ok_or(pairing::Failure::BindingMismatch)?;
        if let Some(target) = &self.target {
            let _seeds = seeds::lock(&self.dir)?;
            if let Some(seed) = target.confirmed_seed(&self.dir, &book, &self.peer.id)? {
                book.grants[index].manual.push(seed);
                book.save(&self.dir)?;
            } else {
                target.discard_duplicate(&self.dir)?;
            }
        }
        Ok(book.grants.swap_remove(index))
    }

    /// A local operator can replace the full list, including revoking everything.
    pub fn replace_permissions(&self, expected: u64, selected: Vec<String>) -> Result<u64, Error> {
        let _guard = identity_lock(&self.dir)?;
        let mut book = self
            .current()?
            .ok_or_else(|| Error::Invalid("local identity changed".into()))?;
        let grant = book
            .grants
            .iter_mut()
            .find(|g| self.matches_grant(g) && g.revision == expected)
            .ok_or_else(|| Error::Invalid("peer binding or permission revision changed".into()))?;
        let revision = grant.replace_permissions(selected)?;
        book.save(&self.dir)?;
        Ok(revision)
    }
}

#[cfg(test)]
mod test_hooks {
    use std::cell::RefCell;

    thread_local! {
        static BEFORE_BIND_LOCK: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    }

    pub(super) fn set_before_bind_lock(hook: Option<Box<dyn FnMut()>>) {
        BEFORE_BIND_LOCK.with(|slot| *slot.borrow_mut() = hook);
    }

    pub(super) fn before_bind_lock() {
        let hook = BEFORE_BIND_LOCK.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook();
        }
    }
}

#[cfg(test)]
mod permission_sync_race_tests {
    use super::*;
    use crate::local_settings::{execute, local_node_id, Request};
    use std::sync::mpsc;

    const PEER: &str = "6b7f65f1-d448-44dc-9d14-648efc275752";

    fn open_session(dir: &Path) -> PeerSession {
        let local = local_node_id(dir).unwrap().to_string();
        PeerSession::from_transport(dir, &local, [1; 32], PEER, [2; 32]).unwrap()
    }

    #[test]
    fn permission_sync_bind_rejects_stale_session_racing_new_round() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let notice = |revision, permissions: Value| json!({"revision": revision, "permissions": permissions});

        let saved = execute(
            dir,
            Request::PeerSave {
                key: None,
                name: None,
                address: "pc:7420".into(),
                permissions: None,
                force: true,
            },
        )
        .unwrap();
        let key = saved["peers"][0]["key"].as_str().unwrap().to_owned();

        // Round 1
        let (s1, _) = open_session(dir)
            .with_target(pairing::Target::saved(dir, &key).unwrap())
            .review_connection([11; 32], None, false)
            .unwrap();
        s1.commit_confirmed(vec![]).unwrap();
        let s1 = Arc::new(s1);
        let sync = PermissionSync::new(&s1);
        let h1 = sync.bind(s1.clone()).unwrap();
        assert!(h1.observe(notice(1, json!(["control"]))).unwrap());

        // Thread 1 starts sync.bind(s1) while round 1 is still active, then pauses
        // right before acquiring self.state.lock().
        let (paused_tx, paused_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let sync_t1 = sync.clone();
        let s1_t1 = s1.clone();
        let t1 = std::thread::spawn(move || {
            test_hooks::set_before_bind_lock(Some(Box::new(move || {
                paused_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
            })));
            let res = sync_t1.bind(s1_t1);
            test_hooks::set_before_bind_lock(None);
            res
        });

        paused_rx.recv().unwrap();

        // Meanwhile round 2 commits to disk, binds to sync, observes round 2 advice,
        // and leaves an in-flight round-2 refresh handle open.
        let (s2, _) = open_session(dir)
            .with_target(pairing::Target::saved(dir, &key).unwrap())
            .review_connection([22; 32], Some(1), true)
            .unwrap();
        s2.commit_confirmed(vec![]).unwrap();
        let s2 = Arc::new(s2);
        let h2 = sync.bind(s2.clone()).unwrap();
        assert!(h2.observe(notice(1, json!(["inventory"]))).unwrap());
        let h2_inflight = sync.bind(s2.clone()).unwrap();

        // Resume Thread 1's stale bind(s1).
        resume_tx.send(()).unwrap();
        let stale_res = t1.join().unwrap();
        assert!(
            matches!(
                stale_res,
                Err(Error::Pairing(pairing::Failure::BindingMismatch))
            ),
            "stale round-1 bind must fail with BindingMismatch"
        );
        // Round 2 state and in-flight refresh handle must remain intact.
        assert_eq!(
            sync.current(&s2).unwrap().unwrap().permissions,
            vec!["inventory"]
        );
        assert!(h2_inflight
            .observe(notice(2, json!(["inventory", "cache"])))
            .unwrap());
        assert_eq!(
            sync.current(&s2).unwrap().unwrap().permissions,
            vec!["cache", "inventory"]
        );
    }
}
