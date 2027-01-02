//! Direct inventory reconciliation. Only the authenticated publisher can supply the head.
use super::{
    pairing, parse_id, scheduling_lock, sha256_hex, storage, Book, Error, Identity, PeerSession,
};
use getter_core::peer::PeerApp;
use getter_storage::{CacheDb, PeerSnapshot};
use pairing::valid_digest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_APPS: usize = 128;

#[cfg(target_os = "linux")]
mod proof;
mod publication;
mod relay;
mod runtime;
mod signals;
pub use publication::PublishedInventory;
#[cfg(target_os = "linux")]
pub use relay::PendingRelayRequest;
pub use relay::{
    valid_relay_nonce, RelayOp, RelayReplayCache, RelayRequest, RelayServeError, SealedRelayReply,
    RELAY_CLOCK_SKEW_SECS, RELAY_MAX_HOPS, RELAY_MAX_LIFETIME_SECS, RELAY_MAX_PATH,
    RELAY_ONLINE_DEFAULT_TTL_SECS, RELAY_ONLINE_MAX_LIFETIME_SECS,
};
pub use runtime::{InventoryRuntime, InventoryStream, Reconciliation};
pub use signals::InventoryLink;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Head {
    source_id: String,
    source_fingerprint: String,
    generation: String,
    revision: i64,
    captured_at_unix: i64,
    root: String,
}

impl Head {
    fn validate(&self) -> Result<(), Error> {
        if parse_id(&self.generation)?.to_string() != self.generation
            || self.revision <= 0
            || self.captured_at_unix < 0
            || !valid_digest(&self.root)
        {
            return Err(Error::Invalid("invalid inventory version".into()));
        }
        Ok(())
    }
}

pub(super) fn cache_scope(
    generation: &str,
    local: &Identity,
    peer: &Identity,
) -> Result<[u8; 32], Error> {
    let scope = serde_json::to_vec(&(generation, local, peer)).map_err(storage)?;
    Ok(Sha256::digest(scope).into())
}

struct InventorySource<'a> {
    dir: &'a std::path::Path,
    peer: &'a Identity,
    confirmation: Option<&'a str>,
    binding: [u8; 32],
}

pub struct DirectInventory<'a> {
    source: InventorySource<'a>,
    cache: &'a mut CacheDb,
    subscription: Option<String>,
}

pub enum InventoryPlan<'a> {
    Unknown,
    Current,
    Refresh(Box<InventoryUpdate<'a>>),
}

pub struct InventoryUpdate<'a> {
    origin: DirectInventory<'a>,
    head: Head,
    previous: Option<PeerSnapshot>,
}

fn permits_copy(grant: &super::Grant) -> bool {
    ["inventory", "cache"]
        .iter()
        .all(|p| grant.permissions.iter().any(|g| g == p))
}

impl PeerSession {
    /// A local scope for the authenticated pair, not a credential or a grant.
    #[cfg(target_os = "linux")]
    pub fn inventory_binding(&self) -> Result<(&str, [u8; 32]), Error> {
        self.try_grant()?;
        Ok((
            &self.peer.id,
            cache_scope(&self.generation, &self.local, &self.peer)?,
        ))
    }

    /// None denies durable reads. An authorized but unpublished summary returns JSON null.
    pub fn inventory_head(
        &self,
        published: impl FnOnce() -> Result<Option<std::sync::Arc<PublishedInventory>>, Error>,
    ) -> Result<Option<Value>, Error> {
        if !permits_copy(&self.try_grant()?) {
            return Ok(None);
        }
        // Never invoke a host callback with the identity lock held.
        let snapshot = published()?;
        let _guard = scheduling_lock(&self.dir)?;
        let grant = self
            .grant_locked()?
            .ok_or(pairing::Failure::BindingMismatch)?;
        if !permits_copy(&grant) {
            return Ok(None);
        }
        match snapshot {
            Some(snapshot) => snapshot.current_head(self).map(Some),
            None => Ok(Some(Value::Null)),
        }
    }

    /// The UUID selects the authenticated origin, never a subscription or permission.
    pub fn inventory_for<'a>(
        &'a self,
        cache: &'a mut CacheDb,
        subscribed_id: &str,
    ) -> Result<DirectInventory<'a>, Error> {
        if subscribed_id != self.peer.id {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        let subscription = self.try_grant()?.inventory_subscription;
        Ok(DirectInventory {
            source: InventorySource {
                dir: &self.dir,
                peer: &self.peer,
                confirmation: self.confirmation.as_deref(),
                binding: cache_scope(&self.generation, &self.local, &self.peer)?,
            },
            cache,
            subscription,
        })
    }
}

impl InventorySource<'_> {
    fn subscription_locked(&self) -> Result<Option<String>, Error> {
        let book = Book::active(self.dir)?.ok_or(pairing::Failure::BindingMismatch)?;
        if cache_scope(&book.generation, &book.owner, self.peer)? != self.binding {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        let grant = book
            .grants
            .into_iter()
            .find(|g| g.peer == *self.peer && g.confirmation.as_deref() == self.confirmation)
            .ok_or(pairing::Failure::BindingMismatch)?;
        Ok(grant.inventory_subscription)
    }

    fn current_subscription(&self) -> Result<Option<String>, Error> {
        let _guard = super::ConfigLock::try_acquire(super::identity_lock_path(self.dir)?)
            .map_err(storage)?;
        self.subscription_locked()
    }
}

impl<'a> DirectInventory<'a> {
    /// A rebuilt binding for the same UUID has neither the old data nor its revision floor.
    pub fn cached(&self) -> Result<Option<PeerSnapshot>, Error> {
        let saved = self
            .cache
            .peer_snapshot_for(&self.source.peer.id, Some(&self.source.binding))
            .map_err(storage)?;
        if let Some(old) = &saved {
            verify_root(&old.apps, &old.root)?;
        }
        self.source.current_subscription()?;
        Ok(saved)
    }

    /// Direct callers supply the authenticated origin's head. A routed read verifies it first.
    pub fn plan(self, reply: Value) -> Result<InventoryPlan<'a>, Error> {
        if self.subscription.is_none() || self.source.current_subscription()? != self.subscription {
            return Err(Error::Invalid("no active inventory subscription".into()));
        }
        if reply.is_null() {
            return Ok(InventoryPlan::Unknown);
        }
        let invalid = || Error::Invalid("invalid inventory header".into());
        if !reply.is_object() {
            return Err(invalid());
        }
        let head: Head = serde_json::from_value(reply).map_err(|_| invalid())?;
        if head.source_id != self.source.peer.id
            || head.source_fingerprint != pairing::fingerprint(&self.source.peer.key)
        {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        head.validate()?;
        let previous = self.cached()?;
        if let Some(old) = &previous {
            if old.generation != head.generation || old.revision > head.revision {
                return Err(Error::Invalid("stale or unrelated inventory".into()));
            }
            if old.revision == head.revision {
                if old.root != head.root || old.captured_at_unix != head.captured_at_unix {
                    return Err(Error::Invalid("conflicting inventory revision".into()));
                }
                return Ok(InventoryPlan::Current);
            }
        }
        Ok(InventoryPlan::Refresh(Box::new(InventoryUpdate {
            origin: self,
            head,
            previous,
        })))
    }
}

impl InventoryUpdate<'_> {
    pub fn root(&self) -> &str {
        &self.head.root
    }

    pub fn take_previous(&mut self) -> Option<PeerSnapshot> {
        self.previous.take()
    }

    /// Recheck the head on the same stream after fetching blocks. Never publish a lost race.
    pub fn commit<'a>(
        self,
        confirmed: Value,
        apps: impl Iterator<Item = &'a Value>,
    ) -> Result<bool, Error> {
        if confirmed != json!(self.head) {
            return Err(Error::Invalid("inventory changed during transfer".into()));
        }
        let mut typed = Vec::new();
        for app in apps {
            if typed.len() == MAX_APPS || !app.as_object().is_some_and(|o| o.len() == 6) {
                return Err(Error::Invalid("invalid inventory block".into()));
            }
            typed.push(
                serde_json::from_value(app.clone())
                    .map_err(|_| Error::Invalid("invalid peer app".into()))?,
            );
        }
        verify_root(&typed, &self.head.root)?;
        let source = &self.origin.source;
        let _guard = scheduling_lock(source.dir)?;
        if source.subscription_locked()? != self.origin.subscription {
            return Ok(false);
        }
        self.origin
            .cache
            .put_peer_snapshot_for(
                &PeerSnapshot {
                    source_id: self.head.source_id,
                    generation: self.head.generation,
                    revision: self.head.revision,
                    captured_at_unix: self.head.captured_at_unix,
                    root: self.head.root,
                    apps: typed,
                },
                Some(&source.binding),
            )
            .map_err(storage)
    }
}

// The direct profile uses one fixed transport slot. Only the authenticated head identifies its owner.
pub(super) fn verify_root(apps: &[PeerApp], root: &str) -> Result<(), Error> {
    if inventory_manifest(apps.iter().map(|app| json!(app)), drop)?.root()? != root {
        return Err(Error::Invalid("inventory root mismatch".into()));
    }
    Ok(())
}

#[derive(Serialize)]
struct Manifest {
    node: u32,
    blocks: Vec<String>,
}

impl Manifest {
    fn root(&self) -> Result<String, Error> {
        Ok(sha256_hex(&serde_json::to_vec(self).map_err(storage)?))
    }
}

fn inventory_manifest(
    apps: impl Iterator<Item = Value>,
    mut accept: impl FnMut(Value),
) -> Result<Manifest, Error> {
    let mut manifest = Manifest {
        node: 1,
        blocks: Vec::new(),
    };
    let mut total = 0;
    for mut value in apps {
        // Each of the six fields is a scalar. Reject anything the direct wire cannot carry.
        if value.as_object().is_none_or(|object| {
            object
                .values()
                .filter_map(Value::as_str)
                .any(|s| s.len() > 16 * 1024)
        }) {
            return Err(Error::Invalid("inventory text exceeds limits".into()));
        }
        value.sort_all_objects();
        let bytes = serde_json::to_vec(&value).map_err(storage)?;
        total += bytes.len();
        if bytes.len() > 64 * 1024 || total > 1024 * 1024 || manifest.blocks.len() == MAX_APPS {
            return Err(Error::Invalid("inventory exceeds limits".into()));
        }
        manifest.blocks.push(sha256_hex(&bytes));
        accept(value);
    }
    Ok(manifest)
}
