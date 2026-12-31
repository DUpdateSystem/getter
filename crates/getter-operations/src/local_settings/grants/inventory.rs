//! Direct inventory reconciliation. Only the authenticated publisher can supply the head.
use super::{pairing, parse_id, scheduling_lock, sha256_hex, storage, Error, PeerSession};
use getter_core::peer::PeerApp;
use getter_storage::{CacheDb, PeerSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Publisher metadata for a completed local summary. Independent of permission revisions.
#[derive(Clone)]
pub struct InventoryVersion {
    pub generation: String,
    pub revision: i64,
    pub captured_at_unix: i64,
    pub root: String,
}

#[derive(Serialize, Deserialize)]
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
            || self.root.len() != 64
            || !self
                .root
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Invalid("invalid inventory version".into()));
        }
        Ok(())
    }
}

pub struct DirectInventory<'a> {
    session: &'a PeerSession,
    cache: &'a mut CacheDb,
    binding: [u8; 32],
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

impl PeerSession {
    /// None denies durable reads. An authorized but unpublished summary returns JSON null.
    pub fn inventory_head(
        &self,
        published: impl FnOnce() -> Result<Option<InventoryVersion>, Error>,
    ) -> Result<Option<Value>, Error> {
        let grant = self.try_grant()?;
        if !["inventory", "cache"]
            .iter()
            .all(|p| grant.permissions.iter().any(|g| g == p))
        {
            return Ok(None);
        }
        let Some(version) = published()? else {
            return Ok(Some(Value::Null));
        };
        let head = Head {
            source_id: self.local.id.clone(),
            source_fingerprint: pairing::fingerprint(&self.local.key),
            generation: version.generation,
            revision: version.revision,
            captured_at_unix: version.captured_at_unix,
            root: version.root,
        };
        head.validate()?;
        Ok(Some(json!(head)))
    }

    /// The trusted host selects an active subscription before requesting any metadata.
    pub fn inventory_for<'a>(
        &'a self,
        cache: &'a mut CacheDb,
        subscribed_id: &str,
    ) -> Result<DirectInventory<'a>, Error> {
        if subscribed_id != self.peer.id {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        self.try_grant()?;
        let scope =
            serde_json::to_vec(&(&self.generation, &self.local, &self.peer)).map_err(storage)?;
        Ok(DirectInventory {
            session: self,
            cache,
            binding: Sha256::digest(scope).into(),
        })
    }
}

impl<'a> DirectInventory<'a> {
    /// A rebuilt binding for the same UUID has neither the old data nor its revision floor.
    pub fn cached(&self) -> Result<Option<PeerSnapshot>, Error> {
        let saved = self
            .cache
            .peer_snapshot_for(&self.session.peer.id, Some(&self.binding))
            .map_err(storage)?;
        if let Some(old) = &saved {
            verify_root(&old.apps, &old.root)?;
        }
        self.session.try_grant()?;
        Ok(saved)
    }

    /// Supply only the inventory.head response from this session, never a relay's copy.
    pub fn plan(self, reply: Value) -> Result<InventoryPlan<'a>, Error> {
        self.session.try_grant()?;
        if reply.is_null() {
            return Ok(InventoryPlan::Unknown);
        }
        let invalid = || Error::Invalid("invalid inventory header".into());
        if !reply.is_object() {
            return Err(invalid());
        }
        let head: Head = serde_json::from_value(reply).map_err(|_| invalid())?;
        let session = self.session;
        if head.source_id != session.peer.id
            || head.source_fingerprint != pairing::fingerprint(&session.peer.key)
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
            if typed.len() == 128 || !app.as_object().is_some_and(|o| o.len() == 6) {
                return Err(Error::Invalid("invalid inventory block".into()));
            }
            typed.push(
                serde_json::from_value(app.clone())
                    .map_err(|_| Error::Invalid("invalid peer app".into()))?,
            );
        }
        verify_root(&typed, &self.head.root)?;
        let session = self.origin.session;
        let _guard = scheduling_lock(&session.dir)?;
        session
            .grant_locked()?
            .ok_or(pairing::Failure::BindingMismatch)?;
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
                Some(&self.origin.binding),
            )
            .map_err(storage)
    }
}

// The direct profile uses one fixed transport slot. Only the authenticated head identifies its owner.
fn verify_root(apps: &[PeerApp], root: &str) -> Result<(), Error> {
    #[derive(Serialize)]
    struct Manifest {
        node: u32,
        blocks: Vec<String>,
    }
    let mut manifest = Manifest {
        node: 1,
        blocks: Vec::new(),
    };
    let mut total = 0;
    for app in apps {
        let mut value = json!(app);
        value.sort_all_objects();
        let bytes = serde_json::to_vec(&value).map_err(storage)?;
        total += bytes.len();
        if bytes.len() > 64 * 1024 || total > 1024 * 1024 || manifest.blocks.len() == 128 {
            return Err(Error::Invalid("inventory exceeds limits".into()));
        }
        manifest.blocks.push(sha256_hex(&bytes));
    }
    if sha256_hex(&serde_json::to_vec(&manifest).map_err(storage)?) != root {
        return Err(Error::Invalid("inventory root mismatch".into()));
    }
    Ok(())
}
