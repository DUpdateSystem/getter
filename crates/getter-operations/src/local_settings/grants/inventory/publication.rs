//! Only a local capture advances the publisher. A remote read never runs startup.
use super::super::{Book, Identity};
use super::{
    inventory_manifest, pairing, parse_id, sha256_hex, storage, Error, Head, InventoryRuntime,
    Manifest, PeerSession,
};
use crate::{
    local_settings::{atomic_write_safe, identity_lock, random_id, resolve_safe_path},
    startup::{StartupSnapshot, STARTUP_SNAPSHOT_FORMAT, STARTUP_SNAPSHOT_VERSION},
};
use getter_core::PackageId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, io, path::Path, sync::Arc, time::SystemTime};

const FILE: &str = "var/lib/getter/peer/inventory-head.json";

/// The body is memory-only. Its version survives ordinary cache resets and restarts.
pub struct PublishedInventory {
    head: Head,
    manifest: Manifest,
    apps: Vec<Value>,
}

impl PublishedInventory {
    pub fn root(&self) -> &str {
        &self.head.root
    }
    pub fn apps(&self) -> &[Value] {
        &self.apps
    }
    #[cfg(target_os = "linux")]
    pub(super) fn head(&self) -> &Head {
        &self.head
    }

    pub(super) fn read(&self, node: u32, hash: Option<&str>) -> Result<Value, Error> {
        if node != self.manifest.node {
            return Ok(Value::Null);
        }
        match hash {
            None => Ok(json!(self.manifest)),
            Some(hash) => self
                .manifest
                .blocks
                .iter()
                .position(|block| block == hash)
                .map(|index| self.apps[index].clone())
                .ok_or_else(|| Error::Invalid("block unavailable".into())),
        }
    }

    // The caller holds the identity lock through the final grant and version check.
    pub(super) fn check_current(&self, session: &PeerSession) -> Result<(), Error> {
        self.check_publication(&session.dir, &session.local)
    }

    pub(super) fn check_publication(&self, dir: &Path, owner: &Identity) -> Result<(), Error> {
        if !self.head.owned_by(owner) || load(dir)?.is_none_or(|record| record.head != self.head) {
            return Err(storage("inventory publication changed"));
        }
        Ok(())
    }

    pub(super) fn current_head(&self, session: &PeerSession) -> Result<Value, Error> {
        self.check_current(session)?;
        Ok(json!(self.head))
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    head: Head,
    // A successful capture supersedes pending captures even when the public head is unchanged.
    capture_seq: u64,
    checksum: String,
}

impl Head {
    fn owned_by(&self, owner: &Identity) -> bool {
        self.source_id == owner.id && self.source_fingerprint == pairing::fingerprint(&owner.key)
    }

    fn checksum(&self, capture_seq: u64) -> Result<String, Error> {
        Ok(sha256_hex(
            &serde_json::to_vec(&(self, capture_seq)).map_err(storage)?,
        ))
    }
}

fn load(dir: &Path) -> Result<Option<Record>, Error> {
    let path = resolve_safe_path(dir, FILE).map_err(|e| storage(e.message()))?;
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(storage(e)),
        Ok(meta) if !meta.is_file() || meta.len() > 4096 => {
            return Err(storage("invalid inventory head file"))
        }
        Ok(_) => (),
    }
    let record: Record =
        serde_json::from_slice(&fs::read(path).map_err(storage)?).map_err(storage)?;
    record.head.validate()?;
    if record.capture_seq == 0
        || record.checksum != record.head.checksum(record.capture_seq)?
        || parse_id(&record.head.source_id)?.to_string() != record.head.source_id
    {
        return Err(storage("damaged inventory head"));
    }
    Ok(Some(record))
}

impl PeerSession {
    /// Run on a local worker. The capture must come from this profile. Do not call on a peer read.
    pub fn publish_inventory(
        &self,
        capture: impl FnOnce() -> Result<StartupSnapshot, Error>,
    ) -> Result<Arc<PublishedInventory>, Error> {
        InventoryRuntime::new(&self.dir).capture_for(Some(self), capture)
    }
}

impl InventoryRuntime {
    /// Trusted host only: authenticate the demand before calling and seal the entire result
    /// for the same recipient before handing it to a bridge. The scope must be local.
    #[cfg(target_os = "linux")]
    pub fn signed_delta(
        &self,
        recipient: &str,
        binding: &[u8; 32],
        known: &[String],
        key: &rustls::sign::CertifiedKey,
    ) -> Result<Option<Value>, Error> {
        if known.len() > super::MAX_APPS || known.iter().any(|s| !super::valid_digest(s)) {
            return Err(Error::Invalid("invalid inventory block list".into()));
        }
        let authorized = || -> Result<Option<Identity>, Error> {
            let (book, index) = Book::for_peer(&self.dir, recipient)?;
            let grant = &book.grants[index];
            if super::cache_scope(&book.generation, &book.owner, &grant.peer)? != *binding {
                return Err(pairing::Failure::BindingMismatch.into());
            }
            Ok(super::permits_copy(grant).then_some(book.owner))
        };
        let (copy, owner) = {
            let _guard = super::scheduling_lock(&self.dir)?;
            let Some(owner) = authorized()? else {
                return Ok(None);
            };
            let Some(copy) = self.current()? else {
                return Ok(Some(Value::Null));
            };
            copy.check_publication(&self.dir, &owner)?;
            (copy, owner)
        };
        let proof = super::proof::sign(&copy.head, &owner, key)?;
        let mut delta = serde_json::Map::new();
        for (hash, app) in copy.manifest.blocks.iter().zip(&copy.apps) {
            if !known.contains(hash) {
                delta.insert(hash.clone(), app.clone());
            }
        }
        let mut payload = json!({"manifest": copy.manifest});
        payload["proof"] = proof;
        payload["delta"] = Value::Object(delta);
        // One immutable response. Recheck after signing, without holding a lock across I/O.
        let _guard = super::scheduling_lock(&self.dir)?;
        if authorized()?.is_none() {
            return Ok(None);
        }
        copy.check_publication(&self.dir, &owner)?;
        Ok(Some(payload))
    }

    /// The local worker captures once for all bound streams, even before a reconnect.
    pub fn capture(
        &self,
        capture: impl FnOnce() -> Result<StartupSnapshot, Error>,
    ) -> Result<Arc<PublishedInventory>, Error> {
        self.capture_for(None, capture)
    }

    fn capture_for(
        &self,
        session: Option<&PeerSession>,
        capture: impl FnOnce() -> Result<StartupSnapshot, Error>,
    ) -> Result<Arc<PublishedInventory>, Error> {
        let owner = || {
            let book = Book::active(&self.dir)?.ok_or(pairing::Failure::BindingMismatch)?;
            if book.grants.is_empty()
                || session.is_some_and(|s| {
                    s.generation != book.generation
                        || s.local != book.owner
                        || !book.grants.iter().any(|g| g.peer == s.peer)
                })
            {
                return Err(Error::from(pairing::Failure::BindingMismatch));
            }
            Ok((book.owner, book.generation))
        };
        let (identity, before, epoch) = {
            let _guard = identity_lock(&self.dir)?;
            let epoch = self
                .withdraw_epoch
                .load(std::sync::atomic::Ordering::Acquire);
            (owner()?, load(&self.dir)?, epoch)
        };
        // Startup takes its own locks. A slower capture must not displace a newer publication.
        let snapshot = capture()?;
        if snapshot.bootstrap.data_dir != self.dir
            || snapshot.format != STARTUP_SNAPSHOT_FORMAT
            || snapshot.version != STARTUP_SNAPSHOT_VERSION
        {
            return Err(Error::Invalid("expected local startup snapshot".into()));
        }
        let captured_at_unix = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(storage)?
            .as_secs()
            .try_into()
            .map_err(storage)?;
        let mut summary = snapshot.peer_summary();
        if summary.apps.len() > super::MAX_APPS {
            return Err(Error::Invalid("inventory exceeds limits".into()));
        }
        summary.apps.sort_unstable_by_key(|app| app.package_id);
        let mut previous = None;
        for app in &summary.apps {
            if previous == Some(app.package_id) || app.package_id.parse::<PackageId>().is_err() {
                return Err(Error::Invalid(
                    "invalid or duplicate inventory package".into(),
                ));
            }
            previous = Some(app.package_id);
        }
        let mut apps = Vec::with_capacity(summary.apps.len());
        let manifest =
            inventory_manifest(summary.apps.into_iter().map(|app| json!(app)), |value| {
                apps.push(value)
            })?;
        let root = manifest.root()?;
        let _guard = identity_lock(&self.dir)?;
        if owner()? != identity {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        let (local, _) = identity;
        let current = load(&self.dir)?;
        if current != before {
            return Err(storage("inventory publication changed during capture"));
        }
        let capture_seq = current
            .as_ref()
            .map_or(0, |record| record.capture_seq)
            .checked_add(1)
            .ok_or_else(|| storage("inventory capture sequence exhausted"))?;
        let head = match current.map(|record| record.head) {
            Some(mut head) if head.owned_by(&local) => {
                if head.root != root {
                    head.revision = head
                        .revision
                        .checked_add(1)
                        .ok_or_else(|| storage("inventory revision exhausted"))?;
                    head.captured_at_unix = captured_at_unix;
                    head.root = root;
                }
                head
            }
            Some(head) if head.source_id == local.id => {
                return Err(pairing::Failure::IdentityMismatch.into())
            }
            _ => Head {
                source_id: local.id,
                source_fingerprint: pairing::fingerprint(&local.key),
                generation: random_id()?.to_string(),
                revision: 1,
                captured_at_unix,
                root,
            },
        };
        let record = Record {
            checksum: head.checksum(capture_seq)?,
            head,
            capture_seq,
        };
        let mut current = self
            .publication
            .write()
            .map_err(|_| storage("inventory unavailable"))?;
        // clear_publication bumps the epoch under this same write lock.
        if self
            .withdraw_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            != epoch
        {
            return Err(storage("inventory withdrawn during capture"));
        }
        #[cfg(unix)]
        let parent = fs::File::open(self.dir.join("var/lib/getter/peer")).map_err(storage)?;
        atomic_write_safe(
            &self.dir,
            FILE,
            &serde_json::to_string(&record).map_err(storage)?,
        )
        .map_err(|e| storage(e.message()))?;
        #[cfg(unix)]
        parent.sync_all().map_err(|e| {
            storage(format!(
                "inventory record replaced but durability is unconfirmed: {e}"
            ))
        })?;
        let published = Arc::new(PublishedInventory {
            head: record.head,
            manifest,
            apps,
        });
        // A first capture after restart replaces an unknown body even if the disk head matches.
        let changed = current
            .as_ref()
            .is_none_or(|old| old.head != published.head);
        *current = Some(published.clone());
        drop(current);
        drop(_guard);
        if changed {
            self.changed.send_replace(());
        }
        Ok(published)
    }
}
