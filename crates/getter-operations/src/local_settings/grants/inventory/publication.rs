//! Only a local capture advances the publisher. A remote read never runs startup.
use super::{inventory_root, pairing, parse_id, sha256_hex, storage, Error, Head, PeerSession};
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
    apps: Vec<Value>,
}

impl PublishedInventory {
    pub fn root(&self) -> &str {
        &self.head.root
    }
    pub fn apps(&self) -> &[Value] {
        &self.apps
    }

    // The caller holds the identity lock through the final grant and version check.
    pub(super) fn current_head(&self, session: &PeerSession) -> Result<Value, Error> {
        if !self.head.owned_by(session)
            || load(&session.dir)?.is_none_or(|record| record.head != self.head)
        {
            return Err(storage("inventory publication changed"));
        }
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
    fn owned_by(&self, session: &PeerSession) -> bool {
        self.source_id == session.local.id
            && self.source_fingerprint == pairing::fingerprint(&session.local.key)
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
        let before = {
            let _guard = identity_lock(&self.dir)?;
            self.grant_locked()?
                .ok_or(pairing::Failure::BindingMismatch)?;
            load(&self.dir)?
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
        let root = inventory_root(summary.apps.into_iter().map(|app| json!(app)), |value| {
            apps.push(value)
        })?;
        let _guard = identity_lock(&self.dir)?;
        self.grant_locked()?
            .ok_or(pairing::Failure::BindingMismatch)?;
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
            Some(mut head) if head.owned_by(self) => {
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
            Some(head) if head.source_id == self.local.id => {
                return Err(pairing::Failure::IdentityMismatch.into())
            }
            _ => Head {
                source_id: self.local.id.clone(),
                source_fingerprint: pairing::fingerprint(&self.local.key),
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
        Ok(Arc::new(PublishedInventory {
            head: record.head,
            apps,
        }))
    }
}
