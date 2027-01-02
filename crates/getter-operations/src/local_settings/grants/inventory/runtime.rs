//! One local inventory per Getter profile. The authenticated host owns the stream lifetime.
use super::super::{Book, Identity};
use super::{
    pairing, scheduling_lock, storage, DirectInventory, Error, InventoryPlan, PeerSession,
    PublishedInventory,
};
use crate::local_settings::{identity_lock, reconcile_seconds};
use getter_core::repository::GetterDataDirLayout;
use getter_storage::{CacheDb, PeerSnapshot};
use serde_json::Value;
use std::{
    collections::HashMap,
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    sync::{watch, Mutex},
    time::Instant,
};

/// A bounded source of inventory data. Direct reads require the authenticated origin.
/// For a routed copy the host must supply the publisher's signed head instead.
pub trait InventoryStream: Sync {
    /// A best-effort hint. Its reply never confirms that a copy was stored.
    fn hint(&self) -> impl Future<Output = ()> + Send;
    fn head(&self) -> impl Future<Output = Result<Value, Error>> + Send;
    /// Check `wanted` before every manifest or block request, including retries.
    fn blocks(
        &self,
        root: &str,
        previous: Option<PeerSnapshot>,
        wanted: impl Fn() -> bool + Send + Sync,
    ) -> impl Future<Output = Result<Vec<Value>, Error>> + Send;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reconciliation {
    Unsubscribed,
    Unknown,
    Current,
    Stored,
    Superseded,
}

// A wake-up hint only. Every actual transfer still reads the current binding and subscription.
struct Subscriptions {
    generation: String,
    owner: Identity,
    active: HashMap<Identity, String>,
}

impl Subscriptions {
    fn load(dir: &Path) -> Result<Self, Error> {
        let _guard = scheduling_lock(dir)?;
        let book = Book::active(dir)?.ok_or(pairing::Failure::BindingMismatch)?;
        Ok(Self {
            generation: book.generation,
            owner: book.owner,
            active: book
                .grants
                .into_iter()
                .filter_map(|grant| Some((grant.peer, grant.inventory_subscription?)))
                .collect(),
        })
    }
}

#[derive(Clone)]
pub(super) struct ReconcileInterval {
    pub seconds: Result<u32, Error>,
    pub scanned_at: Instant,
    subscriptions: Result<Arc<Subscriptions>, Error>,
}

impl ReconcileInterval {
    pub fn reload(&self) -> Instant {
        self.scanned_at + Duration::from_secs(30)
    }
    pub fn newly_subscribed(
        &self,
        session: &PeerSession,
        previous: Option<&str>,
    ) -> Result<bool, Error> {
        let subscriptions = self.subscriptions.as_ref().map_err(Clone::clone)?;
        Ok(subscriptions.generation == session.generation
            && subscriptions.owner == session.local
            && subscriptions
                .active
                .get(&session.peer)
                .is_some_and(|id| Some(id.as_str()) != previous))
    }
}

pub struct InventoryRuntime {
    pub(super) dir: PathBuf,
    pub(super) publication: RwLock<Option<Arc<PublishedInventory>>>,
    /// Bumped by every withdrawal; a capture that started before a withdrawal cannot commit.
    pub(super) withdraw_epoch: std::sync::atomic::AtomicU64,
    pub(super) changed: watch::Sender<()>,
    pub(super) recovered: watch::Sender<()>,
    interval: Mutex<Option<ReconcileInterval>>,
}

impl InventoryRuntime {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            publication: RwLock::default(),
            withdraw_epoch: std::sync::atomic::AtomicU64::new(0),
            changed: watch::Sender::new(()),
            recovered: watch::Sender::new(()),
            interval: Mutex::default(),
        }
    }

    /// The local host reports network recovery. Only existing followers need a wake-up.
    pub fn network_restored(&self) {
        self.recovered.send_replace(());
    }

    // Share idle file reads across both directions. Recheck a due timer for a last-minute disable.
    pub(super) async fn interval(&self, due: bool) -> ReconcileInterval {
        let mut slot = self.interval.lock().await;
        if let Some(value) = slot.as_mut().filter(|v| v.reload() > Instant::now()) {
            if due {
                // A short timer must not postpone the profile's subscription scan.
                value.seconds = reconcile_seconds(&self.dir);
            }
            return value.clone();
        }
        let value = ReconcileInterval {
            seconds: reconcile_seconds(&self.dir),
            scanned_at: Instant::now(),
            subscriptions: Subscriptions::load(&self.dir).map(Arc::new),
        };
        *slot = Some(value.clone());
        value
    }

    pub fn data_dir(&self) -> &Path {
        &self.dir
    }

    /// Local rollback only: a changed node ID can leave an inactive book on disk.
    pub fn clear_subscriptions_for_rollback(&self) -> Result<(), Error> {
        let _guard = identity_lock(&self.dir)?;
        if let Some(mut book) = Book::load(&self.dir)? {
            let mut changed = false;
            for grant in &mut book.grants {
                changed |= grant.inventory_subscription.take().is_some();
                changed |= grant.inventory_reset.take().is_some();
            }
            if changed {
                book.save(&self.dir)?;
            }
        }
        Ok(())
    }

    pub(super) fn check_profile(&self, session: &PeerSession) -> Result<(), Error> {
        if session.dir != self.dir {
            return Err(pairing::Failure::BindingMismatch.into());
        }
        Ok(())
    }

    pub(super) fn current(&self) -> Result<Option<Arc<PublishedInventory>>, Error> {
        self.publication
            .try_read()
            .map(|slot| slot.clone())
            .map_err(|_| storage("inventory unavailable"))
    }

    /// Return the latest locally published inventory snapshot, if any.
    pub fn latest(&self) -> Option<Arc<PublishedInventory>> {
        self.publication.read().ok().and_then(|slot| slot.clone())
    }

    /// Withdraw the in-memory publication (for example after `device.inventory.set` clears
    /// the local inventory). Peers then see `null` (unknown) again. The persisted
    /// `inventory-head.json` is kept so a later publication continues the revision sequence,
    /// and any capture already in flight is refused at commit so it cannot resurrect the
    /// withdrawn publication.
    pub fn clear_publication(&self) -> Result<(), Error> {
        let changed = {
            let mut current = self
                .publication
                .write()
                .map_err(|_| storage("inventory unavailable"))?;
            self.withdraw_epoch
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            current.take().is_some()
        };
        if changed {
            self.changed.send_replace(());
        }
        Ok(())
    }

    pub fn head(&self, session: &PeerSession) -> Result<Option<Value>, Error> {
        self.check_profile(session)?;
        session.inventory_head(|| self.current())
    }

    /// None denies the read. Null means there is no completed local publication.
    pub fn read(
        &self,
        session: &PeerSession,
        node: u32,
        block: Option<&str>,
    ) -> Result<Option<Value>, Error> {
        self.check_profile(session)?;
        let _guard = scheduling_lock(&self.dir)?;
        let Some(grant) = session.grant_locked()? else {
            return Ok(None);
        };
        if !grant.permissions.iter().any(|p| p == "inventory") {
            return Ok(None);
        }
        let Some(copy) = self.current()? else {
            return Ok(Some(Value::Null));
        };
        copy.check_current(session)?;
        copy.read(node, block).map(Some)
    }

    /// Start one best-effort check at admission. Never start a capture or retry loop here.
    pub async fn on_connected(
        &self,
        session: &PeerSession,
        stream: &impl InventoryStream,
    ) -> Result<Reconciliation, Error> {
        self.check_subscription(session, stream, &mut None).await
    }

    pub(super) async fn check_subscription(
        &self,
        session: &PeerSession,
        stream: &impl InventoryStream,
        observed: &mut Option<String>,
    ) -> Result<Reconciliation, Error> {
        self.check_profile(session)?;
        *observed = session.try_grant()?.inventory_subscription;
        let Some(subscription) = observed.as_deref() else {
            return Ok(Reconciliation::Unsubscribed);
        };
        let mut cache = CacheDb::try_open_for_peer(GetterDataDirLayout::new(&self.dir).cache_db)
            .map_err(storage)?;
        let origin = session.inventory_for(&mut cache, &session.peer.id)?;
        if origin.subscription.as_deref() != Some(subscription) {
            return Ok(Reconciliation::Superseded);
        }
        origin.transfer(stream, Ok).await
    }
}

impl PeerSession {
    /// A local choice, independent of the permissions this device grants to the peer.
    pub fn set_inventory_subscription(&self, enabled: bool) -> Result<(), Error> {
        let _guard = identity_lock(&self.dir)?;
        let mut book = self.current()?.ok_or(pairing::Failure::BindingMismatch)?;
        let grant = book
            .grants
            .iter_mut()
            .find(|g| self.matches_grant(g))
            .ok_or(pairing::Failure::BindingMismatch)?;
        if grant.set_inventory_subscription(enabled)? {
            book.save(&self.dir)?;
        }
        Ok(())
    }
}

impl DirectInventory<'_> {
    /// An explicit refresh uses the same policy and transfer as a new connection.
    pub async fn reconcile(self, stream: &impl InventoryStream) -> Result<Reconciliation, Error> {
        let Some(subscription) = &self.subscription else {
            return Ok(Reconciliation::Unsubscribed);
        };
        if self.source.current_subscription()?.as_ref() != Some(subscription) {
            return Ok(Reconciliation::Superseded);
        }
        self.transfer(stream, Ok).await
    }

    pub(super) async fn transfer(
        self,
        stream: &impl InventoryStream,
        verify: impl Fn(Value) -> Result<Value, Error>,
    ) -> Result<Reconciliation, Error> {
        let head = verify(stream.head().await?)?;
        let mut update = match self.plan(head)? {
            InventoryPlan::Unknown => return Ok(Reconciliation::Unknown),
            InventoryPlan::Current => return Ok(Reconciliation::Current),
            InventoryPlan::Refresh(update) => update,
        };
        let previous = update.take_previous();
        let source = &update.origin.source;
        let subscription = &update.origin.subscription;
        let wanted = || {
            source
                .current_subscription()
                .is_ok_and(|current| &current == subscription)
        };
        let apps = stream.blocks(update.root(), previous, wanted).await;
        if &source.current_subscription()? != subscription {
            return Ok(Reconciliation::Superseded);
        }
        let apps = apps?;
        let confirmed = verify(stream.head().await?)?;
        if update.commit(confirmed, apps.iter())? {
            Ok(Reconciliation::Stored)
        } else {
            Ok(Reconciliation::Superseded)
        }
    }
}
