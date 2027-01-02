//! One authenticated stream. Neither a hint nor its acknowledgment carries inventory data.
use super::{storage, Error, InventoryRuntime, InventoryStream, PeerSession, Reconciliation};
use serde_json::Value;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{watch, Notify},
    time::{sleep_until, Instant},
};

pub struct InventoryLink {
    runtime: Arc<InventoryRuntime>,
    session: Arc<PeerSession>,
    interested: Mutex<bool>,
    local: watch::Receiver<()>,
    remote: Notify,
}

impl InventoryLink {
    pub fn new(runtime: Arc<InventoryRuntime>, session: Arc<PeerSession>) -> Result<Self, Error> {
        runtime.check_profile(&session)?;
        Ok(Self {
            local: runtime.changed.subscribe(),
            runtime,
            session,
            interested: Mutex::new(false),
            remote: Notify::new(),
        })
    }

    /// Only an authorized head request on this stream establishes interest, including a null head.
    pub fn head(&self) -> Result<Option<Value>, Error> {
        let mut interested = self
            .interested
            .lock()
            .map_err(|_| storage("inventory link unavailable"))?;
        let reply = self.runtime.head(&self.session)?;
        // A confirmation read may reject an older transfer. It never acknowledges the new one.
        *interested = reply.is_some();
        Ok(reply)
    }

    /// Keep at most one pending check while a previous transfer is in progress.
    pub fn hint_received(&self) {
        self.remote.notify_one();
    }

    fn should_hint(&self) -> bool {
        if !self.interested.lock().is_ok_and(|interested| *interested) {
            return false;
        }
        // Recheck this peer's current permissions before disclosing even a change.
        // A withdrawn publication (null head) is announced too; the receiver re-reads the
        // head, sees unknown, and keeps its last verified copy without error.
        matches!(self.runtime.head(&self.session), Ok(Some(_)))
    }

    /// The transport owner cancels both directions when this stream closes.
    pub async fn announce(&self, stream: &impl InventoryStream) {
        let mut local = self.local.clone();
        while local.changed().await.is_ok() {
            if self.should_hint() {
                stream.hint().await;
            }
        }
    }

    // Start the idle interval after a check completes. Never accumulate ticks during a transfer.
    async fn wait_for_local_check(
        &self,
        observed: Option<&str>,
        report: &mut impl FnMut(Result<Reconciliation, Error>),
    ) {
        let mut seconds = Some(0);
        let mut due = None;
        let mut last_scan = Instant::now();
        loop {
            let expired = due.is_some_and(|at| at <= Instant::now());
            let interval = self.runtime.interval(expired).await;
            // A late timer may cross the scan deadline. Compare the actual scan, not the wake reason.
            if interval.scanned_at > last_scan {
                last_scan = interval.scanned_at;
                match interval.newly_subscribed(&self.session, observed) {
                    Ok(true) => return,
                    Ok(false) | Err(Error::Pairing(super::pairing::Failure::IdentityBusy)) => (),
                    Err(error) => report(Err(error)),
                }
            }
            let reload = interval.reload();
            let current = interval.seconds.as_ref().ok().copied();
            if current != seconds {
                if let Err(error) = interval.seconds {
                    report(Err(error));
                }
                seconds = current;
                due = seconds
                    .filter(|&n| n != 0)
                    .map(|n| Instant::now() + Duration::from_secs(n.into()));
            } else if expired {
                return;
            }
            sleep_until(due.map_or(reload, |at| at.min(reload))).await;
        }
    }

    pub async fn follow(
        &self,
        stream: &impl InventoryStream,
        mut report: impl FnMut(Result<Reconciliation, Error>),
    ) {
        let mut observed = None;
        let mut recovery = self.runtime.recovered.subscribe();
        loop {
            // A check for any reason covers all recovery events up to its start.
            recovery.mark_unchanged();
            report(
                self.runtime
                    .check_subscription(&self.session, stream, &mut observed)
                    .await,
            );
            tokio::select! {
                biased;
                // Consume a pending hint first when both triggers arrived during transfer.
                _ = self.remote.notified() => (),
                _ = recovery.changed() => (),
                _ = self.wait_for_local_check(observed.as_deref(), &mut report) => (),
            }
        }
    }
}
