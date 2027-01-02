//! Saved groups share one retry queue. The trusted host supplies the transport.
use super::{
    Error, Failure, Owner, PairingInbox, SavedBinding, SavedPeer, SavedSchedule, Target,
    OFFLINE_RETRY,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::{
    sync::Notify,
    task::{JoinError, JoinSet},
    time::{sleep_until, Instant},
};

/// Local state for one snapshot row. Keep state across turns, not a live task per row.
pub trait SavedHandler: Send + 'static {
    /// Run one `SavedPeer::run_turn` and return its result unchanged.
    fn serve(
        &mut self,
        peer: SavedPeer<'_>,
    ) -> impl Future<Output = Result<Option<SavedSchedule>, Error>> + Send;

    /// A terminal error ends this group only.
    fn stopped(self, error: Error);
}

#[derive(Default)]
pub(super) struct Claims {
    // A turn stays registered until collection, unless an authenticated alias displaces it.
    pub running: HashMap<usize, Owner>,
    // Waiting entries have no slot. Keep their replacements until the next scan.
    pub winners: HashMap<Arc<SavedBinding>, usize>,
}

pub(super) type SharedClaims = Mutex<Claims>;
pub(super) type Edits = Arc<[(String, u64)]>;

pub(super) struct Turn<'a> {
    pub claims: &'a SharedClaims,
    pub index: usize,
    pub contacted: &'a mut Option<Edits>,
}

enum Outcome<H> {
    Retry(SavedSchedule, H),
    ReadFailed(SavedSchedule, H, Error),
    Stopped(Edits),
    Retired,
}

pub struct SavedQueue<H> {
    inbox: Arc<PairingInbox>,
    dir: Arc<Path>,
    claims: Arc<SharedClaims>,
    waiting: BTreeMap<(Instant, usize), (SavedSchedule, H)>,
    wake: Option<Arc<Notify>>,
}

impl PairingInbox {
    /// Build one queue from a consistent registry snapshot. The key is local, not a credential.
    /// A queue and individual saved watchers are mutually exclusive on the same inbox.
    pub async fn saved_queue<H: SavedHandler>(
        self: &Arc<Self>,
        dir: &Path,
        mut handler: impl FnMut(&str) -> H,
    ) -> Result<SavedQueue<H>, Error> {
        let claims = Arc::new(SharedClaims::default());
        {
            let mut owners = self.owners.lock().map_err(|_| Failure::Unconfirmed)?;
            if self.limit == 0 || !owners.slots.is_empty() || owners.queue.upgrade().is_some() {
                return Err(Failure::Unconfirmed.into());
            }
            // The final cancelled turn releases this claim, not the first dropped handle.
            owners.queue = Arc::downgrade(&claims);
        }
        let groups = SavedSchedule::snapshot(dir).await?;
        let mut waiting = BTreeMap::new();
        for (index, schedule) in groups.into_iter().enumerate() {
            let state = handler(&schedule.key);
            waiting.insert((schedule.due(), index), (schedule, state));
        }
        Ok(SavedQueue {
            inbox: self.clone(),
            dir: dir.into(),
            claims,
            waiting,
            wake: None,
        })
    }
}

impl<H: SavedHandler> SavedQueue<H> {
    /// Attach an early-retry wake signal for OS/host network recovery.
    /// Waking moves only waiting offline registered peers to due now without
    /// duplicating in-flight dials, scanning the network, or catching up missed rounds.
    pub fn with_network_wake(mut self, wake: Arc<Notify>) -> Self {
        self.wake = Some(wake);
        self
    }

    /// Run until all groups stop. Dropping the future aborts the outstanding turns.
    pub async fn run(self) -> Result<(), JoinError> {
        self.drive(None::<fn(&str) -> H>, |_| {}).await
    }

    /// Reconcile the local registry every retry interval, even with no active groups.
    /// `handler` creates state for new groups only. A failed refresh keeps the old queue.
    pub async fn run_watching(
        self,
        handler: impl FnMut(&str) -> H,
        report: impl FnMut(Error),
    ) -> Result<(), JoinError> {
        self.drive(Some(handler), report).await
    }

    async fn drive(
        mut self,
        mut handler: Option<impl FnMut(&str) -> H>,
        mut report: impl FnMut(Error),
    ) -> Result<(), JoinError> {
        let mut tasks = JoinSet::<(usize, Outcome<H>)>::new();
        let mut next_index = self.waiting.len();
        let mut stopped = HashSet::new();
        let mut refresh = Instant::now() + OFFLINE_RETRY;
        let mut ready = true;
        let wake = self.wake.take();
        while handler.is_some() || !self.waiting.is_empty() || !tasks.is_empty() {
            let due = self.waiting.first_key_value().map(|(&(at, _), _)| at);
            let can_start = ready && due.is_some() && tasks.len() < self.inbox.limit;
            let wait_wake = async {
                match wake.as_deref() {
                    Some(notify) => notify.notified().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    let (index, outcome) = result?;
                    // A released slot is not permission to requeue a displaced result.
                    let owner = self.claims.lock().expect("queue claims").running.remove(&index);
                    let Some(owner) = owner else { continue };
                    match outcome {
                        Outcome::Retry(schedule, handler) => {
                            self.waiting.insert((schedule.due(), index), (schedule, handler));
                        }
                        Outcome::ReadFailed(schedule, state, error) => {
                            report(error);
                            self.waiting.insert((schedule.due(), index), (schedule, state));
                        }
                        Outcome::Stopped(edits) if handler.is_some() => { stopped.insert((owner, edits)); }
                        _ => (),
                    }
                }
                _ = wait_wake, if wake.is_some() => {
                    let now = Instant::now();
                    let old = std::mem::take(&mut self.waiting);
                    for ((_, index), (mut schedule, state)) in old {
                        schedule.wake_at(now);
                        self.waiting.insert((now, index), (schedule, state));
                    }
                    if let Some(make) = handler.as_mut() {
                        refresh = now + OFFLINE_RETRY;
                        let result = self.reconcile(now, make, &mut stopped, &mut next_index);
                        ready = result.is_ok();
                        match result {
                            Ok(()) | Err(Error::Pairing(Failure::IdentityBusy)) => (),
                            Err(error) => report(error),
                        }
                    }
                }
                _ = sleep_until(refresh), if handler.is_some() => {
                    let now = Instant::now();
                    refresh = now + OFFLINE_RETRY;
                    if let Some(make) = handler.as_mut() {
                        // Do not turn one bad read into a terminal error for every due row.
                        let result = self.reconcile(now, make, &mut stopped, &mut next_index);
                        ready = result.is_ok();
                        match result {
                            Ok(()) | Err(Error::Pairing(Failure::IdentityBusy)) => (),
                            Err(error) => report(error),
                        }
                    }
                }
                _ = sleep_until(due.unwrap_or_else(Instant::now)), if can_start => {
                    let watching = handler.is_some();
                    let ((_, index), (schedule, handler)) = self.waiting.pop_first().unwrap();
                    {
                        let mut claims = self.claims.lock().expect("queue claims");
                        if schedule.binding().and_then(|b| claims.winners.get(b)).is_some_and(|&i| i != index) {
                            continue;
                        }
                        claims.running.insert(index, schedule.owner.clone());
                    }
                    let turn = Self::turn(
                        self.inbox.clone(), self.dir.clone(), self.claims.clone(),
                        index, schedule, handler, watching,
                    );
                    tasks.spawn(async move { (index, turn.await) });
                }
            }
        }
        Ok(())
    }

    fn reconcile(
        &mut self,
        now: Instant,
        make: &mut impl FnMut(&str) -> H,
        stopped: &mut HashSet<(Owner, Edits)>,
        next_index: &mut usize,
    ) -> Result<(), Error> {
        // Do not combine a pre-promotion registry with a post-handoff owner table.
        // The registry uses try-lock. Release both locks before calling any host code.
        let (rows, winners, running) = {
            let mut claims = self.claims.lock().map_err(|_| Failure::Unconfirmed)?;
            let _read_guard = self
                .inbox
                .target_read
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let rows = Target::saved_rows(&self.dir)?;
            (
                rows,
                std::mem::take(&mut claims.winners),
                claims.running.clone(),
            )
        };
        let rows = rows
            .into_iter()
            .map(|row| SavedSchedule::from_row(row, now))
            .collect::<Vec<_>>();
        let current: HashMap<_, _> = rows
            .iter()
            .map(|row| (row.owner.clone(), row.edits.clone()))
            .collect();
        let mut promoting = HashSet::new();
        let mut scheduled = HashSet::new();
        for owner in running.values() {
            if let Owner::Pending(key) = owner {
                promoting.insert(key.as_str());
            }
            scheduled.insert(owner.clone());
        }
        self.waiting.retain(|(_, index), (row, _)| {
            // A displaced row must not restart when its winner has already stopped.
            if row
                .binding()
                .and_then(|b| winners.get(b))
                .is_some_and(|winner| winner != index)
            {
                return false;
            }
            let Some(edits) = current.get(&row.owner) else {
                return false;
            };
            if *edits != row.edits {
                row.notify = true;
                row.edits = edits.clone();
            }
            scheduled.insert(row.owner.clone());
            true
        });
        // Turns can finish out of order. An older stop must not replace a newer one.
        stopped.retain(|(owner, edits)| current.get(owner) == Some(edits));
        scheduled.extend(stopped.iter().map(|(owner, _)| owner.clone()));
        for row in rows {
            // A grant can become visible before the admitting turn returns its binding.
            if scheduled.contains(&row.owner)
                || (row.binding().is_some()
                    && row
                        .edits
                        .iter()
                        .any(|(key, _)| promoting.contains(key.as_str())))
            {
                continue;
            }
            let handler = make(&row.key);
            self.waiting.insert((now, *next_index), (row, handler));
            *next_index += 1;
        }
        Ok(())
    }

    async fn turn(
        inbox: Arc<PairingInbox>,
        dir: Arc<Path>,
        claims: Arc<SharedClaims>,
        index: usize,
        mut schedule: SavedSchedule,
        mut handler: H,
        watching: bool,
    ) -> Outcome<H> {
        let mut contacted = None;
        let turn = Turn {
            claims: &claims,
            index,
            contacted: &mut contacted,
        };
        let result = match inbox.scheduled(&dir, schedule.clone(), Some(turn)) {
            Ok(Some(owner)) => handler.serve(owner).await,
            Ok(None) => return Outcome::Retired,
            Err(Error::Pairing(Failure::IdentityBusy)) => {
                schedule.due = Instant::now() + OFFLINE_RETRY;
                return Outcome::Retry(schedule, handler);
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(Some(next)) => Outcome::Retry(next, handler),
            Ok(None) => Outcome::Retired,
            // A failed address read may recover. Never replay a failed admission or write.
            Err(error @ Error::Storage(_)) if watching && contacted.is_none() => {
                schedule.due = Instant::now() + OFFLINE_RETRY;
                Outcome::ReadFailed(schedule, handler, error)
            }
            Err(error) => {
                handler.stopped(error);
                Outcome::Stopped(contacted.unwrap_or(schedule.edits))
            }
        }
    }
}
