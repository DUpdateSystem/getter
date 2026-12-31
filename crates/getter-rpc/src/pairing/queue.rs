//! One fixed snapshot per queue. The trusted host supplies the transport, not retry policy.
use super::{Error, Failure, PairingInbox, SavedBinding, SavedPeer, SavedSchedule, OFFLINE_RETRY};
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::{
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

pub(super) type Winners = Mutex<HashMap<SavedBinding, usize>>;

pub struct SavedQueue<H> {
    inbox: Arc<PairingInbox>,
    dir: Arc<Path>,
    winners: Arc<Winners>,
    waiting: BTreeMap<(Instant, usize), (SavedSchedule, H)>,
}

impl PairingInbox {
    /// Build one queue from a consistent registry snapshot. The key is local, not a credential.
    /// A queue and individual saved watchers are mutually exclusive on the same inbox.
    pub async fn saved_queue<H: SavedHandler>(
        self: &Arc<Self>,
        dir: &Path,
        mut handler: impl FnMut(&str) -> H,
    ) -> Result<SavedQueue<H>, Error> {
        let winners = Arc::new(Winners::default());
        {
            let mut owners = self.owners.lock().map_err(|_| Failure::Unconfirmed)?;
            if self.limit == 0 || !owners.slots.is_empty() || owners.queue.upgrade().is_some() {
                return Err(Failure::Unconfirmed.into());
            }
            // The final cancelled turn releases this claim, not the first dropped handle.
            owners.queue = Arc::downgrade(&winners);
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
            winners,
            waiting,
        })
    }
}

impl<H: SavedHandler> SavedQueue<H> {
    /// Run until all groups stop. Dropping the future aborts the outstanding turns.
    pub async fn run(mut self) -> Result<(), JoinError> {
        let mut tasks = JoinSet::new();
        while !self.waiting.is_empty() || !tasks.is_empty() {
            let due = self.waiting.first_key_value().map(|(&(at, _), _)| at);
            let can_start = due.is_some() && tasks.len() < self.inbox.limit;
            tokio::select! {
                _ = sleep_until(due.unwrap_or_else(Instant::now)), if can_start => {
                    let ((_, index), (schedule, handler)) = self.waiting.pop_first().unwrap();
                    tasks.spawn(Self::turn(
                        self.inbox.clone(), self.dir.clone(), self.winners.clone(),
                        index, schedule, handler,
                    ));
                }
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some((index, schedule, handler)) = result? {
                        self.waiting.insert((schedule.due(), index), (schedule, handler));
                    }
                }
            }
        }
        Ok(())
    }

    async fn turn(
        inbox: Arc<PairingInbox>,
        dir: Arc<Path>,
        winners: Arc<Winners>,
        index: usize,
        mut schedule: SavedSchedule,
        mut handler: H,
    ) -> Option<(usize, SavedSchedule, H)> {
        let result = match inbox.scheduled(&dir, schedule.clone(), Some((&winners, index))) {
            Ok(owner) => {
                if let Some(binding) = owner.binding() {
                    let Ok(claims) = winners.lock() else {
                        handler.stopped(Failure::Unconfirmed.into());
                        return None;
                    };
                    if claims.get(binding).is_some_and(|&current| current != index) {
                        return None;
                    }
                }
                handler.serve(owner).await
            }
            Err(Error::Pairing(Failure::IdentityBusy)) => {
                schedule.due = Instant::now() + OFFLINE_RETRY;
                Ok(Some(schedule))
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(Some(next)) => Some((index, next, handler)),
            Ok(None) => None,
            Err(error) => {
                handler.stopped(error);
                None
            }
        }
    }
}
