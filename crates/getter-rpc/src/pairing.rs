//! One inbox per local Getter runtime. Not part of the TCP method dispatcher.
mod host;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod transport;
#[cfg(target_os = "linux")]
pub use transport as linux;
mod queue;
pub mod session;
use getter_operations::local_settings::{
    grants::SavedBinding,
    pairing::{Decision, Failure, Prompt, Review, SavedGroup, Target},
    Error,
};
pub(crate) use host::Contacts;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use host::Incoming;
pub use host::{
    device_inventory_set_outcome, record_desktop_startup_snapshot, record_device_inventory_set,
    record_local_startup_snapshot, HostControl, LocalHost, PairingReply,
};
pub use queue::{SavedHandler, SavedQueue};
use std::{
    collections::HashMap,
    future::Future,
    num::NonZeroUsize,
    path::Path,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::{oneshot, watch, Notify, Semaphore},
    time::{sleep_until, timeout_at, Instant},
};

pub const OFFLINE_RETRY: Duration = Duration::from_secs(30);

/// Returned by a trusted transport after key proof and local binding checks.
pub enum Contact<T, C> {
    Bound(T),
    First {
        review: Box<Review>,
        channel: [u8; 32],
        deadline: Instant,
        confirm: C,
    },
}

enum ReviewOutcome<T> {
    ExpiredBeforePublication,
    Unanswered,
    Confirmed(T),
}

struct Submission {
    decision: Decision,
    result: oneshot::Sender<Result<(), Error>>,
}

struct DecisionSlot {
    deadline: Instant,
    sender: Option<oneshot::Sender<Submission>>,
    incoming: Option<Prompt>,
}

#[derive(Default)]
struct Reviews {
    slots: Mutex<HashMap<String, DecisionSlot>>,
    changed: watch::Sender<()>,
}

type Pending = Arc<Reviews>;

/// The connection owner keeps the stream. This table routes only local decisions.
pub struct PairingInbox {
    limit: usize,
    pending: Pending,
    owners: Mutex<Owners>,
    target_read: Mutex<()>,
    dials: Semaphore,
}

#[derive(Default)]
struct Owners {
    slots: HashMap<Owner, Slot>,
    queue: Weak<queue::SharedClaims>,
}

struct Slot {
    retired: Arc<Notify>,
    online: bool,
}

#[derive(Clone, Hash, PartialEq, Eq)]
enum Owner {
    Pending(String),
    Bound(Arc<SavedBinding>),
}

/// An offline queue entry. It holds no task, connection, or inbox slot.
#[derive(Clone)]
pub struct SavedSchedule {
    key: String,
    owner: Owner,
    due: Instant,
    last: Option<String>,
    edits: queue::Edits,
    notify: bool,
}

impl SavedSchedule {
    fn new(key: String, binding: Option<SavedBinding>, due: Instant) -> Self {
        Self {
            owner: binding.map_or_else(
                || Owner::Pending(key.clone()),
                |b| Owner::Bound(Arc::new(b)),
            ),
            key,
            due,
            last: None,
            edits: Arc::default(),
            notify: true,
        }
    }

    fn from_row(row: SavedGroup, due: Instant) -> Self {
        let mut schedule = Self::new(row.first.0.clone(), row.binding, due);
        schedule.edits = std::iter::once(row.first).chain(row.alternatives).collect();
        schedule
    }

    /// A busy snapshot has no usable keys. Retry the entire read without holding a slot.
    pub async fn snapshot(dir: &Path) -> Result<Vec<Self>, Error> {
        let due = Instant::now() + OFFLINE_RETRY;
        loop {
            match Target::saved_rows(dir) {
                Err(Error::Pairing(Failure::IdentityBusy)) => {
                    tokio::time::sleep(OFFLINE_RETRY).await
                }
                result => {
                    return Ok(result?
                        .into_iter()
                        .map(|row| Self::from_row(row, due))
                        .collect())
                }
            }
        }
    }

    pub fn due(&self) -> Instant {
        self.due
    }

    pub(super) fn wake_at(&mut self, now: Instant) {
        self.due = now;
    }

    fn binding(&self) -> Option<&SavedBinding> {
        match &self.owner {
            Owner::Bound(binding) => Some(binding),
            _ => None,
        }
    }
}

/// Own a pending key or a whole binding through review, retry and online use.
pub struct SavedPeer<'a> {
    inbox: &'a PairingInbox,
    dir: &'a Path,
    schedule: SavedSchedule,
    queued: Option<queue::Turn<'a>>,
    retired: Arc<Notify>,
}

enum Attempt<T> {
    Retry,
    Retired,
    Connected(T),
}

enum Handoff {
    Once,
    Managed,
}

impl SavedPeer<'_> {
    // A takeover during the last poll must prevent both removal and requeue.
    fn release(&self) -> Result<bool, Error> {
        let mut owners = self.inbox.owners.lock().map_err(|_| Failure::Unconfirmed)?;
        if !owners
            .slots
            .get(&self.schedule.owner)
            .is_some_and(|s| Arc::ptr_eq(&s.retired, &self.retired))
        {
            return Ok(false);
        }
        owners.slots.remove(&self.schedule.owner);
        Ok(true)
    }
}

impl Drop for SavedPeer<'_> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

struct Registration {
    pending: Pending,
    id: String,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.pending.slots.lock() {
            if slots.remove(&self.id).is_some_and(|s| s.incoming.is_some()) {
                self.pending.changed.send_replace(());
            }
        }
    }
}

impl PairingInbox {
    pub fn new(limit: usize) -> Self {
        Self::with_dial_limit(limit, NonZeroUsize::MAX)
    }

    /// Limit in-flight saved contacts independently of long-lived owners and reviews.
    pub fn with_dial_limit(limit: usize, concurrent: NonZeroUsize) -> Self {
        Self {
            limit,
            pending: Pending::default(),
            owners: Mutex::default(),
            target_read: Mutex::new(()),
            dials: Semaphore::new(concurrent.get().min(limit).min(Semaphore::MAX_PERMITS)),
        }
    }

    /// Reserve one owner slot for this key, including time spent online.
    pub fn watch_saved<'a>(&'a self, dir: &'a Path, key: &str) -> Result<SavedPeer<'a>, Error> {
        self.reserve(dir, None, || {
            let binding = SavedBinding::for_key(dir, key)?;
            Ok(SavedSchedule::new(
                key.into(),
                binding,
                Instant::now() + OFFLINE_RETRY,
            ))
        })?
        .ok_or_else(|| Failure::Unconfirmed.into())
    }

    /// Reserve a queued group for one turn. Do not reclassify an old target after promotion.
    pub fn watch_scheduled<'a>(
        &'a self,
        dir: &'a Path,
        schedule: SavedSchedule,
    ) -> Result<SavedPeer<'a>, Error> {
        self.scheduled(dir, schedule, None)?
            .ok_or_else(|| Failure::Unconfirmed.into())
    }

    fn scheduled<'a>(
        &'a self,
        dir: &'a Path,
        schedule: SavedSchedule,
        queued: Option<queue::Turn<'a>>,
    ) -> Result<Option<SavedPeer<'a>>, Error> {
        self.reserve(dir, queued, || {
            if matches!(schedule.owner, Owner::Pending(_))
                && SavedBinding::for_key(dir, &schedule.key)?.is_some()
            {
                return Err(Failure::BindingMismatch.into());
            }
            Ok(schedule)
        })
    }

    fn reserve<'a>(
        &'a self,
        dir: &'a Path,
        queued: Option<queue::Turn<'a>>,
        classify: impl FnOnce() -> Result<SavedSchedule, Error>,
    ) -> Result<Option<SavedPeer<'a>>, Error> {
        // Classify and reserve together so a promotion cannot leave a stale pending slot.
        let mut owners = self.owners.lock().map_err(|_| Failure::Unconfirmed)?;
        if queued.is_none() && owners.queue.upgrade().is_some() {
            return Err(Failure::Unconfirmed.into());
        }
        let active = &mut owners.slots;
        if active.len() >= self.limit {
            return Err(Failure::Unconfirmed.into());
        }
        if let Some(turn) = &queued {
            // A winner may have displaced this task after dispatch but before reservation.
            let claims = turn.claims.lock().map_err(|_| Failure::Unconfirmed)?;
            if !claims.running.contains_key(&turn.index) {
                return Ok(None);
            }
        }
        let schedule = {
            let _read_guard = self.target_read.lock().unwrap_or_else(|e| e.into_inner());
            classify()?
        };
        if active.contains_key(&schedule.owner)
            || active.contains_key(&Owner::Pending(schedule.key.clone()))
        {
            return Err(Failure::Unconfirmed.into());
        }
        let retired = Arc::new(Notify::new());
        active.insert(
            schedule.owner.clone(),
            Slot {
                retired: retired.clone(),
                online: false,
            },
        );
        Ok(Some(SavedPeer {
            inbox: self,
            dir,
            schedule,
            queued,
            retired,
        }))
    }

    /// Follow one saved key until the host gets its authenticated stream or a terminal error.
    /// `publish` returns true only if it enqueued the review before the supplied deadline.
    /// Dropping this future stops both retry and confirmation. No background service is started.
    /// `dial` and `confirm` return evidence only. `admit` applies local changes after
    /// acceptance: None resumes an existing binding, Some([]) grants nothing on first use.
    /// `admit` returns the binding of the verified stream, even after a duplicate key is merged.
    pub async fn connect_saved<T, D, F>(
        &self,
        dir: &Path,
        key: &str,
        dial_limit: Duration,
        mut dial: impl FnMut(Target) -> D,
        mut publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        mut admit: impl FnMut(&T, Option<Vec<String>>) -> Result<SavedBinding, Error>,
    ) -> Result<T, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
    {
        let mut peer = self.watch_saved(dir, key)?;
        loop {
            match peer
                .attempt(
                    Handoff::Once,
                    dial_limit,
                    &mut dial,
                    &mut publish,
                    &mut admit,
                )
                .await?
            {
                Attempt::Retry => continue,
                Attempt::Retired => return Err(Failure::Unconfirmed.into()),
                Attempt::Connected(stream) => return Ok(stream),
            }
        }
    }
}

impl SavedPeer<'_> {
    /// A queued group may have lost its turn to an authenticated alias while it slept.
    pub fn binding(&self) -> Option<&SavedBinding> {
        self.schedule.binding()
    }

    // Check the owner and the admitted binding under the same lock as the handoff.
    fn handoff(&mut self, mut binding: SavedBinding, mode: Handoff) -> Result<bool, Error> {
        #[cfg(test)]
        test_hooks::before_handoff_lock();
        let mut owners = self.inbox.owners.lock().map_err(|_| Failure::Unconfirmed)?;
        let active = &mut owners.slots;
        let owner = &mut self.schedule.owner;
        if !active
            .get(owner)
            .is_some_and(|s| Arc::ptr_eq(&s.retired, &self.retired))
        {
            return Ok(false);
        }
        // A pending alias had no binding to watch before admission. One-shot
        // callers also have no online loop to catch a removal during admission.
        // Hold the shared unpair publication gate across the final liveness
        // check and slot commit so no in-process unpair can write `grants.json`
        // or publish `UNPAIRED` between `is_cancelled()` and handoff completion,
        // even across same-UUID/same-key re-pairing, without retaking `.identity.lock`.
        let mut watch = binding.unpair_watch(self.dir);
        Ok(watch
            .while_live(|| -> Result<bool, Error> {
                #[cfg(test)]
                test_hooks::inside_handoff_gate();
                if let Some(edits) = binding.take_merged_edits() {
                    self.schedule.edits = edits.into();
                }
                let binding = Arc::new(binding);
                let bound = Owner::Bound(binding.clone());
                if *owner != bound {
                    if !matches!(owner, Owner::Pending(_)) {
                        return Err(Failure::BindingMismatch.into());
                    }
                    if let Some((Owner::Bound(prior), slot)) = active.get_key_value(&bound) {
                        if slot.online && !binding.supersedes(prior) {
                            return Ok(false);
                        }
                    }
                    if let Some(waiter) = active.remove(&bound) {
                        waiter.retired.notify_one();
                    }
                }
                let mut slot = active.remove(owner).ok_or(Failure::Unconfirmed)?;
                if matches!(mode, Handoff::Managed) {
                    // An alias can supersede a queued row before the host tries its session pool.
                    if let Some(turn) = &mut self.queued {
                        // A terminal session error belongs to the admitted binding, not the old hint.
                        *turn.contacted = Some(self.schedule.edits.clone());
                        let mut claims = turn.claims.lock().map_err(|_| Failure::Unconfirmed)?;
                        claims.running.retain(|_, prior| *prior != bound);
                        claims.running.insert(turn.index, bound.clone());
                        claims.winners.insert(binding, turn.index);
                    }
                    *owner = bound;
                    slot.online = true;
                    active.insert(owner.clone(), slot);
                }
                Ok(true)
            })?
            .unwrap_or(false))
    }

    async fn attempt<T, D, F>(
        &mut self,
        mode: Handoff,
        dial_limit: Duration,
        dial: impl FnMut(Target) -> D,
        publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        mut admit: impl FnMut(&T, Option<Vec<String>>) -> Result<SavedBinding, Error>,
    ) -> Result<Attempt<T>, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
    {
        let mut binding = None;
        let retired = self.retired.clone();
        let watch = self.binding().map(|binding| binding.unpair_watch(self.dir));
        let unpaired = async move {
            match watch {
                Some(watch) => watch.cancelled().await,
                None => std::future::pending().await,
            }
        };
        let stream = tokio::select! {
            biased;
            _ = unpaired => return Ok(Attempt::Retired),
            _ = retired.notified() => return Ok(Attempt::Retired),
            result = self.connect(dial_limit, dial, publish, |stream, selection| {
                binding = Some(admit(stream, selection)?);
                Ok(())
            }) => result?,
        };
        let Some(stream) = stream else {
            return Ok(Attempt::Retry);
        };
        if self.handoff(binding.ok_or(Failure::Unconfirmed)?, mode)? {
            Ok(Attempt::Connected(stream))
        } else {
            Ok(Attempt::Retired)
        }
    }

    /// `online` owns the stream until disconnect. Return `Ok(())` to retry after one interval.
    /// A terminal error or dropping the owner stops retries and releases the key.
    /// `admit` returns the binding from the verified session, not from the address.
    /// This task ends successfully if another stream owns the binding.
    pub async fn run<T, D, F, O>(
        mut self,
        dial_limit: Duration,
        mut dial: impl FnMut(Target) -> D,
        mut publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        mut admit: impl FnMut(&T, Option<Vec<String>>) -> Result<SavedBinding, Error>,
        mut online: impl FnMut(T) -> O,
    ) -> Result<(), Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
        O: Future<Output = Result<(), Error>>,
    {
        while self
            .turn(
                dial_limit,
                &mut dial,
                &mut publish,
                &mut admit,
                |stream, _| online(stream),
            )
            .await?
        {}
        Ok(())
    }

    /// Try one address. Keep this owner through review and online use, then yield to the queue.
    /// `None` means another stream took over. The returned schedule holds no owner slot.
    pub async fn run_turn<T, D, F, O>(
        mut self,
        dial_limit: Duration,
        dial: impl FnMut(Target) -> D,
        publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        admit: impl FnMut(&T, Option<Vec<String>>) -> Result<SavedBinding, Error>,
        online: impl FnOnce(T, &SavedBinding) -> O,
    ) -> Result<Option<SavedSchedule>, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
        O: Future<Output = Result<(), Error>>,
    {
        let retry = self.turn(dial_limit, dial, publish, admit, online).await?;
        Ok((retry && self.release()?).then(|| self.schedule.clone()))
    }

    async fn turn<T, D, F, O>(
        &mut self,
        dial_limit: Duration,
        dial: impl FnMut(Target) -> D,
        publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        admit: impl FnMut(&T, Option<Vec<String>>) -> Result<SavedBinding, Error>,
        online: impl FnOnce(T, &SavedBinding) -> O,
    ) -> Result<bool, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
        O: Future<Output = Result<(), Error>>,
    {
        match self
            .attempt(Handoff::Managed, dial_limit, dial, publish, admit)
            .await?
        {
            Attempt::Retry => return Ok(true),
            Attempt::Retired => return Ok(false),
            Attempt::Connected(stream) => {
                let binding = self.schedule.binding().ok_or(Failure::Unconfirmed)?;
                tokio::select! {
                    biased;
                    _ = self.retired.notified() => return Ok(false),
                    _ = binding.unpair_watch(self.dir).cancelled() => return Ok(false),
                    result = async { online(stream, binding).await } => result?,
                }
            }
        }
        let mut owners = self.inbox.owners.lock().map_err(|_| Failure::Unconfirmed)?;
        let Some(slot) = owners
            .slots
            .get_mut(&self.schedule.owner)
            .filter(|s| Arc::ptr_eq(&s.retired, &self.retired))
        else {
            return Ok(false);
        };
        slot.online = false;
        self.schedule.due = Instant::now() + OFFLINE_RETRY;
        self.schedule.last = None;
        Ok(true)
    }

    async fn connect<T, D, F>(
        &mut self,
        dial_limit: Duration,
        mut dial: impl FnMut(Target) -> D,
        mut publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        mut admit: impl FnMut(&T, Option<Vec<String>>) -> Result<(), Error>,
    ) -> Result<Option<T>, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
    {
        let state = &mut self.schedule;
        sleep_until(state.due).await;
        // Wait in FIFO order before reading the target or starting its deadline.
        let slot = self
            .inbox
            .dials
            .acquire()
            .await
            .map_err(|_| Failure::Unconfirmed)?;
        let target = {
            let _read_guard = self
                .inbox
                .target_read
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match &state.owner {
                Owner::Pending(key) => Target::pending(self.dir, key),
                Owner::Bound(binding) => binding
                    .select_target(self.dir, &state.key, state.last.as_deref())
                    .map(|(key, target, edits)| {
                        state.last = Some(key);
                        state.edits = edits.into();
                        target
                    }),
            }
        };
        let start = Instant::now();
        state.due = start + OFFLINE_RETRY;
        let target = match target {
            Err(Error::Pairing(Failure::IdentityBusy)) => return Ok(None),
            result => result?,
        };
        // An address kept after unpairing is a new pending edit. Both individual
        // and queued watchers must forget an unanswered review of the old one.
        if matches!(state.owner, Owner::Pending(_)) {
            let (key, version) = target.saved_edit().ok_or(Failure::Unconfirmed)?;
            if state.edits.first().map(|(_, v)| *v) != Some(version) {
                state.edits = Arc::new([(key.to_owned(), version)]);
                state.notify = true;
            }
        }
        if let Some(turn) = &mut self.queued {
            *turn.contacted = Some(state.edits.clone());
        }
        let limit = start + dial_limit;
        let result = timeout_at(limit, dial(target)).await;
        drop(slot);
        let contact = match result {
            Err(_) => return Ok(None),
            _ if Instant::now() >= limit => return Ok(None),
            Ok(Err(Error::Pairing(Failure::Unreachable))) => {
                state.notify = true;
                return Ok(None);
            }
            Ok(result) => result?,
        };
        let (review, channel, deadline, confirm) = match contact {
            Contact::Bound(stream) => {
                admit(&stream, None)?;
                return Ok(Some(stream));
            }
            Contact::First {
                review,
                channel,
                deadline,
                confirm,
            } if state.notify => (review, channel, deadline, confirm),
            Contact::First { .. } => return Ok(None),
        };
        match self
            .inbox
            .resolve_review(
                *review,
                channel,
                deadline,
                &mut publish,
                confirm,
                |stream, permissions| admit(stream, Some(permissions)),
            )
            .await?
        {
            ReviewOutcome::ExpiredBeforePublication => Ok(None),
            ReviewOutcome::Unanswered => {
                // Suppress repeats only if the operator actually got a prompt.
                state.notify = false;
                state.due = Instant::now() + OFFLINE_RETRY;
                Ok(None)
            }
            ReviewOutcome::Confirmed(stream) => Ok(Some(stream)),
        }
    }
}

/// One local operator prompt. Dropping the owner releases its slot, even before the first poll.
#[must_use]
pub struct PendingReview {
    _registration: Registration,
    receive: oneshot::Receiver<Submission>,
    review: Review,
    channel: [u8; 32],
    deadline: Instant,
}

impl PairingInbox {
    /// Register before returning a prompt to the CLI or embedded host. The host must drive
    /// `finish` on the original connection or drop the review if it cannot publish it.
    pub fn begin(
        &self,
        review: Review,
        channel: [u8; 32],
        deadline: Instant,
    ) -> Result<PendingReview, Error> {
        let pending = self.register(review, channel, deadline)?;
        if Instant::now() >= deadline {
            return Err(Failure::Unconfirmed.into());
        }
        Ok(pending)
    }

    /// Publish once, after registration. Keep the slot through mutual confirmation.
    /// After preparing the event, check the supplied deadline at enqueue and report success.
    /// `confirm` collects same-stream evidence without publishing a grant. Only
    /// `commit` may persist it, after the final clock check and before replying.
    pub async fn resolve<T>(
        &self,
        review: Review,
        channel: [u8; 32],
        deadline: Instant,
        publish: impl FnOnce(&Review, Instant) -> Result<bool, Error>,
        confirm: impl Future<Output = Result<T, Error>>,
        commit: impl FnOnce(&T, Vec<String>) -> Result<(), Error>,
    ) -> Result<T, Error> {
        let pending = self.begin(review, channel, deadline)?;
        if !publish(&pending.review, deadline)? {
            return Err(Failure::Unconfirmed.into());
        }
        pending.finish(confirm, commit).await
    }

    async fn resolve_review<T>(
        &self,
        review: Review,
        channel: [u8; 32],
        deadline: Instant,
        publish: impl FnOnce(&Review, Instant) -> Result<bool, Error>,
        confirm: impl Future<Output = Result<T, Error>>,
        commit: impl FnOnce(&T, Vec<String>) -> Result<(), Error>,
    ) -> Result<ReviewOutcome<T>, Error> {
        let pending = self.register(review, channel, deadline)?;
        // Publication is timed at enqueue, not when the host returns to this task.
        if Instant::now() >= deadline || !publish(&pending.review, deadline)? {
            return Ok(ReviewOutcome::ExpiredBeforePublication);
        }
        pending.wait(confirm, commit).await
    }

    fn register(
        &self,
        review: Review,
        channel: [u8; 32],
        deadline: Instant,
    ) -> Result<PendingReview, Error> {
        let (send, receive) = oneshot::channel();
        let id = review.id().to_owned();
        let mut pending = self
            .pending
            .slots
            .lock()
            .map_err(|_| Failure::Unconfirmed)?;
        if pending.len() >= self.limit || pending.contains_key(&id) {
            return Err(Failure::Unconfirmed.into());
        }
        pending.insert(
            id.clone(),
            DecisionSlot {
                deadline,
                sender: Some(send),
                incoming: None,
            },
        );
        Ok(PendingReview {
            _registration: Registration {
                pending: self.pending.clone(),
                id,
            },
            receive,
            review,
            channel,
            deadline,
        })
    }
}

impl PendingReview {
    pub(crate) fn announce_incoming(&self) {
        let pending = &self._registration.pending;
        if let Ok(mut slots) = pending.slots.lock() {
            if let Some(slot) = slots.get_mut(self.review.id()) {
                if slot.sender.is_some() && Instant::now() < slot.deadline {
                    slot.incoming = Some(self.prompt().clone());
                    pending.changed.send_replace(());
                }
            }
        }
    }

    pub fn prompt(&self) -> &Prompt {
        self.review.prompt()
    }

    /// Admit only after same-stream confirmation and the final deadline check, as in `resolve`.
    pub async fn finish<T>(
        self,
        confirm: impl Future<Output = Result<T, Error>>,
        commit: impl FnOnce(&T, Vec<String>) -> Result<(), Error>,
    ) -> Result<T, Error> {
        match self.wait(confirm, commit).await? {
            ReviewOutcome::Confirmed(value) => Ok(value),
            _ => Err(Failure::Unconfirmed.into()),
        }
    }

    async fn wait<T>(
        self,
        confirm: impl Future<Output = Result<T, Error>>,
        commit: impl FnOnce(&T, Vec<String>) -> Result<(), Error>,
    ) -> Result<ReviewOutcome<T>, Error> {
        let unpaired = self.review.unpair_watch();
        tokio::select! {
            biased;
            _ = unpaired.cancelled() => Err(Failure::Unconfirmed.into()),
            result = self.decide(confirm, commit) => result,
        }
    }

    async fn decide<T>(
        self,
        confirm: impl Future<Output = Result<T, Error>>,
        commit: impl FnOnce(&T, Vec<String>) -> Result<(), Error>,
    ) -> Result<ReviewOutcome<T>, Error> {
        let Self {
            _registration,
            receive,
            review,
            channel,
            deadline,
        } = self;
        let submission = match timeout_at(deadline, receive).await {
            Err(_) => return Ok(ReviewOutcome::Unanswered),
            Ok(answer) => answer.map_err(|_| Failure::Unconfirmed)?,
        };
        if Instant::now() >= deadline {
            return Ok(ReviewOutcome::Unanswered);
        }
        // Prefer the timer, but check the exact clock too: Tokio rounds Sleep up to a tick.
        let result = match review.approve(channel, submission.decision) {
            Err(error) => Err(error),
            Ok(permissions) => tokio::select! {
                biased;
                _ = sleep_until(deadline) => Err(Failure::Unconfirmed.into()),
                evidence = confirm => {
                    if Instant::now() >= deadline {
                        Err(Failure::Unconfirmed.into())
                    } else {
                        // Once accepted, report the write result even if persistence takes time.
                        evidence.and_then(|stream| {
                            commit(&stream, permissions)?;
                            Ok(stream)
                        })
                    }
                },
            },
        };
        let _ = submission
            .result
            .send(result.as_ref().map(|_| ()).map_err(Clone::clone));
        result.map(ReviewOutcome::Confirmed)
    }
}

impl PairingInbox {
    #[cfg(feature = "lua")]
    pub(crate) fn review_changes(&self) -> watch::Receiver<()> {
        self.pending.changed.subscribe()
    }

    pub(crate) fn announce_review(&self, review: &Review) -> bool {
        let Ok(mut slots) = self.pending.slots.lock() else {
            return false;
        };
        let Some(slot) = slots.get_mut(review.id()) else {
            return false;
        };
        if slot.sender.is_some() && Instant::now() < slot.deadline {
            slot.incoming = Some(review.prompt().clone());
            self.pending.changed.send_replace(());
            return true;
        }
        false
    }

    #[cfg(feature = "lua")]
    pub(crate) fn incoming_review(&self) -> Option<(Prompt, Instant)> {
        let slots = self.pending.slots.lock().ok()?;
        let now = Instant::now();
        slots
            .values()
            .filter(|slot| slot.deadline > now)
            .filter_map(|slot| Some((slot.incoming.as_ref()?, slot.deadline)))
            .min_by_key(|(prompt, deadline)| (*deadline, &prompt.pairing_id))
            .map(|(prompt, deadline)| (prompt.clone(), deadline))
    }

    /// An old or duplicate answer cannot take the next connection's slot.
    pub async fn submit(&self, decision: Decision) -> Result<(), Error> {
        let send = {
            let mut slots = self
                .pending
                .slots
                .lock()
                .map_err(|_| Failure::Unconfirmed)?;
            let slot = slots
                .get_mut(&decision.pairing_id)
                .filter(|slot| Instant::now() < slot.deadline)
                .ok_or(Failure::Unconfirmed)?;
            let send = slot.sender.take().ok_or(Failure::Unconfirmed)?;
            if slot.incoming.take().is_some() {
                self.pending.changed.send_replace(());
            }
            send
        };
        let (result, receive) = oneshot::channel();
        send.send(Submission { decision, result })
            .map_err(|_| Failure::Unconfirmed)?;
        receive.await.map_err(|_| Failure::Unconfirmed)?
    }
}

#[cfg(all(test, feature = "lua"))]
#[tokio::test(start_paused = true)]
async fn only_live_incoming_reviews_are_visible_in_deadline_order() {
    use getter_operations::local_settings::{grants::PeerSession, local_node_id};
    let dir = tempfile::tempdir().unwrap();
    let peer = PeerSession::from_transport(
        dir.path(),
        &local_node_id(dir.path()).unwrap().to_string(),
        [1; 32],
        "6b7f65f1-d448-44dc-9d14-648efc275752",
        [2; 32],
    )
    .unwrap()
    .with_target(Target::incoming("127.0.0.1:4123".parse().unwrap()));
    let inbox = PairingInbox::new(2);
    let begin = |n| {
        inbox
            .begin(
                peer.review([n; 32]).unwrap(),
                [n; 32],
                Instant::now() + Duration::from_secs(n.into()),
            )
            .unwrap()
    };
    let second = begin(2);
    let first = begin(1);
    assert!(inbox.incoming_review().is_none());
    second.announce_incoming();
    first.announce_incoming();
    assert_eq!(
        inbox.incoming_review().unwrap().0.pairing_id,
        first.prompt().pairing_id
    );
    let mut changes = inbox.review_changes();
    let id = first.prompt().pairing_id.clone();
    let owner = tokio::spawn(first.finish(
        std::future::pending::<Result<(), Error>>(),
        |_, _| unreachable!(),
    ));
    changes.changed().await.unwrap();
    assert!(owner.await.unwrap().is_err());
    assert_eq!(
        inbox.incoming_review().unwrap().0.pairing_id,
        second.prompt().pairing_id
    );
    assert!(inbox
        .submit(Decision {
            pairing_id: id,
            peer_fingerprint: Some("02".repeat(32)),
            permissions: Some(vec![])
        })
        .await
        .is_err());
    drop(second);
    assert!(changes.has_changed().unwrap());
    assert!(inbox.incoming_review().is_none());
}

#[cfg(test)]
mod test_hooks {
    use std::cell::RefCell;

    thread_local! {
        static BEFORE_HANDOFF_LOCK: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
        static INSIDE_HANDOFF_GATE: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    }

    pub(super) fn set_before_handoff_lock(hook: Option<Box<dyn FnMut()>>) {
        BEFORE_HANDOFF_LOCK.with(|slot| *slot.borrow_mut() = hook);
    }

    pub(super) fn before_handoff_lock() {
        let hook = BEFORE_HANDOFF_LOCK.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook();
        }
    }

    pub(super) fn set_inside_handoff_gate(hook: Option<Box<dyn FnMut()>>) {
        INSIDE_HANDOFF_GATE.with(|slot| *slot.borrow_mut() = hook);
    }

    pub(super) fn inside_handoff_gate() {
        let hook = INSIDE_HANDOFF_GATE.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook();
        }
    }
}

#[cfg(test)]
mod handoff_unpair_tests {
    use super::*;
    use getter_operations::local_settings::{execute, grants::PeerSession, local_node_id, Request};

    const PEER_B: &str = "6b7f65f1-d448-44dc-9d14-648efc275752";
    const PEER_C: &str = "c0fb2009-0487-41ea-80ec-4d25942611a9";

    fn peer_session(dir: &Path, local: &str, peer_id: &str, peer_key: u8) -> PeerSession {
        PeerSession::from_transport(dir, local, [1; 32], peer_id, [peer_key; 32]).unwrap()
    }

    fn save_address(dir: &Path, address: &str) -> String {
        let saved = execute(
            dir,
            Request::PeerSave {
                key: None,
                name: None,
                address: address.into(),
                permissions: None,
                force: true,
            },
        )
        .unwrap();
        saved["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p.to_string().contains(address))
            .unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn unpair_and_repair_b(dir: &Path, local: &str) {
        let review = execute(
            dir,
            Request::PeerUnpair {
                peer_id: PEER_B.into(),
                base_hash: None,
                confirm: false,
                keep_addresses: false,
            },
        )
        .unwrap();
        execute(
            dir,
            Request::PeerUnpair {
                peer_id: PEER_B.into(),
                base_hash: Some(review["base_hash"].as_str().unwrap().into()),
                confirm: true,
                keep_addresses: true,
            },
        )
        .unwrap();
        peer_session(dir, local, PEER_B, 2)
            .commit_confirmed(vec!["inventory".into()])
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn handoff_rejects_old_stream_and_preserves_new_binding_and_unrelated_peer() {
        for (once, alias) in [(true, false), (true, true), (false, false), (false, true)] {
            let data = tempfile::tempdir().unwrap();
            let dir = data.path().to_owned();
            let local = local_node_id(&dir).unwrap().to_string();

            let key_b = save_address(&dir, "b-primary:7420");
            peer_session(&dir, &local, PEER_B, 2)
                .with_target(Target::saved(&dir, &key_b).unwrap())
                .commit_confirmed(vec!["control".into()])
                .unwrap();
            let dial_key_b = if alias {
                save_address(&dir, "b-alias:7420")
            } else {
                key_b.clone()
            };

            let key_c = save_address(&dir, "c-primary:7420");
            peer_session(&dir, &local, PEER_C, 3)
                .with_target(Target::saved(&dir, &key_c).unwrap())
                .commit_confirmed(vec!["control".into()])
                .unwrap();

            let inbox = PairingInbox::new(3);
            let dir_hook = dir.clone();
            let local_hook = local.clone();
            test_hooks::set_before_handoff_lock(Some(Box::new(move || {
                let d = dir_hook.clone();
                let l = local_hook.clone();
                std::thread::spawn(move || unpair_and_repair_b(&d, &l))
                    .join()
                    .unwrap();
            })));

            let dial_b = |target| {
                let peer = peer_session(&dir, &local, PEER_B, 2).with_target(target);
                std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(peer)))
            };
            let admit = |peer: &PeerSession, selection| peer.admit_saved(selection);

            if once {
                let res = inbox
                    .connect_saved(
                        &dir,
                        &dial_key_b,
                        Duration::from_secs(5),
                        dial_b,
                        |_, _| panic!("already paired"),
                        admit,
                    )
                    .await;
                test_hooks::set_before_handoff_lock(None);
                assert!(
                    matches!(res, Err(Error::Pairing(Failure::Unconfirmed))),
                    "one-shot (alias={alias}) must reject revoked old stream after unpair + re-pair"
                );
            } else {
                let res = inbox
                    .watch_saved(&dir, &dial_key_b)
                    .unwrap()
                    .run_turn(
                        Duration::from_secs(5),
                        dial_b,
                        |_, _| panic!("already paired"),
                        admit,
                        |_, _| -> std::future::Pending<Result<(), Error>> {
                            panic!("managed (alias={alias}) handed off revoked old stream")
                        },
                    )
                    .await
                    .unwrap();
                test_hooks::set_before_handoff_lock(None);
                assert!(res.is_none(), "managed (alias={alias}) must retire");
            }

            // New binding of B after re-pair must succeed (and retain the new "inventory" grant).
            let new_key_b = save_address(&dir, "b-new:7420");
            let new_b = inbox
                .connect_saved(
                    &dir,
                    &new_key_b,
                    Duration::from_secs(5),
                    |target| {
                        let peer = peer_session(&dir, &local, PEER_B, 2).with_target(target);
                        std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(peer)))
                    },
                    |_, _| panic!("re-paired B already confirmed"),
                    admit,
                )
                .await
                .expect("new binding after re-pair must hand off");
            assert!(new_b.allows("inventory").unwrap());
            assert!(!new_b.allows("control").unwrap());

            // Unrelated peer C must remain unaffected even if B was unpaired/re-paired before C's handoff lock.
            let dir_c = dir.clone();
            let local_c = local.clone();
            test_hooks::set_before_handoff_lock(Some(Box::new(move || {
                let d = dir_c.clone();
                let l = local_c.clone();
                std::thread::spawn(move || unpair_and_repair_b(&d, &l))
                    .join()
                    .unwrap();
            })));
            let stream_c = inbox
                .connect_saved(
                    &dir,
                    &key_c,
                    Duration::from_secs(5),
                    |target| {
                        let peer = peer_session(&dir, &local, PEER_C, 3).with_target(target);
                        std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(peer)))
                    },
                    |_, _| panic!("C already paired"),
                    admit,
                )
                .await
                .expect("unrelated peer C must hand off");
            test_hooks::set_before_handoff_lock(None);
            assert!(stream_c.allows("control").unwrap());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn handoff_does_not_retake_identity_lock_after_admit() {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().to_owned();
        let local = local_node_id(&dir).unwrap().to_string();
        let key_c = save_address(&dir, "c-lock:7420");
        peer_session(&dir, &local, PEER_C, 3)
            .with_target(Target::saved(&dir, &key_c).unwrap())
            .commit_confirmed(vec!["control".into()])
            .unwrap();
        let key_b = save_address(&dir, "b-lock:7420");
        peer_session(&dir, &local, PEER_B, 2)
            .with_target(Target::saved(&dir, &key_b).unwrap())
            .commit_confirmed(vec!["control".into()])
            .unwrap();

        let inbox = PairingInbox::new(2);
        let held_lock = std::cell::RefCell::new(None);
        let stream_c = inbox
            .connect_saved(
                &dir,
                &key_c,
                Duration::from_secs(5),
                |target| {
                    let peer = peer_session(&dir, &local, PEER_C, 3).with_target(target);
                    std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(peer)))
                },
                |_, _| panic!("C already paired"),
                |peer, selection| {
                    let admitted = peer.admit_saved(selection)?;
                    // Trigger an unrelated unpair so handoff must verify grants.json from disk,
                    // then hold .identity.lock across handoff to prove handoff never retakes it.
                    unpair_and_repair_b(&dir, &local);
                    held_lock.replace(Some(
                        getter_storage::text_state::ConfigLock::acquire(
                            dir.join("var/lib/getter/peer/.identity.lock"),
                        )
                        .unwrap(),
                    ));
                    Ok(admitted)
                },
            )
            .await
            .expect("handoff must verify C without retaking .identity.lock");
        drop(held_lock.take());
        assert!(stream_c.allows("control").unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn handoff_gate_serializes_concurrent_unpair_publication_across_commit_window() {
        use std::sync::mpsc::{self, RecvTimeoutError};

        for (once, alias) in [(true, false), (true, true), (false, false), (false, true)] {
            let data = tempfile::tempdir().unwrap();
            let dir = data.path().to_owned();
            let local = local_node_id(&dir).unwrap().to_string();

            let key_b = save_address(&dir, "b-gate:7420");
            peer_session(&dir, &local, PEER_B, 2)
                .with_target(Target::saved(&dir, &key_b).unwrap())
                .commit_confirmed(vec!["control".into()])
                .unwrap();
            let dial_key_b = if alias {
                save_address(&dir, "b-gate-alias:7420")
            } else {
                key_b.clone()
            };

            let inbox = PairingInbox::new(2);
            let (done_tx, done_rx) = mpsc::channel();
            let unpair_handle = Arc::new(std::sync::Mutex::new(None));
            let unpair_handle_hook = unpair_handle.clone();
            let dir_hook = dir.clone();
            test_hooks::set_inside_handoff_gate(Some(Box::new(move || {
                let d = dir_hook.clone();
                let tx = done_tx.clone();
                let handle = std::thread::spawn(move || {
                    let review = execute(
                        &d,
                        Request::PeerUnpair {
                            peer_id: PEER_B.into(),
                            base_hash: None,
                            confirm: false,
                            keep_addresses: false,
                        },
                    )
                    .unwrap();
                    let hash = review["base_hash"].as_str().unwrap().to_owned();
                    execute(
                        &d,
                        Request::PeerUnpair {
                            peer_id: PEER_B.into(),
                            base_hash: Some(hash),
                            confirm: true,
                            keep_addresses: false,
                        },
                    )
                    .unwrap();
                    let _ = tx.send(());
                });
                *unpair_handle_hook.lock().unwrap() = Some(handle);
                // While handoff holds the gate inside the commit window, unpair must NOT
                // be able to finish writing grants.json and publishing UNPAIRED.
                assert!(
                    matches!(
                        done_rx.recv_timeout(Duration::from_millis(80)),
                        Err(RecvTimeoutError::Timeout)
                    ),
                    "unpair published during handoff commit window (once={once}, alias={alias})"
                );
            })));

            let dial_b = |target| {
                let peer = peer_session(&dir, &local, PEER_B, 2).with_target(target);
                std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(peer)))
            };
            let admit = |peer: &PeerSession, selection| peer.admit_saved(selection);

            if once {
                let stream = inbox
                    .connect_saved(
                        &dir,
                        &dial_key_b,
                        Duration::from_secs(5),
                        dial_b,
                        |_, _| panic!("already paired"),
                        admit,
                    )
                    .await
                    .expect("handoff entered gate before unpair");
                test_hooks::set_inside_handoff_gate(None);
                // Once handoff exits the gate, the queued unpair must complete without deadlock.
                unpair_handle
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .join()
                    .unwrap();
                // Post-handoff dispatch-time check reflects the now-published unpair.
                assert!(!stream.allows("control").unwrap());
            } else {
                let res = inbox
                    .watch_saved(&dir, &dial_key_b)
                    .unwrap()
                    .run_turn(
                        Duration::from_secs(5),
                        dial_b,
                        |_, _| panic!("already paired"),
                        admit,
                        |_, _| std::future::pending::<Result<(), Error>>(),
                    )
                    .await
                    .unwrap();
                test_hooks::set_inside_handoff_gate(None);
                unpair_handle
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .join()
                    .unwrap();
                // Managed stream retires immediately via unpair_watch once unpair publishes.
                assert!(
                    res.is_none(),
                    "managed (alias={alias}) must retire after unpair"
                );
            }
        }
    }
}
