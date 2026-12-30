//! One inbox per local Getter runtime. Not part of the TCP method dispatcher.
use getter_operations::local_settings::{
    grants::SavedBinding,
    pairing::{Decision, Failure, Review, Target},
    Error,
};
use std::{
    collections::HashMap,
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{oneshot, Notify},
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

/// The connection owner keeps the stream. This table routes only local decisions.
pub struct PairingInbox {
    limit: usize,
    pending: Mutex<HashMap<String, Option<oneshot::Sender<Submission>>>>,
    owners: Mutex<HashMap<Owner, Slot>>,
}

struct Slot {
    retired: Arc<Notify>,
    online: bool,
}

#[derive(Clone, Hash, PartialEq, Eq)]
enum Owner {
    Pending(String),
    Bound(SavedBinding),
}

/// Own a pending key or a whole binding through review, retry and online use.
pub struct SavedPeer<'a> {
    inbox: &'a PairingInbox,
    dir: &'a Path,
    key: &'a str,
    owner: Owner,
    retired: Arc<Notify>,
}

enum Handoff {
    Once,
    Managed,
}

impl Drop for SavedPeer<'_> {
    fn drop(&mut self) {
        // A retired waiter must not release its successor's reservation.
        if let Ok(mut active) = self.inbox.owners.lock() {
            if active
                .get(&self.owner)
                .is_some_and(|s| Arc::ptr_eq(&s.retired, &self.retired))
            {
                active.remove(&self.owner);
            }
        }
    }
}

struct Registration<'a> {
    inbox: &'a PairingInbox,
    id: String,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.inbox.pending.lock() {
            pending.remove(&self.id);
        }
    }
}

impl PairingInbox {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            pending: Mutex::default(),
            owners: Mutex::default(),
        }
    }

    /// Reserve one owner slot for this key, including time spent online.
    pub fn watch_saved<'a>(&'a self, dir: &'a Path, key: &'a str) -> Result<SavedPeer<'a>, Error> {
        // Classify and reserve together so a promotion cannot leave a stale pending slot.
        let mut active = self.owners.lock().map_err(|_| Failure::Unconfirmed)?;
        if active.len() >= self.limit || active.contains_key(&Owner::Pending(key.to_owned())) {
            return Err(Failure::Unconfirmed.into());
        }
        let owner = match SavedBinding::for_key(dir, key)? {
            Some(binding) => Owner::Bound(binding),
            None => Owner::Pending(key.to_owned()),
        };
        if active.contains_key(&owner) {
            return Err(Failure::Unconfirmed.into());
        }
        let retired = Arc::new(Notify::new());
        active.insert(
            owner.clone(),
            Slot {
                retired: retired.clone(),
                online: false,
            },
        );
        Ok(SavedPeer {
            inbox: self,
            dir,
            key,
            owner,
            retired,
        })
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
        dial: impl FnMut(Target) -> D,
        publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        admit: impl FnMut(&T, Option<Vec<String>>) -> Result<SavedBinding, Error>,
    ) -> Result<T, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
    {
        self.watch_saved(dir, key)?
            .next_stream(Handoff::Once, dial_limit, dial, publish, admit)
            .await?
            .ok_or_else(|| Failure::Unconfirmed.into())
    }
}

impl SavedPeer<'_> {
    // Check the owner and the admitted binding under the same lock as the handoff.
    fn handoff(&mut self, binding: SavedBinding, mode: Handoff) -> Result<bool, Error> {
        let bound = Owner::Bound(binding);
        let mut active = self.inbox.owners.lock().map_err(|_| Failure::Unconfirmed)?;
        if !active
            .get(&self.owner)
            .is_some_and(|s| Arc::ptr_eq(&s.retired, &self.retired))
        {
            return Ok(false);
        }
        if self.owner != bound {
            if !matches!(self.owner, Owner::Pending(_)) {
                return Err(Failure::BindingMismatch.into());
            }
            if active.get(&bound).is_some_and(|s| s.online) {
                return Ok(false);
            }
            if let Some(waiter) = active.remove(&bound) {
                waiter.retired.notify_one();
            }
        }
        let mut slot = active.remove(&self.owner).ok_or(Failure::Unconfirmed)?;
        if matches!(mode, Handoff::Managed) {
            self.owner = bound;
            slot.online = true;
            active.insert(self.owner.clone(), slot);
        }
        Ok(true)
    }

    async fn next_stream<T, D, F>(
        &mut self,
        mode: Handoff,
        dial_limit: Duration,
        dial: impl FnMut(Target) -> D,
        publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        mut admit: impl FnMut(&T, Option<Vec<String>>) -> Result<SavedBinding, Error>,
    ) -> Result<Option<T>, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
    {
        let mut binding = None;
        let stream = tokio::select! {
            biased;
            _ = self.retired.notified() => return Ok(None),
            result = self.connect(dial_limit, dial, publish, |stream, selection| {
                binding = Some(admit(stream, selection)?);
                Ok(())
            }) => result?,
        };
        let won = self.handoff(binding.ok_or(Failure::Unconfirmed)?, mode)?;
        Ok(won.then_some(stream))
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
        while let Some(stream) = self
            .next_stream(
                Handoff::Managed,
                dial_limit,
                &mut dial,
                &mut publish,
                &mut admit,
            )
            .await?
        {
            online(stream).await?;
            let mut active = self.inbox.owners.lock().map_err(|_| Failure::Unconfirmed)?;
            active
                .get_mut(&self.owner)
                .ok_or(Failure::Unconfirmed)?
                .online = false;
        }
        Ok(())
    }

    async fn connect<T, D, F>(
        &self,
        dial_limit: Duration,
        mut dial: impl FnMut(Target) -> D,
        mut publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
        mut admit: impl FnMut(&T, Option<Vec<String>>) -> Result<(), Error>,
    ) -> Result<T, Error>
    where
        D: Future<Output = Result<Contact<T, F>, Error>>,
        F: Future<Output = Result<T, Error>>,
    {
        let mut next = Instant::now() + OFFLINE_RETRY;
        let mut notify = true;
        let mut last = None;
        loop {
            sleep_until(next).await;
            let target = match &self.owner {
                Owner::Pending(key) => Target::pending(self.dir, key)?,
                Owner::Bound(binding) => {
                    let (key, target) = binding.target(self.dir, self.key, last.as_deref())?;
                    last = Some(key);
                    target
                }
            };
            let start = Instant::now();
            next = start + OFFLINE_RETRY;
            let limit = start + dial_limit;
            let contact = match timeout_at(limit, dial(target)).await {
                Err(_) => continue,
                _ if Instant::now() >= limit => continue,
                Ok(Err(Error::Pairing(Failure::Unreachable))) => {
                    notify = true;
                    continue;
                }
                Ok(result) => result?,
            };
            let (review, channel, deadline, confirm) = match contact {
                Contact::Bound(stream) => {
                    admit(&stream, None)?;
                    return Ok(stream);
                }
                Contact::First {
                    review,
                    channel,
                    deadline,
                    confirm,
                } if notify => (review, channel, deadline, confirm),
                Contact::First { .. } => continue,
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
                ReviewOutcome::ExpiredBeforePublication => continue,
                ReviewOutcome::Unanswered => {
                    // Suppress repeats only if the operator actually got a prompt.
                    notify = false;
                    next = Instant::now() + OFFLINE_RETRY;
                }
                ReviewOutcome::Confirmed(stream) => return Ok(stream),
            }
        }
    }
}

impl PairingInbox {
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
        match self
            .resolve_review(review, channel, deadline, publish, confirm, commit)
            .await?
        {
            ReviewOutcome::Confirmed(value) => Ok(value),
            _ => Err(Failure::Unconfirmed.into()),
        }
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
        let (send, receive) = oneshot::channel();
        let id = review.id().to_owned();
        {
            let mut pending = self.pending.lock().map_err(|_| Failure::Unconfirmed)?;
            if pending.len() >= self.limit || pending.contains_key(&id) {
                return Err(Failure::Unconfirmed.into());
            }
            pending.insert(id.clone(), Some(send));
        }
        let _registration = Registration { inbox: self, id };
        // Publication is timed at enqueue, not when the host returns to this task.
        if Instant::now() >= deadline || !publish(&review, deadline)? {
            return Ok(ReviewOutcome::ExpiredBeforePublication);
        }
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

    /// An old or duplicate answer cannot take the next connection's slot.
    pub async fn submit(&self, decision: Decision) -> Result<(), Error> {
        let send = self
            .pending
            .lock()
            .map_err(|_| Failure::Unconfirmed)?
            .get_mut(&decision.pairing_id)
            .and_then(Option::take)
            .ok_or(Failure::Unconfirmed)?;
        let (result, receive) = oneshot::channel();
        send.send(Submission { decision, result })
            .map_err(|_| Failure::Unconfirmed)?;
        receive.await.map_err(|_| Failure::Unconfirmed)?
    }
}
