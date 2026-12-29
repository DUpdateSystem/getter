//! One inbox per local Getter runtime. Not part of the TCP method dispatcher.
use getter_operations::local_settings::{
    pairing::{Decision, Failure, Review, Target},
    Error,
};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    path::Path,
    sync::Mutex,
    time::Duration,
};
use tokio::{
    sync::oneshot,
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
    dialing: Mutex<HashSet<String>>,
}

struct SavedAttempt<'a> {
    inbox: &'a PairingInbox,
    key: &'a str,
}

impl Drop for SavedAttempt<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.inbox.dialing.lock() {
            active.remove(self.key);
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
            dialing: Mutex::default(),
        }
    }

    /// Follow one saved key until the host gets its authenticated stream or a terminal error.
    /// `publish` returns true only if it enqueued the review before the supplied deadline.
    /// Dropping this future stops both retry and confirmation. No background service is started.
    pub async fn connect_saved<T, D, C, F>(
        &self,
        dir: &Path,
        key: &str,
        dial_limit: Duration,
        mut dial: impl FnMut(Target) -> D,
        mut publish: impl FnMut(&Review, Instant) -> Result<bool, Error>,
    ) -> Result<T, Error>
    where
        D: Future<Output = Result<Contact<T, C>, Error>>,
        C: FnOnce(Vec<String>) -> F,
        F: Future<Output = Result<T, Error>>,
    {
        {
            let mut active = self.dialing.lock().map_err(|_| Failure::Unconfirmed)?;
            if active.len() >= self.limit || !active.insert(key.to_owned()) {
                return Err(Failure::Unconfirmed.into());
            }
        }
        let _attempt = SavedAttempt { inbox: self, key };
        let mut next = Instant::now() + OFFLINE_RETRY;
        let mut notify = true;
        loop {
            sleep_until(next).await;
            let target = Target::saved(dir, key)?;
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
                Contact::Bound(stream) => return Ok(stream),
                Contact::First {
                    review,
                    channel,
                    deadline,
                    confirm,
                } if notify => (review, channel, deadline, confirm),
                Contact::First { .. } => continue,
            };
            match self
                .resolve_review(*review, channel, deadline, &mut publish, confirm)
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

    /// Publish once, after registration. Keep the slot through mutual confirmation.
    /// After preparing the event, check the supplied deadline at enqueue and report success.
    pub async fn resolve<T, F: Future<Output = Result<T, Error>>>(
        &self,
        review: Review,
        channel: [u8; 32],
        deadline: Instant,
        publish: impl FnOnce(&Review, Instant) -> Result<bool, Error>,
        confirm: impl FnOnce(Vec<String>) -> F,
    ) -> Result<T, Error> {
        match self
            .resolve_review(review, channel, deadline, publish, confirm)
            .await?
        {
            ReviewOutcome::Confirmed(value) => Ok(value),
            _ => Err(Failure::Unconfirmed.into()),
        }
    }

    async fn resolve_review<T, F: Future<Output = Result<T, Error>>>(
        &self,
        review: Review,
        channel: [u8; 32],
        deadline: Instant,
        publish: impl FnOnce(&Review, Instant) -> Result<bool, Error>,
        confirm: impl FnOnce(Vec<String>) -> F,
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
                result = confirm(permissions) => {
                    if Instant::now() >= deadline { Err(Failure::Unconfirmed.into()) } else { result }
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
