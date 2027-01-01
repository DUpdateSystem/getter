//! The local caller owns the runtime. Neither a peer nor a JSON parameter selects a transport.
use super::{Contact, PairingInbox};
use getter_operations::local_settings::{
    grants::PeerSession,
    pairing::{Action, Failure, Prompt, Target},
    Error,
};
use std::{
    future::Future,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    runtime::Runtime,
    sync::oneshot,
    task::JoinSet,
    time::{timeout_at, Instant},
};

pub enum PairingReply {
    Review(Prompt, Instant),
    Paired,
}

type Answer = oneshot::Sender<Result<PairingReply, Error>>;
type Owner = Pin<Box<dyn Future<Output = ()> + Send>>;
type Connect = dyn Fn(Target, Answer) -> Owner + Send + Sync;

/// A profile-local, synchronous entry point. Invoke outside Tokio with the time driver enabled.
/// An embedded host needs a continuously driven runtime; a CLI can drive a current-thread
/// runtime during one command.
pub struct LocalHost {
    dir: PathBuf,
    inbox: Arc<PairingInbox>,
    connect: Box<Connect>,
    owners: Mutex<Option<JoinSet<()>>>,
    limit: usize,
    runtime: Runtime,
}

impl LocalHost {
    /// The trusted dialer must check both keys and the binding on this exact stream, without
    /// committing the selection. The serving future must own the stream until disconnection.
    pub fn new<S, D, C, F>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        dial: impl Fn(PathBuf, Target) -> D + Send + Sync + 'static,
        serve: impl Fn(S, Arc<PeerSession>) -> F + Send + Sync + 'static,
    ) -> Self
    where
        S: Send + 'static,
        D: Future<Output = Result<Contact<(S, Arc<PeerSession>), C>, Error>> + Send + 'static,
        C: Future<Output = Result<(S, Arc<PeerSession>), Error>> + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let limit = limit.get();
        let inbox = Arc::new(PairingInbox::new(limit));
        let pending = inbox.clone();
        let profile = dir.to_owned();
        let dial = Arc::new(dial);
        let serve = Arc::new(serve);
        let connect = move |target: Target, reply: Answer| -> Owner {
            let (dir, inbox, dial, serve) = (
                profile.clone(),
                pending.clone(),
                dial.clone(),
                serve.clone(),
            );
            let until = Instant::now().checked_add(dial_timeout);
            Box::pin(async move {
                let Some(until) = until else {
                    return;
                };
                let address = target.address.clone();
                let Ok(contact) = timeout_at(until, dial(dir.clone(), target)).await else {
                    return;
                };
                // A ready future can win the timer at the exact deadline. Do not commit it.
                if Instant::now() >= until {
                    return;
                }
                let (stream, peer) = match contact {
                    Err(error) => {
                        let _ = reply.send(Err(error));
                        return;
                    }
                    Ok(Contact::Bound((stream, peer))) => {
                        if let Err(error) = peer.admit_dial(&dir, &address, None) {
                            let _ = reply.send(Err(error));
                            return;
                        }
                        if reply.send(Ok(PairingReply::Paired)).is_err() {
                            return;
                        }
                        (stream, peer)
                    }
                    Ok(Contact::First {
                        review,
                        channel,
                        deadline,
                        confirm,
                    }) => {
                        if review.prompt().address != address {
                            return;
                        }
                        let Ok(slot) = inbox.begin(*review, channel, deadline) else {
                            return;
                        };
                        let prompt = slot.prompt().clone();
                        if Instant::now() >= deadline
                            || reply
                                .send(Ok(PairingReply::Review(prompt.clone(), deadline)))
                                .is_err()
                        {
                            return;
                        }
                        let admitted = slot
                            .finish(confirm, |(_, peer), permissions| {
                                peer.admit_dial(&dir, &address, Some((&prompt, permissions)))
                            })
                            .await;
                        let Ok(connection) = admitted else {
                            return;
                        };
                        connection
                    }
                };
                serve(stream, peer).await;
            })
        };
        Self {
            dir: dir.to_owned(),
            inbox,
            connect: Box::new(connect),
            owners: Mutex::new(Some(JoinSet::new())),
            limit,
            runtime,
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.dir
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    pub fn contact(&self, dir: &Path, action: Action) -> Result<PairingReply, Error> {
        if dir != self.dir || tokio::runtime::Handle::try_current().is_ok() {
            return Err(Failure::Unconfirmed.into());
        }
        let answer = {
            let mut owners = self.owners.lock().map_err(|_| Failure::Unconfirmed)?;
            let active = owners.as_mut().ok_or(Failure::Unconfirmed)?;
            while active.try_join_next().is_some() {}
            match action {
                Action::Connect(target) => {
                    if active.len() >= self.limit {
                        return Err(Failure::Unconfirmed.into());
                    }
                    let (tx, rx) = oneshot::channel();
                    active.spawn_on((self.connect)(target, tx), self.runtime.handle());
                    rx
                }
                Action::Decide(decision) => {
                    drop(owners);
                    self.runtime.block_on(self.inbox.submit(decision))?;
                    return Ok(PairingReply::Paired);
                }
            }
        };
        self.runtime
            .block_on(answer)
            .map_err(|_| Failure::Unconfirmed)?
    }

    /// The sole lifecycle owner calls this synchronously, outside Tokio, before dropping the host.
    /// Stop accepting actions, cancel contacts and wait for their drops. Do not call concurrently:
    /// only the caller that takes the task set waits for shutdown.
    pub fn stop(&self) {
        let tasks = self.owners.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut tasks) = tasks {
            self.runtime.block_on(tasks.shutdown());
        }
    }
}
