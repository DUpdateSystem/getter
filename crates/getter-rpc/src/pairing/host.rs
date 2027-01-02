//! The local caller owns the runtime. Neither a peer nor a JSON parameter selects a transport.
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::transport::{authenticate_with, Admitted, Endpoint, Identity, Socket};
use super::{
    queue::SavedHandler,
    session::{PeerSessionEnd, PeerSessions},
    Contact, PairingInbox, SavedPeer, SavedSchedule,
};
use getter_operations::local_settings::{
    grants::{PeerSession, PermissionSnapshot},
    pairing::{Action, Failure, Prompt, Review, Target},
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
    io::{AsyncRead, AsyncWrite},
    runtime::{Handle, Runtime},
    sync::{oneshot, Notify},
    task::{JoinHandle, JoinSet},
    time::{timeout_at, Instant},
};

pub enum PairingReply {
    Review(Prompt, Instant),
    Paired,
}

impl PairingReply {
    pub fn into_json(self) -> serde_json::Value {
        match self {
            Self::Review(prompt, deadline) => serde_json::json!({
                "pairing":prompt,
                "remaining_ms":deadline.saturating_duration_since(Instant::now()).as_millis().min(u64::MAX as u128) as u64,
            }),
            Self::Paired => serde_json::json!({"paired":true}),
        }
    }
}

type Answer = oneshot::Sender<Result<PairingReply, Error>>;
type Owner = Pin<Box<dyn Future<Output = ()> + Send>>;
type Connect = dyn Fn(Target, Answer) -> Owner + Send + Sync;

/// A profile-local, synchronous entry point. Invoke outside Tokio with the time driver enabled.
/// An embedded host needs a continuously driven runtime; a CLI can drive a current-thread
/// runtime during one command.
pub struct LocalHost {
    pub(crate) contacts: Arc<Contacts>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    identity: Identity,
    runtime: Runtime,
}

// IPC tasks can share the slots, but never own or drop the runtime that drives them.
pub(crate) struct Contacts {
    dir: PathBuf,
    pub(crate) inbox: Arc<PairingInbox>,
    sessions: Arc<PeerSessions>,
    network_wake: Arc<Notify>,
    connect: Box<Connect>,
    owners: Mutex<Option<JoinSet<()>>>,
    saved_queue: Mutex<Option<JoinHandle<()>>>,
    limit: usize,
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
                if let Some((stream, peer)) =
                    admit(&dir, &address, &inbox, reply, contact, false).await
                {
                    tokio::select! {
                        biased;
                        _ = peer.unpair_watch().cancelled() => (),
                        _ = async move { serve(stream, peer).await } => (),
                    }
                }
            })
        };
        Self {
            contacts: Arc::new(Contacts {
                dir: dir.to_owned(),
                inbox,
                sessions: Arc::new(PeerSessions::default()),
                network_wake: Arc::new(Notify::new()),
                connect: Box::new(connect),
                owners: Mutex::new(Some(JoinSet::new())),
                saved_queue: Mutex::new(None),
                limit,
            }),
            #[cfg(target_os = "linux")]
            identity: Identity::Linux,
            #[cfg(target_os = "android")]
            identity: Identity::Unavailable,
            runtime,
        }
    }

    /// Both directions use the same protected identity. The caller supplies connected
    /// streams and a continuously driven multi-thread runtime, never a listening address.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn protected<S, D, F>(
        dir: &Path,
        runtime: Runtime,
        limit: NonZeroUsize,
        dial_timeout: Duration,
        vault: Arc<dyn getter_operations::local_settings::KeyProtector>,
        dial: impl Fn(String) -> D + Send + Sync + 'static,
        serve: impl Fn(Admitted) -> F + Send + Sync + 'static,
    ) -> Self
    where
        S: Socket + 'static,
        D: Future<Output = Result<S, Error>> + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let identity = Identity::Protected(vault);
        let outbound = identity.clone();
        let mut host = Self::new(
            dir,
            runtime,
            limit,
            dial_timeout,
            move |dir, target| {
                let connect = dial(target.address.clone());
                let identity = outbound.clone();
                async move {
                    authenticate_with(&identity, &dir, Endpoint::Dial(target), connect.await?).await
                }
            },
            move |stream, peer| serve((stream, peer)),
        );
        host.identity = identity;
        host
    }

    /// Take this handle before passing the host to the desktop core or embedded bridge.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn incoming(&self) -> Incoming {
        Incoming {
            identity: self.identity.clone(),
            contacts: Arc::downgrade(&self.contacts),
            runtime: self.runtime.handle().clone(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.contacts.dir
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// Host-owned bounded Karet peer session pool and per-peer `PermissionSync` table.
    pub fn sessions(&self) -> Arc<PeerSessions> {
        self.contacts.sessions.clone()
    }

    /// Read the current advisory remote permission snapshot for an active peer session.
    /// Never consult this for local authorization.
    pub fn remote_permissions(
        &self,
        peer: &PeerSession,
    ) -> Result<Option<PermissionSnapshot>, Error> {
        self.contacts.sessions.remote_permissions(peer)
    }

    /// Serve an authenticated stream with lightweight `heartbeat` and `PermissionSync`
    /// refresh on separate schedules until disconnect, unpair, or heartbeat failure.
    pub async fn serve_session<S>(&self, stream: S, peer: Arc<PeerSession>) -> PeerSessionEnd
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.contacts.sessions.serve(stream, peer).await
    }

    /// Signal OS/host network recovery so any opt-in `SavedQueue` retries waiting
    /// offline registered peers early without scanning or duplicating in-flight dials.
    pub fn notify_network_recovered(&self) {
        self.contacts.network_wake.notify_one();
    }

    /// Opt-in background 30s retry queue for registered offline peers (including migrated
    /// and force-saved seeds). Off by default; never started by short-lived CLI commands
    /// or default daemon startup.
    pub fn start_saved_queue<S, D, C, F>(
        &self,
        dial_timeout: Duration,
        dial: impl Fn(PathBuf, Target) -> D + Send + Sync + 'static,
        publish: impl Fn(&Review, Instant) -> Result<bool, Error> + Send + Sync + 'static,
        serve: impl Fn(S, Arc<PeerSession>) -> F + Send + Sync + 'static,
    ) -> Result<(), Error>
    where
        S: Send + 'static,
        D: Future<Output = Result<Contact<(S, Arc<PeerSession>), C>, Error>> + Send + 'static,
        C: Future<Output = Result<(S, Arc<PeerSession>), Error>> + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Failure::Unconfirmed.into());
        }
        let mut slot = self
            .contacts
            .saved_queue
            .lock()
            .map_err(|_| Failure::Unconfirmed)?;
        if slot.is_some()
            || self
                .contacts
                .owners
                .lock()
                .map_err(|_| Failure::Unconfirmed)?
                .is_none()
        {
            return Err(Failure::Unconfirmed.into());
        }

        struct HostSavedHandler<S, D, C, F> {
            dir: PathBuf,
            dial_timeout: Duration,
            dial: Arc<dyn Fn(PathBuf, Target) -> D + Send + Sync>,
            publish: Arc<dyn Fn(&Review, Instant) -> Result<bool, Error> + Send + Sync>,
            serve: Arc<dyn Fn(S, Arc<PeerSession>) -> F + Send + Sync>,
            _marker: std::marker::PhantomData<fn() -> C>,
        }

        impl<S, D, C, F> SavedHandler for HostSavedHandler<S, D, C, F>
        where
            S: Send + 'static,
            D: Future<Output = Result<Contact<(S, Arc<PeerSession>), C>, Error>> + Send + 'static,
            C: Future<Output = Result<(S, Arc<PeerSession>), Error>> + Send + 'static,
            F: Future<Output = ()> + Send + 'static,
        {
            async fn serve(&mut self, peer: SavedPeer<'_>) -> Result<Option<SavedSchedule>, Error> {
                let dir = self.dir.clone();
                let dial = self.dial.clone();
                let publish = self.publish.clone();
                let serve = self.serve.clone();
                peer.run_turn(
                    self.dial_timeout,
                    move |target| dial(dir.clone(), target),
                    move |review, deadline| publish(review, deadline),
                    |(_, session): &(S, Arc<PeerSession>), permissions| {
                        session.admit_saved(permissions)
                    },
                    move |(stream, session), _| {
                        let serve = serve.clone();
                        async move {
                            serve(stream, session).await;
                            Ok(())
                        }
                    },
                )
                .await
            }

            fn stopped(self, _error: Error) {}
        }

        let dir = self.contacts.dir.clone();
        let dial: Arc<dyn Fn(PathBuf, Target) -> D + Send + Sync> = Arc::new(dial);
        let publish: Arc<dyn Fn(&Review, Instant) -> Result<bool, Error> + Send + Sync> =
            Arc::new(publish);
        let serve: Arc<dyn Fn(S, Arc<PeerSession>) -> F + Send + Sync> = Arc::new(serve);
        let make_handler = move |_key: &str| HostSavedHandler {
            dir: dir.clone(),
            dial_timeout,
            dial: dial.clone(),
            publish: publish.clone(),
            serve: serve.clone(),
            _marker: std::marker::PhantomData,
        };

        let queue = self.runtime.block_on(
            self.contacts
                .inbox
                .saved_queue(&self.contacts.dir, make_handler.clone()),
        )?;
        let queue = queue.with_network_wake(self.contacts.network_wake.clone());
        let handle = self.runtime.spawn(async move {
            let _ = queue.run_watching(make_handler, |_| {}).await;
        });
        *slot = Some(handle);
        Ok(())
    }

    pub fn contact(&self, dir: &Path, action: Action) -> Result<PairingReply, Error> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Failure::Unconfirmed.into());
        }
        self.runtime.block_on(self.contacts.contact(dir, action))
    }

    /// The sole lifecycle owner calls this synchronously, outside Tokio, before dropping the host.
    /// Stop accepting actions, cancel contacts and wait for their drops. Do not call concurrently:
    /// only the caller that takes the task set waits for shutdown.
    pub fn stop(&self) {
        self.runtime.block_on(self.contacts.stop());
    }
}

/// A trusted native caller supplies an existing stream. No socket is opened here.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Clone)]
pub struct Incoming {
    identity: Identity,
    contacts: std::sync::Weak<Contacts>,
    runtime: Handle,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Incoming {
    /// Return the prompt to the local operator, not the remote peer. Only a local decision
    /// on this host can release the original stream to `serve` on first contact.
    pub async fn accept<F: Future<Output = ()> + Send + 'static>(
        &self,
        source: std::net::SocketAddr,
        socket: impl Socket + 'static,
        serve: impl FnOnce(Admitted) -> F + Send + 'static,
    ) -> Result<PairingReply, Error> {
        let identity = self.identity.clone();
        let contacts = self.contacts.upgrade().ok_or(Failure::Unconfirmed)?;
        contacts
            .start(&self.runtime, |reply| {
                let dir = contacts.dir.clone();
                let inbox = contacts.inbox.clone();
                Box::pin(async move {
                    let contact =
                        authenticate_with(&identity, &dir, Endpoint::Incoming(source), socket)
                            .await;
                    if let Some(connection) =
                        admit(&dir, &source.to_string(), &inbox, reply, contact, true).await
                    {
                        tokio::select! {
                            biased;
                            _ = connection.1.unpair_watch().cancelled() => (),
                            _ = async move { serve(connection).await } => (),
                        }
                    }
                })
            })
            .await
    }
}

async fn admit<S, C>(
    dir: &Path,
    address: &str,
    inbox: &PairingInbox,
    reply: Answer,
    contact: Result<Contact<(S, Arc<PeerSession>), C>, Error>,
    incoming: bool,
) -> Option<(S, Arc<PeerSession>)>
where
    C: Future<Output = Result<(S, Arc<PeerSession>), Error>>,
{
    match contact {
        Err(error) => {
            let _ = reply.send(Err(error));
            None
        }
        Ok(Contact::Bound((stream, peer))) => {
            if let Err(error) = peer.admit_dial(dir, address, None) {
                let _ = reply.send(Err(error));
                return None;
            }
            reply.send(Ok(PairingReply::Paired)).ok()?;
            Some((stream, peer))
        }
        Ok(Contact::First {
            review,
            channel,
            deadline,
            confirm,
        }) => {
            if review.prompt().address != address {
                return None;
            }
            let slot = inbox.begin(*review, channel, deadline).ok()?;
            let prompt = slot.prompt().clone();
            if Instant::now() >= deadline {
                return None;
            }
            reply
                .send(Ok(PairingReply::Review(prompt.clone(), deadline)))
                .ok()?;
            if incoming {
                slot.announce_incoming();
            }
            slot.finish(confirm, |(_, peer), permissions| {
                peer.admit_dial(dir, address, Some((&prompt, permissions)))
            })
            .await
            .ok()
        }
    }
}

impl Contacts {
    pub(crate) async fn contact(&self, dir: &Path, action: Action) -> Result<PairingReply, Error> {
        if dir != self.dir {
            return Err(Failure::Unconfirmed.into());
        }
        let target = match action {
            Action::Connect(target) => target,
            Action::Decide(decision) => {
                if self
                    .owners
                    .lock()
                    .map_err(|_| Failure::Unconfirmed)?
                    .is_none()
                {
                    return Err(Failure::Unconfirmed.into());
                }
                self.inbox.submit(decision).await?;
                return Ok(PairingReply::Paired);
            }
        };
        self.start(&Handle::current(), |reply| (self.connect)(target, reply))
            .await
    }

    async fn start(
        &self,
        runtime: &Handle,
        build: impl FnOnce(Answer) -> Owner,
    ) -> Result<PairingReply, Error> {
        let (tx, answer) = oneshot::channel();
        {
            let mut owners = self.owners.lock().map_err(|_| Failure::Unconfirmed)?;
            let active = owners.as_mut().ok_or(Failure::Unconfirmed)?;
            while active.try_join_next().is_some() {}
            if active.len() >= self.limit {
                return Err(Failure::Unconfirmed.into());
            }
            active.spawn_on(build(tx), runtime);
        }
        answer.await.map_err(|_| Failure::Unconfirmed)?
    }

    pub(crate) async fn stop(&self) {
        let queue = self
            .saved_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = queue {
            handle.abort();
            let _ = handle.await;
        }
        let tasks = self.owners.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut tasks) = tasks {
            tasks.shutdown().await;
        }
    }
}
