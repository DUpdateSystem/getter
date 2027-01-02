//! A single local host contacts only the reopened registry. Other sockets are fixtures.
use super::*;
use getter_operations::local_settings::grants::SavedBinding;
use getter_rpc::pairing::SavedHandler;
use peer_session_check::{CALLS, SESSIONS};
use std::num::NonZeroUsize;
use tokio::sync::oneshot;

const OWNERS: usize = SESSIONS + 1;
const DIALS: usize = 2;
const REFUSALS: usize = OWNERS + 1;
const WAIT: Duration = Duration::from_secs(5);

struct Endpoint {
    host: Arc<Host>,
    updates: mpsc::Sender<Update>,
    sync: Option<GrantSync>,
}

impl SavedHandler for Endpoint {
    async fn serve(&mut self, peer: SavedPeer<'_>) -> Result<Option<SavedSchedule>, SettingsError> {
        let post = |event| self.updates.try_send(event).is_ok();
        self.host.serve(peer, &mut self.sync, &post, true).await
    }

    fn stopped(self, error: SettingsError) {
        let _ = self.updates.try_send(Update::Stopped(error));
    }
}

impl Host {
    async fn run(self: Arc<Self>, ready: oneshot::Sender<Vec<mpsc::Receiver<Update>>>) {
        let mut feeds = Vec::new();
        let queue = self
            .inbox
            .saved_queue(self.inventory.data_dir(), |_| {
                let (updates, rx) = mpsc::channel(8);
                feeds.push(rx);
                Endpoint {
                    host: self.clone(),
                    updates,
                    sync: None,
                }
            })
            .await
            .unwrap();
        let _ = ready.send(feeds);
        queue.run().await.unwrap();
    }
}

async fn next(rx: &mut mpsc::Receiver<Update>) -> Update {
    timeout(WAIT, rx.recv())
        .await
        .unwrap()
        .expect("saved owner stopped")
}

async fn available(pool: &Pool, sessions: usize) {
    timeout(WAIT, async {
        while pool.available() != (sessions, CALLS) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session or call slots were not returned");
}

fn occupy(pool: &Pool, count: usize) -> Vec<(Session, tokio::io::DuplexStream)> {
    (0..count)
        .map(|_| {
            let (x, y) = duplex(1024);
            (pool.open(x, |_, _| async { unreachable!() }).unwrap(), y)
        })
        .collect()
}

async fn start_queue(
    host: Arc<Host>,
    watching: bool,
) -> (
    tokio::task::JoinHandle<Result<(), tokio::task::JoinError>>,
    mpsc::Receiver<(String, mpsc::Receiver<Update>)>,
) {
    let inbox = host.inbox.clone();
    let dir = host.inventory.data_dir().to_owned();
    let (created, feeds) = mpsc::channel(8);
    let factory = move |key: &str| {
        let (updates, rx) = mpsc::channel(8);
        created.try_send((key.to_owned(), rx)).unwrap();
        Endpoint {
            host: host.clone(),
            updates,
            sync: None,
        }
    };
    let queue = inbox.saved_queue(&dir, factory.clone()).await.unwrap();
    let worker = if watching {
        tokio::spawn(queue.run_watching(factory, |error| panic!("{error}")))
    } else {
        tokio::spawn(queue.run())
    };
    tokio::task::yield_now().await;
    (worker, feeds)
}

#[tokio::test]
async fn an_idle_queue_contacts_new_cli_seeds_on_the_next_check() {
    let (local, remote) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(local.path())),
        local: identity(),
        inbox: Arc::new(PairingInbox::new(2)),
        pool: Pool::default(),
    });
    let inbox = host.inbox.clone();
    let (worker, mut feeds) = start_queue(host, true).await;
    let listener = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let saved = getter(local.path(), &["peer", "add", &address, "--force"]);
    let key = saved["data"]["peers"][0]["key"].as_str().unwrap();
    elapse(RETRY - Duration::from_secs(1)).await;
    assert!(feeds.try_recv().is_err());
    elapse(Duration::from_secs(1)).await;
    let (selected, mut rx) = timeout(WAIT, feeds.recv())
        .await
        .expect("missed new seed")
        .expect("empty queue exited");
    assert_eq!(selected, key);
    let a = identity();
    let Admission::First(left) = timeout(WAIT, incoming(&listener, remote.path(), a.clone()))
        .await
        .unwrap()
    else {
        panic!("new seed skipped review")
    };
    let Update::Prompt(event) = next(&mut rx).await else {
        panic!("no prompt")
    };
    assert_eq!(event["pairing"]["address"], address);
    assert_eq!(left.policy.revision().unwrap(), None);
    let cancelled = Decision {
        pairing_id: event["pairing"]["pairing_id"].as_str().unwrap().into(),
        peer_fingerprint: None,
        permissions: None,
    };
    assert!(matches!(
        inbox.submit(cancelled).await,
        Err(SettingsError::Pairing(Failure::Cancelled))
    ));
    assert!(matches!(
        next(&mut rx).await,
        Update::Stopped(SettingsError::Pairing(Failure::Cancelled))
    ));
    drop(left);
    elapse(RETRY * 5).await;
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
    assert!(
        feeds.try_recv().is_err(),
        "a refresh revived a cancelled contact"
    );

    let second = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let replacement = second.local_addr().unwrap().to_string();
    getter(local.path(), &["peer", "edit", key, &replacement]);
    elapse(RETRY).await;
    let (edited, mut updates) = timeout(WAIT, feeds.recv())
        .await
        .expect("edited seed stayed cancelled")
        .unwrap();
    assert_eq!(edited, key);
    let Admission::First(offer) = timeout(WAIT, incoming(&second, remote.path(), a.clone()))
        .await
        .unwrap()
    else {
        panic!("edit skipped review")
    };
    let Update::Prompt(new) = next(&mut updates).await else {
        panic!("corrected address did not prompt")
    };
    assert_eq!(new["pairing"]["address"], replacement);
    assert_ne!(new["pairing"]["pairing_id"], event["pairing"]["pairing_id"]);
    assert!(timeout(Duration::ZERO, listener.accept()).await.is_err());
    getter(local.path(), &["peer", "remove", key]);
    let stale = Decision {
        pairing_id: new["pairing"]["pairing_id"].as_str().unwrap().into(),
        peer_fingerprint: Some(offer.review.prompt().local_fingerprint.clone()),
        permissions: Some(vec![]),
    };
    assert!(matches!(
        inbox.submit(stale).await,
        Err(SettingsError::Pairing(Failure::Unconfirmed))
    ));
    assert_eq!(offer.policy.revision().unwrap(), None);
    drop(offer);
    elapse(RETRY).await;
    assert!(timeout(Duration::from_millis(50), second.accept())
        .await
        .is_err());
    assert!(feeds.try_recv().is_err());
    let saved = getter(local.path(), &["peer", "add", &replacement, "--force"]);
    elapse(RETRY).await;
    let (again, mut updates) = timeout(WAIT, feeds.recv()).await.unwrap().unwrap();
    assert_ne!(again, key);
    assert_eq!(again, saved["data"]["peers"][0]["key"]);
    let Admission::First(offer) = timeout(WAIT, incoming(&second, remote.path(), a.clone()))
        .await
        .unwrap()
    else {
        panic!("re-added address skipped review")
    };
    let Update::Prompt(current) = next(&mut updates).await else {
        panic!("missing review")
    };
    // An edit during review must not inherit the decision for the old socket.
    getter(local.path(), &["peer", "edit", &again, &address]);
    elapse(RETRY).await;
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
    assert!(feeds.try_recv().is_err());
    assert!(matches!(
        inbox
            .submit(Decision {
                pairing_id: current["pairing"]["pairing_id"].as_str().unwrap().into(),
                peer_fingerprint: None,
                permissions: None,
            })
            .await,
        Err(SettingsError::Pairing(Failure::Cancelled))
    ));
    assert!(matches!(
        next(&mut updates).await,
        Update::Stopped(SettingsError::Pairing(Failure::Cancelled))
    ));
    drop(offer);
    elapse(RETRY).await;
    let (same, mut updates) = timeout(WAIT, feeds.recv()).await.unwrap().unwrap();
    assert_eq!(same, again);
    assert!(matches!(
        timeout(WAIT, incoming(&listener, remote.path(), a))
            .await
            .unwrap(),
        Admission::First(_)
    ));
    let Update::Prompt(after) = next(&mut updates).await else {
        panic!("edit during review was lost")
    };
    assert_eq!(after["pairing"]["address"], address);
    assert_ne!(
        after["pairing"]["pairing_id"],
        current["pairing"]["pairing_id"]
    );
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn cancelling_the_actual_edited_address_cannot_restart_it_on_refresh() {
    let (local, remote) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let previous = reserve("127.0.0.1:0".parse().unwrap());
    let previous_address = previous.local_addr().unwrap().to_string();
    let saved = getter(local.path(), &["peer", "add", &previous_address, "--force"]);
    let key = saved["data"]["peers"][0]["key"].as_str().unwrap();
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(local.path())),
        local: identity(),
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let (tx, mut rx) = mpsc::channel(3);
    let inbox = host.inbox.clone();
    let dir = host.inventory.data_dir().to_owned();
    let factory = move |_: &str| Endpoint {
        host: host.clone(),
        updates: tx.clone(),
        sync: None,
    };
    let queue = inbox.saved_queue(&dir, factory.clone()).await.unwrap();
    // The first saved turn is due before the first registry refresh.
    elapse(RETRY / 2).await;
    let listener = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    getter(local.path(), &["peer", "edit", key, &address]);
    let worker = tokio::spawn(queue.run_watching(factory, |e| panic!("{e}")));
    tokio::task::yield_now().await;
    elapse(RETRY / 2).await;
    let Admission::First(offer) = timeout(WAIT, incoming(&listener, remote.path(), identity()))
        .await
        .unwrap()
    else {
        panic!("expected first review")
    };
    let Update::Prompt(event) = next(&mut rx).await else {
        panic!("missing review")
    };
    assert_eq!(event["pairing"]["address"], address);
    assert!(matches!(
        inbox
            .submit(Decision {
                pairing_id: event["pairing"]["pairing_id"].as_str().unwrap().into(),
                peer_fingerprint: None,
                permissions: None,
            })
            .await,
        Err(SettingsError::Pairing(Failure::Cancelled))
    ));
    assert!(matches!(
        next(&mut rx).await,
        Update::Stopped(SettingsError::Pairing(Failure::Cancelled))
    ));
    drop(offer);
    for _ in 0..2 {
        elapse(RETRY).await;
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "the just-cancelled edited address was dialed again"
        );
    }
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn a_failed_refresh_preserves_the_waiter_until_the_registry_recovers() {
    use getter_storage::text_state::ConfigLock;
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let socket = reserve("127.0.0.1:0".parse().unwrap());
    let address = socket.local_addr().unwrap().to_string();
    getter(dir, &["peer", "add", &address, "--force"]);
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(dir)),
        local: identity(),
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let (updates, mut rx) = mpsc::channel(4);
    let queue = host
        .inbox
        .saved_queue(dir, |_| Endpoint {
            host: host.clone(),
            updates: updates.clone(),
            sync: None,
        })
        .await
        .unwrap();
    // The existing retry falls before the first full refresh.
    elapse(RETRY / 2).await;
    let (errors, mut reports) = mpsc::channel(2);
    let worker = tokio::spawn(queue.run_watching(
        |_| panic!("unchanged handler was replaced"),
        move |e| errors.try_send(e).unwrap(),
    ));
    tokio::task::yield_now().await;
    let path = dir.join("var/lib/getter/peer/seeds.json");
    let saved = std::fs::read(&path).unwrap();
    std::fs::write(&path, "{").unwrap();
    elapse(RETRY / 2).await;
    assert!(
        timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err(),
        "address selection lost the offline handler"
    );
    assert!(matches!(reports.try_recv(), Ok(SettingsError::Storage(_))));
    elapse(RETRY * 5).await;
    assert!(matches!(
        timeout(WAIT, reports.recv()).await.unwrap(),
        Some(SettingsError::Storage(_))
    ));
    assert!(
        timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err(),
        "failed scan lost the offline handler"
    );
    assert!(reports.try_recv().is_err());
    std::fs::write(&path, saved).unwrap();
    let lock = ConfigLock::acquire(dir.join("var/lib/getter/peer/.identity.lock")).unwrap();
    elapse(RETRY).await;
    assert!(timeout(Duration::from_millis(100), rx.recv())
        .await
        .is_err());
    assert!(reports.try_recv().is_err());
    drop(lock);
    elapse(RETRY).await;
    assert!(matches!(
        next(&mut rx).await,
        Update::Step(Event::DialFailed)
    ));
    assert!(rx.try_recv().is_err());
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn registry_refresh_keeps_the_online_stream_and_retries_only_current_addresses() {
    let (remote, local) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (identity(), identity());
    let bind = || reserve("127.0.0.1:0".parse().unwrap());
    let (first, alternate) = (bind().listen(1).unwrap(), bind().listen(1).unwrap());
    let (subscriber, origin) =
        pair_addresses(remote.path(), &a, local.path(), &b, &first, &alternate).await;
    subscriber.set_inventory_subscription(true).unwrap();
    origin
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(local.path())),
        local: b,
        inbox: Arc::new(PairingInbox::new(2)),
        pool: Pool::default(),
    });
    let published = inventory::capture(local.path(), &host.inventory).await;
    assert!(published.apps().is_empty());
    let (worker, mut feeds) = start_queue(host.clone(), true).await;
    let (key, mut online) = timeout(WAIT, feeds.recv()).await.unwrap().unwrap();
    elapse(RETRY).await;
    let Admission::Bound(stream, policy) = timeout(WAIT, incoming(&first, remote.path(), a))
        .await
        .unwrap()
    else {
        panic!("unexpected prompt")
    };
    let accepting = Arc::new(InventoryRuntime::new(remote.path()));
    let mut passive = GrantSync::with_inventory(&policy, accepting.clone());
    let _session = passive.open(&Pool::default(), stream, policy);
    assert!(passive.refreshed().await.unwrap());
    assert_eq!(passive.online_result().await, Reconciliation::Stored);
    let mut cache = getter_storage::CacheDb::open(remote.path().join("cache.db")).unwrap();
    let id = local_node_id(local.path()).unwrap().to_string();
    let saved = subscriber
        .inventory_for(&mut cache, &id)
        .unwrap()
        .cached()
        .unwrap()
        .unwrap();
    assert_eq!(saved.root, published.root());
    assert!(saved.apps.is_empty());
    assert!(matches!(
        next(&mut online).await,
        Update::Step(Event::Connected)
    ));
    assert!(matches!(next(&mut online).await, Update::Grant(_)));

    let socket = bind();
    let address = socket.local_addr().unwrap().to_string();
    let listed = getter(local.path(), &["peer", "remove", &key]);
    assert_ne!(listed["data"]["peers"][0]["key"], key);
    let import = serde_json::from_value(json!({"action":"peer_list", "legacy":[
        {"name":"fix me", "endpoint":"broken"}
    ]}))
    .unwrap();
    let pending = getter_operations::local_settings::execute(local.path(), import).unwrap();
    let seed = pending["peers"][0]["key"].as_str().unwrap();
    getter(local.path(), &["peer", "edit", seed, &address]);
    elapse(RETRY * 5).await;
    let (selected, mut offline) = timeout(WAIT, feeds.recv()).await.unwrap().unwrap();
    assert_eq!(selected, seed);
    assert!(matches!(
        next(&mut offline).await,
        Update::Step(Event::DialFailed)
    ));
    assert!(matches!(next(&mut online).await, Update::Step(Event::Pong)));
    let old = socket.listen(1).unwrap();
    let edited = bind();
    let new_address = edited.local_addr().unwrap().to_string();
    getter(local.path(), &["peer", "edit", seed, &new_address]);
    elapse(RETRY).await;
    assert!(matches!(
        next(&mut offline).await,
        Update::Step(Event::DialFailed)
    ));
    assert!(matches!(next(&mut online).await, Update::Step(Event::Pong)));
    getter(local.path(), &["peer", "remove", seed]);
    let removed = edited.listen(1).unwrap();
    elapse(RETRY).await;
    assert!(matches!(next(&mut online).await, Update::Step(Event::Pong)));
    assert!(timeout(WAIT, offline.recv()).await.unwrap().is_none());
    for listener in [&first, &alternate, &old, &removed] {
        assert!(timeout(Duration::ZERO, listener.accept()).await.is_err());
    }
    assert!(feeds.try_recv().is_err());
    assert_eq!(host.pool.available(), (SESSIONS - 1, CALLS));

    // The accepting end has no saved queue. A bad setting must not strand its idle link.
    let interval = remote
        .path()
        .join("var/lib/getter/peer/reconcile-seconds.json");
    std::fs::write(interval, "broken").unwrap();
    elapse(Duration::from_secs(30)).await;
    assert!(matches!(next(&mut online).await, Update::Step(Event::Pong)));
    let results = passive.online.as_mut().unwrap();
    assert!(matches!(
        timeout(WAIT, results.recv()).await.unwrap(),
        Some(Err(SettingsError::Storage(_)))
    ));
    getter(
        remote.path(),
        &["config", "peer-reconcile", "--seconds", "120"],
    );
    elapse(Duration::from_secs(30)).await;
    assert!(matches!(next(&mut online).await, Update::Step(Event::Pong)));
    assert!(results.try_recv().is_err());
    elapse(Duration::from_secs(120)).await;
    assert!(matches!(next(&mut online).await, Update::Step(Event::Pong)));
    assert_eq!(passive.online_result().await, Reconciliation::Current);
    assert_eq!(passive.hints.load(Ordering::Relaxed), 0);

    // Recovery on the accepting end still requires a fresh grant at the origin.
    origin
        .replace_permissions(2, vec!["inventory".into()])
        .unwrap();
    accepting.network_restored();
    assert!(matches!(
        timeout(WAIT, passive.online.as_mut().unwrap().recv()).await.unwrap(),
        Some(Err(SettingsError::Storage(reason))) if reason.contains("-32003")
    ));
    assert_eq!(
        subscriber
            .inventory_for(&mut cache, &id)
            .unwrap()
            .cached()
            .unwrap(),
        Some(saved)
    );
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    available(&host.pool, SESSIONS).await;
}

#[tokio::test]
async fn a_saved_subscriber_checks_once_on_each_authenticated_reconnect() {
    let ((remote, a), (local, b)) = (host_node(), host_node());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, alternate) = (listen(), listen());
    let (origin, subscriber) =
        pair_addresses(remote.path(), &a, local.path(), &b, &first, &alternate).await;
    origin
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    subscriber.set_inventory_subscription(true).unwrap();
    let runtime = Arc::new(InventoryRuntime::new(remote.path()));
    let published = inventory::capture(remote.path(), &runtime).await;
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(local.path())),
        local: b,
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let address = first.local_addr().unwrap();
    drop(first);
    let offline = reserve(address);
    let (worker, mut feeds) = start_queue(host.clone(), true).await;
    let (_, mut events) = feeds.recv().await.unwrap();
    elapse(RETRY).await;
    assert!(matches!(
        next(&mut events).await,
        Update::Step(Event::DialFailed)
    ));
    let first = offline.listen(1).unwrap();
    for (expected, heads, blocks) in [
        (Some(Reconciliation::Stored), 2, 1),
        (Some(Reconciliation::Current), 1, 0),
        (None, 0, 0),
    ] {
        if expected.is_none() {
            subscriber.set_inventory_subscription(false).unwrap();
        }
        elapse(RETRY).await;
        let admission = timeout(WAIT, async {
            tokio::select! {
                result = incoming(&first, remote.path(), a.clone()) => result,
                result = incoming(&alternate, remote.path(), a.clone()) => result,
            }
        })
        .await
        .unwrap();
        let Admission::Bound(stream, policy) = admission else {
            panic!("unexpected review")
        };
        let mut passive = GrantSync::with_inventory(&policy, runtime.clone());
        let session = passive.open(&Pool::default(), stream, policy);
        assert!(matches!(
            next(&mut events).await,
            Update::Step(Event::Connected)
        ));
        let mut grant = false;
        let mut result = None;
        while !grant || (expected.is_some() && result.is_none()) {
            match next(&mut events).await {
                Update::Grant(_) => grant = true,
                Update::Inventory(outcome) => result = Some(outcome.unwrap()),
                _ => panic!("unexpected saved-owner event"),
            }
        }
        assert_eq!(result, expected);
        elapse(HEARTBEAT).await;
        assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
        assert_eq!(passive.heads.load(Ordering::Relaxed), heads);
        assert_eq!(passive.inventory_reads.load(Ordering::Relaxed), blocks);
        drop(session);
        elapse(HEARTBEAT).await;
        assert!(matches!(
            next(&mut events).await,
            Update::Step(Event::Disconnected)
        ));
    }
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    available(&host.pool, SESSIONS).await;
    let id = local_node_id(remote.path()).unwrap().to_string();
    let mut cache = getter_storage::CacheDb::open(local.path().join("cache.db")).unwrap();
    let saved = subscriber
        .inventory_for(&mut cache, &id)
        .unwrap()
        .cached()
        .unwrap()
        .unwrap();
    assert_eq!(saved.root, published.root());
}

fn subscription(dir: &Path, id: &str, choice: &str) {
    let view = getter(dir, &["peer", "subscription", id]);
    let base = view["data"]["base_hash"].as_str().unwrap();
    let saved = getter(
        dir,
        &[
            "peer",
            "subscription",
            id,
            "--base-hash",
            base,
            "--inventory",
            choice,
        ],
    );
    assert_eq!(saved["data"]["inventory"], choice == "on");
}

#[tokio::test]
async fn a_new_subscription_wakes_each_end_of_a_silent_stream_only_once() {
    check_silent_stream(false).await;
}

#[tokio::test]
async fn a_late_timer_does_not_mask_a_new_subscription_on_a_silent_stream() {
    check_silent_stream(true).await;
}

async fn check_silent_stream(cross_deadlines: bool) {
    let ((da, a), (db, b)) = (host_node(), host_node());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, alternate) = (listen(), listen());
    let (left, right) = pair_addresses(da.path(), &a, db.path(), &b, &first, &alternate).await;
    for peer in [left, right] {
        peer.replace_permissions(1, vec!["inventory".into(), "cache".into()])
            .unwrap();
    }
    let ra = Arc::new(InventoryRuntime::new(da.path()));
    let rb = Arc::new(InventoryRuntime::new(db.path()));
    inventory::capture(da.path(), &ra).await;
    inventory::capture(db.path(), &rb).await;
    let target = Target::new(None, &first.local_addr().unwrap().to_string(), None).unwrap();
    let (Admission::Bound(x, pa), Ok(Admission::Bound(y, pb))) = tokio::join!(
        incoming(&first, da.path(), a),
        contact_loopback(db.path(), target, b)
    ) else {
        panic!("expected bound peers")
    };
    pb.resume_bound().unwrap();
    let pool = Pool::default();
    let timer = |seconds: &str| {
        getter(
            da.path(),
            &["config", "peer-reconcile", "--seconds", seconds],
        )
    };
    if cross_deadlines {
        timer("10");
    }
    let mut at_a = GrantSync::with_inventory(&pa, ra);
    let mut at_b = GrantSync::with_inventory(&pb, rb);
    let passive = at_a.open(&pool, x, pa);
    let dialer = at_b.open(&pool, y, pb);
    assert_eq!(at_a.online_result().await, Reconciliation::Unsubscribed);
    assert_eq!(at_b.online_result().await, Reconciliation::Unsubscribed);
    assert!(at_a.refreshed().await.unwrap());
    assert!(at_b.refreshed().await.unwrap());
    let a_id = local_node_id(da.path()).unwrap().to_string();
    let b_id = local_node_id(db.path()).unwrap().to_string();
    let counts = |host: &GrantSync| {
        (
            host.heads.load(Ordering::Relaxed),
            host.inventory_reads.load(Ordering::Relaxed),
        )
    };
    let reload = Duration::from_secs(30);
    assert_eq!((counts(&at_a), counts(&at_b)), ((0, 0), (0, 0)));
    subscription(da.path(), &b_id, "on");
    if cross_deadlines {
        timer("0");
        // The 10-second timer wakes late, after the 30-second subscription scan is due.
        elapse(Duration::from_secs(31)).await;
    } else {
        elapse(reload).await;
    }
    assert_eq!(
        timeout(WAIT, at_a.online_result())
            .await
            .expect("passive subscription stayed idle"),
        Reconciliation::Stored
    );
    assert_eq!((counts(&at_a), counts(&at_b)), ((0, 0), (2, 1)));
    subscription(db.path(), &a_id, "on");
    let lock = getter_storage::text_state::ConfigLock::acquire(
        db.path().join("var/lib/getter/peer/.identity.lock"),
    )
    .unwrap();
    elapse(reload).await;
    assert_eq!(dialer.client.heartbeat().await.unwrap(), "pong");
    assert_eq!(counts(&at_a), (0, 0), "a busy local book is not interest");
    drop(lock);
    elapse(reload).await;
    assert_eq!(
        timeout(WAIT, at_b.online_result())
            .await
            .expect("dialer subscription stayed idle"),
        Reconciliation::Stored
    );
    assert_eq!((counts(&at_a), counts(&at_b)), ((2, 1), (2, 1)));
    // The boolean stays true between observations, but the old subscription no longer exists.
    subscription(da.path(), &b_id, "off");
    subscription(da.path(), &b_id, "on");
    elapse(reload).await;
    assert_eq!(
        timeout(WAIT, at_a.online_result()).await.unwrap(),
        Reconciliation::Current
    );
    subscription(db.path(), &a_id, "on");
    for _ in 0..2 {
        elapse(reload).await;
        assert_eq!(passive.client.heartbeat().await.unwrap(), "pong");
        assert_eq!(dialer.client.heartbeat().await.unwrap(), "pong");
        assert_eq!((counts(&at_a), counts(&at_b)), ((2, 1), (3, 1)));
        for host in [&mut at_a, &mut at_b] {
            assert_eq!(host.hints.load(Ordering::Relaxed), 0);
            assert!(host.online.as_mut().unwrap().try_recv().is_err());
        }
    }
}

#[tokio::test]
async fn a_configured_check_recovers_a_missed_hint_without_replaying_missed_rounds() {
    let ((remote, a), (local, b)) = (host_node(), host_node());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, alternate) = (listen(), listen());
    let (origin, subscriber) =
        pair_addresses(remote.path(), &a, local.path(), &b, &first, &alternate).await;
    origin
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    subscriber.set_inventory_subscription(true).unwrap();
    let set = |seconds: &str| {
        getter(
            local.path(),
            &["config", "peer-reconcile", "--seconds", seconds],
        )
    };
    let runtime = Arc::new(InventoryRuntime::new(remote.path()));
    getter_operations::startup::bootstrap_data_dir(remote.path()).unwrap();
    let world = remote.path().join("var/lib/portage/world");
    std::fs::write(&world, "android/app.one::official\n").unwrap();
    inventory::capture(remote.path(), &runtime).await;
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(local.path())),
        local: b,
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let (worker, mut feeds) = start_queue(host.clone(), true).await;
    let (_, mut events) = feeds.recv().await.unwrap();
    elapse(RETRY).await;
    let Admission::Bound(stream, policy) = timeout(WAIT, incoming(&first, remote.path(), a))
        .await
        .unwrap()
    else {
        panic!("unexpected review")
    };
    let mut passive = GrantSync::with_inventory(&policy, runtime.clone());
    let session = passive.open(&Pool::default(), stream, policy);
    assert!(matches!(
        next(&mut events).await,
        Update::Step(Event::Connected)
    ));
    let mut stored = false;
    for _ in 0..2 {
        match next(&mut events).await {
            Update::Inventory(Ok(Reconciliation::Stored)) => stored = true,
            Update::Grant(_) => (),
            _ => panic!("unexpected admission event"),
        }
    }
    assert!(stored);
    // Omit application hints, not traffic: the same stream still serves reads and heartbeats.
    passive.monitors.shutdown().await;
    let counts = || {
        (
            passive.heads.load(Ordering::Relaxed),
            passive.inventory_reads.load(Ordering::Relaxed),
        )
    };
    assert_eq!(counts(), (2, 2));
    std::fs::write(
        &world,
        "android/app.one::official\nandroid/app.two::official\n",
    )
    .unwrap();
    let changed = inventory::capture(remote.path(), &runtime).await;
    std::fs::remove_file(&world).unwrap();
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (2, 2));
    // Enable on a healthy, silent stream after the hint was already missed.
    assert_eq!(set("120")["data"]["seconds"], 120);
    elapse(Duration::from_secs(30)).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (2, 2), "loading the setting is not a check");
    elapse(Duration::from_secs(120)).await;
    let mut recovered = false;
    for _ in 0..2 {
        let event = timeout(WAIT, events.recv())
            .await
            .expect("no periodic check after the missed hint");
        match event {
            Some(Update::Inventory(Ok(Reconciliation::Stored))) => recovered = true,
            Some(Update::Step(Event::Pong)) => (),
            _ => panic!("missed rounds must not start another transfer or dial"),
        }
    }
    assert!(recovered);
    let id = local_node_id(remote.path()).unwrap().to_string();
    let mut cache = getter_storage::CacheDb::open(local.path().join("cache.db")).unwrap();
    let saved = subscriber
        .inventory_for(&mut cache, &id)
        .unwrap()
        .cached()
        .unwrap()
        .unwrap();
    assert_eq!(
        (saved.revision, saved.root.as_str(), saved.apps.len()),
        (2, changed.root(), 2)
    );
    assert_eq!(counts(), (4, 4), "manifest and just one new block");
    assert!(!world.exists());
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (4, 4));
    set("240");
    // The old deadline must not fetch using the old setting.
    elapse(Duration::from_secs(120)).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (4, 4));
    elapse(Duration::from_secs(240 * 10)).await;
    let mut current = false;
    for _ in 0..2 {
        match next(&mut events).await {
            Update::Inventory(Ok(Reconciliation::Current)) => current = true,
            Update::Step(Event::Pong) => (),
            _ => panic!("unexpected event after missing ten intervals"),
        }
    }
    assert!(current);
    assert_eq!(counts(), (5, 4));
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (5, 4));
    subscriber.set_inventory_subscription(false).unwrap();
    elapse(Duration::from_secs(240)).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (5, 4));
    subscriber.set_inventory_subscription(true).unwrap();
    // Re-subscription is its own trigger. Consume it before isolating the timer switch.
    elapse(Duration::from_secs(30)).await;
    for _ in 0..2 {
        match next(&mut events).await {
            Update::Inventory(Ok(Reconciliation::Current)) | Update::Step(Event::Pong) => (),
            _ => panic!("unexpected event after resubscribing"),
        }
    }
    assert_eq!(counts(), (6, 4));
    set("0");
    elapse(Duration::from_secs(480)).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (6, 4));
    // Turning off the timer does not turn off event-driven checks.
    assert_eq!(
        session.client.inventory_changed().await.unwrap(),
        Value::Null
    );
    assert!(matches!(
        next(&mut events).await,
        Update::Inventory(Ok(Reconciliation::Current))
    ));
    assert_eq!(counts(), (7, 4));

    // With both timer and announcements off, only local network recovery can wake this link.
    std::fs::write(
        &world,
        "android/app.two::official\nandroid/app.three::official\n",
    )
    .unwrap();
    let latest = inventory::capture(remote.path(), &runtime).await;
    std::fs::remove_file(&world).unwrap();
    assert_eq!(counts(), (7, 4));
    for _ in 0..3 {
        host.inventory.network_restored();
    }
    assert!(matches!(
        timeout(WAIT, events.recv())
            .await
            .expect("network recovery stayed idle"),
        Some(Update::Inventory(Ok(Reconciliation::Stored)))
    ));
    let saved = subscriber
        .inventory_for(&mut cache, &id)
        .unwrap()
        .cached()
        .unwrap()
        .unwrap();
    assert_eq!((saved.revision, saved.root.as_str()), (3, latest.root()));
    assert_eq!(counts(), (9, 6), "reuse app.two after network recovery");
    assert!(!world.exists());
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (9, 6));
    subscriber.set_inventory_subscription(false).unwrap();
    host.inventory.network_restored();
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(counts(), (9, 6), "recovery cannot restore interest");
    assert_eq!(session.client.heartbeat().await.unwrap(), "pong");
    assert!(timeout(Duration::ZERO, first.accept()).await.is_err());
    assert!(timeout(Duration::ZERO, alternate.accept()).await.is_err());
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    available(&host.pool, SESSIONS).await;
}

enum DuringTransfer {
    Hints,
    Recovery,
    HintsAndRecovery,
    Publication,
}

#[tokio::test]
async fn a_saved_subscriber_follows_publication_without_redialing() {
    follow_publications(DuringTransfer::Hints).await;
}

#[tokio::test]
async fn recovery_during_transfer_queues_one_check_without_a_hint() {
    follow_publications(DuringTransfer::Recovery).await;
}

#[tokio::test]
async fn recovery_during_transfer_shares_one_check_with_pending_hints() {
    follow_publications(DuringTransfer::HintsAndRecovery).await;
}

#[tokio::test]
async fn a_confirmation_head_is_not_a_receipt_for_the_next_publication() {
    follow_publications(DuringTransfer::Publication).await;
}

async fn follow_publications(during: DuringTransfer) {
    let ((remote, a), (local, b)) = (host_node(), host_node());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, alternate) = (listen(), listen());
    let (origin, subscriber) =
        pair_addresses(remote.path(), &a, local.path(), &b, &first, &alternate).await;
    origin
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    subscriber.set_inventory_subscription(true).unwrap();
    let runtime = Arc::new(InventoryRuntime::new(remote.path()));
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(local.path())),
        local: b,
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let (worker, mut feeds) = start_queue(host.clone(), true).await;
    let (_, mut events) = feeds.recv().await.unwrap();
    elapse(RETRY).await;
    let Admission::Bound(stream, policy) = timeout(WAIT, incoming(&first, remote.path(), a))
        .await
        .unwrap()
    else {
        panic!("unexpected review")
    };
    let (arrived, first_block) = oneshot::channel();
    let (resume, released) = oneshot::channel();
    let barrier = std::sync::Mutex::new(Some((arrived, released)));
    let mut passive = GrantSync::with_inventory(&policy, runtime.clone());
    // Deliver the second hint but hold its completion so the third announcement must wait.
    if matches!(during, DuringTransfer::Publication) {
        passive.hint_acks = Some(Arc::new(tokio::sync::Semaphore::new(1)));
    }
    let session = passive
        .open_observed(&Pool::default(), stream, policy, move |reply| {
            let gate = if reply
                .as_ref()
                .is_ok_and(|app| app["package_id"] == "android/app.example")
            {
                barrier.lock().unwrap().take()
            } else {
                None
            };
            async move {
                if let Some((arrived, released)) = gate {
                    arrived.send(()).unwrap();
                    released.await.unwrap();
                }
            }
        })
        .unwrap();
    assert!(matches!(
        next(&mut events).await,
        Update::Step(Event::Connected)
    ));
    let (mut grant, mut unknown) = (false, false);
    for _ in 0..2 {
        match next(&mut events).await {
            Update::Grant(_) => grant = true,
            Update::Inventory(Ok(Reconciliation::Unknown)) => unknown = true,
            _ => panic!("expected a grant and an unknown inventory"),
        }
    }
    assert!(grant && unknown);
    let heads = || passive.heads.load(Ordering::Relaxed);
    let reads = || passive.inventory_reads.load(Ordering::Relaxed);
    assert_eq!((heads(), reads()), (1, 0));
    let world = remote.path().join("var/lib/portage/world");
    assert!(!world.exists());
    let capture = || {
        let runtime = runtime.clone();
        tokio::task::spawn_blocking(move || {
            runtime
                .capture(|| {
                    Ok(getter_operations::startup::startup(
                        runtime.data_dir(),
                        getter_rpc::core::autogen::InstalledInventory::new(vec![]),
                    )
                    .unwrap())
                })
                .unwrap()
        })
    };
    let empty = capture().await.unwrap();
    assert!(empty.apps().is_empty());
    assert!(matches!(
        next(&mut events).await,
        Update::Inventory(Ok(Reconciliation::Stored))
    ));
    assert_eq!((heads(), reads()), (3, 1));
    capture().await.unwrap();
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!((heads(), reads()), (3, 1));
    std::fs::write(&world, "android/app.example::official\n").unwrap();
    let changed = capture().await.unwrap();
    timeout(WAIT, first_block).await.unwrap().unwrap();
    let id = local_node_id(remote.path()).unwrap().to_string();
    let mut cache = getter_storage::CacheDb::open(local.path().join("cache.db")).unwrap();
    let mut cached = || {
        subscriber
            .inventory_for(&mut cache, &id)
            .unwrap()
            .cached()
            .unwrap()
            .unwrap()
    };
    if let Some(acks) = &passive.hint_acks {
        std::fs::write(&world, "android/app.new::official\n").unwrap();
        let latest = capture().await.unwrap();
        resume.send(()).unwrap();
        assert!(
            matches!(next(&mut events).await, Update::Inventory(Err(SettingsError::Invalid(reason))) if reason == "inventory changed during transfer")
        );
        assert_eq!((heads(), reads()), (5, 3));
        let saved = cached();
        assert_eq!((saved.revision, saved.root.as_str()), (1, empty.root()));
        acks.add_permits(2);
        let event = timeout(WAIT, events.recv())
            .await
            .expect("confirmation of the old transfer suppressed the new publication");
        assert!(matches!(
            event,
            Some(Update::Inventory(Ok(Reconciliation::Stored)))
        ));
        let saved = cached();
        assert_eq!((saved.revision, saved.root.as_str()), (3, latest.root()));
        assert_eq!(saved.apps[0].package_id, "android/app.new");
        assert_eq!((heads(), reads()), (7, 5));
        assert_eq!(session.client.heartbeat().await.unwrap(), "pong");
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        available(&host.pool, SESSIONS).await;
        return;
    }
    // Hints and local recovery share one pending check behind the same transfer.
    for _ in 0..3 {
        if matches!(
            during,
            DuringTransfer::Recovery | DuringTransfer::HintsAndRecovery
        ) {
            host.inventory.network_restored();
        }
        if matches!(
            during,
            DuringTransfer::Hints | DuringTransfer::HintsAndRecovery
        ) {
            assert_eq!(
                session.client.inventory_changed().await.unwrap(),
                Value::Null
            );
        }
    }
    assert_eq!((heads(), reads()), (4, 3));
    resume.send(()).unwrap();
    assert!(matches!(
        next(&mut events).await,
        Update::Inventory(Ok(Reconciliation::Stored))
    ));
    assert!(matches!(
        next(&mut events).await,
        Update::Inventory(Ok(Reconciliation::Current))
    ));
    assert_eq!((heads(), reads()), (6, 3));
    let saved = cached();
    assert_eq!((saved.root.as_str(), saved.revision), (changed.root(), 2));
    assert_eq!(saved.apps[0].package_id, "android/app.example");
    origin
        .replace_permissions(2, vec!["inventory".into()])
        .unwrap();
    std::fs::write(&world, "").unwrap();
    capture().await.unwrap();
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!(
        (heads(), reads()),
        (6, 3),
        "no hints without cache permission"
    );
    subscription(local.path(), &id, "off");
    origin
        .replace_permissions(3, vec!["inventory".into(), "cache".into()])
        .unwrap();
    assert_eq!(
        session.client.inventory_changed().await.unwrap(),
        Value::Null
    );
    elapse(HEARTBEAT).await;
    assert!(matches!(next(&mut events).await, Update::Step(Event::Pong)));
    assert_eq!((heads(), reads()), (6, 3), "no reads after unsubscribe");
    assert_eq!(cached(), saved);
    subscription(local.path(), &id, "on");
    assert_eq!(
        session.client.inventory_changed().await.unwrap(),
        Value::Null
    );
    assert!(matches!(
        next(&mut events).await,
        Update::Inventory(Ok(Reconciliation::Stored))
    ));
    assert_eq!((heads(), reads()), (8, 4));
    let refreshed = cached();
    assert_eq!(refreshed.revision, 3);
    assert!(refreshed.apps.is_empty());
    assert_eq!(session.client.heartbeat().await.unwrap(), "pong");
    assert!(timeout(Duration::ZERO, first.accept()).await.is_err());
    assert!(timeout(Duration::ZERO, alternate.accept()).await.is_err());
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    available(&host.pool, SESSIONS).await;
}

#[tokio::test]
async fn a_promoted_alias_replaces_the_retry_still_in_the_queue() {
    check_promoted_alias(false).await;
    check_promoted_alias(true).await;
}

async fn check_promoted_alias(watching: bool) {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (identity(), identity());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, alternate) = (listen(), listen());
    pair_addresses(da.path(), &a, db.path(), &b, &first, &alternate).await;
    let address = first.local_addr().unwrap().to_string();
    getter(db.path(), &["peer", "add", &address, "--force"]);
    let list = getter(db.path(), &["peer", "list"]);
    let rows = list["data"]["peers"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0]["id"].is_null() && rows[1]["id"].is_string());
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(db.path())),
        local: b,
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let _full = occupy(&host.pool, SESSIONS);
    let (worker, mut feeds) = start_queue(host, watching).await;
    assert_eq!(feeds.len(), 2);
    let (_, mut winner) = feeds.recv().await.unwrap();
    let (_, mut original) = feeds.recv().await.unwrap();
    for _ in 0..2 {
        elapse(RETRY).await;
        assert!(matches!(
            timeout(WAIT, incoming(&first, da.path(), a.clone()))
                .await
                .unwrap(),
            Admission::Bound(..)
        ));
        assert!(matches!(next(&mut winner).await, Update::Busy));
        elapse(RETRY / 2).await;
        assert!(
            timeout(Duration::from_millis(50), first.accept())
                .await
                .is_err(),
            "two schedules dialed one binding"
        );
        assert!(timeout(Duration::ZERO, alternate.accept()).await.is_err());
        assert!(feeds.try_recv().is_err());
    }
    assert!(timeout(WAIT, original.recv()).await.unwrap().is_none());
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn a_live_alias_silently_retires_a_waiter_due_before_the_next_scan() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (identity(), identity());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, alternate) = (listen(), listen());
    pair_addresses(da.path(), &a, db.path(), &b, &first, &alternate).await;
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(db.path())),
        local: b,
        inbox: Arc::new(PairingInbox::new(2)),
        pool: Pool::default(),
    });
    let (tx, mut original) = mpsc::channel(4);
    let queue = host
        .inbox
        .saved_queue(host.inventory.data_dir(), |_| Endpoint {
            host: host.clone(),
            updates: tx.clone(),
            sync: None,
        })
        .await
        .unwrap();
    drop(tx);
    let key = getter(db.path(), &["peer", "list"])["data"]["peers"][0]["key"]
        .as_str()
        .unwrap()
        .to_owned();
    let refused = reserve("127.0.0.1:0".parse().unwrap());
    getter(
        db.path(),
        &[
            "peer",
            "edit",
            &key,
            &refused.local_addr().unwrap().to_string(),
        ],
    );
    elapse(RETRY / 2).await;
    let (updates, mut alias) = mpsc::channel(4);
    let worker = tokio::spawn(queue.run_watching(
        move |_| Endpoint {
            host: host.clone(),
            updates: updates.clone(),
            sync: None,
        },
        |e| panic!("{e}"),
    ));
    tokio::task::yield_now().await;
    elapse(RETRY / 2).await;
    assert!(matches!(
        next(&mut original).await,
        Update::Step(Event::DialFailed)
    ));
    getter(
        db.path(),
        &[
            "peer",
            "add",
            &alternate.local_addr().unwrap().to_string(),
            "--force",
        ],
    );
    elapse(RETRY / 2).await;
    let Admission::Bound(stream, policy) = timeout(WAIT, incoming(&alternate, da.path(), a))
        .await
        .unwrap()
    else {
        panic!("unexpected review")
    };
    let mut passive = GrantSync::new(&policy);
    let _session = passive.open(&Pool::default(), stream, policy);
    assert!(passive.refreshed().await.unwrap());
    assert!(matches!(
        next(&mut alias).await,
        Update::Step(Event::Connected)
    ));
    assert!(matches!(next(&mut alias).await, Update::Grant(_)));
    // The original is due at 60 s. The next registry scan is at 75 s.
    elapse(RETRY / 2).await;
    assert!(
        timeout(WAIT, original.recv()).await.unwrap().is_none(),
        "displaced waiter reported a terminal error"
    );
    elapse(RETRY / 2).await;
    assert!(matches!(next(&mut alias).await, Update::Step(Event::Pong)));
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn a_contended_start_cannot_attach_old_work_to_a_recreated_binding() {
    use getter_operations::local_settings::execute;
    use getter_storage::text_state::ConfigLock;
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let row = getter(dir, &["peer", "add", "pc:7420", "--force"]);
    let key = row["data"]["peers"][0]["key"].as_str().unwrap();
    let id = local_node_id(dir).unwrap().to_string();
    let pair = || {
        PeerSession::from_transport(
            dir,
            &id,
            [1; 32],
            "6b7f65f1-d448-44dc-9d14-648efc275752",
            [2; 32],
        )
        .unwrap()
        .with_target(Target::saved(dir, key).unwrap())
        .commit_confirmed(vec![])
        .unwrap();
    };
    pair();
    let old = SavedSchedule::snapshot(dir).await.unwrap().pop().unwrap();
    let lock = ConfigLock::acquire(dir.join("var/lib/getter/peer/.identity.lock")).unwrap();
    let snapshot = SavedSchedule::snapshot(dir);
    tokio::pin!(snapshot);
    assert!(timeout(Duration::from_secs(1), &mut snapshot)
        .await
        .is_err());
    drop(lock);
    for next in ["db041104-5c80-450b-bcc9-c76814beae68", &id] {
        execute(
            dir,
            Request::SetNodeId {
                node_id: next.into(),
                confirm: true,
            },
        )
        .unwrap();
    }
    pair();
    getter(dir, &["peer", "add", "later:7420", "--force"]);
    let mut fresh = snapshot.await.unwrap();
    assert_eq!(fresh.len(), 2, "retry must reread the whole registry");
    let inbox = PairingInbox::new(1);
    let current = inbox.watch_scheduled(dir, fresh.pop().unwrap()).unwrap();
    assert!(current.binding() == SavedBinding::for_key(dir, key).unwrap().as_ref());
    drop(current);
    let mut dialed = false;
    let retry = inbox
        .watch_scheduled(dir, old)
        .unwrap()
        .run_turn(
            DIAL_TIMEOUT,
            |_| {
                dialed = true;
                std::future::ready(Err::<Contact<PeerSession, std::future::Ready<_>>, _>(
                    Failure::Unreachable.into(),
                ))
            },
            |_, _| panic!("stale review"),
            PeerSession::admit_saved,
            |_, _| async { panic!("stale admission") },
        )
        .await;
    assert!(!dialed, "old work dialed the recreated binding");
    assert!(matches!(
        retry,
        Err(SettingsError::Pairing(Failure::BindingMismatch))
    ));
}

#[tokio::test]
async fn a_busy_identity_lock_defers_instead_of_forgetting_a_saved_target() {
    use getter_storage::text_state::ConfigLock;
    let dir = tempfile::tempdir().unwrap();
    let socket = reserve("127.0.0.1:0".parse().unwrap());
    let address = socket.local_addr().unwrap().to_string();
    let row = getter(dir.path(), &["peer", "add", &address, "--force"]);
    let key = row["data"]["peers"][0]["key"].as_str().unwrap();
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(dir.path())),
        local: identity(),
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let (tx, mut ready) = oneshot::channel();
    let path = dir.path().join("var/lib/getter/peer/.identity.lock");
    let lock = ConfigLock::acquire(&path).unwrap();
    let worker = tokio::spawn(host.clone().run(tx));
    assert!(timeout(Duration::from_millis(50), &mut ready)
        .await
        .is_err());
    // A competing watcher must not even reach the busy registry.
    assert!(matches!(
        host.inbox.watch_saved(dir.path(), key),
        Err(SettingsError::Pairing(Failure::Unconfirmed))
    ));
    drop(lock);
    let added = reserve("127.0.0.1:0".parse().unwrap());
    let endpoint = added.local_addr().unwrap().to_string();
    getter(dir.path(), &["peer", "add", &endpoint, "--force"]);
    elapse(RETRY).await;
    let mut feeds = timeout(WAIT, ready).await.unwrap().unwrap();
    assert_eq!(feeds.len(), 2);
    for rx in &mut feeds {
        assert!(matches!(next(rx).await, Update::Step(Event::DialFailed)));
    }
    // A second lock conflict after the first real contacts must also be temporary.
    let lock = ConfigLock::acquire(&path).unwrap();
    elapse(RETRY).await;
    for rx in &mut feeds {
        assert!(
            timeout(Duration::from_millis(50), rx.recv()).await.is_err(),
            "lock contention stopped a valid peer"
        );
    }
    drop(lock);
    elapse(RETRY).await;
    for rx in &mut feeds {
        assert!(matches!(next(rx).await, Update::Step(Event::DialFailed)));
    }
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn unreachable_groups_do_not_starve_a_migrated_peer_or_split_the_pool() {
    let (da, db, dc) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (a, b, c) = (identity(), identity(), identity());
    let bind = || reserve("127.0.0.1:0".parse().unwrap());
    let first = bind().listen(1).unwrap();
    let alternate = bind().listen(1).unwrap();
    let legacy = bind().listen(1).unwrap();
    let refused: Vec<_> = (0..REFUSALS).map(|_| bind()).collect();
    for socket in &refused {
        let address = socket.local_addr().unwrap().to_string();
        getter(db.path(), &["peer", "add", &address, "--force"]);
    }
    let import = serde_json::from_value(json!({"action":"peer_list", "legacy":[
        {"name":"needs repair", "endpoint":"broken"},
        {"name":"migrated", "endpoint":format!("tcp://{}", legacy.local_addr().unwrap())}
    ]}))
    .unwrap();
    getter_operations::local_settings::execute(db.path(), import).unwrap();
    pair_addresses(da.path(), &a, db.path(), &b, &first, &alternate).await;
    let host = Arc::new(Host {
        inventory: Arc::new(InventoryRuntime::new(db.path())),
        local: b,
        inbox: Arc::new(PairingInbox::with_dial_limit(
            OWNERS,
            NonZeroUsize::new(DIALS).unwrap(),
        )),
        pool: Pool::default(),
    });
    let list = getter(db.path(), &["peer", "list"]);
    let rows = list["data"]["peers"].as_array().unwrap();
    assert_eq!(rows[REFUSALS + 1]["name"], "migrated");
    assert_eq!(rows[REFUSALS + 2]["manual"].as_array().unwrap().len(), 2);
    // Reserve all but one local session. Remote endpoints do not use the local pool.
    let mut occupied = occupy(&host.pool, SESSIONS - 1);
    let (tx, ready) = oneshot::channel();
    let mut worker = tokio::spawn(host.clone().run(tx));
    let mut feeds = timeout(WAIT, ready).await.unwrap().unwrap();
    assert_eq!(feeds.len(), REFUSALS + 2);
    let first_key = rows[0]["key"].as_str().unwrap();
    assert!(host.inbox.watch_saved(db.path(), first_key).is_err());
    let mut paired = feeds.pop().unwrap();
    let mut migrated = feeds.pop().unwrap();
    elapse(RETRY).await;
    let (Admission::First(left), Admission::Bound(stream, policy)) = timeout(WAIT, async {
        tokio::select! {
            result = async { tokio::join!(incoming(&legacy, dc.path(), c.clone()), incoming(&first, da.path(), a)) } => result,
            result = &mut worker => panic!("owner budget stranded the tail: {result:?}"),
        }
    }).await.expect("unreachable peers starved later groups") else {panic!("unexpected binding")};
    let remote = Pool::default();
    let mut at_a = GrantSync::new(&policy);
    let _session = at_a.open(&remote, stream, policy);
    assert!(at_a.refreshed().await.unwrap());
    for rx in &mut feeds {
        assert!(matches!(next(rx).await, Update::Step(Event::DialFailed)));
    }
    assert!(matches!(
        next(&mut paired).await,
        Update::Step(Event::Connected)
    ));
    assert!(matches!(next(&mut paired).await, Update::Grant(_)));
    assert_eq!(host.pool.available(), (0, CALLS));
    let Update::Prompt(event) = next(&mut migrated).await else {
        panic!("migration must require confirmation")
    };
    let prompt = &event["pairing"];
    assert_eq!(prompt["address"], legacy.local_addr().unwrap().to_string());
    assert_eq!(left.policy.revision().unwrap(), None);
    let client = Decision {
        pairing_id: prompt["pairing_id"].as_str().unwrap().to_owned(),
        peer_fingerprint: Some(left.review.prompt().local_fingerprint.clone()),
        permissions: Some(vec![]),
    };
    let server = Decision {
        pairing_id: left.review.id().into(),
        peer_fingerprint: Some(prompt["local_fingerprint"].as_str().unwrap().to_owned()),
        permissions: Some(vec![]),
    };
    drop(
        timeout(WAIT, async {
            tokio::try_join!(host.inbox.submit(client), left.decide(server))
        })
        .await
        .unwrap()
        .unwrap(),
    );
    assert!(matches!(next(&mut migrated).await, Update::Busy));
    assert_eq!(host.pool.available(), (0, CALLS));
    // Removing one waiting group must not stop the others.
    getter(db.path(), &["peer", "remove", first_key]);
    let mut removed = feeds.remove(0);
    drop(occupied.pop().unwrap());
    available(&host.pool, 1).await;
    elapse(RETRY * 5).await;
    assert!(matches!(
        next(&mut removed).await,
        Update::Stopped(SettingsError::Invalid(_))
    ));
    let Admission::Bound(stream, policy) = timeout(WAIT, incoming(&legacy, dc.path(), c))
        .await
        .unwrap()
    else {
        panic!("migration prompted twice")
    };
    let mut at_c = GrantSync::new(&policy);
    let _resumed = at_c.open(&remote, stream, policy);
    assert!(at_c.refreshed().await.unwrap());
    assert!(matches!(
        next(&mut migrated).await,
        Update::Step(Event::Connected)
    ));
    assert!(matches!(next(&mut migrated).await, Update::Grant(_)));
    assert!(matches!(next(&mut paired).await, Update::Step(Event::Pong)));
    assert_eq!(host.pool.available(), (0, CALLS));
    for rx in &mut feeds {
        assert!(matches!(next(rx).await, Update::Step(Event::DialFailed)));
        assert!(rx.try_recv().is_err(), "caught up missed rounds");
    }
    elapse(HEARTBEAT).await;
    for rx in &mut feeds {
        assert!(matches!(next(rx).await, Update::Step(Event::DialFailed)));
    }
    for rx in [&mut paired, &mut migrated] {
        assert!(matches!(next(rx).await, Update::Step(Event::Pong)));
    }
    for listener in [&first, &alternate, &legacy] {
        assert!(timeout(Duration::ZERO, listener.accept()).await.is_err());
    }
    assert_eq!(at_a.inventory_reads.load(Ordering::Relaxed), 0);
    assert_eq!(at_c.inventory_reads.load(Ordering::Relaxed), 0);
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    drop(occupied);
    available(&host.pool, SESSIONS).await;
    let remaining = rows[1]["key"].as_str().unwrap();
    assert!(host.inbox.watch_saved(db.path(), remaining).is_ok());
}
