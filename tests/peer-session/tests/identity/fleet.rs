//! A single local host contacts only the reopened registry. Other sockets are fixtures.
use super::*;
use getter_operations::local_settings::grants::SavedBinding;
use peer_session_check::{CALLS, SESSIONS};
use std::{
    collections::{BTreeMap, HashMap},
    num::NonZeroUsize,
};

use tokio::sync::oneshot;

pub(super) type Bindings = Mutex<HashMap<SavedBinding, usize>>;

const OWNERS: usize = SESSIONS + 1;
const DIALS: usize = 2;
const REFUSALS: usize = OWNERS + 1;
const WAIT: Duration = Duration::from_secs(5);

impl Host {
    async fn run(
        self: Arc<Self>,
        limit: usize,
        ready: oneshot::Sender<Vec<mpsc::Receiver<Update>>>,
    ) {
        let groups = SavedSchedule::snapshot(&self.dir).await.unwrap();
        let mut feeds = Vec::with_capacity(groups.len());
        let mut waiting = BTreeMap::new();
        for (index, schedule) in groups.into_iter().enumerate() {
            let (tx, rx) = mpsc::channel(8);
            feeds.push(rx);
            waiting.insert((schedule.due(), index), (schedule, tx, None));
        }
        let _ = ready.send(feeds);
        let bindings = Arc::new(Bindings::default());
        let mut tasks = JoinSet::new();
        while !waiting.is_empty() || !tasks.is_empty() {
            let due = waiting.first_key_value().map(|(&(at, _), _)| at);
            tokio::select! {
                _ = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() && tasks.len() < limit => {
                    let ((_, index), (schedule, tx, mut sync)) = waiting.pop_first().unwrap();
                    let host = self.clone();
                    let bindings = bindings.clone();
                    tasks.spawn(async move {
                        let post = |event| tx.try_send(event).is_ok();
                        let retry = match host.inbox.watch_scheduled(&host.dir, schedule.clone()) {
                            Ok(owner) => {
                                if owner.binding().is_some_and(|binding| {
                                    bindings.lock().unwrap().get(binding).is_some_and(|&current| current != index)
                                }) {
                                    return None;
                                }
                                host.serve(owner, &mut sync, &post, Some((&bindings, index))).await
                            }
                            Err(SettingsError::Pairing(Failure::IdentityBusy)) => {
                                return Some(((Instant::now() + RETRY, index), (schedule, tx, sync)));
                            }
                            Err(error) => Err(error),
                        };
                        match retry {
                            Ok(Some(schedule)) => Some(((schedule.due(), index), (schedule, tx, sync))),
                            Ok(None) => None,
                            Err(error) => {
                                post(Update::Stopped(error));
                                None
                            }
                        }
                    });
                }
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some((key, job)) = result.unwrap() {
                        waiting.insert(key, job);
                    }
                }
            }
        }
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

#[tokio::test]
async fn a_promoted_alias_replaces_the_retry_still_in_the_queue() {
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
        dir: db.path().to_owned(),
        local: b,
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let _full = occupy(&host.pool, SESSIONS);
    let (tx, ready) = oneshot::channel();
    let worker = tokio::spawn(host.clone().run(1, tx));
    let mut feeds = timeout(WAIT, ready).await.unwrap().unwrap();
    assert_eq!(feeds.len(), 2);
    for _ in 0..2 {
        elapse(RETRY).await;
        assert!(matches!(
            timeout(WAIT, incoming(&first, da.path(), a.clone()))
                .await
                .unwrap(),
            Admission::Bound(..)
        ));
        assert!(matches!(next(&mut feeds[0]).await, Update::Busy));
        elapse(RETRY / 2).await;
        assert!(
            timeout(Duration::from_millis(50), first.accept())
                .await
                .is_err(),
            "two schedules dialed one binding"
        );
        assert!(timeout(Duration::ZERO, alternate.accept()).await.is_err());
    }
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
    getter(dir.path(), &["peer", "add", &address, "--force"]);
    let host = Arc::new(Host {
        dir: dir.path().to_owned(),
        local: identity(),
        inbox: Arc::new(PairingInbox::new(1)),
        pool: Pool::default(),
    });
    let (tx, mut ready) = oneshot::channel();
    let path = dir.path().join("var/lib/getter/peer/.identity.lock");
    let lock = ConfigLock::acquire(&path).unwrap();
    let worker = tokio::spawn(host.run(1, tx));
    assert!(timeout(Duration::from_millis(50), &mut ready)
        .await
        .is_err());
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
        dir: db.path().to_owned(),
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
    let mut worker = tokio::spawn(host.clone().run(OWNERS, tx));
    let mut feeds = timeout(WAIT, ready).await.unwrap().unwrap();
    assert_eq!(feeds.len(), REFUSALS + 2);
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
    getter(
        db.path(),
        &["peer", "remove", rows[0]["key"].as_str().unwrap()],
    );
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
}
