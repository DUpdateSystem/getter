//! Production #71/#75 coverage: authenticated peer session heartbeat,
//! reconnect permission sync, 30s saved-peer retry with early network-recovery
//! wake, opt-in LocalHost wiring, and notification withdrawal.

use getter_operations::local_settings::{
    execute,
    grants::{PeerSession, PermissionSnapshot},
    local_node_id,
    pairing::{Failure, Review, Target},
    Error, Request,
};
use getter_rpc::pairing::{
    session::{PeerSessionEnd, PeerSessions, HEARTBEAT_INTERVAL},
    Contact, LocalHost, PairingInbox, SavedHandler, SavedPeer, SavedSchedule, OFFLINE_RETRY,
};
use serde_json::json;
use std::{
    num::NonZeroUsize,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::Notify,
    time::{advance, Instant},
};

const PEER_A_KEY: [u8; 32] = [1; 32];
const PEER_B_KEY: [u8; 32] = [2; 32];

fn save_peer(dir: &Path, address: &str) -> String {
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

fn open_pair(
    dir_a: &Path,
    dir_b: &Path,
    channel: [u8; 32],
    rev_a: Option<u64>,
    rev_b: Option<u64>,
) -> (Arc<PeerSession>, Arc<PeerSession>) {
    let id_a = local_node_id(dir_a).unwrap().to_string();
    let id_b = local_node_id(dir_b).unwrap().to_string();
    let (sa, _) = PeerSession::from_transport(dir_a, &id_a, PEER_A_KEY, &id_b, PEER_B_KEY)
        .unwrap()
        .with_target(Target::new(None, "peer-b:7420", None).unwrap())
        .review_connection(channel, rev_a, rev_a.is_some())
        .unwrap();
    let (sb, _) = PeerSession::from_transport(dir_b, &id_b, PEER_B_KEY, &id_a, PEER_A_KEY)
        .unwrap()
        .with_target(Target::new(None, "peer-a:7420", None).unwrap())
        .review_connection(channel, rev_b, rev_b.is_some())
        .unwrap();
    (Arc::new(sa), Arc::new(sb))
}

#[tokio::test(start_paused = true)]
async fn authenticated_session_refreshes_permissions_on_connect_reconnect_and_new_round() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    // Round 1: initial confirmation
    let (sa1, sb1) = open_pair(dir_a.path(), dir_b.path(), [11; 32], None, None);
    let rev_a1 = sa1.commit_confirmed(vec!["inventory".into()]).unwrap();
    let _rev_b1 = sb1.commit_confirmed(vec!["control".into()]).unwrap();

    let sessions_a = PeerSessions::default();
    let sessions_b = PeerSessions::default();

    // Both ends online on authenticated duplex stream
    let (stream_a, stream_b) = tokio::io::duplex(16 * 1024);
    let task_a = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa1.clone();
        async move { s.serve(stream_a, p).await }
    });
    let task_b = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb1.clone();
        async move { s.serve(stream_b, p).await }
    });

    // Wait briefly for initial permissions.get {} exchange on both ends
    for _ in 0..20 {
        tokio::task::yield_now().await;
        if sessions_a.remote_permissions(&sa1).unwrap().is_some()
            && sessions_b.remote_permissions(&sb1).unwrap().is_some()
        {
            break;
        }
        advance(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sessions_a.remote_permissions(&sa1).unwrap(),
        Some(PermissionSnapshot {
            revision: 1,
            permissions: vec!["control".into()],
        })
    );
    assert_eq!(
        sessions_b.remote_permissions(&sb1).unwrap(),
        Some(PermissionSnapshot {
            revision: 1,
            permissions: vec!["inventory".into()],
        })
    );
    // Advisory copy never grants local permissions on A.
    assert!(!sa1.allows("control").unwrap());

    // Disconnect both ends
    task_a.abort();
    task_b.abort();
    let _ = task_a.await;
    let _ = task_b.await;

    // A revokes its grant to B offline, then both reconnect on same confirmation round
    let rev_a2 = sa1.replace_permissions(rev_a1, vec![]).unwrap();
    let sa1_re = Arc::new(
        PeerSession::from_transport(dir_a.path(), &id_a, PEER_A_KEY, &id_b, PEER_B_KEY).unwrap(),
    );
    let sb1_re = Arc::new(
        PeerSession::from_transport(dir_b.path(), &id_b, PEER_B_KEY, &id_a, PEER_A_KEY).unwrap(),
    );
    let (stream_a2, stream_b2) = tokio::io::duplex(16 * 1024);
    let task_a2 = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa1_re.clone();
        async move { s.serve(stream_a2, p).await }
    });
    let task_b2 = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb1_re.clone();
        async move { s.serve(stream_b2, p).await }
    });

    for _ in 0..20 {
        tokio::task::yield_now().await;
        if sessions_b
            .remote_permissions(&sb1_re)
            .unwrap()
            .is_some_and(|snap| snap.revision == rev_a2)
        {
            break;
        }
        advance(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sessions_b.remote_permissions(&sb1_re).unwrap(),
        Some(PermissionSnapshot {
            revision: rev_a2,
            permissions: vec![],
        })
    );
    task_a2.abort();
    task_b2.abort();
    let _ = task_a2.await;
    let _ = task_b2.await;

    // Round 2: B loses its grants.json, forcing a new confirmation round with different selection at rev 1
    std::fs::remove_file(dir_b.path().join("var/lib/getter/peer/grants.json")).unwrap();
    let (sa2, sb2) = open_pair(dir_a.path(), dir_b.path(), [22; 32], Some(rev_a2), None);
    let _ = sa2.commit_confirmed(vec!["cache".into()]).unwrap();
    let _ = sb2.commit_confirmed(vec!["inventory".into()]).unwrap();

    let (stream_a3, stream_b3) = tokio::io::duplex(16 * 1024);
    let task_a3 = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa2.clone();
        async move { s.serve(stream_a3, p).await }
    });
    let task_b3 = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb2.clone();
        async move { s.serve(stream_b3, p).await }
    });

    for _ in 0..20 {
        tokio::task::yield_now().await;
        if sessions_a
            .remote_permissions(&sa2)
            .unwrap()
            .is_some_and(|snap| snap.permissions == vec!["inventory"])
        {
            break;
        }
        advance(Duration::from_millis(10)).await;
    }
    // Same revision (1) on B's fresh book, different permissions ("inventory" vs old "control") -> rotated cleanly!
    assert_eq!(
        sessions_a.remote_permissions(&sa2).unwrap(),
        Some(PermissionSnapshot {
            revision: 1,
            permissions: vec!["inventory".into()],
        })
    );
    task_a3.abort();
    task_b3.abort();
    let _ = task_a3.await;
    let _ = task_b3.await;
}

#[tokio::test(start_paused = true)]
async fn authenticated_session_heartbeat_tolerates_one_miss_disconnects_on_two_and_cancels_on_unpair(
) {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (sa, _sb) = open_pair(dir_a.path(), dir_b.path(), [33; 32], None, None);
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();

    let sessions = PeerSessions::default();
    let (stream_a, stream_b) = tokio::io::duplex(16 * 1024);
    let mut task = tokio::spawn({
        let s = sessions.clone();
        let p = sa.clone();
        async move { s.serve(stream_a, p).await }
    });

    let (read_b, mut write_b) = tokio::io::split(stream_b);
    let mut lines = BufReader::new(read_b).lines();

    // First request is permissions.get {}; reply with a valid snapshot.
    let first: serde_json::Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(first["method"], "permissions.get");
    let reply = json!({"jsonrpc":"2.0","id":first["id"],"result":{"revision":1,"permissions":[]}});
    write_b
        .write_all(
            format!(
                "{reply}
"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    write_b.flush().await.unwrap();

    // Advance HEARTBEAT_INTERVAL -> must send lightweight "heartbeat" (never world.list)
    advance(HEARTBEAT_INTERVAL).await;
    let hb1: serde_json::Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(hb1["method"], "heartbeat");
    assert_eq!(hb1["params"], json!({}));
    let pong = json!({"jsonrpc":"2.0","id":hb1["id"],"result":"pong"});
    write_b
        .write_all(
            format!(
                "{pong}
"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    write_b.flush().await.unwrap();
    advance(Duration::from_millis(10)).await;

    // Next heartbeat: omit reply (first miss -> tolerated, session stays alive)
    advance(HEARTBEAT_INTERVAL).await;
    let hb2: serde_json::Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(hb2["method"], "heartbeat");
    advance(Duration::from_secs(13)).await;
    tokio::task::yield_now().await;
    if task.is_finished() {
        panic!(
            "single heartbeat miss ended session early with {:?}",
            task.await.unwrap()
        );
    }

    // Next heartbeat: omit reply again (second consecutive miss -> disconnects)
    advance(HEARTBEAT_INTERVAL).await;
    let hb3: serde_json::Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(hb3["method"], "heartbeat");
    advance(Duration::from_secs(13)).await;
    let end = (&mut task).await.unwrap();
    assert_eq!(end, PeerSessionEnd::HeartbeatFailed);

    // Reopen session and verify local unpair cancels it immediately without waiting for heartbeat
    let (stream_a2, _stream_b2) = tokio::io::duplex(16 * 1024);
    let task2 = tokio::spawn({
        let s = sessions.clone();
        let p = sa.clone();
        async move { s.serve(stream_a2, p).await }
    });
    tokio::task::yield_now().await;
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let review = execute(
        dir_a.path(),
        Request::PeerUnpair {
            peer_id: id_b.clone(),
            base_hash: None,
            confirm: false,
            keep_addresses: false,
        },
    )
    .unwrap();
    execute(
        dir_a.path(),
        Request::PeerUnpair {
            peer_id: id_b,
            base_hash: Some(review["base_hash"].as_str().unwrap().into()),
            confirm: true,
            keep_addresses: false,
        },
    )
    .unwrap();
    let end2 = task2.await.unwrap();
    assert_eq!(end2, PeerSessionEnd::Unpaired);
}

#[tokio::test(start_paused = true)]
async fn saved_queue_network_recovery_wakes_offline_peers_early_without_duplicating_inflight_dials()
{
    let dir = tempfile::tempdir().unwrap();
    let key_a = save_peer(dir.path(), "peer-a:7420");
    let key_b = save_peer(dir.path(), "peer-b:7420");

    let dials_a = Arc::new(AtomicUsize::new(0));
    let dials_b = Arc::new(AtomicUsize::new(0));
    let b_inflight = Arc::new(Notify::new());
    let b_release = Arc::new(Notify::new());

    struct Probe {
        key: String,
        key_a: String,
        dials_a: Arc<AtomicUsize>,
        dials_b: Arc<AtomicUsize>,
        b_inflight: Arc<Notify>,
        b_release: Arc<Notify>,
    }

    impl SavedHandler for Probe {
        async fn serve(&mut self, peer: SavedPeer<'_>) -> Result<Option<SavedSchedule>, Error> {
            let is_a = self.key == self.key_a;
            let da = self.dials_a.clone();
            let db = self.dials_b.clone();
            let inflight = self.b_inflight.clone();
            let release = self.b_release.clone();
            peer.run_turn(
                Duration::from_secs(10),
                move |_| {
                    let da = da.clone();
                    let db = db.clone();
                    let inflight = inflight.clone();
                    let release = release.clone();
                    async move {
                        if is_a {
                            da.fetch_add(1, Ordering::SeqCst);
                            Err::<Contact<(), std::future::Ready<Result<(), Error>>>, Error>(
                                Failure::Unreachable.into(),
                            )
                        } else {
                            let n = db.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                inflight.notify_one();
                                release.notified().await;
                            }
                            Err(Failure::Unreachable.into())
                        }
                    }
                },
                |_, _| Ok(false),
                |_, _| Err(Failure::Unconfirmed.into()),
                |_, _| std::future::pending::<Result<(), Error>>(),
            )
            .await
        }

        fn stopped(self, _error: Error) {}
    }

    let inbox = Arc::new(PairingInbox::new(4));
    let wake = Arc::new(Notify::new());
    let queue = inbox
        .saved_queue(dir.path(), |key| Probe {
            key: key.to_owned(),
            key_a: key_a.clone(),
            dials_a: dials_a.clone(),
            dials_b: dials_b.clone(),
            b_inflight: b_inflight.clone(),
            b_release: b_release.clone(),
        })
        .await
        .unwrap()
        .with_network_wake(wake.clone());
    assert_ne!(key_a, key_b);

    let driver = tokio::spawn(queue.run());
    // Snapshot starts with due = now + OFFLINE_RETRY; advance 30s for initial dial.
    advance(OFFLINE_RETRY).await;
    b_inflight.notified().await;
    tokio::task::yield_now().await;
    assert_eq!(dials_a.load(Ordering::SeqCst), 1);
    assert_eq!(dials_b.load(Ordering::SeqCst), 1);

    // Advance 5s (< 30s OFFLINE_RETRY): no retry yet.
    advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(dials_a.load(Ordering::SeqCst), 1);
    assert_eq!(dials_b.load(Ordering::SeqCst), 1);

    // Signal network recovery early: waiting offline peer A retries immediately,
    // while in-flight peer B is NOT duplicated!
    wake.notify_one();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        dials_a.load(Ordering::SeqCst),
        2,
        "offline peer A must wake early"
    );
    assert_eq!(
        dials_b.load(Ordering::SeqCst),
        1,
        "in-flight peer B must not duplicate"
    );

    // Advance another 5s (still < 30s since A's early retry): no catch-up missed rounds!
    advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(dials_a.load(Ordering::SeqCst), 2);

    // After full 30s OFFLINE_RETRY from A's retry, A retries once more.
    advance(OFFLINE_RETRY - Duration::from_secs(5)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(dials_a.load(Ordering::SeqCst), 3);

    b_release.notify_one();
    driver.abort();
    let _ = driver.await;
}

#[test]
fn local_host_opt_in_saved_queue_wakes_on_network_recovery_and_stops_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let _key = save_peer(dir.path(), "offline-peer:7420");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let dials_bg = dials.clone();

    let host = LocalHost::new(
        dir.path(),
        runtime,
        NonZeroUsize::new(2).unwrap(),
        Duration::from_secs(5),
        |_dir, _target| async move {
            Err::<
                Contact<
                    (tokio::io::DuplexStream, Arc<PeerSession>),
                    std::future::Ready<Result<_, Error>>,
                >,
                Error,
            >(Failure::Unreachable.into())
        },
        |_stream, _peer| async {},
    );

    // Opt-in saved queue on LocalHost (off by default unless started by trusted launcher).
    host.start_saved_queue(
        Duration::from_secs(5),
        move |_dir, _target| {
            let d = dials_bg.clone();
            async move {
                d.fetch_add(1, Ordering::SeqCst);
                Err::<
                    Contact<
                        (tokio::io::DuplexStream, Arc<PeerSession>),
                        std::future::Ready<Result<_, Error>>,
                    >,
                    Error,
                >(Failure::Unreachable.into())
            }
        },
        |_review: &Review, _deadline: Instant| Ok(false),
        |_stream, _peer| async {},
    )
    .unwrap();

    // Snapshot starts due in 30s, so without network recovery no immediate dial burst occurs.
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    // Network recovery wakes the waiting offline peer early (well before 30s).
    host.notify_network_recovered();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while dials.load(Ordering::SeqCst) < 1 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    // A second network recovery wakes it early again after it returns to waiting.
    std::thread::sleep(Duration::from_millis(50));
    host.notify_network_recovered();
    let deadline2 = std::time::Instant::now() + Duration::from_secs(3);
    while dials.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(dials.load(Ordering::SeqCst), 2);

    // Stopping LocalHost cleanly stops the background SavedQueue too.
    host.stop();
}
