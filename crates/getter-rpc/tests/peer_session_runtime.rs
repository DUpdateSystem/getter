//! Production #71/#75 coverage: authenticated peer session heartbeat,
//! reconnect permission sync, 30s saved-peer retry with early network-recovery
//! wake, opt-in LocalHost wiring, and notification withdrawal.

use getter_operations::local_settings::{
    execute,
    grants::{PeerSession, PermissionSnapshot},
    local_node_id,
    pairing::{Failure, Target},
    Error, Request,
};
use getter_rpc::pairing::{
    session::{PeerSessionEnd, PeerSessions, HEARTBEAT_INTERVAL},
    Contact, PairingInbox, SavedHandler, SavedPeer, SavedSchedule, OFFLINE_RETRY,
};
use serde_json::json;
use std::{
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
    time::advance,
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

    // Startup pulls are permissions.get {} and addresses.get {} (in either order).
    let mut saw_perms = false;
    let mut saw_addrs = false;
    let mut saw_enc = false;
    while !(saw_perms && saw_addrs && saw_enc) {
        let req: serde_json::Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let reply = match req["method"].as_str() {
            Some("permissions.get") => {
                saw_perms = true;
                json!({"jsonrpc":"2.0","id":req["id"],"result":{"revision":1,"permissions":[]}})
            }
            Some("addresses.get") => {
                saw_addrs = true;
                json!({"jsonrpc":"2.0","id":req["id"],"result":{"announcements":[]}})
            }
            Some("delivery.enc_key") => {
                saw_enc = true;
                json!({"jsonrpc":"2.0","id":req["id"],"error":{"code":-32603,"message":"unavailable"}})
            }
            other => panic!("unexpected startup peer RPC method: {other:?}"),
        };
        write_b
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
        write_b.flush().await.unwrap();
    }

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

#[tokio::test(start_paused = true)]
async fn peer_sessions_handles_local_node_id_change_without_stale_binding_mismatch() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (sa1, sb1) = open_pair(dir_a.path(), dir_b.path(), [51; 32], None, None);
    sa1.commit_confirmed(vec!["inventory".into()]).unwrap();
    sb1.commit_confirmed(vec!["control".into()]).unwrap();

    let sessions_a = PeerSessions::default();
    let sessions_b = PeerSessions::default();
    let (s_a, s_b) = tokio::io::duplex(16 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa1.clone();
        async move { s.serve(s_a, p).await }
    });
    let tb = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb1.clone();
        async move { s.serve(s_b, p).await }
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
        if sessions_a.remote_permissions(&sa1).unwrap().is_some() {
            break;
        }
        advance(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sessions_a
            .remote_permissions(&sa1)
            .unwrap()
            .unwrap()
            .permissions,
        vec!["control"]
    );
    ta.abort();
    tb.abort();
    let _ = ta.await;
    let _ = tb.await;

    // Change A's local node ID and re-pair with B on the same PeerSessions instance.
    execute(
        dir_a.path(),
        Request::SetNodeId {
            node_id: "db041104-5c80-450b-bcc9-c76814beae68".into(),
            confirm: true,
        },
    )
    .unwrap();
    std::fs::remove_file(dir_b.path().join("var/lib/getter/peer/grants.json")).unwrap();
    let (sa2, sb2) = open_pair(dir_a.path(), dir_b.path(), [52; 32], None, None);
    sa2.commit_confirmed(vec!["cache".into()]).unwrap();
    sb2.commit_confirmed(vec!["inventory".into()]).unwrap();

    let (s_a2, s_b2) = tokio::io::duplex(16 * 1024);
    let ta2 = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa2.clone();
        async move { s.serve(s_a2, p).await }
    });
    let tb2 = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb2.clone();
        async move { s.serve(s_b2, p).await }
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
        if sessions_a.remote_permissions(&sa2).unwrap().is_some() {
            break;
        }
        advance(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sessions_a.remote_permissions(&sa2).unwrap(),
        Some(PermissionSnapshot {
            revision: 1,
            permissions: vec!["inventory".into()],
        })
    );
    ta2.abort();
    tb2.abort();
    let _ = ta2.await;
    let _ = tb2.await;
}

#[cfg(all(target_os = "linux", feature = "lua"))]
#[test]
fn real_tls_loopback_localhost_and_incoming_serve_peer_sessions_with_migrated_seed_and_reauth() {
    use getter_operations::local_settings::pairing::{Action, Decision};
    use getter_rpc::{
        local_ipc,
        pairing::{LocalHost, PairingReply},
    };
    use std::num::NonZeroUsize;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{TcpListener, TcpSocket, TcpStream};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    for d in [dir_a.path(), dir_b.path()] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    // Reserve a loopback port for B so we can close and re-bind on the same address after disconnect.
    let reserve = |addr: std::net::SocketAddr| {
        let sock = TcpSocket::new_v4().unwrap();
        sock.set_reuseaddr(true).unwrap();
        sock.bind(addr).unwrap();
        sock
    };
    let addr_b = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    let addr_b_str = addr_b.to_string();

    // Import a migrated legacy seed (id: null) pointing to B, plus a force-saved offline seed.
    let migrated = execute(
        dir_a.path(),
        serde_json::from_value(json!({
            "action": "peer_list",
            "legacy": [{"name": "LegacyB", "endpoint": format!("tcp://{addr_b_str}")}]
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(migrated["peers"].as_array().unwrap().len(), 1);
    assert!(migrated["peers"][0]["id"].is_null());
    let _force_saved = save_peer(dir_a.path(), "127.0.0.1:1");

    // Ordinary remote RPC must never expose peer_network_recovered or peer_remote_permissions.
    for params in [
        json!({"action": "peer_network_recovered"}),
        json!({"action": "peer_remote_permissions", "peer_id": id_b}),
    ] {
        let req = json!({"jsonrpc":"2.0","id":1,"method":"local.settings","params":params});
        let resp: serde_json::Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
            dir_a.path(),
            &req.to_string(),
        ))
        .unwrap();
        assert_eq!(resp["error"]["code"], -32601);
    }

    let tcp_dial = |address: String| async move {
        let addr: std::net::SocketAddr = address.parse().map_err(|_| Failure::Unreachable)?;
        assert!(addr.ip().is_loopback());
        TcpStream::connect(addr)
            .await
            .map_err(|_| Error::from(Failure::Unreachable))
    };

    // Start Node A's real LocalHost::with_sessions inside local_ipc::run_core_with_host.
    let rt_a = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host_a = LocalHost::with_sessions(
        dir_a.path(),
        rt_a,
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(5),
        tcp_dial,
    )
    .unwrap();
    let control_a = host_a.control();
    let core_a_dir = dir_a.path().to_owned();
    let core_a = std::thread::spawn(move || {
        local_ipc::run_core_with_host(host_a, "desktop", true).unwrap();
    });

    // Wait for A's local IPC socket to come up.
    let ipc_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let wait_ipc = std::time::Instant::now() + Duration::from_secs(10);
    while ipc_rt.block_on(local_ipc::connect(&core_a_dir)).is_err() {
        assert!(
            std::time::Instant::now() < wait_ipc,
            "core A IPC did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Start Node B's real LocalHost::with_sessions (passive end via Incoming::accept_session).
    let rt_b = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host_b = LocalHost::with_sessions(
        dir_b.path(),
        rt_b,
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(5),
        tcp_dial,
    )
    .unwrap();
    let incoming_b = host_b.incoming();
    let control_b = host_b.control();

    // Helper to send a local.settings JSON-RPC through A's real local IPC core.bridge.
    let ipc_settings = |params: serde_json::Value| -> serde_json::Value {
        let inner =
            json!({"jsonrpc":"2.0","id":1,"method":"local.settings","params":params}).to_string();
        let outer = json!({"jsonrpc":"2.0","id":1,"method":"core.bridge","params":{"method":"jsonRpc","args":{"request":inner}}}).to_string();
        let raw = local_ipc::request_blocking(&core_a_dir, &outer, "desktop").unwrap();
        let outer_resp: serde_json::Value = serde_json::from_str(&raw).unwrap();
        serde_json::from_str(outer_resp["result"].as_str().unwrap()).unwrap()
    };

    // Start B's loopback listener and accept Round 1 via Incoming::accept_session.
    let listener_b: TcpListener = host_b
        .runtime()
        .block_on(async { reserve(addr_b).listen(4).unwrap() });
    let accept1 = host_b.runtime().spawn({
        let incoming = incoming_b.clone();
        async move {
            let (stream, peer_addr) = listener_b.accept().await.unwrap();
            let reply = incoming.accept_session(peer_addr, stream).await.unwrap();
            (listener_b, reply)
        }
    });

    // Subscribe to A's watchPeerReviews over local IPC, then wake A's SavedQueue via peer_network_recovered!
    let mut watch_stream = ipc_rt.block_on(local_ipc::connect(&core_a_dir)).unwrap();
    ipc_rt.block_on(async {
        let sub = json!({"jsonrpc":"2.0","method":"core.bridge","params":{"method":"watchPeerReviews","args":{}}});
        watch_stream.write_all(format!("{sub}\n").as_bytes()).await.unwrap();
        watch_stream.flush().await.unwrap();
    });
    let mut watch_lines = BufReader::new(watch_stream).lines();
    // Initial empty review frame
    let _init = ipc_rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), watch_lines.next_line()).await
        })
        .unwrap()
        .unwrap()
        .unwrap();

    // Wake A's SavedQueue via real local IPC local.settings action!
    let wake_resp = ipc_settings(json!({"action": "peer_network_recovered"}));
    assert_eq!(wake_resp["result"]["notified"], true);

    // Wait for A's migrated legacy seed to produce a review on watchPeerReviews, and B's accept_session to return Review!
    let prompt_a = ipc_rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let line = tokio::time::timeout_at(deadline, watch_lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let ev: serde_json::Value = serde_json::from_str(&line).unwrap();
            if let Some(p) = ev["params"].get("pairing").filter(|v| v.is_object()) {
                break p.clone();
            }
        }
    });
    let (listener_b, reply_b) = host_b.runtime().block_on(accept1).unwrap();
    let PairingReply::Review(prompt_b, _) = reply_b else {
        panic!("expected first-contact review on passive end B");
    };

    // Both operators confirm concurrently on the same TLS stream: A grants ["inventory"], B grants ["control"].
    let dir_a_dec = core_a_dir.clone();
    let pairing_id_a = prompt_a["pairing_id"].as_str().unwrap().to_owned();
    let fp_b = prompt_b.local_fingerprint.clone();
    let decide_a_thread = std::thread::spawn(move || {
        let inner = json!({
            "jsonrpc":"2.0","id":1,"method":"local.settings","params":{
                "action": "peer_decide",
                "pairing_id": pairing_id_a,
                "peer_fingerprint": fp_b,
                "permissions": ["inventory"],
            }
        })
        .to_string();
        let outer = json!({
            "jsonrpc":"2.0","id":1,"method":"core.bridge","params":{
                "method":"jsonRpc","args":{"request":inner}
            }
        })
        .to_string();
        let raw = local_ipc::request_blocking(&dir_a_dec, &outer, "desktop").unwrap();
        let outer_resp: serde_json::Value = serde_json::from_str(&raw).unwrap();
        serde_json::from_str::<serde_json::Value>(outer_resp["result"].as_str().unwrap()).unwrap()
    });
    host_b
        .contact(
            dir_b.path(),
            Action::Decide(Decision {
                pairing_id: prompt_b.pairing_id,
                peer_fingerprint: Some(prompt_a["local_fingerprint"].as_str().unwrap().to_owned()),
                permissions: Some(vec!["control".into()]),
            }),
        )
        .unwrap();
    let decide_a = decide_a_thread.join().unwrap();
    assert_eq!(decide_a["result"]["paired"], true, "{decide_a}");

    // Both sides now serve the real TLS stream on PeerSessions and refresh advisory permissions!
    let wait_perm = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let a_view = ipc_settings(json!({"action": "peer_remote_permissions", "peer_id": id_b}));
        let b_view = control_b.remote_permissions(&id_a).unwrap();
        if a_view["result"]["remote_permissions"].is_object() && b_view.is_some() {
            assert_eq!(
                a_view["result"]["remote_permissions"],
                json!({"revision": 1, "permissions": ["control"]})
            );
            assert_eq!(
                b_view,
                Some(PermissionSnapshot {
                    revision: 1,
                    permissions: vec!["inventory".into()],
                })
            );
            // Uppercase UUID queries must normalize and match the same advisory snapshot.
            let upper_b = id_b.to_ascii_uppercase();
            let a_upper =
                ipc_settings(json!({"action": "peer_remote_permissions", "peer_id": upper_b}));
            assert_eq!(a_upper["result"]["peer_id"], id_b);
            assert_eq!(
                a_upper["result"]["remote_permissions"],
                json!({"revision": 1, "permissions": ["control"]})
            );
            assert_eq!(
                control_b
                    .remote_permissions(&id_a.to_ascii_uppercase())
                    .unwrap(),
                b_view
            );
            break;
        }
        assert!(
            std::time::Instant::now() < wait_perm,
            "timed out waiting for TLS PeerSessions permission sync"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Disconnect B by stopping host_b, edit B's permissions offline (rev 2: ["cache"]),
    // then restart B on the same loopback address and wake A via HostControl to verify reconnect re-auth!
    drop(listener_b);
    host_b.stop();
    assert!(
        !control_b.notify_network_recovered(),
        "stopped host control must return false"
    );

    let b_perms = execute(
        dir_b.path(),
        Request::PeerPermissions {
            peer_id: id_a.clone(),
        },
    )
    .unwrap();
    execute(
        dir_b.path(),
        Request::SetPeerPermissions {
            peer_id: id_a.clone(),
            base_hash: b_perms["base_hash"].as_str().unwrap().into(),
            permissions: vec!["cache".into()],
        },
    )
    .unwrap();

    // Give A's TLS stream a moment to observe EOF and return to SavedQueue waiting.
    std::thread::sleep(Duration::from_millis(100));

    let rt_b2 = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host_b2 = LocalHost::with_sessions(
        dir_b.path(),
        rt_b2,
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(5),
        tcp_dial,
    )
    .unwrap();
    let incoming_b2 = host_b2.incoming();
    let listener_b2: TcpListener = host_b2
        .runtime()
        .block_on(async { reserve(addr_b).listen(4).unwrap() });
    let accept2 = host_b2.runtime().spawn(async move {
        let (stream, peer_addr) = listener_b2.accept().await.unwrap();
        incoming_b2.accept_session(peer_addr, stream).await.unwrap()
    });

    // Wake A's SavedQueue via HostControl::notify_network_recovered() -> reconnects without prompting!
    assert!(control_a.notify_network_recovered());
    let reply_b2 = host_b2.runtime().block_on(accept2).unwrap();
    assert!(matches!(reply_b2, PairingReply::Paired));

    // A's advisory remote permissions for B must refresh to rev 2: ["cache"] on the reconnected TLS stream!
    let wait_reauth = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snap = control_a.remote_permissions(&id_b).unwrap();
        if snap.as_ref().is_some_and(|s| s.revision == 2) {
            assert_eq!(
                snap,
                Some(PermissionSnapshot {
                    revision: 2,
                    permissions: vec!["cache".into()],
                })
            );
            break;
        }
        assert!(
            std::time::Instant::now() < wait_reauth,
            "timed out waiting for reconnect permission refresh"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    host_b2.stop();
    drop(watch_lines);
    // Core A will exit after its idle grace; verify control_a is live until shutdown.
    let _ = core_a;
}

#[tokio::test]
async fn busy_serve_does_not_bump_permission_sync_epoch_or_invalidate_live_stream() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (sa, sb) = open_pair(dir_a.path(), dir_b.path(), [61; 32], None, None);
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();
    sb.commit_confirmed(vec!["control".into()]).unwrap();

    // Pool capacity = 1 so a second concurrent serve() on A returns Busy.
    let sessions_a = Arc::new(PeerSessions::new(1, 6));
    let sessions_b = Arc::new(PeerSessions::default());

    let (stream_a1, stream_b1) = tokio::io::duplex(16 * 1024);
    let ta1 = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a1, p).await }
    });
    let tb1 = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb.clone();
        async move { s.serve(stream_b1, p).await }
    });

    // Wait for stream 1 to bind and occupy the single session slot.
    for _ in 0..50 {
        if sessions_a.available().0 == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(sessions_a.available().0, 0);

    // Second serve() for the same peer hits Busy and must NOT invalidate stream 1's refresh.
    let (stream_a2, _stream_b2) = tokio::io::duplex(1024);
    assert_eq!(
        sessions_a.serve(stream_a2, sa.clone()).await,
        PeerSessionEnd::Busy
    );

    for _ in 0..50 {
        if sessions_a.remote_permissions(&sa).unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sessions_a.remote_permissions(&sa).unwrap(),
        Some(PermissionSnapshot {
            revision: 1,
            permissions: vec!["control".into()],
        })
    );

    ta1.abort();
    tb1.abort();
    let _ = ta1.await;
    let _ = tb1.await;
}

#[cfg(all(target_os = "linux", feature = "lua"))]
#[test]
fn real_tls_loopback_discovers_signed_addresses_preserves_manual_and_reconnects_via_discovered() {
    use getter_operations::local_settings::{
        addresses::AddressScope,
        pairing::{Action, Decision},
    };
    use getter_rpc::{
        local_ipc,
        pairing::{LocalHost, PairingReply},
    };
    use std::{num::NonZeroUsize, os::unix::fs::PermissionsExt};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    for d in [dir_a.path(), dir_b.path()] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    let reserve = |addr: std::net::SocketAddr| {
        let sock = TcpSocket::new_v4().unwrap();
        sock.set_reuseaddr(true).unwrap();
        sock.bind(addr).unwrap();
        sock
    };
    let addr_b_manual = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    let addr_b_discovered = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };

    // Save B's manual address on A.
    let _seed_key = save_peer(dir_a.path(), &addr_b_manual.to_string());

    // Ordinary remote RPC must reject peer_discovered_addresses with -32601.
    let req = json!({
        "jsonrpc":"2.0","id":1,"method":"local.settings",
        "params":{"action": "peer_discovered_addresses", "peer_id": id_b}
    });
    let resp: serde_json::Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir_a.path(),
        &req.to_string(),
    ))
    .unwrap();
    assert_eq!(resp["error"]["code"], -32601);

    let tcp_dial = |address: String| async move {
        let addr: std::net::SocketAddr = address.parse().map_err(|_| Failure::Unreachable)?;
        assert!(addr.ip().is_loopback());
        TcpStream::connect(addr)
            .await
            .map_err(|_| Error::from(Failure::Unreachable))
    };

    // Start A's LocalHost inside local_ipc::run_core_with_host.
    let rt_a = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host_a = LocalHost::with_sessions(
        dir_a.path(),
        rt_a,
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(5),
        tcp_dial,
    )
    .unwrap();
    let control_a = host_a.control();
    let core_a_dir = dir_a.path().to_owned();
    let core_a = std::thread::spawn(move || {
        local_ipc::run_core_with_host(host_a, "desktop", true).unwrap();
    });

    let ipc_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let wait_ipc = std::time::Instant::now() + Duration::from_secs(10);
    while ipc_rt.block_on(local_ipc::connect(&core_a_dir)).is_err() {
        assert!(
            std::time::Instant::now() < wait_ipc,
            "core A IPC did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let ipc_settings = |params: serde_json::Value| -> serde_json::Value {
        let inner =
            json!({"jsonrpc":"2.0","id":1,"method":"local.settings","params":params}).to_string();
        let outer = json!({"jsonrpc":"2.0","id":1,"method":"core.bridge","params":{"method":"jsonRpc","args":{"request":inner}}}).to_string();
        let raw = local_ipc::request_blocking(&core_a_dir, &outer, "desktop").unwrap();
        let outer_resp: serde_json::Value = serde_json::from_str(&raw).unwrap();
        serde_json::from_str(outer_resp["result"].as_str().unwrap()).unwrap()
    };

    // Start B's LocalHost and explicitly advertise addr_b_discovered (rev 1, Loopback scope).
    let rt_b = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host_b = LocalHost::with_sessions(
        dir_b.path(),
        rt_b,
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(5),
        tcp_dial,
    )
    .unwrap();
    let adv1 = host_b
        .advertise_addresses(
            AddressScope::Loopback,
            vec![addr_b_discovered.to_string()],
            600,
        )
        .unwrap();
    assert_eq!(adv1.revision, 1);
    let incoming_b = host_b.incoming();
    let listener_b: TcpListener = host_b
        .runtime()
        .block_on(async { reserve(addr_b_manual).listen(4).unwrap() });
    let accept1 = host_b.runtime().spawn({
        let incoming = incoming_b.clone();
        async move {
            let (stream, peer_addr) = listener_b.accept().await.unwrap();
            incoming.accept_session(peer_addr, stream).await.unwrap()
        }
    });

    // Subscribe to watchPeerReviews and wake A to pair with B on addr_b_manual.
    let mut watch_stream = ipc_rt.block_on(local_ipc::connect(&core_a_dir)).unwrap();
    ipc_rt.block_on(async {
        let sub = json!({"jsonrpc":"2.0","method":"core.bridge","params":{"method":"watchPeerReviews","args":{}}});
        watch_stream.write_all(format!("{sub}\n").as_bytes()).await.unwrap();
        watch_stream.flush().await.unwrap();
    });
    let mut watch_lines = BufReader::new(watch_stream).lines();
    let _init = ipc_rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), watch_lines.next_line()).await
        })
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(
        ipc_settings(json!({"action": "peer_network_recovered"}))["result"]["notified"],
        true
    );

    let prompt_a = ipc_rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let line = tokio::time::timeout_at(deadline, watch_lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let ev: serde_json::Value = serde_json::from_str(&line).unwrap();
            if let Some(p) = ev["params"].get("pairing").filter(|v| v.is_object()) {
                break p.clone();
            }
        }
    });
    let reply_b = host_b.runtime().block_on(accept1).unwrap();
    let PairingReply::Review(prompt_b, _) = reply_b else {
        panic!("expected first-contact review on passive end B");
    };

    // Confirm both sides on the real TLS stream.
    let dir_a_dec = core_a_dir.clone();
    let pairing_id_a = prompt_a["pairing_id"].as_str().unwrap().to_owned();
    let fp_b = prompt_b.local_fingerprint.clone();
    let decide_a_thread = std::thread::spawn(move || {
        let inner = json!({
            "jsonrpc":"2.0","id":1,"method":"local.settings","params":{
                "action": "peer_decide",
                "pairing_id": pairing_id_a,
                "peer_fingerprint": fp_b,
                "permissions": ["inventory"],
            }
        })
        .to_string();
        let outer = json!({
            "jsonrpc":"2.0","id":1,"method":"core.bridge","params":{
                "method":"jsonRpc","args":{"request":inner}
            }
        })
        .to_string();
        let raw = local_ipc::request_blocking(&dir_a_dec, &outer, "desktop").unwrap();
        let outer_resp: serde_json::Value = serde_json::from_str(&raw).unwrap();
        serde_json::from_str::<serde_json::Value>(outer_resp["result"].as_str().unwrap()).unwrap()
    });
    host_b
        .contact(
            dir_b.path(),
            Action::Decide(Decision {
                pairing_id: prompt_b.pairing_id,
                peer_fingerprint: Some(prompt_a["local_fingerprint"].as_str().unwrap().to_owned()),
                permissions: Some(vec!["inventory".into()]),
            }),
        )
        .unwrap();
    assert_eq!(decide_a_thread.join().unwrap()["result"]["paired"], true);

    // A discovers B's signed address over the authenticated PeerSessions stream!
    let wait_disc = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let view = ipc_settings(json!({
            "action": "peer_discovered_addresses",
            "peer_id": id_b.to_ascii_uppercase(),
        }));
        if view["result"]["discovered_addresses"].is_object() {
            assert_eq!(view["result"]["peer_id"], id_b);
            assert_eq!(view["result"]["discovered_addresses"]["revision"], 1);
            assert_eq!(view["result"]["discovered_addresses"]["scope"], "loopback");
            assert_eq!(
                view["result"]["discovered_addresses"]["addresses"],
                json!([addr_b_discovered.to_string()])
            );
            break;
        }
        assert!(
            std::time::Instant::now() < wait_disc,
            "timed out waiting for TLS discovered address sync: {view}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Verify A's manual address is preserved untouched and B's ephemeral source port was NOT saved.
    let list_a = execute(dir_a.path(), Request::PeerList { legacy: None }).unwrap();
    let b_row = list_a["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(b_row["seeds"], json!([addr_b_manual.to_string()]));
    let list_b = execute(dir_b.path(), Request::PeerList { legacy: None }).unwrap();
    let a_row = list_b["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_a)
        .unwrap();
    assert_eq!(
        a_row["seeds"],
        json!([]),
        "inbound ephemeral source port must never be saved"
    );

    // Stop B on addr_b_manual and restart B ONLY on addr_b_discovered!
    host_b.stop();
    std::thread::sleep(Duration::from_millis(100));

    let rt_b2 = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host_b2 = LocalHost::with_sessions(
        dir_b.path(),
        rt_b2,
        NonZeroUsize::new(4).unwrap(),
        Duration::from_secs(5),
        tcp_dial,
    )
    .unwrap();
    // Restarted host_b2 allocates revision 2 automatically from disk so A accepts it!
    let adv2 = host_b2
        .advertise_addresses(
            AddressScope::Loopback,
            vec![addr_b_discovered.to_string()],
            600,
        )
        .unwrap();
    assert_eq!(adv2.revision, 2);
    let incoming_b2 = host_b2.incoming();
    let listener_b2: TcpListener = host_b2
        .runtime()
        .block_on(async { reserve(addr_b_discovered).listen(4).unwrap() });
    let accept2 = host_b2.runtime().spawn(async move {
        let (stream, peer_addr) = listener_b2.accept().await.unwrap();
        incoming_b2.accept_session(peer_addr, stream).await.unwrap()
    });

    // Wake A: manual address is tried first (starting point, fails with ECONNREFUSED),
    // then next wake rotates to B's verified discovered address and reconnects without prompting!
    let wait_accept = std::time::Instant::now() + Duration::from_secs(10);
    while !accept2.is_finished() {
        let _ = control_a.notify_network_recovered();
        assert!(
            std::time::Instant::now() < wait_accept,
            "timed out waiting for A to rotate from manual to discovered address"
        );
        std::thread::sleep(Duration::from_millis(80));
    }
    let reply_b2 = host_b2.runtime().block_on(accept2).unwrap();
    assert!(matches!(reply_b2, PairingReply::Paired));

    // Verify A accepted restarted host_b2's persisted revision == 2 announcement!
    let wait_rev2 = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let view = ipc_settings(json!({
            "action": "peer_discovered_addresses",
            "peer_id": id_b,
        }));
        if view["result"]["discovered_addresses"]["revision"] == 2 {
            break;
        }
        assert!(
            std::time::Instant::now() < wait_rev2,
            "timed out waiting for restarted host revision=2 sync: {view}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    host_b2.stop();
    drop(watch_lines);
    let _ = core_a;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn addresses_get_caps_reply_under_frame_limit_with_many_stored_peers() {
    use getter_operations::local_settings::{
        addresses::{self, AddressAnnouncement, AddressScope, SignedAddressAnnouncement},
        local_node_key,
        pairing::{self, Target},
    };
    use sha2::{Digest, Sha256};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let key_a_cert = local_node_key(dir_a.path()).unwrap();
    let key_b_cert = local_node_key(dir_b.path()).unwrap();
    let key_a_digest: [u8; 32] =
        Sha256::digest(key_a_cert.key.public_key().unwrap().as_ref()).into();
    let key_b_digest: [u8; 32] =
        Sha256::digest(key_b_cert.key.public_key().unwrap().as_ref()).into();
    let sa = Arc::new(
        PeerSession::from_transport(dir_a.path(), &id_a, key_a_digest, &id_b, key_b_digest)
            .unwrap(),
    );
    let sb = Arc::new(
        PeerSession::from_transport(dir_b.path(), &id_b, key_b_digest, &id_a, key_a_digest)
            .unwrap(),
    );
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();
    sb.commit_confirmed(vec!["inventory".into()]).unwrap();

    // Pair A with 20 additional peers and store signed Global announcements for all 20
    // (~140 KiB total if returned unbounded, which would exceed the 96 KiB Karet FRAME limit).
    let now = addresses::now_unix();

    let mut extra_dirs = Vec::new();
    for i in 0u8..20 {
        let dir_c = tempfile::tempdir().unwrap();
        let id_c = local_node_id(dir_c.path()).unwrap().to_string();
        let key_c_cert = local_node_key(dir_c.path()).unwrap();
        let key_c_digest: [u8; 32] =
            Sha256::digest(key_c_cert.key.public_key().unwrap().as_ref()).into();
        let fp_c = pairing::fingerprint(&key_c_digest);
        let sess =
            PeerSession::from_transport(dir_a.path(), &id_a, key_a_digest, &id_c, key_c_digest)
                .unwrap()
                .with_target(
                    Target::new(None, &format!("93.184.216.{}:7420", 40 + i), None).unwrap(),
                );
        sess.commit_confirmed(vec!["inventory".into()]).unwrap();

        let ann = AddressAnnouncement {
            peer_id: id_c,
            peer_fingerprint: fp_c,
            revision: 1,
            expires_at_unix: now + 600,
            scope: AddressScope::Global,
            addresses: vec![format!("93.184.216.{}:7420", 40 + i)],
        };
        let signed = SignedAddressAnnouncement::sign(ann, &key_c_cert, now).unwrap();
        assert!(addresses::record_announcement(dir_a.path(), &signed, now).unwrap());
        extra_dirs.push(dir_c);
    }

    // Serve A and B over duplex; B automatically calls addresses.get {} on startup.
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let (stream_a, stream_b) = tokio::io::duplex(256 * 1024);

    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a, p).await }
    });
    let tb = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb.clone();
        async move { s.serve(stream_b, p).await }
    });

    // Wait for permission sync and verify the session stays alive (does NOT end with Invalid).
    for _ in 0..80 {
        if sessions_b.remote_permissions(&sb).unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        !ta.is_finished() && !tb.is_finished(),
        "session must stay alive when >14 peer announcements are stored (reply must stay under FRAME)"
    );
    assert_eq!(
        sessions_b.remote_permissions(&sb).unwrap(),
        Some(PermissionSnapshot {
            revision: 1,
            permissions: vec!["inventory".into()],
        })
    );

    ta.abort();
    tb.abort();
    let _ = ta.await;
    let _ = tb.await;

    // Verify rotating propagation window: 4 successive addresses.get {} calls from a raw
    // peer cover all 20 stored peers (each reply <= 8 announcements, no starvation).
    let (stream_a2, mut stream_b2) = tokio::io::duplex(256 * 1024);
    let ta2 = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a2, p).await }
    });
    let mut reader = BufReader::new(&mut stream_b2);
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for req_id in 101..=104 {
        let req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"method\":\"addresses.get\",\"params\":{{}}}}\n"
        );
        reader.get_mut().write_all(req.as_bytes()).await.unwrap();
        reader.get_mut().flush().await.unwrap();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
            if let Some(method) = msg["method"].as_str() {
                let mid = &msg["id"];
                let reply = match method {
                    "permissions.get" => {
                        json!({"jsonrpc":"2.0","id":mid,"result":{"revision":1,"permissions":["inventory"]}})
                    }
                    "addresses.get" => {
                        json!({"jsonrpc":"2.0","id":mid,"result":{"announcements":[]}})
                    }
                    "heartbeat" => json!({"jsonrpc":"2.0","id":mid,"result":"pong"}),
                    _ => json!({"jsonrpc":"2.0","id":mid,"result":null}),
                };
                reader
                    .get_mut()
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
                reader.get_mut().flush().await.unwrap();
                continue;
            }
            if msg["id"] == req_id {
                let anns = msg["result"]["announcements"].as_array().unwrap();
                assert!(anns.len() <= 8, "reply exceeded 8-announcement cap");
                for a in anns {
                    seen.insert(a["announcement"]["peer_id"].as_str().unwrap().to_owned());
                }
                break;
            }
        }
    }
    assert_eq!(
        seen.len(),
        20,
        "rotating propagation window must cover all 20 stored peers"
    );
    ta2.abort();
    let _ = ta2.await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn peer_sessions_inventory_sync_enforces_grants_tracks_unknown_empty_and_preserves_on_revoke()
{
    use getter_operations::local_settings::{
        execute, grants::InventoryRuntime, local_node_key, Request,
    };
    use sha2::{Digest, Sha256};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_a.path()).unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_b.path()).unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let key_a_cert = local_node_key(dir_a.path()).unwrap();
    let key_b_cert = local_node_key(dir_b.path()).unwrap();
    let key_a_digest: [u8; 32] =
        Sha256::digest(key_a_cert.key.public_key().unwrap().as_ref()).into();
    let key_b_digest: [u8; 32] =
        Sha256::digest(key_b_cert.key.public_key().unwrap().as_ref()).into();

    // Ordinary remote RPC must reject local-only peer_inventory_capture with -32601.
    let remote_cap = json!({
        "jsonrpc":"2.0","id":1,"method":"local.settings",
        "params":{"action": "peer_inventory_capture"}
    });
    let resp: serde_json::Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir_b.path(),
        &remote_cap.to_string(),
    ))
    .unwrap();
    assert_eq!(resp["error"]["code"], -32601);

    let sa = Arc::new(
        PeerSession::from_transport(dir_a.path(), &id_a, key_a_digest, &id_b, key_b_digest)
            .unwrap(),
    );
    let sb = Arc::new(
        PeerSession::from_transport(dir_b.path(), &id_b, key_b_digest, &id_a, key_a_digest)
            .unwrap(),
    );
    // B grants A both inventory + cache (required for direct inventory.head).
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();
    sb.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();

    // A subscribes to B's inventory offline before connecting.
    let sub_before = execute(
        dir_a.path(),
        Request::PeerSubscription {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    let sub = execute(
        dir_a.path(),
        Request::SetPeerSubscription {
            peer_id: id_b.clone(),
            base_hash: sub_before["base_hash"].as_str().unwrap().to_owned(),
            inventory: true,
        },
    )
    .unwrap();
    assert_eq!(sub["inventory"], true);

    // Before any capture on B, A's cached inventory is unknown (null).
    let before = execute(
        dir_a.path(),
        Request::PeerInventory {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    assert!(
        before["cached_inventory"].is_null(),
        "unpublished inventory must be null: {before}"
    );

    // Attach process-lifetime InventoryRuntime to both PeerSessions.
    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    let rt_b = Arc::new(InventoryRuntime::new(dir_b.path()));
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a.clone()));
    sessions_b.set_inventory_runtime(Some(rt_b.clone()));

    let (stream_a, stream_b) = tokio::io::duplex(256 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a, p).await }
    });
    let tb = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb.clone();
        async move { s.serve(stream_b, p).await }
    });

    // Wait for initial connection + permission sync so A has queried B's head (establishing interest).
    for _ in 0..80 {
        if sessions_a.remote_permissions(&sa).unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 1. B captures an empty local startup snapshot -> pushes inventory.changed over live stream ->
    // A atomically stores a verified known-empty [] snapshot (distinct from unknown null!).
    let dir_b_cap = dir_b.path().to_owned();
    let rt_b_cap = rt_b.clone();
    let published = tokio::task::spawn_blocking(move || {
        rt_b_cap
            .capture(|| {
                getter_operations::startup::startup(
                    &dir_b_cap,
                    getter_core::autogen::InstalledInventory {
                        format: getter_core::autogen::INSTALLED_INVENTORY_FORMAT.to_owned(),
                        version: getter_core::autogen::INSTALLED_INVENTORY_VERSION,
                        items: Vec::new(),
                    },
                )
                .map_err(|e| Error::Storage(e.to_string()))
            })
            .unwrap()
    })
    .await
    .unwrap();
    assert!(published.apps().is_empty());

    let mut synced_empty = None;
    for _ in 0..100 {
        let view = execute(
            dir_a.path(),
            Request::PeerInventory {
                peer_id: id_b.clone(),
            },
        )
        .unwrap();
        if view["cached_inventory"].is_object() {
            synced_empty = Some(view);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let synced_empty = synced_empty.expect("timed out waiting for PeerSessions inventory sync");
    assert_eq!(synced_empty["cached_inventory"]["revision"], 1);
    assert_eq!(synced_empty["cached_inventory"]["apps"], json!([]));
    assert!(
        synced_empty["cached_inventory"]["captured_at_unix"]
            .as_i64()
            .unwrap()
            > 0
    );
    let captured_at = synced_empty["cached_inventory"]["captured_at_unix"]
        .as_i64()
        .unwrap();

    // 2. Revoke 'cache' permission on B (leaving only 'inventory') -> B denies direct inventory.head,
    // and A preserves its last valid cached snapshot untouched.
    let perms_b = execute(
        dir_b.path(),
        Request::PeerPermissions {
            peer_id: id_a.clone(),
        },
    )
    .unwrap();
    let base_hash = perms_b["base_hash"].as_str().unwrap().to_owned();
    execute(
        dir_b.path(),
        Request::SetPeerPermissions {
            peer_id: id_a.clone(),
            base_hash,
            permissions: vec!["inventory".into()],
        },
    )
    .unwrap();
    assert!(
        rt_b.head(&sb).unwrap().is_none(),
        "direct inventory.head must require both inventory and cache grants"
    );

    // Wake A's InventoryRuntime via network_restored() and verify the failed read preserves old snapshot.
    rt_a.network_restored();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let after_revoke = execute(
        dir_a.path(),
        Request::PeerInventory {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    assert_eq!(after_revoke["cached_inventory"]["revision"], 1);
    assert_eq!(
        after_revoke["cached_inventory"]["captured_at_unix"],
        captured_at
    );
    assert_eq!(after_revoke["cached_inventory"]["apps"], json!([]));

    ta.abort();
    tb.abort();
    let _ = ta.await;
    let _ = tb.await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancelled_serve_aborts_inventory_task_and_releases_runtime_arc() {
    use getter_operations::local_settings::{grants::InventoryRuntime, local_node_key};
    use sha2::{Digest, Sha256};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let key_a_digest: [u8; 32] = Sha256::digest(
        local_node_key(dir_a.path())
            .unwrap()
            .key
            .public_key()
            .unwrap()
            .as_ref(),
    )
    .into();
    let key_b_digest: [u8; 32] = Sha256::digest(
        local_node_key(dir_b.path())
            .unwrap()
            .key
            .public_key()
            .unwrap()
            .as_ref(),
    )
    .into();
    let sa = Arc::new(
        PeerSession::from_transport(dir_a.path(), &id_a, key_a_digest, &id_b, key_b_digest)
            .unwrap(),
    );
    let sb = Arc::new(
        PeerSession::from_transport(dir_b.path(), &id_b, key_b_digest, &id_a, key_a_digest)
            .unwrap(),
    );
    sa.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    sb.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    let weak_rt_a = Arc::downgrade(&rt_a);
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a));

    let (stream_a, stream_b) = tokio::io::duplex(64 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a, p).await }
    });
    let tb = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb.clone();
        async move { s.serve(stream_b, p).await }
    });

    for _ in 0..80 {
        if sessions_a.remote_permissions(&sa).unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Cancel serve() externally (simulating LocalHost::stop() or outer unpair select!).
    ta.abort();
    let _ = ta.await;
    sessions_a.set_inventory_runtime(None);

    // inventory_task must have been aborted on drop, releasing Arc<InventoryRuntime>.
    for _ in 0..50 {
        if weak_rt_a.upgrade().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        weak_rt_a.upgrade().is_none(),
        "cancelling PeerSessions::serve leaked inventory_task / Arc<InventoryRuntime>"
    );

    tb.abort();
    let _ = tb.await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn inventory_rpc_fails_closed_when_runtime_absent_and_verifies_active_on_changed() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (sa, _sb) = open_pair(dir_a.path(), dir_b.path(), [81; 32], None, None);
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();

    // No InventoryRuntime attached on sessions_a.
    let sessions_a = Arc::new(PeerSessions::default());
    let (stream_a, mut stream_b) = tokio::io::duplex(64 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a, p).await }
    });

    let mut reader = BufReader::new(&mut stream_b);
    async fn send_and_recv(
        reader: &mut BufReader<&mut tokio::io::DuplexStream>,
        id: i64,
        method: &'static str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let req = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        reader
            .get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        reader.get_mut().flush().await.unwrap();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
            if let Some(m) = msg["method"].as_str() {
                let mid = &msg["id"];
                let reply = match m {
                    "permissions.get" => {
                        json!({"jsonrpc":"2.0","id":mid,"result":{"revision":1,"permissions":["inventory"]}})
                    }
                    "addresses.get" => {
                        json!({"jsonrpc":"2.0","id":mid,"result":{"announcements":[]}})
                    }
                    "heartbeat" => json!({"jsonrpc":"2.0","id":mid,"result":"pong"}),
                    _ => json!({"jsonrpc":"2.0","id":mid,"result":null}),
                };
                reader
                    .get_mut()
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
                reader.get_mut().flush().await.unwrap();
                continue;
            }
            if msg["id"] == id {
                return msg;
            }
        }
    }

    // inventory.head and status.get must fail closed (-32603), never return Ok(null).
    let head_resp = send_and_recv(&mut reader, 201, "inventory.head", json!({})).await;
    assert_eq!(head_resp["error"]["code"], -32603);
    let status_resp = send_and_recv(&mut reader, 202, "status.get", json!({"node": 1})).await;
    assert_eq!(status_resp["error"]["code"], -32603);
    let changed_resp = send_and_recv(&mut reader, 203, "inventory.changed", json!({})).await;
    assert_eq!(changed_resp["result"], true);

    ta.abort();
    let _ = ta.await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn peer_sessions_inventory_non_empty_delta_and_pre_localhost_publish() {
    use getter_core::autogen::{
        InstalledInventory, INSTALLED_INVENTORY_FORMAT, INSTALLED_INVENTORY_VERSION,
    };
    use getter_operations::{
        device_inventory,
        local_settings::{execute, grants::InventoryRuntime, local_node_key, Request},
        startup::{self, StartupAppSummary, UpdateStatus},
    };
    use getter_rpc::pairing::LocalHost;
    use sha2::{Digest, Sha256};
    use std::num::NonZeroUsize;

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let key_a_digest: [u8; 32] = Sha256::digest(
        local_node_key(dir_a.path())
            .unwrap()
            .key
            .public_key()
            .unwrap()
            .as_ref(),
    )
    .into();
    let key_b_digest: [u8; 32] = Sha256::digest(
        local_node_key(dir_b.path())
            .unwrap()
            .key
            .public_key()
            .unwrap()
            .as_ref(),
    )
    .into();

    let sa = Arc::new(
        PeerSession::from_transport(dir_a.path(), &id_a, key_a_digest, &id_b, key_b_digest)
            .unwrap(),
    );
    let sb = Arc::new(
        PeerSession::from_transport(dir_b.path(), &id_b, key_b_digest, &id_a, key_a_digest)
            .unwrap(),
    );
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();
    sb.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();

    // 1 & 2. Run synchronous LocalHost lifecycle checks outside the outer Tokio runtime.
    let pre_inv = InstalledInventory {
        format: INSTALLED_INVENTORY_FORMAT.to_owned(),
        version: INSTALLED_INVENTORY_VERSION,
        items: Vec::new(),
    };
    let dir_b_pre = dir_b.path().to_owned();
    let sb_pre = sb.clone();
    let pre_inv_clone = pre_inv.clone();
    tokio::task::spawn_blocking(move || {
        // 1. Unscanned/headless profile: LocalHost does NOT fabricate known-empty [].
        let dir_headless = tempfile::tempdir().unwrap();
        let rt_hl = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let host_hl = LocalHost::new(
            dir_headless.path(),
            rt_hl,
            NonZeroUsize::new(2).unwrap(),
            Duration::from_secs(2),
            |_dir, _target| async move {
                Err::<
                    getter_rpc::pairing::Contact<
                        (tokio::io::DuplexStream, Arc<PeerSession>),
                        std::future::Ready<
                            Result<(tokio::io::DuplexStream, Arc<PeerSession>), Error>,
                        >,
                    >,
                    _,
                >(Error::from(Failure::Unreachable))
            },
            |_stream, _peer| async {},
        );
        assert!(
            host_hl.capture_inventory().is_err(),
            "unscanned profile must not fabricate empty inventory"
        );
        host_hl.stop();

        // 2. Inventory captured BEFORE LocalHost starts is published automatically when LocalHost starts!
        device_inventory::save_installed_inventory(&dir_b_pre, &pre_inv_clone).unwrap();
        let rt_pre = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let host_b = LocalHost::new(
            &dir_b_pre,
            rt_pre,
            NonZeroUsize::new(2).unwrap(),
            Duration::from_secs(2),
            |_dir, _target| async move {
                Err::<
                    getter_rpc::pairing::Contact<
                        (tokio::io::DuplexStream, Arc<PeerSession>),
                        std::future::Ready<
                            Result<(tokio::io::DuplexStream, Arc<PeerSession>), Error>,
                        >,
                    >,
                    _,
                >(Error::from(Failure::Unreachable))
            },
            |_stream, _peer| async {},
        );
        let mut pre_published = false;
        for _ in 0..80 {
            if matches!(host_b.inventory_runtime().head(&sb_pre), Ok(Some(v)) if !v.is_null()) {
                pre_published = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            pre_published,
            "inventory captured before LocalHost start must be published automatically on start"
        );
        host_b.stop();
    })
    .await
    .unwrap();

    // 3. Non-empty 2-app snapshot + delta-by-digest update over PeerSessions Karet JSON-RPC wire.
    let sub_before = execute(
        dir_a.path(),
        Request::PeerSubscription {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    execute(
        dir_a.path(),
        Request::SetPeerSubscription {
            peer_id: id_b.clone(),
            base_hash: sub_before["base_hash"].as_str().unwrap().to_owned(),
            inventory: true,
        },
    )
    .unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    let rt_b = Arc::new(InventoryRuntime::new(dir_b.path()));
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a.clone()));
    sessions_b.set_inventory_runtime(Some(rt_b.clone()));

    let (stream_a, stream_b) = tokio::io::duplex(256 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a, p).await }
    });
    let tb = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb.clone();
        async move { s.serve(stream_b, p).await }
    });

    for _ in 0..80 {
        if sessions_a.remote_permissions(&sa).unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let make_app = |pkg: &str, name: &str, ver: &str| StartupAppSummary {
        package_id: pkg.to_owned(),
        repository_id: None,
        name: Some(name.to_owned()),
        platforms: Vec::new(),
        favorite: false,
        pin_version: None,
        invalid_version_regex: None,
        include_version_regex: None,
        installed_version_spans: Vec::new(),
        latest_version_spans: Vec::new(),
        installed_target: None,
        installed_version: Some(ver.to_owned()),
        effective_installed_version: Some(ver.to_owned()),
        latest_version: Some(ver.to_owned()),
        update_status: UpdateStatus::UpToDate,
        warning: Default::default(),
        diagnostics: Vec::new(),
    };

    // Publish 2-app snapshot (rev 2 since pre-LocalHost published rev 1).
    let dir_b1 = dir_b.path().to_owned();
    let rt_b1 = rt_b.clone();
    let mut base_snap =
        tokio::task::spawn_blocking(move || startup::startup(&dir_b1, pre_inv).unwrap())
            .await
            .unwrap();
    base_snap.apps = vec![
        make_app("android/com.example.alpha", "Alpha", "1.0.0"),
        make_app("android/com.example.beta", "Beta", "2.0.0"),
    ];
    let snap1 = base_snap.clone();
    tokio::task::spawn_blocking(move || rt_b1.capture(|| Ok(snap1)).unwrap())
        .await
        .unwrap();

    let mut rev_after_1 = 0u64;
    for _ in 0..100 {
        let view = execute(
            dir_a.path(),
            Request::PeerInventory {
                peer_id: id_b.clone(),
            },
        )
        .unwrap();
        if view["cached_inventory"]["apps"]
            .as_array()
            .is_some_and(|a| a.len() == 2)
        {
            rev_after_1 = view["cached_inventory"]["revision"].as_u64().unwrap();
            assert_eq!(
                view["cached_inventory"]["apps"][0]["package_id"],
                "android/com.example.alpha"
            );
            assert_eq!(
                view["cached_inventory"]["apps"][1]["installed_version"],
                "2.0.0"
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        rev_after_1 >= 1,
        "timed out waiting for 2-app inventory sync"
    );

    // Publish delta update: alpha unchanged (reused by digest), beta bumped to 2.1.0.
    let mut snap2 = base_snap;
    snap2.apps[1].installed_version = Some("2.1.0".to_owned());
    snap2.apps[1].effective_installed_version = Some("2.1.0".to_owned());
    snap2.apps[1].latest_version = Some("2.1.0".to_owned());
    let rt_b2 = rt_b.clone();
    tokio::task::spawn_blocking(move || rt_b2.capture(|| Ok(snap2)).unwrap())
        .await
        .unwrap();

    let mut synced_delta = false;
    for _ in 0..100 {
        let view = execute(
            dir_a.path(),
            Request::PeerInventory {
                peer_id: id_b.clone(),
            },
        )
        .unwrap();
        if view["cached_inventory"]["revision"].as_u64() == Some(rev_after_1 + 1) {
            assert_eq!(
                view["cached_inventory"]["apps"][0]["package_id"],
                "android/com.example.alpha"
            );
            assert_eq!(
                view["cached_inventory"]["apps"][0]["installed_version"],
                "1.0.0"
            );
            assert_eq!(
                view["cached_inventory"]["apps"][1]["package_id"],
                "android/com.example.beta"
            );
            assert_eq!(
                view["cached_inventory"]["apps"][1]["installed_version"],
                "2.1.0"
            );
            synced_delta = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        synced_delta,
        "timed out waiting for delta-by-digest inventory update"
    );

    ta.abort();
    tb.abort();
    let _ = ta.await;
    let _ = tb.await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ordered_coalescing_publisher_never_regresses_and_uses_in_memory_peer_snapshot() {
    use getter_core::autogen::InstalledInventory;
    use getter_operations::local_settings::grants::InventoryRuntime;
    use getter_rpc::pairing::{record_local_startup_snapshot, Contact, LocalHost};
    use std::num::NonZeroUsize;

    // 1. Pre-LocalHost in-memory snapshot is published on start without creating installed-inventory.json.
    let dir_pre = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_pre.path()).unwrap();
    {
        use sha2::{Digest, Sha256};
        let peer_dir = tempfile::tempdir().unwrap();
        let id_self = getter_operations::local_settings::local_node_id(dir_pre.path())
            .unwrap()
            .to_string();
        let id_peer = getter_operations::local_settings::local_node_id(peer_dir.path())
            .unwrap()
            .to_string();
        let k_self: [u8; 32] = Sha256::digest(
            getter_operations::local_settings::local_node_key(dir_pre.path())
                .unwrap()
                .key
                .public_key()
                .unwrap()
                .as_ref(),
        )
        .into();
        let k_peer: [u8; 32] = Sha256::digest(
            getter_operations::local_settings::local_node_key(peer_dir.path())
                .unwrap()
                .key
                .public_key()
                .unwrap()
                .as_ref(),
        )
        .into();
        let sess = getter_operations::local_settings::grants::PeerSession::from_transport(
            dir_pre.path(),
            &id_self,
            k_self,
            &id_peer,
            k_peer,
        )
        .unwrap();
        sess.commit_confirmed(vec!["inventory".into(), "cache".into()])
            .unwrap();
    }
    use getter_operations::startup::{StartupAppSummary, UpdateStatus};
    let base_snap =
        getter_operations::startup::startup(dir_pre.path(), InstalledInventory::new(vec![]))
            .unwrap();
    let make_snap = move |version: &str| {
        let mut s = base_snap.clone();
        s.apps = vec![StartupAppSummary {
            package_id: "android/com.example.order".to_owned(),
            repository_id: None,
            name: Some("OrderTest".to_owned()),
            platforms: Vec::new(),
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            installed_version_spans: Vec::new(),
            latest_version_spans: Vec::new(),
            installed_target: None,
            installed_version: Some(version.to_owned()),
            effective_installed_version: Some(version.to_owned()),
            latest_version: Some(version.to_owned()),
            update_status: UpdateStatus::UpToDate,
            warning: Default::default(),
            diagnostics: Vec::new(),
        }];
        s
    };

    let snap_0_9 = make_snap("0.9.0");
    // Remove the file written by our helper startup() call above so we prove record_local_startup_snapshot
    // and LocalHost::new themselves do not create installed-inventory.json.
    let _ = getter_operations::device_inventory::clear_installed_inventory(dir_pre.path());
    record_local_startup_snapshot(snap_0_9);
    assert!(
        getter_operations::device_inventory::load_installed_inventory(dir_pre.path()).is_none(),
        "recording in-memory peer snapshot must not create shared installed-inventory.json"
    );

    let dir_pre_path = dir_pre.path().to_owned();
    tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let host = LocalHost::new(
            &dir_pre_path,
            rt,
            NonZeroUsize::new(2).unwrap(),
            Duration::from_secs(2),
            |_dir, _target| async move {
                Err::<
                    Contact<
                        (tokio::io::DuplexStream, Arc<PeerSession>),
                        std::future::Ready<
                            Result<(tokio::io::DuplexStream, Arc<PeerSession>), Error>,
                        >,
                    >,
                    _,
                >(Error::from(Failure::Unreachable))
            },
            |_stream, _peer| async {},
        );

        let runtime: Arc<InventoryRuntime> = host.inventory_runtime();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while runtime.latest().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        let initial = runtime
            .latest()
            .expect("pre-recorded in-memory snapshot should publish on LocalHost startup");
        assert_eq!(initial.apps().len(), 1);
        assert_eq!(
            initial.apps()[0]["installed_version"].as_str(),
            Some("0.9.0")
        );
        assert!(
            getter_operations::device_inventory::load_installed_inventory(&dir_pre_path).is_none(),
            "LocalHost startup publish must not write shared installed-inventory.json"
        );

        // 2. Burst 20 ordered snapshots; single coalescing publisher must never regress to an older one.
        for i in 1..=20 {
            host.publish_startup_snapshot(make_snap(&format!("{i}.0.0")));
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(cur) = runtime.latest() {
                if cur
                    .apps()
                    .first()
                    .and_then(|a| a["installed_version"].as_str())
                    == Some("20.0.0")
                {
                    break;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for latest coalesced snapshot 20.0.0; got {:?}",
                runtime.latest().map(|c| c
                    .apps()
                    .first()
                    .and_then(|a| a["installed_version"].as_str().map(str::to_owned)))
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        // Stay settled at 20.0.0 (no straggler concurrent task can overwrite it with an earlier version).
        std::thread::sleep(Duration::from_millis(100));
        let final_pub = runtime.latest().unwrap();
        assert_eq!(
            final_pub.apps()[0]["installed_version"].as_str(),
            Some("20.0.0"),
            "publisher regressed to an older snapshot"
        );
        host.stop();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_session_drop_drains_gracefully_and_releases_slot_and_runtime_arc() {
    use getter_operations::local_settings::{grants::InventoryRuntime, local_node_key};
    use sha2::{Digest, Sha256};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let key_a_digest: [u8; 32] = Sha256::digest(
        local_node_key(dir_a.path())
            .unwrap()
            .key
            .public_key()
            .unwrap()
            .as_ref(),
    )
    .into();
    let key_b_digest: [u8; 32] = Sha256::digest(
        local_node_key(dir_b.path())
            .unwrap()
            .key
            .public_key()
            .unwrap()
            .as_ref(),
    )
    .into();
    let sa = Arc::new(
        PeerSession::from_transport(dir_a.path(), &id_a, key_a_digest, &id_b, key_b_digest)
            .unwrap(),
    );
    let sb = Arc::new(
        PeerSession::from_transport(dir_b.path(), &id_b, key_b_digest, &id_a, key_a_digest)
            .unwrap(),
    );
    sa.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    sb.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    let weak_rt_a = Arc::downgrade(&rt_a);
    let sessions_a = Arc::new(PeerSessions::new(1, 8));
    let sessions_b = Arc::new(PeerSessions::new(1, 8));
    sessions_a.set_inventory_runtime(Some(rt_a));

    let (stream_a, stream_b) = tokio::io::duplex(64 * 1024);
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move {
            tokio::select! {
                _ = s.serve(stream_a, p) => {}
                _ = cancel_rx => {}
            }
        }
    });
    let tb = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb.clone();
        async move { s.serve(stream_b, p).await }
    });

    // Wait for initial handshake so slot is occupied and inventory_task is running.
    for _ in 0..80 {
        if sessions_a.remote_permissions(&sa).unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(sessions_a.available().0, 0);

    // Cancel outer select! (same path as LocalHost::new_with_sessions / Incoming::accept):
    // LiveSession drops -> _shutdown fires -> supervise drains & awaits drained.await -> releases _slot,
    // and AbortOnDrop inside serve() aborts inventory_task without leaking InventoryRuntime.
    let _ = cancel_tx.send(());
    ta.await.unwrap();

    let mut slot_released = false;
    for _ in 0..80 {
        if sessions_a.available().0 == 1 {
            slot_released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        slot_released,
        "dropping LiveSession must gracefully drain supervise and release the session slot"
    );

    tb.abort();
    let _ = tb.await;
    sessions_a.set_inventory_runtime(None);
    drop(sessions_a);
    drop(sessions_b);

    let mut released = false;
    for _ in 0..80 {
        if weak_rt_a.upgrade().is_none() {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        released,
        "dropping LiveSession must abort inventory_task and release InventoryRuntime Arc"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn clearing_inventory_withdraws_live_publication_and_republish_stays_monotonic() {
    use getter_core::autogen::{InstalledInventory, InstalledInventoryItem};
    use getter_operations::device_inventory;
    use getter_operations::local_settings::{execute, local_node_key, Request};
    use getter_rpc::pairing::{Contact, LocalHost};
    use sha2::{Digest, Sha256};
    use std::num::NonZeroUsize;

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_a.path()).unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_b.path()).unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let digest = |dir: &Path| -> [u8; 32] {
        Sha256::digest(
            local_node_key(dir)
                .unwrap()
                .key
                .public_key()
                .unwrap()
                .as_ref(),
        )
        .into()
    };
    let (ka, kb) = (digest(dir_a.path()), digest(dir_b.path()));
    let sa = Arc::new(PeerSession::from_transport(dir_a.path(), &id_a, ka, &id_b, kb).unwrap());
    let sb = Arc::new(PeerSession::from_transport(dir_b.path(), &id_b, kb, &id_a, ka).unwrap());
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();
    sb.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    let sub_before = execute(
        dir_a.path(),
        Request::PeerSubscription {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    execute(
        dir_a.path(),
        Request::SetPeerSubscription {
            peer_id: id_b.clone(),
            base_hash: sub_before["base_hash"].as_str().unwrap().to_owned(),
            inventory: true,
        },
    )
    .unwrap();

    // Track the package from a tiny local repo so startup() surfaces its installed version.
    let repo_root = dir_b.path().join("test-repo");
    let pkg_dir = repo_root.join("android/com.example.clear");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{"type":"android:app","display_name":"Clear","android":{"package_name":"com.example.clear"}}"#,
    )
    .unwrap();
    std::fs::write(pkg_dir.join("Manifest"), "").unwrap();
    let repository_id: getter_core::RepositoryId = "official".parse().unwrap();
    getter_operations::text_state_store::upsert_repository(
        dir_b.path(),
        &repository_id,
        Some(&repo_root),
        Some(getter_core::RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        dir_b.path(),
        &getter_storage::TrackedPackageUpsert {
            package_id: "android/com.example.clear".parse().unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: Some(repository_id),
            package_resolution: getter_storage::StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();

    let save = |version: &str| {
        device_inventory::save_installed_inventory(
            dir_b.path(),
            &InstalledInventory::new(vec![InstalledInventoryItem::AndroidPackage {
                package_name: "com.example.clear".to_owned(),
                label: Some("Clear".to_owned()),
                version_name: Some(version.to_owned()),
                version_code: Some(1),
            }]),
        )
        .unwrap();
    };
    let head_revision = || -> Option<i64> {
        let raw =
            std::fs::read_to_string(dir_b.path().join("var/lib/getter/peer/inventory-head.json"))
                .ok()?;
        let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
        v["head"]["revision"].as_i64()
    };
    let cached = || -> serde_json::Value {
        execute(
            dir_a.path(),
            Request::PeerInventory {
                peer_id: id_b.clone(),
            },
        )
        .unwrap()["cached_inventory"]
            .clone()
    };

    // Running LocalHost on B publishes the persisted device inventory (spelled with a
    // trailing "/." to exercise key normalization).
    save("1.0.0");
    let host_b = tokio::task::spawn_blocking({
        let dir = dir_b.path().join(".");
        move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            LocalHost::new(
                &dir,
                rt,
                NonZeroUsize::new(2).unwrap(),
                Duration::from_secs(2),
                |_dir, _target| async move {
                    Err::<
                        Contact<
                            (tokio::io::DuplexStream, Arc<PeerSession>),
                            std::future::Ready<
                                Result<(tokio::io::DuplexStream, Arc<PeerSession>), Error>,
                            >,
                        >,
                        _,
                    >(Error::from(Failure::Unreachable))
                },
                |_stream, _peer| async {},
            )
        }
    })
    .await
    .unwrap();
    let runtime_b = host_b.inventory_runtime();
    for _ in 0..200 {
        if runtime_b.latest().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        runtime_b.latest().is_some(),
        "LocalHost should publish persisted inventory"
    );
    let rev1 = head_revision().expect("head persisted");

    // Live session A <-> B.
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(Arc::new(
        getter_operations::local_settings::grants::InventoryRuntime::new(dir_a.path()),
    )));
    sessions_b.set_inventory_runtime(Some(runtime_b.clone()));
    let (stream_a, stream_b) = tokio::io::duplex(256 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = sa.clone();
        async move { s.serve(stream_a, p).await }
    });
    let tb = tokio::spawn({
        let s = sessions_b.clone();
        let p = sb.clone();
        async move { s.serve(stream_b, p).await }
    });
    let mut synced = false;
    for _ in 0..200 {
        if cached()["revision"].as_i64() == Some(rev1) {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        synced,
        "A should cache B's published inventory: {}",
        cached()
    );
    let cached_before_clear = cached();

    // Clear through the same entry the bridges use, with a different spelling of the dir.
    device_inventory::clear_installed_inventory(dir_b.path()).unwrap();
    host_b.record_device_inventory_set(true);
    let mut withdrawn = false;
    for _ in 0..200 {
        if runtime_b.latest().is_none() {
            withdrawn = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        withdrawn,
        "clearing inventory must withdraw what the running LocalHost already published"
    );
    assert_eq!(
        head_revision(),
        Some(rev1),
        "withdrawal must keep inventory-head.json so revisions stay monotonic"
    );

    // Connected peer A handles the withdrawal cleanly: session stays live and keeps its
    // last verified copy (null head means unknown, never clears a copy).
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !ta.is_finished() && !tb.is_finished(),
        "live session must survive withdrawal"
    );
    assert!(sessions_a.remote_permissions(&sa).unwrap().is_some());
    assert_eq!(
        cached(),
        cached_before_clear,
        "withdrawal must not corrupt A's cached copy"
    );
    assert!(
        runtime_b.latest().is_none(),
        "withdrawn publication must stay withdrawn"
    );

    // Republish newer inventory: revision must advance past the pre-clear revision.
    // Track a second package so the republished content differs with or without lua.
    getter_operations::text_state_store::upsert_tracked_package(
        dir_b.path(),
        &getter_storage::TrackedPackageUpsert {
            package_id: "android/com.example.second".parse().unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: None,
            package_resolution: getter_storage::StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    save("2.0.0");
    host_b.record_device_inventory_set(false);
    let mut rev2 = None;
    for _ in 0..200 {
        if let Some(p) = runtime_b.latest() {
            if p.apps().len() == 2 {
                rev2 = head_revision();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let rev2 = rev2.unwrap_or_else(|| {
        panic!(
            "republish after clear should publish 2.0.0; latest={:?} disk={:?} head={:?}",
            runtime_b.latest().map(|p| p.apps().to_vec()),
            device_inventory::load_installed_inventory(dir_b.path())
                .map(|p| p.inventory.items.len()),
            head_revision()
        )
    });
    assert!(
        rev2 > rev1,
        "revision must stay monotonic after republish: {rev1} -> {rev2}"
    );
    let mut resynced = false;
    for _ in 0..200 {
        if cached()["revision"].as_i64() == Some(rev2) {
            resynced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        resynced,
        "A should accept the newer revision after withdrawal: {}",
        cached()
    );
    assert_eq!(cached()["apps"].as_array().unwrap().len(), 2);

    ta.abort();
    tb.abort();
    let _ = ta.await;
    let _ = tb.await;
    tokio::task::spawn_blocking(move || host_b.stop())
        .await
        .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn capture_in_flight_during_withdrawal_cannot_resurrect_publication() {
    use getter_core::autogen::InstalledInventory;
    use getter_operations::local_settings::{grants::InventoryRuntime, local_node_key};
    use sha2::{Digest, Sha256};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_a.path()).unwrap();
    let digest = |dir: &Path| -> [u8; 32] {
        Sha256::digest(
            local_node_key(dir)
                .unwrap()
                .key
                .public_key()
                .unwrap()
                .as_ref(),
        )
        .into()
    };
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let sa = PeerSession::from_transport(
        dir_a.path(),
        &id_a,
        digest(dir_a.path()),
        &id_b,
        digest(dir_b.path()),
    )
    .unwrap();
    sa.commit_confirmed(vec!["inventory".into()]).unwrap();

    let rt = InventoryRuntime::new(dir_a.path());
    let snap = || {
        getter_operations::startup::startup(dir_a.path(), InstalledInventory::new(vec![])).unwrap()
    };
    rt.capture(|| Ok(snap())).unwrap();
    assert!(rt.latest().is_some());

    // Withdrawal lands while a capture is in flight (inside its capture closure).
    let result = rt.capture(|| {
        rt.clear_publication().unwrap();
        Ok(snap())
    });
    assert!(
        result.is_err(),
        "capture started before withdrawal must not commit"
    );
    assert!(
        rt.latest().is_none(),
        "in-flight capture must not resurrect a withdrawn publication"
    );

    // A capture started after the withdrawal publishes normally.
    rt.capture(|| Ok(snap())).unwrap();
    assert!(rt.latest().is_some());
}
