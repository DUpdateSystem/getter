//! Item 4: product multi-request relay over authenticated peer sessions.
//! Three in-memory nodes C <-> B <-> A. No sockets, devices, or remote execution.

#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    addresses::now_unix,
    execute,
    grants::{
        InventoryRuntime, PeerSession, PendingRelayRequest, Reconciliation, RelayOp,
        SealedRelayReply,
    },
    local_node_id, local_node_key, Error, Request,
};
use getter_rpc::pairing::session::PeerSessions;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadBuf},
    task::JoinHandle,
};

fn digest(dir: &Path) -> [u8; 32] {
    let key = local_node_key(dir).unwrap();
    Sha256::digest(key.key.public_key().unwrap().as_ref()).into()
}

fn session(local_dir: &Path, peer_dir: &Path) -> Arc<PeerSession> {
    let local = local_node_id(local_dir).unwrap().to_string();
    let peer = local_node_id(peer_dir).unwrap().to_string();
    Arc::new(
        PeerSession::from_transport(
            local_dir,
            &local,
            digest(local_dir),
            &peer,
            digest(peer_dir),
        )
        .unwrap(),
    )
}

/// Wait until every listed session route is ready, failing after a bounded time.
async fn wait_for_routes(routes: &[(&Arc<PeerSessions>, &Path, &Path)]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let ready = routes.iter().all(|(sessions, local, peer)| {
            let local = local_node_id(local).unwrap().to_string();
            let peer = local_node_id(peer).unwrap().to_string();
            sessions.is_route_ready(&local, &peer)
        });
        if ready {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "peer session routes were not ready within 10 seconds"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn set_permissions(dir: &Path, peer_id: &str, permissions: Vec<String>) {
    let perms = execute(
        dir,
        Request::PeerPermissions {
            peer_id: peer_id.to_owned(),
        },
    )
    .unwrap();
    execute(
        dir,
        Request::SetPeerPermissions {
            peer_id: peer_id.to_owned(),
            base_hash: perms["base_hash"].as_str().unwrap().to_owned(),
            permissions,
        },
    )
    .unwrap();
}

fn publish_apps(dir: &Path, rt: &Arc<InventoryRuntime>, package_names: &[&str]) {
    let world = dir.join("var/lib/portage/world");
    std::fs::create_dir_all(world.parent().unwrap()).unwrap();
    let world_text: String = package_names
        .iter()
        .map(|name| format!("android/{name}::official\n"))
        .collect();
    std::fs::write(&world, world_text).unwrap();
    let dir = dir.to_owned();
    let rt = rt.clone();
    let items: Vec<getter_core::autogen::InstalledInventoryItem> = package_names
        .iter()
        .enumerate()
        .map(
            |(i, name)| getter_core::autogen::InstalledInventoryItem::AndroidPackage {
                package_name: (*name).to_owned(),
                version_name: Some(format!("1.{i}.0")),
                version_code: Some((i as i64) + 1),
                label: Some(format!("App {i}")),
            },
        )
        .collect();
    std::thread::spawn(move || {
        rt.capture(|| {
            getter_operations::startup::startup(
                &dir,
                getter_core::autogen::InstalledInventory {
                    format: getter_core::autogen::INSTALLED_INVENTORY_FORMAT.to_owned(),
                    version: getter_core::autogen::INSTALLED_INVENTORY_VERSION,
                    items,
                },
            )
            .map_err(|e| Error::Storage(e.to_string()))
        })
        .unwrap();
    })
    .join()
    .unwrap();
}

/// Wire tap wrapper to prove bridge B never sees plaintext inventory data.
struct WireTap {
    inner: DuplexStream,
    observed: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for WireTap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            self.observed
                .lock()
                .unwrap()
                .extend_from_slice(&buf.filled()[before..]);
        }
        poll
    }
}

impl AsyncWrite for WireTap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            self.observed.lock().unwrap().extend_from_slice(&buf[..*n]);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct RawPeer {
    reader: BufReader<DuplexStream>,
}

impl RawPeer {
    fn start(stream: DuplexStream) -> Self {
        Self {
            reader: BufReader::new(stream),
        }
    }

    async fn call_raw(&mut self, id: i64, params: Value) -> Value {
        let req = json!({"jsonrpc":"2.0","id":id,"method":"relay.request","params":params});
        self.reader
            .get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        self.reader.get_mut().flush().await.unwrap();
        loop {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "stream closed");
            let msg: Value = serde_json::from_str(&line).unwrap();
            if let Some(method) = msg["method"].as_str() {
                let mid = &msg["id"];
                let reply = match method {
                    "permissions.get" => {
                        json!({"jsonrpc":"2.0","id":mid,"result":{"revision":1,"permissions":["control"]}})
                    }
                    "addresses.get" => {
                        json!({"jsonrpc":"2.0","id":mid,"result":{"announcements":[]}})
                    }
                    "heartbeat" => json!({"jsonrpc":"2.0","id":mid,"result":"pong"}),
                    _ => json!({"jsonrpc":"2.0","id":mid,"result":null}),
                };
                self.reader
                    .get_mut()
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
                self.reader.get_mut().flush().await.unwrap();
                continue;
            }
            if msg["id"] == id {
                return msg;
            }
        }
    }
}

#[tokio::test]
async fn bridge_relays_e2e_sealed_inventory_reads_and_reconciliation_via_client_api() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    // End-to-end pairing between A and C (offline; they do NOT have a direct stream).
    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();

    // C subscribes to A's inventory offline.
    let sub_before = execute(
        dir_c.path(),
        Request::PeerSubscription {
            peer_id: id_a.clone(),
        },
    )
    .unwrap();
    execute(
        dir_c.path(),
        Request::SetPeerSubscription {
            peer_id: id_a.clone(),
            base_hash: sub_before["base_hash"].as_str().unwrap().to_owned(),
            inventory: true,
        },
    )
    .unwrap();

    // Hop-by-hop pairing with bridge B: B has NO inventory/cache/forward grant and NO subscription!
    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec!["control".into()]).unwrap();
    b_a.commit_confirmed(vec!["control".into()]).unwrap();
    b_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_b.commit_confirmed(vec!["control".into()]).unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    let rt_c = Arc::new(InventoryRuntime::new(dir_c.path()));
    let secret_pkg = "com.example.secret.relayed.app";
    publish_apps(dir_a.path(), &rt_a, &[secret_pkg, "com.example.other.app"]);

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a.clone()));
    sessions_c.set_inventory_runtime(Some(rt_c.clone()));

    let bridge_wire = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (sa, sb_a_raw) = tokio::io::duplex(256 * 1024);
    let sb_a = WireTap {
        inner: sb_a_raw,
        observed: bridge_wire.clone(),
    };
    let (sb_c_raw, sc) = tokio::io::duplex(256 * 1024);
    let sb_c = WireTap {
        inner: sb_c_raw,
        observed: bridge_wire.clone(),
    };

    let ta: JoinHandle<_> = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_b.clone();
        async move { s.serve(sa, p).await }
    });
    let tb_a = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_a.clone();
        async move { s.serve(sb_a, p).await }
    });
    let tb_c = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c, p).await }
    });
    let tc = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_b.clone();
        async move { s.serve(sc, p).await }
    });
    wait_for_routes(&[
        (&sessions_c, dir_c.path(), dir_b.path()),
        (&sessions_b, dir_b.path(), dir_c.path()),
        (&sessions_b, dir_b.path(), dir_a.path()),
        (&sessions_a, dir_a.path(), dir_b.path()),
    ])
    .await;

    // 1. Product client API: full InventoryRuntime::reconcile_copy through bridge B.
    let rec = sessions_c
        .reconcile_relayed_inventory(dir_c.path(), &id_b, &id_a, 2, None)
        .await
        .unwrap();
    assert_eq!(rec, Reconciliation::Stored);

    let cached = execute(
        dir_c.path(),
        Request::PeerInventory {
            peer_id: id_a.clone(),
        },
    )
    .unwrap();
    let apps = cached["cached_inventory"]["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 2, "expected 2 relayed apps: {cached}");
    assert!(
        apps.iter()
            .any(|a| a["package_id"].as_str().unwrap_or("").contains(secret_pkg)),
        "expected relayed app in cache: {cached}"
    );

    // 2. Prove bridge B never saw plaintext inventory data on either stream!
    let wire_text = String::from_utf8_lossy(&bridge_wire.lock().unwrap()).into_owned();
    assert!(
        !wire_text.contains(secret_pkg),
        "bridge wire must not contain plaintext package_id!"
    );
    assert!(
        !wire_text.contains("com.example.other.app"),
        "bridge wire must not contain plaintext app data!"
    );

    // 3. Genuinely concurrent relayed requests via product client API.
    let (h1, h2, m1, h3) = tokio::join!(
        sessions_c.relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None),
        sessions_c.relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None),
        sessions_c.relay_status_get(dir_c.path(), &id_b, &id_a, 1, None, 2, None),
        sessions_c.relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None),
    );
    assert!(h1.unwrap().is_object());
    assert!(h2.unwrap().is_object());
    assert!(m1.unwrap()["blocks"].is_array());
    assert!(h3.unwrap().is_object());

    // 4. Duplicate sessions per peer: opening and closing a second session for A on B
    // must keep the original live session routable.
    let (sa2, sb_a2) = tokio::io::duplex(64 * 1024);
    let ta2 = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_b.clone();
        async move { s.serve(sa2, p).await }
    });
    let tb_a2 = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_a.clone();
        async move { s.serve(sb_a2, p).await }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    ta2.abort();
    tb_a2.abort();
    let _ = ta2.await;
    let _ = tb_a2.await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after_dup = sessions_c
        .relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None)
        .await
        .unwrap();
    assert!(after_dup.is_object(), "original route must remain routable");

    // 4b. Online relayed reads reject a 3-day TTL (offline expiry) so normal sync cannot exhaust replay quota.
    let too_long = sessions_c
        .relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, Some(3 * 24 * 60 * 60))
        .await;
    assert!(
        too_long.is_err(),
        "online relayed read must reject 3-day TTL"
    );

    // 5. Revoking C's grant on A denies C's relayed read immediately.
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();
    set_permissions(dir_a.path(), &id_c, vec!["control".into()]);
    let denied = sessions_c
        .relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None)
        .await;
    assert!(denied.is_err(), "revoked origin grant must deny relay");

    ta.abort();
    tb_a.abort();
    tb_c.abort();
    tc.abort();
}

#[tokio::test]
async fn confused_deputy_denied_when_bridge_has_grant_but_origin_does_not() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();

    // Bridge B has FULL inventory+cache grant from A!
    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    b_a.commit_confirmed(vec!["inventory".into()]).unwrap();
    b_c.commit_confirmed(vec!["inventory".into()]).unwrap();
    c_b.commit_confirmed(vec!["inventory".into()]).unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    publish_apps(dir_a.path(), &rt_a, &["com.example.private.app"]);
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a.clone()));

    let (sa, sb_a) = tokio::io::duplex(128 * 1024);
    let (sb_c, sc) = tokio::io::duplex(128 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_b.clone();
        async move { s.serve(sa, p).await }
    });
    let tb_a = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_a.clone();
        async move { s.serve(sb_a, p).await }
    });
    let tb_c = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c, p).await }
    });
    let tc = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_b.clone();
        async move { s.serve(sc, p).await }
    });
    wait_for_routes(&[
        (&sessions_c, dir_c.path(), dir_b.path()),
        (&sessions_b, dir_b.path(), dir_c.path()),
        (&sessions_b, dir_b.path(), dir_a.path()),
        (&sessions_a, dir_a.path(), dir_b.path()),
    ])
    .await;

    // Case 1: C is NOT paired with A at all -> denied even though B has inventory+cache from A.
    let err1 = sessions_c
        .relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None)
        .await;
    assert!(err1.is_err(), "unpaired origin C must be denied: {err1:?}");

    // Case 2: C is paired with A, but A only grants C ["control"] -> denied!
    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();

    let err2 = sessions_c
        .relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None)
        .await;
    assert!(err2.is_err(), "control-only origin C must be denied head");
    let err3 = sessions_c
        .relay_status_get(dir_c.path(), &id_b, &id_a, 1, None, 2, None)
        .await;
    assert!(err3.is_err(), "control-only origin C must be denied status");

    // Case 3: A grants C ["inventory"] only (no "cache") -> head denied, status allowed.
    set_permissions(dir_a.path(), &id_c, vec!["inventory".into()]);
    let head_denied = sessions_c
        .relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None)
        .await;
    assert!(
        head_denied.is_err(),
        "inventory-only origin C must be denied head (needs cache)"
    );
    let status_ok = sessions_c
        .relay_status_get(dir_c.path(), &id_b, &id_a, 1, None, 2, None)
        .await
        .unwrap();
    assert!(status_ok["blocks"].is_array());

    ta.abort();
    tb_a.abort();
    tb_c.abort();
    tc.abort();
}

#[tokio::test]
async fn forged_tampered_and_replayed_relay_requests_are_rejected() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let dir_d = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c, &dir_d] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();

    // A grants C full access.
    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();

    // Hop-by-hop with B.
    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    a_b.commit_confirmed(vec!["control".into()]).unwrap();
    b_a.commit_confirmed(vec!["control".into()]).unwrap();
    b_c.commit_confirmed(vec!["control".into()]).unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    publish_apps(dir_a.path(), &rt_a, &["com.example.replay.app"]);
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a.clone()));

    let (sa, sb_a) = tokio::io::duplex(128 * 1024);
    let (sb_c, sc) = tokio::io::duplex(128 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_b.clone();
        async move { s.serve(sa, p).await }
    });
    let tb_a = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_a.clone();
        async move { s.serve(sb_a, p).await }
    });
    let tb_c = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c, p).await }
    });
    wait_for_routes(&[
        (&sessions_b, dir_b.path(), dir_a.path()),
        (&sessions_a, dir_a.path(), dir_b.path()),
    ])
    .await;
    // The raw peer does not answer startup requests until it makes its first call.
    // Only require that this route is registered; relays are forwarded over B -> A.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !sessions_b.has_route(&id_b, &id_c) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("raw peer route was not registered within 10 seconds");

    let mut raw_c = RawPeer::start(sc);
    let key_c = local_node_key(dir_c.path()).unwrap();
    let soon = now_unix() + 60;

    // 1. Valid signed request succeeds once and returns SealedRelayReply (no plaintext).
    let pending = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        2,
        soon,
    )
    .unwrap();
    let req_json = serde_json::to_value(pending.request()).unwrap();
    let ok_resp = raw_c.call_raw(1, req_json.clone()).await;
    assert!(
        ok_resp.get("error").is_none(),
        "valid request failed: {ok_resp}"
    );
    let sealed: SealedRelayReply = serde_json::from_value(ok_resp["result"].clone()).unwrap();
    assert!(!ok_resp["result"]
        .to_string()
        .contains("com.example.replay.app"));

    // Valid SealedRelayReply opens cleanly.
    let opened = pending.open_reply(dir_c.path(), sealed).unwrap();
    assert!(opened["head"]["source_id"] == id_a);

    // Tampered SealedRelayReply with matching nonce must fail signature/AEAD verification.
    let pending2 = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        2,
        soon,
    )
    .unwrap();
    let resp2 = raw_c
        .call_raw(101, serde_json::to_value(pending2.request()).unwrap())
        .await;
    let mut bad_sealed: SealedRelayReply = serde_json::from_value(resp2["result"].clone()).unwrap();
    let last = bad_sealed.ciphertext.pop().unwrap();
    bad_sealed
        .ciphertext
        .push(if last == 'A' { 'B' } else { 'A' });
    assert!(
        pending2.open_reply(dir_c.path(), bad_sealed).is_err(),
        "tampered sealed ciphertext with matching nonce must fail open_reply"
    );

    // 2. Replaying the exact same signed request MUST fail with replay detected!
    let replay_resp = raw_c.call_raw(2, req_json.clone()).await;
    assert!(
        replay_resp["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("relay replay detected"),
        "replay must be rejected: {replay_resp}"
    );

    // 3. Tampering with a signed field (expires_at_unix) on a fresh request MUST fail!
    let pending_t = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        2,
        soon,
    )
    .unwrap();
    let mut tampered = serde_json::to_value(pending_t.request()).unwrap();
    tampered["expires_at_unix"] = json!(soon + 10);
    let tampered_resp = raw_c.call_raw(3, tampered).await;
    assert!(
        tampered_resp.get("error").is_some(),
        "tampered expiry must be rejected: {tampered_resp}"
    );

    // 4. Forging origin = id_c signed with D's key MUST fail!
    let key_d = local_node_key(dir_d.path()).unwrap();
    // Create a request from D's dir (which has D's key), then overwrite origin with id_c.
    let d_pair = session(dir_d.path(), dir_a.path());
    d_pair.commit_confirmed(vec!["control".into()]).unwrap();
    let pending_d = PendingRelayRequest::new(
        dir_d.path(),
        &key_d,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        2,
        soon,
    )
    .unwrap();
    let mut forged = serde_json::to_value(pending_d.request()).unwrap();
    forged["origin"] = json!(id_c.clone());
    let forged_resp = raw_c.call_raw(4, forged).await;
    assert!(
        forged_resp.get("error").is_some(),
        "forged origin with wrong key must be rejected: {forged_resp}"
    );

    // 5. Routing guards: expired, hops=1, anti-return (target=incoming), unreachable, loop.
    let expired_req = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        2,
        now_unix() - 5,
    )
    .unwrap();
    let expired = raw_c
        .call_raw(10, serde_json::to_value(expired_req.request()).unwrap())
        .await;
    assert_eq!(expired["error"]["message"], "relay request expired");

    let hops_req = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        1,
        soon,
    )
    .unwrap();
    let hops = raw_c
        .call_raw(11, serde_json::to_value(hops_req.request()).unwrap())
        .await;
    assert_eq!(hops["error"]["message"], "relay hop limit");

    let mut back = serde_json::to_value(
        PendingRelayRequest::new(
            dir_c.path(),
            &key_c,
            &id_a,
            RelayOp::InventoryHead,
            None,
            None,
            2,
            soon,
        )
        .unwrap()
        .request(),
    )
    .unwrap();
    back["target"] = json!(id_c.clone());
    let back_resp = raw_c.call_raw(12, back).await;
    assert_eq!(
        back_resp["error"]["message"],
        "relay target is the incoming peer"
    );

    let missing_req = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        "no-such-target",
        RelayOp::InventoryHead,
        None,
        None,
        2,
        soon,
    )
    .unwrap();
    let missing = raw_c
        .call_raw(13, serde_json::to_value(missing_req.request()).unwrap())
        .await;
    assert_eq!(missing["error"]["message"], "relay target unreachable");

    let mut looped = serde_json::to_value(
        PendingRelayRequest::new(
            dir_c.path(),
            &key_c,
            &id_a,
            RelayOp::InventoryHead,
            None,
            None,
            3,
            soon,
        )
        .unwrap()
        .request(),
    )
    .unwrap();
    looped["path"] = json!([id_b.clone()]);
    let looped_resp = raw_c.call_raw(14, looped).await;
    assert_eq!(looped_resp["error"]["message"], "relay loop detected");

    ta.abort();
    tb_a.abort();
    tb_c.abort();
}

#[tokio::test]
async fn relay_carries_full_64_kib_block_and_largest_head_through_bridge() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    // End-to-end pairing between A and C (offline; they do NOT have a direct stream).
    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();

    // C subscribes to A's inventory offline.
    let sub_before = execute(
        dir_c.path(),
        Request::PeerSubscription {
            peer_id: id_a.clone(),
        },
    )
    .unwrap();
    execute(
        dir_c.path(),
        Request::SetPeerSubscription {
            peer_id: id_a.clone(),
            base_hash: sub_before["base_hash"].as_str().unwrap().to_owned(),
            inventory: true,
        },
    )
    .unwrap();

    // Hop-by-hop pairing with bridge B: B has NO inventory/cache/forward grant and NO subscription!
    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec!["control".into()]).unwrap();
    b_a.commit_confirmed(vec!["control".into()]).unwrap();
    b_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_b.commit_confirmed(vec!["control".into()]).unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    let rt_c = Arc::new(InventoryRuntime::new(dir_c.path()));
    publish_apps(dir_a.path(), &rt_a, &["maxblock"]);

    // Adjust the four string fields so the serialized block is exactly 65536 bytes.
    let capture_sized = |extra_bytes: usize| {
        let dir = dir_a.path().to_owned();
        let rt = rt_a.clone();
        std::thread::spawn(move || {
            rt.capture(move || {
                let mut snapshot = getter_operations::startup::startup(
                    &dir,
                    getter_core::autogen::InstalledInventory {
                        format: getter_core::autogen::INSTALLED_INVENTORY_FORMAT.to_owned(),
                        version: getter_core::autogen::INSTALLED_INVENTORY_VERSION,
                        items: Vec::new(),
                    },
                )
                .map_err(|e| Error::Storage(e.to_string()))?;
                assert_eq!(snapshot.apps.len(), 1);
                let app = &mut snapshot.apps[0];
                app.name = Some(String::new());
                app.installed_version = Some(String::new());
                app.effective_installed_version = Some(String::new());
                app.latest_version = Some(String::new());
                let base = json!(snapshot.peer_summary())["apps"][0].clone();
                let mut remaining = 65536 + extra_bytes - serde_json::to_vec(&base).unwrap().len();
                let app = &mut snapshot.apps[0];
                for field in [
                    &mut app.name,
                    &mut app.installed_version,
                    &mut app.effective_installed_version,
                    &mut app.latest_version,
                ] {
                    let n = remaining.min(16 * 1024);
                    *field = Some("z".repeat(n));
                    remaining -= n;
                }
                assert_eq!(remaining, 0);
                Ok(snapshot)
            })
        })
        .join()
        .unwrap()
    };
    assert!(
        capture_sized(1).is_err(),
        "a block larger than 65536 bytes must not be published"
    );
    let published = capture_sized(0).unwrap();
    let mut expected = published.apps()[0].clone();
    expected.sort_all_objects();
    let expected_bytes = serde_json::to_vec(&expected).unwrap();
    assert_eq!(expected_bytes.len(), 65536);
    let hex = |bytes: &[u8]| -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let block_hash = hex(&expected_bytes);

    // Give the signed head the widest numeric fields, preserving its record checksum.
    let head_path = dir_a.path().join("var/lib/getter/peer/inventory-head.json");
    let record: Value = serde_json::from_slice(&std::fs::read(&head_path).unwrap()).unwrap();
    let mut head = record["head"].clone();
    head["revision"] = json!(i64::MAX);
    head["captured_at_unix"] = json!(i64::MAX);
    // Preserve the publisher's struct field order for the record checksum.
    let head_bytes = format!(
        "{{\"source_id\":{},\"source_fingerprint\":{},\"generation\":{},\"revision\":{},\"captured_at_unix\":{},\"root\":{}}}",
        head["source_id"],
        head["source_fingerprint"],
        head["generation"],
        head["revision"],
        head["captured_at_unix"],
        head["root"],
    );
    let capture_seq = record["capture_seq"].as_u64().unwrap();
    let checksum = hex(format!("[{head_bytes},{capture_seq}]").as_bytes());
    std::fs::write(
        &head_path,
        format!(
            "{{\"head\":{head_bytes},\"capture_seq\":{capture_seq},\"checksum\":\"{checksum}\"}}"
        ),
    )
    .unwrap();
    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    {
        let dir = dir_a.path().to_owned();
        let rt = rt_a.clone();
        let expected_app = expected.clone();
        let republished = std::thread::spawn(move || {
            rt.capture(move || {
                let mut snapshot = getter_operations::startup::startup(
                    &dir,
                    getter_core::autogen::InstalledInventory {
                        format: getter_core::autogen::INSTALLED_INVENTORY_FORMAT.to_owned(),
                        version: getter_core::autogen::INSTALLED_INVENTORY_VERSION,
                        items: Vec::new(),
                    },
                )
                .map_err(|e| Error::Storage(e.to_string()))?;
                let app = &mut snapshot.apps[0];
                let field = |name: &str| Some(expected_app[name].as_str().unwrap().to_owned());
                app.name = field("name");
                app.installed_version = field("installed_version");
                app.effective_installed_version = field("effective_installed_version");
                app.latest_version = field("latest_version");
                Ok(snapshot)
            })
            .unwrap()
        })
        .join()
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&republished.apps()[0]).unwrap().len(),
            65536
        );
    }

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a.clone()));
    sessions_c.set_inventory_runtime(Some(rt_c.clone()));

    let bridge_wire = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (sa, sb_a_raw) = tokio::io::duplex(256 * 1024);
    let sb_a = WireTap {
        inner: sb_a_raw,
        observed: bridge_wire.clone(),
    };
    let (sb_c_raw, sc) = tokio::io::duplex(256 * 1024);
    let sb_c = WireTap {
        inner: sb_c_raw,
        observed: bridge_wire.clone(),
    };

    let ta: JoinHandle<_> = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_b.clone();
        async move { s.serve(sa, p).await }
    });
    let tb_a = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_a.clone();
        async move { s.serve(sb_a, p).await }
    });
    let tb_c = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c, p).await }
    });
    let tc = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_b.clone();
        async move { s.serve(sc, p).await }
    });
    wait_for_routes(&[
        (&sessions_c, dir_c.path(), dir_b.path()),
        (&sessions_b, dir_b.path(), dir_c.path()),
        (&sessions_b, dir_b.path(), dir_a.path()),
        (&sessions_a, dir_a.path(), dir_b.path()),
    ])
    .await;

    let head_reply = sessions_c
        .relay_inventory_head(dir_c.path(), &id_b, &id_a, 2, None)
        .await
        .unwrap();
    assert_eq!(head_reply["head"], head);

    let manifest = sessions_c
        .relay_status_get(dir_c.path(), &id_b, &id_a, 1, None, 2, None)
        .await
        .unwrap();
    assert_eq!(manifest["blocks"], json!([block_hash.clone()]));

    let block = sessions_c
        .relay_status_get(dir_c.path(), &id_b, &id_a, 1, Some(block_hash), 2, None)
        .await
        .unwrap();
    assert_eq!(block, expected);

    let rec = sessions_c
        .reconcile_relayed_inventory(dir_c.path(), &id_b, &id_a, 2, None)
        .await
        .unwrap();
    assert_eq!(rec, Reconciliation::Stored);
    let cached = execute(
        dir_c.path(),
        Request::PeerInventory {
            peer_id: id_a.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        cached["cached_inventory"]["apps"],
        json!([expected.clone()])
    );

    let observed = bridge_wire.lock().unwrap().clone();
    let full = (65536 + 16usize).div_ceil(3) * 4;
    let mut full_replies = 0;
    for line in observed.split(|b| *b == 10).filter(|l| !l.is_empty()) {
        if let Ok(msg) = serde_json::from_slice::<Value>(line) {
            if let Some(ciphertext) = msg["result"]["ciphertext"].as_str() {
                assert!(line.len() <= getter_rpc::pairing::session::FRAME);
                assert!(ciphertext.len() <= full);
                if ciphertext.len() == full {
                    full_replies += 1;
                }
            }
        }
    }
    assert_eq!(
        full_replies, 4,
        "both bridge-side streams must carry both full-size sealed block replies"
    );
    assert!(!String::from_utf8_lossy(&observed).contains(&"z".repeat(1024)));

    ta.abort();
    tb_a.abort();
    tb_c.abort();
    tc.abort();
}

#[test]
fn relay_tolerates_modest_clock_skew_at_ttl_cap() {
    use getter_operations::local_settings::grants::{
        RelayReplayCache, RelayServeError, RELAY_CLOCK_SKEW_SECS, RELAY_ONLINE_MAX_LIFETIME_SECS,
    };

    let dir_a = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_a.path()).unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_c.path()).unwrap();

    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["inventory".into()]).unwrap();
    c_a.commit_confirmed(vec!["inventory".into()]).unwrap();

    let key_a = local_node_key(dir_a.path()).unwrap();
    let key_c = local_node_key(dir_c.path()).unwrap();
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();
    set_permissions(
        dir_a.path(),
        &id_c,
        vec!["inventory".into(), "cache".into()],
    );
    let runtime = Arc::new(InventoryRuntime::new(dir_a.path()));
    publish_apps(dir_a.path(), &runtime, &["org.example.skew"]);

    let now = now_unix();
    let cache = RelayReplayCache::default();

    // Sender clock 30s ahead of target at the 300s cap -> accepted (within 60s skew).
    let pending_ok = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        2,
        now + RELAY_ONLINE_MAX_LIFETIME_SECS + 30,
    )
    .unwrap();
    runtime
        .serve_relayed_request(pending_ok.request(), &key_a, now, &cache)
        .unwrap();

    // Sender clock 120s ahead of target at the 300s cap -> rejected (> 60s skew).
    let pending_far = PendingRelayRequest::new(
        dir_c.path(),
        &key_c,
        &id_a,
        RelayOp::InventoryHead,
        None,
        None,
        2,
        now + RELAY_ONLINE_MAX_LIFETIME_SECS + RELAY_CLOCK_SKEW_SECS + 60,
    )
    .unwrap();
    assert!(matches!(
        runtime.serve_relayed_request(pending_far.request(), &key_a, now, &cache),
        Err(RelayServeError::Invalid(_))
    ));
}
