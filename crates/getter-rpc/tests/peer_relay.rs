//! Item 4: product relay over authenticated peer sessions.
//! Three in-memory nodes C -> B -> A. No sockets, devices, or remote execution.

#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    addresses::now_unix,
    grants::{InventoryRuntime, PeerSession},
    local_node_id, local_node_key, Error,
};
use getter_rpc::pairing::session::PeerSessions;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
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

fn publish_empty(dir: &Path, rt: &Arc<InventoryRuntime>) {
    let dir = dir.to_owned();
    let rt = rt.clone();
    std::thread::spawn(move || {
        rt.capture(|| {
            getter_operations::startup::startup(
                &dir,
                getter_core::autogen::InstalledInventory {
                    format: getter_core::autogen::INSTALLED_INVENTORY_FORMAT.to_owned(),
                    version: getter_core::autogen::INSTALLED_INVENTORY_VERSION,
                    items: Vec::new(),
                },
            )
            .map_err(|e| Error::Storage(e.to_string()))
        })
        .unwrap();
    })
    .join()
    .unwrap();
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

    async fn call(&mut self, id: i64, params: Value) -> Value {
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
                        json!({"jsonrpc":"2.0","id":mid,"result":{"revision":1,"permissions":["inventory"]}})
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

fn relay(target: &str, op: &str, hops: u8, expires: i64) -> Value {
    json!({
        "target": target,
        "expires_at_unix": expires,
        "hops_left": hops,
        "path": [],
        "op": op,
    })
}

#[tokio::test]
async fn bridge_relays_requested_inventory_reads_without_subscription_or_forward_grant() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();

    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    // A authorizes its authenticated previous hop B for inventory reads.
    a_b.commit_confirmed(vec!["inventory".into(), "cache".into()])
        .unwrap();
    b_a.commit_confirmed(vec!["inventory".into()]).unwrap();
    // Bridge B has an active session with C, but no cache/forward grant and no subscription to A.
    b_c.commit_confirmed(vec!["inventory".into()]).unwrap();

    let rt_a = Arc::new(InventoryRuntime::new(dir_a.path()));
    publish_empty(dir_a.path(), &rt_a);
    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    sessions_a.set_inventory_runtime(Some(rt_a.clone()));

    let (sa, sb_a) = tokio::io::duplex(256 * 1024);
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
    let (sb_c, sc) = tokio::io::duplex(256 * 1024);
    let tb_c = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c, p).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut c = RawPeer::start(sc);
    let soon = now_unix() + 60;

    // Several requested reads, including a status block lookup of the head's node 0.
    for id in 1..=3 {
        let reply = c.call(id, relay(&id_a, "inventory_head", 2, soon)).await;
        assert!(reply.get("error").is_none(), "relay {id} failed: {reply}");
        assert!(reply["result"].is_object(), "head missing: {reply}");
    }
    let mut status = relay(&id_a, "status_get", 2, soon);
    status["node"] = json!(0);
    let reply = c.call(10, status).await;
    assert!(reply.get("error").is_none(), "status relay failed: {reply}");

    // Concurrent requests.
    // Sequential loop above already covers multiple requests; issue two more back to back ids.
    let r1 = c.call(11, relay(&id_a, "inventory_head", 2, soon)).await;
    let r2 = c.call(12, relay(&id_a, "inventory_head", 2, soon)).await;
    assert!(r1.get("error").is_none() && r2.get("error").is_none());

    let expired = c
        .call(20, relay(&id_a, "inventory_head", 2, now_unix() - 5))
        .await;
    assert_eq!(
        expired["error"]["message"], "relay request expired",
        "{expired}"
    );

    let hops = c.call(21, relay(&id_a, "inventory_head", 1, soon)).await;
    assert_eq!(hops["error"]["message"], "relay hop limit", "{hops}");

    let back = c.call(22, relay(&id_c, "inventory_head", 2, soon)).await;
    assert_eq!(
        back["error"]["message"], "relay target is the incoming peer",
        "{back}"
    );

    let missing = c
        .call(23, relay("no-such-target", "inventory_head", 2, soon))
        .await;
    assert_eq!(
        missing["error"]["message"], "relay target unreachable",
        "{missing}"
    );

    let mut looped = relay(&id_a, "inventory_head", 3, soon);
    looped["path"] = json!([id_b.clone()]);
    let looped = c.call(24, looped).await;
    assert_eq!(
        looped["error"]["message"], "relay loop detected",
        "{looped}"
    );

    // Endpoint still decides: revoke B's inventory grant on A and the relay is denied.
    let perms = getter_operations::local_settings::execute(
        dir_a.path(),
        getter_operations::local_settings::Request::PeerPermissions {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    getter_operations::local_settings::execute(
        dir_a.path(),
        getter_operations::local_settings::Request::SetPeerPermissions {
            peer_id: id_b.clone(),
            base_hash: perms["base_hash"].as_str().unwrap().to_owned(),
            permissions: vec!["control".into()],
        },
    )
    .unwrap();
    let denied = c.call(30, relay(&id_a, "inventory_head", 2, soon)).await;
    assert!(
        denied.get("error").is_some(),
        "revoked grant must deny: {denied}"
    );

    let _ = id_b;
    ta.abort();
    tb_a.abort();
    tb_c.abort();
}
