#![cfg(all(target_os = "linux", feature = "lua"))]

use getter_operations::local_settings::{
    local_node_key,
    pairing::{Decision, Failure},
    Error as SettingsError,
};
use getter_rpc::{
    local_ipc,
    pairing::{
        linux::{authenticate, Endpoint},
        Contact, LocalHost,
    },
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{os::unix::fs::PermissionsExt, time::Duration};
use tokio::{
    io::{duplex, AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::{timeout, Instant},
};

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

fn host_node() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let key = local_node_key(dir.path()).unwrap();
    let spki = key.end_entity_cert().unwrap();
    let fingerprint = Sha256::digest(spki)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    (dir, fingerprint)
}

#[tokio::test(start_paused = true)]
async fn a_silent_incoming_stream_does_not_wait_for_the_operator_deadline() {
    let (node, _) = host_node();
    let (stream, _silent) = duplex(128);
    let start = Instant::now();
    let endpoint = Endpoint::Incoming("127.0.0.1:12345".parse().unwrap());
    assert!(matches!(
        authenticate(node.path(), endpoint, stream).await,
        Err(SettingsError::Pairing(Failure::Unconfirmed))
    ));
    let elapsed = start.elapsed();
    assert!(elapsed >= DIAL_TIMEOUT && elapsed < DIAL_TIMEOUT + Duration::from_millis(2));
}

#[tokio::test]
async fn desktop_core_confirms_the_original_linux_stream_across_local_ipc_calls() {
    paired_stream(false).await;
}

#[tokio::test]
async fn only_local_management_can_unpair_and_close_the_live_linux_stream() {
    paired_stream(true).await;
}

async fn paired_stream(unpair: bool) {
    let ((ui, ui_key), (remote, remote_key)) = (host_node(), host_node());
    let (send, mut sockets) = mpsc::channel(1);
    let dir = ui.path().to_owned();
    let core = std::thread::spawn(move || {
        let host = LocalHost::new(
            &dir,
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            1.try_into().unwrap(),
            DIAL_TIMEOUT,
            move |dir, target| {
                let send = send.clone();
                async move {
                    let (a, b) = duplex(4096);
                    send.try_send(b).unwrap();
                    authenticate(&dir, Endpoint::Dial(target), a).await
                }
            },
            |mut stream, peer| async move {
                assert!(peer.allows("inventory").unwrap());
                stream.write_u8(42).await.unwrap();
                stream.flush().await.unwrap();
                let _ = stream.read_u8().await;
            },
        );
        local_ipc::run_core_with_host(host, "desktop", true).unwrap();
    });
    let dir = ui.path();
    let mut client = timeout(DIAL_TIMEOUT, async {
        loop {
            if let Ok(stream) = local_ipc::connect(dir).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let settings = |params: Value| {
        json!({"jsonrpc":"2.0","id":17,"method":"local.settings","params":params}).to_string()
    };
    let call = |params| async move {
        let request = json!({"jsonrpc":"2.0","id":1,"method":"core.bridge","params":{
            "method":"jsonRpc", "args":{"request":settings(params)}
        }});
        let line = local_ipc::request(dir, &request.to_string()).await.unwrap();
        let outer: Value = serde_json::from_str(&line).unwrap();
        serde_json::from_str::<Value>(outer["result"].as_str().unwrap()).unwrap()
    };
    let add = json!({"action":"peer_save","address":"desk:7420"});
    let denied = local_ipc::request_on(&mut client, &settings(add.clone()))
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&denied).unwrap()["error"]["code"],
        -32601
    );
    assert!(sockets.try_recv().is_err());
    let incoming = async {
        let socket = sockets.recv().await.unwrap();
        authenticate(
            remote.path(),
            Endpoint::Incoming("127.0.0.1:12345".parse().unwrap()),
            socket,
        )
        .await
        .unwrap()
    };
    let (prompt, offer) = timeout(DIAL_TIMEOUT, async { tokio::join!(call(add), incoming) })
        .await
        .unwrap();
    let prompt = &prompt["result"]["pairing"];
    assert_eq!(prompt["peer_fingerprint"], remote_key);
    assert_eq!(
        call(json!({"action":"peer_list"})).await["result"]["peers"],
        json!([])
    );
    let Contact::First {
        review,
        channel,
        confirm,
        ..
    } = offer
    else {
        panic!("expected a review")
    };
    let answer = Decision {
        pairing_id: review.id().into(),
        peer_fingerprint: Some(ui_key),
        permissions: Some(vec![]),
    };
    let choice = review.approve(channel, answer).unwrap();
    let decide = json!({"action":"peer_decide", "pairing_id":prompt["pairing_id"],
        "peer_fingerprint":remote_key, "permissions":["inventory"]});
    let (reply, admitted) = timeout(DIAL_TIMEOUT, async {
        tokio::join!(call(decide.clone()), confirm)
    })
    .await
    .unwrap();
    let (mut stream, peer) = admitted.unwrap();
    peer.commit_confirmed(choice).unwrap();
    assert_eq!(reply["result"], json!({"paired":true}));
    assert_eq!(call(decide).await["error"]["code"], -32014);
    assert_eq!(
        timeout(DIAL_TIMEOUT, stream.read_u8())
            .await
            .unwrap()
            .unwrap(),
        42
    );
    assert!(!peer.allows("inventory").unwrap());
    if unpair {
        let preview = json!({"action":"peer_unpair", "peer_id":prompt["peer_id"]});
        let view = call(preview.clone()).await;
        assert_eq!(view["result"]["peer_fingerprint"], remote_key);
        assert_eq!(view["result"]["addresses"], json!(["desk:7420"]));
        let commit = json!({"action":"peer_unpair", "peer_id":prompt["peer_id"],
            "confirm":true, "base_hash":view["result"]["base_hash"]});
        for params in [preview, commit.clone()] {
            let denied = local_ipc::request_on(&mut client, &settings(params))
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&denied).unwrap()["error"]["code"],
                -32601
            );
        }
        assert_eq!(call(commit).await["result"]["peers"], json!([]));
        // Keep IPC open: the idle shutdown path cannot be the cause of EOF.
        assert!(timeout(DIAL_TIMEOUT, stream.read_u8())
            .await
            .unwrap()
            .is_err());
        assert_eq!(
            call(json!({"action":"peer_list"})).await["result"]["peers"],
            json!([])
        );
        assert_eq!(peer.revision().unwrap(), Some(1));
        drop(client);
    } else {
        drop(client);
        assert!(timeout(DIAL_TIMEOUT, stream.read_u8())
            .await
            .unwrap()
            .is_err());
    }
    core.join().unwrap();
}
