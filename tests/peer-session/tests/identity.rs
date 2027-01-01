//! Host-only TLS key proof over memory streams or test loopback. No product listener.
#![cfg(not(target_os = "android"))]

#[path = "support/cli.rs"]
mod cli;
#[path = "keepalive/driver.rs"]
pub mod driver;
#[path = "identity/grants.rs"]
mod grants;
// Exercise private framing and fault injection without exposing either to native callers.
#[path = "../../../crates/getter-rpc/src/pairing/transport/wire.rs"]
mod wire;

use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
use getter_rpc::pairing::Contact;
use peer_session_check::Pool;
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{duplex, AsyncReadExt, AsyncWriteExt, BufReader},
    time::{advance, timeout_at, Instant},
};
use tokio_rustls::{
    rustls::{crypto::aws_lc_rs::sign, pki_types::PrivatePkcs8KeyDer, sign::CertifiedKey},
    TlsStream,
};
use wire::{
    accept, dial, receive, send, Admission, Confirm, Pending, Review, Stream, ACK, CONFIRM_FOR,
};

fn fingerprint(key: &CertifiedKey) -> [u8; 32] {
    wire::fingerprint(key).unwrap()
}

fn identity() -> Arc<CertifiedKey> {
    let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let pkcs8 = pair.to_pkcs8v1().unwrap();
    let key = sign::any_supported_type(&PrivatePkcs8KeyDer::from(pkcs8.as_ref()).into()).unwrap();
    let spki = key.public_key().unwrap().to_vec();
    Arc::new(CertifiedKey::new(vec![spki.into()], key))
}

async fn contact(
    client: Arc<CertifiedKey>,
    server: Arc<CertifiedKey>,
) -> io::Result<(Pending, Pending)> {
    let (a, b) = duplex(4096);
    let deadline = Instant::now() + Duration::from_secs(15);
    let streams = timeout_at(deadline, async {
        tokio::try_join!(dial(client, a), accept(server, b))
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)??;
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(streams)
}

#[tokio::test(start_paused = true)]
async fn both_sides_check_the_other_key_before_a_same_stream_heartbeat() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    assert!(x.channel == y.channel);
    let (client, server) = tokio::join!(
        left.confirm(x, Some(fingerprint(&b))),
        right.confirm(y, Some(fingerprint(&a)))
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    let pool = Pool::default();
    let no_read = |_, _| async { panic!("pairing or heartbeat read the inventory") };
    let client = pool.open(client, no_read).unwrap();
    let server = pool.open(server, no_read).unwrap();
    // TLS confirmation alone does not install a local grant provider.
    let Err(karet_jsonrpc::RpcError::Peer { error, .. }) = client.client.permissions().await else {
        panic!("unexpected permission reply without a binding");
    };
    assert_eq!(error.code, -32601);
    assert_eq!(client.client.heartbeat().await.unwrap(), "pong");
    assert_eq!(server.client.heartbeat().await.unwrap(), "pong");
}

#[tokio::test(start_paused = true)]
async fn a_mismatched_signing_key_fails_before_either_prompt() {
    let mismatched = Arc::new(CertifiedKey::new(
        identity().cert.clone(),
        identity().key.clone(),
    ));
    for result in [
        contact(mismatched.clone(), identity()).await,
        contact(identity(), mismatched).await,
    ] {
        let Err(error) = result else {
            panic!("mismatched key was accepted")
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test(start_paused = true)]
async fn consent_cannot_move_to_a_new_connection_with_the_same_keys() {
    let (a, b) = (identity(), identity());
    let (old, _) = contact(a.clone(), b.clone()).await.unwrap();
    let stale = old.prompt;
    drop(old);
    let (new, _other) = contact(a, b.clone()).await.unwrap();
    assert!(new.prompt.channel != stale.channel);
    let deadline = new.expires;
    assert!(new.confirm(stale, Some(fingerprint(&b))).await.is_none());
    assert!(Instant::now() < deadline);
}

#[tokio::test(start_paused = true)]
async fn one_local_yes_cannot_open_a_session_after_the_peer_cancels() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a, b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    let (l, r) = tokio::join!(biased;
        left.confirm(x, Some(fingerprint(&b))),
        right.confirm(y, None)
    );
    assert!(l.is_none() && r.is_none());
}

#[tokio::test(start_paused = true)]
async fn missing_peer_decision_or_ack_retires_the_attempt() {
    let (a, b) = (identity(), identity());
    for send_decision in [false, true] {
        let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
        let deadline = left.expires;
        advance(Duration::from_secs(40)).await;
        let x = left.prompt;
        let mut remote = right.stream;
        let (outcome, ()) = tokio::join!(left.confirm(x, Some(fingerprint(&b))), async {
            receive(&mut remote).await.unwrap();
            if send_decision {
                send(&mut remote, &Confirm::for_peer(fingerprint(&a)))
                    .await
                    .unwrap();
                receive(&mut remote).await.unwrap();
            }
        });
        assert!(outcome.is_none());
        assert!(Instant::now() >= deadline);
        assert!(Instant::now() - deadline < Duration::from_millis(2));
        assert!(send(&mut remote, &ACK).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn wrong_peer_unrelated_frame_or_wrong_ack_does_not_confirm() {
    let (a, b) = (identity(), identity());
    for frame in [
        serde_json::to_vec(&Confirm::for_peer(fingerprint(&b))).unwrap(),
        br#"{"jsonrpc":"2.0","id":-1,"method":"status.get","params":{}}"#.to_vec(),
        vec![b' '; 513],
        serde_json::to_vec(&Confirm::for_peer(fingerprint(&a))).unwrap(),
    ] {
        let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
        let x = left.prompt;
        let mut remote = right.stream;
        remote.write_all(&frame).await.unwrap();
        remote
            .write_all(b"\n{\"jsonrpc\":\"2.0\",\"id\":99,\"result\":true}\n")
            .await
            .unwrap();
        remote.flush().await.unwrap();
        let deadline = left.expires;
        assert!(left.confirm(x, Some(fingerprint(&b))).await.is_none());
        assert!(Instant::now() < deadline);
    }
}

#[tokio::test(start_paused = true)]
async fn a_positional_array_is_not_a_json_rpc_acknowledgement() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
    let shown = left.prompt;
    let mut stream = right.stream;
    send(&mut stream, &Confirm::for_peer(fingerprint(&a)))
        .await
        .unwrap();
    send(&mut stream, &("2.0", -1, true)).await.unwrap();
    assert!(left.confirm(shown, Some(fingerprint(&b))).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn cancellation_mismatch_and_expiry_never_release_the_stream() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    let (l, r) = tokio::join!(
        left.confirm(x, Some(fingerprint(&b))),
        right.confirm(y, Some(fingerprint(&identity())))
    );
    assert!(l.is_none() && r.is_none());
    let (left, _other) = contact(a, b.clone()).await.unwrap();
    let x = left.prompt;
    advance(CONFIRM_FOR).await;
    assert!(left.confirm(x, Some(fingerprint(&b))).await.is_none());
}
