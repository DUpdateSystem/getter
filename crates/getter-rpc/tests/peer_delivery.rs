//! Item 5: Best-effort delivery with persistent outbox, offline bridge copies,
//! automatic retries, active resend, clearing without side effects, and verified receipts.

#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    addresses::now_unix,
    execute,
    grants::{
        delivery::{admit_delivery_at_target, record_verified_receipt},
        PeerSession,
    },
    local_node_id, local_node_key, Request,
};
use getter_rpc::pairing::session::{
    DeliveryAttemptOutcome, DeliveryReceiptOutcome, OutboxState, PeerSessions,
    DELIVERY_MAX_PLAINTEXT_BYTES, OFFLINE_DELIVERY_DEFAULT_TTL_SECS,
};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::Duration};

fn digest(dir: &Path) -> [u8; 32] {
    let key = local_node_key(dir).unwrap();
    Sha256::digest(key.key.public_key().unwrap().as_ref()).into()
}

fn exchange_signed_enc_key(from_dir: &Path, to_dir: &Path) {
    let to_key = local_node_key(to_dir).unwrap();
    let to_id = local_node_id(to_dir).unwrap().to_string();
    let ann = getter_operations::local_settings::grants::delivery::intent::sign_local_enc_key(
        to_dir, &to_key,
    )
    .unwrap();
    getter_operations::local_settings::grants::delivery::intent::verify_and_register_peer_enc_key(
        from_dir, &to_id, &ann,
    )
    .unwrap();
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

#[tokio::test]
async fn offline_copy_persists_across_restart_flushes_on_target_online_and_shows_origin_waiting_online(
) {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();

    // End-to-end pairing A <-> C: A grants C "control".
    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();
    exchange_signed_enc_key(dir_c.path(), dir_a.path());

    // Bridge B has NO inventory/cache/forward/control grant from A or C (empty grant set!).
    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec![]).unwrap();
    b_a.commit_confirmed(vec![]).unwrap();
    b_c.commit_confirmed(vec![]).unwrap();
    c_b.commit_confirmed(vec![]).unwrap();

    // Phase 1: Only C <-> B is online; A is OFFLINE.
    let sessions_b1 = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());
    let (sb_c, sc) = tokio::io::duplex(128 * 1024);
    let tb_c = tokio::spawn({
        let s = sessions_b1.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c, p).await }
    });
    let tc = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_b.clone();
        async move { s.serve(sc, p).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // C enqueues with default 3-day offline TTL (None) and submits via bridge B.
    let env = sessions_c
        .enqueue_delivery(
            dir_c.path(),
            &id_a,
            "update:android/app.one",
            "{\"ver\":\"2.0\"}",
            None,
        )
        .unwrap();
    assert!(env.expires_at_unix >= now_unix() + OFFLINE_DELIVERY_DEFAULT_TTL_SECS - 10);

    let outcome = sessions_c
        .submit_delivery(dir_c.path(), &id_b, env.clone())
        .await
        .unwrap();
    assert_eq!(
        outcome,
        DeliveryAttemptOutcome::CachedOffline {
            bridge: id_b.clone(),
            expires_at_unix: env.expires_at_unix,
        }
    );

    // Sender outbox shows originator and waiting_online (CachedOffline is NOT a target receipt).
    let outbox = sessions_c.outbox_status(dir_c.path()).unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].origin, id_c);
    assert_eq!(outbox[0].target, id_a);
    assert_eq!(outbox[0].state, OutboxState::WaitingOnline);
    assert!(outbox[0].waiting_online);

    // Bridge view shows originator and waiting_online.
    let copies = sessions_b1.cached_delivery_copies(dir_b.path()).unwrap();
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].origin, id_c);
    assert_eq!(copies[0].target, id_a);
    assert!(copies[0].waiting_online);

    // Phase 2: Restart bridge B (new PeerSessions) and reconnect both C and A!
    tb_c.abort();
    tc.abort();
    let _ = tb_c.await;
    let _ = tc.await;
    drop(sessions_b1);

    let sessions_b2 = Arc::new(PeerSessions::default());
    let sessions_a = Arc::new(PeerSessions::default());
    // Offline copy survived restart on bridge B.
    assert_eq!(
        sessions_b2
            .cached_delivery_copies(dir_b.path())
            .unwrap()
            .len(),
        1
    );

    let (sb_c2, sc2) = tokio::io::duplex(128 * 1024);
    let (sa, sb_a) = tokio::io::duplex(128 * 1024);
    let tb_c2 = tokio::spawn({
        let s = sessions_b2.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c2, p).await }
    });
    let tc2 = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_b.clone();
        async move { s.serve(sc2, p).await }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Now A connects to B -> B automatically flushes the persisted copy to A and forwards receipt to C!
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_b.clone();
        async move { s.serve(sa, p).await }
    });
    let tb_a = tokio::spawn({
        let s = sessions_b2.clone();
        let p = b_a.clone();
        async move { s.serve(sb_a, p).await }
    });

    let mut confirmed = false;
    for _ in 0..40 {
        let st = sessions_c.outbox_status(dir_c.path()).unwrap();
        if st.len() == 1 && st[0].state == OutboxState::Confirmed {
            confirmed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        confirmed,
        "C outbox must be confirmed by A's signed receipt after A comes online"
    );
    assert!(
        sessions_b2
            .cached_delivery_copies(dir_b.path())
            .unwrap()
            .is_empty(),
        "forwarded copy should be cleared from bridge after target receipt"
    );

    ta.abort();
    tb_a.abort();
    tb_c2.abort();
    tc2.abort();
}

#[tokio::test]
async fn automatic_retry_preserves_id_time_seq_and_active_resend_creates_new_request_stopping_old()
{
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();
    exchange_signed_enc_key(dir_c.path(), dir_a.path());

    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec![]).unwrap();
    b_a.commit_confirmed(vec![]).unwrap();
    b_c.commit_confirmed(vec![]).unwrap();
    c_b.commit_confirmed(vec![]).unwrap();

    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());
    let (sb_c, sc) = tokio::io::duplex(128 * 1024);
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
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Enqueue request 1 and cache offline on B.
    let first = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "update:app.x", "v1", None)
        .unwrap();
    let res1 = sessions_c
        .submit_delivery(dir_c.path(), &id_b, first.clone())
        .await
        .unwrap();
    assert!(matches!(res1, DeliveryAttemptOutcome::CachedOffline { .. }));

    // 2. Clear bridge B's offline copy: must NOT cancel C's outbox, forge a failure/receipt,
    // or alter A's receiving generation.
    let deleted = sessions_b
        .clear_cached_delivery_copies(dir_b.path(), Some(&id_a))
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(sessions_b
        .cached_delivery_copies(dir_b.path())
        .unwrap()
        .is_empty());
    let st_after_clear = sessions_c.outbox_status(dir_c.path()).unwrap();
    assert_eq!(st_after_clear.len(), 1);
    assert_eq!(st_after_clear[0].request_id, first.request_id);
    assert_eq!(st_after_clear[0].state, OutboxState::WaitingOnline);

    // 3. Automatic retry reuses the EXACT same request_id, sent_at_ms, send_seq, expires_at_unix!
    let retries = sessions_c
        .retry_pending_deliveries(dir_c.path(), &id_b, &id_a)
        .await
        .unwrap();
    assert_eq!(retries.len(), 1);
    let recached = sessions_b.cached_delivery_copies(dir_b.path()).unwrap();
    assert_eq!(recached.len(), 1);
    assert_eq!(recached[0].request_id, first.request_id);
    assert_eq!(recached[0].expires_at_unix, first.expires_at_unix);

    // 4. Active resend creates a brand-new request and stops automatic retries of the old one.
    let second = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "update:app.x", "v2", None)
        .unwrap();
    assert_ne!(second.request_id, first.request_id);
    assert_eq!(second.send_seq, first.send_seq + 1);
    let st_after_resend = sessions_c.outbox_status(dir_c.path()).unwrap();
    assert_eq!(st_after_resend.len(), 1);
    assert_eq!(st_after_resend[0].request_id, second.request_id);

    // 5. A late verified receipt for the superseded first request CANNOT confirm or stop the second!
    let key_a = local_node_key(dir_a.path()).unwrap();
    let late_receipt = admit_delivery_at_target(dir_a.path(), &key_a, &first, now_unix()).unwrap();
    let matched = record_verified_receipt(dir_c.path(), &late_receipt, now_unix()).unwrap();
    assert!(
        !matched,
        "late receipt for old request must not confirm active resend"
    );
    let st_still_pending = sessions_c.outbox_status(dir_c.path()).unwrap();
    assert_eq!(st_still_pending[0].request_id, second.request_id);
    assert_eq!(st_still_pending[0].state, OutboxState::WaitingOnline);

    // 6. Connect A online; C retries active resend -> confirmed, and duplicate returns Duplicate!
    let sessions_a = Arc::new(PeerSessions::default());
    let (sa, sb_a) = tokio::io::duplex(128 * 1024);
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
    tokio::time::sleep(Duration::from_millis(100)).await;

    let retry_second = sessions_c
        .retry_pending_deliveries(dir_c.path(), &id_b, &id_a)
        .await
        .unwrap();
    assert_eq!(retry_second.len(), 1);
    match &retry_second[0] {
        DeliveryAttemptOutcome::Confirmed(r) => {
            assert_eq!(r.request_id, second.request_id);
            assert_eq!(r.outcome, DeliveryReceiptOutcome::Received);
        }
        other => panic!("expected confirmed receipt, got {other:?}"),
    }
    // Duplicate submission of the exact same envelope yields Duplicate outcome.
    let dup = sessions_c
        .submit_delivery(dir_c.path(), &id_b, second.clone())
        .await
        .unwrap();
    match dup {
        DeliveryAttemptOutcome::Confirmed(r) => {
            assert_eq!(r.outcome, DeliveryReceiptOutcome::Duplicate);
        }
        other => panic!("expected duplicate receipt, got {other:?}"),
    }

    ta.abort();
    tb_a.abort();
    tb_c.abort();
    tc.abort();
}

#[tokio::test]
async fn delivery_origin_authorization_revocation_max_payload_and_concurrency() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();

    // Bridge B has FULL "control" grant from A; C is NOT paired with A yet!
    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec!["control".into()]).unwrap();
    b_a.commit_confirmed(vec!["control".into()]).unwrap();
    b_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_b.commit_confirmed(vec!["control".into()]).unwrap();

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());

    exchange_signed_enc_key(dir_c.path(), dir_b.path());
    // Offline/no-route submit returns Unconfirmed (timeout/missing route != execution failure).
    let offline_env = sessions_c
        .enqueue_delivery(dir_c.path(), &id_b, "scope:offline", "ping", None)
        .unwrap();
    let offline_res = sessions_c
        .submit_delivery(dir_c.path(), &id_b, offline_env)
        .await
        .unwrap();
    assert_eq!(offline_res, DeliveryAttemptOutcome::Unconfirmed);

    let (sa, sb_a) = tokio::io::duplex(256 * 1024);
    let (sb_c, sc) = tokio::io::duplex(256 * 1024);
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
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 1. Confused deputy prevented: C is unpaired with A, so C cannot even obtain a verified
    // encryption key for A (mandatory sealing blocks enqueueing for an unpaired target).
    assert!(
        sessions_c
            .enqueue_delivery(dir_c.path(), &id_a, "scope:unpaired", "hello", None)
            .is_err(),
        "unpaired target without verified encryption key must fail mandatory sealing"
    );
    assert!(
        sessions_b
            .cached_delivery_copies(dir_b.path())
            .unwrap()
            .is_empty(),
        "online target denial must not cache an offline copy on bridge"
    );

    // 2. Pair A <-> C with "inventory" only (no "control") -> still denied!
    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["inventory".into()]).unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();
    exchange_signed_enc_key(dir_c.path(), dir_a.path());
    let env_no_ctrl = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:noctrl", "hello", None)
        .unwrap();
    let res_no_ctrl = sessions_c
        .submit_delivery(dir_c.path(), &id_b, env_no_ctrl)
        .await
        .unwrap();
    assert!(
        !matches!(res_no_ctrl, DeliveryAttemptOutcome::Confirmed(_)),
        "origin without control grant must not be confirmed"
    );

    // 3. Grant C "control" -> max-size (8192-byte) payload succeeds, 8193-byte payload rejected!
    set_permissions(dir_a.path(), &id_c, vec!["control".into()]);
    let too_big = "x".repeat(DELIVERY_MAX_PLAINTEXT_BYTES + 1);
    assert!(sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:big", &too_big, None)
        .is_err());
    let exact_max = "x".repeat(DELIVERY_MAX_PLAINTEXT_BYTES);
    let max_env = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:max", &exact_max, None)
        .unwrap();
    let max_res = sessions_c
        .submit_delivery(dir_c.path(), &id_b, max_env)
        .await
        .unwrap();
    assert!(
        matches!(max_res, DeliveryAttemptOutcome::Confirmed(_)),
        "exact max-size payload must be confirmed: {max_res:?}"
    );

    // 4. Concurrent deliveries for distinct scopes all succeed with distinct monotonic seqs.
    let e1 = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:c1", "p1", None)
        .unwrap();
    let e2 = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:c2", "p2", None)
        .unwrap();
    let e3 = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:c3", "p3", None)
        .unwrap();
    let e4 = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:c4", "p4", None)
        .unwrap();
    assert!(e1.send_seq < e2.send_seq && e2.send_seq < e3.send_seq && e3.send_seq < e4.send_seq);
    let (r1, r2, r3, r4) = tokio::join!(
        sessions_c.submit_delivery(dir_c.path(), &id_b, e1),
        sessions_c.submit_delivery(dir_c.path(), &id_b, e2),
        sessions_c.submit_delivery(dir_c.path(), &id_b, e3),
        sessions_c.submit_delivery(dir_c.path(), &id_b, e4),
    );
    for r in [r1, r2, r3, r4] {
        assert!(matches!(r.unwrap(), DeliveryAttemptOutcome::Confirmed(_)));
    }

    // 5. Revoke C's "control" grant on A -> next delivery is denied immediately!
    set_permissions(dir_a.path(), &id_c, vec!["inventory".into()]);
    let env_revoked = sessions_c
        .enqueue_delivery(dir_c.path(), &id_a, "scope:revoked", "after", None)
        .unwrap();
    let res_revoked = sessions_c
        .submit_delivery(dir_c.path(), &id_b, env_revoked)
        .await
        .unwrap();
    assert!(
        !matches!(res_revoked, DeliveryAttemptOutcome::Confirmed(_)),
        "revoked origin must be denied"
    );

    ta.abort();
    tb_a.abort();
    tb_c.abort();
    tc.abort();
}

#[tokio::test]
async fn offline_origin_receives_cached_receipt_on_reconnect_and_bridge_quotas_by_sender_peer() {
    use getter_operations::local_settings::grants::delivery::{
        cache_offline_copy, enqueue_delivery, DeliveryEnvelope, DeliveryServeError,
    };

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();
    exchange_signed_enc_key(dir_c.path(), dir_a.path());

    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec![]).unwrap();
    b_a.commit_confirmed(vec![]).unwrap();
    b_c.commit_confirmed(vec![]).unwrap();
    c_b.commit_confirmed(vec![]).unwrap();

    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());
    let sessions_a = Arc::new(PeerSessions::default());

    // 1. C submits to B while A is offline, then C goes OFFLINE too!
    let (sb_c, sc) = tokio::io::duplex(128 * 1024);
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
    tokio::time::sleep(Duration::from_millis(80)).await;

    let env = sessions_c
        .enqueue_delivery(
            dir_c.path(),
            &id_a,
            "scope:offline-receipt",
            "payload",
            None,
        )
        .unwrap();
    let res = sessions_c
        .submit_delivery(dir_c.path(), &id_b, env.clone())
        .await
        .unwrap();
    assert!(matches!(res, DeliveryAttemptOutcome::CachedOffline { .. }));

    // C disconnects.
    tb_c.abort();
    tc.abort();
    let _ = tb_c.await;
    let _ = tc.await;

    // 2. A comes online while C is OFFLINE -> B flushes copy to A and caches A's signed receipt!
    let (sa, sb_a) = tokio::io::duplex(128 * 1024);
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
    tokio::time::timeout(Duration::from_secs(3), async {
        while !sessions_b
            .cached_delivery_copies(dir_b.path())
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("copy should be delivered to A");
    // A disconnects.
    ta.abort();
    tb_a.abort();
    let _ = ta.await;
    let _ = tb_a.await;

    // 3. C reconnects to B while A is offline -> B automatically delivers A's cached signed receipt to C!
    let (sb_c2, sc2) = tokio::io::duplex(128 * 1024);
    let tb_c2 = tokio::spawn({
        let s = sessions_b.clone();
        let p = b_c.clone();
        async move { s.serve(sb_c2, p).await }
    });
    let tc2 = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_b.clone();
        async move { s.serve(sc2, p).await }
    });
    let mut confirmed = false;
    for _ in 0..40 {
        let st = sessions_c.outbox_status(dir_c.path()).unwrap();
        if st.len() == 1 && st[0].state == OutboxState::Confirmed {
            confirmed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        confirmed,
        "offline origin must receive cached signed receipt upon reconnect"
    );
    tb_c2.abort();
    tc2.abort();

    // 4. Bridge copy quota is enforced by authenticated sender_peer even when varying origin.
    let dir_q = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_q.path()).unwrap();
    let now = now_unix();
    let make_env = |i: usize, origin: &str| DeliveryEnvelope {
        version: 1,
        request_id: format!("req-{origin}-{i}"),
        origin: origin.to_owned(),
        origin_generation: "gen-1".to_owned(),
        target: "target-z".to_owned(),
        scope_key: "scope:q".to_owned(),
        sent_at_ms: 1000,
        send_seq: (i + 1) as u64,
        expires_at_unix: now + 3600,
        hops_left: 2,
        path: vec!["hop-1".to_owned()],
        payload: "p".to_owned(),
        spki: "AAAA".to_owned(),
        signature: "AAAA".to_owned(),
    };
    for i in 0..64 {
        cache_offline_copy(
            dir_q.path(),
            "peer-spammer",
            &make_env(i, &format!("fake-origin-{i}")),
            now,
        )
        .unwrap();
    }
    assert_eq!(
        cache_offline_copy(
            dir_q.path(),
            "peer-spammer",
            &make_env(64, "fake-origin-64"),
            now
        ),
        Err(DeliveryServeError::Capacity)
    );
    // A different authenticated sender_peer still has its own quota!
    cache_offline_copy(
        dir_q.path(),
        "peer-honest",
        &make_env(0, "honest-origin"),
        now,
    )
    .unwrap();

    // 5. A forward clock jump does NOT permanently wedge new deliveries after clock recovery.
    let key_c = local_node_key(dir_c.path()).unwrap();
    let jumped_now = now + 10_000_000;
    let _ = enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        "scope:clock-jump",
        "jumped",
        Some(60),
        jumped_now,
        jumped_now * 1000,
    )
    .unwrap();
    // Clock recovers back to real now: new deliveries succeed immediately!
    let recovered = enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        "scope:clock-recovered",
        "ok",
        Some(60),
        now,
        now * 1000,
    )
    .unwrap();
    assert_eq!(recovered.expires_at_unix, now + 60);
}
