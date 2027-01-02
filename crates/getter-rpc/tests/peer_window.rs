//! Item 7: Sliding-window persistence, startup & runtime automatic pruning,
//! strict-order single-transaction atomic admission, hard caps without early eviction
//! (including gapped/out-of-order sequences), and target dedup-loss detection with
//! receiving-generation rotation and mandatory peer reconfirmation.
//! All in-memory / local tempdirs; no product networking, devices, or real execution.

#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    addresses::now_unix,
    grants::{
        delivery::{
            self, check_target_dedup_state, enqueue_delivery,
            intent::{
                admit_intent_at_target, intent_scope_key, list_target_tasks, sign_local_enc_key,
                verify_and_register_peer_enc_key, DeliveryPolicy,
            },
            prune_delivery_store, recover_target_dedup_loss, DeliveryReceiptOutcome,
            DeliveryServeError, TargetDedupState,
        },
        PeerSession,
    },
    local_node_id, local_node_key,
    pairing::Target,
};
use getter_rpc::pairing::{
    session::{DeliveryAttemptOutcome, PeerSessions},
    LocalHost,
};
use sha2::{Digest, Sha256};
use std::{
    num::NonZeroUsize,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

const DELIVERY_DB_REL: &str = "var/lib/getter/peer/delivery.db";

fn digest(dir: &Path) -> [u8; 32] {
    let key = local_node_key(dir).unwrap();
    let spki = key.key.public_key().unwrap();
    Sha256::digest(spki.as_ref()).into()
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

fn reconfirm_peer(local_dir: &Path, peer_dir: &Path, perms: Vec<&str>) -> Arc<PeerSession> {
    let raw = PeerSession::from_transport(
        local_dir,
        &local_node_id(local_dir).unwrap().to_string(),
        digest(local_dir),
        &local_node_id(peer_dir).unwrap().to_string(),
        digest(peer_dir),
    )
    .unwrap();
    let rev = raw.revision().unwrap();
    let (reviewed, _review) = raw
        .with_target(Target::incoming("127.0.0.1:49152".parse().unwrap()))
        .review_connection([0x5Au8; 32], rev, true)
        .unwrap();
    reviewed
        .commit_confirmed(perms.into_iter().map(String::from).collect())
        .unwrap();
    Arc::new(reviewed)
}

fn pair_bidirectional(
    dir_a: &Path,
    dir_b: &Path,
    perms_a_to_b: Vec<&str>,
    perms_b_to_a: Vec<&str>,
) {
    let a_b = session(dir_a, dir_b);
    let b_a = session(dir_b, dir_a);
    a_b.commit_confirmed(perms_a_to_b.into_iter().map(String::from).collect())
        .unwrap();
    b_a.commit_confirmed(perms_b_to_a.into_iter().map(String::from).collect())
        .unwrap();
    let key_a = local_node_key(dir_a).unwrap();
    let key_b = local_node_key(dir_b).unwrap();
    let id_a = local_node_id(dir_a).unwrap().to_string();
    let id_b = local_node_id(dir_b).unwrap().to_string();
    let ann_a = sign_local_enc_key(dir_a, &key_a).unwrap();
    let ann_b = sign_local_enc_key(dir_b, &key_b).unwrap();
    verify_and_register_peer_enc_key(dir_b, &id_a, &ann_a).unwrap();
    verify_and_register_peer_enc_key(dir_a, &id_b, &ann_b).unwrap();
}

#[test]
fn strict_order_validation_checks_origin_and_permission_before_expiry_and_skew() {
    let dir_target = tempfile::tempdir().unwrap();
    let dir_origin = tempfile::tempdir().unwrap();
    let dir_unauth = tempfile::tempdir().unwrap();
    for d in [&dir_target, &dir_origin, &dir_unauth] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(
        dir_target.path(),
        dir_origin.path(),
        vec!["control"],
        vec!["control"],
    );
    pair_bidirectional(
        dir_target.path(),
        dir_unauth.path(),
        vec!["inventory"],
        vec!["control"],
    );

    let id_t = local_node_id(dir_target.path()).unwrap().to_string();
    let key_t = local_node_key(dir_target.path()).unwrap();
    let key_o = local_node_key(dir_origin.path()).unwrap();
    let key_u = local_node_key(dir_unauth.path()).unwrap();
    let now = now_unix();
    let scope = intent_scope_key("install", "android/org.example.strict");

    // 1. Unauthorized peer with an already-expired envelope must get Denied (permission checked BEFORE expiry).
    let expired_unauth = enqueue_delivery(
        dir_unauth.path(),
        &key_u,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.strict","target_version":"1.0"}"#,
        Some(60),
        now - 120,
        (now - 120) * 1000,
    )
    .unwrap();
    assert_eq!(
        admit_intent_at_target(
            dir_target.path(),
            &key_t,
            &expired_unauth,
            DeliveryPolicy::default(),
            now
        ),
        Err(DeliveryServeError::Denied)
    );

    // 2. Authorized peer with future skew beyond max_ttl + clock skew is rejected before dedup.
    let future_signed = enqueue_delivery(
        dir_origin.path(),
        &key_o,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.strict","target_version":"1.1"}"#,
        Some(3600),
        now + 4 * 24 * 60 * 60,
        now * 1000,
    )
    .unwrap();
    assert!(matches!(
        admit_intent_at_target(
            dir_target.path(),
            &key_t,
            &future_signed,
            DeliveryPolicy::default(),
            now
        ),
        Err(DeliveryServeError::Invalid(_))
    ));

    // 3. Valid intent is admitted once and exact replay returns Duplicate.
    let env_ok = enqueue_delivery(
        dir_origin.path(),
        &key_o,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.strict","target_version":"2.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    let adm = admit_intent_at_target(
        dir_target.path(),
        &key_t,
        &env_ok,
        DeliveryPolicy::default(),
        now,
    )
    .unwrap();
    assert_eq!(
        adm.delivery_receipt.outcome,
        DeliveryReceiptOutcome::Received
    );
    let dup = admit_intent_at_target(
        dir_target.path(),
        &key_t,
        &env_ok,
        DeliveryPolicy::default(),
        now,
    )
    .unwrap();
    assert_eq!(
        dup.delivery_receipt.outcome,
        DeliveryReceiptOutcome::Duplicate
    );
}

#[test]
fn target_dedup_loss_blocks_admission_until_generation_rotated_and_reconfirmed() {
    let dir_t = tempfile::tempdir().unwrap();
    let dir_o1 = tempfile::tempdir().unwrap();
    let dir_o2 = tempfile::tempdir().unwrap();
    for d in [&dir_t, &dir_o1, &dir_o2] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(
        dir_t.path(),
        dir_o1.path(),
        vec!["control"],
        vec!["control"],
    );
    pair_bidirectional(
        dir_t.path(),
        dir_o2.path(),
        vec!["control"],
        vec!["control"],
    );

    let id_t = local_node_id(dir_t.path()).unwrap().to_string();
    let key_t = local_node_key(dir_t.path()).unwrap();
    let key_o1 = local_node_key(dir_o1.path()).unwrap();
    let key_o2 = local_node_key(dir_o2.path()).unwrap();
    let now = now_unix();
    let scope = intent_scope_key("install", "android/org.example.deduploss");

    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::Unarmed
    );

    // 1. First admission arms receiving generation gen1.
    let env1 = enqueue_delivery(
        dir_o1.path(),
        &key_o1,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.deduploss","target_version":"1.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    let adm1 = admit_intent_at_target(dir_t.path(), &key_t, &env1, DeliveryPolicy::default(), now)
        .unwrap();
    let gen1 = adm1.delivery_receipt.target_generation.clone();
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::Healthy {
            receiving_generation: gen1.clone(),
        }
    );

    // 2. Simulate execution dedup loss: remove delivery.db (+ WAL/SHM sidecars).
    let db_path = dir_t.path().join(DELIVERY_DB_REL);
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            db_path.clone()
        } else {
            let mut s = db_path.as_os_str().to_os_string();
            s.push(suffix);
            std::path::PathBuf::from(s)
        };
        let _ = std::fs::remove_file(p);
    }

    // State check & startup/runtime prune detect loss and NEVER silently re-arm delivery.db.
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::DedupLost {
            expected_generation: gen1.clone(),
        }
    );
    let prune_rep = prune_delivery_store(dir_t.path(), now).unwrap();
    assert!(prune_rep.dedup_loss_detected);
    // Production prune rotates automatically; the lost DB may be recreated bound to the new generation.
    let rotated = match check_target_dedup_state(dir_t.path()).unwrap() {
        TargetDedupState::ReconfirmationPending {
            receiving_generation,
        } => receiving_generation,
        other => panic!("expected automatic rotation, got {other:?}"),
    };
    assert_ne!(rotated, gen1);

    // Incoming replay or new intent MUST be refused with ReconfirmationRequired.
    assert_eq!(
        admit_intent_at_target(dir_t.path(), &key_t, &env1, DeliveryPolicy::default(), now),
        Err(DeliveryServeError::ReconfirmationRequired)
    );

    // Even if another operation opens delivery.db (creating empty receiving_generation),
    // target admission STILL refuses because the DB does not match gen1.
    let _ = delivery::cached_copies_view(dir_t.path(), now).unwrap();
    assert_eq!(
        admit_intent_at_target(dir_t.path(), &key_t, &env1, DeliveryPolicy::default(), now),
        Err(DeliveryServeError::ReconfirmationRequired)
    );

    // 3. Recover: rotate receiving generation to gen2 and require reconfirmation.
    let gen2 = recover_target_dedup_loss(dir_t.path()).unwrap();
    assert_ne!(gen2, gen1);
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::ReconfirmationPending {
            receiving_generation: gen2.clone(),
        }
    );

    let ann_t = sign_local_enc_key(dir_t.path(), &key_t).unwrap();
    verify_and_register_peer_enc_key(dir_o1.path(), &id_t, &ann_t).unwrap();
    verify_and_register_peer_enc_key(dir_o2.path(), &id_t, &ann_t).unwrap();

    let env2_o1 = enqueue_delivery(
        dir_o1.path(),
        &key_o1,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.deduploss","target_version":"2.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    assert_eq!(
        admit_intent_at_target(
            dir_t.path(),
            &key_t,
            &env2_o1,
            DeliveryPolicy::default(),
            now
        ),
        Err(DeliveryServeError::ReconfirmationRequired)
    );

    // 4. Reconfirm o1 only -> o1 is admitted under gen2, while o2 is STILL blocked!
    let _t_o1 = reconfirm_peer(dir_t.path(), dir_o1.path(), vec!["control"]);
    let adm2 = admit_intent_at_target(
        dir_t.path(),
        &key_t,
        &env2_o1,
        DeliveryPolicy::default(),
        now,
    )
    .unwrap();
    assert_eq!(adm2.delivery_receipt.target_generation, gen2);
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::ReconfirmationPending {
            receiving_generation: gen2.clone(),
        }
    );

    let env_o2 = enqueue_delivery(
        dir_o2.path(),
        &key_o2,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.deduploss","target_version":"3.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    assert_eq!(
        admit_intent_at_target(
            dir_t.path(),
            &key_t,
            &env_o2,
            DeliveryPolicy::default(),
            now
        ),
        Err(DeliveryServeError::ReconfirmationRequired)
    );

    // 5. Reconfirm o2 -> now o2 is admitted and target state is Healthy(gen2).
    let _t_o2 = reconfirm_peer(dir_t.path(), dir_o2.path(), vec!["control"]);
    let adm_o2 = admit_intent_at_target(
        dir_t.path(),
        &key_t,
        &env_o2,
        DeliveryPolicy::default(),
        now,
    )
    .unwrap();
    assert_eq!(adm_o2.delivery_receipt.target_generation, gen2);
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::Healthy {
            receiving_generation: gen2,
        }
    );
}

#[test]
fn localhost_prunes_expired_records_on_startup_and_automatically_while_running() {
    let dir_t = tempfile::tempdir().unwrap();
    let dir_o = tempfile::tempdir().unwrap();
    for d in [&dir_t, &dir_o] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(dir_t.path(), dir_o.path(), vec!["control"], vec!["control"]);

    let id_t = local_node_id(dir_t.path()).unwrap().to_string();
    let key_t = local_node_key(dir_t.path()).unwrap();
    let key_o = local_node_key(dir_o.path()).unwrap();
    let now = now_unix();

    // Seed one already-expired target task (admitted at past time now - 120 with 60s TTL)
    // and one live target task (3600s TTL) BEFORE constructing LocalHost.
    let exp_boot = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &intent_scope_key("install", "android/org.example.exp_boot"),
        r#"{"op":"install","object":"android/org.example.exp_boot","target_version":"1.0"}"#,
        Some(60),
        now - 120,
        (now - 120) * 1000,
    )
    .unwrap();
    admit_intent_at_target(
        dir_t.path(),
        &key_t,
        &exp_boot,
        DeliveryPolicy::default(),
        now - 120,
    )
    .unwrap();

    let live_boot = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &intent_scope_key("install", "android/org.example.live_boot"),
        r#"{"op":"install","object":"android/org.example.live_boot","target_version":"1.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    admit_intent_at_target(
        dir_t.path(),
        &key_t,
        &live_boot,
        DeliveryPolicy::default(),
        now,
    )
    .unwrap();

    // Construct LocalHost -> startup prune MUST immediately clear exp_boot while keeping live_boot.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host = LocalHost::new(
        dir_t.path(),
        rt,
        NonZeroUsize::new(2).unwrap(),
        Duration::from_secs(1),
        |_dir, _target| async {
            Err::<
                getter_rpc::pairing::Contact<
                    (tokio::io::DuplexStream, Arc<PeerSession>),
                    std::future::Ready<
                        Result<
                            (tokio::io::DuplexStream, Arc<PeerSession>),
                            getter_operations::local_settings::Error,
                        >,
                    >,
                >,
                _,
            >(getter_operations::local_settings::Error::Invalid(
                "unused".into(),
            ))
        },
        |_stream: tokio::io::DuplexStream, _peer: Arc<PeerSession>| async {},
    );

    let after_boot = host.target_tasks().unwrap();
    assert_eq!(
        after_boot.len(),
        1,
        "startup prune must keep only live task"
    );
    assert_eq!(after_boot[0].request_id, live_boot.request_id);

    // 2. Runtime automatic prune: speed up interval, admit a 1-second TTL intent,
    //    and wait for background pruning to remove it without any manual prune call.
    host.set_delivery_prune_interval(Duration::from_millis(25));
    let short_ttl = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &intent_scope_key("install", "android/org.example.short_runtime"),
        r#"{"op":"install","object":"android/org.example.short_runtime","target_version":"1.0"}"#,
        Some(1),
        now_unix(),
        now_unix() * 1000,
    )
    .unwrap();
    admit_intent_at_target(
        dir_t.path(),
        &key_t,
        &short_ttl,
        DeliveryPolicy::default(),
        now_unix(),
    )
    .unwrap();
    assert_eq!(list_target_tasks(dir_t.path()).unwrap().len(), 2);

    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let tasks = list_target_tasks(dir_t.path()).unwrap();
        if tasks.len() == 1 && tasks[0].request_id == live_boot.request_id {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "runtime auto-prune did not remove expired task within 4s (len={})",
            tasks.len()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    host.stop();
}

#[test]
fn out_of_order_sequences_occupy_quota_without_eviction_and_free_on_expiry() {
    let dir_t = tempfile::tempdir().unwrap();
    let dir_o = tempfile::tempdir().unwrap();
    for d in [&dir_t, &dir_o] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(dir_t.path(), dir_o.path(), vec!["control"], vec!["control"]);

    let id_t = local_node_id(dir_t.path()).unwrap().to_string();
    let key_t = local_node_key(dir_t.path()).unwrap();
    let key_o = local_node_key(dir_o.path()).unwrap();
    let now = now_unix();

    // Enqueue 512 distinct intents (with send_seq 1..=512) and deliver in REVERSE order
    // (512 down to 1, skipping every intermediate seq until the end) to prove missing/out-of-order
    // sequence numbers do not block admission, do not evict earlier live entries, and occupy quota
    // until their TTL expires.
    // Origin outbox cap is 256, so enqueue two batches of 256, deliver each batch in reverse
    // order (high seq before low seq), and record receipts on origin so outbox frees while
    // target holds all 512 live intents in its sliding window.
    for batch in 0..2usize {
        let mut envelopes = Vec::with_capacity(256);
        for j in 0..256usize {
            let i = batch * 256 + j;
            let obj = format!("android/org.example.gap{i}");
            let scope = intent_scope_key("install", &obj);
            let payload = format!(r#"{{"op":"install","object":"{obj}","target_version":"1.0"}}"#);
            let env = enqueue_delivery(
                dir_o.path(),
                &key_o,
                &id_t,
                &scope,
                &payload,
                Some(120),
                now,
                now * 1000,
            )
            .unwrap();
            envelopes.push(env);
        }
        for env in envelopes.iter().rev() {
            let adm =
                admit_intent_at_target(dir_t.path(), &key_t, env, DeliveryPolicy::default(), now)
                    .unwrap();
            delivery::record_verified_receipt(dir_o.path(), &adm.delivery_receipt, now).unwrap();
        }
    }

    // 513th intent must be rejected with Capacity (no early eviction of live records).
    let env_over = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &intent_scope_key("install", "android/org.example.gap_overflow"),
        r#"{"op":"install","object":"android/org.example.gap_overflow","target_version":"1.0"}"#,
        Some(120),
        now,
        now * 1000,
    )
    .unwrap();
    assert_eq!(
        admit_intent_at_target(
            dir_t.path(),
            &key_t,
            &env_over,
            DeliveryPolicy::default(),
            now
        ),
        Err(DeliveryServeError::Capacity)
    );
    assert_eq!(list_target_tasks(dir_t.path()).unwrap().len(), 512);

    // Once the sliding window passes their 120s TTL, a new intent is admitted cleanly.
    let after_expiry = now + 125;
    let env_after = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &intent_scope_key("install", "android/org.example.gap_after"),
        r#"{"op":"install","object":"android/org.example.gap_after","target_version":"1.0"}"#,
        Some(120),
        after_expiry,
        after_expiry * 1000,
    )
    .unwrap();
    let adm = admit_intent_at_target(
        dir_t.path(),
        &key_t,
        &env_after,
        DeliveryPolicy::default(),
        after_expiry,
    )
    .unwrap();
    assert_eq!(
        adm.delivery_receipt.outcome,
        DeliveryReceiptOutcome::Received
    );
    assert_eq!(list_target_tasks(dir_t.path()).unwrap().len(), 1);
}

#[tokio::test]
async fn dedup_loss_is_enforced_over_live_peer_session_and_recovers_after_reconfirmation() {
    let dir_t = tempfile::tempdir().unwrap();
    let dir_o = tempfile::tempdir().unwrap();
    for d in [&dir_t, &dir_o] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(dir_t.path(), dir_o.path(), vec!["control"], vec!["control"]);

    let id_t = local_node_id(dir_t.path()).unwrap().to_string();
    let id_o = local_node_id(dir_o.path()).unwrap().to_string();
    let key_o = local_node_key(dir_o.path()).unwrap();

    let sessions_t = Arc::new(PeerSessions::default());
    let sessions_o = Arc::new(PeerSessions::default());
    let t_o = session(dir_t.path(), dir_o.path());
    let o_t = session(dir_o.path(), dir_t.path());
    let (st, so) = tokio::io::duplex(64 * 1024);
    let task_t = tokio::spawn({
        let s = sessions_t.clone();
        let p = t_o.clone();
        async move { s.serve(st, p).await }
    });
    let task_o = tokio::spawn({
        let s = sessions_o.clone();
        let p = o_t.clone();
        async move { s.serve(so, p).await }
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !sessions_o.is_route_ready(&id_o, &id_t) || !sessions_t.is_route_ready(&id_t, &id_o) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let now = now_unix();
    let scope = intent_scope_key("install", "android/org.example.wired_dedup");
    let env1 = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.wired_dedup","target_version":"1.0"}"#,
        Some(300),
        now,
        now * 1000,
    )
    .unwrap();
    let out1 = sessions_o
        .submit_delivery(dir_o.path(), &id_t, env1)
        .await
        .unwrap();
    let gen1 = match out1 {
        DeliveryAttemptOutcome::Confirmed(r) => r.target_generation,
        other => panic!("expected Confirmed, got {other:?}"),
    };

    // Delete target's delivery.db while session is live.
    let db_path = dir_t.path().join(DELIVERY_DB_REL);
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            db_path.clone()
        } else {
            let mut s = db_path.as_os_str().to_os_string();
            s.push(suffix);
            std::path::PathBuf::from(s)
        };
        let _ = std::fs::remove_file(p);
    }

    // Next delivery over the live session must fail (target refuses admission).
    let env2 = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.wired_dedup","target_version":"2.0"}"#,
        Some(300),
        now,
        now * 1000,
    )
    .unwrap();
    let out2 = sessions_o
        .submit_delivery(dir_o.path(), &id_t, env2)
        .await
        .unwrap();
    assert!(
        matches!(out2, DeliveryAttemptOutcome::Unconfirmed),
        "delivery after target dedup loss must not be confirmed, got {out2:?}"
    );

    // Rotate receiving generation and reconfirm on a new session.
    task_t.abort();
    task_o.abort();
    let _ = task_t.await;
    let _ = task_o.await;

    let gen2 = sessions_t.recover_target_dedup_loss(dir_t.path()).unwrap();
    assert_ne!(gen2, gen1);
    let t_o2 = reconfirm_peer(dir_t.path(), dir_o.path(), vec!["control"]);
    let o_t2 = reconfirm_peer(dir_o.path(), dir_t.path(), vec!["control"]);

    let (st2, so2) = tokio::io::duplex(64 * 1024);
    let task_t2 = tokio::spawn({
        let s = sessions_t.clone();
        let p = t_o2.clone();
        async move { s.serve(st2, p).await }
    });
    let task_o2 = tokio::spawn({
        let s = sessions_o.clone();
        let p = o_t2.clone();
        async move { s.serve(so2, p).await }
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !sessions_o.is_route_ready(&id_o, &id_t) || !sessions_t.is_route_ready(&id_t, &id_o) {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let env3 = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.wired_dedup","target_version":"3.0"}"#,
        Some(300),
        now,
        now * 1000,
    )
    .unwrap();
    let out3 = sessions_o
        .submit_delivery(dir_o.path(), &id_t, env3)
        .await
        .unwrap();
    match out3 {
        DeliveryAttemptOutcome::Confirmed(r) => assert_eq!(r.target_generation, gen2),
        other => panic!("expected Confirmed with new generation {gen2}, got {other:?}"),
    }

    task_t2.abort();
    task_o2.abort();
    let _ = task_t2.await;
    let _ = task_o2.await;
}

fn grants_path(dir: &Path) -> std::path::PathBuf {
    dir.join("var/lib/getter/peer/grants.json")
}

fn edit_grants(dir: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = grants_path(dir);
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut value);
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
}

fn sqlite(dir: &Path, sql: &str) -> String {
    let script = r#"
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
cur = db.cursor()
rows = []
for statement in sys.argv[2].split(";"):
    statement = statement.strip()
    if not statement:
        continue
    cur.execute(statement)
    if statement.lstrip().upper().startswith("SELECT"):
        rows.extend(cur.fetchall())
db.commit()
print("\n".join(" ".join(str(c) for c in row) for row in rows))
"#;
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(dir.join(DELIVERY_DB_REL))
        .arg(sql)
        .output()
        .expect("python3 sqlite");
    assert!(
        out.status.success(),
        "sqlite failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn first_use_crash_after_db_bind_adopts_stored_generation() {
    let dir_t = tempfile::tempdir().unwrap();
    let dir_o = tempfile::tempdir().unwrap();
    for d in [&dir_t, &dir_o] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(dir_t.path(), dir_o.path(), vec!["control"], vec!["control"]);
    let id_t = local_node_id(dir_t.path()).unwrap().to_string();
    let key_t = local_node_key(dir_t.path()).unwrap();
    let key_o = local_node_key(dir_o.path()).unwrap();
    let now = now_unix();
    let scope = intent_scope_key("install", "android/org.example.first_use_crash");
    let env = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.first_use_crash","target_version":"1.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    let adm =
        admit_intent_at_target(dir_t.path(), &key_t, &env, DeliveryPolicy::default(), now).unwrap();
    let gen = adm.delivery_receipt.target_generation.clone();

    // Crash window: database already bound, grants.json not yet updated.
    edit_grants(dir_t.path(), |book| {
        book.as_object_mut().unwrap().remove("receiving_generation");
    });
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::Unarmed
    );

    let replay =
        admit_intent_at_target(dir_t.path(), &key_t, &env, DeliveryPolicy::default(), now).unwrap();
    assert_eq!(replay.delivery_receipt.target_generation, gen);
    assert_eq!(
        replay.delivery_receipt.outcome,
        DeliveryReceiptOutcome::Duplicate
    );
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::Healthy {
            receiving_generation: gen,
        }
    );
}

#[test]
fn interrupted_recovery_resumes_without_second_rotation_and_preserves_sender_state() {
    let dir_t = tempfile::tempdir().unwrap();
    let dir_o = tempfile::tempdir().unwrap();
    for d in [&dir_t, &dir_o] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(dir_t.path(), dir_o.path(), vec!["control"], vec!["control"]);
    let id_t = local_node_id(dir_t.path()).unwrap().to_string();
    let key_t = local_node_key(dir_t.path()).unwrap();
    let key_o = local_node_key(dir_o.path()).unwrap();
    let now = now_unix();
    let scope = intent_scope_key("install", "android/org.example.resume");
    let env = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &scope,
        r#"{"op":"install","object":"android/org.example.resume","target_version":"1.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    admit_intent_at_target(dir_t.path(), &key_t, &env, DeliveryPolicy::default(), now).unwrap();

    sqlite(
        dir_t.path(),
        "INSERT INTO outbox (request_id, origin, origin_generation, target, scope_key, sent_at_ms, send_seq, expires_at_unix, state, envelope_json)
         VALUES ('keep-out', 'o', 'g', 't', 'install:a', 1000, 1, 4102444800, 'pending', '{}');
         INSERT INTO relay_copies (request_id, sender_peer, origin, target, expires_at_unix, envelope_json)
         VALUES ('keep-copy', 's', 'o', 't', 4102444800, '{}');
         INSERT INTO cached_receipts (request_id, origin, target, expires_at_unix, receipt_json)
         VALUES ('keep-rcpt', 'o', 't', 4102444800, '{}');",
    );

    // Crash after the rotated book was saved, before delivery.db was rebound.
    let pending = "11111111-1111-4111-8111-111111111111";
    edit_grants(dir_t.path(), |book| {
        let obj = book.as_object_mut().unwrap();
        obj.insert("receiving_generation".into(), serde_json::json!(pending));
        obj.insert("receiving_bind_pending".into(), serde_json::json!(true));
        obj.insert("reconfirmation_required".into(), serde_json::json!(true));
    });
    sqlite(
        dir_t.path(),
        "UPDATE delivery_meta SET receiving_generation = 'stale-generation' WHERE id = 1;",
    );

    let report = prune_delivery_store(dir_t.path(), now).unwrap();
    assert!(!report.dedup_loss_detected, "resume must not rotate again");
    let book: serde_json::Value =
        serde_json::from_slice(&std::fs::read(grants_path(dir_t.path())).unwrap()).unwrap();
    assert_eq!(book["receiving_generation"], pending);
    assert!(book.get("receiving_bind_pending").is_none());
    assert_eq!(
        sqlite(
            dir_t.path(),
            "SELECT receiving_generation FROM delivery_meta WHERE id = 1;"
        ),
        pending
    );
    assert_eq!(
        sqlite(
            dir_t.path(),
            "SELECT COUNT(*) FROM outbox WHERE request_id = 'keep-out';"
        ),
        "1"
    );
    assert_eq!(
        sqlite(
            dir_t.path(),
            "SELECT COUNT(*) FROM relay_copies WHERE request_id = 'keep-copy';"
        ),
        "1"
    );
    assert_eq!(
        sqlite(
            dir_t.path(),
            "SELECT COUNT(*) FROM cached_receipts WHERE request_id = 'keep-rcpt';"
        ),
        "1"
    );
    assert_eq!(
        sqlite(dir_t.path(), "SELECT COUNT(*) FROM received_deliveries;"),
        "0"
    );
    assert_eq!(
        sqlite(dir_t.path(), "SELECT COUNT(*) FROM target_tasks;"),
        "0"
    );
    assert_eq!(
        check_target_dedup_state(dir_t.path()).unwrap(),
        TargetDedupState::ReconfirmationPending {
            receiving_generation: pending.into(),
        }
    );
}

#[test]
fn localhost_startup_rotates_lost_target_dedup_and_keeps_sender_and_relay_state() {
    let dir_t = tempfile::tempdir().unwrap();
    let dir_o = tempfile::tempdir().unwrap();
    for d in [&dir_t, &dir_o] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_bidirectional(dir_t.path(), dir_o.path(), vec!["control"], vec!["control"]);
    let id_t = local_node_id(dir_t.path()).unwrap().to_string();
    let key_t = local_node_key(dir_t.path()).unwrap();
    let key_o = local_node_key(dir_o.path()).unwrap();
    let now = now_unix();
    let env = enqueue_delivery(
        dir_o.path(),
        &key_o,
        &id_t,
        &intent_scope_key("install", "android/org.example.host_loss"),
        r#"{"op":"install","object":"android/org.example.host_loss","target_version":"1.0"}"#,
        Some(3600),
        now,
        now * 1000,
    )
    .unwrap();
    let gen1 = admit_intent_at_target(dir_t.path(), &key_t, &env, DeliveryPolicy::default(), now)
        .unwrap()
        .delivery_receipt
        .target_generation;

    sqlite(
        dir_t.path(),
        "INSERT INTO outbox (request_id, origin, origin_generation, target, scope_key, sent_at_ms, send_seq, expires_at_unix, state, envelope_json)
         VALUES ('keep-out', 'o', 'g', 't', 'install:a', 1000, 1, 4102444800, 'pending', '{}');
         INSERT INTO relay_copies (request_id, sender_peer, origin, target, expires_at_unix, envelope_json)
         VALUES ('keep-copy', 's', 'o', 't', 4102444800, '{}');
         INSERT INTO cached_receipts (request_id, origin, target, expires_at_unix, receipt_json)
         VALUES ('keep-rcpt', 'o', 't', 4102444800, '{}');
         UPDATE delivery_meta SET receiving_generation = 'lost-generation' WHERE id = 1;",
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let host = LocalHost::new(
        dir_t.path(),
        rt,
        NonZeroUsize::new(2).unwrap(),
        Duration::from_secs(1),
        |_dir, _target| async {
            Err::<
                getter_rpc::pairing::Contact<
                    (tokio::io::DuplexStream, Arc<PeerSession>),
                    std::future::Ready<
                        Result<
                            (tokio::io::DuplexStream, Arc<PeerSession>),
                            getter_operations::local_settings::Error,
                        >,
                    >,
                >,
                _,
            >(getter_operations::local_settings::Error::Invalid(
                "unused".into(),
            ))
        },
        |_stream: tokio::io::DuplexStream, _peer: Arc<PeerSession>| async {},
    );
    let state = host.check_target_dedup_state().unwrap();
    let gen2 = match state {
        TargetDedupState::ReconfirmationPending {
            receiving_generation,
        } => receiving_generation,
        other => panic!("startup must rotate lost dedup, got {other:?}"),
    };
    assert_ne!(gen2, gen1);
    assert_eq!(
        sqlite(
            dir_t.path(),
            "SELECT COUNT(*) FROM outbox WHERE request_id = 'keep-out';"
        ),
        "1"
    );
    assert_eq!(
        sqlite(
            dir_t.path(),
            "SELECT COUNT(*) FROM relay_copies WHERE request_id = 'keep-copy';"
        ),
        "1"
    );
    assert_eq!(
        sqlite(
            dir_t.path(),
            "SELECT COUNT(*) FROM cached_receipts WHERE request_id = 'keep-rcpt';"
        ),
        "1"
    );
    assert_eq!(
        sqlite(dir_t.path(), "SELECT COUNT(*) FROM received_deliveries;"),
        "0"
    );
    assert_eq!(
        admit_intent_at_target(dir_t.path(), &key_t, &env, DeliveryPolicy::default(), now),
        Err(DeliveryServeError::ReconfirmationRequired)
    );
    host.stop();
}
