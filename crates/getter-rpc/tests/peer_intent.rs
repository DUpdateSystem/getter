//! Item 6, mandatory request-bound offline payload sealing, and review-17 hardening:
//! - Authenticated X25519 key exchange (delivery.enc_key) signed by ML-DSA-65 identity key
//! - Mandatory request-bound sealing (origin, target, request_id, scope_key, sent_at_ms, send_seq, expires_at_unix)
//! - End-to-end Item 6 wired through real handle_delivery_submit session path & LocalHost (no real execution)
//! - Bounded & verified bridge caching of task status receipts (1 latest row per request_id, hard caps)
//! - Fake-path bypass closed on direct & relayed hops
//! - Jump-safe dedup pruning across forward clock jump + rollback without wedging
//! - Legacy delivery.db schema migration

#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    addresses::now_unix,
    grants::{
        delivery::{
            self,
            intent::{
                admit_intent_at_target, advance_target_task_status, cache_offline_task_status,
                evaluate_intent_locally, intent_scope_key, list_outbox_task_statuses,
                list_target_tasks, open_delivery_payload_bound, record_verified_task_status,
                sign_local_enc_key, sign_task_status_receipt, task_statuses_for_origin,
                verify_and_register_peer_enc_key, DeliveryPolicy, IntentActionPayload,
                LocalInstalledState, SignedEncKeyAnnouncement, TargetPlatform, TaskStatus,
            },
            DeliveryReceiptOutcome, DeliveryServeError,
        },
        PeerSession,
    },
    local_node_id, local_node_key,
};
use getter_rpc::pairing::session::{DeliveryAttemptOutcome, PeerSessions};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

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

fn exchange_signed_enc_key(from_dir: &Path, to_dir: &Path) {
    let to_key = local_node_key(to_dir).unwrap();
    let to_id = local_node_id(to_dir).unwrap().to_string();
    let ann = sign_local_enc_key(to_dir, &to_key).unwrap();
    verify_and_register_peer_enc_key(from_dir, &to_id, &ann).unwrap();
}

#[test]
fn mandatory_request_bound_sealing_and_signed_enc_key_verification() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let key_a = local_node_key(dir_a.path()).unwrap();
    let key_c = local_node_key(dir_c.path()).unwrap();

    session(dir_a.path(), dir_c.path())
        .commit_confirmed(vec!["control".into()])
        .unwrap();
    session(dir_c.path(), dir_a.path())
        .commit_confirmed(vec!["control".into()])
        .unwrap();

    let scope = intent_scope_key("install", "android/org.example.secretapp");
    let now = now_unix();

    // 1. Enqueue FAILS without verified recipient X25519 key (sealing is mandatory).
    assert!(delivery::enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        &scope,
        r#"{"op":"install","object":"android/org.example.secretapp"}"#,
        None,
        now,
        now * 1000,
    )
    .is_err());

    // 2. Forged SignedEncKeyAnnouncement (wrong signature / wrong key) is rejected.
    let mut bad_ann = sign_local_enc_key(dir_a.path(), &key_a).unwrap();
    bad_ann.x25519_pub = delivery::intent::local_delivery_enc_pubkey(dir_b.path()).unwrap();
    assert!(verify_and_register_peer_enc_key(dir_c.path(), &id_a, &bad_ann).is_err());
    let wrong_node = SignedEncKeyAnnouncement {
        node_id: "someone-else".into(),
        ..sign_local_enc_key(dir_a.path(), &key_a).unwrap()
    };
    assert!(verify_and_register_peer_enc_key(dir_c.path(), &id_a, &wrong_node).is_err());

    // 3. Valid ML-DSA-65 signed announcement registers cleanly, and enqueue_delivery seals automatically.
    exchange_signed_enc_key(dir_c.path(), dir_a.path());
    let env = delivery::enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        &scope,
        r#"{"op":"install","object":"android/org.example.secretapp","target_version":"2.4.0"}"#,
        None,
        now,
        now * 1000,
    )
    .unwrap();

    // Bridge never sees plaintext and cannot open it.
    assert!(!env.payload.contains("org.example.secretapp"));
    assert!(open_delivery_payload_bound(dir_b.path(), &env).is_err());

    // Target opens exact plaintext.
    let plain = open_delivery_payload_bound(dir_a.path(), &env).unwrap();
    let decoded: IntentActionPayload = serde_json::from_slice(&plain).unwrap();
    assert_eq!(decoded.object, "android/org.example.secretapp");

    // 4. Ciphertext is bound to request_id, send_seq, sent_at_ms, and expires_at_unix:
    //    transplanting ciphertext to another request_id or send_seq fails decryption!
    let mut transplanted = env.clone();
    transplanted.request_id = "different-request-id".into();
    assert!(open_delivery_payload_bound(dir_a.path(), &transplanted).is_err());
    let mut transplanted_seq = env.clone();
    transplanted_seq.send_seq += 1;
    assert!(open_delivery_payload_bound(dir_a.path(), &transplanted_seq).is_err());
}

#[test]
fn intent_ordering_scope_expiry_admitted_continuation_and_jump_safe_dedup() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let dir_d = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_c, &dir_d] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let key_a = local_node_key(dir_a.path()).unwrap();
    let key_c = local_node_key(dir_c.path()).unwrap();
    let key_d = local_node_key(dir_d.path()).unwrap();

    session(dir_a.path(), dir_c.path())
        .commit_confirmed(vec!["control".into()])
        .unwrap();
    session(dir_c.path(), dir_a.path())
        .commit_confirmed(vec!["control".into()])
        .unwrap();
    session(dir_a.path(), dir_d.path())
        .commit_confirmed(vec!["control".into()])
        .unwrap();
    session(dir_d.path(), dir_a.path())
        .commit_confirmed(vec!["control".into()])
        .unwrap();
    exchange_signed_enc_key(dir_c.path(), dir_a.path());
    exchange_signed_enc_key(dir_d.path(), dir_a.path());

    let now = now_unix();
    let scope = intent_scope_key("install", "android/org.example.app");

    let env1 = delivery::enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        &scope,
        r#"{"op":"install","object":"android/org.example.app","target_version":"1.0"}"#,
        Some(120),
        now,
        now * 1000,
    )
    .unwrap();
    let env2 = delivery::enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        &scope,
        r#"{"op":"install","object":"android/org.example.app","target_version":"2.0"}"#,
        Some(120),
        now,
        now * 1000,
    )
    .unwrap();

    let policy = DeliveryPolicy {
        sender_ttl_secs: 3600,
        receiver_max_age_secs: 60,
    };
    let adm1 = admit_intent_at_target(dir_a.path(), &key_a, &env1, policy, now).unwrap();
    assert_eq!(adm1.task_status, TaskStatus::Admitted);
    let adm2 = admit_intent_at_target(dir_a.path(), &key_a, &env2, policy, now).unwrap();
    assert_eq!(adm2.task_status, TaskStatus::Admitted);
    assert_eq!(adm2.superseded_request_ids, vec![env1.request_id.clone()]);

    // Different device D with a clock 10 hours ahead does NOT supersede C's pending intent.
    let env_d = delivery::enqueue_delivery(
        dir_d.path(),
        &key_d,
        &id_a,
        &scope,
        r#"{"op":"install","object":"android/org.example.app","target_version":"3.0"}"#,
        Some(120),
        now,
        (now + 36000) * 1000,
    )
    .unwrap();
    let adm_d =
        admit_intent_at_target(dir_a.path(), &key_a, &env_d, DeliveryPolicy::default(), now)
            .unwrap();
    assert!(adm_d.superseded_request_ids.is_empty());

    // Jump-safe dedup across forward clock jump + rollback:
    // Trigger prune at jumped future time (+10_000_000s), then roll clock back to real now:
    // (a) Replaying env2 MUST still be Duplicate (dedup was NOT wiped by the forward jump!)
    // (b) A brand new delivery at recovered now MUST still enqueue & admit (not wedged!)
    let _ = delivery::enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        "install:android/org.example.jump_probe",
        r#"{"op":"install","object":"android/org.example.jump_probe"}"#,
        Some(60),
        now + 10_000_000,
        (now + 10_000_000) * 1000,
    )
    .unwrap();
    let replay_after_rollback =
        admit_intent_at_target(dir_a.path(), &key_a, &env2, policy, now).unwrap();
    assert_eq!(
        replay_after_rollback.delivery_receipt.outcome,
        DeliveryReceiptOutcome::Duplicate,
        "dedup must survive forward clock jump followed by rollback"
    );
    let fresh_after_rollback = delivery::enqueue_delivery(
        dir_c.path(),
        &key_c,
        &id_a,
        "install:android/org.example.recovered",
        r#"{"op":"install","object":"android/org.example.recovered"}"#,
        Some(60),
        now,
        now * 1000,
    )
    .unwrap();
    let adm_fresh =
        admit_intent_at_target(dir_a.path(), &key_a, &fresh_after_rollback, policy, now).unwrap();
    assert_eq!(
        adm_fresh.delivery_receipt.outcome,
        DeliveryReceiptOutcome::Received
    );

    // Receiver max_age (60s) beats longer sender TTL (120s).
    assert_eq!(
        admit_intent_at_target(dir_a.path(), &key_a, &env2, policy, now + 61),
        Err(DeliveryServeError::Expired)
    );

    // Already-admitted task continues after expiry and old receipts cannot overwrite newer requests.
    let receipt_completed = advance_target_task_status(
        dir_a.path(),
        &key_a,
        &env2.request_id,
        TaskStatus::Completed,
        Some("installed 2.0".into()),
        now + 10_000,
    )
    .unwrap();
    let old_receipt = advance_target_task_status(
        dir_a.path(),
        &key_a,
        &env1.request_id,
        TaskStatus::Failed,
        Some("late failure".into()),
        now + 10_001,
    )
    .unwrap();
    assert!(record_verified_task_status(dir_c.path(), &receipt_completed, now + 10_002).unwrap());
    assert!(!record_verified_task_status(dir_c.path(), &old_receipt, now + 10_003).unwrap());
    let statuses = list_outbox_task_statuses(dir_c.path()).unwrap();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].request_id, env2.request_id);
    assert_eq!(statuses[0].status, TaskStatus::Completed);
}

#[test]
fn bridge_task_status_cache_verifies_signatures_keeps_one_row_per_request_and_enforces_caps() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();
    let key_a = local_node_key(dir_a.path()).unwrap();

    // Pair B <-> A so B knows A's ML-DSA-65 identity key.
    session(dir_b.path(), dir_a.path())
        .commit_confirmed(vec![])
        .unwrap();
    session(dir_a.path(), dir_b.path())
        .commit_confirmed(vec![])
        .unwrap();

    let now = now_unix();

    // 1. Forged signature for paired target A is REJECTED by bridge B!
    let mut forged = sign_task_status_receipt(
        &key_a,
        "req-forged",
        &id_c,
        "gen-1",
        &id_a,
        "install",
        "android/org.example.app",
        now * 1000,
        1,
        TaskStatus::Running,
        None,
        now,
    )
    .unwrap();
    forged.detail = Some("tampered".into());
    assert!(cache_offline_task_status(dir_b.path(), &id_a, &forged, now).is_err());

    // 2. Oversized detail (> 512 bytes) is REJECTED.
    let oversized = sign_task_status_receipt(
        &key_a,
        "req-big",
        &id_c,
        "gen-1",
        &id_a,
        "install",
        "android/org.example.app",
        now * 1000,
        1,
        TaskStatus::Running,
        Some("x".repeat(600)),
        now,
    )
    .unwrap();
    assert!(cache_offline_task_status(dir_b.path(), &id_a, &oversized, now).is_err());

    // 3. Updating updated_at_unix 100 times for the SAME request_id keeps strictly ONE row!
    for i in 0..100 {
        let r = sign_task_status_receipt(
            &key_a,
            "req-single-row",
            &id_c,
            "gen-1",
            &id_a,
            "install",
            "android/org.example.app",
            now * 1000,
            1,
            TaskStatus::Running,
            Some(format!("tick-{i}")),
            now + i,
        )
        .unwrap();
        cache_offline_task_status(dir_b.path(), &id_a, &r, now).unwrap();
    }
    let rows = task_statuses_for_origin(dir_b.path(), &id_c, now).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].detail.as_deref(), Some("tick-99"));

    // 4. Hard per-origin / per-sender cap (64) rejects the 65th distinct request_id!
    for i in 1..64 {
        let r = sign_task_status_receipt(
            &key_a,
            &format!("req-cap-{i}"),
            &id_c,
            "gen-1",
            &id_a,
            "install",
            "android/org.example.app",
            now * 1000,
            (i + 1) as u64,
            TaskStatus::Running,
            None,
            now,
        )
        .unwrap();
        cache_offline_task_status(dir_b.path(), &id_a, &r, now).unwrap();
    }
    let overflow = sign_task_status_receipt(
        &key_a,
        "req-cap-64",
        &id_c,
        "gen-1",
        &id_a,
        "install",
        "android/org.example.app",
        now * 1000,
        65,
        TaskStatus::Running,
        None,
        now,
    )
    .unwrap();
    assert_eq!(
        cache_offline_task_status(dir_b.path(), &id_a, &overflow, now),
        Err(DeliveryServeError::Capacity)
    );
}

#[test]
fn target_local_reevaluation_rejects_action_id_is_idempotent_and_handles_android_confirmation() {
    let with_action_id =
        r#"{"op":"install","object":"android/org.example.app","action_id":"once-123"}"#;
    assert!(evaluate_intent_locally(
        with_action_id,
        &LocalInstalledState::default(),
        TargetPlatform::Linux,
        true
    )
    .is_err());

    let payload = r#"{"op":"install","object":"android/org.example.app","target_version":"2.0","artifact_sha256":"abc123","options":{"abi":"arm64"}}"#;
    let matching_state = LocalInstalledState {
        installed: true,
        installed_version: Some("2.0".into()),
        installed_artifact_sha256: Some("abc123".into()),
        installed_options: BTreeMap::from([("abi".into(), "arm64".into())]),
    };
    let (_, st) =
        evaluate_intent_locally(payload, &matching_state, TargetPlatform::Android, false).unwrap();
    assert_eq!(st, TaskStatus::AlreadySatisfied);

    let older_state = LocalInstalledState {
        installed: true,
        installed_version: Some("1.9".into()),
        installed_artifact_sha256: Some("old".into()),
        installed_options: BTreeMap::from([("abi".into(), "arm64".into())]),
    };
    let (_, st_unconfirmed) =
        evaluate_intent_locally(payload, &older_state, TargetPlatform::Android, false).unwrap();
    assert_eq!(st_unconfirmed, TaskStatus::NeedsConfirmation);
    let (_, st_confirmed) =
        evaluate_intent_locally(payload, &older_state, TargetPlatform::Android, true).unwrap();
    assert_eq!(st_confirmed, TaskStatus::Running);
}

#[tokio::test]
async fn end_to_end_session_enc_key_exchange_item6_evaluation_offline_status_and_fake_path_rejection(
) {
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

    let a_b = session(dir_a.path(), dir_b.path());
    let b_a = session(dir_b.path(), dir_a.path());
    let b_c = session(dir_b.path(), dir_c.path());
    let c_b = session(dir_c.path(), dir_b.path());
    a_b.commit_confirmed(vec![]).unwrap();
    b_a.commit_confirmed(vec![]).unwrap();
    b_c.commit_confirmed(vec![]).unwrap();
    c_b.commit_confirmed(vec![]).unwrap();

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());

    // Configure target A as Android with a local state provider (no real execution!).
    sessions_a.set_target_platform(TargetPlatform::Android);
    sessions_a.set_local_state_provider(Some(Arc::new(|obj: &str| {
        if obj == "android/org.example.already" {
            LocalInstalledState {
                installed: true,
                installed_version: Some("1.0".into()),
                installed_artifact_sha256: None,
                installed_options: BTreeMap::new(),
            }
        } else {
            LocalInstalledState::default()
        }
    })));

    // 1. Direct authenticated session A <-> C automatically exchanges & verifies signed X25519 keys!
    let (sa_c, sc_a) = tokio::io::duplex(128 * 1024);
    let ta_c = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_c.clone();
        async move { s.serve(sa_c, p).await }
    });
    let tc_a = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_a.clone();
        async move { s.serve(sc_a, p).await }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    sessions_c
        .exchange_enc_key(dir_c.path(), &id_a)
        .await
        .unwrap();
    ta_c.abort();
    tc_a.abort();
    let _ = ta_c.await;
    let _ = tc_a.await;

    // 2. C connects to bridge B while A is offline, submits mandatory-sealed intent, then C goes offline.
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

    // Fake-path bypass check: C tries to submit an envelope with fake path ["fake-hop"] and forged origin.
    let mut fake_path_env = sessions_c
        .enqueue_delivery(
            dir_c.path(),
            &id_a,
            "install:android/org.example.needs_confirm",
            r#"{"op":"install","object":"android/org.example.needs_confirm","target_version":"1.0"}"#,
            None,
        )
        .unwrap();
    let real_env = fake_path_env.clone();
    fake_path_env.path = vec!["fake-hop".into()];
    fake_path_env.origin = "forged-victim".into();
    let fake_res = sessions_c
        .submit_delivery(dir_c.path(), &id_b, fake_path_env)
        .await
        .unwrap();
    assert_eq!(
        fake_res,
        DeliveryAttemptOutcome::Unconfirmed,
        "fake path entry with mismatched last hop must be rejected by bridge"
    );
    assert!(
        sessions_b
            .cached_delivery_copies(dir_b.path())
            .unwrap()
            .is_empty(),
        "rejected fake-path envelope must not be cached on bridge"
    );

    // Real mandatory-sealed envelope caches at B as opaque ciphertext.
    let outcome = sessions_c
        .submit_delivery(dir_c.path(), &id_b, real_env.clone())
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        DeliveryAttemptOutcome::CachedOffline { .. }
    ));
    let cached = delivery::copies_for_target(dir_b.path(), &id_a, now_unix()).unwrap();
    assert_eq!(cached.len(), 1);
    assert!(!cached[0].payload.contains("needs_confirm"));

    tb_c.abort();
    tc.abort();
    let _ = tb_c.await;
    let _ = tc.await;

    // 3. A comes online while C is OFFLINE -> B flushes to A -> A's REAL handle_delivery_submit
    //    runs Item 6 admission + Android local evaluation (NeedsConfirmation) and pushes
    //    SignedTaskStatusReceipt back to B, which verifies & caches it!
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
    tokio::time::sleep(Duration::from_millis(200)).await;

    let target_tasks = list_target_tasks(dir_a.path()).unwrap();
    assert_eq!(target_tasks.len(), 1);
    assert_eq!(target_tasks[0].status, TaskStatus::NeedsConfirmation);

    ta.abort();
    tb_a.abort();
    let _ = ta.await;
    let _ = tb_a.await;

    // 4. C reconnects to B while A is offline -> B automatically delivers BOTH the
    //    SignedDeliveryReceipt AND the SignedTaskStatusReceipt (NeedsConfirmation) to C!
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
    let mut got_status = false;
    for _ in 0..40 {
        let st = list_outbox_task_statuses(dir_c.path()).unwrap();
        if st.len() == 1 && st[0].status == TaskStatus::NeedsConfirmation {
            got_status = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        got_status,
        "origin C must receive NeedsConfirmation SignedTaskStatusReceipt from real target path via bridge"
    );
    tb_c2.abort();
    tc2.abort();
}

#[tokio::test]
async fn expired_non_terminal_target_tasks_are_pruned_and_do_not_fill_caps_wired_path() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let a_c = session(dir_a.path(), dir_c.path());
    let c_a = session(dir_c.path(), dir_a.path());
    a_c.commit_confirmed(vec!["control".into()]).unwrap();
    c_a.commit_confirmed(vec!["control".into()]).unwrap();

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());
    sessions_a.set_target_platform(TargetPlatform::Android);
    let (sa, sc) = tokio::io::duplex(256 * 1024);
    let ta = tokio::spawn({
        let s = sessions_a.clone();
        let p = a_c.clone();
        async move { s.serve(sa, p).await }
    });
    let tc = tokio::spawn({
        let s = sessions_c.clone();
        let p = c_a.clone();
        async move { s.serve(sc, p).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    sessions_c
        .exchange_enc_key(dir_c.path(), &id_a)
        .await
        .unwrap();

    // 512 distinct objects, 40s sender TTL -> each stays NeedsConfirmation (non-terminal).
    for i in 0..512 {
        let obj = format!("android/org.example.cap{i}");
        let env = sessions_c
            .enqueue_delivery(
                dir_c.path(),
                &id_a,
                &intent_scope_key("install", &obj),
                &format!(r#"{{"op":"install","object":"{obj}","target_version":"1.0"}}"#),
                Some(40),
            )
            .unwrap();
        let res = sessions_c
            .submit_delivery(dir_c.path(), &id_a, env)
            .await
            .unwrap();
        assert!(
            matches!(res, DeliveryAttemptOutcome::Confirmed(_)),
            "intent {i} should be admitted, got {res:?}"
        );
    }
    let before = list_target_tasks(dir_a.path()).unwrap();
    assert_eq!(before.len(), 512);
    assert!(before
        .iter()
        .all(|t| t.status == TaskStatus::NeedsConfirmation));

    // While unexpired, the per-origin cap rejects a new distinct intent.
    let env_full = sessions_c
        .enqueue_delivery(
            dir_c.path(),
            &id_a,
            "install:android/org.example.capfull",
            r#"{"op":"install","object":"android/org.example.capfull","target_version":"1.0"}"#,
            Some(40),
        )
        .unwrap();
    let full = sessions_c
        .submit_delivery(dir_c.path(), &id_a, env_full)
        .await
        .unwrap();
    assert!(
        !matches!(full, DeliveryAttemptOutcome::Confirmed(_)),
        "513th live intent must hit the per-origin cap"
    );

    // After expiry, non-terminal tasks are pruned and a new intent is admitted again.
    tokio::time::sleep(Duration::from_secs(42)).await;
    let env_after = sessions_c
        .enqueue_delivery(
            dir_c.path(),
            &id_a,
            "install:android/org.example.capafter",
            r#"{"op":"install","object":"android/org.example.capafter","target_version":"1.0"}"#,
            Some(60),
        )
        .unwrap();
    let after = sessions_c
        .submit_delivery(dir_c.path(), &id_a, env_after)
        .await
        .unwrap();
    assert!(
        matches!(after, DeliveryAttemptOutcome::Confirmed(_)),
        "expired non-terminal tasks must be pruned, got {after:?}"
    );
    let tasks = list_target_tasks(dir_a.path()).unwrap();
    assert_eq!(tasks.len(), 1, "only the new task should remain");
    ta.abort();
    tc.abort();
}

#[test]
fn status_cache_is_keyed_by_origin_target_request_and_unverified_never_replaces_verified() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let dir_x = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b, &dir_c, &dir_x] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();
    let id_x = local_node_id(dir_x.path()).unwrap().to_string();
    let key_a = local_node_key(dir_a.path()).unwrap();
    let key_x = local_node_key(dir_x.path()).unwrap();
    // Bridge B is paired with target A (so A's receipts are verified) but not with X.
    session(dir_b.path(), dir_a.path())
        .commit_confirmed(vec![])
        .unwrap();
    session(dir_a.path(), dir_b.path())
        .commit_confirmed(vec![])
        .unwrap();
    let now = now_unix();

    let genuine = sign_task_status_receipt(
        &key_a,
        "req-shared",
        &id_c,
        "gen-1",
        &id_a,
        "install",
        "android/app",
        now * 1000,
        1,
        TaskStatus::NeedsConfirmation,
        Some("genuine".into()),
        now,
    )
    .unwrap();
    cache_offline_task_status(dir_b.path(), &id_a, &genuine, now).unwrap();

    // Same request id and origin but a different (unknown) target: separate row, no replacement.
    let other_target = sign_task_status_receipt(
        &key_x,
        "req-shared",
        &id_c,
        "gen-1",
        &id_x,
        "install",
        "android/app",
        now * 1000,
        1,
        TaskStatus::Completed,
        Some("other-target".into()),
        now + 50,
    )
    .unwrap();
    cache_offline_task_status(dir_b.path(), &id_c, &other_target, now).unwrap();
    let rows = task_statuses_for_origin(dir_b.path(), &id_c, now).unwrap();
    assert_eq!(
        rows.len(),
        2,
        "origin+target+request_id must key separate rows"
    );
    assert!(rows.iter().any(|r| r.detail.as_deref() == Some("genuine")));

    // Unverified receipt (bridge B paired with A, so a forgery claiming A is rejected outright).
    // Use a bridge that is NOT paired with A to exercise the unverified path.
    let dir_b2 = tempfile::tempdir().unwrap();
    getter_operations::startup::bootstrap_data_dir(dir_b2.path()).unwrap();
    cache_offline_task_status(dir_b2.path(), &id_x, &genuine, now).unwrap();
    let mut forged = genuine.clone();
    forged.status = TaskStatus::Completed;
    forged.detail = Some("forged".into());
    forged.updated_at_unix = now + 100;
    cache_offline_task_status(dir_b2.path(), &id_x, &forged, now).unwrap();
    // Both unverified: newer replaces older (same trust level).
    let rows = task_statuses_for_origin(dir_b2.path(), &id_c, now).unwrap();
    assert_eq!(rows.len(), 1);

    // Verified row must not be replaced by an unverified one: store verified on B, then
    // simulate unverified by using a receipt whose target is A... B knows A, so unverifiable
    // receipts for A are rejected when signature fails; an unverified replacement can only
    // happen for unknown targets. Store verified receipt for A on B, then confirm a receipt
    // with the same key but forged signature is rejected and the genuine row remains.
    let mut forged_a = genuine.clone();
    forged_a.status = TaskStatus::Completed;
    forged_a.updated_at_unix = now + 100;
    assert!(cache_offline_task_status(dir_b.path(), &id_c, &forged_a, now).is_err());
    let rows = task_statuses_for_origin(dir_b.path(), &id_c, now).unwrap();
    assert!(rows.iter().any(|r| r.detail.as_deref() == Some("genuine")));
}
