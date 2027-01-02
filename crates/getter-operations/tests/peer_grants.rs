use getter_operations::local_settings::{
    execute,
    grants::{PeerSession, PermissionSync, RemotePermissions, SavedBinding},
    local_node_id,
    pairing::Target,
    Request,
};
use serde_json::{json, Value};
use std::path::Path;

const PEER: &str = "6b7f65f1-d448-44dc-9d14-648efc275752";

fn open(dir: &Path, local_key: u8, peer_key: u8) -> PeerSession {
    PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [local_key; 32],
        PEER,
        [peer_key; 32],
    )
    .unwrap()
}

fn list(dir: &Path) -> Value {
    execute(dir, Request::PeerList { legacy: None }).unwrap()["peers"].take()
}

fn save(dir: &Path, key: Option<&str>, address: &str) -> String {
    let result = execute(
        dir,
        Request::PeerSave {
            key: key.map(str::to_owned),
            name: None,
            address: address.into(),
            force: true,
            permissions: None,
        },
    )
    .unwrap();
    result["peers"][0]["key"].as_str().unwrap().to_owned()
}

#[test]
fn recheck_cannot_restore_a_grant_revoked_after_the_local_confirmation() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let served = open(dir, 1, 2);
    let revision = served.commit_confirmed(vec!["inventory".into()]).unwrap();
    let target = Target::new(None, "new:7420", Some(vec!["control".into()])).unwrap();
    let (pending, review) = open(dir, 1, 2)
        .with_target(target)
        .review_connection([9; 32], Some(revision), true)
        .unwrap();
    assert_eq!(review.prompt().permissions, ["inventory"]);
    pending.check_target().unwrap();
    let revoked = served.replace_permissions(revision, vec![]).unwrap();
    assert!(pending.commit_confirmed(vec!["control".into()]).is_err());
    assert_eq!(served.revision().unwrap(), Some(revoked));
    assert!(!served.allows("control").unwrap());
    assert_eq!(list(dir)[0]["seeds"], json!([]));
}

#[test]
fn saving_a_reused_address_for_later_never_assumes_the_existing_identity() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = save(dir, None, "pc:7420");
    let session = open(dir, 1, 2).with_target(Target::saved(dir, &original).unwrap());
    session.commit_confirmed(vec!["inventory".into()]).unwrap();
    let confirmed = list(dir);
    let pending = save(dir, None, "pc:7420");
    assert_ne!(pending, original);
    assert_eq!(save(dir, None, "PC:7420"), pending);
    let rows = list(dir);
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert_eq!(rows[0]["id"], Value::Null);
    assert_eq!(rows[1], confirmed[0]);
    open(dir, 1, 2)
        .with_target(Target::saved(dir, &pending).unwrap())
        .resume_bound()
        .unwrap();
    assert_eq!(list(dir), confirmed);
}

#[test]
fn promotion_and_id_change_preserve_the_exact_imported_label() {
    for name in ["  Office  ", ""] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let import = serde_json::from_value(json!({"action":"peer_list", "legacy":[
            {"name": name, "endpoint": "tcp://desk:7420"}
        ]}))
        .unwrap();
        let before = execute(dir, import).unwrap()["peers"].take();
        let key = before[0]["key"].as_str().unwrap();
        open(dir, 1, 2)
            .with_target(Target::saved(dir, key).unwrap())
            .commit_confirmed(vec![])
            .unwrap();
        let paired = list(dir);
        assert_eq!(paired[0]["key"], key);
        assert_eq!(paired[0]["name"], name);
        execute(
            dir,
            Request::SetNodeId {
                node_id: "db041104-5c80-450b-bcc9-c76814beae68".into(),
                confirm: true,
            },
        )
        .unwrap();
        assert_eq!(list(dir), before);
    }
}

#[test]
fn a_full_legacy_seed_file_still_allows_removal() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = save(dir, None, "pc:7420");
    let mut peers = (0..20)
        .map(|i| {
            json!({
                "key":format!("pending-00000000-0000-4000-8000-{i:012x}"), "id":null,
                "name":"", "seeds":["lan:7420"]
            })
        })
        .collect::<Vec<_>>();
    peers.push(list(dir)[0].clone());
    let mut old = json!({"legacy_imported":true, "peers":peers});
    old["peers"][0]["name"] = json!("x".repeat(1024 * 1024 - old.to_string().len()));
    std::fs::write(dir.join("var/lib/getter/peer/seeds.json"), old.to_string()).unwrap();
    execute(dir, Request::PeerRemove { key: key.clone() }).unwrap();
    let after = list(dir);
    assert_eq!(after.as_array().unwrap().len(), 20);
    assert!(Target::saved(dir, &key).is_err());
}

#[test]
fn a_full_legacy_grant_file_still_allows_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let policy = open(dir, 1, 2);
    let revision = policy.commit_confirmed(vec!["control".into()]).unwrap();
    let path = dir.join("var/lib/getter/peer/grants.json");
    let mut old: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    old["grants"][0].as_object_mut().unwrap().remove("manual");
    let mut remaining = 1024 * 1024 - old.to_string().len();
    for i in 1u32.. {
        let mut key = [0; 32];
        key[..4].copy_from_slice(&i.to_le_bytes());
        let grant = json!({"peer":{"id":format!("00000000-0000-4000-8000-{i:012x}"),"key":key},
            "revision":1,"permissions":[]});
        let size = 1 + grant.to_string().len();
        if size > remaining {
            break;
        }
        remaining -= size;
        old["grants"].as_array_mut().unwrap().push(grant);
    }
    std::fs::write(&path, old.to_string()).unwrap();
    assert!(policy.allows("control").unwrap());
    policy.replace_permissions(revision, vec![]).unwrap();
    assert!(!open(dir, 1, 2).allows("control").unwrap());
}

#[test]
fn changing_id_keeps_manual_hints_without_authority_regardless_of_other_edits() {
    for unrelated in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let key = save(dir, None, "pc:7420");
        let policy = open(dir, 1, 2).with_target(Target::saved(dir, &key).unwrap());
        policy.commit_confirmed(vec!["inventory".into()]).unwrap();
        if unrelated {
            let other = save(dir, None, "other:7420");
            execute(dir, Request::PeerRemove { key: other }).unwrap();
        }
        execute(
            dir,
            Request::SetNodeId {
                node_id: "db041104-5c80-450b-bcc9-c76814beae68".into(),
                confirm: true,
            },
        )
        .unwrap();
        assert!(!policy.allows("inventory").unwrap());
        let pending = json!([{"key":key, "id":null, "name":"pc:7420", "seeds":["pc:7420"]}]);
        assert_eq!(list(dir), pending, "unrelated edit: {unrelated}");
        assert_eq!(open(dir, 1, 2).revision().unwrap(), None);
        assert_eq!(list(dir), pending);
    }
}

#[test]
fn a_scheduled_address_cannot_move_to_a_recreated_binding() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let key = save(dir, None, "pc:7420");
    let pair = || {
        open(dir, 1, 2)
            .with_target(Target::saved(dir, &key).unwrap())
            .commit_confirmed(vec![])
            .unwrap()
    };
    pair();
    let binding = SavedBinding::for_key(dir, &key).unwrap().unwrap();
    let (_, dial) = binding.target(dir, &key, None).unwrap();
    let local = local_node_id(dir).unwrap().to_string();
    for id in ["db041104-5c80-450b-bcc9-c76814beae68", &local] {
        execute(
            dir,
            Request::SetNodeId {
                node_id: id.into(),
                confirm: true,
            },
        )
        .unwrap();
    }
    pair();
    assert!(binding.target(dir, &key, Some(&key)).is_err());
    assert!(open(dir, 1, 2).with_target(dial).resume_bound().is_err());
}

#[test]
fn editing_or_removing_a_verified_hint_neither_rebinds_nor_resurrects_it() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = save(dir, None, "desk:7420");
    let stale = open(dir, 1, 2).with_target(Target::saved(dir, &key).unwrap());
    stale.check_target().unwrap();
    save(dir, Some(&key), "pc:7420");
    assert!(stale.commit_confirmed(vec!["control".into()]).is_err());
    assert_eq!(stale.revision().unwrap(), None);
    let policy = open(dir, 1, 2).with_target(Target::saved(dir, &key).unwrap());
    let revision = policy.commit_confirmed(vec![]).unwrap();
    let old = open(dir, 1, 2).with_target(Target::saved(dir, &key).unwrap());
    save(dir, Some(&key), "lan:7420");
    assert!(old.resume_bound().is_err());
    let wrong = PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [1; 32],
        "ccfb6510-4cfb-47d2-80db-2fc0eee8e862",
        [3; 32],
    )
    .unwrap()
    .with_target(Target::saved(dir, &key).unwrap());
    assert!(wrong.review([0; 32]).is_err());
    assert!(wrong.commit_confirmed(vec!["control".into()]).is_err());
    let confirmed = open(dir, 1, 2).with_target(Target::saved(dir, &key).unwrap());
    confirmed.resume_bound().unwrap();
    assert_eq!(list(dir)[0]["seeds"], json!(["lan:7420"]));
    assert_eq!(confirmed.revision().unwrap(), Some(revision));
    execute(dir, Request::PeerRemove { key: key.clone() }).unwrap();
    assert!(confirmed.resume_bound().is_err());
    assert!(Target::saved(dir, &key).is_err());
    let peers = list(dir);
    assert_eq!(peers.as_array().unwrap().len(), 1);
    assert_eq!(peers[0]["id"], PEER);
    assert_eq!(peers[0]["seeds"], json!([]));
    assert_eq!(peers[0]["permissions"], json!([]));
}

#[test]
fn only_authenticated_reconnects_merge_migrated_addresses_and_drop_duplicates() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let import = || {
        execute(
            dir,
            serde_json::from_value(json!({"action":"peer_list", "legacy":[
                {"name":"Office", "endpoint":"tcp://desk:7420"},
                {"name":"LAN", "endpoint":"LAN:7420"},
                {"name":"Duplicate", "endpoint":"tcp://lan:7420"},
            ]}))
            .unwrap(),
        )
        .unwrap()["peers"]
            .take()
    };
    let initial = import();
    let key = |i: usize| initial[i]["key"].as_str().unwrap();
    let contact = |i| open(dir, 1, 2).with_target(Target::saved(dir, key(i)).unwrap());
    contact(0).commit_confirmed(vec![]).unwrap();
    contact(1).resume_bound().unwrap();
    assert_eq!(list(dir).as_array().unwrap().len(), 2);
    contact(2).resume_bound().unwrap();
    let merged = list(dir);
    assert_eq!(merged.as_array().unwrap().len(), 1);
    assert_eq!(merged[0]["seeds"], json!(["desk:7420", "lan:7420"]));
    assert_eq!(
        merged[0]["manual"][1],
        json!({"key":key(1),"name":"LAN","address":"lan:7420"})
    );
    assert_eq!(merged[0]["permissions"], json!([]));
    execute(dir, Request::PeerRemove { key: key(1).into() }).unwrap();
    assert_eq!(import()[0]["seeds"], json!(["desk:7420"]));
    assert!(Target::saved(dir, key(1)).is_err());
    assert!(Target::saved(dir, key(2)).is_err());
    assert!(!execute(dir, Request::Backup)
        .unwrap()
        .to_string()
        .contains("desk:7420"));
}

#[test]
fn a_duplicate_pending_address_survives_a_failed_recheck_write() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    open(dir, 1, 2)
        .with_target(Target::new(None, "pc:7420", None).unwrap())
        .commit_confirmed(vec![])
        .unwrap();
    let pending = save(dir, None, "pc:7420");
    let file = dir.join("var/lib/getter/peer/grants.json");
    let mut full: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let padding = 1024 * 1024 - full.to_string().len();
    full["grants"][0]["manual"][0]["name"] = json!("x".repeat(padding));
    let before = full.to_string();
    std::fs::write(&file, &before).unwrap();
    let (review, _) = open(dir, 1, 2)
        .with_target(Target::saved(dir, &pending).unwrap())
        .review_connection([5; 32], Some(1), true)
        .unwrap();
    assert!(review.admit_saved(Some(vec!["inventory".into()])).is_err());
    assert!(Target::pending(dir, &pending).is_ok());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
}

#[test]
fn rechecked_alias_hands_off_all_current_manual_edits() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let first = save(dir, None, "pc:7420");
    open(dir, 1, 2)
        .with_target(Target::saved(dir, &first).unwrap())
        .commit_confirmed(vec![])
        .unwrap();
    let pending = save(dir, None, "pc:7420");
    let (review, _) = open(dir, 1, 2)
        .with_target(Target::pending(dir, &pending).unwrap())
        .review_connection([4; 32], Some(1), true)
        .unwrap();
    let mut binding = review.admit_saved(Some(vec!["inventory".into()])).unwrap();
    assert_eq!(binding.take_merged_edits(), Some(vec![(first, 0)]));
    assert!(Target::saved(dir, &pending).is_err());
    assert_eq!(list(dir)[0]["permissions"], json!(["inventory"]));
}

#[test]
fn a_failed_grant_write_cannot_publish_an_ordinary_address() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let target = Target::new(Some("x".repeat(1024 * 1024)), "desk:7420", None).unwrap();
    let policy = open(dir, 1, 2).with_target(target);
    assert!(policy.commit_confirmed(vec!["inventory".into()]).is_err());
    assert_eq!(policy.revision().unwrap(), None);
    assert_eq!(list(dir), json!([]));
}

#[test]
fn a_permission_copy_is_advisory_and_scoped_to_one_binding() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let session = open(dir, 1, 2);
    let mut copy = RemotePermissions::new(&session);
    let notice =
        |revision, permissions: Value| json!({"revision":revision,"permissions":permissions});
    let first = notice(1, json!(["inventory", "forward"]));
    assert!(session.granted_permissions().is_err());
    assert!(copy.observe(&session, first.clone()).is_err());
    session.commit_confirmed(vec![]).unwrap();
    assert!(copy.current(&session).unwrap().is_none());
    assert!(copy.observe(&session, first.clone()).unwrap());
    assert!(!session.allows("inventory").unwrap());
    assert!(!copy
        .observe(&session, notice(1, json!(["forward", "inventory"])))
        .unwrap());
    assert!(copy.observe(&session, notice(1, json!([]))).is_err());
    for invalid in [
        Value::Null,
        json!([2, []]),
        notice(0, json!([])),
        notice(2, json!(["admin"])),
        notice(2, json!(["cache", "cache"])),
        json!({"revision":2,"permissions":[],"peer_id":PEER}),
    ] {
        assert!(
            copy.observe(&session, invalid.clone()).is_err(),
            "{invalid}"
        );
    }
    let id = local_node_id(dir).unwrap().to_string();
    let other = PeerSession::from_transport(
        dir,
        &id,
        [1; 32],
        "ccfb6510-4cfb-47d2-80db-2fc0eee8e862",
        [3; 32],
    )
    .unwrap();
    other.commit_confirmed(vec![]).unwrap();
    assert!(copy.current(&other).is_err());
    assert!(copy.observe(&other, notice(2, json!([]))).is_err());
    let resumed = open(dir, 1, 2);
    assert_eq!(
        copy.current(&resumed).unwrap().unwrap().permissions,
        ["forward", "inventory"]
    );
    assert!(copy.observe(&resumed, notice(3, json!([]))).unwrap());
    assert!(!copy.observe(&session, first).unwrap());
    assert!(copy
        .current(&resumed)
        .unwrap()
        .unwrap()
        .permissions
        .is_empty());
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
    let fresh = open(dir, 1, 2);
    fresh.commit_confirmed(vec![]).unwrap();
    assert!(copy.current(&fresh).is_err());
    assert!(copy.observe(&fresh, notice(4, json!(["control"]))).is_err());
    assert!(copy.current(&session).is_err());
}

#[test]
fn local_permission_edits_require_the_same_binding_and_revision() {
    use getter_operations::local_settings::handle_json_rpc;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let read = json!({"action":"peer_permissions", "peer_id":PEER});
    let request = |params: &Value| json!({"jsonrpc":"2.0", "id":1, "method":"local.settings", "params":params});
    let call = |params: &Value| -> Value {
        serde_json::from_str(&handle_json_rpc(dir, &request(params))).unwrap()
    };
    let edit = |base: &Value, permissions: Value| {
        json!({
            "action":"set_peer_permissions", "peer_id":PEER, "base_hash":base, "permissions":permissions,
        })
    };
    let key = save(dir, None, "pc:7420");
    assert_eq!(call(&read)["error"]["code"], -32602);
    assert_eq!(
        call(&edit(&json!(""), json!(["control"])))["error"]["code"],
        -32602
    );
    assert!(!dir.join("var/lib/getter/peer/grants.json").exists());
    let policy = open(dir, 1, 2).with_target(Target::saved(dir, &key).unwrap());
    policy.commit_confirmed(vec!["inventory".into()]).unwrap();
    let view = call(&read)["result"].take();
    assert_eq!(view["peer_id"], PEER);
    assert_eq!(view["peer_fingerprint"], "02".repeat(32));
    assert_eq!(view["revision"], 1);
    assert_eq!(view["permissions"], json!(["inventory"]));
    assert_eq!(
        view["available"],
        json!(["inventory", "cache", "forward", "control"])
    );
    let revoke = edit(&view["base_hash"], json!([]));
    for params in [&read, &revoke] {
        let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
            dir,
            &request(params).to_string(),
        ))
        .unwrap();
        assert_eq!(remote["error"]["code"], -32601);
    }
    execute(dir, Request::PeerRemove { key }).unwrap();
    assert_eq!(call(&read)["result"], view);
    for invalid in [json!(["cache", "cache"]), json!(["admin"]), Value::Null] {
        assert_eq!(
            call(&edit(&view["base_hash"], invalid))["error"]["code"],
            -32602
        );
    }
    let revoked = call(&revoke)["result"].take();
    assert_eq!(revoked["revision"], 2);
    assert_eq!(revoked["permissions"], json!([]));
    assert!(!policy.allows("inventory").unwrap());
    let stale = edit(&view["base_hash"], json!(["control"]));
    assert_eq!(call(&stale)["error"]["code"], -32602);
    assert_eq!(call(&read)["result"], revoked);
    // Returning to the old selection must not make the original editor current again.
    policy
        .replace_permissions(2, vec!["inventory".into()])
        .unwrap();
    assert_eq!(call(&stale)["error"]["code"], -32602);

    let original = local_node_id(dir).unwrap().to_string();
    for id in ["db041104-5c80-450b-bcc9-c76814beae68", &original] {
        execute(
            dir,
            Request::SetNodeId {
                node_id: id.into(),
                confirm: true,
            },
        )
        .unwrap();
        assert_eq!(call(&stale)["error"]["code"], -32602);
    }
    // Same UUIDs, keys, selection and revision, but a new grant book.
    let fresh = open(dir, 1, 2);
    fresh.commit_confirmed(vec!["inventory".into()]).unwrap();
    assert_eq!(call(&stale)["error"]["code"], -32602);
    assert!(fresh.allows("inventory").unwrap());
    assert!(!fresh.allows("control").unwrap());
}

#[test]
fn permission_edits_are_scoped_to_one_peer() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let local = local_node_id(dir).unwrap().to_string();
    let other = "ccfb6510-4cfb-47d2-80db-2fc0eee8e862";
    for (id, key) in [(PEER, 2), (other, 3)] {
        PeerSession::from_transport(dir, &local, [1; 32], id, [key; 32])
            .unwrap()
            .commit_confirmed(vec!["control".into()])
            .unwrap();
    }
    let read = |id: &str| execute(dir, Request::PeerPermissions { peer_id: id.into() }).unwrap();
    let revoke = |id: &str, view: &Value| {
        execute(
            dir,
            Request::SetPeerPermissions {
                peer_id: id.into(),
                base_hash: view["base_hash"].as_str().unwrap().into(),
                permissions: vec![],
            },
        )
    };
    let (first, second) = (read(PEER), read(other));
    assert!(revoke(other, &first).is_err());
    assert_eq!(read(PEER), first);
    assert_eq!(read(other), second);
    revoke(other, &second).unwrap();
    assert_eq!(read(PEER), first);
    revoke(PEER, &first).unwrap();
    for id in [PEER, other] {
        assert_eq!(read(id)["permissions"], json!([]));
    }
}

#[test]
fn revoke_is_authoritative_on_live_and_reopened_connections() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let a = open(dir, 1, 2);
    assert!(!a.allows("inventory").unwrap());
    let grant = a.commit_confirmed(vec!["inventory".into()]).unwrap();
    assert!(a.allows("inventory").unwrap());
    assert!(!a.allows("control").unwrap());
    let b = open(dir, 1, 2);
    assert!(b.allows("inventory").unwrap());
    let revoked = b.replace_permissions(grant, vec![]).unwrap();
    assert!(revoked > grant);
    assert!(!a.allows("inventory").unwrap());
    assert!(a
        .replace_permissions(grant, vec!["inventory".into()])
        .is_err());
    assert!(a.commit_confirmed(vec!["inventory".into()]).is_err());
    assert!(a
        .replace_permissions(revoked, vec!["admin".into()])
        .is_err());
    assert!(!open(dir, 1, 2).allows("inventory").unwrap());
    assert!(!execute(dir, Request::Backup)
        .unwrap()
        .to_string()
        .contains(PEER));
}

#[test]
fn neither_uuid_nor_key_alone_can_inherit_a_pairing() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let session = open(dir, 1, 2);
    let old_id = local_node_id(dir).unwrap().to_string();
    session.commit_confirmed(vec!["inventory".into()]).unwrap();
    for (local_key, peer_key) in [(1, 3), (3, 2)] {
        assert!(
            PeerSession::from_transport(dir, &old_id, [local_key; 32], PEER, [peer_key; 32])
                .is_err()
        );
    }
    let renamed = PeerSession::from_transport(
        dir,
        &old_id,
        [1; 32],
        "ccfb6510-4cfb-47d2-80db-2fc0eee8e862",
        [2; 32],
    )
    .unwrap();
    assert_eq!(renamed.revision().unwrap(), None);
    assert!(!renamed.allows("inventory").unwrap());
    assert!(session.allows("inventory").unwrap());
    for id in ["db041104-5c80-450b-bcc9-c76814beae68", &old_id] {
        execute(
            dir,
            Request::SetNodeId {
                node_id: id.to_owned(),
                confirm: true,
            },
        )
        .unwrap();
        assert!(!session.allows("inventory").unwrap());
    }
    assert!(!open(dir, 1, 2).allows("inventory").unwrap());
    assert!(session.commit_confirmed(vec!["inventory".into()]).is_err());
}

#[test]
fn a_local_choice_needs_the_same_stream_and_the_checked_peer_fingerprint() {
    use getter_operations::local_settings::{
        pairing::{Decision, Failure},
        Error,
    };
    let temp = tempfile::tempdir().unwrap();
    let session =
        open(temp.path(), 1, 2).with_target(Target::new(None, "desk:7420", None).unwrap());
    for (channel, key) in [(1, "02"), (0, "01")] {
        let review = session.review([0; 32]).unwrap();
        let event = serde_json::to_value(&review).unwrap();
        let decision = Decision {
            pairing_id: event["pairing"]["pairing_id"].as_str().unwrap().to_owned(),
            peer_fingerprint: Some(key.repeat(32)),
            permissions: Some(vec!["control".into()]),
        };
        let Err(Error::Pairing(failure)) = review.approve([channel; 32], decision) else {
            panic!("accepted another stream or key")
        };
        assert!(matches!(
            (channel, failure),
            (1, Failure::Unconfirmed) | (0, Failure::IdentityMismatch)
        ));
        assert_eq!(session.revision().unwrap(), None);
    }
}

#[test]
fn grant_storage_is_private_and_damage_never_enables_access() {
    use getter_operations::config_ui_rpc::{file_read, file_write};
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let session = open(dir, 1, 2);
    let revision = session.commit_confirmed(vec!["inventory".into()]).unwrap();
    let path = "var/lib/getter/peer/grants.json";
    assert!(file_read(dir, path).is_err());
    assert!(file_write(dir, path, "{}", "").is_err());
    std::fs::write(dir.join(path), "damaged").unwrap();
    assert!(session.allows("inventory").is_err());
    assert!(session.replace_permissions(revision, vec![]).is_err());
    let id = local_node_id(dir).unwrap();
    assert!(execute(
        dir,
        Request::SetNodeId {
            node_id: PEER.to_owned(),
            confirm: true
        }
    )
    .is_err());
    assert_eq!(local_node_id(dir).unwrap(), id);
    assert_eq!(std::fs::read_to_string(dir.join(path)).unwrap(), "damaged");
}

#[test]
fn two_local_changes_cannot_both_apply_the_same_revision() {
    let temp = tempfile::tempdir().unwrap();
    let session = open(temp.path(), 1, 2);
    let revision = session.commit_confirmed(vec![]).unwrap();
    let view = execute(
        temp.path(),
        Request::PeerPermissions {
            peer_id: PEER.into(),
        },
    )
    .unwrap();
    let edit = Request::SetPeerPermissions {
        peer_id: PEER.into(),
        base_hash: view["base_hash"].as_str().unwrap().into(),
        permissions: vec!["cache".into()],
    };
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let live = scope.spawn(|| {
            start.wait();
            session.replace_permissions(revision, vec!["inventory".into()])
        });
        start.wait();
        let offline = execute(temp.path(), edit);
        assert_ne!(live.join().unwrap().is_ok(), offline.is_ok());
    });
    assert_eq!(session.revision().unwrap(), Some(revision + 1));
    assert_ne!(
        session.allows("inventory").unwrap(),
        session.allows("cache").unwrap()
    );
}

#[test]
fn permission_sync_preserves_same_round_rotates_on_recheck_and_unpair_and_rejects_stale_streams() {
    use std::sync::Arc;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let notice =
        |revision, permissions: Value| json!({"revision":revision,"permissions":permissions});

    // Round 1: initial confirmation
    let key = save(dir, None, "pc:7420");
    let (s1, _r1) = open(dir, 1, 2)
        .with_target(Target::saved(dir, &key).unwrap())
        .review_connection([11; 32], None, false)
        .unwrap();
    s1.commit_confirmed(vec![]).unwrap();
    let s1 = Arc::new(s1);
    let sync = PermissionSync::new(&s1);

    let h1 = sync.bind(s1.clone()).unwrap();
    assert!(h1.observe(notice(1, json!(["control"]))).unwrap());
    assert_eq!(
        sync.current(&s1).unwrap().unwrap().permissions,
        vec!["control"]
    );
    // Advisory copy never grants local permissions.
    assert!(!s1.allows("control").unwrap());

    // Same-round reconnect preserves prior advice on timeout/lower-rev/conflict,
    // and rejects a late reply from the superseded stream.
    let s1_re = Arc::new(open(dir, 1, 2));
    let h1_old = sync.bind(s1.clone()).unwrap();
    let h1_new = sync.bind(s1_re.clone()).unwrap();
    assert!(h1_old.observe(notice(2, json!(["inventory"]))).is_err());
    assert_eq!(
        sync.current(&s1_re).unwrap().unwrap().permissions,
        vec!["control"]
    );
    // Lower/equal revision ignored; conflict rejected; prior advice kept.
    assert!(!h1_new.observe(notice(1, json!(["control"]))).unwrap());
    let h1_conflict = sync.bind(s1_re.clone()).unwrap();
    assert!(h1_conflict.observe(notice(1, json!([]))).is_err());
    assert_eq!(
        sync.current(&s1_re).unwrap().unwrap().permissions,
        vec!["control"]
    );

    // Round 2: new confirmation round (recheck) on the retained host rotates cleanly.
    let (s2, _r2) = open(dir, 1, 2)
        .with_target(Target::saved(dir, &key).unwrap())
        .review_connection([22; 32], Some(1), true)
        .unwrap();
    s2.commit_confirmed(vec![]).unwrap();
    let s2 = Arc::new(s2);
    let h1_late = sync.bind(s1.clone());
    assert!(
        h1_late.is_err(),
        "stale round 1 session must not bind after round 2"
    );

    let h2 = sync.bind(s2.clone()).unwrap();
    assert!(sync.current(&s2).unwrap().is_none());
    assert!(h2.observe(notice(1, json!([]))).unwrap());
    assert!(sync.current(&s2).unwrap().unwrap().permissions.is_empty());
    assert!(sync.current(&s1).is_err());

    // Unpair + same-UUID/same-key re-pair rotates cleanly and rejects late round-2 reply.
    let h2_inflight = sync.bind(s2.clone()).unwrap();
    let review = execute(
        dir,
        Request::PeerUnpair {
            peer_id: PEER.into(),
            base_hash: None,
            confirm: false,
            keep_addresses: false,
        },
    )
    .unwrap();
    execute(
        dir,
        Request::PeerUnpair {
            peer_id: PEER.into(),
            base_hash: Some(review["base_hash"].as_str().unwrap().into()),
            confirm: true,
            keep_addresses: true,
        },
    )
    .unwrap();
    assert!(h2_inflight.observe(notice(2, json!(["control"]))).is_err());

    let (s3, _r3) = open(dir, 1, 2)
        .with_target(Target::saved(dir, &key).unwrap())
        .review_connection([33; 32], None, false)
        .unwrap();
    s3.commit_confirmed(vec![]).unwrap();
    let s3 = Arc::new(s3);
    let h3 = sync.bind(s3.clone()).unwrap();
    assert!(h3.observe(notice(1, json!(["inventory"]))).unwrap());
    assert_eq!(
        sync.current(&s3).unwrap().unwrap().permissions,
        vec!["inventory"]
    );

    // Different peer C must never bind to peer B's PermissionSync.
    let id = local_node_id(dir).unwrap().to_string();
    let other = Arc::new(
        PeerSession::from_transport(
            dir,
            &id,
            [1; 32],
            "ccfb6510-4cfb-47d2-80db-2fc0eee8e862",
            [3; 32],
        )
        .unwrap(),
    );
    other.commit_confirmed(vec![]).unwrap();
    assert!(sync.bind(other).is_err());
}

#[test]
fn permission_sync_bind_rejects_different_local_identity() {
    use getter_operations::local_settings::{pairing::Failure, Error};
    use std::sync::Arc;

    let temp1 = tempfile::tempdir().unwrap();
    let dir1 = temp1.path();
    let s1 = open(dir1, 1, 2);
    s1.commit_confirmed(vec![]).unwrap();
    let s1 = Arc::new(s1);
    let sync = PermissionSync::new(&s1);
    let h1 = sync.bind(s1.clone()).unwrap();
    assert!(h1
        .observe(json!({"revision": 1, "permissions": ["control"]}))
        .unwrap());

    // Different local profile directory (different local node UUID) paired with same PEER UUID.
    let temp2 = tempfile::tempdir().unwrap();
    let dir2 = temp2.path();
    let other_local = open(dir2, 1, 2);
    other_local.commit_confirmed(vec![]).unwrap();
    let other_local = Arc::new(other_local);

    let err = sync.bind(other_local);
    assert!(
        matches!(err, Err(Error::Pairing(Failure::BindingMismatch))),
        "bind must reject a session from a different local identity"
    );
    assert_eq!(
        sync.current(&s1).unwrap().unwrap().permissions,
        vec!["control"]
    );
}

#[test]
fn permission_sync_refresh_error_implements_display_and_error() {
    use getter_operations::local_settings::{grants::RefreshError, pairing::Failure, Error};
    use std::error::Error as StdError;

    let transport: RefreshError<std::io::Error> =
        RefreshError::Transport(std::io::Error::other("stream closed"));
    assert_eq!(transport.to_string(), "stream closed");
    assert!(transport.source().is_some());

    let grant: RefreshError<std::io::Error> =
        RefreshError::Grant(Error::Pairing(Failure::BindingMismatch));
    assert!(!grant.to_string().is_empty());
    assert!(grant.source().is_some());
}

#[test]
fn try_grant_returns_identity_busy_not_storage_when_identity_lock_is_held() {
    use getter_operations::local_settings::{
        grants::PeerSession, local_node_id, pairing::Failure, Error,
    };
    let dir = tempfile::tempdir().unwrap();
    let local_id = local_node_id(dir.path()).unwrap().to_string();
    let session = PeerSession::from_transport(
        dir.path(),
        &local_id,
        [7; 32],
        "6b7f65f1-d448-44dc-9d14-648efc275752",
        [8; 32],
    )
    .unwrap();
    session.commit_confirmed(vec!["inventory".into()]).unwrap();

    let lock_path = dir.path().join("var/lib/getter/peer/.identity.lock");
    let _held = getter_storage::text_state::ConfigLock::try_acquire(&lock_path).unwrap();
    let err = session.granted_permissions().unwrap_err();
    assert!(
        matches!(err, Error::Pairing(Failure::IdentityBusy)),
        "expected IdentityBusy when .identity.lock is held, got {err:?}"
    );
}

#[test]
fn permission_refresh_try_observe_rejects_superseded_epoch_without_bumping_newer_stream() {
    use getter_operations::local_settings::{
        grants::{PeerSession, PermissionSnapshot, PermissionSync},
        local_node_id,
        pairing::Failure,
        Error,
    };
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let local_id = local_node_id(dir.path()).unwrap().to_string();
    let peer_id = "6b7f65f1-d448-44dc-9d14-648efc275752";
    let s1 = Arc::new(
        PeerSession::from_transport(dir.path(), &local_id, [9; 32], peer_id, [10; 32]).unwrap(),
    );
    s1.commit_confirmed(vec!["inventory".into()]).unwrap();
    let s2 = Arc::new(
        PeerSession::from_transport(dir.path(), &local_id, [9; 32], peer_id, [10; 32]).unwrap(),
    );

    let sync = PermissionSync::new(&s1);
    let h1 = sync.bind(s1.clone()).unwrap();
    let h2 = sync.bind(s2.clone()).unwrap();

    // Older handle's try_observe must fail with BindingMismatch and leave h2's epoch intact.
    let err = h1
        .try_observe(serde_json::json!({"revision": 1, "permissions": ["inventory"]}))
        .unwrap_err();
    assert!(matches!(err, Error::Pairing(Failure::BindingMismatch)));

    // Newer handle still succeeds without having its epoch bumped.
    assert!(h2
        .try_observe(serde_json::json!({"revision": 2, "permissions": ["cache"]}))
        .unwrap());
    assert_eq!(
        sync.current(&s2).unwrap(),
        Some(PermissionSnapshot {
            revision: 2,
            permissions: vec!["cache".into()],
        })
    );
}
