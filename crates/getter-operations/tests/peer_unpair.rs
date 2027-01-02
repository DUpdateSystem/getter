use getter_operations::local_settings::{
    execute,
    grants::{InventoryPlan, PeerSession, RemotePermissions, SavedBinding},
    local_node_id,
    pairing::Target,
    Request,
};
use getter_storage::CacheDb;
use serde_json::{json, Value};
use std::path::Path;

const B: &str = "6b7f65f1-d448-44dc-9d14-648efc275752";
const C: &str = "c0fb2009-0487-41ea-80ec-4d25942611a9";

fn session(dir: &Path, id: &str) -> PeerSession {
    PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [1; 32],
        id,
        if id == B { [2; 32] } else { [3; 32] },
    )
    .unwrap()
}

fn pair(dir: &Path, id: &str, address: &str) -> PeerSession {
    let session = session(dir, id).with_target(Target::new(None, address, None).unwrap());
    assert_eq!(
        session.commit_confirmed(vec!["inventory".into()]).unwrap(),
        1
    );
    session
}

fn head(revision: i64) -> Value {
    json!({"source_id": B, "source_fingerprint":"02".repeat(32),
        "generation":"5e65b6c6-f775-45d7-a4ad-341870bc7de5", "revision":revision,
        "captured_at_unix":100, "root":"828f92ad1e526d6ce3f19d5b01f7480b27f1fe14c07b86f820c4d9ed8e58cd78"})
}

#[test]
fn unpair_without_an_address_invalidates_only_that_peers_pending_admissions() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let first_b = session(dir, B);
    let pending_c = session(dir, C);
    let preview = || {
        execute(
            dir,
            Request::PeerUnpair {
                peer_id: B.into(),
                base_hash: None,
                confirm: false,
                keep_addresses: false,
            },
        )
        .unwrap()
    };
    let remove = |view: &Value| {
        execute(
            dir,
            Request::PeerUnpair {
                peer_id: B.into(),
                base_hash: Some(view["base_hash"].as_str().unwrap().into()),
                confirm: true,
                keep_addresses: false,
            },
        )
    };
    for _ in 0..2 {
        let b = session(dir, B);
        b.commit_confirmed(vec![]).unwrap();
        let stale = preview();
        assert_eq!(stale["addresses"], json!([]));
        b.set_inventory_subscription(true).unwrap();
        assert!(remove(&stale).is_err());
        assert_eq!(remove(&preview()).unwrap()["peers"], json!([]));
        assert!(first_b.commit_confirmed(vec!["control".into()]).is_err());
        assert!(b.commit_confirmed(vec!["control".into()]).is_err());
    }
    pending_c
        .commit_confirmed(vec!["inventory".into()])
        .unwrap();
    assert!(pending_c.allows("inventory").unwrap());
}

#[test]
fn default_unpair_cannot_reveal_a_promoted_seed() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let run = |request| execute(dir, request).unwrap();
    let seed = run(Request::PeerSave {
        key: None,
        name: None,
        address: "pc:7420".into(),
        force: true,
        permissions: None,
    });
    let key = seed["peers"][0]["key"].as_str().unwrap();
    session(dir, B)
        .with_target(Target::pending(dir, key).unwrap())
        .commit_confirmed(vec![])
        .unwrap();
    let preview = run(Request::PeerUnpair {
        peer_id: B.into(),
        base_hash: None,
        confirm: false,
        keep_addresses: false,
    });
    run(Request::PeerUnpair {
        peer_id: B.into(),
        base_hash: Some(preview["base_hash"].as_str().unwrap().into()),
        confirm: true,
        keep_addresses: false,
    });
    assert_eq!(run(Request::PeerList { legacy: None })["peers"], json!([]));
    assert!(Target::pending(dir, key).is_err());
}

#[test]
fn unpair_only_one_device_and_reject_its_previous_lifetime() {
    for keep in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let b = pair(dir, B, "b:7420");
        let c = pair(dir, C, "c:7420");
        let read = |request| execute(dir, request).unwrap();
        let list = || read(Request::PeerList { legacy: None })["peers"].take();
        let before = list();
        let hint = before[0]["key"].as_str().unwrap();
        let old_schedule = SavedBinding::for_key(dir, hint).unwrap().unwrap();
        let old_permission = read(Request::PeerPermissions { peer_id: B.into() });
        let old_interest = read(Request::PeerSubscription { peer_id: B.into() });
        let old_remote = RemotePermissions::new(&b);
        let (old_decision, _) = session(dir, B)
            .with_target(Target::incoming("127.0.0.1:49152".parse().unwrap()))
            .review_connection([8; 32], Some(1), true)
            .unwrap();
        b.set_inventory_subscription(true).unwrap();
        let mut cache = CacheDb::open_in_memory().unwrap();
        let InventoryPlan::Refresh(first) = b
            .inventory_for(&mut cache, B)
            .unwrap()
            .plan(head(9))
            .unwrap()
        else {
            panic!()
        };
        first.commit(head(9), std::iter::empty()).unwrap();
        let InventoryPlan::Refresh(late) = b
            .inventory_for(&mut cache, B)
            .unwrap()
            .plan(head(10))
            .unwrap()
        else {
            panic!()
        };
        let view = || {
            read(Request::PeerUnpair {
                peer_id: B.into(),
                base_hash: None,
                confirm: false,
                keep_addresses: false,
            })
        };
        let preview = view();
        assert_eq!(preview["peer_fingerprint"], "02".repeat(32));
        assert_eq!(list(), before);
        let unpair = || Request::PeerUnpair {
            peer_id: B.into(),
            base_hash: Some(preview["base_hash"].as_str().unwrap().into()),
            confirm: true,
            keep_addresses: keep,
        };
        let after = read(unpair());
        assert_eq!(after["peers"], list());
        assert!(!b.allows("inventory").unwrap());
        assert!(b.resume_bound().is_err());
        assert!(c.allows("inventory").unwrap());
        assert_eq!(list()[usize::from(keep)], before[1]);
        if keep {
            assert!(list()[0]["id"].is_null());
            assert_eq!(list()[0]["seeds"], json!(["b:7420"]));
            let pending = list()[0]["key"].as_str().unwrap().to_owned();
            session(dir, B)
                .with_target(Target::pending(dir, &pending).unwrap())
                .commit_confirmed(vec!["inventory".into()])
                .unwrap();
        } else {
            assert_eq!(list().as_array().unwrap().len(), 1);
            pair(dir, B, "b:7420");
        }
        let new = session(dir, B);
        assert_eq!(new.revision().unwrap(), Some(1));
        assert!(!b.allows("inventory").unwrap());
        assert!(old_remote.current(&new).is_err());
        assert!(old_schedule.target(dir, hint, None).is_err());
        assert!(old_decision
            .commit_confirmed(vec!["control".into()])
            .is_err());
        assert!(execute(
            dir,
            Request::SetPeerPermissions {
                peer_id: B.into(),
                base_hash: old_permission["base_hash"].as_str().unwrap().into(),
                permissions: vec![]
            }
        )
        .is_err());
        assert!(execute(
            dir,
            Request::SetPeerSubscription {
                peer_id: B.into(),
                base_hash: old_interest["base_hash"].as_str().unwrap().into(),
                inventory: true
            }
        )
        .is_err());
        assert!(!matches!(
            late.commit(head(10), std::iter::empty()),
            Ok(true)
        ));
        assert!(new
            .inventory_for(&mut cache, B)
            .unwrap()
            .cached()
            .unwrap()
            .is_none());
        assert!(execute(dir, unpair()).is_err());
        assert!(new.allows("inventory").unwrap());
        assert!(c.allows("inventory").unwrap());
        assert_eq!(list()[0], before[1]);
    }
}
