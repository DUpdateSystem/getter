use getter_operations::local_settings::{execute, grants::PeerSession, local_node_id, Request};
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
        pairing::{Decision, Failure, Target},
        Error,
    };
    let temp = tempfile::tempdir().unwrap();
    let session = open(temp.path(), 1, 2);
    for (channel, key) in [(1, "02"), (0, "01")] {
        let target = Target::new(None, "desk:7420", None).unwrap();
        let review = session.review(target, [0; 32]).unwrap();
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
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let workers = ["inventory", "cache"].map(|permission| {
            let start = &start;
            let session = &session;
            scope.spawn(move || {
                start.wait();
                session.replace_permissions(revision, vec![permission.into()])
            })
        });
        let results = workers.map(|worker| worker.join().unwrap());
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    });
    assert_ne!(
        session.allows("inventory").unwrap(),
        session.allows("cache").unwrap()
    );
}
