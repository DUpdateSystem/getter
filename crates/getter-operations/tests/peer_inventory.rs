use getter_operations::local_settings::{
    execute,
    grants::{InventoryPlan, InventoryUpdate, PeerSession},
    local_node_id, Request,
};
use getter_storage::CacheDb;
use serde_json::{json, Value};
use std::path::Path;

const SOURCE: &str = "6b7f65f1-d448-44dc-9d14-648efc275752";
const GENERATION: &str = "5e65b6c6-f775-45d7-a4ad-341870bc7de5";
// SHA-256 of the direct slot's empty manifest: {"node":1,"blocks":[]}
const EMPTY: &str = "828f92ad1e526d6ce3f19d5b01f7480b27f1fe14c07b86f820c4d9ed8e58cd78";

fn peer(dir: &Path) -> PeerSession {
    let session = PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [1; 32],
        SOURCE,
        [2; 32],
    )
    .unwrap();
    session.commit_confirmed(vec![]).unwrap();
    session
}

fn head(revision: i64) -> Value {
    json!({"source_id":SOURCE, "source_fingerprint":"02".repeat(32),
        "generation":GENERATION,"revision":revision,"captured_at_unix":100,"root":EMPTY})
}

fn update<'a>(
    session: &'a PeerSession,
    db: &'a mut CacheDb,
    revision: i64,
) -> Box<InventoryUpdate<'a>> {
    let InventoryPlan::Refresh(update) = session
        .inventory_for(db, SOURCE)
        .unwrap()
        .plan(head(revision))
        .unwrap()
    else {
        panic!("expected a newer revision");
    };
    update
}

#[test]
fn a_direct_header_must_match_the_subscription_and_the_live_binding() {
    let dir = tempfile::tempdir().unwrap();
    let session = peer(dir.path());
    let mut db = CacheDb::open_in_memory().unwrap();
    assert!(session.inventory_for(&mut db, GENERATION).is_err());
    for (field, value) in [
        ("source_id", json!(GENERATION)),
        ("source_fingerprint", json!("03".repeat(32))),
        ("generation", json!("")),
        ("revision", json!(0)),
        ("captured_at_unix", json!(-1)),
        ("root", json!("A".repeat(64))),
        ("other", json!(true)),
    ] {
        let mut reply = head(1);
        reply[field] = value;
        assert!(
            session
                .inventory_for(&mut db, SOURCE)
                .unwrap()
                .plan(reply)
                .is_err(),
            "{field}"
        );
    }
    let update = update(&session, &mut db, 1);
    execute(
        dir.path(),
        Request::SetNodeId {
            node_id: GENERATION.into(),
            confirm: true,
        },
    )
    .unwrap();
    assert!(update.commit(head(1), std::iter::empty()).is_err());
    assert_eq!(db.clear_peer_snapshots(Some(SOURCE)).unwrap(), 0);
}

#[test]
fn a_new_binding_does_not_inherit_the_old_copy_or_its_revision_floor() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = CacheDb::open_in_memory().unwrap();
    let first = peer(dir.path());
    assert!(update(&first, &mut db, 99)
        .commit(head(99), std::iter::empty())
        .unwrap());
    execute(
        dir.path(),
        Request::SetNodeId {
            node_id: GENERATION.into(),
            confirm: true,
        },
    )
    .unwrap();
    let second = peer(dir.path());
    assert!(second
        .inventory_for(&mut db, SOURCE)
        .unwrap()
        .cached()
        .unwrap()
        .is_none());
    let mut update = update(&second, &mut db, 1);
    assert!(update.take_previous().is_none());
    assert!(update.commit(head(1), std::iter::empty()).unwrap());
    assert_eq!(db.clear_peer_snapshots(Some(SOURCE)).unwrap(), 1);
}

#[test]
fn a_late_transfer_and_failed_validation_preserve_the_complete_newer_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.db");
    let session = peer(dir.path());
    let mut slow = CacheDb::open(&path).unwrap();
    let mut fast = CacheDb::open(&path).unwrap();
    let late = update(&session, &mut slow, 7);
    assert!(update(&session, &mut fast, 8)
        .commit(head(8), std::iter::empty())
        .unwrap());
    assert!(!late.commit(head(7), std::iter::empty()).unwrap());
    let saved = || {
        let mut db = CacheDb::open(&path).unwrap();
        session
            .inventory_for(&mut db, SOURCE)
            .unwrap()
            .cached()
            .unwrap()
            .unwrap()
    };
    let current = saved();
    assert_eq!(current.revision, 8);
    assert_eq!(current.generation, GENERATION);
    assert!(current.apps.is_empty());
    assert!(matches!(
        session
            .inventory_for(&mut fast, SOURCE)
            .unwrap()
            .plan(Value::Null),
        Ok(InventoryPlan::Unknown)
    ));
    for (field, value) in [
        ("root", json!("1".repeat(64))),
        ("captured_at_unix", json!(101)),
        ("generation", json!(SOURCE)),
    ] {
        let mut conflict = head(8);
        conflict[field] = value;
        assert!(session
            .inventory_for(&mut fast, SOURCE)
            .unwrap()
            .plan(conflict)
            .is_err());
    }
    assert!(update(&session, &mut fast, 9)
        .commit(head(10), std::iter::empty())
        .is_err());
    let mut app = json!({"package_id":"android/app.example", "name":null, "installed_version":null,
        "effective_installed_version":null, "latest_version":null, "update_status":"not_installed"});
    assert!(update(&session, &mut fast, 9)
        .commit(head(9), std::iter::once(&app))
        .is_err());
    app["local_notes"] = json!("not part of the summary");
    assert!(update(&session, &mut fast, 9)
        .commit(head(9), std::iter::once(&app))
        .is_err());
    assert_eq!(saved(), current);
}

#[test]
fn damaged_cached_revision_is_not_a_lower_floor_for_a_late_writer() {
    let dir = tempfile::tempdir().unwrap();
    let session = peer(dir.path());
    let path = dir.path().join("cache.db");
    let mut fast = CacheDb::open(&path).unwrap();
    let mut slow = CacheDb::open(&path).unwrap();
    let late = update(&session, &mut slow, 7);
    assert!(update(&session, &mut fast, 8)
        .commit(head(8), std::iter::empty())
        .unwrap());
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute("UPDATE peer_snapshots SET revision=6", [])
        .unwrap();
    let read = session.inventory_for(&mut fast, SOURCE).unwrap().cached();
    let write = late.commit(head(7), std::iter::empty());
    assert!(
        read.is_err() && write.is_err(),
        "read={read:?}, write={write:?}"
    );
    let revision: i64 = raw
        .query_row("SELECT revision FROM peer_snapshots", [], |r| r.get(0))
        .unwrap();
    assert_eq!(revision, 6);
}
