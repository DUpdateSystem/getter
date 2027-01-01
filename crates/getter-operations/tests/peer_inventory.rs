use getter_core::autogen::InstalledInventory;
use getter_operations::local_settings::{
    execute,
    grants::{InventoryPlan, InventoryRuntime, InventoryUpdate, PeerSession},
    local_node_id, Request,
};
use getter_operations::startup::{bootstrap_data_dir, startup};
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
    session.set_inventory_subscription(true).unwrap();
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

fn local_snapshot(
    dir: &Path,
) -> Result<getter_operations::startup::StartupSnapshot, getter_operations::local_settings::Error> {
    Ok(startup(dir, InstalledInventory::new(vec![])).unwrap())
}

#[test]
fn publisher_reuses_unchanged_metadata_and_refuses_stale_or_foreign_captures() {
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let here = dir.path();
    bootstrap_data_dir(here).unwrap();
    let session = peer(here);
    session
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    let capture = || local_snapshot(here);
    let first = session.publish_inventory(capture).unwrap();
    let show = |published| session.inventory_head(|| Ok(Some(published)));
    let before = show(first.clone()).unwrap().unwrap();
    assert_eq!(before["root"], EMPTY);
    assert_eq!(before["revision"], 1);
    assert!(session
        .publish_inventory(|| local_snapshot(other.path()))
        .is_err());
    let same = session.publish_inventory(capture).unwrap();
    assert_eq!(show(same.clone()).unwrap().unwrap(), before);
    let revoked = session.inventory_head(|| {
        session.replace_permissions(2, vec!["inventory".into()])?;
        Ok(Some(same))
    });
    assert!(!matches!(revoked, Ok(Some(_))));
    session
        .replace_permissions(3, vec!["inventory".into(), "cache".into()])
        .unwrap();
    let mut newer = None;
    let stale = session.publish_inventory(|| {
        let old = capture()?;
        std::fs::write(
            here.join("var/lib/portage/world"),
            "android/app.example::official\n",
        )
        .unwrap();
        newer = Some(session.publish_inventory(capture)?);
        Ok(old)
    });
    assert!(stale.is_err());
    assert!(show(first).is_err());
    let published = newer.unwrap();
    let done = show(published.clone()).unwrap().unwrap();
    assert!(session
        .publish_inventory(|| {
            let mut too_large = capture()?;
            too_large.apps[0].name = Some("x".repeat(16 * 1024 + 1));
            Ok(too_large)
        })
        .is_err());
    assert_eq!(show(published).unwrap().unwrap(), done);
    assert_eq!(done["generation"], before["generation"]);
    assert_eq!(done["revision"], 2);
    assert_ne!(done["root"], before["root"]);
    assert_eq!(
        show(session.publish_inventory(capture).unwrap())
            .unwrap()
            .unwrap(),
        done
    );
    let valid = session
        .publish_inventory(|| {
            let mut snapshot = capture()?;
            snapshot.apps[0].name = Some("x".repeat(16 * 1024));
            Ok(snapshot)
        })
        .unwrap();
    assert_eq!(show(valid).unwrap().unwrap()["revision"], 3);
    let backup = execute(here, Request::Backup).unwrap();
    assert!(!backup.to_string().contains("inventory-head.json"));
    let saved = here.join("var/lib/getter/peer/inventory-head.json");
    let mut record: Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    record["capture_seq"] = json!(record["capture_seq"].as_u64().unwrap() + 1);
    std::fs::write(&saved, record.to_string()).unwrap();
    assert!(session.publish_inventory(capture).is_err());
    assert_eq!(std::fs::read_to_string(&saved).unwrap(), record.to_string());
    std::fs::write(&saved, "damaged").unwrap();
    assert!(session.publish_inventory(capture).is_err());
    assert_eq!(std::fs::read_to_string(saved).unwrap(), "damaged");
}

#[test]
fn an_unchanged_capture_prevents_a_late_writer_from_restoring_a_removed_app() {
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path();
    bootstrap_data_dir(here).unwrap();
    let session = peer(here);
    session
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    let capture = || local_snapshot(here);
    let show = |published| {
        session
            .inventory_head(|| Ok(Some(published)))
            .unwrap()
            .unwrap()
    };
    let first = session.publish_inventory(capture).unwrap();
    let before = show(first.clone());
    assert_eq!(before["root"], EMPTY);
    assert_eq!(before["revision"], 1);

    let world = here.join("var/lib/portage/world");
    let app = "android/app.example::official\n";
    std::fs::write(&world, app).unwrap();
    let stale = session.publish_inventory(|| {
        let old = capture().unwrap();
        assert_eq!(old.apps.len(), 1);
        std::fs::write(&world, "").unwrap();
        let latest = session.publish_inventory(capture).unwrap();
        assert!(latest.apps().is_empty());
        assert_eq!(show(latest), before);
        Ok(old)
    });
    assert!(
        stale.is_err(),
        "the removed app was published after a newer empty capture"
    );
    assert_eq!(show(first), before);
    std::fs::write(&world, app).unwrap();
    let changed = show(session.publish_inventory(capture).unwrap());
    assert_eq!(changed["generation"], before["generation"]);
    assert_eq!(changed["revision"], 2);
    assert_ne!(changed["root"], EMPTY);
}

#[cfg(target_os = "linux")]
#[test]
fn failing_to_open_the_peer_directory_preserves_the_published_head() {
    use std::{fs, os::unix::fs::PermissionsExt};
    if rustix::process::geteuid().is_root() {
        return; // Root can open a directory without the read bit.
    }
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path();
    bootstrap_data_dir(here).unwrap();
    let session = peer(here);
    session
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    let capture = || local_snapshot(here);
    let first = session.publish_inventory(capture).unwrap();
    let peer_dir = here.join("var/lib/getter/peer");
    let path = peer_dir.join("inventory-head.json");
    let before = fs::read(&path).unwrap();
    let permissions = fs::metadata(&peer_dir).unwrap().permissions();
    fs::write(
        here.join("var/lib/portage/world"),
        "android/app.example::official\n",
    )
    .unwrap();
    let result = session.publish_inventory(|| {
        let next = capture().unwrap();
        assert_eq!(next.apps.len(), 1);
        // Name-based reads and replacement still work, but opening the directory does not.
        fs::set_permissions(&peer_dir, fs::Permissions::from_mode(0o300)).unwrap();
        Ok(next)
    });
    fs::set_permissions(&peer_dir, permissions).unwrap();
    assert!(result.is_err());
    assert!(
        fs::read(&path).unwrap() == before,
        "failed to open the directory but replaced the record"
    );
    let show = |snapshot| {
        session
            .inventory_head(|| Ok(Some(snapshot)))
            .unwrap()
            .unwrap()
    };
    assert_eq!(show(first)["root"], EMPTY);
    assert_eq!(
        show(session.publish_inventory(capture).unwrap())["revision"],
        2
    );
}

#[test]
fn a_direct_header_must_match_the_subscription_and_the_live_binding() {
    let dir = tempfile::tempdir().unwrap();
    let session = peer(dir.path());
    let mut db = CacheDb::open_in_memory().unwrap();
    assert!(session.inventory_for(&mut db, GENERATION).is_err());
    assert!(session
        .inventory_for(&mut db, SOURCE)
        .unwrap()
        .plan(head(1))
        .is_err());
    session.set_inventory_subscription(true).unwrap();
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
fn only_the_local_editor_for_the_current_binding_can_change_interest() {
    use getter_operations::local_settings::handle_json_rpc;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let read = json!({"action":"peer_subscription", "peer_id":SOURCE});
    let call = |params: &Value| -> Value {
        let request = json!({"jsonrpc":"2.0", "id":1, "method":"local.settings", "params":params});
        let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
            dir,
            &request.to_string(),
        ))
        .unwrap();
        assert_eq!(remote["error"]["code"], -32601);
        serde_json::from_str(&handle_json_rpc(dir, &request)).unwrap()
    };
    assert_eq!(call(&read)["error"]["code"], -32602);
    let session = peer(dir);
    let view = call(&read)["result"].take();
    assert_eq!(view["inventory"], false);
    let enable = json!({"action":"set_peer_subscription", "peer_id":SOURCE,
        "base_hash":view["base_hash"], "inventory":true});
    for invalid in [Value::Null, json!(1), json!("true")] {
        let mut request = enable.clone();
        request["inventory"] = invalid;
        assert_eq!(call(&request)["error"]["code"], -32602);
    }
    session
        .replace_permissions(1, vec!["control".into()])
        .unwrap();
    let grant = session.granted_permissions().unwrap();
    assert_eq!(call(&read)["result"], view);
    let active = call(&enable)["result"].take();
    assert_eq!(active["inventory"], true);
    let disable = json!({"action":"set_peer_subscription", "peer_id":SOURCE,
        "base_hash":active["base_hash"], "inventory":false});
    let mut cache = CacheDb::open(dir.join("cache.db")).unwrap();
    assert!(update(&session, &mut cache, 1)
        .commit(head(1), std::iter::empty())
        .unwrap());
    let late = update(&session, &mut cache, 2);
    assert_eq!(call(&disable)["result"]["inventory"], false);
    assert_eq!(call(&enable)["error"]["code"], -32602);
    session.set_inventory_subscription(true).unwrap();
    assert_eq!(call(&disable)["error"]["code"], -32602);
    assert!(!late.commit(head(2), std::iter::empty()).unwrap());
    assert_eq!(
        session
            .inventory_for(&mut cache, SOURCE)
            .unwrap()
            .cached()
            .unwrap()
            .unwrap()
            .revision,
        1
    );
    assert_eq!(session.granted_permissions().unwrap(), grant);
    let original = local_node_id(dir).unwrap().to_string();
    for id in [GENERATION, &original] {
        execute(
            dir,
            Request::SetNodeId {
                node_id: id.into(),
                confirm: true,
            },
        )
        .unwrap();
        assert_eq!(call(&read)["error"]["code"], -32602);
    }
    peer(dir);
    assert_eq!(call(&enable)["error"]["code"], -32602);
    assert_eq!(call(&read)["result"]["inventory"], false);
}

#[test]
fn subscription_is_local_and_cannot_grant_or_redirect_a_read() {
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path();
    bootstrap_data_dir(here).unwrap();
    let origin = InventoryRuntime::new(here);
    assert!(origin.capture(|| panic!("unbound profile")).is_err());
    let session = peer(here);
    let book = here.join("var/lib/getter/peer/grants.json");
    let original = std::fs::read(&book).unwrap();
    let list = || execute(here, Request::PeerList { legacy: None }).unwrap();
    let before = list();
    session.set_inventory_subscription(true).unwrap();
    assert_eq!(list(), before);
    assert!(!execute(here, Request::Backup)
        .unwrap()
        .to_string()
        .contains("inventory_subscription"));
    let published = origin.capture(|| local_snapshot(here)).unwrap();
    assert!(origin.head(&session).unwrap().is_none());
    assert!(origin.read(&session, 1, None).unwrap().is_none());
    session.set_inventory_subscription(false).unwrap();
    assert_eq!(list(), before);
    let off = std::fs::read(&book).unwrap();
    let mut disabled: Value = serde_json::from_slice(&off).unwrap();
    let row = &mut disabled["grants"][0];
    assert!(row.get("inventory_subscription").is_none());
    assert!(row["inventory_reset"].is_string());
    row["inventory_subscription"] = row["inventory_reset"].clone();
    std::fs::write(&book, disabled.to_string()).unwrap();
    assert!(session.revision().is_err());
    std::fs::write(&book, off).unwrap();
    origin.clear_subscriptions_for_rollback().unwrap();
    assert_eq!(std::fs::read(&book).unwrap(), original);
    session
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    assert_eq!(
        origin.head(&session).unwrap().unwrap()["root"],
        published.root()
    );
    assert_eq!(
        origin.read(&session, 1, None).unwrap().unwrap()["blocks"],
        json!([])
    );
    let other = tempfile::tempdir().unwrap();
    let foreign = peer(other.path());
    foreign
        .replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    assert!(origin.head(&foreign).is_err());
    assert!(origin.read(&foreign, 1, None).is_err());
}

#[test]
fn rollback_rejects_explicit_null_subscription_fields_instead_of_reporting_success() {
    let dir = tempfile::tempdir().unwrap();
    let session = peer(dir.path());
    let runtime = InventoryRuntime::new(dir.path());
    let path = dir.path().join("var/lib/getter/peer/grants.json");
    let original = std::fs::read(&path).unwrap();
    runtime.clear_subscriptions_for_rollback().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), original);
    for field in ["inventory_reset", "inventory_subscription"] {
        let mut book: Value = serde_json::from_slice(&original).unwrap();
        book["grants"][0][field] = Value::Null;
        let damaged = book.to_string();
        std::fs::write(&path, &damaged).unwrap();
        assert!(
            runtime.clear_subscriptions_for_rollback().is_err(),
            "{field}"
        );
        assert!(session.revision().is_err(), "{field}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
    }
}

#[test]
fn rollback_can_remove_subscriptions_from_an_inactive_book_after_an_id_change() {
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path();
    let target =
        getter_operations::local_settings::pairing::Target::new(None, "desk:7420", None).unwrap();
    let session = peer(here).with_target(target);
    session.resume_bound().unwrap();
    session
        .replace_permissions(1, vec!["inventory".into()])
        .unwrap();
    let path = here.join("var/lib/getter/peer/grants.json");
    let original = std::fs::read(&path).unwrap();
    session.set_inventory_subscription(true).unwrap();
    execute(
        here,
        Request::SetNodeId {
            node_id: GENERATION.into(),
            confirm: true,
        },
    )
    .unwrap();
    assert!(session.set_inventory_subscription(false).is_err());
    let runtime = InventoryRuntime::new(here);
    runtime.clear_subscriptions_for_rollback().unwrap();
    runtime.clear_subscriptions_for_rollback().unwrap();
    assert_eq!(local_node_id(here).unwrap().to_string(), GENERATION);
    assert!(session.revision().unwrap().is_none());
    assert!(
        std::fs::read(&path).unwrap() == original,
        "legacy grant reader still sees a subscription after changing ID"
    );
}

#[test]
fn a_resubscription_cannot_commit_the_previous_transfers_result() {
    let dir = tempfile::tempdir().unwrap();
    let session = peer(dir.path());
    let mut db = CacheDb::open_in_memory().unwrap();
    let permissions = session.granted_permissions().unwrap();
    session.set_inventory_subscription(true).unwrap();
    let initial = update(&session, &mut db, 1);
    session.set_inventory_subscription(true).unwrap();
    assert!(initial.commit(head(1), std::iter::empty()).unwrap());
    let stale = update(&session, &mut db, 2);
    session.set_inventory_subscription(false).unwrap();
    session.set_inventory_subscription(true).unwrap();
    assert!(!stale.commit(head(2), std::iter::empty()).unwrap());
    assert_eq!(session.granted_permissions().unwrap(), permissions);
    let current = session
        .inventory_for(&mut db, SOURCE)
        .unwrap()
        .cached()
        .unwrap()
        .unwrap();
    assert_eq!(current.revision, 1);
    assert!(update(&session, &mut db, 2)
        .commit(head(2), std::iter::empty())
        .unwrap());
}

#[test]
fn offline_inventory_distinguishes_unknown_empty_and_damaged_copies() {
    use getter_operations::local_settings::handle_json_rpc;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let path = dir.join("cache.db");
    let request = json!({"jsonrpc":"2.0", "id":1, "method":"local.settings",
        "params":{"action":"peer_inventory", "peer_id":SOURCE}});
    let read = || serde_json::from_str::<Value>(&handle_json_rpc(dir, &request)).unwrap();
    assert_eq!(read()["error"]["code"], -32602);
    let session = peer(dir);
    let unknown =
        json!({"peer_id":SOURCE, "peer_fingerprint":"02".repeat(32), "cached_inventory":null});
    assert_eq!(read()["result"], unknown);
    assert!(!path.exists());
    let mut db = CacheDb::open(&path).unwrap();
    assert!(update(&session, &mut db, 1)
        .commit(head(1), std::iter::empty())
        .unwrap());
    session.set_inventory_subscription(false).unwrap();
    drop((session, db));

    let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir,
        &request.to_string(),
    ))
    .unwrap();
    assert_eq!(remote["error"]["code"], -32601);
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        read()["result"],
        json!({"peer_id":SOURCE, "peer_fingerprint":"02".repeat(32),
        "cached_inventory":{"generation":GENERATION, "revision":1, "captured_at_unix":100, "apps":[]}})
    );
    raw.execute_batch("ROLLBACK").unwrap();
    let app = json!({"package_id":"android/app.other", "name":null, "installed_version":null,
        "effective_installed_version":null, "latest_version":null, "update_status":"available"});
    raw.execute(
        "UPDATE peer_snapshots SET apps_json=?1",
        [json!([app]).to_string()],
    )
    .unwrap();
    assert_eq!(read()["error"]["code"], -32603);
    raw.execute("UPDATE peer_snapshots SET apps_json='[]', revision=2", [])
        .unwrap();
    assert_eq!(read()["error"]["code"], -32603);
    // Keep the damaged row. Its header belongs to the previous binding only.
    execute(
        dir,
        Request::SetNodeId {
            node_id: GENERATION.into(),
            confirm: true,
        },
    )
    .unwrap();
    assert_eq!(read()["error"]["code"], -32602);
    let rebound = peer(dir);
    assert_eq!(read()["result"], unknown);
    let mut reopened = CacheDb::open(&path).unwrap();
    assert!(
        update(&rebound, &mut reopened, 3)
            .commit(head(3), std::iter::empty())
            .is_err(),
        "a writer must still check the row it would replace"
    );
}

#[test]
fn recheck_rejects_late_transfers_but_preserves_the_verified_copy() {
    use getter_operations::local_settings::pairing::Target;
    let dir = tempfile::tempdir().unwrap();
    let mut db = CacheDb::open_in_memory().unwrap();
    let first = peer(dir.path());
    assert!(update(&first, &mut db, 1)
        .commit(head(1), std::iter::empty())
        .unwrap());
    let late = update(&first, &mut db, 2);
    let second = PeerSession::from_transport(
        dir.path(),
        &local_node_id(dir.path()).unwrap().to_string(),
        [1; 32],
        SOURCE,
        [2; 32],
    )
    .unwrap()
    .with_target(Target::incoming("127.0.0.1:49152".parse().unwrap()));
    let (second, _) = second.review_connection([3; 32], Some(1), true).unwrap();
    second.commit_confirmed(vec![]).unwrap();
    assert!(late.commit(head(2), std::iter::empty()).is_err());
    assert!(first.set_inventory_subscription(false).is_err());
    let current = second.inventory_for(&mut db, SOURCE).unwrap();
    assert_eq!(current.cached().unwrap().unwrap().revision, 1);
    let InventoryPlan::Refresh(next) = current.plan(head(2)).unwrap() else {
        panic!()
    };
    assert!(next.commit(head(2), std::iter::empty()).unwrap());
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
        .plan(head(1))
        .is_err());
    assert!(first.set_inventory_subscription(true).is_err());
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
fn a_busy_identity_still_reports_a_storage_error_on_direct_cache_reads() {
    use getter_operations::local_settings::Error;
    use getter_storage::text_state::ConfigLock;
    let dir = tempfile::tempdir().unwrap();
    let session = peer(dir.path());
    let mut db = CacheDb::open(dir.path().join("cache.db")).unwrap();
    let inventory = session.inventory_for(&mut db, SOURCE).unwrap();
    let lock = ConfigLock::acquire(dir.path().join("var/lib/getter/peer/.identity.lock")).unwrap();
    let result = inventory.cached();
    assert!(matches!(result, Err(Error::Storage(_))), "{result:?}");
    drop(lock);
    assert!(inventory.cached().unwrap().is_none());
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
