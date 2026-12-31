use getter_storage::{CacheDb, PeerSnapshot, ProviderResponseUpsert};
use rusqlite::Connection;
use serde_json::json;

fn snapshot(source: &str, revision: i64, version: &str) -> PeerSnapshot {
    PeerSnapshot {
        source_id: source.into(),
        generation: "first".into(),
        revision,
        captured_at_unix: 1000 + revision,
        root: format!("root-{version}"),
        apps: serde_json::from_value(json!([{
            "package_id": "android/app.example", "name": "Example",
            "installed_version": "1", "effective_installed_version": "1",
            "latest_version": version, "update_status": "available"
        }]))
        .unwrap(),
    }
}

#[test]
fn peer_cache_skips_a_busy_writer_on_open_and_commit() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let peer = CacheDb::try_open_for_peer(&path).unwrap();
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let start = std::time::Instant::now();
    assert!(CacheDb::try_open_for_peer(&path).is_err());
    assert!(peer.put_peer_snapshot(&snapshot("B", 1, "1")).is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    writer.execute_batch("ROLLBACK").unwrap();
    let reopened = CacheDb::try_open_for_peer(&path).unwrap();
    assert!(reopened.peer_snapshot("B").unwrap().is_none());
    assert!(reopened.put_peer_snapshot(&snapshot("B", 1, "1")).unwrap());
}

#[test]
fn late_copies_cannot_replace_a_newer_revision_even_when_content_was_reused() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let slow = CacheDb::open(&path).unwrap();
    let fast = CacheDb::open(&path).unwrap();
    let eight = snapshot("B", 8, "2");
    assert!(fast.put_peer_snapshot(&eight).unwrap());
    let mut late = snapshot("B", 7, "1");
    late.captured_at_unix = 2000;
    assert!(!slow.put_peer_snapshot(&late).unwrap());
    assert!(!slow.put_peer_snapshot(&eight).unwrap());
    assert!(!slow.put_peer_snapshot(&snapshot("B", 8, "3")).unwrap());
    drop((slow, fast));

    let cache = CacheDb::open(&path).unwrap();
    assert_eq!(cache.peer_snapshot("B").unwrap(), Some(eight));
    let mut nine = snapshot("B", 9, "2");
    nine.captured_at_unix = 900;
    assert!(cache.put_peer_snapshot(&nine).unwrap());
    assert!(!cache.put_peer_snapshot(&snapshot("B", 8, "4")).unwrap());
    let mut other = snapshot("B", 10, "5");
    other.generation = "second".into();
    assert!(!cache.put_peer_snapshot(&other).unwrap());
    drop(cache);
    let cache = CacheDb::open(&path).unwrap();
    assert_eq!(cache.peer_snapshot("B").unwrap(), Some(nine));
}

#[test]
fn empty_copies_survive_reopen_and_clearing_never_changes_other_caches() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let cache = CacheDb::open(&path).unwrap();
    let provider = cache
        .upsert_provider_response(&ProviderResponseUpsert {
            cache_key: "existing".into(),
            provider: "example".into(),
            response_json: json!({"version":1}),
            source_response_sha512: vec![],
            provenance_schema_version: None,
            freshness_json: json!({}),
        })
        .unwrap();
    let a = snapshot("A", 1, "1");
    assert!(cache.put_peer_snapshot(&a).unwrap());
    assert!(cache.put_peer_snapshot(&snapshot("B", 1, "2")).unwrap());
    let mut empty = snapshot("B", 2, "empty");
    empty.apps.clear();
    assert!(cache.put_peer_snapshot(&empty).unwrap());
    drop(cache);

    let cache = CacheDb::open(&path).unwrap();
    assert_eq!(cache.peer_snapshot("B").unwrap(), Some(empty));
    assert_eq!(cache.peer_snapshot("unknown").unwrap(), None);
    assert_eq!(cache.clear_peer_snapshots(Some("B")).unwrap(), 1);
    assert_eq!(cache.peer_snapshot("B").unwrap(), None);
    assert_eq!(cache.peer_snapshot("A").unwrap(), Some(a));
    assert_eq!(cache.clear_peer_snapshots(None).unwrap(), 1);
    drop(cache);
    let cache = CacheDb::open(&path).unwrap();
    assert_eq!(cache.peer_snapshot("A").unwrap(), None);
    assert_eq!(cache.provider_response("existing").unwrap(), Some(provider));
    assert!(cache.put_peer_snapshot(&snapshot("B", 1, "2")).unwrap());
}

#[test]
fn existing_cache_upgrades_once_and_preserves_provider_rows() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    Connection::open(&path).unwrap().execute_batch(
        "CREATE TABLE schema_migrations (id TEXT PRIMARY KEY, applied_at_unix INTEGER NOT NULL DEFAULT (unixepoch()));
         INSERT INTO schema_migrations(id) VALUES ('cache-v1'), ('cache-provider-provenance-v1');
         CREATE TABLE provider_responses (cache_key TEXT PRIMARY KEY, provider TEXT NOT NULL,
             response_json TEXT NOT NULL, fetched_at_unix INTEGER NOT NULL);
         INSERT INTO provider_responses VALUES ('entry', 'example', '{}', 1234);",
    ).unwrap();
    assert_eq!(
        CacheDb::read_bound_peer_snapshot(&path, "B", &[1; 32]).unwrap(),
        None
    );
    let (cache, applied) = CacheDb::open_with_migration_status(&path).unwrap();
    assert!(applied);
    assert_eq!(
        cache
            .provider_response("entry")
            .unwrap()
            .unwrap()
            .fetched_at_unix,
        1234
    );
    assert_eq!(cache.peer_snapshot("B").unwrap(), None);
    drop(cache);
    let (_, applied) = CacheDb::open_with_migration_status(&path).unwrap();
    assert!(!applied);
}

#[test]
fn binding_upgrade_rolls_back_with_its_marker_and_serializes_concurrent_reopens() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let old = Connection::open(&path).unwrap();
    old.execute_batch(
        "CREATE TABLE schema_migrations (id TEXT PRIMARY KEY, applied_at_unix INTEGER NOT NULL DEFAULT (unixepoch()));
         CREATE TABLE peer_snapshots (source_id TEXT PRIMARY KEY, generation TEXT, revision INTEGER,
             captured_at_unix INTEGER, root TEXT, apps_json TEXT);
         CREATE TRIGGER stop_upgrade BEFORE INSERT ON schema_migrations WHEN NEW.id='cache-peer-binding-v1'
         BEGIN SELECT RAISE(FAIL, 'interrupted migration'); END;",
    ).unwrap();
    assert!(CacheDb::open(&path).is_err());
    assert!(old.prepare("SELECT binding FROM peer_snapshots").is_err());
    old.execute_batch("DROP TRIGGER stop_upgrade").unwrap();
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        let openers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    CacheDb::open_with_migration_status(&path).unwrap().1
                })
            })
            .collect();
        assert_eq!(
            openers
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|applied| *applied)
                .count(),
            1
        );
    });
}

#[test]
fn upgrading_a_uuid_only_cache_never_infers_a_binding_from_the_old_row() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    Connection::open(&path).unwrap().execute_batch(
        "CREATE TABLE peer_snapshots (source_id TEXT PRIMARY KEY, generation TEXT NOT NULL,
             revision INTEGER NOT NULL, captured_at_unix INTEGER NOT NULL, root TEXT NOT NULL, apps_json TEXT NOT NULL);
         INSERT INTO peer_snapshots VALUES ('B', 'first', 99, 1000, 'old', '[]');",
    ).unwrap();
    let binding = [1; 32];
    assert_eq!(
        CacheDb::read_bound_peer_snapshot(&path, "B", &binding).unwrap(),
        None
    );
    let db = CacheDb::open(&path).unwrap();
    assert_eq!(db.peer_snapshot("B").unwrap().unwrap().revision, 99);
    assert!(db.peer_snapshot_for("B", Some(&binding)).unwrap().is_none());
    let first = snapshot("B", 1, "1");
    assert!(db.put_peer_snapshot_for(&first, Some(&binding)).unwrap());
    drop(db);
    let (db, applied) = CacheDb::open_with_migration_status(&path).unwrap();
    assert!(!applied);
    assert!(!db.put_peer_snapshot(&snapshot("B", 100, "2")).unwrap());
    assert!(db.peer_snapshot("B").unwrap().is_none());
    assert!(db.peer_snapshot_for("B", Some(&[2; 32])).unwrap().is_none());
    assert_eq!(
        db.peer_snapshot_for("B", Some(&binding)).unwrap(),
        Some(first)
    );
    assert_eq!(db.clear_peer_snapshots(Some("B")).unwrap(), 1);
}

#[test]
fn a_migrated_cache_missing_binding_columns_is_not_a_legacy_copy() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    drop(CacheDb::open(&path).unwrap());
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "ALTER TABLE peer_snapshots DROP COLUMN binding;
         ALTER TABLE peer_snapshots DROP COLUMN head_hash;",
    )
    .unwrap();
    assert!(CacheDb::read_bound_peer_snapshot(&path, "B", &[1; 32]).is_err());
    assert!(raw.prepare("SELECT binding FROM peer_snapshots").is_err());
}

#[test]
fn malformed_copies_cannot_displace_the_last_good_list() {
    let cache = CacheDb::open_in_memory().unwrap();
    let old = snapshot("B", 1, "2");
    assert!(cache.put_peer_snapshot(&old).unwrap());
    let mut invalid = snapshot("B", 2, "3");
    invalid.apps.push(invalid.apps[0].clone());
    assert!(cache.put_peer_snapshot(&invalid).is_err());
    invalid.apps.pop();
    invalid.apps[0].package_id = "not-a-package".into();
    assert!(cache.put_peer_snapshot(&invalid).is_err());
    assert_eq!(cache.peer_snapshot("B").unwrap(), Some(old));
    let mut raw = json!({
        "package_id":"android/app.example", "name":null,
        "installed_version":null, "effective_installed_version":null,
        "latest_version":null, "update_status":"not_installed"
    });
    assert!(serde_json::from_value::<getter_core::peer::PeerApp>(raw.clone()).is_ok());
    raw["note"] = json!("private");
    assert!(serde_json::from_value::<getter_core::peer::PeerApp>(raw).is_err());
}

#[test]
fn failed_sqlite_write_preserves_the_last_complete_snapshot() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let cache = CacheDb::open(&path).unwrap();
    let old = snapshot("B", 5, "2");
    assert!(cache.put_peer_snapshot(&old).unwrap());
    // FAIL preserves prior changes in the statement, unlike ABORT.
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_publication AFTER UPDATE ON peer_snapshots
             BEGIN SELECT RAISE(FAIL, 'interrupted replacement'); END;",
        )
        .unwrap();
    let failure = cache.put_peer_snapshot(&snapshot("B", 6, "3")).unwrap_err();
    assert!(failure.to_string().contains("interrupted replacement"));
    drop(cache);
    assert_eq!(
        CacheDb::open(&path).unwrap().peer_snapshot("B").unwrap(),
        Some(old)
    );
}

#[test]
fn interrupted_clear_does_not_drop_any_copy() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let cache = CacheDb::open(&path).unwrap();
    let copies = [snapshot("A", 1, "2"), snapshot("B", 2, "3")];
    for copy in &copies {
        assert!(cache.put_peer_snapshot(copy).unwrap());
    }
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_clear AFTER DELETE ON peer_snapshots
             BEGIN SELECT RAISE(FAIL, 'interrupted clear'); END;",
        )
        .unwrap();
    let failure = cache.clear_peer_snapshots(None).unwrap_err();
    assert!(failure.to_string().contains("interrupted clear"));
    drop(cache);
    let cache = CacheDb::open(&path).unwrap();
    for copy in copies {
        assert_eq!(cache.peer_snapshot(&copy.source_id).unwrap(), Some(copy));
    }
}
