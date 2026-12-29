//! Host-only receiver experiment. Numeric IDs stand in for authenticated fixture identities.
#![cfg(not(target_os = "android"))]

#[path = "intent_window/delivery.rs"]
mod delivery;

use rusqlite::{params, Connection, OptionalExtension, Result, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::Path;

const DAY: i64 = 86_400_000;
// Small test quotas, not product defaults.
const PER_SOURCE: i64 = 3;
const TOTAL: i64 = 5;
const DEFAULT_AGE: i64 = 3 * DAY;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Update {
    source: u32,
    generation: u32,
    target: u32,
    target_generation: u32,
    id: u32,
    package: u32,
    version: u32,
    created_ms: i64,
    sent_at_ms: i64,
    send_seq: i64,
    // A verified fact about the entire origin prefix, not the relay's clock.
    prefix_max_created_ms: Option<i64>,
    until_ms: i64,
}

#[derive(Debug, PartialEq)]
enum Decision {
    Admitted,
    Duplicate,
    Conflict,
    Stale,
    Expired,
    Full,
    Invalid,
}

use Decision::*;

fn update(id: u32, created_ms: i64) -> Update {
    Update {
        source: 1,
        generation: 1,
        target: 2,
        target_generation: 1,
        id,
        package: 1,
        version: 2,
        created_ms,
        sent_at_ms: created_ms,
        send_seq: id.into(),
        prefix_max_created_ms: None,
        until_ms: created_ms.saturating_add(DEFAULT_AGE),
    }
}

// Only the fixture provisions target 2, generation 1. Reopening must never rearm a lost DB.
fn initialize(path: &Path) -> Connection {
    drop(getter_storage::CacheDb::open(path).unwrap());
    let db = Connection::open(path).unwrap();
    db.execute_batch("
        CREATE TABLE receiver (target INTEGER PRIMARY KEY, generation INTEGER, clock INTEGER, floor INTEGER);
        INSERT INTO receiver VALUES (2, 1, 0, -1);
        CREATE TABLE seen (
            source INTEGER, generation INTEGER, id INTEGER, fingerprint BLOB,
            created INTEGER, sender_until INTEGER, deadline INTEGER, package INTEGER, seq INTEGER,
            PRIMARY KEY (source, generation, id)
        ) WITHOUT ROWID;
        CREATE TABLE latest (
            source INTEGER, generation INTEGER, package INTEGER, seq INTEGER,
            max_created INTEGER NOT NULL, complete INTEGER NOT NULL,
            PRIMARY KEY (source, generation, package)
        ) WITHOUT ROWID;
        CREATE INDEX latest_bound ON latest(max_created) WHERE complete;
        CREATE INDEX seen_created ON seen(created);
        CREATE INDEX seen_until ON seen(sender_until);
    ").unwrap();
    db
}

// A single receiver per DB. The same transaction advances time, prunes and admits.
fn advance(db: &mut Connection, now: i64, age: i64) -> Result<(Transaction<'_>, i64, i64)> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (clock, floor) = tx.query_row(
        "UPDATE receiver SET clock = max(clock, ?1), floor = max(floor, max(clock, ?1) - ?2)
         WHERE target = 2 AND generation = 1 RETURNING clock, floor",
        [now, age],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    // Keep only a fingerprint after an early receiver cutoff, until widening the
    // window cannot admit the original signed request again.
    tx.execute(
        "DELETE FROM seen WHERE created <= ?1 OR sender_until <= ?2",
        [floor, clock],
    )?;
    // A gap can hide a later creation after both clocks roll back.
    tx.execute(
        "DELETE FROM latest WHERE complete AND max_created <= ?1",
        [floor],
    )?;
    Ok((tx, clock, floor))
}

impl Update {
    fn valid_at(self, now: i64) -> bool {
        (self.target, self.target_generation) == (2, 1)
            && self.created_ms >= 0
            && self.sent_at_ms >= self.created_ms
            && self.sent_at_ms <= now
            && self.until_ms > self.sent_at_ms
            && self.send_seq > 0
    }
}

fn receive(db: &mut Connection, msg: Update, now: i64, age: i64) -> Result<Decision> {
    if !msg.valid_at(now) || age <= 0 {
        return Ok(Invalid);
    }
    let (tx, clock, floor) = advance(db, now, age)?;
    let result = if msg.created_ms <= floor || msg.until_ms <= clock {
        Expired
    } else {
        admit(&tx, msg, clock, age)?
    };
    tx.commit()?;
    Ok(result)
}

fn admit(tx: &Transaction<'_>, msg: Update, clock: i64, age: i64) -> Result<Decision> {
    let fingerprint = Sha256::digest(serde_json::to_vec(&msg).unwrap());
    let seen = tx
        .query_row(
            "SELECT fingerprint, deadline FROM seen WHERE source=?1 AND generation=?2
             AND (id=?3 OR (package=?4 AND seq=?5))",
            params![
                msg.source,
                msg.generation,
                msg.id,
                msg.package,
                msg.send_seq
            ],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()?;
    if let Some((saved, deadline)) = seen {
        return Ok(if saved != fingerprint[..] {
            Conflict
        } else if clock >= deadline {
            Expired
        } else {
            Duplicate
        });
    }
    // One operation (update) and one target per fixture. When sent_at_ms agrees
    // with send_seq they give the same order. On ties or rollback the sequence wins.
    let latest = tx
        .query_row(
            "SELECT seq, max_created, complete FROM latest
             WHERE source=?1 AND generation=?2 AND package=?3",
            [msg.source, msg.generation, msg.package],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?;
    let (seq, previous_max, complete) = latest.unwrap_or((0, 0, true));
    if msg.send_seq == seq {
        return Ok(Conflict);
    }
    if msg.send_seq < seq {
        return Ok(Stale);
    }
    // Preserve known history even across gaps. Only a verified origin prefix
    // can restore coverage after a gap, never the arrival time.
    let known_max = previous_max.max(msg.created_ms);
    let (max_created, complete) = match msg.prefix_max_created_ms {
        Some(bound) if bound < known_max => return Ok(Invalid),
        Some(bound) => (bound, true),
        None => (known_max, complete && seq == msg.send_seq - 1),
    };
    let full: bool = tx.query_row(
        "SELECT (SELECT count(*) >= ?1 OR count(*) FILTER (WHERE source=?2) >= ?3 FROM seen)
             OR (?4 AND (SELECT count(*) >= ?1 OR count(*) FILTER (WHERE source=?2) >= ?3 FROM latest))",
        params![TOTAL, msg.source, PER_SOURCE, latest.is_none()],
        |row| row.get(0),
    )?;
    if full {
        return Ok(Full);
    }
    let deadline = msg.until_ms.min(msg.created_ms.saturating_add(age));
    tx.execute(
        "INSERT INTO seen VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            msg.source,
            msg.generation,
            msg.id,
            &fingerprint[..],
            msg.created_ms,
            msg.until_ms,
            deadline,
            msg.package,
            msg.send_seq,
        ],
    )?;
    tx.execute(
        "INSERT INTO latest VALUES (?1,?2,?3,?4,?5,?6)
         ON CONFLICT(source,generation,package) DO UPDATE SET
             seq=excluded.seq, max_created=excluded.max_created, complete=excluded.complete",
        params![
            msg.source,
            msg.generation,
            msg.package,
            msg.send_seq,
            max_created,
            complete
        ],
    )?;
    Ok(Admitted)
}

#[test]
fn clock_rollback_cannot_hide_an_unseen_older_sequence_from_the_window() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let mut db = initialize(&path);
    let queued = update(1, 400);
    let newer = Update {
        until_ms: 200,
        ..update(2, 100)
    };
    assert_eq!(receive(&mut db, newer, 110, 500).unwrap(), Admitted);
    drop(db);
    let mut db = Connection::open(path).unwrap();
    // The floor has reached the arrival of sequence 2, not the creation of sequence 1.
    assert_eq!(receive(&mut db, queued, 610, 500).unwrap(), Stale);
    assert_eq!(receive(&mut db, queued, 900, 500).unwrap(), Expired);
}

const ORIGIN_SCHEMA: &str = "
    CREATE TABLE origin (seq INTEGER, max_created INTEGER);
    INSERT INTO origin VALUES (0, 0);";

// Numeric request IDs only stand in for fresh IDs in this single-origin fixture.
fn allocate(db: &Connection, created: i64) -> Result<Update> {
    db.query_row(
        "UPDATE origin SET seq=seq+1, max_created=max(max_created, ?1)
         RETURNING seq, max_created",
        [created],
        |row| {
            Ok(Update {
                prefix_max_created_ms: row.get(1)?,
                ..update(row.get(0)?, created)
            })
        },
    )
}

#[test]
fn an_origin_bound_releases_only_the_proven_scope_after_clock_rollback() {
    let temp = tempfile::tempdir().unwrap();
    // One source generation. Close the sender DB between allocations.
    let origin = temp.path().join("origin.db");
    Connection::open(&origin)
        .unwrap()
        .execute_batch(ORIGIN_SCHEMA)
        .unwrap();
    let issue = |id, created| Update {
        id,
        ..allocate(&Connection::open(&origin).unwrap(), created).unwrap()
    };
    let queued = issue(7, 400);
    let newer = Update {
        until_ms: 200,
        ..issue(8, 100)
    };
    assert_eq!(
        (queued.send_seq, newer.send_seq, newer.prefix_max_created_ms),
        (1, 2, Some(400))
    );

    let path = temp.path().join("cache.db");
    let mut db = initialize(&path);
    assert_eq!(receive(&mut db, newer, 110, 500).unwrap(), Admitted);
    // Two more packages have gaps without a verified bound. All three IDs expire at 200.
    for package in [2, 3] {
        let unknown = Update {
            package,
            until_ms: 200,
            ..update(package + 10, 100)
        };
        assert_eq!(receive(&mut db, unknown, 110, 500).unwrap(), Admitted);
    }
    drop(db);
    let mut db = Connection::open(&path).unwrap();
    assert_eq!(receive(&mut db, newer, 200, 500).unwrap(), Expired);
    assert_eq!(receive(&mut db, queued, 610, 500).unwrap(), Stale);
    let next = Update {
        package: 4,
        ..update(14, 850)
    };
    assert_eq!(receive(&mut db, next, 899, 500).unwrap(), Full);
    assert_eq!(receive(&mut db, queued, 900, 500).unwrap(), Expired);
    assert_eq!(receive(&mut db, next, 900, 500).unwrap(), Admitted);
    let extra = Update {
        package: 5,
        ..update(15, 850)
    };
    assert_eq!(receive(&mut db, extra, 900, 500).unwrap(), Full);
    drop(db);
    let mut db = Connection::open(path).unwrap();
    assert_eq!(receive(&mut db, queued, 610, DEFAULT_AGE).unwrap(), Expired);
}

#[test]
fn a_new_sequence_cannot_erase_known_history_with_a_smaller_bound() {
    let temp = tempfile::tempdir().unwrap();
    let mut db = initialize(&temp.path().join("cache.db"));
    let first = Update {
        prefix_max_created_ms: Some(400),
        ..update(2, 100)
    };
    assert_eq!(receive(&mut db, first, 110, 500).unwrap(), Admitted);
    let changed = Update {
        prefix_max_created_ms: Some(401),
        ..first
    };
    assert_eq!(receive(&mut db, changed, 110, 500).unwrap(), Conflict);
    for bound in [119, 120] {
        let inconsistent = Update {
            prefix_max_created_ms: Some(bound),
            ..update(3, 120)
        };
        assert_eq!(receive(&mut db, inconsistent, 130, 500).unwrap(), Invalid);
    }
    assert_eq!(
        receive(&mut db, update(3, 120), 130, 500).unwrap(),
        Admitted
    );
    // Sequence 4 is missing. Losing coverage must not erase the known maximum.
    assert_eq!(
        receive(&mut db, update(5, 140), 150, 500).unwrap(),
        Admitted
    );
    let regressed = Update {
        prefix_max_created_ms: Some(160),
        ..update(6, 160)
    };
    assert_eq!(receive(&mut db, regressed, 610, 500).unwrap(), Invalid);
    assert_eq!(receive(&mut db, update(1, 400), 899, 500).unwrap(), Stale);
    assert_eq!(receive(&mut db, update(4, 500), 900, 500).unwrap(), Stale);
}

#[test]
fn a_shorter_lived_newer_update_blocks_late_delivery_after_restart() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let mut db = initialize(&path);
    let newer = Update {
        until_ms: 300,
        ..update(2, 200)
    };
    assert_eq!(receive(&mut db, newer, 210, 500).unwrap(), Admitted);
    drop(db);
    let mut db = Connection::open(path).unwrap();
    assert_eq!(receive(&mut db, newer, 300, 500).unwrap(), Expired);
    assert_eq!(receive(&mut db, update(1, 100), 301, 500).unwrap(), Stale);
    let independent = Update {
        package: 2,
        send_seq: 1,
        ..update(8, 100)
    };
    assert_eq!(receive(&mut db, independent, 302, 500).unwrap(), Admitted);
    let other = Update {
        source: 3,
        ..update(1, 100)
    };
    assert_eq!(receive(&mut db, other, 303, 500).unwrap(), Admitted);
    let restarted = Update {
        generation: 2,
        ..update(1, 100)
    };
    assert_eq!(receive(&mut db, restarted, 304, 500).unwrap(), Admitted);
}

#[test]
fn the_origin_sequence_resolves_ties_and_clock_rollback_not_arrival_order() {
    let temp = tempfile::tempdir().unwrap();
    let mut db = initialize(&temp.path().join("cache.db"));
    for (id, created, expected) in [
        (3, 200, Admitted),
        (2, 200, Stale),
        (4, 150, Admitted),
        (1, 250, Stale),
    ] {
        assert_eq!(
            receive(&mut db, update(id, created), 300, 500).unwrap(),
            expected
        );
    }
    let reused_seq = Update {
        send_seq: 4,
        ..update(5, 280)
    };
    assert_eq!(receive(&mut db, reused_seq, 301, 500).unwrap(), Conflict);
    assert_eq!(
        receive(&mut db, update(3, 200), 302, 500).unwrap(),
        Duplicate
    );
    assert_eq!(receive(&mut db, update(6, 303), 302, 500).unwrap(), Invalid);
    assert_eq!(
        receive(
            &mut db,
            Update {
                target_generation: 2,
                ..update(6, 300)
            },
            302,
            500
        )
        .unwrap(),
        Invalid
    );
}

#[test]
fn neither_live_ids_nor_short_lived_updates_can_overflow_the_quotas() {
    let temp = tempfile::tempdir().unwrap();
    let mut db = initialize(&temp.path().join("cache.db"));
    let fresh = |source, id| Update {
        source,
        package: id,
        until_ms: 200,
        ..update(id, 100)
    };
    for id in 1..=3 {
        assert_eq!(receive(&mut db, fresh(1, id), 100, 500).unwrap(), Admitted);
    }
    assert_eq!(receive(&mut db, fresh(1, 4), 100, 500).unwrap(), Full);
    for id in 4..=5 {
        assert_eq!(receive(&mut db, fresh(3, id), 100, 500).unwrap(), Admitted);
    }
    assert_eq!(receive(&mut db, fresh(4, 6), 100, 500).unwrap(), Full);
    assert_eq!(receive(&mut db, fresh(1, 1), 110, 500).unwrap(), Duplicate);
    // All short requests expired, but their ordering markers still occupy five scopes.
    let next = Update {
        source: 4,
        ..update(6, 200)
    };
    assert_eq!(receive(&mut db, next, 200, 500).unwrap(), Full);
    let replacement = Update {
        package: 2,
        ..update(7, 200)
    };
    assert_eq!(receive(&mut db, replacement, 200, 500).unwrap(), Admitted);
    // Only package 1 has a complete prefix. Its slot remains occupied up to the cutoff.
    assert_eq!(receive(&mut db, next, 599, 500).unwrap(), Full);
    assert_eq!(receive(&mut db, next, 600, 500).unwrap(), Admitted);
}

#[test]
fn a_failed_ordering_write_cannot_leave_a_phantom_admission() {
    let temp = tempfile::tempdir().unwrap();
    let mut db = initialize(&temp.path().join("cache.db"));
    db.execute_batch(
        "CREATE TEMP TRIGGER interrupt AFTER INSERT ON latest
                      BEGIN SELECT RAISE(FAIL, 'interrupted'); END;",
    )
    .unwrap();
    assert!(receive(&mut db, update(2, 100), 100, 500).is_err());
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    assert_eq!(receive(&mut db, update(1, 99), 100, 500).unwrap(), Admitted);
    assert_eq!(
        receive(&mut db, update(2, 100), 100, 500).unwrap(),
        Admitted
    );
}

#[test]
fn racing_connections_commit_one_admission_before_reporting_success() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let mut first = initialize(&path);
    let mut second = Connection::open(&path).unwrap();
    let start = std::sync::Barrier::new(2);
    let msg = update(1, DAY);
    std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            start.wait();
            receive(&mut first, msg, DAY, DEFAULT_AGE).unwrap()
        });
        start.wait();
        let b = receive(&mut second, msg, DAY, DEFAULT_AGE).unwrap();
        assert!(matches!(
            (a.join().unwrap(), b),
            (Admitted, Duplicate) | (Duplicate, Admitted)
        ));
    });
    drop((first, second));
    let mut reopened = Connection::open(path).unwrap();
    for changed in [
        Update { version: 3, ..msg },
        Update {
            until_ms: msg.until_ms + 1,
            ..msg
        },
    ] {
        assert_eq!(
            receive(&mut reopened, changed, DAY + 1, DEFAULT_AGE).unwrap(),
            Conflict
        );
    }
}

#[test]
fn lost_receiver_state_cannot_be_recreated_by_delivery() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let mut db = initialize(&path);
    let msg = update(1, DAY);
    assert_eq!(receive(&mut db, msg, DAY, DEFAULT_AGE).unwrap(), Admitted);
    drop(db);
    std::fs::remove_file(&path).unwrap();
    drop(getter_storage::CacheDb::open(&path).unwrap());
    let mut empty = Connection::open(path).unwrap();
    assert!(receive(&mut empty, msg, DAY + 1, DEFAULT_AGE).is_err());
}

#[test]
fn an_idle_receiver_prunes_without_allowing_clock_or_policy_rollback() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let mut db = initialize(&path);
    let msg = update(1, DAY);
    assert_eq!(receive(&mut db, msg, DAY, DEFAULT_AGE).unwrap(), Admitted);
    drop(db);
    let mut db = Connection::open(path).unwrap();
    advance(&mut db, 2 * DAY, DAY).unwrap().0.commit().unwrap();
    let rows: i64 = db
        .query_row("SELECT count(*) FROM seen", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
    assert_eq!(receive(&mut db, msg, DAY, DEFAULT_AGE).unwrap(), Expired);
    assert_eq!(
        receive(&mut db, update(2, DAY + 1), 2 * DAY, DEFAULT_AGE).unwrap(),
        Admitted
    );
}

#[test]
fn a_restart_or_relay_does_not_renew_either_deadline() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let mut db = initialize(&path);
    let a = update(1, DAY);
    let b = Update {
        package: 2,
        until_ms: 2 * DAY,
        ..update(2, DAY)
    };
    for msg in [a, b] {
        assert_eq!(receive(&mut db, msg, DAY + 1, 2 * DAY).unwrap(), Admitted);
    }
    drop(db);
    let mut db = Connection::open(&path).unwrap();
    assert_eq!(
        receive(&mut db, a, 2 * DAY - 1, DEFAULT_AGE).unwrap(),
        Duplicate
    );
    assert_eq!(receive(&mut db, b, 2 * DAY, DEFAULT_AGE).unwrap(), Expired);
    assert_eq!(receive(&mut db, a, 3 * DAY, DEFAULT_AGE).unwrap(), Expired);
    assert_eq!(receive(&mut db, a, DAY + 2, DEFAULT_AGE).unwrap(), Expired);
}
