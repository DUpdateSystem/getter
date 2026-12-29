//! Local queues for one target (2, generation 1). Only the target can admit updates.
use super::*;

fn queue(path: &Path) -> Connection {
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "CREATE TABLE delivery_clock (ms INTEGER NOT NULL);
         INSERT INTO delivery_clock VALUES (0);
         CREATE TABLE pending (
             source INTEGER, generation INTEGER, id INTEGER, package INTEGER,
             seq INTEGER, until_ms INTEGER, body BLOB NOT NULL,
             PRIMARY KEY (source, generation, id), UNIQUE (source, generation, package, seq)
         ) WITHOUT ROWID;
         CREATE INDEX pending_expiry ON pending(until_ms);",
    )
    .unwrap();
    db
}

// Commit expiry even when the requested operation returns no candidate.
fn with_queue<T>(
    db: &mut Connection,
    now: i64,
    action: impl FnOnce(&Transaction<'_>, i64) -> Result<T>,
) -> Result<T> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let clock = tx.query_row(
        "UPDATE delivery_clock SET ms=max(ms, ?1) RETURNING ms",
        [now],
        |row| row.get(0),
    )?;
    tx.execute("DELETE FROM pending WHERE until_ms <= ?1", [clock])?;
    let result = action(&tx, clock)?;
    tx.commit()?;
    Ok(result)
}

fn insert(db: &Transaction<'_>, msg: Update) -> Result<bool> {
    let rows = db.execute(
        "INSERT INTO pending SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE
             (SELECT count(*) FROM pending) < ?8 AND
             (SELECT count(*) FROM pending WHERE source=?1) < ?9
         ON CONFLICT DO NOTHING",
        params![
            msg.source,
            msg.generation,
            msg.id,
            msg.package,
            msg.send_seq,
            msg.until_ms,
            serde_json::to_vec(&msg).unwrap(),
            TOTAL,
            PER_SOURCE
        ],
    )?;
    Ok(rows == 1)
}

fn pending(db: &Transaction<'_>, now: i64) -> Result<Vec<Update>> {
    let mut stmt = db.prepare("SELECT body FROM pending ORDER BY source, generation, seq")?;
    let rows = stmt.query_map([], |row| {
        let bytes: Vec<u8> = row.get(0)?;
        serde_json::from_slice(&bytes).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(e))
        })
    })?;
    let mut messages = rows.collect::<Result<Vec<Update>>>()?;
    messages.retain(|msg| msg.valid_at(now) && msg.until_ms > now);
    Ok(messages)
}

#[derive(Clone, Copy)]
struct Grant {
    revision: i64,
    cache: bool,
    forward: bool,
}

const ALLOW: Grant = Grant {
    revision: 1,
    cache: true,
    forward: true,
};

fn relay(path: &Path) -> Connection {
    let db = queue(path);
    db.execute_batch(
        "CREATE TABLE route (subscribed INTEGER, revision INTEGER, cache INTEGER, forward INTEGER);
         INSERT INTO route VALUES (0, 0, 0, 0);
         CREATE TRIGGER discard_copies AFTER UPDATE ON route
         WHEN NOT (NEW.subscribed AND NEW.cache) BEGIN DELETE FROM pending; END;",
    )
    .unwrap();
    db
}

fn subscribe(db: &Connection, enabled: bool) -> Result<()> {
    db.execute("UPDATE route SET subscribed=?1", [enabled])?;
    Ok(())
}

fn sync_grant(db: &Connection, grant: Grant) -> Result<()> {
    db.execute(
        "UPDATE route SET revision=?1, cache=?2, forward=?3 WHERE revision < ?1",
        params![grant.revision, grant.cache, grant.forward],
    )?;
    Ok(())
}

fn may_relay(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT subscribed AND cache AND forward FROM route",
        [],
        |row| row.get(0),
    )
}

fn cache(db: &mut Connection, msg: Update, now: i64) -> Result<bool> {
    with_queue(db, now, |tx, clock| {
        if !may_relay(tx)? || !msg.valid_at(now) || msg.until_ms <= clock {
            return Ok(false);
        }
        insert(tx, msg)
    })
}

fn forward(db: &mut Connection, now: i64) -> Result<Vec<Update>> {
    with_queue(db, now, |tx, _| {
        if !may_relay(tx)? {
            return Ok(Vec::new());
        }
        pending(tx, now)
    })
}

fn reopen(path: &Path, now: i64) -> Result<Connection> {
    let mut db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    with_queue(&mut db, now, |_, _| Ok(()))?;
    Ok(db)
}

fn clear(db: &Connection) -> Result<usize> {
    db.execute("DELETE FROM pending", [])
}

fn authorized_relay(path: &Path) -> Result<Connection> {
    let c = relay(path);
    subscribe(&c, true)?;
    sync_grant(&c, ALLOW)?;
    Ok(c)
}

// A issues one kind of update to B, always from the same source generation.
fn origin(path: &Path) -> Result<Connection> {
    let db = queue(path);
    db.execute_batch(ORIGIN_SCHEMA)?;
    Ok(db)
}

fn send(db: &mut Connection, package: u32, now: i64, lifetime: i64) -> Result<Option<Update>> {
    with_queue(db, now, |tx, clock| {
        let until_ms = now.saturating_add(lifetime);
        if now < 0 || until_ms <= clock {
            return Ok(None);
        }
        let msg = Update {
            package,
            until_ms,
            ..allocate(tx, now)?
        };
        tx.execute("DELETE FROM pending WHERE package=?1", [package])?;
        if !insert(tx, msg)? {
            return Err(rusqlite::Error::StatementChangedRows(0));
        }
        Ok(Some(msg))
    })
}

fn retries(db: &mut Connection, now: i64) -> Result<Vec<Update>> {
    with_queue(db, now, |tx, _| pending(tx, now))
}

// A verified B receipt ends automatic retries even if B rejected the request.
fn confirm(db: &Connection, msg: Update, decision: Decision) -> Result<Option<Decision>> {
    let matched = db.execute(
        "DELETE FROM pending WHERE source=?1 AND generation=?2 AND id=?3 AND body=?4",
        params![
            msg.source,
            msg.generation,
            msg.id,
            serde_json::to_vec(&msg).unwrap()
        ],
    )?;
    Ok((matched == 1).then_some(decision))
}

#[test]
fn explicit_resend_replaces_only_the_matching_retry_not_an_in_flight_copy() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("origin.db");
    let mut a = origin(&path)?;
    let mut b = initialize(&temp.path().join("target.db"));
    let mut c = authorized_relay(&temp.path().join("relay.db"))?;
    let original = send(&mut a, 1, 100, 500)?.unwrap();
    assert!(cache(&mut c, original, 101)?);
    let late = forward(&mut c, 102)?[0];
    assert_eq!(clear(&c)?, 1);
    drop(a);
    let mut a = reopen(&path, 103)?;
    assert_eq!(retries(&mut a, 103)?, [original]);
    let other = send(&mut a, 2, 104, 500)?.unwrap();
    let newer = send(&mut a, 1, 105, 500)?.unwrap();
    assert_ne!(newer.id, original.id);
    assert_eq!(
        (newer.send_seq, newer.sent_at_ms, newer.until_ms),
        (3, 105, 605)
    );
    drop(a);
    let mut a = reopen(&path, 106)?;
    assert_eq!(retries(&mut a, 106)?, [other, newer]);
    assert_eq!(receive(&mut b, newer, 106, DEFAULT_AGE)?, Admitted);
    assert_eq!(receive(&mut b, late, 107, DEFAULT_AGE)?, Stale);
    // Losing the receipt does not change A's view. A retry uses the same request.
    let retry = retries(&mut a, 108)?[1];
    assert_eq!(retry, newer);
    let reply = receive(&mut b, retry, 108, DEFAULT_AGE)?;
    assert_eq!(reply, Duplicate);
    assert_eq!(confirm(&a, retry, reply)?, Some(Duplicate));
    assert_eq!(retries(&mut a, 109)?, [other]);
    assert!(retries(&mut a, 604)?.is_empty());
    Ok(())
}

#[test]
fn a_late_positive_receipt_cannot_stop_the_replacement_even_in_the_same_millisecond() -> Result<()>
{
    let temp = tempfile::tempdir().unwrap();
    let mut a = origin(&temp.path().join("origin.db"))?;
    let mut b = initialize(&temp.path().join("target.db"));
    let first = send(&mut a, 1, 100, 500)?.unwrap();
    let delayed = receive(&mut b, first, 100, DEFAULT_AGE)?;
    assert_eq!(delayed, Admitted);
    let second = send(&mut a, 1, 100, 500)?.unwrap();
    assert_ne!(first.id, second.id);
    assert_eq!(confirm(&a, first, delayed)?, None);
    assert_eq!(retries(&mut a, 101)?, [second]);
    Ok(())
}

#[test]
fn a_failed_or_over_quota_send_does_not_lose_the_old_retry_or_consume_a_sequence() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("origin.db");
    let mut a = origin(&path)?;
    let mut before = Vec::new();
    for package in 1..=3 {
        before.push(send(&mut a, package, 400, 500)?.unwrap());
    }
    assert!(send(&mut a, 4, 410, 500).is_err());
    a.execute_batch(
        "CREATE TEMP TRIGGER interrupt AFTER INSERT ON pending
                     BEGIN SELECT RAISE(FAIL, 'interrupted'); END;",
    )?;
    assert!(send(&mut a, 1, 420, 500).is_err());
    drop(a);
    let mut a = reopen(&path, 430)?;
    assert_eq!(retries(&mut a, 430)?, before);
    let replacement = send(&mut a, 1, 100, 500)?.unwrap();
    assert_eq!(
        (replacement.send_seq, replacement.prefix_max_created_ms),
        (4, Some(400))
    );
    assert_eq!(retries(&mut a, 430)?, [before[1], before[2], replacement]);
    Ok(())
}

#[test]
fn the_target_can_expire_a_valid_relay_copy_before_the_sender_deadline() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let mut a = origin(&temp.path().join("origin.db"))?;
    let mut b = initialize(&temp.path().join("target.db"));
    let path = temp.path().join("relay.db");
    let mut c = authorized_relay(&path)?;
    let msg = send(&mut a, 1, 100, 500)?.unwrap();
    assert!(cache(&mut c, msg, 110)?);
    drop(c);
    let mut c = reopen(&path, 200)?;
    let copy = forward(&mut c, 200)?[0];
    let outcome = receive(&mut b, copy, 200, 100)?;
    assert_eq!(outcome, Expired);
    assert_eq!(retries(&mut a, 201)?, [msg]);
    assert_eq!(confirm(&a, copy, outcome)?, Some(Expired));
    assert!(retries(&mut a, 202)?.is_empty());
    Ok(())
}

#[test]
fn relay_retries_keep_the_original_request_and_never_restart_its_lifetime() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("relay.db");
    let mut c = authorized_relay(&path)?;
    let msg = Update {
        sent_at_ms: 110,
        until_ms: 200,
        ..update(1, 100)
    };
    assert!(cache(&mut c, msg, 120)?);
    drop(c);
    let mut c = reopen(&path, 150)?;
    assert_eq!(forward(&mut c, 150)?, [msg]);
    for other in [
        msg,
        Update {
            until_ms: 300,
            ..msg
        },
        Update { version: 3, ..msg },
        Update { id: 7, ..msg },
    ] {
        assert!(!cache(&mut c, other, 199)?);
    }
    assert_eq!(forward(&mut c, 199)?, [msg]);
    assert!(forward(&mut c, 200)?.is_empty());
    drop(c);
    let mut c = reopen(&path, 130)?;
    assert!(!cache(&mut c, msg, 130)?);
    assert!(forward(&mut c, 130)?.is_empty());
    assert!(!cache(&mut c, update(2, 210), 209)?);
    assert!(!cache(
        &mut c,
        Update {
            target: 9,
            ..update(3, 210)
        },
        210
    )?);
    assert!(!cache(
        &mut c,
        Update {
            target_generation: 2,
            ..update(4, 210)
        },
        210
    )?);
    assert!(cache(&mut c, update(5, 210), 210)?);
    drop(c);
    let c = reopen(&path, 210 + DEFAULT_AGE)?;
    assert_eq!(clear(&c)?, 0);
    Ok(())
}

#[test]
fn relay_capacity_cannot_evict_live_copies_or_be_reset_by_switching_generation() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let mut c = authorized_relay(&temp.path().join("relay.db"))?;
    let first = Update {
        until_ms: 200,
        ..update(1, 100)
    };
    for msg in [first, update(2, 100), update(3, 100)] {
        assert!(cache(&mut c, msg, 100)?);
    }
    assert!(!cache(
        &mut c,
        Update {
            generation: 2,
            ..update(4, 100)
        },
        101
    )?);
    for id in [1, 2] {
        assert!(cache(
            &mut c,
            Update {
                source: 4,
                ..update(id, 100)
            },
            101
        )?);
    }
    let next = Update {
        source: 5,
        ..update(1, 100)
    };
    assert!(!cache(&mut c, next, 199)?);
    assert!(forward(&mut c, 199)?.contains(&first));
    assert!(cache(&mut c, next, 200)?);
    assert_eq!(clear(&c)?, 5);
    Ok(())
}

#[test]
fn clearing_one_relay_does_not_acknowledge_or_cancel_other_copies() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("relay.db");
    let mut c = authorized_relay(&path)?;
    let mut d = authorized_relay(&temp.path().join("other.db"))?;
    let mut b = initialize(&temp.path().join("target.db"));
    let msg = update(1, 100);
    assert!(cache(&mut c, msg, 100)?);
    assert!(cache(&mut d, msg, 100)?);
    let in_flight = forward(&mut c, 110)?[0];
    assert_eq!(clear(&c)?, 1);
    drop(c);
    let mut c = reopen(&path, 120)?;
    assert!(forward(&mut c, 120)?.is_empty());
    let copy = forward(&mut d, 120)?[0];
    assert_eq!(receive(&mut b, copy, 120, DEFAULT_AGE)?, Admitted);
    assert_eq!(clear(&d)?, 1);
    assert_eq!(receive(&mut b, in_flight, 121, DEFAULT_AGE)?, Duplicate);
    Ok(())
}

#[test]
fn a_relay_requires_both_grants_and_its_own_subscription_at_each_attempt() -> Result<()> {
    for revoked in [
        Grant {
            revision: 2,
            cache: false,
            ..ALLOW
        },
        Grant {
            revision: 2,
            forward: false,
            ..ALLOW
        },
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("relay.db");
        let mut c = relay(&path);
        let msg = update(1, 100);
        subscribe(&c, true)?;
        assert!(!cache(&mut c, msg, 100)?);
        subscribe(&c, false)?;
        sync_grant(&c, ALLOW)?;
        assert!(!cache(&mut c, msg, 100)?);
        subscribe(&c, true)?;
        assert!(cache(&mut c, msg, 100)?);
        assert_eq!(forward(&mut c, 101)?, [msg]);
        subscribe(&c, false)?;
        assert!(forward(&mut c, 102)?.is_empty());
        subscribe(&c, true)?;
        assert!(cache(&mut c, update(2, 103), 103)?);
        sync_grant(&c, revoked)?;
        drop(c);
        let mut c = reopen(&path, 104)?;
        sync_grant(&c, ALLOW)?;
        assert!(forward(&mut c, 104)?.is_empty());
        assert!(!cache(&mut c, update(3, 105), 105)?);
        sync_grant(
            &c,
            Grant {
                revision: 3,
                ..ALLOW
            },
        )?;
        let expected = if revoked.cache {
            vec![update(2, 103)]
        } else {
            vec![]
        };
        assert_eq!(forward(&mut c, 106)?, expected);
    }
    Ok(())
}
