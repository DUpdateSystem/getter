use super::*;
use crate::local_settings::{grants::PeerSession, local_node_id, local_node_key};
use intent::{
    admit_intent_at_target, intent_scope_key, sign_local_enc_key, verify_and_register_peer_enc_key,
    DeliveryPolicy,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const PENDING: &str = "22222222-2222-4222-8222-222222222222";

struct Fixture {
    target: tempfile::TempDir,
    _origin: tempfile::TempDir,
    env: DeliveryEnvelope,
    now: i64,
}

impl Fixture {
    fn new() -> Self {
        let target = tempfile::tempdir().unwrap();
        let origin = tempfile::tempdir().unwrap();
        for d in [&target, &origin] {
            crate::startup::bootstrap_data_dir(d.path()).unwrap();
        }
        let digest = |d: &Path| -> [u8; 32] {
            let key = local_node_key(d).unwrap();
            Sha256::digest(key.key.public_key().unwrap().as_ref()).into()
        };
        for (a, b) in [
            (target.path(), origin.path()),
            (origin.path(), target.path()),
        ] {
            PeerSession::from_transport(
                a,
                &local_node_id(a).unwrap().to_string(),
                digest(a),
                &local_node_id(b).unwrap().to_string(),
                digest(b),
            )
            .unwrap()
            .commit_confirmed(vec!["control".into()])
            .unwrap();
        }
        let id_t = local_node_id(target.path()).unwrap().to_string();
        let key_o = local_node_key(origin.path()).unwrap();
        let announcement =
            sign_local_enc_key(target.path(), &local_node_key(target.path()).unwrap()).unwrap();
        verify_and_register_peer_enc_key(origin.path(), &id_t, &announcement).unwrap();
        let now = crate::local_settings::addresses::now_unix();
        let scope = intent_scope_key("install", "android/org.example.transient");
        let env = enqueue_delivery(
            origin.path(),
            &key_o,
            &id_t,
            &scope,
            r#"{"op":"install","object":"android/org.example.transient","target_version":"1.0"}"#,
            Some(3600),
            now,
            now * 1000,
        )
        .unwrap();
        let f = Self {
            target,
            _origin: origin,
            env,
            now,
        };
        f.admit().unwrap();
        let db = Connection::open(f.db()).unwrap();
        db.execute_batch(
            "INSERT INTO outbox (request_id, origin, origin_generation, target, scope_key, sent_at_ms, send_seq, expires_at_unix, state, envelope_json)
             VALUES ('keep-out', 'o', 'g', 't', 'install:a', 1000, 1, 4102444800, 'pending', '{}');",
        )
        .unwrap();
        drop(db);
        f
    }

    fn dir(&self) -> &Path {
        self.target.path()
    }

    fn db(&self) -> PathBuf {
        self.dir().join(DELIVERY_DB_REL)
    }

    fn grants_path(&self) -> PathBuf {
        self.db().with_file_name("grants.json")
    }

    fn book(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.grants_path()).unwrap()).unwrap()
    }

    fn admit(&self) -> Result<DeliveryReceiptOutcome, DeliveryServeError> {
        let key = local_node_key(self.dir()).unwrap();
        admit_intent_at_target(
            self.dir(),
            &key,
            &self.env,
            DeliveryPolicy::default(),
            self.now,
        )
        .map(|a| a.delivery_receipt.outcome)
    }

    fn set_pending(&self, already_bound: bool) {
        let mut book = Book::active(self.dir()).unwrap().unwrap();
        book.receiving_generation = Some(PENDING.into());
        book.receiving_bind_pending = true;
        book.reconfirmation_required = true;
        book.save(self.dir()).unwrap();
        if already_bound {
            bind_receiving_generation(self.dir(), PENDING, false).unwrap();
        }
    }

    fn backups(&self) -> Vec<PathBuf> {
        let mut out: Vec<_> = fs::read_dir(self.db().parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("delivery.db.corrupt-")
            })
            .collect();
        out.sort();
        out
    }

    fn count(&self, table: &str) -> i64 {
        Connection::open(self.db())
            .unwrap()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    fn assert_preserved(&self, grants: &[u8]) {
        assert_eq!(fs::read(self.grants_path()).unwrap(), grants);
        assert!(self.backups().is_empty());
        assert_eq!(self.count("received_deliveries"), 1);
        assert_eq!(self.count("target_tasks"), 1);
        assert_eq!(self.count("outbox"), 1);
    }

    fn assert_failed(&self) {
        assert!(prune_delivery_store(self.dir(), self.now).is_err());
    }

    fn recover_and_assert(&self, resume: bool) {
        let before = self.book();
        let report = prune_delivery_store(self.dir(), self.now).unwrap();
        assert!(!report.dedup_loss_detected);
        assert_eq!(
            self.book()["receiving_generation"],
            before["receiving_generation"]
        );
        assert!(self.backups().is_empty());
        assert_eq!(self.count("outbox"), 1);
        if resume {
            assert_eq!(before["receiving_generation"], PENDING);
            assert!(
                !Book::active(self.dir())
                    .unwrap()
                    .unwrap()
                    .receiving_bind_pending
            );
        } else {
            self.assert_preserved(&fs::read(self.grants_path()).unwrap());
            assert_eq!(self.count("received_deliveries"), 1);
            assert_eq!(self.admit(), Ok(DeliveryReceiptOutcome::Duplicate));
        }
    }
}

struct RestoreMode(PathBuf);
impl RestoreMode {
    fn set(path: PathBuf, mode: u32) -> Self {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        Self(path)
    }
}
impl Drop for RestoreMode {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o600));
        for suffix in ["-wal", "-shm", "-journal"] {
            let side = db_sidecar(&self.0, suffix);
            if side.exists() {
                let _ = fs::set_permissions(side, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

fn busy(resume: bool) {
    let f = Fixture::new();
    if resume {
        f.set_pending(false);
    }
    let grants = fs::read(f.grants_path()).unwrap();
    let locker = Connection::open(f.db()).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE;").unwrap();

    let result = prune_delivery_store(f.dir(), f.now);
    assert!(
        result.is_err(),
        "busy database must return an error: {result:?}"
    );
    assert_eq!(fs::read(f.grants_path()).unwrap(), grants);
    assert!(f.backups().is_empty());

    locker.execute_batch("ROLLBACK;").unwrap();
    drop(locker);
    f.assert_preserved(&grants);
    f.recover_and_assert(resume);
}

#[test]
fn busy_database_does_not_rotate_dedup_state() {
    busy(false);
}

#[test]
fn busy_database_does_not_delete_pending_recovery_state() {
    busy(true);
}

#[test]
fn unreadable_and_readonly_database_errors_preserve_rotation_and_resume_state() {
    for (resume, bound) in [(false, false), (true, false), (true, true)] {
        for mode in [0o000, 0o400] {
            let f = Fixture::new();
            if resume {
                f.set_pending(bound);
            }
            let grants = fs::read(f.grants_path()).unwrap();
            let guard = RestoreMode::set(f.db(), mode);
            assert!(
                prune_delivery_store(f.dir(), f.now).is_err(),
                "mode {mode:o}, resume {resume}, bound {bound}"
            );
            assert!(recover_target_dedup_loss(f.dir()).is_err());
            assert!(check_target_dedup_state(f.dir()).is_err());
            if !resume {
                assert_eq!(f.admit(), Err(DeliveryServeError::Unavailable));
            }
            assert_eq!(fs::read(f.grants_path()).unwrap(), grants);
            drop(guard);
            f.assert_preserved(&grants);
            f.recover_and_assert(resume);
        }
    }
}

#[test]
fn io_errors_preserve_rotation_and_resume_state() {
    for resume in [false, true] {
        let f = Fixture::new();
        if resume {
            f.set_pending(false);
        }
        let grants = fs::read(f.grants_path()).unwrap();

        // A directory at the database path is an access error, not a missing database.
        let saved = f.db().with_file_name("saved.db");
        fs::rename(f.db(), &saved).unwrap();
        fs::create_dir(f.db()).unwrap();
        f.assert_failed();
        assert!(recover_target_dedup_loss(f.dir()).is_err());
        assert!(check_target_dedup_state(f.dir()).is_err());
        assert!(f.db().is_dir());
        assert!(f.backups().is_empty());
        assert_eq!(fs::read(f.grants_path()).unwrap(), grants);
        fs::remove_dir(f.db()).unwrap();
        fs::rename(&saved, f.db()).unwrap();

        // SQLite cannot open its journal when the WAL path is a directory.
        let wal = db_sidecar(&f.db(), "-wal");
        assert!(!wal.exists());
        fs::create_dir(&wal).unwrap();
        f.assert_failed();
        assert!(recover_target_dedup_loss(f.dir()).is_err());
        assert_eq!(fs::read(f.grants_path()).unwrap(), grants);
        assert!(f.backups().is_empty());
        fs::remove_dir(&wal).unwrap();

        f.assert_preserved(&grants);
        f.recover_and_assert(resume);
    }
}

fn corrupt_target_page(f: &Fixture) {
    let db = Connection::open(f.db()).unwrap();
    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    let root: i64 = db
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = 'received_deliveries'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let page_size: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
    db.close().unwrap();
    let mut bytes = fs::read(f.db()).unwrap();
    let start = ((root - 1) * page_size) as usize;
    bytes[start..start + page_size as usize].fill(0xff);
    fs::write(f.db(), bytes).unwrap();
}

fn raw_error_code(f: &Fixture) -> Option<rusqlite::ErrorCode> {
    let db = Connection::open(f.db()).unwrap();
    let scan = || -> rusqlite::Result<()> {
        let mut stmt = db.prepare("SELECT * FROM received_deliveries NOT INDEXED")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        Ok(())
    };
    scan().unwrap_err().sqlite_error_code()
}

#[test]
fn corrupt_database_is_moved_aside_during_rotation_and_resume() {
    for resume in [false, true] {
        for not_a_database in [false, true] {
            let f = Fixture::new();
            let original = f.book()["receiving_generation"]
                .as_str()
                .unwrap()
                .to_string();
            if resume {
                f.set_pending(false);
            }
            if not_a_database {
                let _ = fs::remove_file(db_sidecar(&f.db(), "-wal"));
                let _ = fs::remove_file(db_sidecar(&f.db(), "-shm"));
                fs::write(f.db(), vec![0x42; 4096]).unwrap();
                assert_eq!(raw_error_code(&f), Some(rusqlite::ErrorCode::NotADatabase));
            } else {
                corrupt_target_page(&f);
                assert_eq!(
                    raw_error_code(&f),
                    Some(rusqlite::ErrorCode::DatabaseCorrupt)
                );
            }
            let corrupt = fs::read(f.db()).unwrap();
            assert!(matches!(
                check_target_dedup_state(f.dir()).unwrap(),
                TargetDedupState::DedupLost { .. }
            ));

            let report = prune_delivery_store(f.dir(), f.now).unwrap();
            assert_eq!(report.dedup_loss_detected, !resume);
            let backups = f.backups();
            assert_eq!(backups.len(), 1);
            assert_eq!(fs::read(backups[0].join("delivery.db")).unwrap(), corrupt);

            let book = Book::active(f.dir()).unwrap().unwrap();
            let generation = book.receiving_generation.unwrap();
            assert_ne!(generation, original);
            if resume {
                assert_eq!(generation, PENDING);
            }
            assert!(book.reconfirmation_required);
            assert!(!book.receiving_bind_pending);
            let db = open_db(f.dir()).unwrap();
            assert_eq!(stored_receiving_generation(&db).unwrap(), generation);
            drop(db);
            assert_eq!(f.admit(), Err(DeliveryServeError::ReconfirmationRequired));
            prune_delivery_store(f.dir(), f.now).unwrap();
            assert_eq!(f.backups(), backups);
        }
    }
}

#[test]
fn moving_corrupt_database_aside_preserves_journals_and_previous_backups() {
    let f = Fixture::new();
    let wal = db_sidecar(&f.db(), "-wal");
    let shm = db_sidecar(&f.db(), "-shm");
    let _ = fs::remove_file(&wal);
    let _ = fs::remove_file(&shm);
    fs::write(f.db(), b"corrupt database").unwrap();
    fs::write(&wal, b"wal contents").unwrap();
    fs::write(&shm, b"shm contents").unwrap();
    fs::write(db_sidecar(&f.db(), "-journal"), b"journal contents").unwrap();

    // Preserve the main database and every journal.
    move_delivery_db_aside(&f.db()).unwrap();
    let backups = f.backups();
    assert_eq!(backups.len(), 1);
    for (name, expected) in [
        ("delivery.db", "corrupt database"),
        ("delivery.db-wal", "wal contents"),
        ("delivery.db-shm", "shm contents"),
        ("delivery.db-journal", "journal contents"),
    ] {
        assert_eq!(fs::read_to_string(backups[0].join(name)).unwrap(), expected);
    }
    assert!(!f.db().exists());

    fs::write(f.db(), b"second corrupt database").unwrap();
    move_delivery_db_aside(&f.db()).unwrap();
    assert_eq!(f.backups().len(), 2);
    assert_eq!(
        fs::read(backups[0].join("delivery.db")).unwrap(),
        b"corrupt database"
    );
}

#[test]
fn missing_database_and_missing_or_mismatched_generation_rotate() {
    for case in 0..4 {
        let f = Fixture::new();
        let original = f.book()["receiving_generation"].clone();
        match case {
            0 => fs::remove_file(f.db()).unwrap(),
            1 => {
                Connection::open(f.db())
                    .unwrap()
                    .execute("UPDATE delivery_meta SET receiving_generation = ''", [])
                    .unwrap();
            }
            2 => {
                Connection::open(f.db())
                    .unwrap()
                    .execute(
                        "UPDATE delivery_meta SET receiving_generation = 'different'",
                        [],
                    )
                    .unwrap();
            }
            _ => {
                Connection::open(f.db())
                    .unwrap()
                    .execute("DELETE FROM delivery_meta", [])
                    .unwrap();
            }
        }
        let report = prune_delivery_store(f.dir(), f.now).unwrap();
        assert!(report.dedup_loss_detected, "case {case}");
        assert_ne!(f.book()["receiving_generation"], original);
        assert_eq!(f.admit(), Err(DeliveryServeError::ReconfirmationRequired));
    }
}
