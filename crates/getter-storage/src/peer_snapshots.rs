use crate::{CacheDb, StorageError};
use getter_core::{peer::PeerApp, PackageId};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// A complete, verified copy. The publisher's capture time is not the relay time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSnapshot {
    pub source_id: String,
    pub generation: String,
    pub revision: i64,
    pub captured_at_unix: i64,
    pub root: String,
    pub apps: Vec<PeerApp>,
}

impl PeerSnapshot {
    // Detect local damage to the ordering metadata. This is not proof of origin.
    fn head_hash(&self, binding: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, StorageError> {
        let Some(binding) = binding else {
            return Ok(None);
        };
        let header = serde_json::to_vec(&(
            binding,
            &self.source_id,
            &self.generation,
            self.revision,
            self.captured_at_unix,
            &self.root,
        ))?;
        Ok(Some(Sha256::digest(header).into()))
    }
}

impl CacheDb {
    /// The caller verifies the source and content. A single SQLite statement also
    /// checks ordering, so a slower writer cannot replace a newer complete copy.
    /// False means the existing revision is at least as new or the generation differs.
    pub fn put_peer_snapshot(&self, snapshot: &PeerSnapshot) -> Result<bool, StorageError> {
        self.put_peer_snapshot_for(snapshot, None)
    }

    /// A verified new binding replaces the old scope only with a complete snapshot.
    /// The caller must hold the active identity guard through this write.
    pub fn put_peer_snapshot_for(
        &self,
        snapshot: &PeerSnapshot,
        binding: Option<&[u8; 32]>,
    ) -> Result<bool, StorageError> {
        let mut ids = HashSet::new();
        for app in &snapshot.apps {
            if !ids.insert(app.package_id.parse::<PackageId>()?) {
                return Err(StorageError::Invariant("duplicate peer package".into()));
            }
        }
        let apps = serde_json::to_string(&snapshot.apps)?;
        let hash = snapshot.head_hash(binding)?;
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        // A delayed writer must not compare against a damaged revision, even after planning.
        self.checked_snapshot(&snapshot.source_id, binding, false)?;
        let rows = tx.execute(
            r#"
INSERT INTO peer_snapshots(source_id, generation, revision, captured_at_unix, root, apps_json, binding, head_hash)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
ON CONFLICT(source_id) DO UPDATE SET
    head_hash = excluded.head_hash,
    binding = excluded.binding,
    generation = excluded.generation,
    revision = excluded.revision,
    captured_at_unix = excluded.captured_at_unix,
    root = excluded.root,
    apps_json = excluded.apps_json
WHERE (peer_snapshots.binding IS excluded.binding
       AND peer_snapshots.generation = excluded.generation
       AND peer_snapshots.revision < excluded.revision)
   OR (excluded.binding IS NOT NULL AND peer_snapshots.binding IS NOT excluded.binding)
"#,
            params![
                snapshot.source_id,
                snapshot.generation,
                snapshot.revision,
                snapshot.captured_at_unix,
                snapshot.root,
                apps,
                binding,
                hash,
            ],
        )?;
        tx.commit()?;
        Ok(rows == 1)
    }

    /// Offline display must not run migrations or require a SQLite writer slot.
    pub fn read_bound_peer_snapshot(
        path: &std::path::Path,
        source_id: &str,
        binding: &[u8; 32],
    ) -> Result<Option<PeerSnapshot>, StorageError> {
        Self::read_bound_snapshot_with(path, source_id, binding, || {})
    }

    fn read_bound_snapshot_with(
        path: &std::path::Path,
        source_id: &str,
        binding: &[u8; 32],
        after_columns: impl FnOnce(),
    ) -> Result<Option<PeerSnapshot>, StorageError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.busy_timeout(std::time::Duration::ZERO)?;
        let db = Self { conn, path: None };
        // Keep schema, migration marker and row on the same side of a concurrent upgrade.
        let _snapshot = Transaction::new_unchecked(&db.conn, TransactionBehavior::Deferred)?;
        let columns = db.table_columns("peer_snapshots")?;
        after_columns();
        if !columns.iter().any(|c| c == "binding" || c == "head_hash") {
            // A UUID-only table can predate the migration registry itself.
            if !columns.is_empty() && db.table_columns("schema_migrations")?.is_empty() {
                return Ok(None);
            }
            let migrated: bool = db.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE id='cache-peer-binding-v1')",
                [],
                |row| row.get(0),
            )?;
            if migrated {
                return Err(StorageError::Invariant(
                    "missing peer binding columns".into(),
                ));
            }
            return Ok(None);
        }
        db.peer_snapshot_for(source_id, Some(binding))
    }

    pub fn peer_snapshot(&self, source_id: &str) -> Result<Option<PeerSnapshot>, StorageError> {
        self.peer_snapshot_for(source_id, None)
    }

    pub fn peer_snapshot_for(
        &self,
        source_id: &str,
        binding: Option<&[u8; 32]>,
    ) -> Result<Option<PeerSnapshot>, StorageError> {
        self.checked_snapshot(source_id, binding, true)
    }

    fn checked_snapshot(
        &self,
        source_id: &str,
        binding: Option<&[u8; 32]>,
        load_apps: bool,
    ) -> Result<Option<PeerSnapshot>, StorageError> {
        // Reads see only their binding. Writers must validate any row they would replace.
        let row = self
            .conn
            .query_row(
                "SELECT generation, revision, captured_at_unix, root, binding, head_hash,
                    CASE WHEN ?3 THEN apps_json END
             FROM peer_snapshots WHERE source_id = ?1 AND (NOT ?3 OR binding IS ?2)",
                params![source_id, binding, load_apps],
                |row| {
                    let snapshot = PeerSnapshot {
                        source_id: source_id.to_owned(),
                        generation: row.get(0)?,
                        revision: row.get(1)?,
                        captured_at_unix: row.get(2)?,
                        root: row.get(3)?,
                        apps: Vec::new(),
                    };
                    Ok((
                        snapshot,
                        row.get::<_, Option<[u8; 32]>>(4)?,
                        row.get::<_, Option<[u8; 32]>>(5)?,
                        load_apps.then(|| row.get::<_, String>(6)).transpose()?,
                    ))
                },
            )
            .optional()?;
        let Some((mut snapshot, stored_binding, hash, apps)) = row else {
            return Ok(None);
        };
        if snapshot.head_hash(stored_binding.as_ref())? != hash {
            return Err(StorageError::Invariant(
                "damaged peer inventory header".into(),
            ));
        }
        let Some(apps) = apps else { return Ok(None) };
        snapshot.apps = serde_json::from_str(&apps)?;
        Ok(Some(snapshot))
    }

    /// None clears all peer copies, never provider responses or evaluated packages.
    pub fn clear_peer_snapshots(&self, source_id: Option<&str>) -> Result<usize, StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        let rows = tx.execute(
            "DELETE FROM peer_snapshots WHERE ?1 IS NULL OR source_id = ?1",
            [source_id],
        )?;
        tx.commit()?;
        Ok(rows)
    }
}

#[test]
fn offline_read_does_not_mix_pre_migration_columns_with_a_new_marker() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let keeper = Connection::open(&path).unwrap();
    keeper
        .execute_batch(
            "PRAGMA journal_mode=WAL;
         CREATE TABLE schema_migrations (id TEXT PRIMARY KEY);
         CREATE TABLE peer_snapshots (source_id TEXT PRIMARY KEY, generation TEXT, revision INTEGER,
             captured_at_unix INTEGER, root TEXT, apps_json TEXT);",
        )
        .unwrap();
    let copy = CacheDb::read_bound_snapshot_with(&path, "B", &[1; 32], || {
        let (_, migrated) = CacheDb::open_with_migration_status(&path).unwrap();
        assert!(migrated);
    });
    assert_eq!(copy.unwrap(), None);
    assert!(keeper
        .prepare("SELECT binding, head_hash FROM peer_snapshots")
        .is_ok());
}
