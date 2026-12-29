use crate::{CacheDb, StorageError};
use getter_core::{peer::PeerApp, PackageId};
use rusqlite::{params, OptionalExtension};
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

impl CacheDb {
    /// The caller verifies the source and content. A single SQLite statement also
    /// checks ordering, so a slower writer cannot replace a newer complete copy.
    /// False means the existing revision is at least as new or the generation differs.
    pub fn put_peer_snapshot(&self, snapshot: &PeerSnapshot) -> Result<bool, StorageError> {
        let mut ids = HashSet::new();
        for app in &snapshot.apps {
            if !ids.insert(app.package_id.parse::<PackageId>()?) {
                return Err(StorageError::Invariant("duplicate peer package".into()));
            }
        }
        let apps = serde_json::to_string(&snapshot.apps)?;
        let tx = self.conn.unchecked_transaction()?;
        let rows = tx.execute(
            r#"
INSERT INTO peer_snapshots(source_id, generation, revision, captured_at_unix, root, apps_json)
VALUES (?1, ?2, ?3, ?4, ?5, ?6)
ON CONFLICT(source_id) DO UPDATE SET
    revision = excluded.revision,
    captured_at_unix = excluded.captured_at_unix,
    root = excluded.root,
    apps_json = excluded.apps_json
WHERE peer_snapshots.generation = excluded.generation
  AND peer_snapshots.revision < excluded.revision
"#,
            params![
                snapshot.source_id,
                snapshot.generation,
                snapshot.revision,
                snapshot.captured_at_unix,
                snapshot.root,
                apps,
            ],
        )?;
        tx.commit()?;
        Ok(rows == 1)
    }

    pub fn peer_snapshot(&self, source_id: &str) -> Result<Option<PeerSnapshot>, StorageError> {
        self.conn
            .query_row(
                "SELECT generation, revision, captured_at_unix, root, apps_json
                 FROM peer_snapshots WHERE source_id = ?1",
                [source_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?
            .map(|(generation, revision, captured_at_unix, root, apps)| {
                Ok(PeerSnapshot {
                    source_id: source_id.to_owned(),
                    generation,
                    revision,
                    captured_at_unix,
                    root,
                    apps: serde_json::from_str(&apps)?,
                })
            })
            .transpose()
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
