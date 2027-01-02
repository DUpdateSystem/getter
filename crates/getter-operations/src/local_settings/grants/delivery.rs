//! Item 5: Best-effort delivery with persistent sender outbox, offline bridge copies,
//! automatic retries (preserving request_id / sent_at_ms / send_seq), active resend
//! (new request stopping old auto-retry), and end-to-end signed target receipts.

#[cfg(all(feature = "lua", target_os = "linux"))]
pub mod apk;
pub mod intent;

use super::{
    pairing, random_id, resolve_safe_path, scheduling_lock, sha256_hex, storage, Book, ConfigLock,
    Error, Identity,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

pub const OFFLINE_DELIVERY_DEFAULT_TTL_SECS: i64 = 3 * 24 * 60 * 60;
pub const OFFLINE_DELIVERY_MAX_LIFETIME_SECS: i64 = 3 * 24 * 60 * 60;
pub const DELIVERY_CLOCK_SKEW_SECS: i64 = 60;
pub const DELIVERY_MAX_HOPS: u8 = 4;
pub const DELIVERY_MAX_PATH: usize = 8;
pub const DELIVERY_MAX_PAYLOAD_BYTES: usize = 12 * 1024;
pub const DELIVERY_MAX_PLAINTEXT_BYTES: usize = 8 * 1024;
const DELIVERY_OUTBOX_CAPACITY: usize = 256;
const DELIVERY_COPY_GLOBAL_CAPACITY: usize = 512;
const DELIVERY_COPY_PER_ORIGIN_CAPACITY: usize = 64;
const DELIVERY_RECEIVED_GLOBAL_CAPACITY: usize = 4096;
const DELIVERY_RECEIVED_PER_ORIGIN_CAPACITY: usize = 1024;
const DELIVERY_DB_REL: &str = "var/lib/getter/peer/delivery.db";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeliveryEnvelope {
    pub version: u8,
    pub request_id: String,
    pub origin: String,
    pub origin_generation: String,
    pub target: String,
    pub scope_key: String,
    pub sent_at_ms: i64,
    pub send_seq: u64,
    pub expires_at_unix: i64,
    pub hops_left: u8,
    #[serde(default)]
    pub path: Vec<String>,
    pub payload: String,
    pub spki: String,
    pub signature: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryReceiptOutcome {
    Received,
    Duplicate,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedDeliveryReceipt {
    pub version: u8,
    pub request_id: String,
    pub origin: String,
    pub origin_generation: String,
    pub target: String,
    pub target_generation: String,
    pub send_seq: u64,
    pub outcome: DeliveryReceiptOutcome,
    pub received_at_unix: i64,
    pub spki: String,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliverySubmitReply {
    Delivered {
        receipt: SignedDeliveryReceipt,
    },
    /// Cached offline on a bridge while target is unreachable.
    /// This is NOT a target receipt; the sender remains waiting/unconfirmed.
    CachedOffline {
        bridge: String,
        expires_at_unix: i64,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    WaitingOnline,
    Unconfirmed,
    Confirmed,
}

impl OutboxState {
    fn as_str(self) -> &'static str {
        match self {
            Self::WaitingOnline => "waiting_online",
            Self::Unconfirmed => "unconfirmed",
            Self::Confirmed => "confirmed",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "confirmed" => Self::Confirmed,
            "unconfirmed" => Self::Unconfirmed,
            _ => Self::WaitingOnline,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OutboxEntryView {
    pub request_id: String,
    pub origin: String,
    pub target: String,
    pub scope_key: String,
    pub sent_at_ms: i64,
    pub send_seq: u64,
    pub expires_at_unix: i64,
    pub state: OutboxState,
    pub waiting_online: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CachedCopyView {
    pub request_id: String,
    pub origin: String,
    pub target: String,
    pub expires_at_unix: i64,
    pub waiting_online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryServeError {
    Expired,
    Conflict,
    Invalid(&'static str),
    Capacity,
    Denied,
    ReconfirmationRequired,
    Unavailable,
}

/// Counts of expired records removed by a sliding-window prune pass.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneReport {
    pub pruned_outbox: usize,
    pub pruned_copies: usize,
    pub pruned_receipts: usize,
    pub pruned_received: usize,
    pub pruned_seq_digests: usize,
    pub pruned_task_statuses: usize,
    pub pruned_target_tasks: usize,
    pub pruned_outbox_task_statuses: usize,
    pub dedup_loss_detected: bool,
}

impl PruneReport {
    pub fn total_pruned(&self) -> usize {
        self.pruned_outbox
            + self.pruned_copies
            + self.pruned_receipts
            + self.pruned_received
            + self.pruned_seq_digests
            + self.pruned_task_statuses
            + self.pruned_target_tasks
            + self.pruned_outbox_task_statuses
    }
}

/// Health of target-side execution deduplication state relative to `grants.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetDedupState {
    Unarmed,
    Healthy { receiving_generation: String },
    DedupLost { expected_generation: String },
    ReconfirmationPending { receiving_generation: String },
}

fn open_db(dir: &Path) -> Result<Connection, Error> {
    let path = resolve_safe_path(dir, DELIVERY_DB_REL).map_err(|e| storage(e.message()))?;
    if let Some(parent) = path.parent() {
        getter_core::private_dirs::create_dir_all(parent).map_err(storage)?;
    }
    let db = Connection::open(&path).map_err(storage)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(storage)?;
    db.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE IF NOT EXISTS delivery_meta (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             clock_sec INTEGER NOT NULL,
             last_sent_ms INTEGER NOT NULL,
             send_seq INTEGER NOT NULL,
             receiving_generation TEXT NOT NULL DEFAULT ''
         );
         INSERT OR IGNORE INTO delivery_meta (id, clock_sec, last_sent_ms, send_seq, receiving_generation)
         VALUES (1, 0, 0, 0, '');
         CREATE TABLE IF NOT EXISTS outbox (
             request_id TEXT PRIMARY KEY,
             origin TEXT NOT NULL,
             origin_generation TEXT NOT NULL,
             target TEXT NOT NULL,
             scope_key TEXT NOT NULL,
             sent_at_ms INTEGER NOT NULL,
             send_seq INTEGER NOT NULL,
             expires_at_unix INTEGER NOT NULL,
             state TEXT NOT NULL,
             envelope_json TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS outbox_target_expiry ON outbox(target, expires_at_unix);
         CREATE TABLE IF NOT EXISTS relay_copies (
             request_id TEXT PRIMARY KEY,
             sender_peer TEXT NOT NULL DEFAULT '',
             origin TEXT NOT NULL,
             target TEXT NOT NULL,
             expires_at_unix INTEGER NOT NULL,
             envelope_json TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS relay_copies_target ON relay_copies(target, expires_at_unix);
         CREATE INDEX IF NOT EXISTS relay_copies_origin ON relay_copies(origin);
         CREATE TABLE IF NOT EXISTS cached_receipts (
             request_id TEXT PRIMARY KEY,
             origin TEXT NOT NULL,
             target TEXT NOT NULL,
             expires_at_unix INTEGER NOT NULL,
             receipt_json TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS cached_receipts_origin ON cached_receipts(origin, expires_at_unix);
         CREATE TABLE IF NOT EXISTS received_deliveries (
             origin TEXT NOT NULL,
             origin_generation TEXT NOT NULL,
             request_id TEXT NOT NULL,
             send_seq INTEGER NOT NULL,
             payload_hash TEXT NOT NULL,
             expires_at_unix INTEGER NOT NULL,
             receipt_json TEXT NOT NULL,
             PRIMARY KEY (origin, origin_generation, request_id)
         );
         CREATE INDEX IF NOT EXISTS received_origin ON received_deliveries(origin, expires_at_unix);",
    )
    .map_err(storage)?;
    // Migrate legacy item-5 relay_copies tables that lacked sender_peer.
    let has_sender_peer: bool = {
        let mut stmt = db
            .prepare("PRAGMA table_info(relay_copies)")
            .map_err(storage)?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        cols.iter().any(|c| c == "sender_peer")
    };
    if !has_sender_peer {
        db.execute(
            "ALTER TABLE relay_copies ADD COLUMN sender_peer TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(storage)?;
        db.execute(
            "UPDATE relay_copies SET sender_peer = origin WHERE sender_peer = ''",
            [],
        )
        .map_err(storage)?;
    }
    db.execute(
        "CREATE INDEX IF NOT EXISTS relay_copies_sender ON relay_copies(sender_peer)",
        [],
    )
    .map_err(storage)?;
    let has_receiving_gen: bool = {
        let mut stmt = db
            .prepare("PRAGMA table_info(delivery_meta)")
            .map_err(storage)?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        cols.iter().any(|c| c == "receiving_generation")
    };
    if !has_receiving_gen {
        db.execute(
            "ALTER TABLE delivery_meta ADD COLUMN receiving_generation TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(storage)?;
    }
    intent::ensure_intent_schema(&db)?;
    Ok(db)
}

struct DedupAnchor {
    wall: i64,
    mono: Instant,
    jump_since: Option<Instant>,
}

static DEDUP_PRUNE_ANCHOR: OnceLock<Mutex<Option<DedupAnchor>>> = OnceLock::new();

/// A forward jump that persists this long (monotonic) is accepted as the current wall time.
const DEDUP_JUMP_GRACE: Duration = Duration::from_secs(300);

/// In-process pruning horizon for deduplication tables.
///
/// Nothing is persisted: the first prune after every process start uses current wall time,
/// so pruning always resumes after any length of downtime. Within a process, an abrupt
/// forward wall-clock jump delays dedup pruning for at most `DEDUP_JUMP_GRACE`; after that
/// the new wall time is accepted and pruning returns to current wall time.
fn compute_dedup_horizon(state: &mut Option<DedupAnchor>, now_sec: i64, now_mono: Instant) -> i64 {
    let reset = |state: &mut Option<DedupAnchor>| {
        *state = Some(DedupAnchor {
            wall: now_sec,
            mono: now_mono,
            jump_since: None,
        });
        now_sec
    };
    let Some(anchor) = state.as_ref() else {
        return reset(state);
    };
    let mono_elapsed = now_mono.saturating_duration_since(anchor.mono).as_secs() as i64;
    let max_plausible = anchor.wall.saturating_add(mono_elapsed).saturating_add(300);
    if now_sec <= max_plausible {
        // Normal progression or rollback: follow current wall time.
        return reset(state);
    }
    let since = anchor.jump_since.unwrap_or(now_mono);
    if now_mono.saturating_duration_since(since) >= DEDUP_JUMP_GRACE {
        return reset(state);
    }
    if let Some(anchor) = state.as_mut() {
        anchor.jump_since = Some(since);
    }
    max_plausible
}

pub(super) fn dedup_prune_horizon(now_sec: i64) -> i64 {
    let lock = DEDUP_PRUNE_ANCHOR.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    compute_dedup_horizon(&mut guard, now_sec, Instant::now())
}

fn prune_expired(tx: &rusqlite::Transaction<'_>, now_sec: i64) -> Result<PruneReport, Error> {
    let dedup_horizon = dedup_prune_horizon(now_sec);
    let pruned_outbox = tx
        .execute("DELETE FROM outbox WHERE expires_at_unix <= ?1", [now_sec])
        .map_err(storage)?;
    let pruned_copies = tx
        .execute(
            "DELETE FROM relay_copies WHERE expires_at_unix <= ?1",
            [now_sec],
        )
        .map_err(storage)?;
    let pruned_receipts = tx
        .execute(
            "DELETE FROM cached_receipts WHERE expires_at_unix <= ?1",
            [now_sec],
        )
        .map_err(storage)?;
    let pruned_received = tx
        .execute(
            "DELETE FROM received_deliveries WHERE expires_at_unix <= ?1",
            [dedup_horizon],
        )
        .map_err(storage)?;
    let (
        pruned_seq_digests,
        pruned_task_statuses,
        pruned_target_tasks,
        pruned_outbox_task_statuses,
    ) = intent::prune_intent_expired(tx, now_sec, dedup_horizon)?;
    Ok(PruneReport {
        pruned_outbox,
        pruned_copies,
        pruned_receipts,
        pruned_received,
        pruned_seq_digests,
        pruned_task_statuses,
        pruned_target_tasks,
        pruned_outbox_task_statuses,
        dedup_loss_detected: false,
    })
}

fn db_sidecar(path: &Path, suffix: &str) -> std::path::PathBuf {
    if suffix.is_empty() {
        return path.to_path_buf();
    }
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    std::path::PathBuf::from(s)
}

fn stored_receiving_generation(db: &Connection) -> Result<String, Error> {
    db.query_row(
        "SELECT receiving_generation FROM delivery_meta WHERE id = 1",
        [],
        |r| r.get(0),
    )
    .map_err(storage)
}

/// Bind `generation` into `delivery.db`. When `reset_target_dedup` is set, only the
/// target-side execution dedup tables are cleared; outbox, relay copies, cached receipts,
/// cached task statuses, origin task statuses, and peer encryption keys are preserved.
fn bind_receiving_generation(
    dir: &Path,
    generation: &str,
    reset_target_dedup: bool,
) -> Result<(), Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    if reset_target_dedup {
        tx.execute("DELETE FROM received_deliveries", [])
            .map_err(storage)?;
        tx.execute("DELETE FROM seq_digests", []).map_err(storage)?;
        tx.execute("DELETE FROM target_tasks", [])
            .map_err(storage)?;
    }
    tx.execute(
        "UPDATE delivery_meta SET receiving_generation = ?1 WHERE id = 1",
        params![generation],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum DeliveryDbInspection {
    Missing,
    Corrupt,
    // The database exists; None means its receiving generation is absent.
    Present(Option<String>),
}

fn inspect_delivery_db(path: &Path) -> Result<DeliveryDbInspection, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => (),
        Ok(_) => return Err(storage("delivery database is not a regular file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DeliveryDbInspection::Missing);
        }
        Err(e) => return Err(storage(e)),
    }

    let read = || -> rusqlite::Result<Option<String>> {
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::from_secs(5))?;
        // Read in one snapshot so the schema, generation, and dedup tables agree.
        let tx = db.unchecked_transaction()?;
        let has_table = |name: &str| -> rusqlite::Result<bool> {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                [name],
                |r| r.get(0),
            )
        };
        let mut generation = None;
        if has_table("delivery_meta")? {
            let has_column: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('delivery_meta')
                               WHERE name = 'receiving_generation')",
                [],
                |r| r.get(0),
            )?;
            if has_column {
                let value: Option<Option<String>> = tx
                    .query_row(
                        "SELECT receiving_generation FROM delivery_meta WHERE id = 1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()?;
                generation = value.flatten().filter(|v| !v.is_empty());
            }
        }
        for table in ["received_deliveries", "seq_digests", "target_tasks"] {
            if has_table(table)? {
                // Scan table pages directly; COUNT(*) can use a covering index and miss
                // corruption in the table itself.
                let mut stmt = tx.prepare(&format!("SELECT * FROM {table} NOT INDEXED"))?;
                let mut rows = stmt.query([])?;
                while rows.next()?.is_some() {}
            }
        }
        tx.commit()?;
        if db.is_readonly("main")? {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
                Some("delivery database is read-only".into()),
            ));
        }
        Ok(generation)
    };

    match read() {
        Ok(generation) => Ok(DeliveryDbInspection::Present(generation)),
        Err(e) => match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
                Ok(DeliveryDbInspection::Corrupt)
            }
            _ => Err(storage(e)),
        },
    }
}

/// Preserve a corrupt database and its journals. Sidecars move first and the main
/// database last: a crash before the last move leaves the corrupt database to be retried,
/// and a crash after it leaves no stale journals for the new database.
fn move_delivery_db_aside(path: &Path) -> Result<(), Error> {
    let parent = path
        .parent()
        .ok_or_else(|| storage("delivery database has no parent directory"))?;
    let mut files = Vec::new();
    for suffix in ["-wal", "-shm", "-journal", ""] {
        let source = db_sidecar(path, suffix);
        match fs::symlink_metadata(&source) {
            Ok(_) => files.push(source),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(storage(e)),
        }
    }
    if files.is_empty() {
        return Ok(());
    }
    let backup = parent.join(format!("delivery.db.corrupt-{}", random_id()?));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&backup).map_err(storage)?;
    for source in files {
        let name = source
            .file_name()
            .ok_or_else(|| storage("delivery database file has no name"))?;
        fs::rename(&source, backup.join(name)).map_err(storage)?;
    }
    #[cfg(unix)]
    {
        fs::File::open(&backup)
            .and_then(|f| f.sync_all())
            .map_err(storage)?;
        fs::File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(storage)?;
    }
    Ok(())
}

/// Shared by the initial recovery and crash resume. The pending marker stays saved
/// whenever an error prevents finishing the bind.
fn finish_target_dedup_recovery(dir: &Path, path: &Path, book: &mut Book) -> Result<String, Error> {
    let generation = book
        .receiving_generation
        .clone()
        .ok_or_else(|| storage("receiving bind pending without a generation"))?;
    let inspection = inspect_delivery_db(path)?;
    if inspection != DeliveryDbInspection::Present(Some(generation.clone())) {
        if matches!(
            inspection,
            DeliveryDbInspection::Corrupt | DeliveryDbInspection::Missing
        ) {
            // Also preserve orphaned sidecars when the main database is missing, so
            // SQLite cannot apply an old journal to the replacement database.
            move_delivery_db_aside(path)?;
        }
        if let Err(error) = bind_receiving_generation(dir, &generation, true) {
            // Migration or the reset transaction can expose corruption elsewhere.
            // Never discard files because of any other failure.
            match inspect_delivery_db(path)? {
                DeliveryDbInspection::Corrupt => {
                    move_delivery_db_aside(path)?;
                    bind_receiving_generation(dir, &generation, true)?;
                }
                _ => return Err(error),
            }
        }
    }
    book.receiving_bind_pending = false;
    book.save(dir)?;
    Ok(generation)
}

fn admission_generation_error(error: &rusqlite::Error) -> DeliveryServeError {
    match error {
        rusqlite::Error::QueryReturnedNoRows => DeliveryServeError::ReconfirmationRequired,
        _ => match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
                DeliveryServeError::ReconfirmationRequired
            }
            _ => DeliveryServeError::Unavailable,
        },
    }
}

enum DedupReconcile {
    Unarmed,
    Ready(String),
    Rotated(String),
}

/// Crash-safe reconciliation of the target receiving generation.
///
/// - Unarmed book: bind the database generation first, then record it in `grants.json`.
///   A crash between those writes leaves the book unarmed and the database already bound,
///   so the next pass adopts the stored generation instead of treating it as loss.
/// - Interrupted bind (`receiving_bind_pending`): finish binding the generation already
///   saved in the book. Do not rotate again.
/// - Detected loss (database missing, definitely corrupt, or bound to a different or absent generation):
///   save a new generation with the pending marker, reset only target dedup tables, bind
///   the database, then clear the marker. Every peer must still reconfirm.
fn reconcile_target_dedup(dir: &Path) -> Result<DedupReconcile, Error> {
    let _guard: ConfigLock = Book::lock_identity(dir)?;
    let Some(mut book) = Book::active(dir)? else {
        return Ok(DedupReconcile::Unarmed);
    };
    let path = resolve_safe_path(dir, DELIVERY_DB_REL).map_err(|e| storage(e.message()))?;

    if book.receiving_bind_pending {
        let generation = finish_target_dedup_recovery(dir, &path, &mut book)?;
        return Ok(DedupReconcile::Ready(generation));
    }

    if book.receiving_generation.is_none() {
        let db = open_db(dir)?;
        let stored = stored_receiving_generation(&db)?;
        let generation = if stored.is_empty() {
            let generation = random_id()?.to_string();
            db.execute(
                "UPDATE delivery_meta SET receiving_generation = ?1 WHERE id = 1",
                params![generation],
            )
            .map_err(storage)?;
            generation
        } else {
            stored
        };
        book.receiving_generation = Some(generation.clone());
        book.save(dir)?;
        return Ok(DedupReconcile::Ready(generation));
    }

    let expected = book.receiving_generation.clone().unwrap_or_default();
    if inspect_delivery_db(&path)? == DeliveryDbInspection::Present(Some(expected.clone())) {
        return Ok(DedupReconcile::Ready(expected));
    }

    let generation = random_id()?.to_string();
    book.receiving_generation = Some(generation.clone());
    book.reconfirmation_required = true;
    book.receiving_bind_pending = true;
    for grant in &mut book.grants {
        grant.confirmed_receiving_generation = None;
        grant.confirmation = None;
    }
    book.save(dir)?;

    finish_target_dedup_recovery(dir, &path, &mut book)?;
    Ok(DedupReconcile::Rotated(generation))
}

/// Sliding-window maintenance pass for startup and periodic background pruning.
/// Detected target dedup loss rotates the receiving generation automatically.
pub fn prune_delivery_store(dir: &Path, now_sec: i64) -> Result<PruneReport, Error> {
    let reconciled = reconcile_target_dedup(dir)?;
    let path = resolve_safe_path(dir, DELIVERY_DB_REL).map_err(|e| storage(e.message()))?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => (),
        Ok(_) => return Err(storage("delivery database is not a regular file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PruneReport {
                dedup_loss_detected: matches!(reconciled, DedupReconcile::Rotated(_)),
                ..PruneReport::default()
            });
        }
        Err(e) => return Err(storage(e)),
    }
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    let mut report = prune_expired(&tx, now_sec)?;
    report.dedup_loss_detected = matches!(reconciled, DedupReconcile::Rotated(_));
    tx.commit().map_err(storage)?;
    Ok(report)
}

/// Inspect target execution deduplication health without mutating or re-arming a lost DB.
pub fn check_target_dedup_state(dir: &Path) -> Result<TargetDedupState, Error> {
    let book = {
        let _guard = scheduling_lock(dir)?;
        Book::active(dir)?
    };
    let Some(book) = book else {
        return Ok(TargetDedupState::Unarmed);
    };
    let Some(expected) = book.receiving_generation else {
        return Ok(TargetDedupState::Unarmed);
    };
    let path = resolve_safe_path(dir, DELIVERY_DB_REL).map_err(|e| storage(e.message()))?;
    let inspection = inspect_delivery_db(&path)?;
    if book.receiving_bind_pending
        || inspection != DeliveryDbInspection::Present(Some(expected.clone()))
    {
        return Ok(TargetDedupState::DedupLost {
            expected_generation: expected,
        });
    }
    if book.reconfirmation_required
        && book
            .grants
            .iter()
            .any(|g| g.confirmed_receiving_generation.as_deref() != Some(expected.as_str()))
    {
        return Ok(TargetDedupState::ReconfirmationPending {
            receiving_generation: expected,
        });
    }
    Ok(TargetDedupState::Healthy {
        receiving_generation: expected,
    })
}

/// Local recovery entry point. Detected loss is also recovered automatically by
/// startup/runtime pruning and by target admission. Resets only target dedup tables.
pub fn recover_target_dedup_loss(dir: &Path) -> Result<String, Error> {
    match reconcile_target_dedup(dir)? {
        DedupReconcile::Ready(generation) | DedupReconcile::Rotated(generation) => Ok(generation),
        DedupReconcile::Unarmed => Err(Error::Invalid("target dedup is not armed".into())),
    }
}

pub fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

pub fn validate_envelope_routing(
    env: &DeliveryEnvelope,
    now_sec: i64,
) -> Result<(), DeliveryServeError> {
    if env.version != 1
        || env.request_id.is_empty()
        || env.request_id.len() > 128
        || env.origin.is_empty()
        || env.origin.len() > 128
        || env.origin_generation.is_empty()
        || env.origin_generation.len() > 128
        || env.target.is_empty()
        || env.target.len() > 128
        || env.origin == env.target
        || env.scope_key.is_empty()
        || env.scope_key.len() > 256
        || env.send_seq == 0
        || env.payload.len() > DELIVERY_MAX_PAYLOAD_BYTES
    {
        return Err(DeliveryServeError::Invalid("invalid delivery envelope"));
    }
    if env.expires_at_unix <= now_sec {
        return Err(DeliveryServeError::Invalid("delivery request expired"));
    }
    if env.expires_at_unix
        > now_sec.saturating_add(OFFLINE_DELIVERY_MAX_LIFETIME_SECS + DELIVERY_CLOCK_SKEW_SECS)
    {
        return Err(DeliveryServeError::Invalid("delivery expiry exceeds limit"));
    }
    if env.hops_left == 0 || env.hops_left > DELIVERY_MAX_HOPS {
        return Err(DeliveryServeError::Invalid("delivery hop limit"));
    }
    if env.path.len() > DELIVERY_MAX_PATH {
        return Err(DeliveryServeError::Invalid("delivery path too long"));
    }
    if env
        .path
        .iter()
        .any(|p| p == &env.origin || p == &env.target || p.is_empty() || p.len() > 128)
    {
        return Err(DeliveryServeError::Invalid("invalid delivery path"));
    }
    if env.spki.len() > 4096 || env.signature.len() > 8192 {
        return Err(DeliveryServeError::Invalid("invalid delivery signature"));
    }
    Ok(())
}

/// Bridge-side offline persistence for an opaque `DeliveryEnvelope`.
/// Never extends expiry, never evicts live entries, and never judges endpoint permissions.
pub fn cache_offline_copy(
    dir: &Path,
    sender_peer: &str,
    env: &DeliveryEnvelope,
    now_sec: i64,
) -> Result<(), DeliveryServeError> {
    validate_envelope_routing(env, now_sec)?;
    #[cfg(target_os = "linux")]
    crypto::verify_origin_if_paired(dir, env)?;
    let body = serde_json::to_string(env).map_err(|_| DeliveryServeError::Unavailable)?;
    let mut db = open_db(dir).map_err(|_| DeliveryServeError::Unavailable)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| DeliveryServeError::Unavailable)?;
    prune_expired(&tx, now_sec).map_err(|_| DeliveryServeError::Unavailable)?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT envelope_json FROM relay_copies WHERE request_id = ?1",
            [&env.request_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| DeliveryServeError::Unavailable)?;
    if let Some(prev) = existing {
        if prev == body {
            tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
            return Ok(());
        }
        return Err(DeliveryServeError::Invalid("delivery id conflict"));
    }
    let total: i64 = tx
        .query_row("SELECT COUNT(*) FROM relay_copies", [], |r| r.get(0))
        .map_err(|_| DeliveryServeError::Unavailable)?;
    // Quota by the authenticated sending peer so a paired peer cannot bypass per-origin
    // limits by fabricating arbitrary origin IDs, plus keep the per-origin bound.
    let per_sender: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM relay_copies WHERE sender_peer = ?1",
            [sender_peer],
            |r| r.get(0),
        )
        .map_err(|_| DeliveryServeError::Unavailable)?;
    let per_origin: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM relay_copies WHERE origin = ?1",
            [&env.origin],
            |r| r.get(0),
        )
        .map_err(|_| DeliveryServeError::Unavailable)?;
    if total as usize >= DELIVERY_COPY_GLOBAL_CAPACITY
        || per_sender as usize >= DELIVERY_COPY_PER_ORIGIN_CAPACITY
        || per_origin as usize >= DELIVERY_COPY_PER_ORIGIN_CAPACITY
    {
        return Err(DeliveryServeError::Capacity);
    }
    tx.execute(
        "INSERT INTO relay_copies (request_id, sender_peer, origin, target, expires_at_unix, envelope_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            env.request_id,
            sender_peer,
            env.origin,
            env.target,
            env.expires_at_unix,
            body
        ],
    )
    .map_err(|_| DeliveryServeError::Unavailable)?;
    tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
    Ok(())
}

/// Bridge-side persistence of a target's signed receipt when `receipt.origin` is currently offline.
pub fn cache_offline_receipt(
    dir: &Path,
    receipt: &SignedDeliveryReceipt,
    expires_at_unix: i64,
    now_sec: i64,
) -> Result<(), Error> {
    if expires_at_unix <= now_sec {
        return Ok(());
    }
    let body = serde_json::to_string(receipt).map_err(storage)?;
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let total: i64 = tx
        .query_row("SELECT COUNT(*) FROM cached_receipts", [], |r| r.get(0))
        .map_err(storage)?;
    let per_origin: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM cached_receipts WHERE origin = ?1",
            [&receipt.origin],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if total as usize >= DELIVERY_COPY_GLOBAL_CAPACITY
        || per_origin as usize >= DELIVERY_COPY_PER_ORIGIN_CAPACITY
    {
        return Ok(());
    }
    tx.execute(
        "INSERT OR REPLACE INTO cached_receipts (request_id, origin, target, expires_at_unix, receipt_json)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            receipt.request_id,
            receipt.origin,
            receipt.target,
            expires_at_unix,
            body
        ],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(())
}

pub fn receipts_for_origin(
    dir: &Path,
    origin: &str,
    now_sec: i64,
) -> Result<Vec<SignedDeliveryReceipt>, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let mut stmt = tx
        .prepare(
            "SELECT receipt_json FROM cached_receipts
             WHERE origin = ?1
             ORDER BY expires_at_unix ASC, request_id ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([origin], |row| {
            let text: String = row.get(0)?;
            serde_json::from_str::<SignedDeliveryReceipt>(&text).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })
        .map_err(storage)?;
    let out = rows.collect::<Result<Vec<_>, _>>().map_err(storage)?;
    drop(stmt);
    tx.commit().map_err(storage)?;
    Ok(out)
}

pub fn remove_cached_receipt(dir: &Path, request_id: &str, now_sec: i64) -> Result<bool, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let changed = tx
        .execute(
            "DELETE FROM cached_receipts WHERE request_id = ?1",
            [request_id],
        )
        .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(changed > 0)
}

/// Inspect cached offline copies waiting for their target to come online.
pub fn cached_copies_view(dir: &Path, now_sec: i64) -> Result<Vec<CachedCopyView>, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let mut stmt = tx
        .prepare(
            "SELECT request_id, origin, target, expires_at_unix
             FROM relay_copies
             ORDER BY expires_at_unix ASC, request_id ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(CachedCopyView {
                request_id: row.get(0)?,
                origin: row.get(1)?,
                target: row.get(2)?,
                expires_at_unix: row.get(3)?,
                waiting_online: true,
            })
        })
        .map_err(storage)?;
    let out = rows.collect::<Result<Vec<_>, _>>().map_err(storage)?;
    drop(stmt);
    tx.commit().map_err(storage)?;
    Ok(out)
}

/// Return unexpired offline copies cached for `target` so the bridge can best-effort forward them.
pub fn copies_for_target(
    dir: &Path,
    target: &str,
    now_sec: i64,
) -> Result<Vec<DeliveryEnvelope>, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let mut stmt = tx
        .prepare(
            "SELECT envelope_json FROM relay_copies
             WHERE target = ?1
             ORDER BY expires_at_unix ASC, request_id ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([target], |row| {
            let text: String = row.get(0)?;
            serde_json::from_str::<DeliveryEnvelope>(&text).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })
        .map_err(storage)?;
    let out = rows.collect::<Result<Vec<_>, _>>().map_err(storage)?;
    drop(stmt);
    tx.commit().map_err(storage)?;
    Ok(out)
}

pub fn remove_cached_copy(dir: &Path, request_id: &str, now_sec: i64) -> Result<bool, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let changed = tx
        .execute(
            "DELETE FROM relay_copies WHERE request_id = ?1",
            [request_id],
        )
        .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(changed > 0)
}

/// Clear local offline copies on this bridge only.
/// Does NOT broadcast, does NOT revoke/cancel on origin or target, does NOT forge
/// a failure or target receipt, and does NOT change any receiving generation.
pub fn clear_cached_copies(dir: &Path, target: Option<&str>, now_sec: i64) -> Result<usize, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let deleted = match target {
        Some(t) => tx
            .execute("DELETE FROM relay_copies WHERE target = ?1", [t])
            .map_err(storage)?,
        None => tx
            .execute("DELETE FROM relay_copies", [])
            .map_err(storage)?,
    };
    tx.commit().map_err(storage)?;
    Ok(deleted)
}

/// Return unexpired pending outbox items for `target` with their ORIGINAL
/// `request_id`, `sent_at_ms`, `send_seq`, and `expires_at_unix` for automatic retries.
pub fn pending_retries(
    dir: &Path,
    target: &str,
    now_sec: i64,
) -> Result<Vec<DeliveryEnvelope>, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let mut stmt = tx
        .prepare(
            "SELECT envelope_json FROM outbox
             WHERE target = ?1 AND state != 'confirmed'
             ORDER BY send_seq ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([target], |row| {
            let text: String = row.get(0)?;
            serde_json::from_str::<DeliveryEnvelope>(&text).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })
        .map_err(storage)?;
    let out = rows.collect::<Result<Vec<_>, _>>().map_err(storage)?;
    drop(stmt);
    tx.commit().map_err(storage)?;
    Ok(out)
}

/// Update a pending outbox row's state (`WaitingOnline` or `Unconfirmed`).
/// Never marks confirmed or failed on timeout/missing receipt.
pub fn mark_outbox_state(
    dir: &Path,
    request_id: &str,
    state: OutboxState,
    now_sec: i64,
) -> Result<(), Error> {
    if state == OutboxState::Confirmed {
        return Err(Error::Invalid(
            "confirmed state requires a verified target receipt".into(),
        ));
    }
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    tx.execute(
        "UPDATE outbox SET state = ?1 WHERE request_id = ?2 AND state != 'confirmed'",
        params![state.as_str(), request_id],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(())
}

/// Inspect outbox items, showing originator, waiting-online status, and unconfirmed vs confirmed.
pub fn outbox_status(dir: &Path, now_sec: i64) -> Result<Vec<OutboxEntryView>, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let mut stmt = tx
        .prepare(
            "SELECT request_id, origin, target, scope_key, sent_at_ms, send_seq, expires_at_unix, state
             FROM outbox
             ORDER BY send_seq ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| {
            let state_str: String = row.get(7)?;
            let state = OutboxState::from_str(&state_str);
            Ok(OutboxEntryView {
                request_id: row.get(0)?,
                origin: row.get(1)?,
                target: row.get(2)?,
                scope_key: row.get(3)?,
                sent_at_ms: row.get(4)?,
                send_seq: row.get::<_, i64>(5)? as u64,
                expires_at_unix: row.get(6)?,
                state,
                waiting_online: state == OutboxState::WaitingOnline,
            })
        })
        .map_err(storage)?;
    let out = rows.collect::<Result<Vec<_>, _>>().map_err(storage)?;
    drop(stmt);
    tx.commit().map_err(storage)?;
    Ok(out)
}

#[cfg(target_os = "linux")]
mod crypto {
    use super::*;
    use aws_lc_rs::signature::{ParsedPublicKey, ML_DSA_65};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rustls::{sign::CertifiedKey, SignatureScheme};
    use sha2::{Digest, Sha256};

    fn envelope_signing_message(env: &DeliveryEnvelope) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(
            "getter.delivery.envelope.v1",
            env.version,
            &env.request_id,
            &env.origin,
            &env.origin_generation,
            &env.target,
            &env.scope_key,
            env.sent_at_ms,
            env.send_seq,
            env.expires_at_unix,
            &env.payload,
        ))
        .map_err(storage)
    }

    /// When the bridge has a paired key book entry for `env.origin`, verify its ML-DSA-65
    /// signature before accepting an offline copy. Never requires the bridge to be paired
    /// with non-adjacent origins.
    pub(super) fn verify_origin_if_paired(
        dir: &Path,
        env: &DeliveryEnvelope,
    ) -> Result<(), DeliveryServeError> {
        let peer_key = {
            let Ok(_guard) = scheduling_lock(dir) else {
                return Ok(());
            };
            let Ok((book, index)) = Book::for_peer(dir, &env.origin) else {
                return Ok(());
            };
            book.grants[index].peer.key
        };
        let spki = STANDARD
            .decode(&env.spki)
            .map_err(|_| DeliveryServeError::Invalid("invalid delivery signature"))?;
        if Sha256::digest(&spki).as_slice() != peer_key {
            return Err(DeliveryServeError::Denied);
        }
        let sig = STANDARD
            .decode(&env.signature)
            .map_err(|_| DeliveryServeError::Invalid("invalid delivery signature"))?;
        let msg = envelope_signing_message(env)
            .map_err(|_| DeliveryServeError::Invalid("invalid delivery envelope"))?;
        ParsedPublicKey::new(&ML_DSA_65, &spki)
            .map_err(|_| DeliveryServeError::Invalid("invalid delivery signature"))?
            .verify_sig(&msg, &sig)
            .map_err(|_| DeliveryServeError::Invalid("delivery signature mismatch"))?;
        Ok(())
    }

    fn receipt_signing_message(r: &SignedDeliveryReceipt) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(
            "getter.delivery.receipt.v1",
            r.version,
            &r.request_id,
            &r.origin,
            &r.origin_generation,
            &r.target,
            &r.target_generation,
            r.send_seq,
            r.outcome,
            r.received_at_unix,
        ))
        .map_err(storage)
    }

    /// Enqueue a new signed delivery request in the sender's persistent outbox.
    ///
    /// If an unconfirmed request already exists for the same `(target, scope_key)`,
    /// this acts as an **active resend**: it allocates a brand-new `request_id`,
    /// `sent_at_ms`, and persistent `send_seq`, and atomically stops automatic retries
    /// of the old request without losing the old retry if this call fails or hits quota.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_delivery(
        dir: &Path,
        key: &CertifiedKey,
        target: &str,
        scope_key: &str,
        payload: &str,
        ttl_secs: Option<i64>,
        now_sec: i64,
        now_ms: i64,
    ) -> Result<DeliveryEnvelope, Error> {
        if target.is_empty() || target.len() > 128 {
            return Err(Error::Invalid("invalid delivery target".into()));
        }
        if scope_key.is_empty() || scope_key.len() > 256 {
            return Err(Error::Invalid("invalid delivery scope_key".into()));
        }
        if payload.len() > DELIVERY_MAX_PLAINTEXT_BYTES {
            return Err(Error::Invalid("delivery payload exceeds limit".into()));
        }
        let recipient_x25519 = intent::peer_enc_pubkey(dir, target)?
            .ok_or_else(|| Error::Invalid("missing verified recipient encryption key".into()))?;
        let ttl = ttl_secs.unwrap_or(OFFLINE_DELIVERY_DEFAULT_TTL_SECS);
        if ttl <= 0 || ttl > OFFLINE_DELIVERY_MAX_LIFETIME_SECS {
            return Err(Error::Invalid("delivery expiry exceeds limit".into()));
        }
        let (origin, origin_generation, owner_key) = {
            let _guard = scheduling_lock(dir)?;
            let book = Book::active(dir)?.ok_or(pairing::Failure::BindingMismatch)?;
            (book.owner.id, book.generation, book.owner.key)
        };
        if origin == target {
            return Err(Error::Invalid(
                "delivery target cannot be local node".into(),
            ));
        }
        let spki = key
            .key
            .public_key()
            .ok_or(pairing::Failure::IdentityMismatch)?;
        if Sha256::digest(spki.as_ref()).as_slice() != owner_key {
            return Err(pairing::Failure::IdentityMismatch.into());
        }

        let mut db = open_db(dir)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        prune_expired(&tx, now_sec)?;
        let expires_at_unix = now_sec.saturating_add(ttl);
        if expires_at_unix <= now_sec {
            return Err(Error::Invalid("delivery request already expired".into()));
        }

        // Check outbox capacity (excluding any active entry for the same (target, scope_key)
        // that this active resend will replace). If full, abort before consuming send_seq!
        let active_other: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM outbox
                 WHERE state != 'confirmed' AND NOT (target = ?1 AND scope_key = ?2)",
                params![target, scope_key],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if active_other as usize >= DELIVERY_OUTBOX_CAPACITY {
            return Err(Error::Invalid("delivery outbox capacity exhausted".into()));
        }

        let (prev_ms, prev_seq): (i64, i64) = tx
            .query_row(
                "SELECT last_sent_ms, send_seq FROM delivery_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        let next_seq = (prev_seq as u64)
            .checked_add(1)
            .ok_or_else(|| storage("delivery send_seq exhausted"))?;
        let sent_at_ms = now_ms;
        let next_last_ms = prev_ms.max(now_ms);

        let request_id = random_id()?.to_string();
        let sealed_payload = intent::seal_delivery_payload_bound(
            &recipient_x25519,
            &origin,
            target,
            &request_id,
            scope_key,
            sent_at_ms,
            next_seq,
            expires_at_unix,
            payload.as_bytes(),
        )?;
        if sealed_payload.len() > DELIVERY_MAX_PAYLOAD_BYTES {
            return Err(Error::Invalid(
                "sealed delivery payload exceeds limit".into(),
            ));
        }
        let mut env = DeliveryEnvelope {
            version: 1,
            request_id: request_id.clone(),
            origin: origin.clone(),
            origin_generation: origin_generation.clone(),
            target: target.to_owned(),
            scope_key: scope_key.to_owned(),
            sent_at_ms,
            send_seq: next_seq,
            expires_at_unix,
            hops_left: DELIVERY_MAX_HOPS,
            path: Vec::new(),
            payload: sealed_payload,
            spki: STANDARD.encode(spki.as_ref()),
            signature: String::new(),
        };
        let msg = envelope_signing_message(&env)?;
        let sig = key
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .ok_or(pairing::Failure::IdentityMismatch)?
            .sign(&msg)
            .map_err(storage)?;
        env.signature = STANDARD.encode(sig);
        let env_json = serde_json::to_string(&env).map_err(storage)?;

        // Atomically stop automatic retries of any older unconfirmed request for (target, scope_key),
        // advance persistent send_seq, and store the new request.
        tx.execute(
            "DELETE FROM outbox WHERE target = ?1 AND scope_key = ?2 AND state != 'confirmed'",
            params![target, scope_key],
        )
        .map_err(storage)?;
        tx.execute(
            "UPDATE delivery_meta SET last_sent_ms = ?1, send_seq = ?2 WHERE id = 1",
            params![next_last_ms, next_seq as i64],
        )
        .map_err(storage)?;
        tx.execute(
            "INSERT INTO outbox
             (request_id, origin, origin_generation, target, scope_key, sent_at_ms, send_seq, expires_at_unix, state, envelope_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                env.request_id,
                env.origin,
                env.origin_generation,
                env.target,
                env.scope_key,
                env.sent_at_ms,
                env.send_seq as i64,
                env.expires_at_unix,
                OutboxState::WaitingOnline.as_str(),
                env_json
            ],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(env)
    }

    /// Compute exact content fingerprint for `(origin, origin_generation, request_id)` dedup.
    /// Rejects any reuse of a request_id with differing target, scope, sequence, timestamp, or payload.
    pub(super) fn delivery_content_fingerprint(env: &DeliveryEnvelope) -> String {
        let material = format!(
            "{}|{}|{}|{}|{}",
            env.target, env.scope_key, env.send_seq, env.sent_at_ms, env.payload
        );
        sha256_hex(material.as_bytes())
    }

    /// Step 1 of target admission: authenticate origin (ML-DSA-65 against paired `Book`),
    /// authorize target `control` permission, and check post-dedup-loss reconfirmation state.
    pub(super) fn verify_target_origin_and_permission(
        dir: &Path,
        key: &CertifiedKey,
        env: &DeliveryEnvelope,
    ) -> Result<(Option<String>, Vec<u8>), DeliveryServeError> {
        if env.spki.len() > 4096 || env.signature.len() > 8192 {
            return Err(DeliveryServeError::Invalid("invalid delivery signature"));
        }
        let spki = STANDARD
            .decode(&env.spki)
            .map_err(|_| DeliveryServeError::Invalid("invalid delivery signature"))?;
        let sig = STANDARD
            .decode(&env.signature)
            .map_err(|_| DeliveryServeError::Invalid("invalid delivery signature"))?;
        let signing_msg = envelope_signing_message(env)
            .map_err(|_| DeliveryServeError::Invalid("invalid delivery envelope"))?;

        let (owner, receiving_generation): (Identity, Option<String>) = {
            let _guard = scheduling_lock(dir).map_err(|_| DeliveryServeError::Unavailable)?;
            let (book, index) =
                Book::for_peer(dir, &env.origin).map_err(|_| DeliveryServeError::Denied)?;
            if book.owner.id != env.target {
                return Err(DeliveryServeError::Denied);
            }
            let grant = &book.grants[index];
            if Sha256::digest(&spki).as_slice() != grant.peer.key {
                return Err(DeliveryServeError::Denied);
            }
            ParsedPublicKey::new(&ML_DSA_65, &spki)
                .map_err(|_| DeliveryServeError::Invalid("invalid delivery signature"))?
                .verify_sig(&signing_msg, &sig)
                .map_err(|_| DeliveryServeError::Invalid("delivery signature mismatch"))?;
            // Authorize the real originator (never the bridge!).
            if !grant.permissions.iter().any(|p| p == "control") {
                return Err(DeliveryServeError::Denied);
            }
            if book.reconfirmation_required {
                let Some(expected) = book.receiving_generation.as_deref() else {
                    return Err(DeliveryServeError::ReconfirmationRequired);
                };
                if grant.confirmed_receiving_generation.as_deref() != Some(expected) {
                    return Err(DeliveryServeError::ReconfirmationRequired);
                }
            }
            (book.owner, book.receiving_generation)
        };

        let local_spki = key
            .key
            .public_key()
            .ok_or(DeliveryServeError::Unavailable)?;
        if Sha256::digest(local_spki.as_ref()).as_slice() != owner.key {
            return Err(DeliveryServeError::Unavailable);
        }
        Ok((receiving_generation, local_spki.as_ref().to_vec()))
    }

    /// Open `delivery.db` for target admission after crash-safe reconciliation.
    /// Detected loss rotates the receiving generation and requires peer reconfirmation.
    pub(super) fn open_target_db_for_admission(
        dir: &Path,
        _book_receiving_gen: Option<String>,
    ) -> Result<(Connection, String), DeliveryServeError> {
        let reconciled =
            reconcile_target_dedup(dir).map_err(|_| DeliveryServeError::Unavailable)?;
        let generation = match reconciled {
            DedupReconcile::Unarmed => return Err(DeliveryServeError::Unavailable),
            DedupReconcile::Rotated(_) => {
                return Err(DeliveryServeError::ReconfirmationRequired);
            }
            DedupReconcile::Ready(generation) => generation,
        };
        let db = open_db(dir).map_err(|_| DeliveryServeError::Unavailable)?;
        let stored: String = db
            .query_row(
                "SELECT receiving_generation FROM delivery_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| admission_generation_error(&e))?;
        if stored != generation {
            return Err(DeliveryServeError::ReconfirmationRequired);
        }
        Ok((db, generation))
    }

    pub(super) fn sign_target_delivery_receipt(
        key: &CertifiedKey,
        local_spki: &[u8],
        env: &DeliveryEnvelope,
        target_generation: &str,
        outcome: DeliveryReceiptOutcome,
        now_sec: i64,
    ) -> Result<SignedDeliveryReceipt, DeliveryServeError> {
        let mut receipt = SignedDeliveryReceipt {
            version: 1,
            request_id: env.request_id.clone(),
            origin: env.origin.clone(),
            origin_generation: env.origin_generation.clone(),
            target: env.target.clone(),
            target_generation: target_generation.to_owned(),
            send_seq: env.send_seq,
            outcome,
            received_at_unix: now_sec,
            spki: STANDARD.encode(local_spki),
            signature: String::new(),
        };
        let msg = receipt_signing_message(&receipt).map_err(|_| DeliveryServeError::Unavailable)?;
        let sig = key
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .ok_or(DeliveryServeError::Unavailable)?
            .sign(&msg)
            .map_err(|_| DeliveryServeError::Unavailable)?;
        receipt.signature = STANDARD.encode(sig);
        Ok(receipt)
    }

    /// Target-side end-to-end authentication, authorization of `env.origin` (never the bridge),
    /// expiry & future-skew validation, exact persistent deduplication, and signed receipt generation.
    pub fn admit_delivery_at_target(
        dir: &Path,
        key: &CertifiedKey,
        env: &DeliveryEnvelope,
        now_sec: i64,
    ) -> Result<SignedDeliveryReceipt, DeliveryServeError> {
        // 1. Origin identity, target permission, and reconfirmation state FIRST.
        let (book_receiving_gen, local_spki) = verify_target_origin_and_permission(dir, key, env)?;
        // 2. Expiry, future skew, and routing bounds.
        validate_envelope_routing(env, now_sec)?;
        // 3. Mandatory end-to-end sealed payload check bound to envelope metadata.
        let _decrypted = intent::open_delivery_payload_bound(dir, env)
            .map_err(|_| DeliveryServeError::Invalid("invalid sealed delivery payload"))?;
        let payload_hash = delivery_content_fingerprint(env);
        // 4. Verify target receiving generation & open DB (never re-arming a lost DB).
        let (mut db, target_generation) = open_target_db_for_admission(dir, book_receiving_gen)?;
        // 5. Single IMMEDIATE transaction: pre-admission prune, re-check, exact dedup, hard caps, atomic insert.
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| DeliveryServeError::Unavailable)?;
        prune_expired(&tx, now_sec).map_err(|_| DeliveryServeError::Unavailable)?;
        let stored_gen: String = tx
            .query_row(
                "SELECT receiving_generation FROM delivery_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| admission_generation_error(&e))?;
        if stored_gen != target_generation {
            return Err(DeliveryServeError::ReconfirmationRequired);
        }

        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT payload_hash, receipt_json FROM received_deliveries
                 WHERE origin = ?1 AND origin_generation = ?2 AND request_id = ?3",
                params![env.origin, env.origin_generation, env.request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| DeliveryServeError::Unavailable)?;

        if let Some((prev_hash, _)) = existing {
            if prev_hash != payload_hash {
                return Err(DeliveryServeError::Invalid("delivery id conflict"));
            }
            let dup_receipt = sign_target_delivery_receipt(
                key,
                &local_spki,
                env,
                &target_generation,
                DeliveryReceiptOutcome::Duplicate,
                now_sec,
            )?;
            tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
            return Ok(dup_receipt);
        }

        let total: i64 = tx
            .query_row("SELECT COUNT(*) FROM received_deliveries", [], |r| r.get(0))
            .map_err(|_| DeliveryServeError::Unavailable)?;
        let per_origin: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM received_deliveries WHERE origin = ?1",
                [&env.origin],
                |r| r.get(0),
            )
            .map_err(|_| DeliveryServeError::Unavailable)?;
        if total as usize >= DELIVERY_RECEIVED_GLOBAL_CAPACITY
            || per_origin as usize >= DELIVERY_RECEIVED_PER_ORIGIN_CAPACITY
        {
            return Err(DeliveryServeError::Capacity);
        }

        let receipt = sign_target_delivery_receipt(
            key,
            &local_spki,
            env,
            &target_generation,
            DeliveryReceiptOutcome::Received,
            now_sec,
        )?;
        let receipt_json =
            serde_json::to_string(&receipt).map_err(|_| DeliveryServeError::Unavailable)?;
        tx.execute(
            "INSERT INTO received_deliveries
             (origin, origin_generation, request_id, send_seq, payload_hash, expires_at_unix, receipt_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                env.origin,
                env.origin_generation,
                env.request_id,
                env.send_seq as i64,
                payload_hash,
                env.expires_at_unix,
                receipt_json
            ],
        )
        .map_err(|_| DeliveryServeError::Unavailable)?;
        tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
        Ok(receipt)
    }

    pub fn record_verified_receipt(
        dir: &Path,
        receipt: &SignedDeliveryReceipt,
        now_sec: i64,
    ) -> Result<bool, Error> {
        let invalid = || Error::Invalid("invalid delivery receipt".into());
        if receipt.version != 1
            || receipt.request_id.is_empty()
            || receipt.spki.len() > 4096
            || receipt.signature.len() > 8192
        {
            return Err(invalid());
        }
        let (local_id, target_key) = {
            let _guard = scheduling_lock(dir)?;
            let (book, index) = Book::for_peer(dir, &receipt.target)?;
            (book.owner.id, book.grants[index].peer.key)
        };
        if receipt.origin != local_id {
            return Err(invalid());
        }
        let spki = STANDARD.decode(&receipt.spki).map_err(|_| invalid())?;
        if Sha256::digest(&spki).as_slice() != target_key {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        let sig = STANDARD.decode(&receipt.signature).map_err(|_| invalid())?;
        ParsedPublicKey::new(&ML_DSA_65, &spki)
            .map_err(|_| invalid())?
            .verify_sig(&receipt_signing_message(receipt)?, &sig)
            .map_err(|_| invalid())?;

        let mut db = open_db(dir)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        prune_expired(&tx, now_sec)?;
        let matched = tx
            .execute(
                "UPDATE outbox SET state = 'confirmed'
                 WHERE request_id = ?1 AND target = ?2 AND send_seq = ?3 AND state != 'confirmed'",
                params![receipt.request_id, receipt.target, receipt.send_seq as i64],
            )
            .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(matched == 1)
    }
}

#[cfg(target_os = "linux")]
pub use crypto::{admit_delivery_at_target, enqueue_delivery, record_verified_receipt};

#[cfg(all(test, target_os = "linux"))]
mod migration_tests {
    use super::*;

    #[test]
    fn legacy_delivery_db_schema_migrates_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        crate::startup::bootstrap_data_dir(dir.path()).unwrap();
        let db_path = dir.path().join(DELIVERY_DB_REL);
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE relay_copies (
                    request_id TEXT PRIMARY KEY,
                    origin TEXT NOT NULL,
                    target TEXT NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    envelope_json TEXT NOT NULL
                 );
                 CREATE TABLE cached_task_statuses (
                    request_id TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    status TEXT NOT NULL,
                    updated_at_unix INTEGER NOT NULL,
                    expires_at_unix INTEGER NOT NULL,
                    receipt_json TEXT NOT NULL,
                    PRIMARY KEY (request_id, status, updated_at_unix)
                 );",
            )
            .unwrap();
        }
        let now = crate::local_settings::addresses::now_unix();
        let env = DeliveryEnvelope {
            version: 1,
            request_id: "req-migrated".into(),
            origin: "origin-1".into(),
            origin_generation: "gen-1".into(),
            target: "target-1".into(),
            scope_key: "install:android/org.example.app".into(),
            sent_at_ms: now * 1000,
            send_seq: 1,
            expires_at_unix: now + 3600,
            hops_left: 2,
            path: vec!["hop-1".into()],
            payload: "opaque".into(),
            spki: "AAAA".into(),
            signature: "AAAA".into(),
        };
        cache_offline_copy(dir.path(), "sender-1", &env, now).unwrap();
        assert_eq!(cached_copies_view(dir.path(), now).unwrap().len(), 1);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod restart_clock_tests {
    use super::*;

    #[test]
    fn pruning_works_after_more_than_three_days_downtime() {
        // Use a fresh process so no in-process state exists and parallel tests cannot interfere.
        const CHILD: &str = "GETTER_TEST_DOWNTIME_PRUNING_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let name = "local_settings::grants::delivery::restart_clock_tests::pruning_works_after_more_than_three_days_downtime";
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "fresh-process pruning failed:\n{}\n{}",
                stdout,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        crate::startup::bootstrap_data_dir(dir.path()).unwrap();
        // The node was last running four days ago and is now restarted.
        let later = crate::local_settings::addresses::now_unix();
        let now = later - 4 * 24 * 60 * 60;
        open_db(dir.path()).unwrap();
        let db_path = dir.path().join(DELIVERY_DB_REL);
        {
            let conn = Connection::open(&db_path).unwrap();
            // A database written by the previous build may still hold a persisted clock.
            conn.execute(
                "UPDATE delivery_meta SET clock_sec = ?1 WHERE id = 1",
                [now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO received_deliveries
                 (origin, origin_generation, request_id, send_seq, payload_hash, expires_at_unix, receipt_json)
                 VALUES ('o', 'g', 'expired', 1, 'h', ?1, '{}'), ('o', 'g', 'live', 2, 'h', ?2, '{}')",
                params![now + 3600, later + 3600],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO seq_digests (origin, origin_generation, send_seq, content_hash, expires_at_unix)
                 VALUES ('o', 'g', 1, 'h', ?1), ('o', 'g', 2, 'h', ?2)",
                params![now + 3600, later + 3600],
            )
            .unwrap();
            for (id, status, expiry) in [
                ("admitted", "admitted", now + 3600),
                ("confirm", "needs_confirmation", now + 3600),
                ("done", "completed", now + 3600),
                ("live", "admitted", later + 3600),
            ] {
                conn.execute(
                    "INSERT INTO target_tasks
                     (request_id, origin, origin_generation, target, op, object,
                      sent_at_ms, send_seq, status, detail, updated_at_unix, expires_at_unix)
                     VALUES (?1, 'o', 'g', 't', 'install', ?1, ?2, 1, ?3, NULL, ?4, ?5)",
                    params![id, now * 1000, status, now, expiry],
                )
                .unwrap();
            }
        }

        // Restart four days later with a correct clock.
        let _ = cached_copies_view(dir.path(), later).unwrap();
        let conn = Connection::open(&db_path).unwrap();
        for (table, col) in [
            ("received_deliveries", "request_id"),
            ("seq_digests", "send_seq"),
            ("target_tasks", "request_id"),
        ] {
            let n: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 1, "{table}.{col}: only the unexpired row must remain");
        }
        let live: String = conn
            .query_row("SELECT request_id FROM target_tasks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(live, "live");
        let stored: i64 = conn
            .query_row(
                "SELECT clock_sec FROM delivery_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, now, "pruning no longer writes a persisted clock");
    }

    #[test]
    fn in_process_forward_jump_guard_expires() {
        let start = Instant::now();
        let now = 1_800_000_000;
        let mut state = None;
        assert_eq!(compute_dedup_horizon(&mut state, now, start), now);
        let jumped = now + 10_000_000;
        // First observation of a jump delays pruning.
        assert_eq!(
            compute_dedup_horizon(&mut state, jumped, start + Duration::from_secs(1)),
            now + 301
        );
        assert_eq!(
            compute_dedup_horizon(&mut state, jumped + 298, start + Duration::from_secs(299)),
            now + 599
        );
        // Once the jump has persisted for the grace period, follow current wall time.
        let after = start + Duration::from_secs(1) + DEDUP_JUMP_GRACE;
        assert_eq!(
            compute_dedup_horizon(&mut state, jumped + 300, after),
            jumped + 300
        );
        assert_eq!(
            compute_dedup_horizon(&mut state, jumped + 301, after + Duration::from_secs(1)),
            jumped + 301
        );
        // Rollback follows the corrected wall time immediately.
        assert_eq!(
            compute_dedup_horizon(&mut state, now + 10, after + Duration::from_secs(2)),
            now + 10
        );
    }

    #[test]
    fn intent_admission_rolls_back_received_deliveries_on_seq_conflict_and_rejects_id_conflict() {
        use super::intent::{
            admit_intent_at_target, intent_scope_key, sign_local_enc_key,
            verify_and_register_peer_enc_key, DeliveryPolicy,
        };
        use crate::local_settings::{grants::PeerSession, local_node_id, local_node_key};
        use sha2::{Digest, Sha256};

        let dir_t = tempfile::tempdir().unwrap();
        let dir_o = tempfile::tempdir().unwrap();
        for d in [&dir_t, &dir_o] {
            crate::startup::bootstrap_data_dir(d.path()).unwrap();
        }
        let id_t = local_node_id(dir_t.path()).unwrap().to_string();
        let id_o = local_node_id(dir_o.path()).unwrap().to_string();
        let key_t = local_node_key(dir_t.path()).unwrap();
        let key_o = local_node_key(dir_o.path()).unwrap();
        let dig_t: [u8; 32] = Sha256::digest(key_t.key.public_key().unwrap().as_ref()).into();
        let dig_o: [u8; 32] = Sha256::digest(key_o.key.public_key().unwrap().as_ref()).into();
        PeerSession::from_transport(dir_t.path(), &id_t, dig_t, &id_o, dig_o)
            .unwrap()
            .commit_confirmed(vec!["control".into()])
            .unwrap();
        PeerSession::from_transport(dir_o.path(), &id_o, dig_o, &id_t, dig_t)
            .unwrap()
            .commit_confirmed(vec!["control".into()])
            .unwrap();
        let ann_t = sign_local_enc_key(dir_t.path(), &key_t).unwrap();
        verify_and_register_peer_enc_key(dir_o.path(), &id_t, &ann_t).unwrap();

        let now = crate::local_settings::addresses::now_unix();
        let scope = intent_scope_key("install", "android/org.example.atomic");
        let env1 = enqueue_delivery(
            dir_o.path(),
            &key_o,
            &id_t,
            &scope,
            r#"{"op":"install","object":"android/org.example.atomic","target_version":"1.0"}"#,
            Some(3600),
            now,
            now * 1000,
        )
        .unwrap();
        admit_intent_at_target(dir_t.path(), &key_t, &env1, DeliveryPolicy::default(), now)
            .unwrap();

        // Force same send_seq on origin with a new request_id and different content -> Conflict,
        // and verify received_deliveries has ZERO rows for the rejected request_id (atomic rollback).
        {
            let o_db = Connection::open(dir_o.path().join(DELIVERY_DB_REL)).unwrap();
            o_db.execute(
                "UPDATE delivery_meta SET send_seq = ?1 WHERE id = 1",
                params![(env1.send_seq - 1) as i64],
            )
            .unwrap();
        }
        let env_conflict = enqueue_delivery(
            dir_o.path(),
            &key_o,
            &id_t,
            &scope,
            r#"{"op":"install","object":"android/org.example.atomic","target_version":"9.9"}"#,
            Some(3600),
            now,
            now * 1000,
        )
        .unwrap();
        assert_eq!(env_conflict.send_seq, env1.send_seq);
        assert_ne!(env_conflict.request_id, env1.request_id);
        assert_eq!(
            admit_intent_at_target(
                dir_t.path(),
                &key_t,
                &env_conflict,
                DeliveryPolicy::default(),
                now
            ),
            Err(DeliveryServeError::Conflict)
        );
        let t_db = Connection::open(dir_t.path().join(DELIVERY_DB_REL)).unwrap();
        let leaked: i64 = t_db
            .query_row(
                "SELECT COUNT(*) FROM received_deliveries WHERE request_id = ?1",
                params![env_conflict.request_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(leaked, 0, "seq conflict must roll back received_deliveries");

        // Same request_id with different recorded content fingerprint -> delivery id conflict.
        t_db.execute(
            "UPDATE received_deliveries SET payload_hash = 'tampered-hash' WHERE request_id = ?1",
            params![env1.request_id],
        )
        .unwrap();
        assert_eq!(
            admit_intent_at_target(dir_t.path(), &key_t, &env1, DeliveryPolicy::default(), now),
            Err(DeliveryServeError::Invalid("delivery id conflict"))
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod dedup_error_tests;
