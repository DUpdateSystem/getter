//! Item 6 & mandatory end-to-end offline payload sealing:
//! - Authenticated X25519 encryption key exchange signed by each node's ML-DSA-65 identity key.
//! - Mandatory request-bound offline payload sealing (ephemeral X25519 + HKDF-SHA256 + AES-256-GCM
//!   bound to origin, target, request_id, scope_key, sent_at_ms, send_seq, expires_at_unix) so
//!   bridges forward only opaque ciphertext and ciphertext cannot be transplanted across envelopes.
//! - Ordering and replacement of pending intents strictly within
//!   (origin, origin_generation, target, op, object) using (sent_at_ms, send_seq); never
//!   comparing clocks across devices; rejecting same sequence with different content.
//! - Separate configurable sender TTL and receiver max age (default 3 days each, earlier
//!   deadline wins, relays never extend); expiry stops delivery without interrupting
//!   already-admitted tasks.
//! - Separate SignedTaskStatusReceipt (admitted/running/needs_confirmation/completed/
//!   already_satisfied/failed); bounded & verified bridge caching (1 latest row per request);
//!   old receipts cannot overwrite newer requests.
//! - Local target re-evaluation without forwarding one-time action_id; idempotent by
//!   version, artifact, options, and actual state; Android install may require confirmation.

use super::{
    open_db, prune_expired, DeliveryEnvelope, DeliveryServeError, SignedDeliveryReceipt,
    DELIVERY_CLOCK_SKEW_SECS, OFFLINE_DELIVERY_DEFAULT_TTL_SECS,
};
use crate::local_settings::{
    grants::{pairing, scheduling_lock, sha256_hex, storage, Book},
    Error,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

pub const PEER_ENC_KEYS_CAPACITY: usize = 256;
pub const TASK_STATUS_CACHE_GLOBAL_CAPACITY: usize = 512;
pub const TASK_STATUS_CACHE_PER_ORIGIN_CAPACITY: usize = 64;
pub const TASK_STATUS_CACHE_PER_SENDER_CAPACITY: usize = 64;
pub const SEQ_DIGESTS_GLOBAL_CAPACITY: usize = 4096;
pub const SEQ_DIGESTS_PER_ORIGIN_CAPACITY: usize = 1024;
pub const TARGET_TASKS_GLOBAL_CAPACITY: usize = 2048;
pub const TARGET_TASKS_PER_ORIGIN_CAPACITY: usize = 512;
pub const OUTBOX_TASK_STATUS_CAPACITY: usize = 512;

/// Configurable delivery lifetime policy.
/// Sender expiry and receiver max age are configured independently (default 3 days each);
/// the receiver applies the earlier of the two deadlines and relays never extend either.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryPolicy {
    pub sender_ttl_secs: i64,
    pub receiver_max_age_secs: i64,
}

impl Default for DeliveryPolicy {
    fn default() -> Self {
        Self {
            sender_ttl_secs: OFFLINE_DELIVERY_DEFAULT_TTL_SECS,
            receiver_max_age_secs: OFFLINE_DELIVERY_DEFAULT_TTL_SECS,
        }
    }
}

/// Signed static X25519 encryption public key exchanged over an authenticated peer session,
/// bound to the node's paired ML-DSA-65 identity key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEncKeyAnnouncement {
    pub version: u8,
    pub node_id: String,
    pub x25519_pub: String,
    pub spki: String,
    pub signature: String,
}

/// Ordering and replacement scope key for pending intents.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeliveryIntentKey {
    pub origin: String,
    pub origin_generation: String,
    pub target: String,
    pub op: String,
    pub object: String,
}

/// Build the canonical envelope `scope_key` from `(op, object)`.
pub fn intent_scope_key(op: &str, object: &str) -> String {
    format!("{op}:{object}")
}

/// Parse `(op, object)` from a canonical `scope_key`.
pub fn parse_intent_scope(scope_key: &str) -> Option<(&str, &str)> {
    let (op, obj) = scope_key.split_once(':')?;
    if op.is_empty() || obj.is_empty() {
        return None;
    }
    Some((op, obj))
}

/// Structured command payload sealed inside a delivery envelope.
/// Explicitly rejects unknown fields (including any forwarded one-time `action_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentActionPayload {
    pub op: String,
    pub object: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Linux,
    Android,
}

impl TargetPlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(not(target_os = "android"))]
        {
            Self::Linux
        }
    }
}

/// Actual local state observed by the target when re-evaluating an intent.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct LocalInstalledState {
    pub installed: bool,
    pub installed_version: Option<String>,
    pub installed_artifact_sha256: Option<String>,
    pub installed_options: BTreeMap<String, String>,
}

/// Ongoing task execution status, separate from `SignedDeliveryReceipt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Admitted,
    Running,
    NeedsConfirmation,
    Completed,
    AlreadySatisfied,
    Failed,
    Superseded,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Running => "running",
            Self::NeedsConfirmation => "needs_confirmation",
            Self::Completed => "completed",
            Self::AlreadySatisfied => "already_satisfied",
            Self::Failed => "failed",
            Self::Superseded => "superseded",
        }
    }

    pub fn from_str_value(s: &str) -> Option<Self> {
        match s {
            "admitted" => Some(Self::Admitted),
            "running" => Some(Self::Running),
            "needs_confirmation" => Some(Self::NeedsConfirmation),
            "completed" => Some(Self::Completed),
            "already_satisfied" => Some(Self::AlreadySatisfied),
            "failed" => Some(Self::Failed),
            "superseded" => Some(Self::Superseded),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::AlreadySatisfied | Self::Failed | Self::Superseded
        )
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Admitted => 1,
            Self::NeedsConfirmation => 2,
            Self::Running => 3,
            Self::Completed | Self::AlreadySatisfied | Self::Failed | Self::Superseded => 4,
        }
    }
}

/// Separate ongoing task status receipt signed by the target's ML-DSA-65 key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTaskStatusReceipt {
    pub version: u8,
    pub request_id: String,
    pub origin: String,
    pub origin_generation: String,
    pub target: String,
    pub op: String,
    pub object: String,
    pub sent_at_ms: i64,
    pub send_seq: u64,
    pub status: TaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub updated_at_unix: i64,
    pub spki: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetTaskRecord {
    pub request_id: String,
    pub origin: String,
    pub origin_generation: String,
    pub target: String,
    pub op: String,
    pub object: String,
    pub sent_at_ms: i64,
    pub send_seq: u64,
    pub status: TaskStatus,
    pub detail: Option<String>,
    pub updated_at_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxTaskStatusRecord {
    pub request_id: String,
    pub target: String,
    pub op: String,
    pub object: String,
    pub sent_at_ms: i64,
    pub send_seq: u64,
    pub status: TaskStatus,
    pub detail: Option<String>,
    pub updated_at_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentAdmission {
    pub delivery_receipt: SignedDeliveryReceipt,
    pub task_status: TaskStatus,
    pub superseded_request_ids: Vec<String>,
    pub decrypted_payload: Vec<u8>,
}

pub fn validate_task_status_fields(
    receipt: &SignedTaskStatusReceipt,
) -> Result<(), DeliveryServeError> {
    if receipt.version != 1
        || receipt.request_id.is_empty()
        || receipt.request_id.len() > 128
        || receipt.origin.is_empty()
        || receipt.origin.len() > 128
        || receipt.origin_generation.is_empty()
        || receipt.origin_generation.len() > 128
        || receipt.target.is_empty()
        || receipt.target.len() > 128
        || receipt.origin == receipt.target
        || receipt.op.is_empty()
        || receipt.op.len() > 64
        || receipt.object.is_empty()
        || receipt.object.len() > 256
        || receipt.send_seq == 0
        || receipt.detail.as_deref().is_some_and(|d| d.len() > 512)
        || receipt.spki.len() > 4096
        || receipt.signature.len() > 8192
    {
        return Err(DeliveryServeError::Invalid("invalid task status receipt"));
    }
    Ok(())
}

/// Re-evaluate an intent payload locally against the target's actual state.
///
/// - Rejects any payload carrying a forwarded one-time `action_id` (via `deny_unknown_fields`).
/// - Checks idempotency by version, artifact digest, options, and actual installed state so
///   already-satisfied targets never perform a duplicate install.
/// - On `TargetPlatform::Android`, `install` and `upgrade` return `NeedsConfirmation` when
///   `user_confirmed == false`.
pub fn evaluate_intent_locally(
    raw_payload_json: &str,
    state: &LocalInstalledState,
    platform: TargetPlatform,
    user_confirmed: bool,
) -> Result<(IntentActionPayload, TaskStatus), Error> {
    let payload: IntentActionPayload = serde_json::from_str(raw_payload_json)
        .map_err(|_| Error::Invalid("invalid or non-re-evaluable intent payload".into()))?;
    if payload.op.is_empty() || payload.object.is_empty() {
        return Err(Error::Invalid("intent payload missing op or object".into()));
    }
    let status = match payload.op.as_str() {
        "uninstall" => {
            if !state.installed {
                TaskStatus::AlreadySatisfied
            } else {
                TaskStatus::Running
            }
        }
        "install" | "upgrade" => {
            let version_matches = payload.target_version.is_none()
                || state.installed_version == payload.target_version;
            let artifact_matches = payload.artifact_sha256.is_none()
                || state.installed_artifact_sha256 == payload.artifact_sha256;
            let options_match = state.installed_options == payload.options;
            if state.installed && version_matches && artifact_matches && options_match {
                TaskStatus::AlreadySatisfied
            } else if platform == TargetPlatform::Android && !user_confirmed {
                TaskStatus::NeedsConfirmation
            } else {
                TaskStatus::Running
            }
        }
        _ => TaskStatus::Running,
    };
    Ok((payload, status))
}

/// Ensure Item 6 & peer encryption key tables exist in `delivery.db`, migrating older schemas.
pub(super) fn ensure_intent_schema(db: &rusqlite::Connection) -> Result<(), Error> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS peer_enc_keys (
            peer_id TEXT PRIMARY KEY,
            x25519_pub TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS seq_digests (
            origin TEXT NOT NULL,
            origin_generation TEXT NOT NULL,
            send_seq INTEGER NOT NULL,
            content_hash TEXT NOT NULL,
            expires_at_unix INTEGER NOT NULL,
            PRIMARY KEY (origin, origin_generation, send_seq)
         );
         CREATE TABLE IF NOT EXISTS target_tasks (
            request_id TEXT PRIMARY KEY,
            origin TEXT NOT NULL,
            origin_generation TEXT NOT NULL,
            target TEXT NOT NULL,
            op TEXT NOT NULL,
            object TEXT NOT NULL,
            sent_at_ms INTEGER NOT NULL,
            send_seq INTEGER NOT NULL,
            status TEXT NOT NULL,
            detail TEXT,
            updated_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS target_tasks_scope_idx
            ON target_tasks(origin, origin_generation, target, op, object);
         CREATE TABLE IF NOT EXISTS outbox_task_status (
            origin TEXT NOT NULL,
            origin_generation TEXT NOT NULL,
            target TEXT NOT NULL,
            op TEXT NOT NULL,
            object TEXT NOT NULL,
            request_id TEXT NOT NULL,
            sent_at_ms INTEGER NOT NULL,
            send_seq INTEGER NOT NULL,
            status TEXT NOT NULL,
            detail TEXT,
            updated_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (origin, origin_generation, target, op, object)
         );
         CREATE TABLE IF NOT EXISTS cached_task_statuses (
            origin TEXT NOT NULL,
            target TEXT NOT NULL,
            request_id TEXT NOT NULL,
            sender_peer TEXT NOT NULL,
            status TEXT NOT NULL,
            status_rank INTEGER NOT NULL,
            verified INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL,
            receipt_json TEXT NOT NULL,
            PRIMARY KEY (origin, target, request_id)
         );
         CREATE INDEX IF NOT EXISTS cached_task_statuses_origin_idx
            ON cached_task_statuses(origin, expires_at_unix);",
    )
    .map_err(storage)?;

    // Migrate target_tasks if created before expires_at_unix existed.
    let target_has_exp: bool = {
        let mut stmt = db
            .prepare("PRAGMA table_info(target_tasks)")
            .map_err(storage)?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        cols.iter().any(|c| c == "expires_at_unix")
    };
    if !target_has_exp {
        db.execute(
            "ALTER TABLE target_tasks ADD COLUMN expires_at_unix INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(storage)?;
    }

    // Migrate outbox_task_status if created before expires_at_unix existed.
    let outbox_st_has_exp: bool = {
        let mut stmt = db
            .prepare("PRAGMA table_info(outbox_task_status)")
            .map_err(storage)?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        cols.iter().any(|c| c == "expires_at_unix")
    };
    if !outbox_st_has_exp {
        db.execute(
            "ALTER TABLE outbox_task_status ADD COLUMN expires_at_unix INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(storage)?;
    }

    // Migrate cached_task_statuses to (origin, target, request_id) key with a verified flag.
    // Cached bridge rows are transient, so older layouts are dropped and recreated.
    let cts_current: bool = {
        let mut stmt = db
            .prepare("PRAGMA table_info(cached_task_statuses)")
            .map_err(storage)?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        cols.iter().any(|c| c == "verified") && cols.iter().any(|c| c == "target")
    };
    if !cts_current {
        db.execute_batch(
            "DROP TABLE cached_task_statuses;
             CREATE TABLE cached_task_statuses (
            origin TEXT NOT NULL,
            target TEXT NOT NULL,
            request_id TEXT NOT NULL,
            sender_peer TEXT NOT NULL,
            status TEXT NOT NULL,
            status_rank INTEGER NOT NULL,
            verified INTEGER NOT NULL,
            updated_at_unix INTEGER NOT NULL,
            expires_at_unix INTEGER NOT NULL,
            receipt_json TEXT NOT NULL,
            PRIMARY KEY (origin, target, request_id)
         );
             CREATE INDEX IF NOT EXISTS cached_task_statuses_origin_idx
                ON cached_task_statuses(origin, expires_at_unix);",
        )
        .map_err(storage)?;
    }
    db.execute(
        "CREATE INDEX IF NOT EXISTS cached_task_statuses_sender_idx
         ON cached_task_statuses(sender_peer)",
        [],
    )
    .map_err(storage)?;
    Ok(())
}

pub(super) fn prune_intent_expired(
    tx: &rusqlite::Transaction<'_>,
    now_sec: i64,
    dedup_horizon: i64,
) -> Result<(usize, usize, usize, usize), Error> {
    let pruned_seq = tx
        .execute(
            "DELETE FROM seq_digests WHERE expires_at_unix <= ?1",
            params![dedup_horizon],
        )
        .map_err(storage)?;
    let pruned_statuses = tx
        .execute(
            "DELETE FROM cached_task_statuses WHERE expires_at_unix <= ?1",
            params![now_sec],
        )
        .map_err(storage)?;
    // Retention bound for target tasks: every task except a running one is pruned once its
    // effective deadline passes, so expired Admitted / NeedsConfirmation tasks cannot occupy the
    // 2048/512 caps forever. Running tasks are kept one extra maximum lifetime past expiry so
    // pruning never drops an in-flight task early. Legacy rows without a deadline fall back to
    // updated_at + default lifetime. Dedup of replays stays with received_deliveries.
    let pruned_tasks_a = tx
        .execute(
            "DELETE FROM target_tasks
             WHERE status != 'running'
               AND (CASE WHEN expires_at_unix > 0 THEN expires_at_unix
                         ELSE updated_at_unix + ?2 END) <= ?1",
            params![dedup_horizon, OFFLINE_DELIVERY_DEFAULT_TTL_SECS],
        )
        .map_err(storage)?;
    let pruned_tasks_b = tx
        .execute(
            "DELETE FROM target_tasks
             WHERE status = 'running'
               AND (CASE WHEN expires_at_unix > 0 THEN expires_at_unix
                         ELSE updated_at_unix + ?2 END) + ?2 <= ?1",
            params![dedup_horizon, OFFLINE_DELIVERY_DEFAULT_TTL_SECS],
        )
        .map_err(storage)?;
    let pruned_outbox_status = tx
        .execute(
            "DELETE FROM outbox_task_status
             WHERE expires_at_unix > 0 AND expires_at_unix <= ?1",
            params![now_sec],
        )
        .map_err(storage)?;
    Ok((
        pruned_seq,
        pruned_statuses,
        pruned_tasks_a + pruned_tasks_b,
        pruned_outbox_status,
    ))
}

pub fn peer_enc_pubkey(dir: &Path, peer_id: &str) -> Result<Option<String>, Error> {
    let db = open_db(dir)?;
    db.query_row(
        "SELECT x25519_pub FROM peer_enc_keys WHERE peer_id = ?1",
        params![peer_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(storage)
}

/// Bridge-side bounded, verified caching of a target's `SignedTaskStatusReceipt`
/// (strictly one latest row per `(origin, target, request_id)`; unverified never replaces verified).
pub fn cache_offline_task_status(
    dir: &Path,
    sender_peer: &str,
    receipt: &SignedTaskStatusReceipt,
    now_sec: i64,
) -> Result<(), DeliveryServeError> {
    validate_task_status_fields(receipt)?;
    if sender_peer.is_empty() || sender_peer.len() > 128 {
        return Err(DeliveryServeError::Invalid("invalid sender peer"));
    }
    #[cfg(target_os = "linux")]
    let verified = crypto_intent::verify_task_status_for_bridge(dir, sender_peer, receipt)?;
    #[cfg(not(target_os = "linux"))]
    let verified = false;

    let mut db = open_db(dir).map_err(|_| DeliveryServeError::Unavailable)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| DeliveryServeError::Unavailable)?;
    prune_expired(&tx, now_sec).map_err(|_| DeliveryServeError::Unavailable)?;

    let existing: Option<(i64, i64, bool)> = tx
        .query_row(
            "SELECT status_rank, updated_at_unix, verified FROM cached_task_statuses
             WHERE origin = ?1 AND target = ?2 AND request_id = ?3",
            params![receipt.origin, receipt.target, receipt.request_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
        )
        .optional()
        .map_err(|_| DeliveryServeError::Unavailable)?;

    let new_rank = receipt.status.rank() as i64;
    if let Some((old_rank, old_updated, old_verified)) = existing {
        // An unverified receipt never replaces a verified cached status.
        let blocked = old_verified && !verified;
        let not_newer = if verified && !old_verified {
            false
        } else {
            (new_rank, receipt.updated_at_unix) <= (old_rank, old_updated)
        };
        if blocked || not_newer {
            // Older or duplicate status for the same request_id: keep the newer row.
            tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
            return Ok(());
        }
    } else {
        // New request_id: enforce hard global, per-origin, and per-sender-peer limits.
        let total: i64 = tx
            .query_row("SELECT COUNT(*) FROM cached_task_statuses", [], |r| {
                r.get(0)
            })
            .map_err(|_| DeliveryServeError::Unavailable)?;
        let per_origin: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM cached_task_statuses WHERE origin = ?1",
                params![receipt.origin],
                |r| r.get(0),
            )
            .map_err(|_| DeliveryServeError::Unavailable)?;
        let per_sender: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM cached_task_statuses WHERE sender_peer = ?1",
                params![sender_peer],
                |r| r.get(0),
            )
            .map_err(|_| DeliveryServeError::Unavailable)?;
        if total as usize >= TASK_STATUS_CACHE_GLOBAL_CAPACITY
            || per_origin as usize >= TASK_STATUS_CACHE_PER_ORIGIN_CAPACITY
            || per_sender as usize >= TASK_STATUS_CACHE_PER_SENDER_CAPACITY
        {
            return Err(DeliveryServeError::Capacity);
        }
    }

    let receipt_json =
        serde_json::to_string(receipt).map_err(|_| DeliveryServeError::Unavailable)?;
    let expires_at = now_sec.saturating_add(OFFLINE_DELIVERY_DEFAULT_TTL_SECS);
    tx.execute(
        "INSERT OR REPLACE INTO cached_task_statuses
         (origin, target, request_id, sender_peer, status, status_rank, verified, updated_at_unix, expires_at_unix, receipt_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            receipt.origin,
            receipt.target,
            receipt.request_id,
            sender_peer,
            receipt.status.as_str(),
            new_rank,
            verified as i64,
            receipt.updated_at_unix,
            expires_at,
            receipt_json
        ],
    )
    .map_err(|_| DeliveryServeError::Unavailable)?;
    tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
    Ok(())
}

pub fn task_statuses_for_origin(
    dir: &Path,
    origin: &str,
    now_sec: i64,
) -> Result<Vec<SignedTaskStatusReceipt>, Error> {
    let mut db = open_db(dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    prune_expired(&tx, now_sec)?;
    let mut stmt = tx
        .prepare(
            "SELECT receipt_json FROM cached_task_statuses
             WHERE origin = ?1 ORDER BY updated_at_unix ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map(params![origin], |row| row.get::<_, String>(0))
        .map_err(storage)?;
    let mut out = Vec::new();
    for row in rows {
        let json = row.map_err(storage)?;
        if let Ok(r) = serde_json::from_str::<SignedTaskStatusReceipt>(&json) {
            out.push(r);
        }
    }
    drop(stmt);
    tx.commit().map_err(storage)?;
    Ok(out)
}

pub fn remove_cached_task_status(
    dir: &Path,
    request_id: &str,
    status: TaskStatus,
    updated_at_unix: i64,
) -> Result<(), Error> {
    let db = open_db(dir)?;
    db.execute(
        "DELETE FROM cached_task_statuses
         WHERE request_id = ?1 AND status = ?2 AND updated_at_unix = ?3",
        params![request_id, status.as_str(), updated_at_unix],
    )
    .map_err(storage)?;
    Ok(())
}

pub fn list_target_tasks(dir: &Path) -> Result<Vec<TargetTaskRecord>, Error> {
    let db = open_db(dir)?;
    let mut stmt = db
        .prepare(
            "SELECT request_id, origin, origin_generation, target, op, object,
                    sent_at_ms, send_seq, status, detail, updated_at_unix
             FROM target_tasks ORDER BY sent_at_ms ASC, send_seq ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| {
            let status_str: String = row.get(8)?;
            Ok(TargetTaskRecord {
                request_id: row.get(0)?,
                origin: row.get(1)?,
                origin_generation: row.get(2)?,
                target: row.get(3)?,
                op: row.get(4)?,
                object: row.get(5)?,
                sent_at_ms: row.get(6)?,
                send_seq: row.get::<_, i64>(7)? as u64,
                status: TaskStatus::from_str_value(&status_str).unwrap_or(TaskStatus::Admitted),
                detail: row.get(9)?,
                updated_at_unix: row.get(10)?,
            })
        })
        .map_err(storage)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(storage)?);
    }
    Ok(out)
}

pub fn list_outbox_task_statuses(dir: &Path) -> Result<Vec<OutboxTaskStatusRecord>, Error> {
    let db = open_db(dir)?;
    let mut stmt = db
        .prepare(
            "SELECT request_id, target, op, object, sent_at_ms, send_seq,
                    status, detail, updated_at_unix
             FROM outbox_task_status ORDER BY sent_at_ms ASC, send_seq ASC",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| {
            let status_str: String = row.get(6)?;
            Ok(OutboxTaskStatusRecord {
                request_id: row.get(0)?,
                target: row.get(1)?,
                op: row.get(2)?,
                object: row.get(3)?,
                sent_at_ms: row.get(4)?,
                send_seq: row.get::<_, i64>(5)? as u64,
                status: TaskStatus::from_str_value(&status_str).unwrap_or(TaskStatus::Admitted),
                detail: row.get(7)?,
                updated_at_unix: row.get(8)?,
            })
        })
        .map_err(storage)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(storage)?);
    }
    Ok(out)
}

fn envelope_content_hash(env: &DeliveryEnvelope) -> String {
    let canonical = serde_json::json!({
        "request_id": env.request_id,
        "target": env.target,
        "scope_key": env.scope_key,
        "payload": env.payload,
        "expires_at_unix": env.expires_at_unix,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

#[cfg(target_os = "linux")]
mod crypto_intent {
    use super::*;
    use aws_lc_rs::{
        aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN},
        agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, X25519},
        hkdf::{Salt, HKDF_SHA256},
        rand::{fill as random_fill, SystemRandom},
        signature::{ParsedPublicKey, ML_DSA_65},
    };
    use base64::{engine::general_purpose::STANDARD, Engine};
    use rustls::{sign::CertifiedKey, SignatureScheme};
    use sha2::{Digest, Sha256};
    use std::{fs, os::unix::fs::PermissionsExt};

    const SEAL_SALT: &[u8] = b"getter-delivery-seal-v2";
    const ENC_KEY_REL: &str = "etc/private-keys/node-x25519.key";
    const ENC_KEY_SIGNING_DOMAIN: &[u8] = b"getter-delivery-enc-key-v1";
    const TASK_STATUS_SIGNING_DOMAIN: &[u8] = b"getter-delivery-task-status-v1";

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SealedPayloadWire {
        v: u8,
        epk: String,
        n: String,
        ct: String,
    }

    fn load_or_create_x25519_key(dir: &Path) -> Result<PrivateKey, Error> {
        let path = dir.join(ENC_KEY_REL);
        if let Some(parent) = path.parent() {
            getter_core::private_dirs::create_dir_all(parent).map_err(storage)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let seed: [u8; 32] = if path.exists() {
            let bytes = fs::read(&path).map_err(storage)?;
            if bytes.len() != 32 {
                return Err(Error::Storage("corrupt x25519 node key".into()));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        } else {
            let mut arr = [0u8; 32];
            random_fill(&mut arr)
                .map_err(|_| Error::Storage("x25519 key generation failed".into()))?;
            fs::write(&path, arr).map_err(storage)?;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            arr
        };
        PrivateKey::from_private_key(&X25519, &seed)
            .map_err(|_| Error::Storage("invalid x25519 node key".into()))
    }

    /// Return this node's static X25519 public key (base64) for end-to-end offline payload sealing.
    pub fn local_delivery_enc_pubkey(dir: &Path) -> Result<String, Error> {
        let priv_key = load_or_create_x25519_key(dir)?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| Error::Storage("compute x25519 public key failed".into()))?;
        Ok(STANDARD.encode(pub_key.as_ref()))
    }

    fn enc_key_signing_message(ann: &SignedEncKeyAnnouncement) -> Result<Vec<u8>, Error> {
        let body = serde_json::json!({
            "version": ann.version,
            "node_id": ann.node_id,
            "x25519_pub": ann.x25519_pub,
        });
        let mut out = Vec::from(ENC_KEY_SIGNING_DOMAIN);
        out.push(0);
        serde_json::to_writer(&mut out, &body)
            .map_err(|e| Error::Storage(format!("encode enc key signing message: {e}")))?;
        Ok(out)
    }

    /// Sign this node's static X25519 public key with its ML-DSA-65 identity key.
    pub fn sign_local_enc_key(
        dir: &Path,
        key: &CertifiedKey,
    ) -> Result<SignedEncKeyAnnouncement, Error> {
        let (node_id, owner_key) = {
            let _guard = scheduling_lock(dir)?;
            let book = Book::active(dir)?.ok_or(pairing::Failure::BindingMismatch)?;
            (book.owner.id, book.owner.key)
        };
        let spki = key
            .key
            .public_key()
            .ok_or(pairing::Failure::IdentityMismatch)?;
        if Sha256::digest(spki.as_ref()).as_slice() != owner_key {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        let x25519_pub = local_delivery_enc_pubkey(dir)?;
        let mut ann = SignedEncKeyAnnouncement {
            version: 1,
            node_id,
            x25519_pub,
            spki: STANDARD.encode(spki.as_ref()),
            signature: String::new(),
        };
        let msg = enc_key_signing_message(&ann)?;
        let signer = key
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .ok_or(pairing::Failure::IdentityMismatch)?;
        let sig = signer
            .sign(&msg)
            .map_err(|_| Error::Storage("enc key signing failed".into()))?;
        ann.signature = STANDARD.encode(sig);
        Ok(ann)
    }

    /// Verify a peer's ML-DSA-65 signed X25519 public key against `Book` and persist it
    /// (bounded to `PEER_ENC_KEYS_CAPACITY`).
    pub fn verify_and_register_peer_enc_key(
        dir: &Path,
        expected_peer_id: &str,
        ann: &SignedEncKeyAnnouncement,
    ) -> Result<(), Error> {
        let invalid = || Error::Invalid("invalid peer encryption key announcement".into());
        if ann.version != 1
            || ann.node_id.is_empty()
            || ann.node_id.len() > 128
            || ann.node_id != expected_peer_id
            || ann.x25519_pub.is_empty()
            || ann.x25519_pub.len() > 128
            || ann.spki.len() > 4096
            || ann.signature.len() > 8192
        {
            return Err(invalid());
        }
        let pub_bytes = STANDARD.decode(&ann.x25519_pub).map_err(|_| invalid())?;
        if pub_bytes.len() != 32 {
            return Err(invalid());
        }
        let peer_key = {
            let _guard = scheduling_lock(dir)?;
            let (book, index) = Book::for_peer(dir, expected_peer_id)?;
            book.grants[index].peer.key
        };
        let spki = STANDARD.decode(&ann.spki).map_err(|_| invalid())?;
        if Sha256::digest(&spki).as_slice() != peer_key {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        let sig = STANDARD.decode(&ann.signature).map_err(|_| invalid())?;
        ParsedPublicKey::new(&ML_DSA_65, &spki)
            .map_err(|_| invalid())?
            .verify_sig(&enc_key_signing_message(ann)?, &sig)
            .map_err(|_| invalid())?;

        let mut db = open_db(dir)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM peer_enc_keys WHERE peer_id = ?1",
                params![expected_peer_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(storage)?
            .unwrap_or(false);
        if !exists {
            let count: i64 = tx
                .query_row("SELECT COUNT(*) FROM peer_enc_keys", [], |r| r.get(0))
                .map_err(storage)?;
            if count as usize >= PEER_ENC_KEYS_CAPACITY {
                return Err(Error::Invalid(
                    "peer encryption key capacity exhausted".into(),
                ));
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO peer_enc_keys (peer_id, x25519_pub) VALUES (?1, ?2)",
            params![expected_peer_id, ann.x25519_pub],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_aad_bound(
        origin: &str,
        target: &str,
        request_id: &str,
        scope_key: &str,
        sent_at_ms: i64,
        send_seq: u64,
        expires_at_unix: i64,
    ) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(
            "getter.delivery.seal.v2",
            origin,
            target,
            request_id,
            scope_key,
            sent_at_ms,
            send_seq,
            expires_at_unix,
        ))
        .map_err(storage)
    }

    fn derive_aes_key(shared: &[u8], aad: &[u8]) -> Result<LessSafeKey, Error> {
        let salt = Salt::new(HKDF_SHA256, SEAL_SALT);
        let prk = salt.extract(shared);
        let info = [aad];
        let okm = prk
            .expand(&info, HKDF_SHA256)
            .map_err(|_| Error::Storage("hkdf expand failed".into()))?;
        let mut key_bytes = [0u8; 32];
        okm.fill(&mut key_bytes)
            .map_err(|_| Error::Storage("hkdf fill failed".into()))?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| Error::Storage("aes key init failed".into()))?;
        Ok(LessSafeKey::new(unbound))
    }

    /// Seal an offline delivery payload for `target` using ephemeral X25519 + HKDF-SHA256 +
    /// AES-256-GCM, cryptographically bound to `(origin, target, request_id, scope_key,
    /// sent_at_ms, send_seq, expires_at_unix)`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_delivery_payload_bound(
        recipient_pubkey_b64: &str,
        origin: &str,
        target: &str,
        request_id: &str,
        scope_key: &str,
        sent_at_ms: i64,
        send_seq: u64,
        expires_at_unix: i64,
        plaintext: &[u8],
    ) -> Result<String, Error> {
        let recipient_pub = STANDARD
            .decode(recipient_pubkey_b64)
            .map_err(|_| Error::Invalid("invalid recipient x25519 public key".into()))?;
        if recipient_pub.len() != 32 {
            return Err(Error::Invalid("invalid recipient x25519 public key".into()));
        }
        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| Error::Storage("ephemeral x25519 failed".into()))?;
        let eph_pub = eph_priv
            .compute_public_key()
            .map_err(|_| Error::Storage("ephemeral pubkey failed".into()))?;
        let aad = seal_aad_bound(
            origin,
            target,
            request_id,
            scope_key,
            sent_at_ms,
            send_seq,
            expires_at_unix,
        )?;
        let aes_key = agreement::agree_ephemeral(
            eph_priv,
            UnparsedPublicKey::new(&X25519, &recipient_pub),
            Error::Invalid("x25519 key agreement failed".into()),
            |shared| derive_aes_key(shared, &aad),
        )?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        random_fill(&mut nonce_bytes)
            .map_err(|_| Error::Storage("nonce generation failed".into()))?;
        let mut buf = plaintext.to_vec();
        aes_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| Error::Storage("aes-gcm seal failed".into()))?;
        let wire = SealedPayloadWire {
            v: 1,
            epk: STANDARD.encode(eph_pub.as_ref()),
            n: STANDARD.encode(nonce_bytes),
            ct: STANDARD.encode(buf),
        };
        serde_json::to_string(&wire)
            .map_err(|e| Error::Storage(format!("encode sealed payload: {e}")))
    }

    /// Open a request-bound sealed delivery payload at `target` using the local static X25519 key.
    pub fn open_delivery_payload_bound(
        dir: &Path,
        env: &DeliveryEnvelope,
    ) -> Result<Vec<u8>, Error> {
        let invalid = || Error::Invalid("invalid sealed delivery payload".into());
        let wire: SealedPayloadWire = serde_json::from_str(&env.payload).map_err(|_| invalid())?;
        if wire.v != 1 {
            return Err(invalid());
        }
        let epk = STANDARD.decode(&wire.epk).map_err(|_| invalid())?;
        let nonce_raw = STANDARD.decode(&wire.n).map_err(|_| invalid())?;
        let mut ct = STANDARD.decode(&wire.ct).map_err(|_| invalid())?;
        if epk.len() != 32 || nonce_raw.len() != NONCE_LEN {
            return Err(invalid());
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&nonce_raw);
        let priv_key = load_or_create_x25519_key(dir)?;
        let aad = seal_aad_bound(
            &env.origin,
            &env.target,
            &env.request_id,
            &env.scope_key,
            env.sent_at_ms,
            env.send_seq,
            env.expires_at_unix,
        )?;
        let aes_key = agreement::agree(
            &priv_key,
            UnparsedPublicKey::new(&X25519, &epk),
            invalid(),
            |shared| derive_aes_key(shared, &aad),
        )?;
        let plain = aes_key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad),
                &mut ct,
            )
            .map_err(|_| invalid())?;
        Ok(plain.to_vec())
    }

    fn task_status_signing_message(r: &SignedTaskStatusReceipt) -> Result<Vec<u8>, Error> {
        let body = serde_json::json!({
            "version": r.version,
            "request_id": r.request_id,
            "origin": r.origin,
            "origin_generation": r.origin_generation,
            "target": r.target,
            "op": r.op,
            "object": r.object,
            "sent_at_ms": r.sent_at_ms,
            "send_seq": r.send_seq,
            "status": r.status.as_str(),
            "detail": r.detail,
            "updated_at_unix": r.updated_at_unix,
        });
        let mut out = Vec::from(TASK_STATUS_SIGNING_DOMAIN);
        out.push(0);
        serde_json::to_writer(&mut out, &body)
            .map_err(|e| Error::Storage(format!("encode task status signing message: {e}")))?;
        Ok(out)
    }

    /// Bridge-side verification of a target's `SignedTaskStatusReceipt` signature:
    /// - Always verifies if `receipt.target` is in this bridge's `Book`.
    /// - If `receipt.target == sender_peer` (direct hop from target), requires `target` to be
    ///   in `Book` and signature to match.
    ///
    /// Returns Ok(true) when the target signature was verified, Ok(false) when the bridge does
    /// not know the target's key (receipt stored as unverified).
    pub(super) fn verify_task_status_for_bridge(
        dir: &Path,
        sender_peer: &str,
        receipt: &SignedTaskStatusReceipt,
    ) -> Result<bool, DeliveryServeError> {
        let peer_key = {
            let _guard = scheduling_lock(dir).map_err(|_| DeliveryServeError::Unavailable)?;
            match Book::for_peer(dir, &receipt.target) {
                Ok((book, index)) => Some(book.grants[index].peer.key),
                Err(_) if receipt.target == sender_peer => return Err(DeliveryServeError::Denied),
                Err(_) => None,
            }
        };
        let Some(peer_key) = peer_key else {
            return Ok(false);
        };
        let spki = STANDARD
            .decode(&receipt.spki)
            .map_err(|_| DeliveryServeError::Invalid("invalid task status signature"))?;
        if Sha256::digest(&spki).as_slice() != peer_key {
            return Err(DeliveryServeError::Denied);
        }
        let sig = STANDARD
            .decode(&receipt.signature)
            .map_err(|_| DeliveryServeError::Invalid("invalid task status signature"))?;
        let msg = task_status_signing_message(receipt)
            .map_err(|_| DeliveryServeError::Invalid("invalid task status receipt"))?;
        ParsedPublicKey::new(&ML_DSA_65, &spki)
            .map_err(|_| DeliveryServeError::Invalid("invalid task status signature"))?
            .verify_sig(&msg, &sig)
            .map_err(|_| DeliveryServeError::Invalid("task status signature mismatch"))?;
        Ok(true)
    }

    /// Sign an ongoing task status receipt at the target with its ML-DSA-65 identity key.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_task_status_receipt(
        key: &CertifiedKey,
        request_id: &str,
        origin: &str,
        origin_generation: &str,
        target: &str,
        op: &str,
        object: &str,
        sent_at_ms: i64,
        send_seq: u64,
        status: TaskStatus,
        detail: Option<String>,
        updated_at_unix: i64,
    ) -> Result<SignedTaskStatusReceipt, Error> {
        let spki = key
            .key
            .public_key()
            .ok_or(pairing::Failure::IdentityMismatch)?;
        let mut receipt = SignedTaskStatusReceipt {
            version: 1,
            request_id: request_id.to_owned(),
            origin: origin.to_owned(),
            origin_generation: origin_generation.to_owned(),
            target: target.to_owned(),
            op: op.to_owned(),
            object: object.to_owned(),
            sent_at_ms,
            send_seq,
            status,
            detail,
            updated_at_unix,
            spki: STANDARD.encode(spki.as_ref()),
            signature: String::new(),
        };
        let msg = task_status_signing_message(&receipt)?;
        let signer = key
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .ok_or(pairing::Failure::IdentityMismatch)?;
        let sig = signer
            .sign(&msg)
            .map_err(|_| Error::Storage("task status signing failed".into()))?;
        receipt.signature = STANDARD.encode(sig);
        Ok(receipt)
    }

    /// Admit an intent envelope at the target with full Item 6 + Item 7 rules in ONE atomic transaction:
    /// 1. Authenticate origin (ML-DSA-65), authorize target `control` permission, and check reconfirmation state.
    /// 2. Validate routing, expiry (`min(env.expires_at_unix, sent_at_sec + policy.receiver_max_age_secs)`),
    ///    and future skew.
    /// 3. Decrypt & verify request-bound sealed payload.
    /// 4. Verify receiving generation / dedup-loss integrity (never silently re-arming a lost DB).
    /// 5. Single `IMMEDIATE` transaction: prune expired, re-check receiving generation, exact dedup
    ///    (`received_deliveries`; same ID different content rejected), exact sequence conflict check
    ///    (`seq_digests`; same seq different content rejected), hard global & per-origin caps (no early
    ///    eviction of live records), and atomic insert of `received_deliveries` + `seq_digests` + `target_tasks`
    ///    BEFORE returning for local evaluation.
    pub fn admit_intent_at_target(
        dir: &Path,
        key: &CertifiedKey,
        env: &DeliveryEnvelope,
        policy: DeliveryPolicy,
        now_sec: i64,
    ) -> Result<IntentAdmission, DeliveryServeError> {
        let (op, object) = parse_intent_scope(&env.scope_key)
            .ok_or(DeliveryServeError::Invalid("scope_key must be op:object"))?;
        if policy.receiver_max_age_secs <= 0 {
            return Err(DeliveryServeError::Invalid("invalid receiver max age"));
        }

        // 1. Origin identity, target permission, and reconfirmation state FIRST.
        let (book_receiving_gen, local_spki) =
            super::super::crypto::verify_target_origin_and_permission(dir, key, env)?;

        // 2. Expiry, future skew, and routing bounds.
        super::super::validate_envelope_routing(env, now_sec)?;
        let sent_at_sec = env.sent_at_ms / 1000;
        let receiver_deadline = sent_at_sec.saturating_add(policy.receiver_max_age_secs);
        let effective_deadline = env.expires_at_unix.min(receiver_deadline);
        if effective_deadline <= now_sec {
            return Err(DeliveryServeError::Expired);
        }
        if env.expires_at_unix
            > now_sec.saturating_add(
                policy.sender_ttl_secs.max(policy.receiver_max_age_secs) + DELIVERY_CLOCK_SKEW_SECS,
            )
        {
            return Err(DeliveryServeError::Invalid("delivery expiry exceeds limit"));
        }

        // 3. Mandatory sealed payload decryption bound to envelope metadata.
        let decrypted_payload = open_delivery_payload_bound(dir, env)
            .map_err(|_| DeliveryServeError::Invalid("invalid sealed delivery payload"))?;
        let payload_hash = super::super::crypto::delivery_content_fingerprint(env);
        let content_hash = envelope_content_hash(env);

        // 4. Verify target receiving generation & open DB (never re-arming a lost DB).
        let (mut db, target_generation) =
            super::super::crypto::open_target_db_for_admission(dir, book_receiving_gen)?;

        // 5. Single IMMEDIATE transaction: prune, re-check, exact dedup, hard caps, atomic registration.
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
            .map_err(|e| super::super::admission_generation_error(&e))?;
        if stored_gen != target_generation {
            return Err(DeliveryServeError::ReconfirmationRequired);
        }

        // Exact request-id deduplication (same ID with different content is rejected).
        let existing_delivery: Option<String> = tx
            .query_row(
                "SELECT payload_hash FROM received_deliveries
                 WHERE origin = ?1 AND origin_generation = ?2 AND request_id = ?3",
                params![env.origin, env.origin_generation, env.request_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| DeliveryServeError::Unavailable)?;
        if let Some(prev_hash) = existing_delivery {
            if prev_hash != payload_hash {
                return Err(DeliveryServeError::Invalid("delivery id conflict"));
            }
            let existing_task: Option<String> = tx
                .query_row(
                    "SELECT status FROM target_tasks WHERE request_id = ?1",
                    params![env.request_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| DeliveryServeError::Unavailable)?;
            let delivery_receipt = super::super::crypto::sign_target_delivery_receipt(
                key,
                &local_spki,
                env,
                &target_generation,
                super::super::DeliveryReceiptOutcome::Duplicate,
                now_sec,
            )?;
            tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
            return Ok(IntentAdmission {
                delivery_receipt,
                task_status: existing_task
                    .as_deref()
                    .and_then(TaskStatus::from_str_value)
                    .unwrap_or(TaskStatus::Admitted),
                superseded_request_ids: Vec::new(),
                decrypted_payload,
            });
        }

        // Exact same-sequence different-content conflict check within (origin, origin_generation, send_seq).
        let existing_seq_hash: Option<String> = tx
            .query_row(
                "SELECT content_hash FROM seq_digests
                 WHERE origin = ?1 AND origin_generation = ?2 AND send_seq = ?3",
                params![env.origin, env.origin_generation, env.send_seq as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| DeliveryServeError::Unavailable)?;
        if let Some(prev_hash) = existing_seq_hash.as_deref() {
            if prev_hash != content_hash {
                return Err(DeliveryServeError::Conflict);
            }
        }

        // Check ALL hard global & per-origin caps BEFORE any insert (full rejects new; never evict live rows).
        let recv_total: i64 = tx
            .query_row("SELECT COUNT(*) FROM received_deliveries", [], |r| r.get(0))
            .map_err(|_| DeliveryServeError::Unavailable)?;
        let recv_origin: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM received_deliveries WHERE origin = ?1",
                params![env.origin],
                |r| r.get(0),
            )
            .map_err(|_| DeliveryServeError::Unavailable)?;
        if recv_total as usize >= super::super::DELIVERY_RECEIVED_GLOBAL_CAPACITY
            || recv_origin as usize >= super::super::DELIVERY_RECEIVED_PER_ORIGIN_CAPACITY
        {
            return Err(DeliveryServeError::Capacity);
        }

        if existing_seq_hash.is_none() {
            let seq_total: i64 = tx
                .query_row("SELECT COUNT(*) FROM seq_digests", [], |r| r.get(0))
                .map_err(|_| DeliveryServeError::Unavailable)?;
            let seq_origin: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM seq_digests WHERE origin = ?1",
                    params![env.origin],
                    |r| r.get(0),
                )
                .map_err(|_| DeliveryServeError::Unavailable)?;
            if seq_total as usize >= SEQ_DIGESTS_GLOBAL_CAPACITY
                || seq_origin as usize >= SEQ_DIGESTS_PER_ORIGIN_CAPACITY
            {
                return Err(DeliveryServeError::Capacity);
            }
        }

        let tasks_total: i64 = tx
            .query_row("SELECT COUNT(*) FROM target_tasks", [], |r| r.get(0))
            .map_err(|_| DeliveryServeError::Unavailable)?;
        let tasks_origin: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM target_tasks WHERE origin = ?1",
                params![env.origin],
                |r| r.get(0),
            )
            .map_err(|_| DeliveryServeError::Unavailable)?;
        if tasks_total as usize >= TARGET_TASKS_GLOBAL_CAPACITY
            || tasks_origin as usize >= TARGET_TASKS_PER_ORIGIN_CAPACITY
        {
            return Err(DeliveryServeError::Capacity);
        }

        // Sign target delivery receipt and atomically register received_deliveries + seq_digests + target_tasks.
        let delivery_receipt = super::super::crypto::sign_target_delivery_receipt(
            key,
            &local_spki,
            env,
            &target_generation,
            super::super::DeliveryReceiptOutcome::Received,
            now_sec,
        )?;
        let receipt_json = serde_json::to_string(&delivery_receipt)
            .map_err(|_| DeliveryServeError::Unavailable)?;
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
                effective_deadline,
                receipt_json
            ],
        )
        .map_err(|_| DeliveryServeError::Unavailable)?;

        if existing_seq_hash.is_none() {
            tx.execute(
                "INSERT INTO seq_digests (origin, origin_generation, send_seq, content_hash, expires_at_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    env.origin,
                    env.origin_generation,
                    env.send_seq as i64,
                    content_hash,
                    effective_deadline
                ],
            )
            .map_err(|_| DeliveryServeError::Unavailable)?;
        }

        // Compare STRICTLY within (origin, origin_generation, target, op, object).
        // Never compare sent_at_ms across different origins or generations.
        let mut stmt = tx
            .prepare(
                "SELECT request_id, sent_at_ms, send_seq, status FROM target_tasks
                 WHERE origin = ?1 AND origin_generation = ?2 AND target = ?3
                   AND op = ?4 AND object = ?5",
            )
            .map_err(|_| DeliveryServeError::Unavailable)?;
        let rows: Vec<(String, i64, u64, String)> = stmt
            .query_map(
                params![env.origin, env.origin_generation, env.target, op, object],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)? as u64,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .map_err(|_| DeliveryServeError::Unavailable)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DeliveryServeError::Unavailable)?;
        drop(stmt);

        let incoming_ord = (env.sent_at_ms, env.send_seq);
        let mut superseded_ids = Vec::new();
        let mut incoming_is_stale = false;

        for (req_id, prev_ms, prev_seq, prev_status_str) in rows {
            let prev_ord = (prev_ms, prev_seq);
            let prev_status =
                TaskStatus::from_str_value(&prev_status_str).unwrap_or(TaskStatus::Admitted);
            if prev_ord > incoming_ord {
                incoming_is_stale = true;
            } else if prev_ord < incoming_ord && !prev_status.is_terminal() {
                tx.execute(
                    "UPDATE target_tasks SET status = 'superseded', updated_at_unix = ?1
                     WHERE request_id = ?2",
                    params![now_sec, req_id],
                )
                .map_err(|_| DeliveryServeError::Unavailable)?;
                superseded_ids.push(req_id);
            }
        }

        let initial_status = if incoming_is_stale {
            TaskStatus::Superseded
        } else {
            TaskStatus::Admitted
        };

        tx.execute(
            "INSERT INTO target_tasks
             (request_id, origin, origin_generation, target, op, object,
              sent_at_ms, send_seq, status, detail, updated_at_unix, expires_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11)",
            params![
                env.request_id,
                env.origin,
                env.origin_generation,
                env.target,
                op,
                object,
                env.sent_at_ms,
                env.send_seq as i64,
                initial_status.as_str(),
                now_sec,
                effective_deadline
            ],
        )
        .map_err(|_| DeliveryServeError::Unavailable)?;

        tx.commit().map_err(|_| DeliveryServeError::Unavailable)?;
        Ok(IntentAdmission {
            delivery_receipt,
            task_status: initial_status,
            superseded_request_ids: superseded_ids,
            decrypted_payload,
        })
    }

    /// Advance an already-admitted target task's status and emit a signed task status receipt.
    /// Expiry of the original delivery envelope NEVER interrupts an already-admitted task.
    pub fn advance_target_task_status(
        dir: &Path,
        key: &CertifiedKey,
        request_id: &str,
        new_status: TaskStatus,
        detail: Option<String>,
        now_sec: i64,
    ) -> Result<SignedTaskStatusReceipt, Error> {
        let mut db = open_db(dir)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let row: Option<(String, String, String, String, String, i64, i64)> = tx
            .query_row(
                "SELECT origin, origin_generation, target, op, object, sent_at_ms, send_seq
                 FROM target_tasks WHERE request_id = ?1",
                params![request_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(storage)?;
        let (origin, origin_generation, target, op, object, sent_at_ms, send_seq) =
            row.ok_or_else(|| Error::Invalid("unknown target task request_id".into()))?;
        // A delayed admission callback must not reopen a decided local review.
        let updated = tx
            .execute(
                "UPDATE target_tasks SET status = ?1, detail = ?2, updated_at_unix = ?3
                 WHERE request_id = ?4 AND (?1 NOT IN ('admitted','needs_confirmation','already_satisfied')
                     OR status = 'admitted')",
                params![new_status.as_str(), detail, now_sec, request_id],
            )
            .map_err(storage)?;
        if updated != 1 {
            return Err(Error::Invalid("target task already advanced".into()));
        }
        tx.commit().map_err(storage)?;
        sign_task_status_receipt(
            key,
            request_id,
            &origin,
            &origin_generation,
            &target,
            &op,
            &object,
            sent_at_ms,
            send_seq as u64,
            new_status,
            detail,
            now_sec,
        )
    }

    /// Verify a target's ML-DSA-65 signed task status receipt at the origin and persist it
    /// separately from delivery receipts (bounded to `OUTBOX_TASK_STATUS_CAPACITY`).
    ///
    /// Old receipts (older `(sent_at_ms, send_seq)` than the latest request in the same
    /// `(origin, origin_generation, target, op, object)`, or older status rank for the same
    /// `request_id`) return `Ok(false)` and NEVER overwrite newer requests or statuses.
    pub fn record_verified_task_status(
        dir: &Path,
        receipt: &SignedTaskStatusReceipt,
        now_sec: i64,
    ) -> Result<bool, Error> {
        let invalid = || Error::Invalid("invalid task status receipt".into());
        validate_task_status_fields(receipt).map_err(|_| invalid())?;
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
            .verify_sig(&task_status_signing_message(receipt)?, &sig)
            .map_err(|_| invalid())?;

        let mut db = open_db(dir)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        prune_expired(&tx, now_sec)?;

        let scope_key = intent_scope_key(&receipt.op, &receipt.object);
        let newest_outbox: Option<(i64, i64)> = tx
            .query_row(
                "SELECT sent_at_ms, send_seq FROM outbox
                 WHERE target = ?1 AND scope_key = ?2
                 ORDER BY sent_at_ms DESC, send_seq DESC LIMIT 1",
                params![receipt.target, scope_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)?;
        let incoming_ord = (receipt.sent_at_ms, receipt.send_seq);
        if let Some((out_ms, out_seq)) = newest_outbox {
            if incoming_ord < (out_ms, out_seq as u64) {
                tx.commit().map_err(storage)?;
                return Ok(false);
            }
        }

        let existing: Option<(String, i64, i64, String, i64)> = tx
            .query_row(
                "SELECT request_id, sent_at_ms, send_seq, status, updated_at_unix
                 FROM outbox_task_status
                 WHERE origin = ?1 AND origin_generation = ?2 AND target = ?3
                   AND op = ?4 AND object = ?5",
                params![
                    receipt.origin,
                    receipt.origin_generation,
                    receipt.target,
                    receipt.op,
                    receipt.object
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(storage)?;

        if let Some((prev_req, prev_ms, prev_seq, prev_status_str, prev_updated)) = existing {
            let prev_ord = (prev_ms, prev_seq as u64);
            if incoming_ord < prev_ord {
                tx.commit().map_err(storage)?;
                return Ok(false);
            }
            if incoming_ord == prev_ord && prev_req == receipt.request_id {
                let prev_status =
                    TaskStatus::from_str_value(&prev_status_str).unwrap_or(TaskStatus::Admitted);
                if receipt.status.rank() < prev_status.rank()
                    || (receipt.status.rank() == prev_status.rank()
                        && receipt.updated_at_unix <= prev_updated)
                {
                    tx.commit().map_err(storage)?;
                    return Ok(false);
                }
            }
        } else {
            let total: i64 = tx
                .query_row("SELECT COUNT(*) FROM outbox_task_status", [], |r| r.get(0))
                .map_err(storage)?;
            if total as usize >= OUTBOX_TASK_STATUS_CAPACITY {
                return Err(Error::Invalid(
                    "outbox task status capacity exhausted".into(),
                ));
            }
        }

        let expires_at = now_sec.saturating_add(OFFLINE_DELIVERY_DEFAULT_TTL_SECS);
        tx.execute(
            "INSERT OR REPLACE INTO outbox_task_status
             (origin, origin_generation, target, op, object, request_id,
              sent_at_ms, send_seq, status, detail, updated_at_unix, expires_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                receipt.origin,
                receipt.origin_generation,
                receipt.target,
                receipt.op,
                receipt.object,
                receipt.request_id,
                receipt.sent_at_ms,
                receipt.send_seq as i64,
                receipt.status.as_str(),
                receipt.detail,
                receipt.updated_at_unix,
                expires_at
            ],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(true)
    }
}

#[cfg(target_os = "linux")]
pub use crypto_intent::{
    admit_intent_at_target, advance_target_task_status, local_delivery_enc_pubkey,
    open_delivery_payload_bound, record_verified_task_status, seal_delivery_payload_bound,
    sign_local_enc_key, sign_task_status_receipt, verify_and_register_peer_enc_key,
};
