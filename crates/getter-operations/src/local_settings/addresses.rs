//! Per-device versioned, TTL-bounded, scope-propagated discovered peer addresses.
//!
//! Discovered addresses are verified against each peer's stored ML-DSA-65 public
//! key fingerprint and never overwrite, mutate, or replace manual addresses in
//! `grants.json` or `seeds.json`. Inbound ephemeral source ports are never saved.

use super::{
    atomic_write_safe,
    grants::{scheduling_lock, Book, Identity},
    identity_lock, pairing, parse_id, resolve_safe_path, seeds, storage, ConfigLock, Error,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(any(target_os = "linux", target_os = "android"))]
use aws_lc_rs::signature::{ParsedPublicKey, ML_DSA_65};
#[cfg(any(target_os = "linux", target_os = "android"))]
use base64::{engine::general_purpose::STANDARD, Engine as _};
#[cfg(any(target_os = "linux", target_os = "android"))]
use rustls::{sign::CertifiedKey, SignatureScheme};
#[cfg(any(target_os = "linux", target_os = "android"))]
use sha2::{Digest, Sha256};

const FILE: &str = "var/lib/getter/peer/discovered_addresses.json";
const LOCK: &str = "var/lib/getter/peer/.discovered_addresses.lock";
const LIMIT: u64 = 512 * 1024;

pub const MAX_DISCOVERED_ADDRESSES_PER_PEER: usize = 8;
pub const MAX_DISCOVERED_PEERS: usize = 256;
pub const DEFAULT_DISCOVERED_TTL_SECS: i64 = 900;
pub const MAX_DISCOVERED_TTL_SECS: i64 = 3600;

/// Propagation scope for discovered addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressScope {
    Loopback,
    Private,
    Global,
}

impl AddressScope {
    /// Classify a canonical `host:port` or `[ipv6]:port` endpoint into its
    /// network scope. Unspecified, broadcast, or multicast addresses return `None`.
    pub fn classify_address(addr: &str) -> Option<Self> {
        if let Ok(sock) = addr.parse::<SocketAddr>() {
            return Self::classify_ip(sock.ip());
        }
        let (host, port_str) = addr.rsplit_once(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 || host.is_empty() {
            return None;
        }
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Self::classify_ip(ip);
        }
        let lower = bare.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return Some(Self::Loopback);
        }
        if lower.ends_with(".local")
            || lower.ends_with(".internal")
            || lower.ends_with(".lan")
            || lower.ends_with(".home.arpa")
            || lower.ends_with(".ts.net")
        {
            return Some(Self::Private);
        }
        Some(Self::Global)
    }

    fn classify_ip(ip: IpAddr) -> Option<Self> {
        match ip {
            IpAddr::V4(v4) => Self::classify_v4(v4),
            IpAddr::V6(v6) => Self::classify_v6(v6),
        }
    }

    fn classify_v4(ip: Ipv4Addr) -> Option<Self> {
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return None;
        }
        if ip.is_loopback() {
            return Some(Self::Loopback);
        }
        let octets = ip.octets();
        let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
        if ip.is_private() || ip.is_link_local() || is_cgnat {
            return Some(Self::Private);
        }
        Some(Self::Global)
    }

    fn classify_v6(ip: Ipv6Addr) -> Option<Self> {
        if ip.is_unspecified() || ip.is_multicast() {
            return None;
        }
        if ip.is_loopback() {
            return Some(Self::Loopback);
        }
        let seg0 = ip.segments()[0];
        let is_ula = (seg0 & 0xfe00) == 0xfc00;
        let is_link_local = (seg0 & 0xffc0) == 0xfe80;
        if is_ula || is_link_local {
            return Some(Self::Private);
        }
        Some(Self::Global)
    }

    /// Whether an address with this scope may be propagated to a peer in `target_scope`.
    pub fn allows_propagation_to(self, target_scope: Self) -> bool {
        match self {
            Self::Loopback => matches!(target_scope, Self::Loopback),
            Self::Private => matches!(target_scope, Self::Loopback | Self::Private),
            Self::Global => true,
        }
    }
}

/// Unsigned per-device address announcement payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressAnnouncement {
    pub peer_id: String,
    pub peer_fingerprint: String,
    pub revision: u64,
    pub expires_at_unix: i64,
    pub scope: AddressScope,
    pub addresses: Vec<String>,
}

impl AddressAnnouncement {
    pub fn validate(&self, now_unix: i64) -> Result<(), Error> {
        if parse_id(&self.peer_id)?.to_string() != self.peer_id {
            return Err(Error::Invalid("invalid peer_id in address announcement".into()));
        }
        if !pairing::valid_digest(&self.peer_fingerprint) {
            return Err(Error::Invalid(
                "invalid peer_fingerprint in address announcement".into(),
            ));
        }
        if self.revision == 0 {
            return Err(Error::Invalid(
                "address announcement revision must be positive".into(),
            ));
        }
        if self.expires_at_unix <= now_unix
            || self.expires_at_unix > now_unix.saturating_add(MAX_DISCOVERED_TTL_SECS)
        {
            return Err(Error::Invalid(
                "address announcement expired or exceeds maximum TTL".into(),
            ));
        }
        if self.addresses.len() > MAX_DISCOVERED_ADDRESSES_PER_PEER {
            return Err(Error::Invalid(
                "too many discovered addresses for one peer".into(),
            ));
        }
        let mut seen = HashSet::new();
        for raw in &self.addresses {
            let Some(canonical) = seeds::address(raw) else {
                return Err(Error::Invalid("invalid discovered peer address".into()));
            };
            if canonical != *raw || !seen.insert(raw.as_str()) {
                return Err(Error::Invalid(
                    "non-canonical or duplicate discovered peer address".into(),
                ));
            }
            if AddressScope::classify_address(raw) != Some(self.scope) {
                return Err(Error::Invalid(
                    "discovered address does not match declared scope".into(),
                ));
            }
        }
        Ok(())
    }
}

/// ML-DSA-65 signed address announcement, verifiable against the peer's paired key
/// whether received directly or propagated via a neighbor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAddressAnnouncement {
    pub announcement: AddressAnnouncement,
    pub spki: String,
    pub signature: String,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn signing_message(announcement: &AddressAnnouncement) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(&("getter.peer.addresses.v1", announcement)).map_err(storage)
}

impl SignedAddressAnnouncement {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn sign(
        announcement: AddressAnnouncement,
        key: &CertifiedKey,
        now_unix: i64,
    ) -> Result<Self, Error> {
        announcement.validate(now_unix)?;
        let spki = key
            .key
            .public_key()
            .ok_or(pairing::Failure::IdentityMismatch)?;
        let expected_fp = pairing::fingerprint(&Sha256::digest(spki.as_ref()).into());
        if announcement.peer_fingerprint != expected_fp {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        let signature = key
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .ok_or(pairing::Failure::IdentityMismatch)?
            .sign(&signing_message(&announcement)?)
            .map_err(storage)?;
        Ok(Self {
            announcement,
            spki: STANDARD.encode(spki),
            signature: STANDARD.encode(signature),
        })
    }

    pub fn verify(
        &self,
        expected_peer_id: &str,
        expected_peer_key: &[u8; 32],
        now_unix: i64,
    ) -> Result<(), Error> {
        self.announcement.validate(now_unix)?;
        if self.announcement.peer_id != expected_peer_id
            || self.announcement.peer_fingerprint != pairing::fingerprint(expected_peer_key)
        {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.spki.len() > 4096 || self.signature.len() > 8192 {
                return Err(Error::Invalid("oversized address proof".into()));
            }
            let spki = STANDARD
                .decode(&self.spki)
                .map_err(|_| Error::Invalid("invalid address spki".into()))?;
            if Sha256::digest(&spki).as_slice() != expected_peer_key {
                return Err(pairing::Failure::IdentityMismatch.into());
            }
            let sig = STANDARD
                .decode(&self.signature)
                .map_err(|_| Error::Invalid("invalid address signature".into()))?;
            ParsedPublicKey::new(&ML_DSA_65, spki)
                .map_err(|_| Error::Invalid("invalid address public key".into()))?
                .verify_sig(&signing_message(&self.announcement)?, &sig)
                .map_err(|_| Error::Invalid("address announcement signature mismatch".into()))?;
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (&self.spki, &self.signature);
            Err(pairing::Failure::IdentityMismatch.into())
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    owner_id: String,
    generation: String,
    entries: Vec<SignedAddressAnnouncement>,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

fn store_lock(dir: &Path) -> Result<ConfigLock, Error> {
    let path = resolve_safe_path(dir, LOCK).map_err(|e| storage(e.message()))?;
    ConfigLock::acquire(path).map_err(storage)
}

fn read_store(dir: &Path) -> Result<Option<Store>, Error> {
    let path = resolve_safe_path(dir, FILE).map_err(|e| storage(e.message()))?;
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(storage(e)),
        Ok(meta) if !meta.is_file() || meta.len() > LIMIT => {
            return Err(storage("invalid discovered address store"));
        }
        Ok(_) => {}
    }
    let text = fs::read_to_string(&path).map_err(storage)?;
    serde_json::from_str(&text).map(Some).map_err(storage)
}

fn write_store(dir: &Path, store: &Store) -> Result<(), Error> {
    let text = serde_json::to_string(store).map_err(storage)?;
    if text.len() as u64 > LIMIT {
        return Err(storage("discovered address store exceeds size limit"));
    }
    atomic_write_safe(dir, FILE, &text).map_err(|e| storage(e.message()))
}

fn valid_store_for_book(dir: &Path, book: &Book, now: i64) -> Result<Store, Error> {
    let mut store = match read_store(dir) {
        Ok(Some(store)) if store.owner_id == book.owner.id && store.generation == book.generation => {
            store
        }
        _ => Store {
            owner_id: book.owner.id.clone(),
            generation: book.generation.clone(),
            entries: Vec::new(),
        },
    };
    store.entries.retain(|entry| {
        book.grants
            .iter()
            .find(|g| g.peer.id == entry.announcement.peer_id)
            .is_some_and(|grant| entry.verify(&grant.peer.id, &grant.peer.key, now).is_ok())
    });
    Ok(store)
}

/// Record one verified announcement strictly (returning an error if invalid,
/// unpaired, mismatched key, expired, or conflicting at the same revision).
/// Returns `Ok(true)` if stored/updated, `Ok(false)` if stale or identical.
pub fn record_announcement(
    dir: &Path,
    signed: &SignedAddressAnnouncement,
    now: i64,
) -> Result<bool, Error> {
    let _id_guard = scheduling_lock(dir)?;
    let Some(book) = Book::active(dir)? else {
        return Err(pairing::Failure::BindingMismatch.into());
    };
    let grant = book
        .grants
        .iter()
        .find(|g| g.peer.id == signed.announcement.peer_id)
        .ok_or(pairing::Failure::BindingMismatch)?;
    signed.verify(&grant.peer.id, &grant.peer.key, now)?;

    let _store_guard = store_lock(dir)?;
    let mut store = valid_store_for_book(dir, &book, now)?;
    if let Some(existing) = store
        .entries
        .iter_mut()
        .find(|e| e.announcement.peer_id == signed.announcement.peer_id)
    {
        if signed.announcement.revision < existing.announcement.revision {
            return Ok(false);
        }
        if signed.announcement.revision == existing.announcement.revision {
            if existing.announcement == signed.announcement {
                return Ok(false);
            }
            return Err(Error::Invalid(
                "conflicting address announcement for same revision".into(),
            ));
        }
        *existing = signed.clone();
    } else {
        if store.entries.len() >= MAX_DISCOVERED_PEERS {
            return Err(Error::Invalid("discovered peer address quota reached".into()));
        }
        store.entries.push(signed.clone());
    }
    write_store(dir, &store)?;
    Ok(true)
}

/// Best-effort batch ingestion of announcements from an authenticated peer:
/// skips unpaired, invalid, expired, or conflicting entries individually and
/// atomically persists all valid newer announcements.
pub fn record_announcements(
    dir: &Path,
    announcements: &[SignedAddressAnnouncement],
    now: i64,
) -> Result<usize, Error> {
    if announcements.is_empty() {
        return Ok(0);
    }
    let _id_guard = scheduling_lock(dir)?;
    let Some(book) = Book::active(dir)? else {
        return Ok(0);
    };
    let _store_guard = store_lock(dir)?;
    let mut store = valid_store_for_book(dir, &book, now)?;
    let mut updated = 0usize;
    for signed in announcements {
        let Some(grant) = book
            .grants
            .iter()
            .find(|g| g.peer.id == signed.announcement.peer_id)
        else {
            continue;
        };
        if signed.verify(&grant.peer.id, &grant.peer.key, now).is_err() {
            continue;
        }
        if let Some(existing) = store
            .entries
            .iter_mut()
            .find(|e| e.announcement.peer_id == signed.announcement.peer_id)
        {
            if signed.announcement.revision <= existing.announcement.revision {
                continue;
            }
            *existing = signed.clone();
            updated += 1;
        } else if store.entries.len() < MAX_DISCOVERED_PEERS {
            store.entries.push(signed.clone());
            updated += 1;
        }
    }
    if updated > 0 {
        write_store(dir, &store)?;
    }
    Ok(updated)
}

/// Return valid, unexpired, key-verified discovered addresses for a bound grant.
/// Caller already holds `scheduling_lock(dir)`. Never fails manual fallback on
/// missing/corrupt discovered cache.
pub(super) fn active_for_grant(
    dir: &Path,
    generation: &str,
    owner: &Identity,
    peer: &Identity,
    now: i64,
) -> Vec<String> {
    let Ok(Some(store)) = read_store(dir) else {
        return Vec::new();
    };
    if store.owner_id != owner.id || store.generation != generation {
        return Vec::new();
    }
    let Some(entry) = store
        .entries
        .into_iter()
        .find(|e| e.announcement.peer_id == peer.id)
    else {
        return Vec::new();
    };
    if entry.verify(&peer.id, &peer.key, now).is_err() {
        return Vec::new();
    }
    entry.announcement.addresses
}

/// Read the current valid, unexpired discovered address announcement for `peer_id`.
pub fn active_for_peer(
    dir: &Path,
    peer_id: &str,
    now: i64,
) -> Result<Option<AddressAnnouncement>, Error> {
    let id = parse_id(peer_id)?.to_string();
    let _id_guard = identity_lock(dir)?;
    let Some(book) = Book::active(dir)? else {
        return Ok(None);
    };
    let Some(grant) = book.grants.iter().find(|g| g.peer.id == id) else {
        return Ok(None);
    };
    let Ok(Some(store)) = read_store(dir) else {
        return Ok(None);
    };
    if store.owner_id != book.owner.id || store.generation != book.generation {
        return Ok(None);
    }
    let Some(entry) = store
        .entries
        .into_iter()
        .find(|e| e.announcement.peer_id == id)
    else {
        return Ok(None);
    };
    if entry.verify(&grant.peer.id, &grant.peer.key, now).is_err() {
        return Ok(None);
    }
    Ok(Some(entry.announcement))
}

/// Return valid, unexpired, key-verified signed announcements eligible to propagate
/// to `recipient_peer_id` under `target_scope`. Never echoes `recipient_peer_id`
/// back to itself.
pub fn propagatable_announcements(
    dir: &Path,
    recipient_peer_id: &str,
    target_scope: AddressScope,
    now: i64,
) -> Result<Vec<SignedAddressAnnouncement>, Error> {
    let _id_guard = scheduling_lock(dir)?;
    let Some(book) = Book::active(dir)? else {
        return Ok(Vec::new());
    };
    let store = valid_store_for_book(dir, &book, now)?;
    Ok(store
        .entries
        .into_iter()
        .filter(|entry| {
            entry.announcement.peer_id != recipient_peer_id
                && entry.announcement.scope.allows_propagation_to(target_scope)
        })
        .collect())
}

/// Best-effort prune of discovered addresses for an unpaired peer.
pub(super) fn prune_for_peer(dir: &Path, peer_id: &str) {
    let Ok(_store_guard) = store_lock(dir) else {
        return;
    };
    let Ok(Some(mut store)) = read_store(dir) else {
        return;
    };
    let before = store.entries.len();
    store
        .entries
        .retain(|e| e.announcement.peer_id != peer_id);
    if store.entries.len() != before {
        let _ = write_store(dir, &store);
    }
}
