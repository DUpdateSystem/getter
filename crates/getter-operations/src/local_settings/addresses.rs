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
const REVISION_FILE: &str = "var/lib/getter/peer/local_address_revision.json";
const LOCK: &str = "var/lib/getter/peer/.discovered_addresses.lock";
const LIMIT: u64 = 512 * 1024;
const REVISION_LIMIT: u64 = 4096;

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
        let trimmed = lower.strip_suffix('.').unwrap_or(&lower);
        if trimmed.is_empty() {
            return None;
        }
        if trimmed == "localhost" || trimmed.ends_with(".localhost") {
            return Some(Self::Loopback);
        }
        if !trimmed.contains('.')
            || trimmed.ends_with(".local")
            || trimmed.ends_with(".internal")
            || trimmed.ends_with(".lan")
            || trimmed.ends_with(".home.arpa")
            || trimmed.ends_with(".ts.net")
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
        let [a, b, c, _d] = ip.octets();
        // Reject non-routable / special-use IPv4 ranges:
        // - 0.0.0.0/8 ("this network" / unspecified)
        // - 169.254.0.0/16 (link-local / cloud metadata)
        // - 192.0.0.0/24 (IETF protocol assignments)
        // - 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (TEST-NET-1/2/3)
        // - 198.18.0.0/15 (benchmarking)
        // - 224.0.0.0/4 (multicast)
        // - 240.0.0.0/4 (reserved / broadcast 255.255.255.255)
        let is_this_net = a == 0;
        let is_ietf = a == 192 && b == 0 && c == 0;
        let is_doc = (a == 192 && b == 0 && c == 2)
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113);
        let is_bench = a == 198 && (b & 0xfe) == 18;
        let is_reserved = a >= 240;
        if is_this_net
            || ip.is_link_local()
            || ip.is_broadcast()
            || ip.is_multicast()
            || is_ietf
            || is_doc
            || is_bench
            || is_reserved
        {
            return None;
        }
        if ip.is_loopback() {
            return Some(Self::Loopback);
        }
        let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
        if ip.is_private() || is_cgnat {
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
        // 1. IPv4-mapped IPv6 (::ffff:0:0/96): delegate to IPv4 classification.
        if let Some(v4) = ip.to_ipv4_mapped() {
            return Self::classify_v4(v4);
        }
        let seg = ip.segments();
        // 2. Deprecated IPv4-compatible IPv6 (::/96, excluding :: and ::1): reject.
        if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
            return None;
        }
        // 3. NAT64 well-known prefix (64:ff9b::/96): classify embedded IPv4.
        if seg[0] == 0x0064
            && seg[1] == 0xff9b
            && seg[2] == 0
            && seg[3] == 0
            && seg[4] == 0
            && seg[5] == 0
        {
            let v4 = Ipv4Addr::new(
                (seg[6] >> 8) as u8,
                seg[6] as u8,
                (seg[7] >> 8) as u8,
                seg[7] as u8,
            );
            return Self::classify_v4(v4);
        }
        // 4. NAT64 local-use prefix (64:ff9b:1::/48): prefix length is local to the translator
        // (RFC 6052 allows /32..=/96), so embedded IPv4 cannot be decoded unambiguously across peers.
        if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
            return None;
        }
        // 5. 6to4 (2002::/16): classify embedded IPv4 in segments 1..=2.
        if seg[0] == 0x2002 {
            let v4 = Ipv4Addr::new(
                (seg[1] >> 8) as u8,
                seg[1] as u8,
                (seg[2] >> 8) as u8,
                seg[2] as u8,
            );
            return Self::classify_v4(v4);
        }
        // 6. Reject non-routable / special-use IPv6 ranges:
        // - 100::/64 (discard-only, RFC 6666)
        // - 2001:0000::/32 (Teredo)
        // - 2001:2::/48 (benchmarking, RFC 5180)
        // - 2001:10::/28 & 2001:20::/28 (ORCHID / ORCHIDv2)
        // - 2001:db8::/32 (documentation, RFC 3849)
        // - fe80::/10 (link-local)
        // - fec0::/10 (deprecated site-local)
        let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
        let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
        let is_bench = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000;
        let is_orchid =
            seg[0] == 0x2001 && ((seg[1] & 0xfff0) == 0x0010 || (seg[1] & 0xfff0) == 0x0020);
        let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
        let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
        let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
        if is_discard
            || is_teredo
            || is_bench
            || is_orchid
            || is_doc
            || is_link_local
            || is_site_local
        {
            return None;
        }
        // Unique Local Address (fc00::/7) -> Private.
        if (seg[0] & 0xfe00) == 0xfc00 {
            return Some(Self::Private);
        }
        // Global unicast (2000::/3) -> Global; reject unassigned space outside 2000::/3.
        if (seg[0] & 0xe000) == 0x2000 {
            return Some(Self::Global);
        }
        None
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
            return Err(Error::Invalid(
                "invalid peer_id in address announcement".into(),
            ));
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<String>,
    signed: SignedAddressAnnouncement,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    owner_id: String,
    generation: String,
    entries: Vec<StoredEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRevisionStore {
    owner_id: String,
    revision: u64,
}

/// Allocate and durably persist the next monotonic local address-announcement
/// revision for the current node identity so restarts never advertise a stale
/// revision that peers would ignore.
pub fn allocate_local_revision(dir: &Path) -> Result<u64, Error> {
    let owner_id = super::local_node_id(dir)?.to_string();
    let _store_guard = store_lock(dir)?;
    let path = resolve_safe_path(dir, REVISION_FILE).map_err(|e| storage(e.message()))?;
    let current = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(storage(e)),
        Ok(meta) if !meta.is_file() || meta.len() > REVISION_LIMIT => {
            return Err(storage("invalid local address revision store"));
        }
        Ok(_) => {
            let text = fs::read_to_string(&path).map_err(storage)?;
            let parsed: LocalRevisionStore = serde_json::from_str(&text).map_err(storage)?;
            if parsed.owner_id == owner_id {
                parsed.revision
            } else {
                0
            }
        }
    };
    let next = current
        .checked_add(1)
        .ok_or_else(|| Error::Invalid("local address revision overflow".into()))?;
    let text = serde_json::to_string(&LocalRevisionStore {
        owner_id,
        revision: next,
    })
    .map_err(storage)?;
    atomic_write_safe(dir, REVISION_FILE, &text).map_err(|e| storage(e.message()))?;
    Ok(next)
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
        Ok(Some(store))
            if store.owner_id == book.owner.id && store.generation == book.generation =>
        {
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
            .find(|g| g.peer.id == entry.signed.announcement.peer_id)
            .is_some_and(|grant| {
                entry.binding == grant.peer.binding
                    && entry
                        .signed
                        .verify(&grant.peer.id, &grant.peer.key, now)
                        .is_ok()
            })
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
        .find(|e| e.signed.announcement.peer_id == signed.announcement.peer_id)
    {
        if signed.announcement.revision < existing.signed.announcement.revision {
            return Ok(false);
        }
        if signed.announcement.revision == existing.signed.announcement.revision {
            if existing.signed.announcement == signed.announcement {
                return Ok(false);
            }
            return Err(Error::Invalid(
                "conflicting address announcement for same revision".into(),
            ));
        }
        existing.binding = grant.peer.binding.clone();
        existing.signed = signed.clone();
    } else {
        if store.entries.len() >= MAX_DISCOVERED_PEERS {
            return Err(Error::Invalid(
                "discovered peer address quota reached".into(),
            ));
        }
        store.entries.push(StoredEntry {
            binding: grant.peer.binding.clone(),
            signed: signed.clone(),
        });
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
            .find(|e| e.signed.announcement.peer_id == signed.announcement.peer_id)
        {
            if signed.announcement.revision <= existing.signed.announcement.revision {
                continue;
            }
            existing.binding = grant.peer.binding.clone();
            existing.signed = signed.clone();
            updated += 1;
        } else if store.entries.len() < MAX_DISCOVERED_PEERS {
            store.entries.push(StoredEntry {
                binding: grant.peer.binding.clone(),
                signed: signed.clone(),
            });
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
        .find(|e| e.signed.announcement.peer_id == peer.id)
    else {
        return Vec::new();
    };
    if entry.binding != peer.binding || entry.signed.verify(&peer.id, &peer.key, now).is_err() {
        return Vec::new();
    }
    entry.signed.announcement.addresses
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
        .find(|e| e.signed.announcement.peer_id == id)
    else {
        return Ok(None);
    };
    if entry.binding != grant.peer.binding
        || entry
            .signed
            .verify(&grant.peer.id, &grant.peer.key, now)
            .is_err()
    {
        return Ok(None);
    }
    Ok(Some(entry.signed.announcement))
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
            entry.signed.announcement.peer_id != recipient_peer_id
                && entry
                    .signed
                    .announcement
                    .scope
                    .allows_propagation_to(target_scope)
        })
        .map(|entry| entry.signed)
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
        .retain(|e| e.signed.announcement.peer_id != peer_id);
    if store.entries.len() != before {
        let _ = write_store(dir, &store);
    }
}
