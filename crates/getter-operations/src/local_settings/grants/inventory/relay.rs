//! End-to-end authenticated and encrypted relay requests for inventory reads.
//!
//! A bridge forwards `RelayRequest` using only hop-by-hop routing metadata
//! (`target`, `expires_at_unix`, `hops_left`, `path`) without subscribing,
//! without `cache`/`forward` grants, and without judging endpoint permissions.
//! The target authenticates `origin` end to end against its own paired key book,
//! enforces replay protection, authorizes `origin` (never the bridge), and seals
//! the response for `origin` using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM
//! + ML-DSA-65 so the bridge never sees plaintext.

use super::Error;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Mutex};

/// Maximum relay hops a request may still traverse, including the final target.
pub const RELAY_MAX_HOPS: u8 = 4;
pub const RELAY_MAX_PATH: usize = 8;
/// Default expiry for online relayed inventory reads (seconds).
pub const RELAY_ONLINE_DEFAULT_TTL_SECS: i64 = 60;
/// Maximum accepted lifetime for online relayed inventory reads (seconds).
/// Keeps replay-cache occupancy short so normal syncing cannot exhaust the per-origin quota.
pub const RELAY_ONLINE_MAX_LIFETIME_SECS: i64 = 300;
/// Modest sender-ahead clock skew tolerance accepted at the TTL cap by bridges and targets.
pub const RELAY_CLOCK_SKEW_SECS: i64 = 60;
/// Relays never extend an offline item past this horizon (sender and receiver limits stay separate).
pub const RELAY_MAX_LIFETIME_SECS: i64 = 3 * 24 * 60 * 60;
const RELAY_REPLAY_CAPACITY: usize = 4096;
/// One origin cannot exhaust the shared replay cache for every other origin.
const RELAY_REPLAY_PER_ORIGIN: usize = 1024;
#[cfg(target_os = "linux")]
const RELAY_MAX_CIPHERTEXT_BYTES: usize = 64 * 1024 + 16;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelayOp {
    InventoryHead,
    StatusGet,
}

/// End-to-end authenticated relay request.
///
/// `hops_left` and `path` are hop-by-hop routing fields. All other fields are
/// covered by `origin`'s ML-DSA-65 signature and verified end to end by `target`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRequest {
    pub origin: String,
    pub target: String,
    pub nonce: String,
    pub expires_at_unix: i64,
    pub hops_left: u8,
    #[serde(default)]
    pub path: Vec<String>,
    pub op: RelayOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<String>,
    pub ephemeral_pubkey: String,
    pub spki: String,
    pub signature: String,
}

/// End-to-end authenticated and encrypted reply from `target` to `origin`.
/// Bridges forward this opaque envelope without access to plaintext.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRelayReply {
    pub version: u8,
    pub origin: String,
    pub target: String,
    pub nonce: String,
    pub ephemeral_pubkey: String,
    pub aead_nonce: String,
    pub ciphertext: String,
    pub spki: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayServeError {
    Invalid(&'static str),
    Replay,
    Capacity,
    Denied,
    Unavailable,
}

/// Bounded in-memory replay cache keyed by verified `(origin, nonce)` until expiry.
#[derive(Default)]
pub struct RelayReplayCache {
    seen: Mutex<HashMap<(String, String), i64>>,
}

impl RelayReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(
        &self,
        origin: &str,
        nonce: &str,
        expires_at_unix: i64,
        now: i64,
    ) -> Result<(), RelayServeError> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.retain(|_, exp| *exp > now);
        let key = (origin.to_owned(), nonce.to_owned());
        if seen.contains_key(&key) {
            return Err(RelayServeError::Replay);
        }
        if seen.len() >= RELAY_REPLAY_CAPACITY
            || seen.keys().filter(|(o, _)| o == origin).count() >= RELAY_REPLAY_PER_ORIGIN
        {
            return Err(RelayServeError::Capacity);
        }
        seen.insert(key, expires_at_unix);
        Ok(())
    }
}

pub fn valid_relay_nonce(nonce: &str) -> bool {
    (32..=64).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(target_os = "linux")]
mod crypto {
    use super::*;
    use crate::local_settings::grants::inventory::{
        pairing, permits_copy, proof, scheduling_lock, storage, valid_digest, Book, Identity,
        InventoryRuntime,
    };
    use aws_lc_rs::{
        aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN},
        agreement::{self, PrivateKey as AgreementPrivateKey, UnparsedPublicKey, X25519},
        hkdf,
        signature::{ParsedPublicKey, ML_DSA_65},
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rustls::{sign::CertifiedKey, SignatureScheme};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::path::Path;

    fn request_signing_message(req: &RelayRequest) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(
            "getter.relay.request.v1",
            &req.origin,
            &req.target,
            &req.nonce,
            req.expires_at_unix,
            req.op,
            req.node,
            &req.block,
            &req.ephemeral_pubkey,
        ))
        .map_err(storage)
    }

    fn reply_signing_message(reply: &SealedRelayReply) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(
            "getter.relay.reply.v1",
            reply.version,
            &reply.origin,
            &reply.target,
            &reply.nonce,
            &reply.ephemeral_pubkey,
            &reply.aead_nonce,
            &reply.ciphertext,
        ))
        .map_err(storage)
    }

    fn reply_aad(
        origin: &str,
        target: &str,
        nonce: &str,
        c_eph_pub: &str,
        a_eph_pub: &str,
    ) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&(
            "getter.relay.reply.aad.v1",
            origin,
            target,
            nonce,
            c_eph_pub,
            a_eph_pub,
        ))
        .map_err(storage)
    }

    fn derive_aead_key(
        shared: &[u8],
        origin: &str,
        target: &str,
        nonce: &str,
        c_eph_pub: &[u8],
        a_eph_pub: &[u8],
    ) -> Result<[u8; 32], Error> {
        let salt_input = serde_json::to_vec(&("getter.relay.salt.v1", origin, target, nonce))
            .map_err(storage)?;
        let salt_digest = Sha256::digest(&salt_input);
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_digest);
        let prk = salt.extract(shared);
        let info = [b"getter.relay.aead.v1" as &[u8], c_eph_pub, a_eph_pub];
        let okm = prk
            .expand(&info, hkdf::HKDF_SHA256)
            .map_err(|_| storage("relay key derivation failed"))?;
        let mut key = [0u8; 32];
        okm.fill(&mut key)
            .map_err(|_| storage("relay key derivation failed"))?;
        Ok(key)
    }

    fn random_hex(bytes: usize) -> Result<String, Error> {
        let mut raw = vec![0u8; bytes];
        getrandom::fill(&mut raw).map_err(|_| storage("randomness unavailable"))?;
        let mut out = String::with_capacity(bytes * 2);
        for b in raw {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        Ok(out)
    }

    /// An outbound signed relay request paired with its ephemeral X25519 private key
    /// so only the originator can decrypt the target's sealed reply.
    pub struct PendingRelayRequest {
        request: RelayRequest,
        ephemeral_private: AgreementPrivateKey,
        ephemeral_public: Vec<u8>,
    }

    impl PendingRelayRequest {
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            dir: &Path,
            key: &CertifiedKey,
            target: &str,
            op: RelayOp,
            node: Option<u32>,
            block: Option<String>,
            hops_left: u8,
            expires_at_unix: i64,
        ) -> Result<Self, Error> {
            if target.is_empty() || target.len() > 128 {
                return Err(Error::Invalid("invalid relay target".into()));
            }
            if hops_left == 0 || hops_left > RELAY_MAX_HOPS {
                return Err(Error::Invalid("relay hop limit".into()));
            }
            if block.as_deref().is_some_and(|h| !valid_digest(h)) {
                return Err(Error::Invalid("invalid relay block hash".into()));
            }
            let (origin, owner_key) = {
                let _guard = scheduling_lock(dir)?;
                let book = Book::active(dir)?.ok_or(pairing::Failure::BindingMismatch)?;
                (book.owner.id, book.owner.key)
            };
            if origin == target {
                return Err(Error::Invalid("relay target cannot be local node".into()));
            }
            let spki = key
                .key
                .public_key()
                .ok_or(pairing::Failure::IdentityMismatch)?;
            if Sha256::digest(spki.as_ref()).as_slice() != owner_key {
                return Err(pairing::Failure::IdentityMismatch.into());
            }
            let ephemeral_private = AgreementPrivateKey::generate(&X25519)
                .map_err(|_| storage("ephemeral key generation failed"))?;
            let ephemeral_public = ephemeral_private
                .compute_public_key()
                .map_err(|_| storage("ephemeral public key failed"))?
                .as_ref()
                .to_vec();
            let nonce = random_hex(16)?;
            let mut request = RelayRequest {
                origin,
                target: target.to_owned(),
                nonce,
                expires_at_unix,
                hops_left,
                path: Vec::new(),
                op,
                node,
                block,
                ephemeral_pubkey: STANDARD.encode(&ephemeral_public),
                spki: STANDARD.encode(spki.as_ref()),
                signature: String::new(),
            };
            let msg = request_signing_message(&request)?;
            let signature = key
                .key
                .choose_scheme(&[SignatureScheme::ML_DSA_65])
                .ok_or(pairing::Failure::IdentityMismatch)?
                .sign(&msg)
                .map_err(storage)?;
            request.signature = STANDARD.encode(signature);
            Ok(Self {
                request,
                ephemeral_private,
                ephemeral_public,
            })
        }

        pub fn request(&self) -> &RelayRequest {
            &self.request
        }

        /// Verify target's ML-DSA-65 signature against our paired key book and
        /// decrypt the sealed reply with our ephemeral X25519 private key.
        pub fn open_reply(self, dir: &Path, reply: SealedRelayReply) -> Result<Value, Error> {
            let invalid = || Error::Invalid("invalid sealed relay reply".into());
            if reply.version != 1
                || reply.origin != self.request.origin
                || reply.target != self.request.target
                || reply.nonce != self.request.nonce
            {
                return Err(invalid());
            }
            let target_key = {
                let _guard = scheduling_lock(dir)?;
                let (book, index) = Book::for_peer(dir, &self.request.target)?;
                book.grants[index].peer.key
            };
            if reply.spki.len() > 4096 || reply.signature.len() > 8192 {
                return Err(invalid());
            }
            let spki = STANDARD.decode(&reply.spki).map_err(|_| invalid())?;
            if Sha256::digest(&spki).as_slice() != target_key {
                return Err(pairing::Failure::IdentityMismatch.into());
            }
            let sig = STANDARD.decode(&reply.signature).map_err(|_| invalid())?;
            ParsedPublicKey::new(&ML_DSA_65, spki)
                .map_err(|_| invalid())?
                .verify_sig(&reply_signing_message(&reply)?, &sig)
                .map_err(|_| invalid())?;

            let a_eph_pub = STANDARD
                .decode(&reply.ephemeral_pubkey)
                .map_err(|_| invalid())?;
            if a_eph_pub.len() != 32 {
                return Err(invalid());
            }
            let aead_nonce_vec = STANDARD.decode(&reply.aead_nonce).map_err(|_| invalid())?;
            let aead_nonce: [u8; NONCE_LEN] = aead_nonce_vec.try_into().map_err(|_| invalid())?;
            let mut ciphertext = STANDARD.decode(&reply.ciphertext).map_err(|_| invalid())?;
            if ciphertext.len() > RELAY_MAX_CIPHERTEXT_BYTES {
                return Err(invalid());
            }

            let key_bytes = agreement::agree(
                &self.ephemeral_private,
                UnparsedPublicKey::new(&X25519, &a_eph_pub),
                invalid(),
                |shared| {
                    derive_aead_key(
                        shared,
                        &reply.origin,
                        &reply.target,
                        &reply.nonce,
                        &self.ephemeral_public,
                        &a_eph_pub,
                    )
                },
            )?;
            let aad = reply_aad(
                &reply.origin,
                &reply.target,
                &reply.nonce,
                &self.request.ephemeral_pubkey,
                &reply.ephemeral_pubkey,
            )?;
            let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| invalid())?;
            let opening_key = LessSafeKey::new(unbound);
            let plaintext = opening_key
                .open_in_place(
                    Nonce::assume_unique_for_key(aead_nonce),
                    Aad::from(&aad),
                    &mut ciphertext,
                )
                .map_err(|_| invalid())?;
            serde_json::from_slice(plaintext).map_err(|_| invalid())
        }
    }

    fn seal_reply(
        relay: &RelayRequest,
        c_eph_pub: &[u8],
        owner: &Identity,
        key: &CertifiedKey,
        payload: &Value,
    ) -> Result<SealedRelayReply, RelayServeError> {
        let spki = key.key.public_key().ok_or(RelayServeError::Unavailable)?;
        if Sha256::digest(spki.as_ref()).as_slice() != owner.key {
            return Err(RelayServeError::Unavailable);
        }
        let a_eph_priv =
            AgreementPrivateKey::generate(&X25519).map_err(|_| RelayServeError::Unavailable)?;
        let a_eph_pub = a_eph_priv
            .compute_public_key()
            .map_err(|_| RelayServeError::Unavailable)?
            .as_ref()
            .to_vec();
        let a_eph_pub_b64 = STANDARD.encode(&a_eph_pub);
        let key_bytes = agreement::agree(
            &a_eph_priv,
            UnparsedPublicKey::new(&X25519, c_eph_pub),
            RelayServeError::Invalid("invalid ephemeral key"),
            |shared| {
                derive_aead_key(
                    shared,
                    &relay.origin,
                    &relay.target,
                    &relay.nonce,
                    c_eph_pub,
                    &a_eph_pub,
                )
                .map_err(|_| RelayServeError::Unavailable)
            },
        )?;
        let aad = reply_aad(
            &relay.origin,
            &relay.target,
            &relay.nonce,
            &relay.ephemeral_pubkey,
            &a_eph_pub_b64,
        )
        .map_err(|_| RelayServeError::Unavailable)?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| RelayServeError::Unavailable)?;
        let mut buf = serde_json::to_vec(payload).map_err(|_| RelayServeError::Unavailable)?;
        if buf.len() + 16 > RELAY_MAX_CIPHERTEXT_BYTES {
            return Err(RelayServeError::Unavailable);
        }
        let unbound =
            UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| RelayServeError::Unavailable)?;
        let sealing_key = LessSafeKey::new(unbound);
        sealing_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| RelayServeError::Unavailable)?;
        let mut reply = SealedRelayReply {
            version: 1,
            origin: relay.origin.clone(),
            target: relay.target.clone(),
            nonce: relay.nonce.clone(),
            ephemeral_pubkey: a_eph_pub_b64,
            aead_nonce: STANDARD.encode(nonce_bytes),
            ciphertext: STANDARD.encode(&buf),
            spki: STANDARD.encode(spki.as_ref()),
            signature: String::new(),
        };
        let msg = reply_signing_message(&reply).map_err(|_| RelayServeError::Unavailable)?;
        let sig = key
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .ok_or(RelayServeError::Unavailable)?
            .sign(&msg)
            .map_err(|_| RelayServeError::Unavailable)?;
        reply.signature = STANDARD.encode(sig);
        Ok(reply)
    }

    impl InventoryRuntime {
        /// Authenticate `relay.origin` end to end against this profile's paired key book,
        /// check replay protection, authorize `relay.origin` (never the bridge), and
        /// return a sealed reply encrypted for `relay.origin`.
        pub fn serve_relayed_request(
            &self,
            relay: &RelayRequest,
            key: &CertifiedKey,
            now: i64,
            replay: &RelayReplayCache,
        ) -> Result<SealedRelayReply, RelayServeError> {
            if relay.origin.is_empty()
                || relay.origin.len() > 128
                || relay.origin == relay.target
                || !valid_relay_nonce(&relay.nonce)
            {
                return Err(RelayServeError::Invalid("invalid relay request"));
            }
            if relay.expires_at_unix <= now {
                return Err(RelayServeError::Invalid("relay request expired"));
            }
            if relay.expires_at_unix
                > now.saturating_add(RELAY_ONLINE_MAX_LIFETIME_SECS + RELAY_CLOCK_SKEW_SECS)
            {
                return Err(RelayServeError::Invalid("relay expiry exceeds limit"));
            }
            if relay.spki.len() > 4096 || relay.signature.len() > 8192 {
                return Err(RelayServeError::Invalid("invalid relay signature"));
            }
            let c_eph_pub = STANDARD
                .decode(&relay.ephemeral_pubkey)
                .map_err(|_| RelayServeError::Invalid("invalid ephemeral key"))?;
            if c_eph_pub.len() != 32 {
                return Err(RelayServeError::Invalid("invalid ephemeral key"));
            }
            let spki = STANDARD
                .decode(&relay.spki)
                .map_err(|_| RelayServeError::Invalid("invalid relay signature"))?;
            let sig = STANDARD
                .decode(&relay.signature)
                .map_err(|_| RelayServeError::Invalid("invalid relay signature"))?;
            let signing_msg = request_signing_message(relay)
                .map_err(|_| RelayServeError::Invalid("invalid relay request"))?;

            let check_grant = || -> Result<(Identity, bool, bool), RelayServeError> {
                let (book, index) = Book::for_peer(&self.dir, &relay.origin)
                    .map_err(|_| RelayServeError::Denied)?;
                if book.owner.id != relay.target {
                    return Err(RelayServeError::Denied);
                }
                let grant = &book.grants[index];
                if Sha256::digest(&spki).as_slice() != grant.peer.key {
                    return Err(RelayServeError::Denied);
                }
                let can_head = permits_copy(grant);
                let can_status = grant.permissions.iter().any(|p| p == "inventory");
                Ok((book.owner, can_head, can_status))
            };

            let (owner, copy) = {
                let _guard =
                    scheduling_lock(&self.dir).map_err(|_| RelayServeError::Unavailable)?;
                let (owner, can_head, can_status) = check_grant()?;
                ParsedPublicKey::new(&ML_DSA_65, &spki)
                    .map_err(|_| RelayServeError::Invalid("invalid relay signature"))?
                    .verify_sig(&signing_msg, &sig)
                    .map_err(|_| RelayServeError::Invalid("relay signature mismatch"))?;
                // Record verified nonce only after signature verification succeeds.
                replay.check_and_record(&relay.origin, &relay.nonce, relay.expires_at_unix, now)?;
                let allowed = match relay.op {
                    RelayOp::InventoryHead => can_head,
                    RelayOp::StatusGet => can_status,
                };
                if !allowed {
                    return Err(RelayServeError::Denied);
                }
                let copy = self.current().map_err(|_| RelayServeError::Unavailable)?;
                if let Some(ref c) = copy {
                    c.check_publication(&self.dir, &owner)
                        .map_err(|_| RelayServeError::Unavailable)?;
                }
                (owner, copy)
            };

            let payload = match (relay.op, copy) {
                (RelayOp::InventoryHead, None) => Value::Null,
                (RelayOp::InventoryHead, Some(ref c)) => {
                    proof::sign(c.head(), &owner, key).map_err(|_| RelayServeError::Unavailable)?
                }
                (RelayOp::StatusGet, _) if relay.node.is_none() => {
                    return Err(RelayServeError::Invalid("node is required"));
                }
                (RelayOp::StatusGet, None) => Value::Null,
                (RelayOp::StatusGet, Some(ref c)) => {
                    let node = relay.node.expect("checked above");
                    match c.read(node, relay.block.as_deref()) {
                        Ok(v) => v,
                        Err(Error::Invalid(_)) => {
                            return Err(RelayServeError::Invalid("block unavailable"));
                        }
                        Err(_) => return Err(RelayServeError::Unavailable),
                    }
                }
            };

            // Recheck originator authorization after signing/reading (no lock held across crypto).
            {
                let _guard =
                    scheduling_lock(&self.dir).map_err(|_| RelayServeError::Unavailable)?;
                let (_, can_head, can_status) = check_grant()?;
                let allowed = match relay.op {
                    RelayOp::InventoryHead => can_head,
                    RelayOp::StatusGet => can_status,
                };
                if !allowed {
                    return Err(RelayServeError::Denied);
                }
            }

            seal_reply(relay, &c_eph_pub, &owner, key, &payload)
        }
    }
}

#[cfg(target_os = "linux")]
pub use crypto::PendingRelayRequest;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_cache_limits_each_origin_without_evicting_live_entries() {
        let cache = RelayReplayCache::new();
        for i in 0..RELAY_REPLAY_PER_ORIGIN {
            cache
                .check_and_record("c", &i.to_string(), 100, 10)
                .unwrap();
        }
        assert_eq!(
            cache.check_and_record("c", "extra", 100, 10),
            Err(RelayServeError::Capacity)
        );
        assert_eq!(
            cache.check_and_record("c", "0", 100, 10),
            Err(RelayServeError::Replay)
        );
        cache.check_and_record("d", "0", 100, 10).unwrap();
        cache.check_and_record("c", "extra", 200, 100).unwrap();
    }
}
