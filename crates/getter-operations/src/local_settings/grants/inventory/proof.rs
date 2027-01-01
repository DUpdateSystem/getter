//! Linux host only. A publication signature proves origin, not access or freshness.
use super::{
    cache_scope, pairing, scheduling_lock, storage, Book, DirectInventory, Error, Head, Identity,
    InventoryRuntime, InventoryStream, PeerSession, Reconciliation,
};
use aws_lc_rs::signature::{ParsedPublicKey, ML_DSA_65};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use getter_core::repository::GetterDataDirLayout;
use getter_storage::CacheDb;
use rustls::{sign::CertifiedKey, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn message(head: &Head) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(&("getter.inventory.head.v1", head)).map_err(storage)
}

pub(super) fn sign(head: &Head, owner: &Identity, key: &CertifiedKey) -> Result<Value, Error> {
    let spki = key
        .key
        .public_key()
        .ok_or(pairing::Failure::IdentityMismatch)?;
    if Sha256::digest(spki.as_ref()).as_slice() != owner.key {
        return Err(pairing::Failure::IdentityMismatch.into());
    }
    let signature = key
        .key
        .choose_scheme(&[SignatureScheme::ML_DSA_65])
        .ok_or(pairing::Failure::IdentityMismatch)?
        .sign(&message(head)?)
        .map_err(storage)?;
    Ok(json!({"head":head, "spki":STANDARD.encode(spki), "signature":STANDARD.encode(signature)}))
}

fn verify(peer: &Identity, proof: Value) -> Result<Value, Error> {
    // Absence from this path is not a signed empty publication and never replaces the cache.
    if proof.is_null() {
        return Ok(Value::Null);
    }
    let invalid = || Error::Invalid("invalid inventory proof".into());
    let mut fields = match proof {
        Value::Object(fields) if fields.len() == 3 => fields,
        _ => return Err(invalid()),
    };
    let value = fields
        .remove("head")
        .filter(Value::is_object)
        .ok_or_else(invalid)?;
    let head: Head = serde_json::from_value(value).map_err(|_| invalid())?;
    if head.source_id != peer.id || head.source_fingerprint != pairing::fingerprint(&peer.key) {
        return Err(pairing::Failure::IdentityMismatch.into());
    }
    head.validate()?;
    let decode = |name: &str, limit| {
        let text = fields
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| s.len() <= limit)
            .ok_or_else(invalid)?;
        STANDARD.decode(text).map_err(|_| invalid())
    };
    let spki = decode("spki", 4096)?;
    if Sha256::digest(&spki).as_slice() != peer.key {
        return Err(pairing::Failure::IdentityMismatch.into());
    }
    let signature = decode("signature", 8192)?;
    ParsedPublicKey::new(&ML_DSA_65, spki)
        .map_err(|_| invalid())?
        .verify_sig(&message(&head)?, &signature)
        .map_err(|_| invalid())?;
    Ok(json!(head))
}

impl InventoryRuntime {
    /// Only the publisher's current, locally authorized head can be signed. Never sign caller data.
    pub fn signed_head(
        &self,
        recipient: &PeerSession,
        key: &CertifiedKey,
    ) -> Result<Option<Value>, Error> {
        let Some(value) = self.head(recipient)? else {
            return Ok(None);
        };
        if value.is_null() {
            return Ok(Some(Value::Null));
        }
        let head: Head = serde_json::from_value(value).map_err(storage)?;
        sign(&head, &recipient.local, key).map(Some)
    }

    /// The caller selects a path, not a publisher key. Never treat the bridge as the publisher.
    pub async fn reconcile_copy(
        &self,
        source_id: &str,
        stream: &impl InventoryStream,
    ) -> Result<Reconciliation, Error> {
        let (peer, confirmation, binding, subscription) = {
            let _guard = scheduling_lock(&self.dir)?;
            let (mut book, index) = Book::for_peer(&self.dir, source_id)?;
            let grant = book.grants.swap_remove(index);
            let Some(subscription) = grant.inventory_subscription else {
                return Ok(Reconciliation::Unsubscribed);
            };
            let binding = cache_scope(&book.generation, &book.owner, &grant.peer)?;
            (grant.peer, grant.confirmation, binding, subscription)
        };
        let mut cache = CacheDb::try_open_for_peer(GetterDataDirLayout::new(&self.dir).cache_db)
            .map_err(storage)?;
        let origin = DirectInventory {
            source: super::InventorySource {
                dir: &self.dir,
                peer: &peer,
                confirmation: confirmation.as_deref(),
                binding,
            },
            cache: &mut cache,
            subscription: Some(subscription),
        };
        if origin.source.current_subscription()? != origin.subscription {
            return Ok(Reconciliation::Superseded);
        }
        origin.transfer(stream, |proof| verify(&peer, proof)).await
    }
}
