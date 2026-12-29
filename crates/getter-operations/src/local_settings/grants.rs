//! Granting-device policy for an authenticated stream. Never a wire or UI DTO.
use super::{
    atomic_write_safe, identity_lock, node_id_locked, pairing, parse_id, random_id,
    resolve_safe_path, storage, Error,
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

const FILE: &str = "var/lib/getter/peer/grants.json";
const LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    id: String,
    key: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    peer: Identity,
    revision: u64,
    permissions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    generation: String,
    owner: Identity,
    grants: Vec<Grant>,
}

impl Book {
    fn load(dir: &Path) -> Result<Option<Self>, Error> {
        let file = resolve_safe_path(dir, FILE).map_err(|e| storage(e.message()))?;
        match fs::symlink_metadata(&file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(storage(e)),
            Ok(meta) if !meta.is_file() || meta.len() > LIMIT => {
                return Err(storage("invalid peer grant file"))
            }
            Ok(_) => (),
        }
        let book: Self =
            serde_json::from_slice(&fs::read(file).map_err(storage)?).map_err(storage)?;
        let canonical_id = |value: &str| parse_id(value).is_ok_and(|id| id.to_string() == value);
        if !canonical_id(&book.owner.id) || !canonical_id(&book.generation) {
            return Err(storage("invalid peer grant owner or generation"));
        }
        let mut ids = std::collections::HashSet::new();
        for grant in &book.grants {
            if grant.revision == 0
                || !canonical_id(&grant.peer.id)
                || grant.peer.id == book.owner.id
                || grant.peer.key == book.owner.key
                || !ids.insert(&grant.peer.id)
            {
                return Err(storage("invalid peer grant"));
            }
            pairing::checked(grant.permissions.clone()).map_err(storage)?;
        }
        Ok(Some(book))
    }

    fn save(&self, dir: &Path) -> Result<(), Error> {
        let text = serde_json::to_string(self).map_err(storage)?;
        if text.len() as u64 > LIMIT {
            return Err(storage("peer grants exceed 1 MiB"));
        }
        atomic_write_safe(dir, FILE, &text).map_err(|e| storage(e.message()))
    }
}

// A UUID can be restored after a second ID was used without opening a peer session.
// Retire only an already inactive book, before its owner UUID can become current again.
pub(super) fn before_id_change(dir: &Path, next: &str) -> Result<(), Error> {
    if Book::load(dir)?.is_some_and(|book| book.owner.id == next) {
        fs::remove_file(dir.join(FILE)).map_err(storage)?;
    }
    Ok(())
}

/// Rust transport only. Both fingerprints must come from the live authenticated keys.
/// A session alone conveys no authority to call a peer method.
pub struct PeerSession {
    dir: PathBuf,
    local: Identity,
    peer: Identity,
    generation: String,
}

impl PeerSession {
    pub fn from_transport(
        dir: &Path,
        local_id: &str,
        local_key: [u8; 32],
        peer_id: &str,
        peer_key: [u8; 32],
    ) -> Result<Self, Error> {
        let local = Identity {
            id: parse_id(local_id)?.to_string(),
            key: local_key,
        };
        let peer = Identity {
            id: parse_id(peer_id)?.to_string(),
            key: peer_key,
        };
        if local.id == peer.id || local.key == peer.key {
            return Err(pairing::Failure::IdentityMismatch.into());
        }
        let _guard = identity_lock(dir)?;
        if node_id_locked(dir)?.to_string() != local.id {
            return Err(Error::Invalid("local identity changed".into()));
        }
        let generation = match Book::load(dir)? {
            Some(book) if book.owner.id == local.id => {
                if book.owner != local
                    || book
                        .grants
                        .iter()
                        .any(|g| g.peer.id == peer.id && g.peer != peer)
                {
                    return Err(pairing::Failure::IdentityMismatch.into());
                }
                book.generation
            }
            _ => {
                let book = Book {
                    generation: random_id()?.to_string(),
                    owner: local.clone(),
                    grants: vec![],
                };
                book.save(dir)?;
                book.generation
            }
        };
        Ok(Self {
            dir: dir.to_owned(),
            local,
            peer,
            generation,
        })
    }

    fn current(&self) -> Result<Option<Book>, Error> {
        if node_id_locked(&self.dir)?.to_string() != self.local.id {
            return Ok(None);
        }
        Ok(Book::load(&self.dir)?
            .filter(|b| b.owner == self.local && b.generation == self.generation))
    }

    fn grant(&self) -> Result<Option<Grant>, Error> {
        let _guard = identity_lock(&self.dir)?;
        Ok(self.current()?.and_then(|book| {
            book.grants
                .into_iter()
                .find(|grant| grant.peer == self.peer)
        }))
    }

    /// Only an unbound, live session needs the user's pairing presets.
    pub fn review(
        &self,
        target: pairing::Target,
        channel: [u8; 32],
    ) -> Result<pairing::Review, Error> {
        {
            let _guard = identity_lock(&self.dir)?;
            let book = self.current()?.ok_or(pairing::Failure::Unconfirmed)?;
            if book.grants.iter().any(|g| g.peer.id == self.peer.id) {
                return Err(pairing::Failure::Unconfirmed.into());
            }
        }
        pairing::Review::new(
            &self.dir,
            target,
            channel,
            &self.peer.id,
            &self.local.key,
            &self.peer.key,
        )
    }

    /// Distinguish an unpaired key from a confirmed peer with no permissions.
    pub fn revision(&self) -> Result<Option<u64>, Error> {
        Ok(self.grant()?.map(|grant| grant.revision))
    }

    /// Re-read at dispatch, never cache a positive result on the connection.
    pub fn allows(&self, permission: &str) -> Result<bool, Error> {
        Ok(self
            .grant()?
            .is_some_and(|grant| grant.permissions.iter().any(|p| p == permission)))
    }

    /// Called only after both sides confirm this connection. A retry cannot replace a grant.
    pub fn commit_confirmed(&self, selected: Vec<String>) -> Result<u64, Error> {
        self.change(None, selected)
    }

    /// A local operator can replace the full list, including revoking everything.
    pub fn replace_permissions(&self, expected: u64, selected: Vec<String>) -> Result<u64, Error> {
        self.change(Some(expected), selected)
    }

    fn change(&self, expected: Option<u64>, selected: Vec<String>) -> Result<u64, Error> {
        let permissions = pairing::checked(selected)?;
        let _guard = identity_lock(&self.dir)?;
        let mut book = self
            .current()?
            .ok_or_else(|| Error::Invalid("local identity changed".into()))?;
        let grant = book.grants.iter_mut().find(|g| g.peer.id == self.peer.id);
        let revision = match (grant, expected) {
            (None, None) => {
                book.grants.push(Grant {
                    peer: self.peer.clone(),
                    permissions,
                    revision: 1,
                });
                1
            }
            (Some(grant), Some(rev)) if grant.peer == self.peer && grant.revision == rev => {
                grant.revision = rev
                    .checked_add(1)
                    .ok_or_else(|| storage("permission revision exhausted"))?;
                grant.permissions = permissions;
                grant.revision
            }
            _ => {
                return Err(Error::Invalid(
                    "peer binding or permission revision changed".into(),
                ))
            }
        };
        book.save(&self.dir)?;
        Ok(revision)
    }
}
