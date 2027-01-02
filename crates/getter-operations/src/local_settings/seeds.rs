//! Manual addresses are local hints. Only the active grant supplies a peer identity.
use super::{
    atomic_write_safe,
    grants::{Book, Grant, SavedBinding},
    identity_lock,
    pairing::{self, Failure, Target},
    random_id, resolve_safe_path, storage, ConfigLock, Error,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::HashSet, fs, io, net::SocketAddr, path::Path};

const FILE: &str = "var/lib/getter/peer/seeds.json";
const LIMIT: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyPeer {
    name: String,
    endpoint: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    legacy_imported: bool,
    peers: Vec<Seed>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seed {
    pub(super) key: String,
    // Even an address in the grant book cannot assert an identity.
    id: (),
    name: String,
    seeds: Vec<String>,
    #[serde(default, skip_serializing_if = "zero_version")]
    version: u64,
}

fn zero_version(version: &u64) -> bool {
    *version == 0
}

#[derive(PartialEq, Eq)]
pub(super) enum Origin {
    Add,
    Incoming,
    Discovered {
        peer: Box<SavedBinding>,
    },
    Saved {
        key: String,
        version: u64,
        peer: Option<Box<SavedBinding>>,
    },
}

impl Seed {
    fn new(name: String, address: Option<String>) -> Result<Self, Error> {
        Ok(Self {
            key: format!("pending-{}", random_id()?),
            id: (),
            name,
            seeds: address.into_iter().collect(),
            version: 0,
        })
    }

    pub(super) fn address(&self) -> &str {
        &self.seeds[0]
    }

    pub(super) fn into_edit(self) -> (String, u64) {
        (self.key, self.version)
    }

    fn edit(&mut self, target: Target) -> Result<(), Error> {
        if let Some(name) = target.name {
            self.name = name;
        }
        self.seeds = vec![target.address];
        self.version = self
            .version
            .checked_add(1)
            .ok_or_else(|| storage("seed version exhausted"))?;
        Ok(())
    }
}

pub(super) fn validate_manual(grants: &[Grant]) -> Result<(), Error> {
    let mut keys = HashSet::new();
    for grant in grants {
        let mut addresses = HashSet::new();
        for seed in &grant.manual {
            let [addr] = seed.seeds.as_slice() else {
                return Err(storage("expected one manual address"));
            };
            if seed.key.is_empty()
                || !keys.insert(&seed.key)
                || !addresses.insert(addr)
                || address(addr).as_ref() != Some(addr)
            {
                return Err(storage("invalid confirmed seed"));
            }
        }
    }
    Ok(())
}

pub(super) fn address(text: &str) -> Option<String> {
    let text = text.trim();
    if let Ok(socket) = text.parse::<SocketAddr>() {
        let ip = socket.ip();
        return (socket.port() != 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, std::net::IpAddr::V4(ip) if ip.is_broadcast()))
        .then(|| socket.to_string());
    }
    let (host, port) = text.rsplit_once(':')?;
    let labels = host.strip_suffix('.').unwrap_or(host);
    if labels.len() > 253
        || labels.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        || !port.bytes().all(|c| c.is_ascii_digit())
        || !labels.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    (port != 0).then(|| format!("{}:{port}", host.to_ascii_lowercase()))
}

fn legacy_address(text: &str) -> Option<String> {
    let text = text.trim();
    let uri: ureq::http::Uri = if text.contains("://") {
        text.parse()
    } else {
        format!("tcp://{text}").parse()
    }
    .ok()?;
    let default = match uri.scheme_str()?.to_ascii_lowercase().as_str() {
        "http" => Some(80),
        "https" => Some(443),
        "tcp" => None,
        _ => return None,
    };
    // Never persist credentials, paths, query strings or fragments from old URLs.
    let endpoint = uri.authority()?.as_str().rsplit('@').next()?;
    if endpoint == uri.host()? {
        address(&format!("{endpoint}:{}", default?))
    } else {
        address(endpoint)
    }
}

fn read(dir: &Path) -> Result<Registry, Error> {
    let file = resolve_safe_path(dir, FILE).map_err(|e| storage(e.message()))?;
    match fs::symlink_metadata(&file) {
        Ok(meta) if !meta.is_file() || meta.len() > LIMIT => Err(storage("invalid peer seed file")),
        Ok(_) => {
            let entries: Registry =
                serde_json::from_slice(&fs::read(file).map_err(storage)?).map_err(storage)?;
            let mut keys = HashSet::new();
            if entries
                .peers
                .iter()
                .any(|p| p.key.is_empty() || !keys.insert(&p.key) || p.seeds.len() > 1)
            {
                return Err(storage("invalid peer seed record"));
            }
            Ok(entries)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Registry::default()),
        Err(e) => Err(storage(e)),
    }
}

fn write(dir: &Path, entries: &Registry) -> Result<(), Error> {
    let text = serde_json::to_string(entries).map_err(storage)?;
    if text.len() as u64 > LIMIT {
        return Err(storage("peer seed file exceeds 1 MiB"));
    }
    atomic_write_safe(dir, FILE, &text).map_err(|e| storage(e.message()))
}

// Always take the identity lock first. A change of ID must not inherit a grant.
pub(super) fn lock(dir: &Path) -> Result<ConfigLock, Error> {
    let path = resolve_safe_path(dir, "var/lib/getter/peer/.seeds.lock")
        .map_err(|e| storage(e.message()))?;
    ConfigLock::acquire(path).map_err(storage)
}

fn pending(dir: &Path, grants: &[Grant]) -> Result<(Registry, bool), Error> {
    let mut entries = read(dir)?;
    let promoted: HashSet<_> = grants
        .iter()
        .flat_map(|g| &g.manual)
        .map(|s| &s.key)
        .collect();
    let count = entries.peers.len();
    entries.peers.retain(|p| !promoted.contains(&p.key));
    let compact = entries.peers.len() != count;
    Ok((entries, compact))
}

// Before switching IDs, preserve every manual address as an unverified hint. If
// the ID write fails, the active book still takes precedence over these copies.
pub(super) fn retain_hints(dir: &Path, grants: Vec<Grant>) -> Result<(), Error> {
    if grants.iter().all(|g| g.manual.is_empty()) {
        return Ok(());
    }
    let _guard = lock(dir)?;
    let (mut entries, _) = pending(dir, &grants)?;
    entries
        .peers
        .extend(grants.into_iter().flat_map(|g| g.manual));
    write(dir, &entries)
}

enum Change {
    None,
    Pending,
    Bound,
}

fn registry(
    dir: &Path,
    change: impl FnOnce(&mut Registry, &mut [Grant]) -> Result<Change, Error>,
) -> Result<Value, Error> {
    let _identity = identity_lock(dir)?;
    let _guard = lock(dir)?;
    let mut book = Book::active(dir)?;
    let grants = book
        .as_mut()
        .map_or(&mut [][..], |b| b.grants.as_mut_slice());
    // A single grant-book write promotes a saved key. Discard its hidden pending copy
    // before removing that key from the book, so a failed write cannot revive it.
    let (mut entries, compact) = pending(dir, grants)?;
    match change(&mut entries, grants)? {
        Change::None => (),
        Change::Pending => write(dir, &entries)?,
        Change::Bound => {
            if compact {
                write(dir, &entries)?;
            }
            book.as_ref().ok_or(Failure::Unconfirmed)?.save(dir)?;
        }
    }
    Ok(view(entries, book))
}

/// The caller holds the identity lock. Publish the address choice first: if the
/// grant write fails, the still-active grant hides its pending copies by key.
pub(super) fn unpair(dir: &Path, mut book: Book, index: usize, keep: bool) -> Result<Value, Error> {
    let _guard = lock(dir)?;
    let (mut entries, compact) = pending(dir, &book.grants)?;
    let grant = book.grants.remove(index);
    if keep {
        for mut seed in grant.manual {
            seed.version = seed
                .version
                .checked_add(1)
                .ok_or_else(|| storage("seed version exhausted"))?;
            entries.peers.push(seed);
        }
    }
    if compact || keep {
        write(dir, &entries)?;
    }
    book.save(dir)?;
    Ok(view(entries, Some(book)))
}

fn view(entries: Registry, book: Option<Book>) -> Value {
    let mut peers: Vec<_> = entries
        .peers
        .iter()
        .map(|p| {
            json!({
                "key": p.key, "id": null, "name": p.name, "seeds": p.seeds,
            })
        })
        .collect();
    if let Some(book) = book {
        for grant in book.grants {
            let first = grant.manual.first();
            peers.push(json!({
                "key": first.map(|p| p.key.clone()).unwrap_or_else(|| format!("paired-{}", grant.id())),
                "name": first.map_or(grant.id(), |p| &p.name),
                "id": grant.id(), "permissions": grant.permissions,
                "seeds": grant.manual.iter().map(|p| &p.seeds[0]).collect::<Vec<_>>(),
                "manual": grant.manual.iter().map(|p| json!({
                    "key": p.key, "name": p.name, "address": p.seeds[0],
                })).collect::<Vec<_>>(),
            }));
        }
    }
    json!({"legacy_imported":entries.legacy_imported, "peers":peers})
}

pub(super) fn list(dir: &Path, legacy: Option<Vec<LegacyPeer>>) -> Result<Value, Error> {
    registry(dir, |entries, _| {
        let Some(legacy) = legacy.filter(|_| !entries.legacy_imported) else {
            return Ok(Change::None);
        };
        for old in legacy {
            entries
                .peers
                .push(Seed::new(old.name, legacy_address(&old.endpoint))?);
        }
        entries.legacy_imported = true;
        Ok(Change::Pending)
    })
}

impl Target {
    pub fn new(
        name: Option<String>,
        raw: &str,
        permissions: Option<Vec<String>>,
    ) -> Result<Self, Error> {
        let address = address(raw)
            .ok_or_else(|| Error::Invalid("expected host:port or [IPv6]:port".into()))?;
        let name = name.map(|s| s.trim().to_owned());
        if name.as_deref() == Some("") {
            return Err(Error::Invalid("expected a device name".into()));
        }
        Ok(Self {
            address,
            name,
            permissions: permissions.map(pairing::checked).transpose()?,
            origin: Origin::Add,
        })
    }

    /// Display this socket address for review, but never dial its ephemeral port.
    pub fn incoming(addr: SocketAddr) -> Self {
        Self {
            address: addr.to_string(),
            name: None,
            permissions: None,
            origin: Origin::Incoming,
        }
    }

    /// Capture each dialable key and its expected binding in one registry read.
    pub fn saved_groups(dir: &Path) -> Result<Vec<(String, Option<SavedBinding>)>, Error> {
        Ok(Self::saved_rows(dir)?
            .into_iter()
            .map(|row| (row.first.0, row.binding))
            .collect())
    }

    /// Snapshot the manual edit versions with the binding, never with its permissions.
    pub fn saved_rows(dir: &Path) -> Result<Vec<pairing::SavedGroup>, Error> {
        let _guard = super::grants::scheduling_lock(dir)?;
        let book = Book::active(dir)?;
        let grants = book.as_ref().map_or(&[][..], |b| b.grants.as_slice());
        let (entries, _) = pending(dir, grants)?;
        let mut groups: Vec<_> = entries
            .peers
            .into_iter()
            .filter(|seed| !seed.seeds.is_empty())
            .map(|seed| pairing::SavedGroup {
                binding: None,
                first: seed.into_edit(),
                alternatives: vec![],
            })
            .collect();
        if let Some(book) = book {
            for grant in &book.grants {
                if let Some((first, alternatives)) = grant.manual.split_first() {
                    groups.push(pairing::SavedGroup {
                        binding: Some(book.binding(grant)),
                        first: (first.key.clone(), first.version),
                        alternatives: alternatives
                            .iter()
                            .map(|s| (s.key.clone(), s.version))
                            .collect(),
                    });
                }
            }
        }
        Ok(groups)
    }

    /// Return the exact saved edit selected for this attempt, not a later registry read.
    pub fn saved_edit(&self) -> Option<(&str, u64)> {
        match &self.origin {
            Origin::Saved { key, version, .. } => Some((key, *version)),
            _ => None,
        }
    }

    pub fn saved(dir: &Path, key: &str) -> Result<Self, Error> {
        let _identity = identity_lock(dir)?;
        let book = Book::active(dir)?;
        Self::saved_locked(dir, key, book.as_ref())
    }

    /// A pending watcher must not race an owner that has already adopted this binding.
    pub fn pending(dir: &Path, key: &str) -> Result<Self, Error> {
        let _guard = super::grants::scheduling_lock(dir)?;
        let book = Book::active(dir)?;
        let target = Self::saved_locked(dir, key, book.as_ref())?;
        if matches!(target.origin, Origin::Saved { peer: Some(_), .. }) {
            return Err(Failure::BindingMismatch.into());
        }
        Ok(target)
    }

    /// A verified discovered address for an already-paired peer. Never saved as a manual hint.
    pub(super) fn from_discovered(raw: &str, peer: SavedBinding) -> Result<Self, Error> {
        let addr = address(raw)
            .ok_or_else(|| Error::Invalid("invalid discovered peer address".into()))?;
        Ok(Self {
            address: addr,
            name: None,
            permissions: None,
            origin: Origin::Discovered {
                peer: Box::new(peer),
            },
        })
    }

    pub(super) fn from_seed(item: &Seed, peer: Option<SavedBinding>) -> Result<Self, Error> {
        let [seed] = item.seeds.as_slice() else {
            return Err(Error::Invalid("correct the saved peer address".into()));
        };
        let mut target = Self::new(None, seed, None)?;
        // Imported labels are not new user input, even when blank.
        target.name = Some(item.name.clone());
        target.origin = Origin::Saved {
            key: item.key.clone(),
            version: item.version,
            peer: peer.map(Box::new),
        };
        Ok(target)
    }

    fn saved_locked(dir: &Path, key: &str, book: Option<&Book>) -> Result<Self, Error> {
        if let Some((binding, hint)) = book.and_then(|b| b.manual(key)) {
            return Self::from_seed(hint, Some(binding));
        }
        let entries = read(dir)?;
        let item = entries
            .peers
            .iter()
            .find(|p| p.key == key)
            .ok_or_else(|| Error::Invalid("unknown saved peer".into()))?;
        Self::from_seed(item, None)
    }

    pub(super) fn check(&self, dir: &Path, book: &Book, id: &str) -> Result<(), Error> {
        match &self.origin {
            Origin::Discovered { peer } => {
                if peer.peer_id() != id {
                    return Err(Failure::IdentityMismatch.into());
                }
            }
            Origin::Saved { key, peer, .. } => {
                if peer
                    .as_deref()
                    .is_some_and(|expected| expected.peer_id() != id)
                {
                    return Err(Failure::IdentityMismatch.into());
                }
                match Self::saved_locked(dir, key, Some(book)) {
                    Ok(current) if current == *self => (),
                    Err(e @ Error::Storage(_)) => return Err(e),
                    _ => return Err(Failure::Unconfirmed.into()),
                }
            }
            Origin::Add | Origin::Incoming => {}
        }
        Ok(())
    }

    pub(super) fn confirmed_seed(
        &self,
        dir: &Path,
        book: &Book,
        id: &str,
    ) -> Result<Option<Seed>, Error> {
        self.check(dir, book, id)?;
        if matches!(
            self.origin,
            Origin::Incoming | Origin::Discovered { .. } | Origin::Saved { peer: Some(_), .. }
        ) {
            return Ok(None);
        }
        if book
            .grants
            .iter()
            .filter(|g| g.id() == id)
            .flat_map(|g| &g.manual)
            .any(|seed| seed.seeds[0] == self.address)
        {
            // A recheck still has to save the grant before removing a pending alias.
            return Ok(None);
        }
        let name = self.name.clone().unwrap_or_else(|| self.address.clone());
        let seed = match &self.origin {
            Origin::Saved { key, version, .. } => Seed {
                key: key.clone(),
                id: (),
                name,
                seeds: vec![self.address.clone()],
                version: *version,
            },
            _ => Seed::new(name, Some(self.address.clone()))?,
        };
        Ok(Some(seed))
    }

    /// Caller holds both locks and has verified the target and its duplicate address.
    pub(super) fn discard_duplicate(&self, dir: &Path) -> Result<(), Error> {
        if let Origin::Saved {
            key, peer: None, ..
        } = &self.origin
        {
            let mut entries = read(dir)?;
            entries.peers.retain(|p| p.key != *key);
            write(dir, &entries)?;
        }
        Ok(())
    }
}

pub(super) fn save(dir: &Path, key: Option<String>, target: Target) -> Result<Value, Error> {
    if target.permissions.is_some() {
        return Err(Error::Invalid(
            "saving an address cannot set pairing permissions".into(),
        ));
    }
    registry(dir, |entries, grants| {
        if let Some(key) = key {
            for grant in grants {
                if let Some(index) = grant.manual.iter().position(|p| p.key == key) {
                    if grant
                        .manual
                        .iter()
                        .any(|p| p.key != key && p.seeds[0] == target.address)
                    {
                        return Err(Error::Invalid("duplicate manual address".into()));
                    }
                    grant.manual[index].edit(target)?;
                    return Ok(Change::Bound);
                }
            }
            let item = entries
                .peers
                .iter_mut()
                .find(|p| p.key == key)
                .ok_or_else(|| Error::Invalid("unknown saved peer".into()))?;
            item.edit(target)?;
        } else {
            let seed = target.address;
            let name = target.name.unwrap_or_else(|| seed.clone());
            if entries
                .peers
                .iter()
                .any(|p| p.name == name && p.seeds.first() == Some(&seed))
            {
                return Ok(Change::None);
            }
            entries.peers.push(Seed::new(name, Some(seed))?);
        }
        Ok(Change::Pending)
    })
}

pub(super) fn remove(dir: &Path, key: &str) -> Result<Value, Error> {
    registry(dir, |entries, grants| {
        for grant in grants {
            if let Some(index) = grant.manual.iter().position(|p| p.key == key) {
                grant.manual.remove(index);
                return Ok(Change::Bound);
            }
        }
        let previous = entries.peers.len();
        entries.peers.retain(|p| p.key != key);
        Ok(if entries.peers.len() != previous {
            Change::Pending
        } else {
            Change::None
        })
    })
}
