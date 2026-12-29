//! Pending addresses are local hints, never peer identities or grants.
use super::{
    atomic_write_safe,
    pairing::{self, Target},
    random_id, resolve_safe_path, storage, ConfigLock, Error,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, io, net::SocketAddr, path::Path};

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
    peers: Vec<Pending>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    key: String,
    // This file accepts only JSON null. Pairing must establish identity elsewhere.
    id: (),
    name: String,
    seeds: Vec<String>,
}

impl Pending {
    fn new(name: String, address: Option<String>) -> Result<Self, Error> {
        Ok(Self {
            key: format!("pending-{}", random_id()?),
            id: (),
            name,
            seeds: address.into_iter().collect(),
        })
    }
}

fn address(text: &str) -> Option<String> {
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
        Ok(_) => serde_json::from_slice(&fs::read(file).map_err(storage)?).map_err(storage),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Registry::default()),
        Err(e) => Err(storage(e)),
    }
}

fn registry(
    dir: &Path,
    change: impl FnOnce(&mut Registry) -> Result<bool, Error>,
) -> Result<Value, Error> {
    let lock = resolve_safe_path(dir, "var/lib/getter/peer/.seeds.lock")
        .map_err(|e| storage(e.message()))?;
    let _guard = ConfigLock::acquire(lock).map_err(storage)?;
    let mut entries = read(dir)?;
    if change(&mut entries)? {
        let text = serde_json::to_string(&entries).map_err(storage)?;
        if text.len() as u64 > LIMIT {
            return Err(storage("peer seed file exceeds 1 MiB"));
        }
        atomic_write_safe(dir, FILE, &text).map_err(|e| storage(e.message()))?;
    }
    serde_json::to_value(entries).map_err(storage)
}

pub(super) fn list(dir: &Path, legacy: Option<Vec<LegacyPeer>>) -> Result<Value, Error> {
    registry(dir, |entries| {
        let Some(legacy) = legacy.filter(|_| !entries.legacy_imported) else {
            return Ok(false);
        };
        for old in legacy {
            entries
                .peers
                .push(Pending::new(old.name, legacy_address(&old.endpoint))?);
        }
        entries.legacy_imported = true;
        Ok(true)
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
        })
    }

    pub fn saved(dir: &Path, key: &str) -> Result<Self, Error> {
        let item = read(dir)?
            .peers
            .into_iter()
            .find(|p| p.key == key)
            .ok_or_else(|| Error::Invalid("unknown pending peer".into()))?;
        let [seed] = item.seeds.as_slice() else {
            return Err(Error::Invalid("correct the saved peer address".into()));
        };
        Self::new(Some(item.name).filter(|s| !s.trim().is_empty()), seed, None)
    }
}

pub(super) fn save(dir: &Path, key: Option<String>, target: Target) -> Result<Value, Error> {
    let Target {
        address: seed,
        name,
        permissions,
    } = target;
    let name = name.as_deref();
    if permissions.is_some() {
        return Err(Error::Invalid(
            "saving an address cannot set pairing permissions".into(),
        ));
    }
    registry(dir, |entries| {
        if let Some(key) = key {
            let item = entries
                .peers
                .iter_mut()
                .find(|p| p.key == key)
                .ok_or_else(|| Error::Invalid("unknown pending peer".into()))?;
            if let Some(name) = name {
                item.name = name.to_owned();
            }
            item.seeds = vec![seed];
        } else {
            let name = name.unwrap_or(&seed).to_owned();
            if entries
                .peers
                .iter()
                .any(|p| p.name == name && p.seeds.first() == Some(&seed))
            {
                return Ok(false);
            }
            entries.peers.push(Pending::new(name, Some(seed))?);
        }
        Ok(true)
    })
}

pub(super) fn remove(dir: &Path, key: &str) -> Result<Value, Error> {
    registry(dir, |entries| {
        let previous = entries.peers.len();
        entries.peers.retain(|p| p.key != key);
        Ok(entries.peers.len() != previous)
    })
}
