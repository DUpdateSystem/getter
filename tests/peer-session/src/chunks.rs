//! In-memory experiment. The caller supplies a trusted root, not the serving peer.
use crate::{
    snapshot::preview_apps, structure, wire, Client, Lookup, LookupResult, DEADLINE, SESSIONS,
};
use karet_jsonrpc::ResponseError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    sync::Arc,
};
use tokio::time::{timeout, timeout_at, Instant};

const BLOCK_BYTES: usize = 64 * 1024;
const SNAPSHOT_BYTES: usize = 1024 * 1024;

fn digest(bytes: &[u8]) -> String {
    let mut hash = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hash, "{byte:02x}").unwrap();
    }
    hash
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    node: u32,
    blocks: Vec<String>,
}

// A silent first copy must not consume the time reserved for the remaining copies.
async fn fetch<T>(
    sources: &[&Client],
    query: Lookup,
    deadline: Instant,
    wanted: &impl Fn() -> bool,
    verify: impl Fn(Value) -> Option<T>,
) -> Option<T> {
    for (i, source) in sources.iter().enumerate() {
        if !wanted() {
            return None;
        }
        let left = deadline.checked_duration_since(Instant::now())?;
        let share = left / (sources.len() - i) as u32;
        if share.is_zero() {
            return None;
        }
        // Dropping this wait does not free the session's in-flight ticket early.
        if let Ok(Ok(reply)) = timeout(share, source.request(query.clone(), DEADLINE)).await {
            if let Some(value) = verify(reply) {
                return Some(value);
            }
        }
    }
    None
}

impl Manifest {
    fn root(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("numeric node and ordered strings");
        digest(&bytes)
    }

    fn checked(value: Value, node: u32, root: &str) -> Option<Self> {
        let manifest = serde_json::from_value::<Self>(value).ok()?;
        (manifest.node == node
            && manifest.blocks.len() <= structure::ITEMS
            && manifest.blocks.iter().all(|hash| wire::valid_hash(hash))
            && manifest.root() == root)
            .then_some(manifest)
    }

    async fn fetch(
        sources: &[&Client],
        node: u32,
        root: &str,
        deadline: Instant,
        wanted: &impl Fn() -> bool,
    ) -> Result<Self, &'static str> {
        fetch(
            sources,
            Lookup { node, block: None },
            deadline,
            wanted,
            |value| Self::checked(value, node, root),
        )
        .await
        .ok_or("manifest unavailable")
    }
}

#[derive(Debug, PartialEq)]
struct Block {
    app: Value,
    hash: String,
    bytes: usize,
}

impl Block {
    fn new(app: Value) -> Result<Self, &'static str> {
        if app["package_id"].as_str().is_none_or(str::is_empty) {
            return Err("missing package id");
        }
        let encoded = wire::encode(&app).map_err(|_| "invalid block")?;
        if encoded.len() > BLOCK_BYTES {
            return Err("block too large");
        }
        Ok(Self {
            app,
            hash: digest(&encoded),
            bytes: encoded.len(),
        })
    }

    async fn fetch(
        sources: &[&Client],
        node: u32,
        hash: &str,
        deadline: Instant,
        wanted: &impl Fn() -> bool,
    ) -> Result<Arc<Self>, &'static str> {
        let query = Lookup {
            node,
            block: Some(hash.to_owned()),
        };
        fetch(sources, query, deadline, wanted, |app| {
            let block = Block::new(app).ok()?;
            (block.hash == hash).then(|| Arc::new(block))
        })
        .await
        .ok_or("block unavailable")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Replica {
    node: u32,
    blocks: Vec<Arc<Block>>,
}

impl Replica {
    /// Only the local Getter CLI supplies this envelope. One app forms one block.
    pub fn capture(node: u32, envelope: Value) -> Result<Self, &'static str> {
        Self::from_apps(node, preview_apps(envelope)?)
    }

    pub fn restore(node: u32, root: &str, apps: Vec<Value>) -> Result<Self, &'static str> {
        let copy = Self::from_apps(node, apps)?;
        if copy.root() != root {
            return Err("cached snapshot does not match its root");
        }
        Ok(copy)
    }

    pub fn from_apps(node: u32, apps: Vec<Value>) -> Result<Self, &'static str> {
        if apps.len() > structure::ITEMS {
            return Err("manifest too large");
        }
        let mut remaining = SNAPSHOT_BYTES;
        let mut blocks = Vec::with_capacity(apps.len());
        for app in apps {
            let block = Block::new(app)?;
            remaining = remaining
                .checked_sub(block.bytes)
                .ok_or("snapshot too large")?;
            blocks.push(Arc::new(block));
        }
        Self::complete(node, blocks)
    }

    fn complete(node: u32, blocks: Vec<Arc<Block>>) -> Result<Self, &'static str> {
        let mut ids = HashSet::new();
        if blocks
            .iter()
            .any(|b| !ids.insert(b.app["package_id"].as_str()))
        {
            return Err("duplicate package id");
        }
        Ok(Self { node, blocks })
    }

    pub fn apps(&self) -> impl Iterator<Item = &Value> {
        self.blocks.iter().map(|block| &block.app)
    }

    fn manifest(&self) -> Manifest {
        Manifest {
            node: self.node,
            blocks: self.blocks.iter().map(|b| b.hash.clone()).collect(),
        }
    }

    pub fn root(&self) -> String {
        self.manifest().root()
    }

    pub fn read(&self, query: Lookup) -> LookupResult {
        if query.node != self.node {
            return Ok(Value::Null);
        }
        match query.block {
            None => Ok(serde_json::json!(self.manifest())),
            Some(hash) => self
                .blocks
                .iter()
                .find(|block| block.hash == hash)
                .map(|block| block.app.clone())
                .ok_or_else(|| ResponseError::new(-32602, "block unavailable")),
        }
    }

    /// Resolve a locally opened response against the signed root before expanding its blocks.
    pub fn staged_apps(&self, root: &str, payload: &Value) -> Option<Vec<Value>> {
        let manifest = Manifest::checked(payload["manifest"].clone(), self.node, root)?;
        let mut remaining = SNAPSHOT_BYTES;
        manifest
            .blocks
            .into_iter()
            .map(|hash| {
                let block = match payload["delta"].get(&hash) {
                    Some(app) => Arc::new(Block::new(app.clone()).ok()?),
                    None => self.blocks.iter().find(|b| b.hash == hash)?.clone(),
                };
                remaining = remaining.checked_sub(block.bytes)?;
                (block.hash == hash).then(|| block.app.clone())
            })
            .collect()
    }

    /// Replace the visible list only after all positions match the approved manifest.
    pub async fn refresh(
        current: &mut Option<Self>,
        node: u32,
        root: &str,
        sources: &[&Client],
    ) -> Result<(), &'static str> {
        Self::refresh_while(current, node, root, sources, || true).await
    }

    pub async fn refresh_while(
        current: &mut Option<Self>,
        node: u32,
        root: &str,
        sources: &[&Client],
        wanted: impl Fn() -> bool,
    ) -> Result<(), &'static str> {
        if current.as_ref().is_some_and(|old| old.node != node) {
            return Err("wrong cache slot");
        }
        if current.as_ref().is_some_and(|old| old.root() == root) {
            return Ok(());
        }
        if sources.len() > SESSIONS {
            return Err("too many sources");
        }
        let deadline = Instant::now() + DEADLINE;
        let next = timeout_at(deadline, async {
            let manifest = Manifest::fetch(sources, node, root, deadline, &wanted).await?;
            let cached: HashMap<_, _> = current
                .iter()
                .flat_map(|old| &old.blocks)
                .map(|block| (&block.hash, block))
                .collect();
            let mut blocks = Vec::with_capacity(manifest.blocks.len());
            let mut remaining = SNAPSHOT_BYTES;
            for hash in &manifest.blocks {
                let block = match cached.get(hash) {
                    Some(block) => Arc::clone(block),
                    None => Block::fetch(sources, node, hash, deadline, &wanted).await?,
                };
                remaining = remaining
                    .checked_sub(block.bytes)
                    .ok_or("snapshot too large")?;
                blocks.push(block);
            }
            Self::complete(node, blocks)
        })
        .await
        .map_err(|_| "refresh deadline")??;
        if Instant::now() >= deadline {
            return Err("refresh deadline");
        }
        *current = Some(next);
        Ok(())
    }
}
