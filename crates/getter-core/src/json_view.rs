//! Lazy, read-only JSON userdata view backed by raw UTF-8 JSON bytes.
//!
//! Instead of building a full `serde_json::Value` DOM and eagerly materializing
//! every nested object/array into Lua tables (which uses ~449 MB RSS and ~913 ms
//! on the 78.75 MiB F-Droid `index-v2.json`), `JsonView` keeps the raw bytes
//! once in an `Arc<Vec<u8>>` and builds shallow key/element byte-range indexes
//! only for the containers Lua actually touches.
//!
//! Note on LuaJIT iteration: `mlua`'s vendored LuaJIT is built without
//! `LUA52COMPAT`, so standard `pairs(userdata)` / `ipairs(userdata)` reject
//! userdata. Explicit iterators are provided both as methods (`v:pairs()`,
//! `v:ipairs()`) and as collision-free functions (`getter.json.pairs(v)`,
//! `getter.json.ipairs(v)`), alongside `#v` (`__len`) and `to_table`.

use mlua::{AnyUserData, Lua, MetaMethod, UserData, UserDataMethods, Value as LuaValue};
use sha2::{Digest, Sha256, Sha512};
use std::any::Any;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const HASH_INDEX_THRESHOLD: usize = 16;
const MAX_JSON_DEPTH: usize = 128;

type ByteRange = (usize, usize);
type ObjectEntry = (ByteRange, ByteRange);
type SharedContainerIndex = Arc<OnceLock<Result<ContainerIndex, String>>>;
type ChildIndexMap = Arc<RwLock<HashMap<ByteRange, SharedContainerIndex>>>;

enum ParsedJsonRoot {
    Container(JsonView),
    Scalar(Arc<Vec<u8>>, usize, usize),
}

const CHILD_CACHE_MIN_BYTES: usize = 64 * 1024;
const VIEW_CACHE_MIN_BYTES: usize = 64 * 1024;
const VIEW_CACHE_MAX_ENTRIES: usize = 4;
const VIEW_CACHE_MAX_BYTES: usize = 96 * 1024 * 1024;
const VIEW_CACHE_IDLE_TTL: Duration = Duration::from_secs(60);
const FILE_STAT_SETTLE_WINDOW: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FileFingerprint {
    path: std::path::PathBuf,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_secs: i64,
    #[cfg(unix)]
    ctime_nanos: i64,
}

impl FileFingerprint {
    fn from_path(path: &Path) -> std::io::Result<(Self, bool)> {
        let meta = std::fs::metadata(path)?;
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        let mtime = modified.duration_since(UNIX_EPOCH).unwrap_or_default();
        let recently_modified = SystemTime::now()
            .duration_since(modified)
            .map(|age| age < FILE_STAT_SETTLE_WINDOW)
            .unwrap_or(true);
        #[cfg(unix)]
        let (dev, ino, ctime_secs, ctime_nanos, recently_changed) = {
            use std::os::unix::fs::MetadataExt;
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let ctime_recent = now_secs.saturating_sub(meta.ctime()) <= 1;
            (
                meta.dev(),
                meta.ino(),
                meta.ctime(),
                meta.ctime_nsec(),
                recently_modified || ctime_recent,
            )
        };
        #[cfg(not(unix))]
        let recently_changed = recently_modified;

        let fp = Self {
            path: path.to_path_buf(),
            len: meta.len(),
            mtime_secs: mtime.as_secs(),
            mtime_nanos: mtime.subsec_nanos(),
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
            #[cfg(unix)]
            ctime_secs,
            #[cfg(unix)]
            ctime_nanos,
        };
        Ok((fp, !recently_changed))
    }
}

enum CachedViewPayload {
    Json(JsonView),
    Generic(Arc<dyn Any + Send + Sync>),
}

struct CachedViewEntry {
    payload: CachedViewPayload,
    sha512_hex: String,
    bytes_len: usize,
    last_used_tick: u64,
    last_used_at: Instant,
}

#[derive(Default)]
struct ProcessJsonViewCache {
    tick: u64,
    total_bytes: usize,
    by_sha256: HashMap<[u8; 32], CachedViewEntry>,
    by_file: HashMap<FileFingerprint, [u8; 32]>,
}

impl ProcessJsonViewCache {
    fn evict_idle(&mut self, now: Instant, ttl: Duration) {
        let mut removed_any = false;
        self.by_sha256.retain(|_, entry| {
            let keep = now.saturating_duration_since(entry.last_used_at) < ttl;
            if !keep {
                self.total_bytes = self.total_bytes.saturating_sub(entry.bytes_len);
                removed_any = true;
            }
            keep
        });
        if removed_any {
            self.by_file
                .retain(|_, sha| self.by_sha256.contains_key(sha));
        }
    }

    fn get_by_sha256_checked(
        &mut self,
        key: &[u8; 32],
        expected_sha512_hex: Option<&str>,
    ) -> Result<Option<JsonView>, String> {
        let now = Instant::now();
        self.evict_idle(now, VIEW_CACHE_IDLE_TTL);
        let Some(entry) = self.by_sha256.get_mut(key) else {
            return Ok(None);
        };
        let CachedViewPayload::Json(ref view) = entry.payload else {
            return Ok(None);
        };
        if let Some(expected_512) = expected_sha512_hex {
            if !entry.sha512_hex.eq_ignore_ascii_case(expected_512) {
                return Err(
                    "JsonView cached content SHA-512 provenance mismatch against pointer"
                        .to_owned(),
                );
            }
        }
        self.tick += 1;
        entry.last_used_tick = self.tick;
        entry.last_used_at = now;
        Ok(Some(view.clone()))
    }

    fn get_generic_by_sha256_checked<T: Send + Sync + 'static>(
        &mut self,
        key: &[u8; 32],
        expected_sha512_hex: Option<&str>,
    ) -> Result<Option<Arc<T>>, String> {
        let now = Instant::now();
        self.evict_idle(now, VIEW_CACHE_IDLE_TTL);
        let Some(entry) = self.by_sha256.get_mut(key) else {
            return Ok(None);
        };
        let CachedViewPayload::Generic(ref arc_any) = entry.payload else {
            return Ok(None);
        };
        let Ok(typed) = Arc::clone(arc_any).downcast::<T>() else {
            return Ok(None);
        };
        if let Some(expected_512) = expected_sha512_hex {
            if !entry.sha512_hex.eq_ignore_ascii_case(expected_512) {
                return Err(
                    "DataView cached content SHA-512 provenance mismatch against pointer"
                        .to_owned(),
                );
            }
        }
        self.tick += 1;
        entry.last_used_tick = self.tick;
        entry.last_used_at = now;
        Ok(Some(typed))
    }

    fn get_by_sha256(&mut self, key: &[u8; 32]) -> Option<JsonView> {
        self.get_by_sha256_checked(key, None).ok().flatten()
    }

    fn get_by_file(&mut self, fp: &FileFingerprint) -> Option<JsonView> {
        let sha = *self.by_file.get(fp)?;
        if let Some(view) = self.get_by_sha256(&sha) {
            Some(view)
        } else {
            self.by_file.remove(fp);
            None
        }
    }

    fn insert_generic(
        &mut self,
        sha256: [u8; 32],
        sha512_hex: String,
        bytes_len: usize,
        payload: Arc<dyn Any + Send + Sync>,
    ) {
        let now = Instant::now();
        self.evict_idle(now, VIEW_CACHE_IDLE_TTL);
        if bytes_len > VIEW_CACHE_MAX_BYTES {
            return;
        }
        self.tick += 1;
        let tick = self.tick;
        if let Some(existing) = self.by_sha256.get_mut(&sha256) {
            existing.last_used_tick = tick;
            existing.last_used_at = now;
            return;
        }
        while self.by_sha256.len() >= VIEW_CACHE_MAX_ENTRIES
            || self.total_bytes.saturating_add(bytes_len) > VIEW_CACHE_MAX_BYTES
        {
            let Some(oldest_key) = self
                .by_sha256
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_tick)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(removed) = self.by_sha256.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_len);
            }
            self.by_file.retain(|_, v| *v != oldest_key);
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes_len);
        self.by_sha256.insert(
            sha256,
            CachedViewEntry {
                payload: CachedViewPayload::Generic(payload),
                sha512_hex,
                bytes_len,
                last_used_tick: tick,
                last_used_at: now,
            },
        );
    }

    fn update_generic_bytes(&mut self, sha256: [u8; 32], new_bytes_len: usize) {
        let now = Instant::now();
        self.evict_idle(now, VIEW_CACHE_IDLE_TTL);
        let Some(old_len) = self.by_sha256.get(&sha256).map(|e| e.bytes_len) else {
            return;
        };
        if new_bytes_len > VIEW_CACHE_MAX_BYTES {
            if let Some(removed) = self.by_sha256.remove(&sha256) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_len);
            }
            self.by_file.retain(|_, v| *v != sha256);
            return;
        }
        self.total_bytes = self
            .total_bytes
            .saturating_sub(old_len)
            .saturating_add(new_bytes_len);
        if let Some(entry) = self.by_sha256.get_mut(&sha256) {
            entry.bytes_len = new_bytes_len;
            self.tick += 1;
            entry.last_used_tick = self.tick;
            entry.last_used_at = now;
        }
        while self.total_bytes > VIEW_CACHE_MAX_BYTES {
            let Some(oldest_key) = self
                .by_sha256
                .iter()
                .filter(|(k, _)| **k != sha256)
                .min_by_key(|(_, entry)| entry.last_used_tick)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(removed) = self.by_sha256.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_len);
            }
            self.by_file.retain(|_, v| *v != oldest_key);
        }
    }

    fn insert(&mut self, sha256: [u8; 32], file_fp: Option<FileFingerprint>, view: JsonView) {
        let now = Instant::now();
        self.evict_idle(now, VIEW_CACHE_IDLE_TTL);
        let bytes_len = view.data.len();
        if bytes_len > VIEW_CACHE_MAX_BYTES {
            return;
        }
        self.tick += 1;
        let tick = self.tick;
        if let Some(existing) = self.by_sha256.get_mut(&sha256) {
            existing.last_used_tick = tick;
            existing.last_used_at = now;
        } else {
            while self.by_sha256.len() >= VIEW_CACHE_MAX_ENTRIES
                || self.total_bytes.saturating_add(bytes_len) > VIEW_CACHE_MAX_BYTES
            {
                let Some(oldest_key) = self
                    .by_sha256
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used_tick)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                if let Some(removed) = self.by_sha256.remove(&oldest_key) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.bytes_len);
                }
                self.by_file.retain(|_, v| *v != oldest_key);
            }
            self.total_bytes = self.total_bytes.saturating_add(bytes_len);
            let sha512_hex = crate::hex_lower(Sha512::digest(view.data.as_slice()));
            self.by_sha256.insert(
                sha256,
                CachedViewEntry {
                    payload: CachedViewPayload::Json(view),
                    sha512_hex,
                    bytes_len,
                    last_used_tick: tick,
                    last_used_at: now,
                },
            );
        }
        if let Some(fp) = file_fp {
            // Drop any stale fingerprint for the same path before inserting.
            self.by_file
                .retain(|existing_fp, _| existing_fp.path != fp.path);
            if self.by_file.len() >= VIEW_CACHE_MAX_ENTRIES * 4 {
                self.by_file.clear();
            }
            self.by_file.insert(fp, sha256);
        }
    }

    fn next_expiry_delay(&self, now: Instant) -> Option<Duration> {
        self.by_sha256
            .values()
            .map(|entry| {
                VIEW_CACHE_IDLE_TTL
                    .saturating_sub(now.saturating_duration_since(entry.last_used_at))
            })
            .min()
    }
}

struct ProcessViewCacheState {
    cache: Mutex<ProcessJsonViewCache>,
    notify: Condvar,
}

fn process_view_cache() -> &'static ProcessViewCacheState {
    static STATE: OnceLock<ProcessViewCacheState> = OnceLock::new();
    STATE.get_or_init(|| {
        let state = ProcessViewCacheState {
            cache: Mutex::new(ProcessJsonViewCache::default()),
            notify: Condvar::new(),
        };
        // Background reaper sleeps indefinitely when cache is empty and wakes
        // only when an entry is due to expire, releasing idle RAM on Android.
        let _ = std::thread::Builder::new()
            .name("json-view-reaper".to_owned())
            .spawn(|| {
                let state = process_view_cache();
                let mut guard = match state.cache.lock() {
                    Ok(g) => g,
                    Err(e) => e.into_inner(),
                };
                loop {
                    let now = Instant::now();
                    guard.evict_idle(now, VIEW_CACHE_IDLE_TTL);
                    match guard.next_expiry_delay(now) {
                        None => {
                            guard = match state.notify.wait(guard) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
                        }
                        Some(delay) => {
                            let wait_for = delay.max(Duration::from_millis(50));
                            guard = match state.notify.wait_timeout(guard, wait_for) {
                                Ok((g, _)) => g,
                                Err(e) => e.into_inner().0,
                            };
                        }
                    }
                }
            });
        state
    })
}

pub(crate) fn shared_cache_get_or_load<T, L, P>(
    expected_sha256: Option<[u8; 32]>,
    expected_sha512_hex: Option<&str>,
    load_bytes: L,
    parse: P,
) -> mlua::Result<Arc<T>>
where
    T: Send + Sync + 'static,
    L: FnOnce() -> mlua::Result<Vec<u8>>,
    P: FnOnce(Vec<u8>, [u8; 32]) -> Result<(T, usize), String>,
{
    let state = process_view_cache();
    if let Some(sha) = expected_sha256 {
        if let Ok(mut cache) = state.cache.lock() {
            if let Some(hit) = cache
                .get_generic_by_sha256_checked::<T>(&sha, expected_sha512_hex)
                .map_err(mlua::Error::external)?
            {
                return Ok(hit);
            }
        }
    }
    let bytes = load_bytes()?;
    let raw_len = bytes.len();
    let actual_sha = sha256_bytes(&bytes);
    if let Some(expected) = expected_sha256 {
        if actual_sha != expected {
            return Err(mlua::Error::external(
                "DataView content SHA-256 mismatch against expected digest",
            ));
        }
    }
    let actual_sha512 = crate::hex_lower(Sha512::digest(&bytes));
    if let Some(expected_512) = expected_sha512_hex {
        if !actual_sha512.eq_ignore_ascii_case(expected_512) {
            return Err(mlua::Error::external(
                "DataView content SHA-512 provenance mismatch against pointer",
            ));
        }
    }
    if raw_len >= VIEW_CACHE_MIN_BYTES {
        if let Ok(mut cache) = state.cache.lock() {
            if let Some(hit) = cache
                .get_generic_by_sha256_checked::<T>(&actual_sha, expected_sha512_hex)
                .map_err(mlua::Error::external)?
            {
                return Ok(hit);
            }
        }
    }
    let (parsed_val, estimated_bytes) = parse(bytes, actual_sha).map_err(mlua::Error::external)?;
    let parsed = Arc::new(parsed_val);
    let accounted_bytes = estimated_bytes.max(raw_len);
    if raw_len >= VIEW_CACHE_MIN_BYTES {
        if let Ok(mut cache) = state.cache.lock() {
            cache.insert_generic(
                actual_sha,
                actual_sha512,
                accounted_bytes,
                Arc::clone(&parsed) as Arc<dyn Any + Send + Sync>,
            );
            state.notify.notify_one();
        }
    }
    Ok(parsed)
}

pub(crate) fn shared_cache_update_bytes(sha256: [u8; 32], new_bytes_len: usize) {
    let state = process_view_cache();
    if let Ok(mut cache) = state.cache.lock() {
        cache.update_generic_bytes(sha256, new_bytes_len);
    }
}

#[cfg(test)]
pub(crate) fn shared_cache_entry_bytes(sha256: &[u8; 32]) -> Option<usize> {
    let state = process_view_cache();
    let cache = state.cache.lock().ok()?;
    cache.by_sha256.get(sha256).map(|e| e.bytes_len)
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonKind {
    Object,
    Array,
}

impl JsonKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Array => "array",
        }
    }
}

enum ContainerIndex {
    Object {
        entries: Vec<ObjectEntry>,
        map: Option<HashMap<String, usize>>,
    },
    Array {
        items: Vec<ByteRange>,
    },
}

/// A read-only lazy view into a JSON object or array stored as raw UTF-8 bytes.
#[derive(Clone)]
pub struct JsonView {
    data: Arc<Vec<u8>>,
    start: usize,
    end: usize,
    kind: JsonKind,
    index: SharedContainerIndex,
    child_indexes: ChildIndexMap,
}

impl JsonView {
    /// Creates a lazy Lua value from raw UTF-8 JSON bytes.
    ///
    /// Object and array roots are returned as a read-only `JsonView` userdata;
    /// scalar roots (strings, numbers, booleans, null) are converted directly
    /// to native Lua values.
    fn from_container_bytes(bytes: Vec<u8>) -> mlua::Result<ParsedJsonRoot> {
        let start = skip_ws(&bytes, 0, bytes.len());
        let end = trim_ws_end(&bytes, start, bytes.len());
        if start >= end {
            return Err(mlua::Error::external("getter.json.view: empty JSON input"));
        }
        match bytes[start] {
            b'{' => {
                if bytes[end - 1] != b'}' {
                    return Err(mlua::Error::external(
                        "getter.json.view: unterminated JSON object or trailing data",
                    ));
                }
                Ok(ParsedJsonRoot::Container(Self {
                    data: Arc::new(bytes),
                    start,
                    end,
                    kind: JsonKind::Object,
                    index: Arc::new(OnceLock::new()),
                    child_indexes: Arc::new(RwLock::new(HashMap::new())),
                }))
            }
            b'[' => {
                if bytes[end - 1] != b']' {
                    return Err(mlua::Error::external(
                        "getter.json.view: unterminated JSON array or trailing data",
                    ));
                }
                Ok(ParsedJsonRoot::Container(Self {
                    data: Arc::new(bytes),
                    start,
                    end,
                    kind: JsonKind::Array,
                    index: Arc::new(OnceLock::new()),
                    child_indexes: Arc::new(RwLock::new(HashMap::new())),
                }))
            }
            _ => {
                let val_end = scan_value_end(&bytes, start, end).map_err(mlua::Error::external)?;
                if val_end != end {
                    return Err(mlua::Error::external(
                        "getter.json.view: trailing data after JSON value",
                    ));
                }
                Ok(ParsedJsonRoot::Scalar(Arc::new(bytes), start, end))
            }
        }
    }

    pub fn into_lua_value(lua: &Lua, bytes: Vec<u8>) -> mlua::Result<LuaValue> {
        match Self::from_container_bytes(bytes)? {
            ParsedJsonRoot::Container(view) => Ok(LuaValue::UserData(lua.create_userdata(view)?)),
            ParsedJsonRoot::Scalar(data, start, end) => {
                let children = Arc::new(RwLock::new(HashMap::new()));
                slice_to_lua_lazy(lua, &data, &children, start, end)
            }
        }
    }

    /// Like `into_lua_value`, but shares parsed `JsonView` roots and large
    /// child container indexes across Lua VMs via a bounded process-wide cache
    /// keyed by content SHA-256 (for payloads >= 64 KiB).
    /// Releases any process-wide cached `JsonView` entries idle longer than `ttl`.
    pub fn purge_idle_cache(ttl: Duration) {
        if let Ok(mut cache) = process_view_cache().cache.lock() {
            cache.evict_idle(Instant::now(), ttl);
        }
    }

    /// Clears all entries from the process-wide `JsonView` cache.
    pub fn clear_cache() {
        if let Ok(mut cache) = process_view_cache().cache.lock() {
            cache.by_sha256.clear();
            cache.by_file.clear();
            cache.total_bytes = 0;
        }
    }

    /// Like `into_lua_value`, but shares parsed `JsonView` roots and large
    /// child container indexes across Lua VMs via a bounded process-wide cache
    /// keyed by content SHA-256 (for payloads >= 64 KiB, <= 96 MiB total, 60s idle TTL).
    pub fn into_lua_value_cached(lua: &Lua, bytes: Vec<u8>) -> mlua::Result<LuaValue> {
        if bytes.len() < VIEW_CACHE_MIN_BYTES {
            return Self::into_lua_value(lua, bytes);
        }
        let key = sha256_bytes(&bytes);
        let state = process_view_cache();
        if let Ok(mut cache) = state.cache.lock() {
            if let Some(view) = cache.get_by_sha256(&key) {
                return Ok(LuaValue::UserData(lua.create_userdata(view)?));
            }
        }
        match Self::from_container_bytes(bytes)? {
            ParsedJsonRoot::Container(view) => {
                if let Ok(mut cache) = state.cache.lock() {
                    cache.insert(key, None, view.clone());
                    state.notify.notify_one();
                }
                Ok(LuaValue::UserData(lua.create_userdata(view)?))
            }
            ParsedJsonRoot::Scalar(data, start, end) => {
                let children = Arc::new(RwLock::new(HashMap::new()));
                slice_to_lua_lazy(lua, &data, &children, start, end)
            }
        }
    }

    /// Looks up a cached `JsonView` by its verified cryptographic content
    /// SHA-256 before invoking `load_bytes`. On a cache miss, the loaded bytes
    /// are verified to match `expected_sha256` before being inserted.
    pub fn into_lua_value_cached_by_sha256<F>(
        lua: &Lua,
        expected_sha256: [u8; 32],
        load_bytes: F,
    ) -> mlua::Result<LuaValue>
    where
        F: FnOnce() -> mlua::Result<Vec<u8>>,
    {
        Self::into_lua_value_cached_by_digests(lua, expected_sha256, None, load_bytes)
    }

    /// Looks up a cached `JsonView` by its verified cryptographic SHA-256 and
    /// optional SHA-512 provenance digest before invoking `load_bytes`.
    /// Rejects both cache hits and misses whose SHA-256 or SHA-512 does not match.
    pub fn into_lua_value_cached_by_digests<F>(
        lua: &Lua,
        expected_sha256: [u8; 32],
        expected_sha512_hex: Option<&str>,
        load_bytes: F,
    ) -> mlua::Result<LuaValue>
    where
        F: FnOnce() -> mlua::Result<Vec<u8>>,
    {
        let state = process_view_cache();
        if let Ok(mut cache) = state.cache.lock() {
            if let Some(view) = cache
                .get_by_sha256_checked(&expected_sha256, expected_sha512_hex)
                .map_err(mlua::Error::external)?
            {
                return Ok(LuaValue::UserData(lua.create_userdata(view)?));
            }
        }
        let bytes = load_bytes()?;
        let actual_sha = sha256_bytes(&bytes);
        if actual_sha != expected_sha256 {
            return Err(mlua::Error::external(
                "JsonView content SHA-256 mismatch against expected digest",
            ));
        }
        if let Some(expected_512) = expected_sha512_hex {
            let actual_512 = crate::hex_lower(Sha512::digest(&bytes));
            if !actual_512.eq_ignore_ascii_case(expected_512) {
                return Err(mlua::Error::external(
                    "JsonView content SHA-512 provenance mismatch against pointer",
                ));
            }
        }
        if bytes.len() < VIEW_CACHE_MIN_BYTES {
            return Self::into_lua_value(lua, bytes);
        }
        match Self::from_container_bytes(bytes)? {
            ParsedJsonRoot::Container(view) => {
                if let Ok(mut cache) = state.cache.lock() {
                    cache.insert(actual_sha, None, view.clone());
                    state.notify.notify_one();
                }
                Ok(LuaValue::UserData(lua.create_userdata(view)?))
            }
            ParsedJsonRoot::Scalar(data, start, end) => {
                let children = Arc::new(RwLock::new(HashMap::new()));
                slice_to_lua_lazy(lua, &data, &children, start, end)
            }
        }
    }

    /// Loads a JSON file into a cached `JsonView`, using a full stat
    /// fingerprint `(path, dev, ino, len, mtime, ctime)` when the file is
    /// settled (> 1s since last modification), and always verifying by content
    /// SHA-256 when recently written or on cache miss.
    pub fn into_lua_value_cached_file(lua: &Lua, path: &Path) -> mlua::Result<LuaValue> {
        let (fp, trust_stat) = FileFingerprint::from_path(path).map_err(|err| {
            mlua::Error::external(format!("failed to stat '{}': {err}", path.display()))
        })?;
        let state = process_view_cache();
        if trust_stat {
            if let Ok(mut cache) = state.cache.lock() {
                if let Some(view) = cache.get_by_file(&fp) {
                    return Ok(LuaValue::UserData(lua.create_userdata(view)?));
                }
            }
        }
        let bytes = std::fs::read(path).map_err(|err| {
            mlua::Error::external(format!("failed to read '{}': {err}", path.display()))
        })?;
        if bytes.len() < VIEW_CACHE_MIN_BYTES {
            return Self::into_lua_value(lua, bytes);
        }
        let sha = sha256_bytes(&bytes);
        if let Ok(mut cache) = state.cache.lock() {
            if let Some(view) = cache.get_by_sha256(&sha) {
                if trust_stat {
                    cache.insert(sha, Some(fp), view.clone());
                }
                return Ok(LuaValue::UserData(lua.create_userdata(view)?));
            }
        }
        match Self::from_container_bytes(bytes)? {
            ParsedJsonRoot::Container(view) => {
                if let Ok(mut cache) = state.cache.lock() {
                    cache.insert(sha, trust_stat.then_some(fp), view.clone());
                    state.notify.notify_one();
                }
                Ok(LuaValue::UserData(lua.create_userdata(view)?))
            }
            ParsedJsonRoot::Scalar(data, start, end) => {
                let children = Arc::new(RwLock::new(HashMap::new()));
                slice_to_lua_lazy(lua, &data, &children, start, end)
            }
        }
    }

    /// Returns whether this view points to a JSON object or array.
    pub fn kind(&self) -> JsonKind {
        self.kind
    }

    fn container_index(&self) -> mlua::Result<&ContainerIndex> {
        let result = self
            .index
            .get_or_init(|| parse_container_index(&self.data, self.start, self.end, self.kind));
        result
            .as_ref()
            .map_err(|err| mlua::Error::external(err.clone()))
    }

    /// Materializes this view recursively into plain Lua tables and scalars
    /// directly from the underlying raw JSON bytes (no `serde_json::Value` DOM).
    pub fn to_lua_table(&self, lua: &Lua) -> mlua::Result<LuaValue> {
        materialize_slice_to_lua(lua, &self.data, self.start, self.end, 0)
    }

    /// Creates a Lua iterator function yielding `(key, value)` pairs for an
    /// object or `(1-based index, value)` pairs for an array, skipping `null`
    /// entries to stay consistent with `pairs(getter.json.decode(...))`.
    pub fn pairs_iterator(&self, lua: &Lua) -> mlua::Result<mlua::Function> {
        let view = self.clone();
        let len = match self.container_index()? {
            ContainerIndex::Object { entries, .. } => entries.len(),
            ContainerIndex::Array { items } => items.len(),
        };
        let cursor = Cell::new(0usize);
        lua.create_function(move |lua, ()| loop {
            let idx = cursor.get();
            if idx >= len {
                return Ok((LuaValue::Nil, LuaValue::Nil));
            }
            cursor.set(idx + 1);
            match view.container_index()? {
                ContainerIndex::Object { entries, .. } => {
                    let ((ks, ke), (vs, ve)) = entries[idx];
                    let v = slice_to_lua_lazy(lua, &view.data, &view.child_indexes, vs, ve)?;
                    if matches!(v, LuaValue::Nil) {
                        continue;
                    }
                    let k = decode_json_string_to_lua(lua, &view.data[ks..ke])?;
                    return Ok((k, v));
                }
                ContainerIndex::Array { items } => {
                    let (vs, ve) = items[idx];
                    let v = slice_to_lua_lazy(lua, &view.data, &view.child_indexes, vs, ve)?;
                    if matches!(v, LuaValue::Nil) {
                        continue;
                    }
                    return Ok((LuaValue::Integer((idx + 1) as mlua::Integer), v));
                }
            }
        })
    }

    /// Creates a Lua iterator function yielding `(1-based index, value)` pairs
    /// for an array (stopping at the first `null`, or empty for an object,
    /// matching Lua `ipairs(getter.json.decode(...))`).
    pub fn ipairs_iterator(&self, lua: &Lua) -> mlua::Result<mlua::Function> {
        let view = self.clone();
        let len = match self.container_index()? {
            ContainerIndex::Array { items } => items.len(),
            ContainerIndex::Object { .. } => 0,
        };
        let cursor = Cell::new(0usize);
        lua.create_function(move |lua, ()| {
            let idx = cursor.get();
            if idx >= len {
                return Ok((LuaValue::Nil, LuaValue::Nil));
            }
            match view.container_index()? {
                ContainerIndex::Array { items } => {
                    let (vs, ve) = items[idx];
                    let v = slice_to_lua_lazy(lua, &view.data, &view.child_indexes, vs, ve)?;
                    if matches!(v, LuaValue::Nil) {
                        cursor.set(len);
                        return Ok((LuaValue::Nil, LuaValue::Nil));
                    }
                    cursor.set(idx + 1);
                    Ok((LuaValue::Integer((idx + 1) as mlua::Integer), v))
                }
                ContainerIndex::Object { .. } => Ok((LuaValue::Nil, LuaValue::Nil)),
            }
        })
    }

    fn lookup_method(lua: &Lua, name: &str) -> mlua::Result<Option<LuaValue>> {
        match name {
            "to_table" => {
                let f = lua.create_function(|lua, ud: AnyUserData| {
                    let view = ud.borrow::<JsonView>()?;
                    view.to_lua_table(lua)
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            "pairs" => {
                let f = lua.create_function(|lua, ud: AnyUserData| {
                    let view = ud.borrow::<JsonView>()?;
                    view.pairs_iterator(lua)
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            "ipairs" => {
                let f = lua.create_function(|lua, ud: AnyUserData| {
                    let view = ud.borrow::<JsonView>()?;
                    view.ipairs_iterator(lua)
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            "kind" => {
                let f = lua.create_function(|_, ud: AnyUserData| {
                    let view = ud.borrow::<JsonView>()?;
                    Ok(view.kind().as_str().to_owned())
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            _ => Ok(None),
        }
    }
}

#[inline]
fn lua_number_to_one_based_index(n: f64) -> Option<usize> {
    if n.is_finite() && n.fract() == 0.0 && n >= 1.0 && n <= (usize::MAX as f64) {
        Some(n as usize)
    } else {
        None
    }
}

impl UserData for JsonView {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: LuaValue| {
            match (this.container_index()?, &key) {
                (ContainerIndex::Object { entries, map }, LuaValue::String(s)) => {
                    let key_str = s.to_str()?;
                    let found = if let Some(map) = map {
                        map.get(key_str.as_ref()).map(|&idx| entries[idx].1)
                    } else {
                        let mut found = None;
                        for ((ks, ke), vr) in entries.iter().rev() {
                            let raw = &this.data[*ks..*ke];
                            let inner = &raw[1..raw.len() - 1];
                            if memchr::memchr(b'\\', inner).is_none() {
                                if inner == key_str.as_bytes() {
                                    found = Some(*vr);
                                    break;
                                }
                            } else if decode_json_string_slice(raw)
                                .map_err(mlua::Error::external)?
                                == key_str.as_ref()
                            {
                                found = Some(*vr);
                                break;
                            }
                        }
                        found
                    };
                    if let Some((vs, ve)) = found {
                        slice_to_lua_lazy(lua, &this.data, &this.child_indexes, vs, ve)
                    } else if let Some(method) = JsonView::lookup_method(lua, key_str.as_ref())? {
                        Ok(method)
                    } else {
                        Ok(LuaValue::Nil)
                    }
                }
                (ContainerIndex::Array { items }, LuaValue::Integer(i)) => {
                    if *i >= 1 && (*i as usize) <= items.len() {
                        let (vs, ve) = items[*i as usize - 1];
                        slice_to_lua_lazy(lua, &this.data, &this.child_indexes, vs, ve)
                    } else {
                        Ok(LuaValue::Nil)
                    }
                }
                (ContainerIndex::Array { items }, LuaValue::Number(n)) => {
                    if let Some(idx) = lua_number_to_one_based_index(*n) {
                        if idx <= items.len() {
                            let (vs, ve) = items[idx - 1];
                            return slice_to_lua_lazy(lua, &this.data, &this.child_indexes, vs, ve);
                        }
                    }
                    Ok(LuaValue::Nil)
                }
                (ContainerIndex::Array { .. }, LuaValue::String(s)) => {
                    let key_str = s.to_str()?;
                    Ok(JsonView::lookup_method(lua, key_str.as_ref())?.unwrap_or(LuaValue::Nil))
                }
                _ => Ok(LuaValue::Nil),
            }
        });

        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, _, (_k, _v): (LuaValue, LuaValue)| -> mlua::Result<()> {
                Err(mlua::Error::external("getter.json.view is read-only"))
            },
        );

        methods.add_meta_method(MetaMethod::Len, |_, this, ()| {
            match this.container_index()? {
                ContainerIndex::Array { items } => Ok(items.len()),
                ContainerIndex::Object { entries, .. } => Ok(entries.len()),
            }
        });
    }
}

/// Installs `view`, `pairs`, `ipairs`, `to_table`, and `kind` helpers onto a
/// `getter.json` table.
pub fn install_json_view_helpers(lua: &Lua, json_table: &mlua::Table) -> mlua::Result<()> {
    let view_fn = lua.create_function(|lua, raw: mlua::LuaString| {
        JsonView::into_lua_value_cached(lua, raw.as_bytes().to_vec())
    })?;
    let pairs_fn = lua.create_function(|lua, ud: AnyUserData| {
        let view = ud.borrow::<JsonView>()?;
        view.pairs_iterator(lua)
    })?;
    let ipairs_fn = lua.create_function(|lua, ud: AnyUserData| {
        let view = ud.borrow::<JsonView>()?;
        view.ipairs_iterator(lua)
    })?;
    let to_table_fn = lua.create_function(|lua, val: LuaValue| match val {
        LuaValue::UserData(ud) => {
            let view = ud.borrow::<JsonView>()?;
            view.to_lua_table(lua)
        }
        other => Ok(other),
    })?;
    let kind_fn = lua.create_function(|_, val: LuaValue| match val {
        LuaValue::UserData(ud) => {
            let view = ud.borrow::<JsonView>()?;
            Ok(view.kind().as_str().to_owned())
        }
        LuaValue::Nil => Ok("null".to_owned()),
        LuaValue::Boolean(_) => Ok("boolean".to_owned()),
        LuaValue::Integer(_) | LuaValue::Number(_) => Ok("number".to_owned()),
        LuaValue::String(_) => Ok("string".to_owned()),
        LuaValue::Table(_) => Ok("table".to_owned()),
        _ => Ok("other".to_owned()),
    })?;

    json_table.set("view", view_fn)?;
    json_table.set("pairs", pairs_fn)?;
    json_table.set("ipairs", ipairs_fn)?;
    json_table.set("to_table", to_table_fn)?;
    json_table.set("kind", kind_fn)?;
    Ok(())
}

#[inline]
fn skip_ws(bytes: &[u8], mut i: usize, end: usize) -> usize {
    while i < end {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            _ => break,
        }
    }
    i
}

#[inline]
fn trim_ws_end(bytes: &[u8], start: usize, mut end: usize) -> usize {
    while end > start {
        match bytes[end - 1] {
            b' ' | b'\t' | b'\r' | b'\n' => end -= 1,
            _ => break,
        }
    }
    end
}

#[inline]
fn scan_string_fast(bytes: &[u8], start: usize, end: usize) -> Result<usize, String> {
    if start >= end || bytes[start] != b'"' {
        return Err(format!("expected quote for JSON string at byte {start}"));
    }
    let mut i = start + 1;
    while i < end {
        let Some(offset) = memchr::memchr2(b'"', b'\\', &bytes[i..end]) else {
            return Err("unterminated JSON string".to_owned());
        };
        i += offset;
        if bytes[i] == b'"' {
            return Ok(i + 1);
        }
        i += 2;
        if i > end {
            return Err("unterminated escape in JSON string".to_owned());
        }
    }
    Err("unterminated JSON string".to_owned())
}

fn scan_value_end(bytes: &[u8], start: usize, end: usize) -> Result<usize, String> {
    if start >= end {
        return Err("unexpected EOF in JSON value".to_owned());
    }
    match bytes[start] {
        b'"' => scan_string_fast(bytes, start, end),
        b'{' | b'[' => {
            let mut stack = [0u8; MAX_JSON_DEPTH];
            stack[0] = if bytes[start] == b'{' { b'}' } else { b']' };
            let mut depth: usize = 1;
            let mut i = start + 1;
            while i < end {
                let c = bytes[i];
                if c == b'"' {
                    i = scan_string_fast(bytes, i, end)?;
                    continue;
                }
                if c == b'{' || c == b'[' {
                    if depth >= MAX_JSON_DEPTH {
                        return Err(format!(
                            "JSON nesting depth exceeds maximum ({MAX_JSON_DEPTH})"
                        ));
                    }
                    stack[depth] = if c == b'{' { b'}' } else { b']' };
                    depth += 1;
                } else if c == b'}' || c == b']' {
                    if depth == 0 || stack[depth - 1] != c {
                        return Err(format!("mismatched closing '{}' at byte {i}", c as char));
                    }
                    depth -= 1;
                    if depth == 0 {
                        return Ok(i + 1);
                    }
                }
                i += 1;
            }
            Err("unterminated JSON container".to_owned())
        }
        b'}' | b']' | b',' | b':' => Err(format!(
            "unexpected JSON token '{}' at byte {start}",
            bytes[start] as char
        )),
        _ => {
            let mut i = start + 1;
            while i < end {
                match bytes[i] {
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n' => break,
                    _ => i += 1,
                }
            }
            Ok(i)
        }
    }
}

fn decode_json_string_slice(raw_quoted: &[u8]) -> Result<String, String> {
    if raw_quoted.len() < 2 || raw_quoted[0] != b'"' || raw_quoted[raw_quoted.len() - 1] != b'"' {
        return Err("invalid JSON string token".to_owned());
    }
    let inner = &raw_quoted[1..raw_quoted.len() - 1];
    if memchr::memchr(b'\\', inner).is_none() {
        if inner.iter().any(|&b| b < 0x20) {
            return Err("unescaped control character in JSON string".to_owned());
        }
        std::str::from_utf8(inner)
            .map(ToOwned::to_owned)
            .map_err(|err| format!("invalid UTF-8 in JSON string: {err}"))
    } else {
        serde_json::from_slice::<String>(raw_quoted)
            .map_err(|err| format!("invalid JSON string escape: {err}"))
    }
}

fn decode_json_string_to_lua(lua: &Lua, raw_quoted: &[u8]) -> mlua::Result<LuaValue> {
    if raw_quoted.len() < 2 || raw_quoted[0] != b'"' || raw_quoted[raw_quoted.len() - 1] != b'"' {
        return Err(mlua::Error::external("invalid JSON string token"));
    }
    let inner = &raw_quoted[1..raw_quoted.len() - 1];
    if memchr::memchr(b'\\', inner).is_none() {
        if inner.iter().any(|&b| b < 0x20) {
            return Err(mlua::Error::external(
                "unescaped control character in JSON string",
            ));
        }
        let s = std::str::from_utf8(inner).map_err(mlua::Error::external)?;
        Ok(LuaValue::String(lua.create_string(s)?))
    } else {
        let decoded: String = serde_json::from_slice(raw_quoted).map_err(mlua::Error::external)?;
        Ok(LuaValue::String(lua.create_string(&decoded)?))
    }
}

fn dedup_small_object_entries(data: &[u8], entries: &mut Vec<ObjectEntry>) -> Result<(), String> {
    let mut decoded_keys: Vec<Cow<'_, str>> = Vec::with_capacity(entries.len());
    for ((ks, ke), _) in entries.iter() {
        let raw = &data[*ks..*ke];
        let inner = &raw[1..raw.len() - 1];
        if memchr::memchr(b'\\', inner).is_none() {
            if inner.iter().any(|&b| b < 0x20) {
                return Err("unescaped control character in JSON string".to_owned());
            }
            let s = std::str::from_utf8(inner)
                .map_err(|err| format!("invalid UTF-8 in JSON string: {err}"))?;
            decoded_keys.push(Cow::Borrowed(s));
        } else {
            decoded_keys.push(Cow::Owned(decode_json_string_slice(raw)?));
        }
    }
    if entries.len() <= 1 {
        return Ok(());
    }
    let mut keep = [true; HASH_INDEX_THRESHOLD];
    let mut any_dup = false;
    for i in 0..decoded_keys.len() {
        for j in (i + 1)..decoded_keys.len() {
            if decoded_keys[i] == decoded_keys[j] {
                keep[i] = false;
                any_dup = true;
                break;
            }
        }
    }
    if any_dup {
        let mut idx = 0usize;
        entries.retain(|_| {
            let k = keep[idx];
            idx += 1;
            k
        });
    }
    Ok(())
}

fn parse_container_index(
    data: &[u8],
    start: usize,
    end: usize,
    kind: JsonKind,
) -> Result<ContainerIndex, String> {
    match kind {
        JsonKind::Object => {
            if end.saturating_sub(start) < 2 || data[start] != b'{' || data[end - 1] != b'}' {
                return Err("malformed JSON object bounds".to_owned());
            }
            let mut entries = Vec::new();
            let mut i = skip_ws(data, start + 1, end - 1);
            if i == end - 1 {
                return Ok(ContainerIndex::Object { entries, map: None });
            }
            while i < end - 1 {
                if data[i] != b'"' {
                    return Err(format!("expected quote for JSON object key at byte {i}"));
                }
                let key_end = scan_string_fast(data, i, end - 1)?;
                let key_range = (i, key_end);
                i = skip_ws(data, key_end, end - 1);
                if i >= end - 1 || data[i] != b':' {
                    return Err(format!("expected ':' after JSON object key at byte {i}"));
                }
                i = skip_ws(data, i + 1, end - 1);
                if i >= end - 1 {
                    return Err(format!("expected JSON value after ':' at byte {i}"));
                }
                let val_end = scan_value_end(data, i, end - 1)?;
                entries.push((key_range, (i, val_end)));
                i = skip_ws(data, val_end, end - 1);
                if i == end - 1 {
                    break;
                }
                if data[i] == b',' {
                    i = skip_ws(data, i + 1, end - 1);
                    if i == end - 1 {
                        return Err(format!("trailing comma in JSON object at byte {i}"));
                    }
                } else {
                    return Err(format!("expected ',' or '}}' in JSON object at byte {i}"));
                }
            }
            let map = if entries.len() > HASH_INDEX_THRESHOLD {
                let mut m = HashMap::with_capacity(entries.len());
                let mut has_dups = false;
                for (idx, ((ks, ke), _)) in entries.iter().enumerate() {
                    let key = decode_json_string_slice(&data[*ks..*ke])?;
                    if m.insert(key, idx).is_some() {
                        has_dups = true;
                    }
                }
                if has_dups {
                    let mut keep = vec![false; entries.len()];
                    for &idx in m.values() {
                        keep[idx] = true;
                    }
                    let mut compacted = Vec::with_capacity(m.len());
                    let mut new_map = HashMap::with_capacity(m.len());
                    for (old_idx, entry) in entries.into_iter().enumerate() {
                        if keep[old_idx] {
                            let new_idx = compacted.len();
                            let key = decode_json_string_slice(&data[entry.0 .0..entry.0 .1])?;
                            compacted.push(entry);
                            new_map.insert(key, new_idx);
                        }
                    }
                    entries = compacted;
                    m = new_map;
                }
                Some(m)
            } else {
                dedup_small_object_entries(data, &mut entries)?;
                None
            };
            Ok(ContainerIndex::Object { entries, map })
        }
        JsonKind::Array => {
            if end.saturating_sub(start) < 2 || data[start] != b'[' || data[end - 1] != b']' {
                return Err("malformed JSON array bounds".to_owned());
            }
            let mut items = Vec::new();
            let mut i = skip_ws(data, start + 1, end - 1);
            if i == end - 1 {
                return Ok(ContainerIndex::Array { items });
            }
            while i < end - 1 {
                let val_end = scan_value_end(data, i, end - 1)?;
                items.push((i, val_end));
                i = skip_ws(data, val_end, end - 1);
                if i == end - 1 {
                    break;
                }
                if data[i] == b',' {
                    i = skip_ws(data, i + 1, end - 1);
                    if i == end - 1 {
                        return Err(format!("trailing comma in JSON array at byte {i}"));
                    }
                } else {
                    return Err(format!("expected ',' or ']' in JSON array at byte {i}"));
                }
            }
            Ok(ContainerIndex::Array { items })
        }
    }
}

fn parse_scalar_slice_to_lua(lua: &Lua, slice: &[u8]) -> mlua::Result<LuaValue> {
    if slice.is_empty() {
        return Err(mlua::Error::external("empty JSON scalar"));
    }
    match slice[0] {
        b'"' => decode_json_string_to_lua(lua, slice),
        b't' => {
            if slice == b"true" {
                Ok(LuaValue::Boolean(true))
            } else {
                Err(mlua::Error::external("invalid JSON literal"))
            }
        }
        b'f' => {
            if slice == b"false" {
                Ok(LuaValue::Boolean(false))
            } else {
                Err(mlua::Error::external("invalid JSON literal"))
            }
        }
        b'n' => {
            if slice == b"null" {
                Ok(LuaValue::Nil)
            } else {
                Err(mlua::Error::external("invalid JSON literal"))
            }
        }
        b'-' | b'0'..=b'9' => {
            let num: serde_json::Number =
                serde_json::from_slice(slice).map_err(mlua::Error::external)?;
            if let Some(i) = num.as_i64() {
                match mlua::Integer::try_from(i) {
                    Ok(lua_int) => Ok(LuaValue::Integer(lua_int)),
                    #[allow(unreachable_patterns)]
                    Err(_) => Ok(LuaValue::Number(i as f64)),
                }
            } else if let Some(u) = num.as_u64() {
                if let Ok(lua_int) = mlua::Integer::try_from(u) {
                    Ok(LuaValue::Integer(lua_int))
                } else {
                    Ok(LuaValue::Number(u as f64))
                }
            } else if let Some(f) = num.as_f64() {
                Ok(LuaValue::Number(f))
            } else {
                Err(mlua::Error::external("unsupported JSON number"))
            }
        }
        _ => Err(mlua::Error::external("invalid JSON token")),
    }
}

fn shared_child_index(
    child_indexes: &ChildIndexMap,
    start: usize,
    end: usize,
) -> SharedContainerIndex {
    if end.saturating_sub(start) < CHILD_CACHE_MIN_BYTES {
        return Arc::new(OnceLock::new());
    }
    let key = (start, end);
    if let Ok(guard) = child_indexes.read() {
        if let Some(existing) = guard.get(&key) {
            return Arc::clone(existing);
        }
    }
    if let Ok(mut guard) = child_indexes.write() {
        return Arc::clone(
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(OnceLock::new())),
        );
    }
    Arc::new(OnceLock::new())
}

fn slice_to_lua_lazy(
    lua: &Lua,
    data: &Arc<Vec<u8>>,
    child_indexes: &ChildIndexMap,
    start: usize,
    end: usize,
) -> mlua::Result<LuaValue> {
    let slice = &data[start..end];
    if slice.is_empty() {
        return Err(mlua::Error::external("empty JSON value"));
    }
    match slice[0] {
        b'{' => Ok(LuaValue::UserData(lua.create_userdata(JsonView {
            data: Arc::clone(data),
            start,
            end,
            kind: JsonKind::Object,
            index: shared_child_index(child_indexes, start, end),
            child_indexes: Arc::clone(child_indexes),
        })?)),
        b'[' => Ok(LuaValue::UserData(lua.create_userdata(JsonView {
            data: Arc::clone(data),
            start,
            end,
            kind: JsonKind::Array,
            index: shared_child_index(child_indexes, start, end),
            child_indexes: Arc::clone(child_indexes),
        })?)),
        _ => parse_scalar_slice_to_lua(lua, slice),
    }
}

fn materialize_slice_to_lua(
    lua: &Lua,
    data: &[u8],
    start: usize,
    end: usize,
    depth: usize,
) -> mlua::Result<LuaValue> {
    if depth > MAX_JSON_DEPTH {
        return Err(mlua::Error::external(format!(
            "JSON nesting depth exceeds maximum ({MAX_JSON_DEPTH})"
        )));
    }
    let slice = &data[start..end];
    if slice.is_empty() {
        return Err(mlua::Error::external("empty JSON value"));
    }
    match slice[0] {
        b'{' => {
            let index = parse_container_index(data, start, end, JsonKind::Object)
                .map_err(mlua::Error::external)?;
            let ContainerIndex::Object { entries, .. } = index else {
                unreachable!()
            };
            let tbl = lua.create_table_with_capacity(0, entries.len())?;
            for ((ks, ke), (vs, ve)) in entries {
                let key = decode_json_string_to_lua(lua, &data[ks..ke])?;
                let val = materialize_slice_to_lua(lua, data, vs, ve, depth + 1)?;
                tbl.raw_set(key, val)?;
            }
            Ok(LuaValue::Table(tbl))
        }
        b'[' => {
            let index = parse_container_index(data, start, end, JsonKind::Array)
                .map_err(mlua::Error::external)?;
            let ContainerIndex::Array { items } = index else {
                unreachable!()
            };
            let tbl = lua.create_table_with_capacity(items.len(), 0)?;
            for (idx, (vs, ve)) in items.into_iter().enumerate() {
                let val = materialize_slice_to_lua(lua, data, vs, ve, depth + 1)?;
                tbl.raw_set(idx + 1, val)?;
            }
            Ok(LuaValue::Table(tbl))
        }
        _ => parse_scalar_slice_to_lua(lua, slice),
    }
}

/// Generic backend trait for read-only, Rust-backed lazy views exposed to Lua.
///
/// Any structured source (JSON bytes, XML, catalog/SQLite rows, native
/// extension payloads, etc.) can implement `DataViewBackend` and be wrapped in
/// `LuaDataView` to get uniform `__index`, `__len`, `__newindex` (read-only),
/// explicit iteration (`getter.view.pairs` / `ipairs`), `to_table`, and
/// transparent acceptance wherever getter converts Lua values back to JSON.
pub trait DataViewBackend: Send + Sync {
    fn kind(&self) -> JsonKind;
    fn len(&self) -> Result<usize, String>;
    fn is_empty(&self) -> Result<bool, String> {
        Ok(self.len()? == 0)
    }
    fn get_key(&self, lua: &Lua, key: &str) -> mlua::Result<Option<LuaValue>>;
    fn get_index(&self, lua: &Lua, index: usize) -> mlua::Result<Option<LuaValue>>;
    fn iter_pair(&self, lua: &Lua, cursor: usize) -> mlua::Result<Option<(LuaValue, LuaValue)>>;
    fn to_lua_table(&self, lua: &Lua) -> mlua::Result<LuaValue>;
    fn to_json_value(&self) -> Result<serde_json::Value, String>;
}

impl JsonView {
    /// Converts the viewed JSON slice into a `serde_json::Value`, allowing
    /// `JsonView` userdata to be passed transparently to `getter.json.encode`,
    /// returned package candidates, and `getter.cache.put`.
    pub fn to_json_value(&self) -> Result<serde_json::Value, String> {
        serde_json::from_slice(&self.data[self.start..self.end])
            .map_err(|err| format!("failed to materialize JsonView to JSON: {err}"))
    }
}

impl DataViewBackend for JsonView {
    fn kind(&self) -> JsonKind {
        self.kind
    }

    fn len(&self) -> Result<usize, String> {
        match self.container_index().map_err(|e| e.to_string())? {
            ContainerIndex::Array { items } => Ok(items.len()),
            ContainerIndex::Object { entries, .. } => Ok(entries.len()),
        }
    }

    fn get_key(&self, lua: &Lua, key: &str) -> mlua::Result<Option<LuaValue>> {
        let ContainerIndex::Object { entries, map } = self.container_index()? else {
            return Ok(None);
        };
        let found = if let Some(map) = map {
            map.get(key).map(|&idx| entries[idx].1)
        } else {
            let mut found = None;
            for ((ks, ke), vr) in entries.iter().rev() {
                let raw = &self.data[*ks..*ke];
                let inner = &raw[1..raw.len() - 1];
                if memchr::memchr(b'\\', inner).is_none() {
                    if inner == key.as_bytes() {
                        found = Some(*vr);
                        break;
                    }
                } else if decode_json_string_slice(raw).map_err(mlua::Error::external)? == key {
                    found = Some(*vr);
                    break;
                }
            }
            found
        };
        match found {
            Some((vs, ve)) => Ok(Some(slice_to_lua_lazy(
                lua,
                &self.data,
                &self.child_indexes,
                vs,
                ve,
            )?)),
            None => Ok(None),
        }
    }

    fn get_index(&self, lua: &Lua, index: usize) -> mlua::Result<Option<LuaValue>> {
        let ContainerIndex::Array { items } = self.container_index()? else {
            return Ok(None);
        };
        match items.get(index) {
            Some(&(vs, ve)) => Ok(Some(slice_to_lua_lazy(
                lua,
                &self.data,
                &self.child_indexes,
                vs,
                ve,
            )?)),
            None => Ok(None),
        }
    }

    fn iter_pair(&self, lua: &Lua, cursor: usize) -> mlua::Result<Option<(LuaValue, LuaValue)>> {
        match self.container_index()? {
            ContainerIndex::Object { entries, .. } => {
                let Some(&((ks, ke), (vs, ve))) = entries.get(cursor) else {
                    return Ok(None);
                };
                let k = decode_json_string_to_lua(lua, &self.data[ks..ke])?;
                let v = slice_to_lua_lazy(lua, &self.data, &self.child_indexes, vs, ve)?;
                Ok(Some((k, v)))
            }
            ContainerIndex::Array { items } => {
                let Some(&(vs, ve)) = items.get(cursor) else {
                    return Ok(None);
                };
                let v = slice_to_lua_lazy(lua, &self.data, &self.child_indexes, vs, ve)?;
                Ok(Some((LuaValue::Integer((cursor + 1) as mlua::Integer), v)))
            }
        }
    }

    fn to_lua_table(&self, lua: &Lua) -> mlua::Result<LuaValue> {
        JsonView::to_lua_table(self, lua)
    }

    fn to_json_value(&self) -> Result<serde_json::Value, String> {
        JsonView::to_json_value(self)
    }
}

/// Generic read-only Lua userdata wrapper for any `DataViewBackend`.
#[derive(Clone)]
pub struct LuaDataView(pub Arc<dyn DataViewBackend>);

impl LuaDataView {
    pub fn new(backend: impl DataViewBackend + 'static) -> Self {
        Self(Arc::new(backend))
    }

    pub fn to_json_value(&self) -> Result<serde_json::Value, String> {
        self.0.to_json_value()
    }

    pub fn to_lua_table(&self, lua: &Lua) -> mlua::Result<LuaValue> {
        self.0.to_lua_table(lua)
    }

    pub fn pairs_iterator(&self, lua: &Lua) -> mlua::Result<mlua::Function> {
        let backend = Arc::clone(&self.0);
        let cursor = Cell::new(0usize);
        lua.create_function(move |lua, ()| loop {
            let idx = cursor.get();
            match backend.iter_pair(lua, idx)? {
                Some((k, v)) => {
                    cursor.set(idx + 1);
                    if matches!(v, LuaValue::Nil) {
                        continue;
                    }
                    return Ok((k, v));
                }
                None => return Ok((LuaValue::Nil, LuaValue::Nil)),
            }
        })
    }

    pub fn ipairs_iterator(&self, lua: &Lua) -> mlua::Result<mlua::Function> {
        let backend = Arc::clone(&self.0);
        let is_array = backend.kind() == JsonKind::Array;
        let cursor = Cell::new(0usize);
        let stopped = Cell::new(false);
        lua.create_function(move |lua, ()| {
            if !is_array || stopped.get() {
                return Ok((LuaValue::Nil, LuaValue::Nil));
            }
            let idx = cursor.get();
            match backend.get_index(lua, idx)? {
                Some(v) => {
                    if matches!(v, LuaValue::Nil) {
                        stopped.set(true);
                        return Ok((LuaValue::Nil, LuaValue::Nil));
                    }
                    cursor.set(idx + 1);
                    Ok((LuaValue::Integer((idx + 1) as mlua::Integer), v))
                }
                None => {
                    stopped.set(true);
                    Ok((LuaValue::Nil, LuaValue::Nil))
                }
            }
        })
    }

    fn lookup_method(lua: &Lua, name: &str) -> mlua::Result<Option<LuaValue>> {
        match name {
            "to_table" => {
                let f = lua.create_function(|lua, ud: AnyUserData| {
                    let view = ud.borrow::<LuaDataView>()?;
                    view.to_lua_table(lua)
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            "pairs" => {
                let f = lua.create_function(|lua, ud: AnyUserData| {
                    let view = ud.borrow::<LuaDataView>()?;
                    view.pairs_iterator(lua)
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            "ipairs" => {
                let f = lua.create_function(|lua, ud: AnyUserData| {
                    let view = ud.borrow::<LuaDataView>()?;
                    view.ipairs_iterator(lua)
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            "kind" => {
                let f = lua.create_function(|_, ud: AnyUserData| {
                    let view = ud.borrow::<LuaDataView>()?;
                    Ok(view.0.kind().as_str().to_owned())
                })?;
                Ok(Some(LuaValue::Function(f)))
            }
            _ => Ok(None),
        }
    }
}

impl UserData for LuaDataView {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: LuaValue| match key {
            LuaValue::String(s) => {
                let key_str = s.to_str()?;
                if let Some(val) = this.0.get_key(lua, key_str.as_ref())? {
                    return Ok(val);
                }
                Ok(LuaDataView::lookup_method(lua, key_str.as_ref())?.unwrap_or(LuaValue::Nil))
            }
            LuaValue::Integer(i) if i >= 1 => Ok(this
                .0
                .get_index(lua, (i - 1) as usize)?
                .unwrap_or(LuaValue::Nil)),
            LuaValue::Number(n) => {
                if let Some(idx) = lua_number_to_one_based_index(n) {
                    return Ok(this.0.get_index(lua, idx - 1)?.unwrap_or(LuaValue::Nil));
                }
                Ok(LuaValue::Nil)
            }
            _ => Ok(LuaValue::Nil),
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, _, (_k, _v): (LuaValue, LuaValue)| -> mlua::Result<()> {
                Err(mlua::Error::external("getter.view is read-only"))
            },
        );
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| {
            this.0.len().map_err(mlua::Error::external)
        });
    }
}

/// Attempts to materialize a Lua userdata view (`JsonView` or `LuaDataView`)
/// into a `serde_json::Value`. Returns `Ok(None)` if the userdata is not a
/// getter view.
pub fn try_userdata_to_json(ud: &AnyUserData) -> Result<Option<serde_json::Value>, String> {
    if let Ok(view) = ud.borrow::<JsonView>() {
        return view.to_json_value().map(Some);
    }
    if let Ok(view) = ud.borrow::<LuaDataView>() {
        return view.to_json_value().map(Some);
    }
    Ok(None)
}

/// Installs generic `getter.view` helpers (`is_view`, `kind`, `pairs`,
/// `ipairs`, `to_table`) that work uniformly on both Rust-backed views
/// (`JsonView` / `LuaDataView`) and native Lua tables.
pub fn install_view_helpers(lua: &Lua, view_table: &mlua::Table) -> mlua::Result<()> {
    let is_view = lua.create_function(|_, val: LuaValue| match val {
        LuaValue::UserData(ud) => Ok(ud.is::<JsonView>() || ud.is::<LuaDataView>()),
        _ => Ok(false),
    })?;
    let kind_fn = lua.create_function(|_, val: LuaValue| match val {
        LuaValue::UserData(ud) => {
            if let Ok(view) = ud.borrow::<JsonView>() {
                Ok(view.kind().as_str().to_owned())
            } else if let Ok(view) = ud.borrow::<LuaDataView>() {
                Ok(view.0.kind().as_str().to_owned())
            } else {
                Ok("userdata".to_owned())
            }
        }
        LuaValue::Nil => Ok("null".to_owned()),
        LuaValue::Boolean(_) => Ok("boolean".to_owned()),
        LuaValue::Integer(_) | LuaValue::Number(_) => Ok("number".to_owned()),
        LuaValue::String(_) => Ok("string".to_owned()),
        LuaValue::Table(_) => Ok("table".to_owned()),
        _ => Ok("other".to_owned()),
    })?;
    let pairs_fn = lua.create_function(|lua, val: LuaValue| match val {
        LuaValue::UserData(ud) => {
            if let Ok(view) = ud.borrow::<JsonView>() {
                Ok((
                    LuaValue::Function(view.pairs_iterator(lua)?),
                    LuaValue::Nil,
                    LuaValue::Nil,
                ))
            } else if let Ok(view) = ud.borrow::<LuaDataView>() {
                Ok((
                    LuaValue::Function(view.pairs_iterator(lua)?),
                    LuaValue::Nil,
                    LuaValue::Nil,
                ))
            } else {
                Err(mlua::Error::external(
                    "getter.view.pairs expects a view or table",
                ))
            }
        }
        LuaValue::Table(tbl) => {
            let pairs_global: mlua::Function = lua.globals().get("pairs")?;
            pairs_global.call::<(LuaValue, LuaValue, LuaValue)>(tbl)
        }
        _ => Err(mlua::Error::external(
            "getter.view.pairs expects a view or table",
        )),
    })?;
    let ipairs_fn = lua.create_function(|lua, val: LuaValue| match val {
        LuaValue::UserData(ud) => {
            if let Ok(view) = ud.borrow::<JsonView>() {
                Ok((
                    LuaValue::Function(view.ipairs_iterator(lua)?),
                    LuaValue::Nil,
                    LuaValue::Nil,
                ))
            } else if let Ok(view) = ud.borrow::<LuaDataView>() {
                Ok((
                    LuaValue::Function(view.ipairs_iterator(lua)?),
                    LuaValue::Nil,
                    LuaValue::Nil,
                ))
            } else {
                Err(mlua::Error::external(
                    "getter.view.ipairs expects a view or table",
                ))
            }
        }
        LuaValue::Table(tbl) => {
            let ipairs_global: mlua::Function = lua.globals().get("ipairs")?;
            ipairs_global.call::<(LuaValue, LuaValue, LuaValue)>(tbl)
        }
        _ => Err(mlua::Error::external(
            "getter.view.ipairs expects a view or table",
        )),
    })?;
    let to_table_fn = lua.create_function(|lua, val: LuaValue| match val {
        LuaValue::UserData(ud) => {
            if let Ok(view) = ud.borrow::<JsonView>() {
                view.to_lua_table(lua)
            } else if let Ok(view) = ud.borrow::<LuaDataView>() {
                view.to_lua_table(lua)
            } else {
                Ok(LuaValue::UserData(ud))
            }
        }
        other => Ok(other),
    })?;

    view_table.set("is_view", is_view)?;
    view_table.set("kind", kind_fn)?;
    view_table.set("pairs", pairs_fn)?;
    view_table.set("ipairs", ipairs_fn)?;
    view_table.set("to_table", to_table_fn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_lua() -> Lua {
        let lua = Lua::new();
        let getter = lua.create_table().unwrap();
        let json = lua.create_table().unwrap();
        install_json_view_helpers(&lua, &json).unwrap();
        getter.set("json", json).unwrap();
        lua.globals().set("getter", getter).unwrap();
        lua
    }

    #[test]
    fn lazy_view_indexes_nested_objects_arrays_and_scalars() {
        let lua = test_lua();
        let res: String = lua
            .load(
                r#"
                local raw = '{"name":"demo","count":42,"pi":3.5,"ok":true,"empty":null,"arr":[10,"two",{"x":"hi\\nworld"}],"escaped":{"a\\"b":7}}'
                local v = getter.json.view(raw)
                assert(v:kind() == "object")
                assert(getter.json.kind(v) == "object")
                assert(v.name == "demo")
                assert(v.count == 42)
                assert(v.pi == 3.5)
                assert(v.ok == true)
                assert(v.empty == nil)
                assert(v.missing == nil)
                assert(#v == 7)
                assert(v.arr:kind() == "array")
                assert(#v.arr == 3)
                assert(v.arr[1] == 10)
                assert(v.arr[2] == "two")
                assert(v.arr[3].x == "hi\nworld")
                assert(v.arr[0] == nil)
                assert(v.arr[4] == nil)
                assert(v.escaped['a"b'] == 7)
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn lazy_view_iterators_and_to_table_work() {
        let lua = test_lua();
        let res: String = lua
            .load(
                r#"
                local v = getter.json.view('{"k1":1,"k2":2,"arr":[10,20,30]}')
                local sum_obj = 0
                for k, val in v:pairs() do
                    if type(val) == "number" then sum_obj = sum_obj + val end
                end
                assert(sum_obj == 3)

                local sum_arr = 0
                for i, val in v.arr:ipairs() do
                    sum_arr = sum_arr + i * val
                end
                assert(sum_arr == 140)

                local sum_fn = 0
                for _, val in getter.json.pairs(v.arr) do
                    sum_fn = sum_fn + val
                end
                assert(sum_fn == 60)

                local tbl = v:to_table()
                assert(type(tbl) == "table")
                assert(tbl.k1 == 1 and tbl.k2 == 2)
                assert(tbl.arr[1] == 10 and tbl.arr[3] == 30)

                local tbl2 = getter.json.to_table(v.arr)
                assert(type(tbl2) == "table" and tbl2[2] == 20)
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn lazy_view_is_read_only_and_handles_key_collisions() {
        let lua = test_lua();
        let res: String = lua
            .load(
                r#"
                local v = getter.json.view('{"to_table": 99, "pairs": "hello"}')
                -- Real JSON keys take precedence over method names
                assert(v.to_table == 99)
                assert(v.pairs == "hello")
                -- Collision-free free functions still work
                local t = getter.json.to_table(v)
                assert(t.to_table == 99 and t.pairs == "hello")
                local count = 0
                for _ in getter.json.pairs(v) do count = count + 1 end
                assert(count == 2)
                -- Read-only enforcement
                local ok, err = pcall(function() v.to_table = 1 end)
                assert(not ok)
                assert(tostring(err):find("read%-only"))
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn lazy_view_uses_hash_index_for_large_objects_and_rejects_malformed_json() {
        let lua = test_lua();
        let mut pairs = Vec::new();
        for i in 0..40 {
            pairs.push(format!(r#""pkg.{i}":{{"v":{i}}}"#));
        }
        let big = format!("{{{}}}", pairs.join(","));
        lua.globals().set("big_raw", big).unwrap();
        let res: String = lua
            .load(
                r#"
                local v = getter.json.view(big_raw)
                assert(#v == 40)
                assert(v["pkg.0"].v == 0)
                assert(v["pkg.39"].v == 39)
                assert(v["pkg.999"] == nil)

                -- Scalar root works
                assert(getter.json.view("123") == 123)
                assert(getter.json.view('"abc"') == "abc")
                assert(getter.json.view("true") == true)
                assert(getter.json.view("null") == nil)

                -- Malformed inputs error cleanly
                local ok1 = pcall(function() return getter.json.view("") end)
                assert(not ok1)
                local ok2 = pcall(function() return getter.json.view("{1:2}").a end)
                assert(not ok2)
                local ok3 = pcall(function() return getter.json.view('{"a":1,}')["a"] end)
                assert(not ok3)
                local ok4 = pcall(function() return getter.json.view("123 trailing") end)
                assert(not ok4)
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn generic_view_helpers_work_on_views_and_plain_tables_and_encode() {
        let lua = test_lua();
        let getter: mlua::Table = lua.globals().get("getter").unwrap();
        let view_tbl = lua.create_table().unwrap();
        install_view_helpers(&lua, &view_tbl).unwrap();
        getter.set("view", view_tbl).unwrap();

        let encode_fn = lua
            .create_function(|_, val: LuaValue| match val {
                LuaValue::UserData(ud) => {
                    let json = try_userdata_to_json(&ud)
                        .map_err(mlua::Error::external)?
                        .ok_or_else(|| mlua::Error::external("not a view"))?;
                    serde_json::to_string(&json).map_err(mlua::Error::external)
                }
                _ => Err(mlua::Error::external("expected view")),
            })
            .unwrap();
        let json_tbl: mlua::Table = getter.get("json").unwrap();
        json_tbl.set("encode_view", encode_fn).unwrap();

        let res: String = lua
            .load(
                r#"
                local v = getter.json.view('{"a":1,"arr":[10,20]}')
                local plain = { a = 1, arr = { 10, 20 } }
                assert(getter.view.is_view(v) == true)
                assert(getter.view.is_view(plain) == false)
                assert(getter.view.kind(v) == "object")
                assert(getter.view.kind(plain) == "table")

                local function sum_arr(x)
                    local s = 0
                    for i, n in getter.view.ipairs(x) do s = s + i * n end
                    return s
                end
                assert(sum_arr(v.arr) == 50)
                assert(sum_arr(plain.arr) == 50)

                local function count_keys(x)
                    local c = 0
                    for _ in getter.view.pairs(x) do c = c + 1 end
                    return c
                end
                assert(count_keys(v) == 2)
                assert(count_keys(plain) == 2)

                assert(getter.view.to_table(plain) == plain)
                assert(type(getter.view.to_table(v)) == "table")
                assert(getter.json.encode_view(v.arr) == "[10,20]")
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn deeply_nested_malformed_and_truncated_json_never_panics_or_overflows() {
        let lua = test_lua();

        // Depth > MAX_JSON_DEPTH (both arrays and objects)
        let deep_arr = format!("{}{}", "[".repeat(300), "]".repeat(300));
        let deep_obj = format!(
            "{}{}",
            r#"{"a":"#.repeat(200),
            "1".to_owned() + &"}".repeat(200)
        );
        lua.globals().set("deep_arr", deep_arr).unwrap();
        lua.globals().set("deep_obj", deep_obj).unwrap();

        let res: String = lua
            .load(
                r#"
                -- Deeply nested array/object must error cleanly (no stack overflow)
                local ok_da = pcall(function() return getter.json.view(deep_arr)[1] end)
                assert(not ok_da)
                local ok_da_tbl = pcall(function() return getter.json.view(deep_arr):to_table() end)
                assert(not ok_da_tbl)
                local ok_do = pcall(function() return getter.json.view(deep_obj).a end)
                assert(not ok_do)

                -- Mismatched brackets inside values
                local ok_m1 = pcall(function() return getter.json.view('{"a":[1,2}, "b":3}').a end)
                assert(not ok_m1)
                local ok_m2 = pcall(function() return getter.json.view('[{"a":1], 2]')[1] end)
                assert(not ok_m2)

                -- Truncated / unclosed / trailing garbage / bare delimiters
                for _, bad in ipairs({
                    "{", "[", "}", "]", "{]", "[}",
                    '{"a":', '{"a":1', '["unterminated', '{"a":"bad\\',
                    '{"a":1}{"b":2}', '[1,2][3,4]', '{"a":}', '[,1]',
                    '{"a":truex}', '{"a":nul}', '{"a":--1}',
                    '"\\uD800"', '"raw\\0control"',
                }) do
                    local ok = pcall(function()
                        local v = getter.json.view(bad)
                        if type(v) == "userdata" then
                            return v:to_table()
                        end
                        return v
                    end)
                    assert(not ok, "expected error for malformed JSON: " .. bad)
                end

                -- Non-finite / huge float array indices must return nil, never panic
                local arr = getter.json.view('[10, 20]')
                assert(arr[1/0] == nil)
                assert(arr[-1/0] == nil)
                assert(arr[0/0] == nil)
                assert(arr[1e30] == nil)
                assert(arr[1.5] == nil)
                assert(arr[2.0] == 20)
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");

        // Unescaped control char inside string
        let ctrl_json = format!(r#"{{"a":"hi{}there"}}"#, '\x07');
        lua.globals().set("ctrl_json", ctrl_json).unwrap();
        let ctrl_ok: bool = lua
            .load(r#"local ok = pcall(function() return getter.json.view(ctrl_json).a end); return ok"#)
            .eval()
            .unwrap();
        assert!(!ctrl_ok, "unescaped control character must be rejected");
    }

    #[test]
    fn duplicate_escaped_unicode_keys_and_nulls_match_decode() {
        let lua = test_lua();
        // Large object (> 16 keys) with duplicate keys including unicode-escaped duplicate
        let mut big_pairs = Vec::new();
        for i in 0..20 {
            big_pairs.push(format!(r#""k{i}":{i}"#));
        }
        big_pairs.push(r#""k0":999"#.to_owned());
        big_pairs.push(r#""k1":888"#.to_owned());
        let big_dup = format!("{{{}}}", big_pairs.join(","));
        lua.globals().set("big_dup", big_dup).unwrap();

        let res: String = lua
            .load(
                r#"
                -- Small object duplicate keys (<= 16): last wins, pairs yields once
                local s = getter.json.view('{"a":1,"\\u0061":2,"b":3,"\\uD83D\\uDE00":"smile"}')
                assert(s.a == 2)
                assert(s["😀"] == "smile")
                assert(#s == 3)
                local sc = 0
                for k, v in s:pairs() do
                    sc = sc + 1
                    if k == "a" then assert(v == 2) end
                end
                assert(sc == 3)

                -- Large object duplicate keys (> 16): last wins, pairs yields once per unique key
                local b = getter.json.view(big_dup)
                assert(b.k0 == 999)
                assert(b.k1 == 888)
                assert(#b == 20)
                local bc = 0
                for _ in b:pairs() do bc = bc + 1 end
                assert(bc == 20)

                -- Null handling in pairs/ipairs matches Lua tables from getter.json.decode
                local nobj = getter.json.view('{"a":null,"b":1,"c":null,"d":2}')
                assert(nobj.a == nil)
                local nkeys = 0
                for k, v in nobj:pairs() do
                    assert(v ~= nil)
                    nkeys = nkeys + 1
                end
                assert(nkeys == 2)

                local narr = getter.json.view('[10, null, 30]')
                assert(narr[1] == 10 and narr[2] == nil and narr[3] == 30)
                local ic = 0
                for i, v in narr:ipairs() do
                    ic = ic + 1
                    assert(i == 1 and v == 10)
                end
                assert(ic == 1, "ipairs must stop at first null")
                local pc = 0
                for _, v in narr:pairs() do
                    assert(v ~= nil)
                    pc = pc + 1
                end
                assert(pc == 2, "pairs must skip null array elements")
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn lua_data_view_methods_work_directly() {
        let lua = test_lua();
        let raw = r#"{"x":10,"arr":[1,2,3]}"#.as_bytes().to_vec();
        let json_view = JsonView {
            data: Arc::new(raw.clone()),
            start: 0,
            end: raw.len(),
            kind: JsonKind::Object,
            index: Arc::new(OnceLock::new()),
            child_indexes: Arc::new(RwLock::new(HashMap::new())),
        };
        let dv = LuaDataView::new(json_view);
        lua.globals().set("dv", dv).unwrap();

        let res: String = lua
            .load(
                r#"
                assert(dv:kind() == "object")
                assert(dv.x == 10)
                local t = dv:to_table()
                assert(t.x == 10 and t.arr[2] == 2)
                local count = 0
                for _ in dv:pairs() do count = count + 1 end
                assert(count == 2)
                return "ok"
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(res, "ok");
    }

    #[test]
    fn process_wide_json_view_cache_shares_large_child_indexes_and_tracks_file_changes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Build a > 64 KiB JSON object with a large nested "packages" object.
        let mut payload = String::from(r#"{"packages":{"#);
        for i in 0..1600 {
            if i > 0 {
                payload.push(',');
            }
            payload.push_str(&format!(
                r#""pkg.{i:04}":{{"version":"1.0.{i:04}","padding":"0123456789abcdef0123456789abcdef"}}"#
            ));
        }
        payload.push_str("}}");
        assert!(payload.len() >= VIEW_CACHE_MIN_BYTES);

        let sha = sha256_bytes(payload.as_bytes());
        let loads = AtomicUsize::new(0);

        // First fresh Lua VM populates the cache and indexes "packages".
        let lua1 = Lua::new();
        let v1 = JsonView::into_lua_value_cached_by_sha256(&lua1, sha, || {
            loads.fetch_add(1, Ordering::SeqCst);
            Ok(payload.as_bytes().to_vec())
        })
        .unwrap();
        lua1.globals().set("v", v1).unwrap();
        let ver1: String = lua1
            .load(r#"return v.packages["pkg.0500"].version"#)
            .eval()
            .unwrap();
        assert_eq!(ver1, "1.0.0500");
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // Second fresh Lua VM hits the verified SHA-256 without calling load_bytes.
        let lua2 = Lua::new();
        let v2 = JsonView::into_lua_value_cached_by_sha256(&lua2, sha, || {
            loads.fetch_add(1, Ordering::SeqCst);
            Ok(payload.as_bytes().to_vec())
        })
        .unwrap();
        lua2.globals().set("v", v2).unwrap();
        let ver2: String = lua2
            .load(r#"return v.packages["pkg.1234"].version"#)
            .eval()
            .unwrap();
        assert_eq!(ver2, "1.0.1234");
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // Wrong SHA-256 is rejected on miss (cannot poison cache).
        let wrong_sha = [0u8; 32];
        assert!(
            JsonView::into_lua_value_cached_by_sha256(&lua2, wrong_sha, || {
                Ok(payload.as_bytes().to_vec())
            })
            .is_err()
        );

        // Same-length in-place overwrite within the same second never serves stale bytes.
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("index.json");
        std::fs::write(&file_path, &payload).unwrap();
        let lua3 = Lua::new();
        let f1 = JsonView::into_lua_value_cached_file(&lua3, &file_path).unwrap();
        lua3.globals().set("v", f1).unwrap();
        let ver3: String = lua3
            .load(r#"return v.packages["pkg.0001"].version"#)
            .eval()
            .unwrap();
        assert_eq!(ver3, "1.0.0001");

        // Exact same byte length overwrite ("1.0.0001" -> "9.9.9999").
        let updated = payload.replace("1.0.0001", "9.9.9999");
        assert_eq!(updated.len(), payload.len());
        std::fs::write(&file_path, &updated).unwrap();
        let lua4 = Lua::new();
        let f2 = JsonView::into_lua_value_cached_file(&lua4, &file_path).unwrap();
        lua4.globals().set("v", f2).unwrap();
        let ver4: String = lua4
            .load(r#"return v.packages["pkg.0001"].version"#)
            .eval()
            .unwrap();
        assert_eq!(ver4, "9.9.9999");

        // Idle purge releases cached entries.
        JsonView::purge_idle_cache(Duration::ZERO);
    }
}
