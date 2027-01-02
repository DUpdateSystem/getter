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
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

const HASH_INDEX_THRESHOLD: usize = 16;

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
        entries: Vec<((usize, usize), (usize, usize))>,
        map: Option<HashMap<String, usize>>,
    },
    Array {
        items: Vec<(usize, usize)>,
    },
}

/// A read-only lazy view into a JSON object or array stored as raw UTF-8 bytes.
#[derive(Clone)]
pub struct JsonView {
    data: Arc<Vec<u8>>,
    start: usize,
    end: usize,
    kind: JsonKind,
    index: Arc<OnceLock<Result<ContainerIndex, String>>>,
}

impl JsonView {
    /// Creates a lazy Lua value from raw UTF-8 JSON bytes.
    ///
    /// Object and array roots are returned as a read-only `JsonView` userdata;
    /// scalar roots (strings, numbers, booleans, null) are converted directly
    /// to native Lua values.
    pub fn into_lua_value(lua: &Lua, bytes: Vec<u8>) -> mlua::Result<LuaValue> {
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
                let view = Self {
                    data: Arc::new(bytes),
                    start,
                    end,
                    kind: JsonKind::Object,
                    index: Arc::new(OnceLock::new()),
                };
                Ok(LuaValue::UserData(lua.create_userdata(view)?))
            }
            b'[' => {
                if bytes[end - 1] != b']' {
                    return Err(mlua::Error::external(
                        "getter.json.view: unterminated JSON array or trailing data",
                    ));
                }
                let view = Self {
                    data: Arc::new(bytes),
                    start,
                    end,
                    kind: JsonKind::Array,
                    index: Arc::new(OnceLock::new()),
                };
                Ok(LuaValue::UserData(lua.create_userdata(view)?))
            }
            _ => {
                // Scalar root: validate the entire trimmed slice is a single scalar.
                let val_end = scan_value_end(&bytes, start, end).map_err(mlua::Error::external)?;
                if val_end != end {
                    return Err(mlua::Error::external(
                        "getter.json.view: trailing data after JSON value",
                    ));
                }
                let data = Arc::new(bytes);
                slice_to_lua_lazy(lua, &data, start, end)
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
        materialize_slice_to_lua(lua, &self.data, self.start, self.end)
    }

    /// Creates a Lua iterator function yielding `(key, value)` pairs for an
    /// object or `(1-based index, value)` pairs for an array.
    pub fn pairs_iterator(&self, lua: &Lua) -> mlua::Result<mlua::Function> {
        let view = self.clone();
        let len = match self.container_index()? {
            ContainerIndex::Object { entries, .. } => entries.len(),
            ContainerIndex::Array { items } => items.len(),
        };
        let cursor = Cell::new(0usize);
        lua.create_function(move |lua, ()| {
            let idx = cursor.get();
            if idx >= len {
                return Ok((LuaValue::Nil, LuaValue::Nil));
            }
            cursor.set(idx + 1);
            match view.container_index()? {
                ContainerIndex::Object { entries, .. } => {
                    let ((ks, ke), (vs, ve)) = entries[idx];
                    let k = decode_json_string_to_lua(lua, &view.data[ks..ke])?;
                    let v = slice_to_lua_lazy(lua, &view.data, vs, ve)?;
                    Ok((k, v))
                }
                ContainerIndex::Array { items } => {
                    let (vs, ve) = items[idx];
                    let v = slice_to_lua_lazy(lua, &view.data, vs, ve)?;
                    Ok((LuaValue::Integer((idx + 1) as i64), v))
                }
            }
        })
    }

    /// Creates a Lua iterator function yielding `(1-based index, value)` pairs
    /// for an array (or an empty iterator for an object, matching Lua `ipairs`).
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
            cursor.set(idx + 1);
            match view.container_index()? {
                ContainerIndex::Array { items } => {
                    let (vs, ve) = items[idx];
                    let v = slice_to_lua_lazy(lua, &view.data, vs, ve)?;
                    Ok((LuaValue::Integer((idx + 1) as i64), v))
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
                        for ((ks, ke), vr) in entries {
                            let raw = &this.data[*ks..*ke];
                            let inner = &raw[1..raw.len() - 1];
                            if !inner.contains(&b'\\') {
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
                        slice_to_lua_lazy(lua, &this.data, vs, ve)
                    } else if let Some(method) = JsonView::lookup_method(lua, key_str.as_ref())? {
                        Ok(method)
                    } else {
                        Ok(LuaValue::Nil)
                    }
                }
                (ContainerIndex::Array { items }, LuaValue::Integer(i)) => {
                    if *i >= 1 && (*i as usize) <= items.len() {
                        let (vs, ve) = items[*i as usize - 1];
                        slice_to_lua_lazy(lua, &this.data, vs, ve)
                    } else {
                        Ok(LuaValue::Nil)
                    }
                }
                (ContainerIndex::Array { items }, LuaValue::Number(n)) => {
                    if n.fract() == 0.0 && *n >= 1.0 && (*n as usize) <= items.len() {
                        let (vs, ve) = items[*n as usize - 1];
                        slice_to_lua_lazy(lua, &this.data, vs, ve)
                    } else {
                        Ok(LuaValue::Nil)
                    }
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
        JsonView::into_lua_value(lua, raw.as_bytes().to_vec())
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
fn scan_string(bytes: &[u8], start: usize, end: usize) -> Result<usize, String> {
    let mut i = start + 1;
    while i < end {
        let c = bytes[i];
        if c == b'"' {
            return Ok(i + 1);
        }
        if c == b'\\' {
            i += 2;
            if i > end {
                return Err("unterminated escape in JSON string".to_owned());
            }
            continue;
        }
        if c < 0x20 {
            return Err(format!(
                "unescaped control character in JSON string at byte {i}"
            ));
        }
        i += 1;
    }
    Err("unterminated JSON string".to_owned())
}

fn scan_value_end(bytes: &[u8], start: usize, end: usize) -> Result<usize, String> {
    if start >= end {
        return Err("unexpected EOF in JSON value".to_owned());
    }
    match bytes[start] {
        b'"' => scan_string(bytes, start, end),
        b'{' | b'[' => {
            let mut i = start + 1;
            let mut depth: usize = 1;
            while i < end {
                let c = bytes[i];
                if c == b'"' {
                    i = scan_string(bytes, i, end)?;
                    continue;
                }
                if c == b'{' || c == b'[' {
                    depth += 1;
                } else if c == b'}' || c == b']' {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(i + 1);
                    }
                }
                i += 1;
            }
            Err("unterminated JSON container".to_owned())
        }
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
    if !inner.contains(&b'\\') {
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
    if !inner.contains(&b'\\') {
        let s = std::str::from_utf8(inner).map_err(mlua::Error::external)?;
        Ok(LuaValue::String(lua.create_string(s)?))
    } else {
        let decoded: String = serde_json::from_slice(raw_quoted).map_err(mlua::Error::external)?;
        Ok(LuaValue::String(lua.create_string(&decoded)?))
    }
}

fn parse_container_index(
    data: &[u8],
    start: usize,
    end: usize,
    kind: JsonKind,
) -> Result<ContainerIndex, String> {
    match kind {
        JsonKind::Object => {
            if start >= end || data[start] != b'{' || data[end - 1] != b'}' {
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
                let key_end = scan_string(data, i, end - 1)?;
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
                for (idx, ((ks, ke), _)) in entries.iter().enumerate() {
                    let key = decode_json_string_slice(&data[*ks..*ke])?;
                    m.insert(key, idx);
                }
                Some(m)
            } else {
                None
            };
            Ok(ContainerIndex::Object { entries, map })
        }
        JsonKind::Array => {
            if start >= end || data[start] != b'[' || data[end - 1] != b']' {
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
                Ok(LuaValue::Integer(i))
            } else if let Some(u) = num.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    Ok(LuaValue::Integer(i))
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

fn slice_to_lua_lazy(
    lua: &Lua,
    data: &Arc<Vec<u8>>,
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
            index: Arc::new(OnceLock::new()),
        })?)),
        b'[' => Ok(LuaValue::UserData(lua.create_userdata(JsonView {
            data: Arc::clone(data),
            start,
            end,
            kind: JsonKind::Array,
            index: Arc::new(OnceLock::new()),
        })?)),
        _ => parse_scalar_slice_to_lua(lua, slice),
    }
}

fn materialize_slice_to_lua(
    lua: &Lua,
    data: &[u8],
    start: usize,
    end: usize,
) -> mlua::Result<LuaValue> {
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
                let val = materialize_slice_to_lua(lua, data, vs, ve)?;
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
                let val = materialize_slice_to_lua(lua, data, vs, ve)?;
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
            for ((ks, ke), vr) in entries {
                let raw = &self.data[*ks..*ke];
                let inner = &raw[1..raw.len() - 1];
                if !inner.contains(&b'\\') {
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
            Some((vs, ve)) => Ok(Some(slice_to_lua_lazy(lua, &self.data, vs, ve)?)),
            None => Ok(None),
        }
    }

    fn get_index(&self, lua: &Lua, index: usize) -> mlua::Result<Option<LuaValue>> {
        let ContainerIndex::Array { items } = self.container_index()? else {
            return Ok(None);
        };
        match items.get(index) {
            Some(&(vs, ve)) => Ok(Some(slice_to_lua_lazy(lua, &self.data, vs, ve)?)),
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
                let v = slice_to_lua_lazy(lua, &self.data, vs, ve)?;
                Ok(Some((k, v)))
            }
            ContainerIndex::Array { items } => {
                let Some(&(vs, ve)) = items.get(cursor) else {
                    return Ok(None);
                };
                let v = slice_to_lua_lazy(lua, &self.data, vs, ve)?;
                Ok(Some((LuaValue::Integer((cursor + 1) as i64), v)))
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
        lua.create_function(move |lua, ()| {
            let idx = cursor.get();
            match backend.iter_pair(lua, idx)? {
                Some((k, v)) => {
                    cursor.set(idx + 1);
                    Ok((k, v))
                }
                None => Ok((LuaValue::Nil, LuaValue::Nil)),
            }
        })
    }

    pub fn ipairs_iterator(&self, lua: &Lua) -> mlua::Result<mlua::Function> {
        let backend = Arc::clone(&self.0);
        let is_array = backend.kind() == JsonKind::Array;
        let cursor = Cell::new(0usize);
        lua.create_function(move |lua, ()| {
            if !is_array {
                return Ok((LuaValue::Nil, LuaValue::Nil));
            }
            let idx = cursor.get();
            match backend.get_index(lua, idx)? {
                Some(v) => {
                    cursor.set(idx + 1);
                    Ok((LuaValue::Integer((idx + 1) as i64), v))
                }
                None => Ok((LuaValue::Nil, LuaValue::Nil)),
            }
        })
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
                Ok(JsonView::lookup_method(lua, key_str.as_ref())?.unwrap_or(LuaValue::Nil))
            }
            LuaValue::Integer(i) if i >= 1 => Ok(this
                .0
                .get_index(lua, (i - 1) as usize)?
                .unwrap_or(LuaValue::Nil)),
            LuaValue::Number(n) if n.fract() == 0.0 && n >= 1.0 => Ok(this
                .0
                .get_index(lua, (n as usize) - 1)?
                .unwrap_or(LuaValue::Nil)),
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
}
