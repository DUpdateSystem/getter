//! Generic read-only lazy XML view (`XmlView`) with zero `unsafe` code.
//!
//! Instead of eagerly building a full-document DOM (which costs ~160 MiB and
//! ~260 ms for a 21 MiB F-Droid `index.xml`), `XmlDoc` retains only the raw
//! UTF-8 document bytes and lazily indexes direct child byte ranges using SIMD
//! `memchr` scanning. Only the specific requested child element (e.g. a single
//! ~4 KiB `<application>`) is parsed on demand with `roxmltree`
//! (`allow_dtd: false`).
//!
//! Shares the process-wide bounded content-keyed cache (96 MiB cap, 60s idle
//! TTL, verified SHA-256 + SHA-512 provenance) with `JsonView`, and updates
//! its accounted byte size in that cache whenever lazy indexes are built.

use crate::json_view::{
    shared_cache_get_or_load, shared_cache_update_bytes, DataViewBackend, JsonKind, LuaDataView,
};
use memchr::{memchr, memmem};
use mlua::{AnyUserData, Lua, MetaMethod, UserData, UserDataMethods, Value as LuaValue};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::{json, Value as JsonValue};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

/// Documents smaller than this threshold are validated in full by `roxmltree`
/// on load so malformed small XML inputs fail immediately with exact errors.
const SMALL_DOC_FULL_VALIDATE_BYTES: usize = 64 * 1024;

/// Child elements at or below this byte length are materialized on demand via
/// `roxmltree` when selected (e.g. a ~4 KiB `<application>`), avoiding
/// repeated re-parsing across field accesses while never materializing large
/// multi-megabyte subtrees.
const MAX_MATERIALIZE_SUBTREE_BYTES: usize = 256 * 1024;

type ChildrenCacheKey = (usize, usize);
type AttrIndexKey = (usize, usize, String, String);

/// Byte-range span of an XML element inside `XmlDoc::raw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ElemSpan {
    /// Start byte of `<tag...`.
    start: usize,
    /// Exclusive end byte after `</tag>` or `/>`.
    end: usize,
    /// Exclusive end byte of the opening tag `>` (equals `end` if self-closing).
    open_end: usize,
    /// Byte start of the tag name inside `raw`.
    tag_start: usize,
    /// Byte end of the tag name inside `raw`.
    tag_end: usize,
    /// Start byte of the closing tag `</tag>` (equals `end` if self-closing).
    close_start: usize,
    self_closing: bool,
}

impl ElemSpan {
    #[inline]
    fn byte_len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    #[inline]
    fn tag<'a>(&self, raw: &'a str) -> &'a str {
        let full = &raw[self.tag_start..self.tag_end];
        match full.rfind(':') {
            Some(colon) => &full[colon + 1..],
            None => full,
        }
    }
}

struct XmlNode {
    tag: String,
    attrs: Vec<(String, String)>,
    text: Option<String>,
    children: Vec<usize>,
}

/// Small materialized subtree parsed on demand from a single element slice via
/// `roxmltree` (e.g. one `<application>` ~4 KiB).
struct MaterializedSubtree {
    nodes: Vec<XmlNode>,
    root: usize,
}

impl MaterializedSubtree {
    fn parse(slice: &str) -> Result<Self, String> {
        let opts = ParsingOptions {
            allow_dtd: false,
            ..ParsingOptions::default()
        };
        let doc = Document::parse_with_options(slice, opts)
            .map_err(|err| format!("failed to parse XML: {err}"))?;
        let mut nodes = Vec::new();
        let root = Self::ingest_element(doc.root_element(), &mut nodes);
        Ok(Self { nodes, root })
    }

    fn ingest_element(node: Node<'_, '_>, nodes: &mut Vec<XmlNode>) -> usize {
        let idx = nodes.len();
        let tag = node.tag_name().name().to_owned();
        let attrs: Vec<(String, String)> = node
            .attributes()
            .map(|a| (a.name().to_owned(), a.value().to_owned()))
            .collect();
        let text = node.text().map(str::to_owned);
        nodes.push(XmlNode {
            tag,
            attrs,
            text,
            children: Vec::new(),
        });
        let mut children = Vec::new();
        for child in node.children().filter(Node::is_element) {
            children.push(Self::ingest_element(child, nodes));
        }
        nodes[idx].children = children;
        idx
    }
}

pub struct XmlDoc {
    raw: Arc<String>,
    root: ElemSpan,
    cache_sha256: Option<[u8; 32]>,
    /// Cached direct-child spans keyed by `(parent.start, parent.end)`.
    children_cache: RwLock<HashMap<ChildrenCacheKey, Arc<Vec<ElemSpan>>>>,
    /// Lazily built O(1) lookup tables keyed by `(parent.start, parent.end, tag, attr_name)`
    /// -> `HashMap<attr_value, ElemSpan>`.
    attr_indexes: RwLock<HashMap<AttrIndexKey, Arc<HashMap<String, ElemSpan>>>>,
    /// Accounted extra heap bytes used by `children_cache` + `attr_indexes`.
    index_bytes: AtomicUsize,
}

impl XmlDoc {
    pub fn parse(xml: &str) -> Result<Self, String> {
        Self::parse_owned(xml.to_owned(), None)
    }

    pub fn parse_owned(raw: String, cache_sha256: Option<[u8; 32]>) -> Result<Self, String> {
        let root = scan_root_element(&raw)?;
        if raw.len() < SMALL_DOC_FULL_VALIDATE_BYTES {
            let opts = ParsingOptions {
                allow_dtd: false,
                ..ParsingOptions::default()
            };
            Document::parse_with_options(&raw, opts)
                .map_err(|err| format!("failed to parse XML: {err}"))?;
        }
        Ok(Self {
            raw: Arc::new(raw),
            root,
            cache_sha256,
            children_cache: RwLock::new(HashMap::new()),
            attr_indexes: RwLock::new(HashMap::new()),
            index_bytes: AtomicUsize::new(0),
        })
    }

    pub fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.raw.capacity() + self.index_bytes.load(Ordering::Relaxed)
    }

    fn record_index_growth(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        let extra = self.index_bytes.fetch_add(delta, Ordering::Relaxed) + delta;
        if let Some(sha) = self.cache_sha256 {
            let total = std::mem::size_of::<Self>() + self.raw.capacity() + extra;
            shared_cache_update_bytes(sha, total);
        }
    }

    fn direct_children(&self, parent: ElemSpan) -> Result<Arc<Vec<ElemSpan>>, String> {
        if parent.self_closing || parent.open_end >= parent.close_start {
            return Ok(Arc::new(Vec::new()));
        }
        let key = (parent.start, parent.end);
        if let Ok(guard) = self.children_cache.read() {
            if let Some(cached) = guard.get(&key) {
                return Ok(Arc::clone(cached));
            }
        }
        let spans = scan_direct_children(self.raw.as_bytes(), parent.open_end, parent.close_start)?;
        let heap_bytes = spans.capacity() * std::mem::size_of::<ElemSpan>()
            + std::mem::size_of::<(ChildrenCacheKey, Arc<Vec<ElemSpan>>)>();
        let arc = Arc::new(spans);
        let mut inserted = false;
        if let Ok(mut guard) = self.children_cache.write() {
            guard.entry(key).or_insert_with(|| {
                inserted = true;
                Arc::clone(&arc)
            });
        }
        if inserted {
            self.record_index_growth(heap_bytes);
        }
        Ok(arc)
    }

    fn find_child_by_attr(
        &self,
        parent: ElemSpan,
        tag: &str,
        attr: &str,
        value: &str,
    ) -> Result<Option<ElemSpan>, String> {
        let key = (parent.start, parent.end, tag.to_owned(), attr.to_owned());
        if let Ok(guard) = self.attr_indexes.read() {
            if let Some(map) = guard.get(&key) {
                return Ok(map.get(value).copied());
            }
        }
        let children = self.direct_children(parent)?;
        let mut built: HashMap<String, ElemSpan> = HashMap::new();
        let mut entry_str_bytes = 0usize;
        for &child in children.iter() {
            if child.tag(&self.raw) != tag {
                continue;
            }
            if let Some(attr_val) =
                extract_open_tag_attr(&self.raw[child.start..child.open_end], attr)
            {
                if let std::collections::hash_map::Entry::Vacant(v) = built.entry(attr_val) {
                    entry_str_bytes += v.key().capacity();
                    v.insert(child);
                }
            }
        }
        let found = built.get(value).copied();
        let map_bytes = built.capacity()
            * (std::mem::size_of::<String>() + std::mem::size_of::<ElemSpan>() + 8)
            + entry_str_bytes
            + key.2.capacity()
            + key.3.capacity();
        let arc_map = Arc::new(built);
        let mut inserted = false;
        if let Ok(mut guard) = self.attr_indexes.write() {
            guard.entry(key).or_insert_with(|| {
                inserted = true;
                Arc::clone(&arc_map)
            });
        }
        if inserted {
            self.record_index_growth(map_bytes);
        }
        Ok(found)
    }
}

#[derive(Clone)]
enum XmlViewBacking {
    Lazy {
        doc: Arc<XmlDoc>,
        span: ElemSpan,
    },
    Materialized {
        subtree: Arc<MaterializedSubtree>,
        node_idx: usize,
    },
}

/// A read-only lazy view over an XML element node backed by a shared `XmlDoc`.
#[derive(Clone)]
pub struct XmlView {
    backing: XmlViewBacking,
}

impl XmlView {
    /// Parses XML bytes (using the shared process-wide cache for payloads >= 64 KiB)
    /// and returns a read-only `XmlView` userdata pointing at the root element.
    pub fn into_lua_value_cached(lua: &Lua, bytes: Vec<u8>) -> mlua::Result<LuaValue> {
        let doc = shared_cache_get_or_load::<XmlDoc, _, _>(
            None,
            None,
            move || Ok(bytes),
            |raw_bytes, sha| {
                let raw = String::from_utf8(raw_bytes)
                    .map_err(|err| format!("XML document is not valid UTF-8: {err}"))?;
                let doc = XmlDoc::parse_owned(raw, Some(sha))?;
                let est = doc.estimated_bytes();
                Ok((doc, est))
            },
        )?;
        let root = doc.root;
        Ok(LuaValue::UserData(lua.create_userdata(Self {
            backing: XmlViewBacking::Lazy { doc, span: root },
        })?))
    }

    /// Looks up or loads an `XmlView` by its verified SHA-256 and optional
    /// SHA-512 provenance digest, sharing the process-wide cache with `JsonView`.
    pub fn into_lua_value_cached_by_digests<F>(
        lua: &Lua,
        expected_sha256: [u8; 32],
        expected_sha512_hex: Option<&str>,
        load_bytes: F,
    ) -> mlua::Result<LuaValue>
    where
        F: FnOnce() -> mlua::Result<Vec<u8>>,
    {
        let doc = shared_cache_get_or_load::<XmlDoc, _, _>(
            Some(expected_sha256),
            expected_sha512_hex,
            load_bytes,
            |raw_bytes, sha| {
                let raw = String::from_utf8(raw_bytes)
                    .map_err(|err| format!("XML document is not valid UTF-8: {err}"))?;
                let doc = XmlDoc::parse_owned(raw, Some(sha))?;
                let est = doc.estimated_bytes();
                Ok((doc, est))
            },
        )?;
        let root = doc.root;
        Ok(LuaValue::UserData(lua.create_userdata(Self {
            backing: XmlViewBacking::Lazy { doc, span: root },
        })?))
    }

    fn from_span(doc: Arc<XmlDoc>, span: ElemSpan) -> Self {
        if span.byte_len() <= MAX_MATERIALIZE_SUBTREE_BYTES {
            let slice = &doc.raw[span.start..span.end];
            if let Ok(subtree) = MaterializedSubtree::parse(slice) {
                let root = subtree.root;
                return Self {
                    backing: XmlViewBacking::Materialized {
                        subtree: Arc::new(subtree),
                        node_idx: root,
                    },
                };
            }
        }
        Self {
            backing: XmlViewBacking::Lazy { doc, span },
        }
    }

    fn materialized_child(&self, subtree: &Arc<MaterializedSubtree>, child_idx: usize) -> Self {
        Self {
            backing: XmlViewBacking::Materialized {
                subtree: Arc::clone(subtree),
                node_idx: child_idx,
            },
        }
    }

    fn tag_str(&self) -> &str {
        match &self.backing {
            XmlViewBacking::Lazy { doc, span } => span.tag(&doc.raw),
            XmlViewBacking::Materialized { subtree, node_idx } => &subtree.nodes[*node_idx].tag,
        }
    }

    fn attrs_vec(&self) -> Vec<(String, String)> {
        match &self.backing {
            XmlViewBacking::Lazy { doc, span } => {
                parse_open_tag_attrs(&doc.raw[span.start..span.open_end])
            }
            XmlViewBacking::Materialized { subtree, node_idx } => {
                subtree.nodes[*node_idx].attrs.clone()
            }
        }
    }

    fn attr_value(&self, name: &str) -> Option<String> {
        match &self.backing {
            XmlViewBacking::Lazy { doc, span } => {
                extract_open_tag_attr(&doc.raw[span.start..span.open_end], name)
            }
            XmlViewBacking::Materialized { subtree, node_idx } => subtree.nodes[*node_idx]
                .attrs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone()),
        }
    }

    fn text_value(&self) -> Option<String> {
        match &self.backing {
            XmlViewBacking::Lazy { doc, span } => {
                if span.self_closing || span.open_end >= span.close_start {
                    return None;
                }
                if span.byte_len() <= MAX_MATERIALIZE_SUBTREE_BYTES {
                    if let Ok(sub) = MaterializedSubtree::parse(&doc.raw[span.start..span.end]) {
                        return sub.nodes[sub.root].text.clone();
                    }
                }
                let body = &doc.raw[span.open_end..span.close_start];
                let first_lt = memchr(b'<', body.as_bytes()).unwrap_or(body.len());
                let raw_text = &body[..first_lt];
                if raw_text.is_empty() {
                    None
                } else {
                    Some(unescape_xml_entities(raw_text))
                }
            }
            XmlViewBacking::Materialized { subtree, node_idx } => {
                subtree.nodes[*node_idx].text.clone()
            }
        }
    }

    fn children_len(&self) -> mlua::Result<usize> {
        match &self.backing {
            XmlViewBacking::Lazy { doc, span } => Ok(doc
                .direct_children(*span)
                .map_err(mlua::Error::external)?
                .len()),
            XmlViewBacking::Materialized { subtree, node_idx } => {
                Ok(subtree.nodes[*node_idx].children.len())
            }
        }
    }

    fn attrs_table(&self, lua: &Lua) -> mlua::Result<mlua::Table> {
        let attrs = self.attrs_vec();
        let tbl = lua.create_table_with_capacity(0, attrs.len())?;
        for (k, v) in attrs {
            tbl.raw_set(k, v)?;
        }
        Ok(tbl)
    }

    fn to_json_node(&self) -> Result<JsonValue, String> {
        match &self.backing {
            XmlViewBacking::Materialized { subtree, node_idx } => {
                Ok(materialized_node_to_json(subtree, *node_idx))
            }
            XmlViewBacking::Lazy { doc, span } => {
                let mut attrs_map = serde_json::Map::new();
                for (k, v) in parse_open_tag_attrs(&doc.raw[span.start..span.open_end]) {
                    attrs_map.insert(k, JsonValue::String(v));
                }
                let children = doc.direct_children(*span)?;
                let mut children_vec = Vec::with_capacity(children.len());
                for &child_span in children.iter() {
                    children_vec.push(Self::from_span(Arc::clone(doc), child_span).to_json_node()?);
                }
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "tag".to_owned(),
                    JsonValue::String(span.tag(&doc.raw).to_owned()),
                );
                obj.insert("attrs".to_owned(), JsonValue::Object(attrs_map));
                if let Some(t) = self.text_value() {
                    obj.insert("text".to_owned(), JsonValue::String(t));
                }
                obj.insert("children".to_owned(), JsonValue::Array(children_vec));
                Ok(JsonValue::Object(obj))
            }
        }
    }
}

fn materialized_node_to_json(subtree: &MaterializedSubtree, node_idx: usize) -> JsonValue {
    let node = &subtree.nodes[node_idx];
    let mut attrs = serde_json::Map::with_capacity(node.attrs.len());
    for (k, v) in &node.attrs {
        attrs.insert(k.clone(), JsonValue::String(v.clone()));
    }
    let children: Vec<JsonValue> = node
        .children
        .iter()
        .map(|&idx| materialized_node_to_json(subtree, idx))
        .collect();
    let mut obj = serde_json::Map::new();
    obj.insert("tag".to_owned(), JsonValue::String(node.tag.clone()));
    obj.insert("attrs".to_owned(), JsonValue::Object(attrs));
    if let Some(t) = &node.text {
        obj.insert("text".to_owned(), JsonValue::String(t.clone()));
    }
    obj.insert("children".to_owned(), JsonValue::Array(children));
    JsonValue::Object(obj)
}

impl DataViewBackend for XmlView {
    fn kind(&self) -> JsonKind {
        JsonKind::Object
    }

    fn len(&self) -> Result<usize, String> {
        self.children_len().map_err(|e| e.to_string())
    }

    fn get_key(&self, lua: &Lua, key: &str) -> mlua::Result<Option<LuaValue>> {
        match key {
            "tag" => Ok(Some(LuaValue::String(lua.create_string(self.tag_str())?))),
            "text" => match self.text_value() {
                Some(t) => Ok(Some(LuaValue::String(lua.create_string(&t)?))),
                None => Ok(None),
            },
            "attrs" => Ok(Some(LuaValue::Table(self.attrs_table(lua)?))),
            "children" => match &self.backing {
                XmlViewBacking::Lazy { doc, span } => {
                    let children = doc.direct_children(*span).map_err(mlua::Error::external)?;
                    let tbl = lua.create_table_with_capacity(children.len(), 0)?;
                    for (i, &child_span) in children.iter().enumerate() {
                        tbl.raw_set(i + 1, Self::from_span(Arc::clone(doc), child_span))?;
                    }
                    Ok(Some(LuaValue::Table(tbl)))
                }
                XmlViewBacking::Materialized { subtree, node_idx } => {
                    let children = &subtree.nodes[*node_idx].children;
                    let tbl = lua.create_table_with_capacity(children.len(), 0)?;
                    for (i, &child_idx) in children.iter().enumerate() {
                        tbl.raw_set(i + 1, self.materialized_child(subtree, child_idx))?;
                    }
                    Ok(Some(LuaValue::Table(tbl)))
                }
            },
            other => {
                if let Some(v) = self.attr_value(other) {
                    return Ok(Some(LuaValue::String(lua.create_string(&v)?)));
                }
                match &self.backing {
                    XmlViewBacking::Lazy { doc, span } => {
                        let children = doc.direct_children(*span).map_err(mlua::Error::external)?;
                        if let Some(&child_span) =
                            children.iter().find(|c| c.tag(&doc.raw) == other)
                        {
                            return Ok(Some(LuaValue::UserData(lua.create_userdata(
                                Self::from_span(Arc::clone(doc), child_span),
                            )?)));
                        }
                        Ok(None)
                    }
                    XmlViewBacking::Materialized { subtree, node_idx } => {
                        if let Some(&child_idx) = subtree.nodes[*node_idx]
                            .children
                            .iter()
                            .find(|&&idx| subtree.nodes[idx].tag == other)
                        {
                            return Ok(Some(LuaValue::UserData(
                                lua.create_userdata(self.materialized_child(subtree, child_idx))?,
                            )));
                        }
                        Ok(None)
                    }
                }
            }
        }
    }

    fn get_index(&self, lua: &Lua, index_1based: usize) -> mlua::Result<Option<LuaValue>> {
        if index_1based == 0 {
            return Ok(None);
        }
        match &self.backing {
            XmlViewBacking::Lazy { doc, span } => {
                let children = doc.direct_children(*span).map_err(mlua::Error::external)?;
                match children.get(index_1based - 1) {
                    Some(&child_span) => Ok(Some(LuaValue::UserData(
                        lua.create_userdata(Self::from_span(Arc::clone(doc), child_span))?,
                    ))),
                    None => Ok(None),
                }
            }
            XmlViewBacking::Materialized { subtree, node_idx } => {
                match subtree.nodes[*node_idx].children.get(index_1based - 1) {
                    Some(&child_idx) => Ok(Some(LuaValue::UserData(
                        lua.create_userdata(self.materialized_child(subtree, child_idx))?,
                    ))),
                    None => Ok(None),
                }
            }
        }
    }

    fn iter_pair(&self, lua: &Lua, cursor: usize) -> mlua::Result<Option<(LuaValue, LuaValue)>> {
        match self.get_index(lua, cursor + 1)? {
            Some(val) => Ok(Some((
                LuaValue::Integer((cursor + 1) as mlua::Integer),
                val,
            ))),
            None => Ok(None),
        }
    }

    fn to_lua_table(&self, lua: &Lua) -> mlua::Result<LuaValue> {
        let tbl = lua.create_table_with_capacity(0, 4)?;
        tbl.raw_set("tag", self.tag_str())?;
        tbl.raw_set("attrs", self.attrs_table(lua)?)?;
        if let Some(t) = self.text_value() {
            tbl.raw_set("text", t)?;
        }
        match &self.backing {
            XmlViewBacking::Lazy { doc, span } => {
                let children = doc.direct_children(*span).map_err(mlua::Error::external)?;
                let ch_tbl = lua.create_table_with_capacity(children.len(), 0)?;
                for (i, &child_span) in children.iter().enumerate() {
                    let child_view = Self::from_span(Arc::clone(doc), child_span);
                    ch_tbl.raw_set(i + 1, child_view.to_lua_table(lua)?)?;
                }
                tbl.raw_set("children", ch_tbl)?;
            }
            XmlViewBacking::Materialized { subtree, node_idx } => {
                let children = &subtree.nodes[*node_idx].children;
                let ch_tbl = lua.create_table_with_capacity(children.len(), 0)?;
                for (i, &child_idx) in children.iter().enumerate() {
                    ch_tbl.raw_set(
                        i + 1,
                        self.materialized_child(subtree, child_idx)
                            .to_lua_table(lua)?,
                    )?;
                }
                tbl.raw_set("children", ch_tbl)?;
            }
        }
        Ok(LuaValue::Table(tbl))
    }

    fn to_json_value(&self) -> Result<JsonValue, String> {
        self.to_json_node()
    }
}

impl UserData for XmlView {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("attr", |lua, this, name: String| {
            match this.attr_value(&name) {
                Some(v) => Ok(LuaValue::String(lua.create_string(&v)?)),
                None => Ok(LuaValue::Nil),
            }
        });
        methods.add_method("child", |lua, this, tag: String| match &this.backing {
            XmlViewBacking::Lazy { doc, span } => {
                let children = doc.direct_children(*span).map_err(mlua::Error::external)?;
                match children.iter().find(|c| c.tag(&doc.raw) == tag) {
                    Some(&child_span) => Ok(LuaValue::UserData(
                        lua.create_userdata(Self::from_span(Arc::clone(doc), child_span))?,
                    )),
                    None => Ok(LuaValue::Nil),
                }
            }
            XmlViewBacking::Materialized { subtree, node_idx } => {
                match subtree.nodes[*node_idx]
                    .children
                    .iter()
                    .find(|&&idx| subtree.nodes[idx].tag == tag)
                {
                    Some(&child_idx) => Ok(LuaValue::UserData(
                        lua.create_userdata(this.materialized_child(subtree, child_idx))?,
                    )),
                    None => Ok(LuaValue::Nil),
                }
            }
        });
        methods.add_method("child_text", |lua, this, tag: String| match &this.backing {
            XmlViewBacking::Lazy { doc, span } => {
                let children = doc.direct_children(*span).map_err(mlua::Error::external)?;
                let text = children
                    .iter()
                    .find(|c| c.tag(&doc.raw) == tag)
                    .and_then(|&c| Self::from_span(Arc::clone(doc), c).text_value())
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                match text {
                    Some(t) => Ok(LuaValue::String(lua.create_string(&t)?)),
                    None => Ok(LuaValue::Nil),
                }
            }
            XmlViewBacking::Materialized { subtree, node_idx } => {
                let text = subtree.nodes[*node_idx]
                    .children
                    .iter()
                    .find(|&&idx| subtree.nodes[idx].tag == tag)
                    .and_then(|&idx| subtree.nodes[idx].text.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match text {
                    Some(t) => Ok(LuaValue::String(lua.create_string(t)?)),
                    None => Ok(LuaValue::Nil),
                }
            }
        });
        methods.add_method("children", |lua, this, tag: Option<String>| {
            match &this.backing {
                XmlViewBacking::Lazy { doc, span } => {
                    let children = doc.direct_children(*span).map_err(mlua::Error::external)?;
                    let tbl = lua.create_table()?;
                    let mut out_idx = 1usize;
                    for &child_span in children.iter() {
                        if let Some(ref wanted) = tag {
                            if child_span.tag(&doc.raw) != wanted {
                                continue;
                            }
                        }
                        tbl.raw_set(out_idx, Self::from_span(Arc::clone(doc), child_span))?;
                        out_idx += 1;
                    }
                    Ok(tbl)
                }
                XmlViewBacking::Materialized { subtree, node_idx } => {
                    let children = &subtree.nodes[*node_idx].children;
                    let tbl = lua.create_table()?;
                    let mut out_idx = 1usize;
                    for &child_idx in children {
                        if let Some(ref wanted) = tag {
                            if subtree.nodes[child_idx].tag != *wanted {
                                continue;
                            }
                        }
                        tbl.raw_set(out_idx, this.materialized_child(subtree, child_idx))?;
                        out_idx += 1;
                    }
                    Ok(tbl)
                }
            }
        });
        methods.add_method(
            "find_by_attr",
            |lua, this, (tag, attr, value): (String, String, String)| match &this.backing {
                XmlViewBacking::Lazy { doc, span } => {
                    match doc
                        .find_child_by_attr(*span, &tag, &attr, &value)
                        .map_err(mlua::Error::external)?
                    {
                        Some(child_span) => Ok(LuaValue::UserData(
                            lua.create_userdata(Self::from_span(Arc::clone(doc), child_span))?,
                        )),
                        None => Ok(LuaValue::Nil),
                    }
                }
                XmlViewBacking::Materialized { subtree, node_idx } => {
                    let found = subtree.nodes[*node_idx]
                        .children
                        .iter()
                        .copied()
                        .find(|&idx| {
                            let c = &subtree.nodes[idx];
                            c.tag == tag && c.attrs.iter().any(|(k, v)| k == &attr && v == &value)
                        });
                    match found {
                        Some(child_idx) => Ok(LuaValue::UserData(
                            lua.create_userdata(this.materialized_child(subtree, child_idx))?,
                        )),
                        None => Ok(LuaValue::Nil),
                    }
                }
            },
        );
        methods.add_method("to_table", |lua, this, ()| this.to_lua_table(lua));
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| this.children_len());
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: LuaValue| match key {
            LuaValue::String(s) => {
                let k = s.to_str()?;
                Ok(this.get_key(lua, &k)?.unwrap_or(LuaValue::Nil))
            }
            LuaValue::Integer(i) if i >= 1 => {
                Ok(this.get_index(lua, i as usize)?.unwrap_or(LuaValue::Nil))
            }
            _ => Ok(LuaValue::Nil),
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, _, (_k, _v): (LuaValue, LuaValue)| {
                Err::<(), _>(mlua::Error::external("XmlView is read-only"))
            },
        );
    }
}

/// Installs `getter.xml.view` and `getter.xml.find_by_attr` onto `getter.xml`.
pub fn install_xml_view_helpers(lua: &Lua, xml_table: &mlua::Table) -> mlua::Result<()> {
    let view_fn = lua.create_function(|lua, raw: mlua::LuaString| {
        XmlView::into_lua_value_cached(lua, raw.as_bytes().to_vec())
    })?;
    let find_fn = lua.create_function(
        |lua, (ud, tag, attr, value): (AnyUserData, String, String, String)| {
            let view = ud.borrow::<XmlView>()?;
            match &view.backing {
                XmlViewBacking::Lazy { doc, span } => {
                    match doc
                        .find_child_by_attr(*span, &tag, &attr, &value)
                        .map_err(mlua::Error::external)?
                    {
                        Some(child_span) => Ok(LuaValue::UserData(
                            lua.create_userdata(XmlView::from_span(Arc::clone(doc), child_span))?,
                        )),
                        None => Ok(LuaValue::Nil),
                    }
                }
                XmlViewBacking::Materialized { subtree, node_idx } => {
                    let found = subtree.nodes[*node_idx]
                        .children
                        .iter()
                        .copied()
                        .find(|&idx| {
                            let c = &subtree.nodes[idx];
                            c.tag == tag && c.attrs.iter().any(|(k, v)| k == &attr && v == &value)
                        });
                    match found {
                        Some(child_idx) => Ok(LuaValue::UserData(
                            lua.create_userdata(view.materialized_child(subtree, child_idx))?,
                        )),
                        None => Ok(LuaValue::Nil),
                    }
                }
            }
        },
    )?;
    xml_table.set("view", view_fn)?;
    xml_table.set("find_by_attr", find_fn)?;
    Ok(())
}

#[allow(dead_code)]
fn _assert_data_view_impl(_: &dyn DataViewBackend, _: Option<LuaDataView>) {
    let _ = json!(null);
}

// ---------------------------------------------------------------------------
// Zero-unsafe SIMD-accelerated shallow XML byte-range scanner
// ---------------------------------------------------------------------------

#[inline]
fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn is_name_delim(b: u8) -> bool {
    is_xml_ws(b) || matches!(b, b'/' | b'>' | b'=')
}

/// Finds the closing `>` of an opening tag starting after `<`, respecting
/// quoted attribute values. Returns `(gt_pos, self_closing)`.
fn find_open_tag_end(bytes: &[u8], mut pos: usize, limit: usize) -> Result<(usize, bool), String> {
    while pos < limit {
        match bytes[pos] {
            b'"' => {
                pos += 1;
                let rel = memchr(b'"', &bytes[pos..limit])
                    .ok_or_else(|| "unterminated double-quoted XML attribute".to_owned())?;
                pos += rel + 1;
            }
            b'\'' => {
                pos += 1;
                let rel = memchr(b'\'', &bytes[pos..limit])
                    .ok_or_else(|| "unterminated single-quoted XML attribute".to_owned())?;
                pos += rel + 1;
            }
            b'>' => {
                let self_closing = pos > 0 && bytes[pos - 1] == b'/';
                return Ok((pos, self_closing));
            }
            _ => pos += 1,
        }
    }
    Err("unterminated XML opening tag".to_owned())
}

/// Parses the prolog (rejecting DTD/ENTITY) and locates the root element span.
fn scan_root_element(raw: &str) -> Result<ElemSpan, String> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };

    while pos < len {
        while pos < len && is_xml_ws(bytes[pos]) {
            pos += 1;
        }
        if pos >= len {
            return Err("failed to parse XML: document has no root element".to_owned());
        }
        if bytes[pos] != b'<' {
            return Err(
                "failed to parse XML: unexpected character data before root element".to_owned(),
            );
        }
        if bytes[pos..].starts_with(b"<?") {
            let rel = memmem::find(&bytes[pos + 2..], b"?>").ok_or_else(|| {
                "failed to parse XML: unterminated processing instruction".to_owned()
            })?;
            pos = pos + 2 + rel + 2;
            continue;
        }
        if bytes[pos..].starts_with(b"<!--") {
            let rel = memmem::find(&bytes[pos + 4..], b"-->")
                .ok_or_else(|| "failed to parse XML: unterminated XML comment".to_owned())?;
            pos = pos + 4 + rel + 3;
            continue;
        }
        if bytes[pos..].starts_with(b"<!") {
            return Err("failed to parse XML: DTD and declarations are not allowed".to_owned());
        }
        break;
    }

    let start = pos;
    let tag_start = start + 1;
    let mut tag_end = tag_start;
    while tag_end < len && !is_name_delim(bytes[tag_end]) {
        tag_end += 1;
    }
    if tag_end == tag_start {
        return Err("failed to parse XML: empty root tag name".to_owned());
    }
    let (gt_pos, self_closing) = find_open_tag_end(bytes, tag_end, len)?;
    let open_end = gt_pos + 1;
    if self_closing {
        return Ok(ElemSpan {
            start,
            end: open_end,
            open_end,
            tag_start,
            tag_end,
            close_start: open_end,
            self_closing: true,
        });
    }

    let root_name = &bytes[tag_start..tag_end];
    let mut end_pos = len;
    loop {
        while end_pos > open_end && is_xml_ws(bytes[end_pos - 1]) {
            end_pos -= 1;
        }
        if end_pos >= open_end + 3 && &bytes[end_pos - 3..end_pos] == b"-->" {
            let open = memmem::rfind(&bytes[open_end..end_pos - 3], b"<!--")
                .ok_or_else(|| "failed to parse XML: unmatched trailing comment".to_owned())?;
            end_pos = open_end + open;
            continue;
        }
        if end_pos >= open_end + 2 && &bytes[end_pos - 2..end_pos] == b"?>" {
            let open = memmem::rfind(&bytes[open_end..end_pos - 2], b"<?")
                .ok_or_else(|| "failed to parse XML: unmatched trailing PI".to_owned())?;
            end_pos = open_end + open;
            continue;
        }
        break;
    }

    if end_pos <= open_end || bytes[end_pos - 1] != b'>' {
        return Err("failed to parse XML: missing root closing tag".to_owned());
    }
    let mut name_end = end_pos - 1;
    while name_end > open_end && is_xml_ws(bytes[name_end - 1]) {
        name_end -= 1;
    }
    if name_end < open_end + root_name.len() + 2 {
        return Err("failed to parse XML: truncated root closing tag".to_owned());
    }
    let close_start = name_end - root_name.len() - 2;
    if &bytes[close_start..close_start + 2] != b"</"
        || &bytes[close_start + 2..name_end] != root_name
    {
        return Err("failed to parse XML: mismatched root closing tag".to_owned());
    }

    Ok(ElemSpan {
        start,
        end: end_pos,
        open_end,
        tag_start,
        tag_end,
        close_start,
        self_closing: false,
    })
}

/// Scans only direct child elements within `bytes[body_start..body_end]`.
fn scan_direct_children(
    bytes: &[u8],
    body_start: usize,
    body_end: usize,
) -> Result<Vec<ElemSpan>, String> {
    let mut out = Vec::new();
    let mut pos = body_start;

    while pos < body_end {
        let Some(rel_lt) = memchr(b'<', &bytes[pos..body_end]) else {
            break;
        };
        let lt = pos + rel_lt;
        if lt + 1 >= body_end {
            return Err("failed to parse XML: truncated '<' tag".to_owned());
        }
        let next = bytes[lt + 1];
        if next == b'!' {
            if bytes[lt..body_end].starts_with(b"<!--") {
                let rel = memmem::find(&bytes[lt + 4..body_end], b"-->")
                    .ok_or_else(|| "failed to parse XML: unterminated comment".to_owned())?;
                pos = lt + 4 + rel + 3;
                continue;
            }
            if bytes[lt..body_end].starts_with(b"<![CDATA[") {
                let rel = memmem::find(&bytes[lt + 9..body_end], b"]]>")
                    .ok_or_else(|| "failed to parse XML: unterminated CDATA".to_owned())?;
                pos = lt + 9 + rel + 3;
                continue;
            }
            return Err("failed to parse XML: unexpected declaration inside element".to_owned());
        }
        if next == b'?' {
            let rel = memmem::find(&bytes[lt + 2..body_end], b"?>")
                .ok_or_else(|| "failed to parse XML: unterminated PI".to_owned())?;
            pos = lt + 2 + rel + 2;
            continue;
        }
        if next == b'/' {
            return Err("failed to parse XML: unexpected closing tag".to_owned());
        }

        let tag_start = lt + 1;
        let mut tag_end = tag_start;
        while tag_end < body_end && !is_name_delim(bytes[tag_end]) {
            tag_end += 1;
        }
        if tag_end == tag_start {
            return Err("failed to parse XML: empty element tag name".to_owned());
        }
        let (gt_pos, self_closing) = find_open_tag_end(bytes, tag_end, body_end)?;
        let open_end = gt_pos + 1;
        if self_closing {
            out.push(ElemSpan {
                start: lt,
                end: open_end,
                open_end,
                tag_start,
                tag_end,
                close_start: open_end,
                self_closing: true,
            });
            pos = open_end;
            continue;
        }

        let child_tag = &bytes[tag_start..tag_end];
        let (close_start, close_end) =
            find_matching_close_tag(bytes, open_end, body_end, child_tag)?;
        out.push(ElemSpan {
            start: lt,
            end: close_end,
            open_end,
            tag_start,
            tag_end,
            close_start,
            self_closing: false,
        });
        pos = close_end;
    }

    Ok(out)
}

fn find_matching_close_tag(
    bytes: &[u8],
    start: usize,
    body_end: usize,
    target_tag: &[u8],
) -> Result<(usize, usize), String> {
    let mut depth = 1usize;
    let mut pos = start;
    let target_len = target_tag.len();

    while pos < body_end {
        let Some(rel_lt) = memchr(b'<', &bytes[pos..body_end]) else {
            break;
        };
        let lt = pos + rel_lt;
        if lt + 1 >= body_end {
            break;
        }
        let next = bytes[lt + 1];
        if next == b'!' {
            if bytes[lt..body_end].starts_with(b"<!--") {
                let rel = memmem::find(&bytes[lt + 4..body_end], b"-->")
                    .ok_or_else(|| "failed to parse XML: unterminated comment".to_owned())?;
                pos = lt + 4 + rel + 3;
                continue;
            }
            if bytes[lt..body_end].starts_with(b"<![CDATA[") {
                let rel = memmem::find(&bytes[lt + 9..body_end], b"]]>")
                    .ok_or_else(|| "failed to parse XML: unterminated CDATA".to_owned())?;
                pos = lt + 9 + rel + 3;
                continue;
            }
            pos = lt + 2;
            continue;
        }
        if next == b'?' {
            let rel = memmem::find(&bytes[lt + 2..body_end], b"?>")
                .ok_or_else(|| "failed to parse XML: unterminated PI".to_owned())?;
            pos = lt + 2 + rel + 2;
            continue;
        }
        if next == b'/' {
            let name_start = lt + 2;
            if name_start + target_len <= body_end
                && &bytes[name_start..name_start + target_len] == target_tag
            {
                let after = name_start + target_len;
                if after < body_end && (bytes[after] == b'>' || is_xml_ws(bytes[after])) {
                    let rel_gt = memchr(b'>', &bytes[after..body_end]).ok_or_else(|| {
                        "failed to parse XML: unterminated closing tag".to_owned()
                    })?;
                    let close_end = after + rel_gt + 1;
                    depth -= 1;
                    if depth == 0 {
                        return Ok((lt, close_end));
                    }
                    pos = close_end;
                    continue;
                }
            }
            let rel_gt = memchr(b'>', &bytes[name_start..body_end])
                .ok_or_else(|| "failed to parse XML: unterminated closing tag".to_owned())?;
            pos = name_start + rel_gt + 1;
            continue;
        }

        let name_start = lt + 1;
        let same_tag = name_start + target_len <= body_end
            && &bytes[name_start..name_start + target_len] == target_tag
            && (name_start + target_len == body_end
                || is_name_delim(bytes[name_start + target_len]));
        let (gt_pos, self_closing) = find_open_tag_end(bytes, name_start, body_end)?;
        if same_tag && !self_closing {
            depth += 1;
        }
        pos = gt_pos + 1;
    }

    Err(format!(
        "failed to parse XML: unclosed <{}> element",
        String::from_utf8_lossy(target_tag)
    ))
}

fn extract_open_tag_attr(open_tag: &str, wanted: &str) -> Option<String> {
    let bytes = open_tag.as_bytes();
    let len = bytes.len();
    let mut pos = 1;
    while pos < len && !is_name_delim(bytes[pos]) {
        pos += 1;
    }
    while pos < len {
        while pos < len && (is_xml_ws(bytes[pos]) || bytes[pos] == b'/' || bytes[pos] == b'>') {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let name_start = pos;
        while pos < len && !is_name_delim(bytes[pos]) {
            pos += 1;
        }
        let attr_full = &open_tag[name_start..pos];
        let attr_local = match attr_full.rfind(':') {
            Some(c) => &attr_full[c + 1..],
            None => attr_full,
        };
        while pos < len && is_xml_ws(bytes[pos]) {
            pos += 1;
        }
        if pos >= len || bytes[pos] != b'=' {
            continue;
        }
        pos += 1;
        while pos < len && is_xml_ws(bytes[pos]) {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let quote = bytes[pos];
        if quote != b'"' && quote != b'\'' {
            break;
        }
        pos += 1;
        let val_start = pos;
        let Some(rel_end) = memchr(quote, &bytes[pos..len]) else {
            break;
        };
        let val_end = pos + rel_end;
        pos = val_end + 1;
        if attr_local == wanted || attr_full == wanted {
            return Some(unescape_xml_entities(&open_tag[val_start..val_end]));
        }
    }
    None
}

fn parse_open_tag_attrs(open_tag: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = open_tag.as_bytes();
    let len = bytes.len();
    let mut pos = 1;
    while pos < len && !is_name_delim(bytes[pos]) {
        pos += 1;
    }
    while pos < len {
        while pos < len && (is_xml_ws(bytes[pos]) || bytes[pos] == b'/' || bytes[pos] == b'>') {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let name_start = pos;
        while pos < len && !is_name_delim(bytes[pos]) {
            pos += 1;
        }
        let attr_full = &open_tag[name_start..pos];
        let attr_local = match attr_full.rfind(':') {
            Some(c) => &attr_full[c + 1..],
            None => attr_full,
        };
        while pos < len && is_xml_ws(bytes[pos]) {
            pos += 1;
        }
        if pos >= len || bytes[pos] != b'=' {
            continue;
        }
        pos += 1;
        while pos < len && is_xml_ws(bytes[pos]) {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let quote = bytes[pos];
        if quote != b'"' && quote != b'\'' {
            break;
        }
        pos += 1;
        let val_start = pos;
        let Some(rel_end) = memchr(quote, &bytes[pos..len]) else {
            break;
        };
        let val_end = pos + rel_end;
        pos = val_end + 1;
        out.push((
            attr_local.to_owned(),
            unescape_xml_entities(&open_tag[val_start..val_end]),
        ));
    }
    out
}

fn unescape_xml_entities(input: &str) -> String {
    if !input.as_bytes().contains(&b'&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            out.push('&');
            rest = after_amp;
            continue;
        };
        let entity = &after_amp[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            s if s.starts_with("#x") || s.starts_with("#X") => {
                if let Some(ch) = u32::from_str_radix(&s[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            s if s.starts_with('#') => {
                if let Some(ch) = s[1..].parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json_view::{sha256_bytes, shared_cache_entry_bytes};

    #[test]
    fn xml_view_rejects_dtd_and_entity_expansion() {
        let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY lol "lol">]>
<root>&lol;</root>"#;
        let lua = Lua::new();
        assert!(XmlView::into_lua_value_cached(&lua, xxe.as_bytes().to_vec()).is_err());
    }

    #[test]
    fn xml_view_find_by_attr_and_data_view_work() {
        let xml = r#"<?xml version="1.0"?>
<fdroid>
  <repo name="F-Droid" url="https://f-droid.org/repo" timestamp="1700" />
  <application id="org.a"><name>App &amp; A</name><package><version>1.0</version></package></application>
  <application id="org.b"><name>App B</name><package><version>2.0</version></package></application>
</fdroid>"#;
        let lua = Lua::new();
        let view = XmlView::into_lua_value_cached(&lua, xml.as_bytes().to_vec()).unwrap();
        lua.globals().set("doc", view).unwrap();
        let (repo_url, app_a_name, app_b_name, app_b_ver): (String, String, String, String) = lua
            .load(
                r#"
                local repo = doc:child("repo")
                local app_a = doc:find_by_attr("application", "id", "org.a")
                local app_b = doc:find_by_attr("application", "id", "org.b")
                local pkg = app_b:children("package")[1]
                return repo:attr("url"), app_a:child_text("name"), app_b:child_text("name"), pkg:child_text("version")
            "#,
            )
            .eval()
            .unwrap();
        assert_eq!(repo_url, "https://f-droid.org/repo");
        assert_eq!(app_a_name, "App & A");
        assert_eq!(app_b_name, "App B");
        assert_eq!(app_b_ver, "2.0");
    }

    #[test]
    fn xml_view_lazy_handles_comments_cdata_nested_tags_and_cache_accounting() {
        let mut xml = String::from(
            "<?xml version=\"1.0\"?><fdroid><!-- <application id=\"fake\"> --><repo url=\"https://example.org/repo\"/>",
        );
        for i in 0..900 {
            xml.push_str(&format!(
                "<application id=\"org.example.app{i}\"><name>App {i}</name><desc><![CDATA[</application> not a close tag]]></desc><package><version>{i}.0</version></package></application>"
            ));
        }
        xml.push_str("</fdroid>");
        assert!(xml.len() >= 64 * 1024);

        // Verify XmlDoc estimated_bytes grows accurately as lazy indexes are built.
        let raw_len = xml.len();
        let doc = XmlDoc::parse(&xml).unwrap();
        let est_before = doc.estimated_bytes();
        assert!(est_before >= raw_len);
        let found = doc
            .find_child_by_attr(doc.root, "application", "id", "org.example.app777")
            .unwrap();
        assert!(found.is_some());
        let est_after = doc.estimated_bytes();
        assert!(
            est_after > est_before,
            "expected XmlDoc::estimated_bytes to grow after building lazy indexes: before={est_before}, after={est_after}"
        );

        // Verify Lua XmlView path + comments/CDATA skipping + shared cache accounting.
        let bytes = xml.into_bytes();
        let sha = sha256_bytes(&bytes);
        let lua = Lua::new();
        let view = XmlView::into_lua_value_cached(&lua, bytes).unwrap();
        lua.globals().set("doc", view).unwrap();
        let (name, ver, fake_is_nil): (String, String, bool) = lua
            .load(
                r#"
                local app = doc:find_by_attr("application", "id", "org.example.app777")
                local fake = doc:find_by_attr("application", "id", "fake")
                return app:child_text("name"), app:children("package")[1]:child_text("version"), fake == nil
            "#,
            )
            .eval()
            .unwrap();
        assert_eq!(name, "App 777");
        assert_eq!(ver, "777.0");
        assert!(fake_is_nil);
        if let Some(cached_bytes) = shared_cache_entry_bytes(&sha) {
            assert!(
                cached_bytes >= est_after,
                "expected shared cache accounting ({cached_bytes}) >= estimated_bytes ({est_after})"
            );
        }
    }
}
