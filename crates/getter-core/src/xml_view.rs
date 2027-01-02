//! Generic read-only lazy XML view (`XmlView`) backed by `roxmltree`
//! (with `allow_dtd: false`, forbidding DTD and entity expansion).
//!
//! Shares the process-wide bounded content-keyed cache (96 MiB cap, 60s idle
//! TTL, verified SHA-256 + SHA-512 provenance) with `JsonView`, and provides
//! generic O(1) lazy attribute lookup (`find_by_attr(tag, attr, value)`)
//! indexed once per `(parent, tag, attr)` and shared across all Lua VMs.

use crate::json_view::{shared_cache_get_or_load, DataViewBackend, JsonKind, LuaDataView};
use mlua::{AnyUserData, Lua, MetaMethod, UserData, UserDataMethods, Value as LuaValue};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::{json, Value as JsonValue};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

type AttrIndexKey = (usize, String, String);

struct XmlNode {
    tag: String,
    attrs: Vec<(String, String)>,
    text: Option<String>,
    children: Vec<usize>,
}

pub struct XmlDoc {
    nodes: Vec<XmlNode>,
    root: usize,
    /// Lazily built O(1) lookup tables keyed by `(parent_idx, tag, attr_name)`
    /// -> `HashMap<attr_value, child_node_idx>`.
    attr_indexes: RwLock<HashMap<AttrIndexKey, Arc<HashMap<String, usize>>>>,
}

impl XmlDoc {
    pub fn parse(xml: &str) -> Result<Self, String> {
        let opts = ParsingOptions {
            allow_dtd: false,
            ..ParsingOptions::default()
        };
        let doc = Document::parse_with_options(xml, opts)
            .map_err(|err| format!("failed to parse XML: {err}"))?;
        let mut nodes = Vec::new();
        let root = Self::ingest_element(doc.root_element(), &mut nodes);
        Ok(Self {
            nodes,
            root,
            attr_indexes: RwLock::new(HashMap::new()),
        })
    }

    fn ingest_element(node: Node<'_, '_>, nodes: &mut Vec<XmlNode>) -> usize {
        let idx = nodes.len();
        let tag = node.tag_name().name().to_owned();
        let attrs: Vec<(String, String)> = node
            .attributes()
            .map(|a| (a.name().to_owned(), a.value().to_owned()))
            .collect();
        // Match roxmltree::Node::text() semantics (first text child if any).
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

    fn find_child_by_attr(
        &self,
        parent_idx: usize,
        tag: &str,
        attr: &str,
        value: &str,
    ) -> Option<usize> {
        let key = (parent_idx, tag.to_owned(), attr.to_owned());
        if let Ok(guard) = self.attr_indexes.read() {
            if let Some(map) = guard.get(&key) {
                return map.get(value).copied();
            }
        }
        let mut built = HashMap::new();
        if let Some(parent) = self.nodes.get(parent_idx) {
            for &child_idx in &parent.children {
                let child = &self.nodes[child_idx];
                if child.tag == tag {
                    if let Some((_, attr_val)) = child.attrs.iter().find(|(k, _)| k == attr) {
                        built.entry(attr_val.clone()).or_insert(child_idx);
                    }
                }
            }
        }
        let found = built.get(value).copied();
        let arc_map = Arc::new(built);
        if let Ok(mut guard) = self.attr_indexes.write() {
            guard.entry(key).or_insert(arc_map);
        }
        found
    }
}

/// A read-only lazy view over an XML element node backed by a shared `XmlDoc`.
#[derive(Clone)]
pub struct XmlView {
    doc: Arc<XmlDoc>,
    node_idx: usize,
}

impl XmlView {
    /// Parses XML bytes (using the shared process-wide cache for payloads >= 64 KiB)
    /// and returns a read-only `XmlView` userdata pointing at the root element.
    pub fn into_lua_value_cached(lua: &Lua, bytes: Vec<u8>) -> mlua::Result<LuaValue> {
        let doc = shared_cache_get_or_load::<XmlDoc, _, _>(
            None,
            None,
            move || Ok(bytes),
            |raw| {
                let text = std::str::from_utf8(raw)
                    .map_err(|err| format!("XML document is not valid UTF-8: {err}"))?;
                XmlDoc::parse(text)
            },
        )?;
        let root = doc.root;
        Ok(LuaValue::UserData(lua.create_userdata(Self {
            doc,
            node_idx: root,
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
            |raw| {
                let text = std::str::from_utf8(raw)
                    .map_err(|err| format!("XML document is not valid UTF-8: {err}"))?;
                XmlDoc::parse(text)
            },
        )?;
        let root = doc.root;
        Ok(LuaValue::UserData(lua.create_userdata(Self {
            doc,
            node_idx: root,
        })?))
    }

    /// Wraps this `XmlView` in a generic `LuaDataView` (`getter.view.*`).
    pub fn into_data_view(self) -> LuaDataView {
        LuaDataView::new(self)
    }

    fn node(&self) -> &XmlNode {
        &self.doc.nodes[self.node_idx]
    }

    fn child_view(&self, child_idx: usize) -> Self {
        Self {
            doc: Arc::clone(&self.doc),
            node_idx: child_idx,
        }
    }

    fn attrs_table(&self, lua: &Lua) -> mlua::Result<mlua::Table> {
        let node = self.node();
        let tbl = lua.create_table_with_capacity(0, node.attrs.len())?;
        for (k, v) in &node.attrs {
            tbl.raw_set(k.as_str(), v.as_str())?;
        }
        Ok(tbl)
    }

    fn to_json_node(&self) -> JsonValue {
        let node = self.node();
        let mut attrs_map = serde_json::Map::new();
        for (k, v) in &node.attrs {
            attrs_map.insert(k.clone(), JsonValue::String(v.clone()));
        }
        let children: Vec<JsonValue> = node
            .children
            .iter()
            .map(|&idx| self.child_view(idx).to_json_node())
            .collect();
        json!({
            "tag": node.tag,
            "attrs": attrs_map,
            "text": node.text,
            "children": children,
        })
    }
}

impl DataViewBackend for XmlView {
    fn kind(&self) -> JsonKind {
        JsonKind::Object
    }

    fn len(&self) -> Result<usize, String> {
        Ok(self.node().children.len())
    }

    fn get_key(&self, lua: &Lua, key: &str) -> mlua::Result<Option<LuaValue>> {
        let node = self.node();
        match key {
            "tag" | "name" => Ok(Some(LuaValue::String(lua.create_string(&node.tag)?))),
            "text" => match &node.text {
                Some(t) => Ok(Some(LuaValue::String(lua.create_string(t)?))),
                None => Ok(None),
            },
            "attrs" => Ok(Some(LuaValue::Table(self.attrs_table(lua)?))),
            _ => {
                // Direct tag lookup returns the first matching child element.
                if let Some(&child_idx) = node
                    .children
                    .iter()
                    .find(|&&idx| self.doc.nodes[idx].tag == key)
                {
                    return Ok(Some(LuaValue::UserData(
                        lua.create_userdata(self.child_view(child_idx))?,
                    )));
                }
                Ok(None)
            }
        }
    }

    fn get_index(&self, lua: &Lua, index: usize) -> mlua::Result<Option<LuaValue>> {
        if index == 0 {
            return Ok(None);
        }
        match self.node().children.get(index - 1) {
            Some(&child_idx) => Ok(Some(LuaValue::UserData(
                lua.create_userdata(self.child_view(child_idx))?,
            ))),
            None => Ok(None),
        }
    }

    fn iter_pair(&self, lua: &Lua, cursor: usize) -> mlua::Result<Option<(LuaValue, LuaValue)>> {
        match self.node().children.get(cursor) {
            Some(&child_idx) => Ok(Some((
                LuaValue::Integer((cursor + 1) as mlua::Integer),
                LuaValue::UserData(lua.create_userdata(self.child_view(child_idx))?),
            ))),
            None => Ok(None),
        }
    }

    fn to_lua_table(&self, lua: &Lua) -> mlua::Result<LuaValue> {
        let node = self.node();
        let tbl = lua.create_table_with_capacity(0, 4)?;
        tbl.raw_set("tag", node.tag.as_str())?;
        tbl.raw_set("attrs", self.attrs_table(lua)?)?;
        if let Some(t) = &node.text {
            tbl.raw_set("text", t.as_str())?;
        }
        let children = lua.create_table_with_capacity(node.children.len(), 0)?;
        for (i, &child_idx) in node.children.iter().enumerate() {
            children.raw_set(i + 1, self.child_view(child_idx).to_lua_table(lua)?)?;
        }
        tbl.raw_set("children", children)?;
        Ok(LuaValue::Table(tbl))
    }

    fn to_json_value(&self) -> Result<JsonValue, String> {
        Ok(self.to_json_node())
    }
}

impl UserData for XmlView {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("attr", |lua, this, name: String| {
            match this.node().attrs.iter().find(|(k, _)| k == &name) {
                Some((_, v)) => Ok(LuaValue::String(lua.create_string(v)?)),
                None => Ok(LuaValue::Nil),
            }
        });
        methods.add_method("child", |lua, this, tag: String| {
            match this
                .node()
                .children
                .iter()
                .find(|&&idx| this.doc.nodes[idx].tag == tag)
            {
                Some(&child_idx) => Ok(LuaValue::UserData(
                    lua.create_userdata(this.child_view(child_idx))?,
                )),
                None => Ok(LuaValue::Nil),
            }
        });
        methods.add_method("child_text", |lua, this, tag: String| {
            let text = this
                .node()
                .children
                .iter()
                .find(|&&idx| this.doc.nodes[idx].tag == tag)
                .and_then(|&idx| this.doc.nodes[idx].text.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match text {
                Some(t) => Ok(LuaValue::String(lua.create_string(t)?)),
                None => Ok(LuaValue::Nil),
            }
        });
        methods.add_method("children", |lua, this, tag: Option<String>| {
            let node = this.node();
            let tbl = lua.create_table()?;
            let mut out_idx = 1usize;
            for &child_idx in &node.children {
                if let Some(ref wanted) = tag {
                    if this.doc.nodes[child_idx].tag != *wanted {
                        continue;
                    }
                }
                tbl.raw_set(out_idx, this.child_view(child_idx))?;
                out_idx += 1;
            }
            Ok(tbl)
        });
        methods.add_method(
            "find_by_attr",
            |lua, this, (tag, attr, value): (String, String, String)| match this
                .doc
                .find_child_by_attr(this.node_idx, &tag, &attr, &value)
            {
                Some(child_idx) => Ok(LuaValue::UserData(
                    lua.create_userdata(this.child_view(child_idx))?,
                )),
                None => Ok(LuaValue::Nil),
            },
        );
        methods.add_method("to_table", |lua, this, ()| this.to_lua_table(lua));
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| {
            Ok(this.node().children.len())
        });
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
            match view
                .doc
                .find_child_by_attr(view.node_idx, &tag, &attr, &value)
            {
                Some(child_idx) => Ok(LuaValue::UserData(
                    lua.create_userdata(view.child_view(child_idx))?,
                )),
                None => Ok(LuaValue::Nil),
            }
        },
    )?;
    xml_table.set("view", view_fn)?;
    xml_table.set("find_by_attr", find_fn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
  <application id="org.a"><name>App A</name><package><version>1.0</version></package></application>
  <application id="org.b"><name>App B</name><package><version>2.0</version></package></application>
</fdroid>"#;
        let lua = Lua::new();
        let view = XmlView::into_lua_value_cached(&lua, xml.as_bytes().to_vec()).unwrap();
        lua.globals().set("doc", view).unwrap();
        let (repo_url, app_b_name, app_b_ver): (String, String, String) = lua
            .load(
                r#"
                local repo = doc:child("repo")
                local app = doc:find_by_attr("application", "id", "org.b")
                local pkg = app:children("package")[1]
                return repo:attr("url"), app:child_text("name"), pkg:child_text("version")
            "#,
            )
            .eval()
            .unwrap();
        assert_eq!(repo_url, "https://f-droid.org/repo");
        assert_eq!(app_b_name, "App B");
        assert_eq!(app_b_ver, "2.0");
    }
}
