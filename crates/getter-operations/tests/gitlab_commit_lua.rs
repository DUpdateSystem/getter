#![cfg(feature = "lua")]

use getter_core::UpdateCandidate;
use mlua::{Lua, Table, Value as LuaValue};
use serde_json::{Map, Number, Value as JsonValue};

fn lua_to_json(v: LuaValue) -> JsonValue {
    match v {
        LuaValue::Nil => JsonValue::Null,
        LuaValue::Boolean(b) => JsonValue::Bool(b),
        LuaValue::Integer(i) => JsonValue::Number(Number::from(i)),
        LuaValue::Number(n) => JsonValue::Number(Number::from_f64(n).unwrap()),
        LuaValue::String(s) => JsonValue::String(s.to_str().unwrap().to_owned()),
        LuaValue::Table(t) => {
            let mut is_arr = true;
            let mut count = 0usize;
            let mut max_i = 0usize;
            for pair in t.pairs::<LuaValue, LuaValue>() {
                let (k, _) = pair.unwrap();
                count += 1;
                match k {
                    LuaValue::Integer(i) if i >= 1 => max_i = max_i.max(i as usize),
                    _ => is_arr = false,
                }
            }
            if count > 0 && is_arr && max_i == count {
                let mut arr = Vec::with_capacity(count);
                for i in 1..=count {
                    arr.push(lua_to_json(t.get(i).unwrap()));
                }
                JsonValue::Array(arr)
            } else {
                let mut map = Map::new();
                for pair in t.pairs::<LuaValue, LuaValue>() {
                    let (k, val) = pair.unwrap();
                    let ks = match k {
                        LuaValue::String(s) => s.to_str().unwrap().to_owned(),
                        LuaValue::Integer(i) => i.to_string(),
                        _ => panic!("unexpected key"),
                    };
                    map.insert(ks, lua_to_json(val));
                }
                JsonValue::Object(map)
            }
        }
        other => panic!("unexpected lua value: {:?}", other.type_name()),
    }
}

fn json_to_lua(lua: &Lua, v: JsonValue) -> LuaValue {
    match v {
        JsonValue::Null => LuaValue::Nil,
        JsonValue::Bool(b) => LuaValue::Boolean(b),
        JsonValue::Number(n) => {
            let i = n.as_i64().unwrap();
            mlua::Integer::try_from(i)
                .map(LuaValue::Integer)
                .unwrap_or(LuaValue::Number(i as f64))
        }
        JsonValue::String(s) => LuaValue::String(lua.create_string(&s).unwrap()),
        JsonValue::Array(arr) => {
            let t = lua.create_table_with_capacity(arr.len(), 0).unwrap();
            for (i, item) in arr.into_iter().enumerate() {
                t.raw_set(i + 1, json_to_lua(lua, item)).unwrap();
            }
            LuaValue::Table(t)
        }
        JsonValue::Object(map) => {
            let t = lua.create_table_with_capacity(0, map.len()).unwrap();
            for (k, val) in map {
                t.raw_set(k, json_to_lua(lua, val)).unwrap();
            }
            LuaValue::Table(t)
        }
    }
}

#[test]
fn lua_gitlab_commit_parses_builds_candidates_and_caches() {
    let lua = Lua::new();
    let getter = lua.create_table().unwrap();
    let json = lua.create_table().unwrap();
    json.set(
        "decode",
        lua.create_function(|lua, raw: String| {
            let v: JsonValue = serde_json::from_str(&raw).map_err(mlua::Error::external)?;
            Ok(json_to_lua(lua, v))
        })
        .unwrap(),
    )
    .unwrap();
    getter.set("json", json).unwrap();

    // Stub getter.http + getter.cache to verify end-to-end latest_commit caching
    let http_calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let http_calls_c = std::rc::Rc::clone(&http_calls);
    let http = lua.create_table().unwrap();
    http.set(
        "get",
        lua.create_function(move |lua, req: Table| {
            let url: String = req.get("url")?;
            assert!(url.contains("/projects/g%2Fr/repository/commits?per_page=1&ref_name=main"));
            http_calls_c.set(http_calls_c.get() + 1);
            let out = lua.create_table()?;
            out.set("ok", true)?;
            out.set("status", 200)?;
            out.set(
                "body",
                r#"[{"id":"abcdef1234567890","short_id":"abcdef12","title":"fix","web_url":"https://gitlab.com/g/r/-/commit/abcdef1234567890"}]"#,
            )?;
            Ok(out)
        })
        .unwrap(),
    )
    .unwrap();
    getter.set("http", http).unwrap();

    let cache_store = std::rc::Rc::new(std::cell::RefCell::new(std::collections::HashMap::<
        String,
        JsonValue,
    >::new()));
    let cache = lua.create_table().unwrap();
    cache
        .set(
            "mode",
            lua.create_function(|_, ()| Ok("use_cached")).unwrap(),
        )
        .unwrap();
    {
        let store = std::rc::Rc::clone(&cache_store);
        cache
            .set(
                "get",
                lua.create_function(move |lua, key: String| {
                    let guard = store.borrow();
                    let Some(val) = guard.get(&key) else {
                        return Ok(LuaValue::Nil);
                    };
                    let entry = lua.create_table()?;
                    entry.set("value", json_to_lua(lua, val.clone()))?;
                    Ok(LuaValue::Table(entry))
                })
                .unwrap(),
            )
            .unwrap();
    }
    {
        let store = std::rc::Rc::clone(&cache_store);
        cache
            .set(
                "put",
                lua.create_function(move |_, entry: Table| {
                    let key: String = entry.get("key")?;
                    let value: LuaValue = entry.get("value")?;
                    store.borrow_mut().insert(key, lua_to_json(value));
                    Ok(true)
                })
                .unwrap(),
            )
            .unwrap();
    }
    getter.set("cache", cache).unwrap();
    lua.globals().set("getter", getter).unwrap();

    let mod_tbl: Table = lua
        .load(include_str!(
            "../../getter-core/src/luaclass/gitlab_commit.lua"
        ))
        .eval()
        .unwrap();
    let latest_fn: mlua::Function = mod_tbl.get("latest_commit").unwrap();
    let spec = lua.create_table().unwrap();
    spec.set("owner", "g").unwrap();
    spec.set("repo", "r").unwrap();
    spec.set("ref", "main").unwrap();

    let first: Table = latest_fn.call(spec.clone()).unwrap();
    assert_eq!(first.get::<String>("source").unwrap(), "refreshed");
    assert_eq!(first.get::<String>("revision").unwrap(), "abcdef1234567890");
    let cands: Vec<UpdateCandidate> =
        serde_json::from_value(lua_to_json(first.get("candidates").unwrap())).unwrap();
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].version, "abcdef12");
    assert_eq!(cands[0].channel.as_deref(), Some("commit"));
    assert_eq!(
        cands[0].artifacts[0].sha256.as_deref(),
        Some("abcdef1234567890")
    );
    assert_eq!(http_calls.get(), 1);

    let second: Table = latest_fn.call(spec).unwrap();
    assert_eq!(second.get::<String>("source").unwrap(), "cache");
    assert_eq!(http_calls.get(), 1);

    // Rejects non-array JSON and empty commit id
    let parse_fn: mlua::Function = mod_tbl.get("parse_commits_json").unwrap();
    let cand_fn: mlua::Function = mod_tbl.get("commit_to_candidate").unwrap();
    assert!(parse_fn.call::<LuaValue>("{}").is_err());
    let empty_id = lua.create_table().unwrap();
    empty_id.set("id", "   ").unwrap();
    assert!(cand_fn.call::<LuaValue>(empty_id).is_err());
}
