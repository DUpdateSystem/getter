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
            if let Some(i) = n.as_i64() {
                mlua::Integer::try_from(i)
                    .map(LuaValue::Integer)
                    .unwrap_or(LuaValue::Number(i as f64))
            } else {
                LuaValue::Number(n.as_f64().unwrap())
            }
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

fn make_lua_with_lsposed() -> (Lua, Table) {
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
    lua.globals().set("getter", getter).unwrap();
    let src = include_str!("../../getter-core/src/luaclass/lsposed_modules.lua");
    let module: Table = lua.load(src).eval().unwrap();
    (lua, module)
}

#[test]
fn lua_lsposed_parses_filters_sorts_and_validates_endpoints() {
    let (lua, mod_tbl) = make_lua_with_lsposed();
    let parse_fn: mlua::Function = mod_tbl.get("parse_modules_json").unwrap();
    let find_fn: mlua::Function = mod_tbl.get("find_module").unwrap();
    let build_fn: mlua::Function = mod_tbl.get("build_candidates").unwrap();
    let resolve_fn: mlua::Function = mod_tbl.get("resolve_endpoint").unwrap();

    // Non-array and HTML error pages rejected
    assert!(parse_fn.call::<LuaValue>("<html>403</html>").is_err());
    assert!(parse_fn.call::<LuaValue>("{}").is_err());

    // Endpoint resolution rules
    let ep_default: Table = resolve_fn.call((LuaValue::Nil, LuaValue::Nil)).unwrap();
    assert_eq!(ep_default.get::<String>("endpoint_id").unwrap(), "official");
    assert_eq!(
        ep_default.get::<String>("modules_url").unwrap(),
        "https://modules.lsposed.org/modules.json"
    );
    let ep_backup: Table = resolve_fn.call(("backup", LuaValue::Nil)).unwrap();
    assert_eq!(ep_backup.get::<String>("endpoint_id").unwrap(), "backup");
    let ep_custom: Table = resolve_fn
        .call((LuaValue::Nil, "https://mirror.example/modules.json"))
        .unwrap();
    assert_eq!(ep_custom.get::<String>("endpoint_id").unwrap(), "custom");
    assert!(resolve_fn
        .call::<Table>((LuaValue::Nil, "ftp://example/modules.json"))
        .is_err());
    assert!(resolve_fn
        .call::<Table>(("official", "https://mirror.example/modules.json"))
        .is_err());

    let fixture = r#"[{
      "name": "com.example.module",
      "hide": false,
      "releases": [{
        "name": "1.4",
        "tagName": "v1.4",
        "descriptionHTML": "notes",
        "publishedAt": "2026-01-02T00:00:00Z",
        "isPrerelease": false,
        "isDraft": false,
        "releaseAssets": [{
          "name": "mod.apk",
          "contentType": "application/vnd.android.package-archive",
          "downloadUrl": "https://example.invalid/mod.apk",
          "size": 4242
        }, {
          "name": "mod.apk.sha256",
          "contentType": "text/plain",
          "downloadUrl": "https://example.invalid/mod.apk.sha256",
          "size": 64
        }, {
          "name": "",
          "contentType": "application/octet-stream",
          "downloadUrl": "https://example.invalid/dl/file.APK?token=1#frag"
        }]
      }, {
        "name": "   ",
        "tagName": "1.5-beta",
        "publishedAt": "2026-02-02T00:00:00Z",
        "isPrerelease": true,
        "releaseAssets": [{"name": "beta.apk", "downloadUrl": "https://example.invalid/beta.apk"}]
      }, {
        "name": "1.6-draft",
        "isDraft": true,
        "releaseAssets": [{"name": "draft.apk", "downloadUrl": "https://example.invalid/draft.apk"}]
      }, {
        "name": "1.3-nodate-a",
        "releaseAssets": [{"name": "a.apk", "downloadUrl": "https://example.invalid/a.apk"}]
      }, {
        "name": "1.3-nodate-b",
        "releaseAssets": [{"name": "b.apk", "downloadUrl": "https://example.invalid/b.apk"}]
      }],
      "betaReleases": [{
        "name": "1.7-beta",
        "publishedAt": "2026-03-02T00:00:00Z",
        "isPrerelease": true,
        "releaseAssets": [{"name": "b.apk", "downloadUrl": "https://example.invalid/b.apk"}]
      }]
    }, {
      "name": "com.example.hidden",
      "hide": true,
      "releases": [{"name": "1.0", "releaseAssets": [{"name": "h.apk", "downloadUrl": "https://example.invalid/h.apk"}]}]
    }]"#;

    let parsed: LuaValue = parse_fn.call(fixture).unwrap();
    assert!(matches!(
        find_fn
            .call::<LuaValue>((parsed.clone(), "com.example.hidden"))
            .unwrap(),
        LuaValue::Nil
    ));
    let module: LuaValue = find_fn.call((parsed, "com.example.module")).unwrap();

    // Stable only: excludes prereleases, betaReleases, drafts; preserves nodate catalog order
    let opts_stable = lua.create_table().unwrap();
    opts_stable.set("include_prereleases", false).unwrap();
    let stable: Vec<UpdateCandidate> = serde_json::from_value(lua_to_json(
        build_fn.call((module.clone(), opts_stable)).unwrap(),
    ))
    .unwrap();
    let stable_versions: Vec<&str> = stable.iter().map(|c| c.version.as_str()).collect();
    assert_eq!(stable_versions, ["1.4", "1.3-nodate-a", "1.3-nodate-b"]);
    assert_eq!(stable[0].artifacts.len(), 2);
    assert_eq!(stable[0].artifacts[0].name, "mod.apk");
    assert_eq!(stable[0].artifacts[0].size, Some(4242));
    assert_eq!(stable[0].artifacts[1].name, "module.apk");

    // With prereleases: includes betaReleases + tagName fallback, sorted newest first
    let opts_pre = lua.create_table().unwrap();
    opts_pre.set("include_prereleases", true).unwrap();
    let all: Vec<UpdateCandidate> =
        serde_json::from_value(lua_to_json(build_fn.call((module, opts_pre)).unwrap())).unwrap();
    let all_versions: Vec<&str> = all.iter().map(|c| c.version.as_str()).collect();
    assert_eq!(
        all_versions,
        [
            "1.7-beta",
            "1.5-beta",
            "1.4",
            "1.3-nodate-a",
            "1.3-nodate-b"
        ]
    );
    assert_eq!(all[0].channel.as_deref(), Some("prerelease"));
    assert_eq!(all[1].channel.as_deref(), Some("prerelease"));
    assert_eq!(all[2].channel, None);
}
