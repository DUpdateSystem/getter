#![cfg(feature = "lua")]

use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};

use getter_core::lua::evaluate_package_directory_script_with_host_bindings;
use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::{RepositoryId, ResolvedPackage};

#[derive(Clone)]
struct MockResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Clone)]
struct RecordedCall {
    url: String,
    method: Option<String>,
    body: Option<String>,
}

fn eval_with_mock_http(
    pkg_slug: &str,
    script: &str,
    routes: Vec<(&str, Vec<MockResp>)>,
) -> (ResolvedPackage, Vec<RecordedCall>) {
    let dir = tempfile::tempdir().unwrap();
    let pkg_dir = dir.path().join(format!("generic/{pkg_slug}"));
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        format!(r#"{{"type":"generic","generic":{{"id":"{pkg_slug}"}}}}"#),
    )
    .unwrap();
    fs::write(pkg_dir.join("9999.lua"), script).unwrap();
    let layout = RepositoryPackageDirectoryLayout::load(dir.path()).unwrap();
    let pkg = &layout.packages[0];
    let metadata = layout.package_metadata(pkg).unwrap();
    let script_path = layout.unambiguous_version_script(pkg).unwrap();

    let route_map: BTreeMap<String, Vec<MockResp>> =
        routes.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    let calls = Arc::new(Mutex::new(Vec::<RecordedCall>::new()));
    let calls_bg = Arc::clone(&calls);

    let resolved = evaluate_package_directory_script_with_host_bindings(
        &RepositoryId::new("local").unwrap(),
        pkg,
        &metadata,
        script_path,
        move |lua| {
            let getter: mlua::Table = lua.globals().get("getter")?;

            let regex_fn = lua.create_function(|_, (pat, text): (String, String)| {
                let re = regex::Regex::new(&pat).map_err(mlua::Error::external)?;
                Ok(re.is_match(&text))
            })?;
            let regex_tbl = lua.create_table()?;
            regex_tbl.set("is_match", regex_fn)?;
            getter.set("regex", regex_tbl)?;

            // Install getter.xml.view if not already installed
            let xml_tbl = lua.create_table()?;
            getter_core::xml_view::install_xml_view_helpers(lua, &xml_tbl)?;
            getter.set("xml", xml_tbl)?;

            // Minimal in-memory cache + mock HTTP host
            let cache_tbl = lua.create_table()?;
            cache_tbl.set("mode", lua.create_function(|_, ()| Ok("refresh"))?)?;
            cache_tbl.set(
                "get",
                lua.create_function(|_, _k: String| Ok(mlua::Value::Nil))?,
            )?;
            cache_tbl.set("put", lua.create_function(|_, _v: mlua::Value| Ok(()))?)?;
            cache_tbl.set(
                "touch",
                lua.create_function(|_, (_k, _f): (String, mlua::Value)| Ok(()))?,
            )?;
            getter.set("cache", cache_tbl)?;

            let routes_clone = route_map.clone();
            let calls_clone = Arc::clone(&calls_bg);
            let http_tbl = lua.create_table()?;
            http_tbl.set(
                "get",
                lua.create_function(move |lua, req: mlua::Table| {
                    let url: String = req.get("url")?;
                    let method: Option<String> = req.get("method").ok();
                    let body: Option<String> = req.get("body").ok();
                    let mut calls = calls_clone.lock().unwrap();
                    let seen = calls.iter().filter(|c| c.url == url).count();
                    calls.push(RecordedCall {
                        url: url.clone(),
                        method,
                        body,
                    });
                    let list = routes_clone
                        .get(&url)
                        .ok_or_else(|| mlua::Error::external(format!("unmocked URL: {url}")))?;
                    let resp = list.get(seen).or_else(|| list.last()).unwrap();
                    let out = lua.create_table()?;
                    out.set("status", resp.status)?;
                    out.set("ok", (200..300).contains(&resp.status))?;
                    out.set("body", resp.body.clone())?;
                    let h = lua.create_table()?;
                    for (k, v) in &resp.headers {
                        h.set(k.as_str(), v.as_str())?;
                    }
                    out.set("headers", h)?;
                    Ok(out)
                })?,
            )?;
            getter.set("http", http_tbl)?;
            Ok(())
        },
    )
    .unwrap();

    let recorded = calls.lock().unwrap().clone();
    (resolved, recorded)
}

fn versions_of(pkg: &ResolvedPackage) -> Vec<&str> {
    pkg.updates.iter().map(|u| u.version.as_str()).collect()
}

#[test]
fn container_oci_handles_bearer_token_and_link_pagination() {
    let mut unauth_headers = BTreeMap::new();
    unauth_headers.insert(
        "www-authenticate".to_owned(),
        r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#.to_owned(),
    );
    let mut page1_headers = BTreeMap::new();
    page1_headers.insert(
        "link".to_owned(),
        r#"</v2/library/alpine/tags/list?n=100&last=3.19>; rel="next""#.to_owned(),
    );

    let script = r#"#!/bin/upa-lua v1
local container = require("luaclass.container")
return container.package_version({
  image = "alpine",
  include_regex = [[^[0-9]+\.[0-9]+\.[0-9]+$]],
})
"#;

    let (pkg, _) = eval_with_mock_http(
        "alpine-oci",
        script,
        vec![
            (
                "https://registry-1.docker.io/v2/library/alpine/tags/list?n=100",
                vec![
                    MockResp {
                        status: 401,
                        headers: unauth_headers,
                        body: String::new(),
                    },
                    MockResp {
                        status: 200,
                        headers: page1_headers,
                        body: r#"{"name":"library/alpine","tags":["latest","3.18.4","3.19.0-rc1","3.19.1"]}"#.to_owned(),
                    },
                ],
            ),
            (
                "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Falpine%3Apull",
                vec![MockResp {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"token":"anon-jwt-123"}"#.to_owned(),
                }],
            ),
            (
                "https://registry-1.docker.io/v2/library/alpine/tags/list?n=100&last=3.19",
                vec![MockResp {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"name":"library/alpine","tags":["3.20.2","edge"]}"#.to_owned(),
                }],
            ),
        ],
    );
    assert_eq!(versions_of(&pkg), vec!["3.20.2", "3.19.1", "3.18.4"]);
}

#[test]
fn sparkle_appcast_parses_via_xml_view() {
    let appcast = r#"<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
      <channel>
        <title>Demo App</title>
        <item>
          <title>Version 2.1.0</title>
          <sparkle:shortVersionString>2.1.0</sparkle:shortVersionString>
          <sparkle:version>210</sparkle:version>
          <enclosure url="https://dl.example.com/demo-2.1.0.dmg" length="12345" sparkle:os="macos" />
        </item>
        <item>
          <title>Version 2.3.0-beta.1</title>
          <sparkle:channel>beta</sparkle:channel>
          <enclosure url="https://dl.example.com/demo-2.3.0-beta.1.dmg" sparkle:shortVersionString="2.3.0-beta.1" sparkle:version="230" sparkle:os="macos" />
        </item>
        <item>
          <title>Version 2.2.4</title>
          <enclosure url="https://dl.example.com/demo-2.2.4.dmg" length="22222" sparkle:shortVersionString="2.2.4" sparkle:version="224" sparkle:os="macos" />
        </item>
      </channel>
    </rss>"#;

    let script = r#"#!/bin/upa-lua v1
local sparkle = require("luaclass.sparkle")
return sparkle.package_version({
  url = "https://dl.example.com/appcast.xml",
  os = "macos",
})
"#;
    let (pkg, _) = eval_with_mock_http(
        "sparkle-demo",
        script,
        vec![(
            "https://dl.example.com/appcast.xml",
            vec![MockResp {
                status: 200,
                headers: BTreeMap::new(),
                body: appcast.to_owned(),
            }],
        )],
    );
    assert_eq!(versions_of(&pkg), vec!["2.2.4", "2.1.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://dl.example.com/demo-2.2.4.dmg"
    );
}

#[test]
fn repology_and_anitya_parse_and_filter_versions() {
    let rep_script = r#"#!/bin/upa-lua v1
local repology = require("luaclass.repology")
return repology.package_version({ project = "ripgrep", repo = "arch" })
"#;
    let (rep_pkg, _) = eval_with_mock_http(
        "repology-demo",
        rep_script,
        vec![(
            "https://repology.org/api/v1/project/ripgrep",
            vec![MockResp {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"[
                    {"repo":"arch","version":"14.1.1","status":"newest"},
                    {"repo":"debian_stable","version":"13.0.0","status":"outdated"},
                    {"repo":"aur","version":"15.0.0-alpha.1","status":"devel"}
                ]"#
                .to_owned(),
            }],
        )],
    );
    assert_eq!(versions_of(&rep_pkg), vec!["14.1.1"]);

    let ani_script = r#"#!/bin/upa-lua v1
local anitya = require("luaclass.anitya")
return anitya.package_version({ project_id = 42 })
"#;
    let (ani_pkg, _) = eval_with_mock_http(
        "anitya-demo",
        ani_script,
        vec![(
            "https://release-monitoring.org/api/v2/versions/?project_id=42",
            vec![MockResp {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"latest_version":"8.10.1","stable_versions":["8.9.1","8.10.1"],"versions":["8.11.0-rc1","8.10.1","8.9.1"]}"#.to_owned(),
            }],
        )],
    );
    assert_eq!(versions_of(&ani_pkg), vec!["8.10.1", "8.9.1"]);
}

#[test]
fn vscode_marketplace_post_and_open_vsx_extract_vsix_artifacts() {
    let vs_script = r#"#!/bin/upa-lua v1
local vs = require("luaclass.vscode_marketplace")
return vs.package_version({ extension = "rust-lang.rust-analyzer", target_platform = "linux-x64" })
"#;
    let (vs_pkg, calls) = eval_with_mock_http(
        "vscode-demo",
        vs_script,
        vec![(
            "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery",
            vec![MockResp {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"results":[{"extensions":[{"versions":[
                    {"version":"0.4.2000","targetPlatform":"linux-x64","properties":[{"key":"Microsoft.VisualStudio.Code.PreRelease","value":"true"}],"files":[{"assetType":"Microsoft.VisualStudio.Services.VSIXPackage","source":"https://vs.example/pre.vsix"}]},
                    {"version":"0.3.2100","targetPlatform":"linux-x64","properties":[],"files":[{"assetType":"Microsoft.VisualStudio.Services.VSIXPackage","source":"https://vs.example/0.3.2100.vsix"}]}
                ]}]}]}"#
                    .to_owned(),
            }],
        )],
    );
    assert_eq!(versions_of(&vs_pkg), vec!["0.3.2100"]);
    assert_eq!(
        vs_pkg.updates[0].artifacts[0].url,
        "https://vs.example/0.3.2100.vsix"
    );
    assert_eq!(calls[0].method.as_deref(), Some("POST"));
    assert!(calls[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("rust-lang.rust-analyzer"));

    let ov_script = r#"#!/bin/upa-lua v1
local ov = require("luaclass.open_vsx")
return ov.package_version({ extension = "rust-lang.rust-analyzer" })
"#;
    let (ov_pkg, _) = eval_with_mock_http(
        "openvsx-demo",
        ov_script,
        vec![(
            "https://open-vsx.org/api/rust-lang/rust-analyzer/all",
            vec![MockResp {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"extensions":[
                    {"version":"0.4.2000","preRelease":true,"files":{"download":"https://ovsx.example/pre.vsix"}},
                    {"version":"0.3.2100","preRelease":false,"files":{"download":"https://ovsx.example/0.3.2100.vsix"}}
                ]}"#
                .to_owned(),
            }],
        )],
    );
    assert_eq!(versions_of(&ov_pkg), vec!["0.3.2100"]);
    assert_eq!(
        ov_pkg.updates[0].artifacts[0].url,
        "https://ovsx.example/0.3.2100.vsix"
    );
}

#[test]
fn container_rejects_private_oci_realms_from_public_registries() {
    let script = r#"#!/bin/upa-lua v1
local container = require("luaclass.container")
local function check(realm, registry, expect, label)
  local got = container.realm_is_allowed(realm, registry)
  if got ~= expect then
    error(label .. ": realm " .. realm .. " registry " .. registry .. " got " .. tostring(got))
  end
end

check("https://auth.docker.io/token", "registry-1.docker.io", true, "docker hub")
check("https://ghcr.io/token", "ghcr.io", true, "ghcr")
check("https://127.0.0.1/token", "registry-1.docker.io", false, "loopback")
check("https://localhost./token", "registry-1.docker.io", false, "localhost dot")
check("https://LOCALHOST/token", "ghcr.io", false, "localhost case")
check("http://0.0.0.0/token", "registry-1.docker.io", false, "unspecified")
check("http://10.0.0.8/token", "quay.io", false, "rfc1918")
check("http://192.168.1.4/token", "quay.io", false, "rfc1918 192")
check("http://172.16.0.2/token", "quay.io", false, "rfc1918 172")
check("http://169.254.169.254/token", "registry-1.docker.io", false, "link local")
check("http://[::1]/token", "registry-1.docker.io", false, "ipv6 loopback")
check("http://[::ffff:127.0.0.1]/token", "registry-1.docker.io", false, "mapped dotted")
check("http://[::ffff:7f00:1]/token", "registry-1.docker.io", false, "mapped hex")
check("http://[0:0:0:0:0:ffff:7f00:1]/token", "registry-1.docker.io", false, "mapped expanded")
check("http://2130706433/token", "registry-1.docker.io", false, "decimal loopback")
check("http://127.1/token", "registry-1.docker.io", false, "short loopback")
check("http://0x7f000001/token", "registry-1.docker.io", false, "hex loopback")
check("https://example.com@127.0.0.1/token", "registry-1.docker.io", false, "userinfo")
check("https://127.0.0.1/token", "127.0.0.1:5000", true, "local registry")
check("https://localhost./token", "localhost", true, "local registry name")

-- Hostname that is not a literal, but resolves to loopback.
getter.http.resolve_host = function(host)
  if host == "localtest.internal" or host == "metadata.internal" then
    return { "127.0.0.1" }
  end
  if host == "registry.internal" then
    return { "10.0.0.5" }
  end
  return { "93.184.216.34" }
end
check("https://localtest.internal/token", "registry-1.docker.io", false, "resolved loopback")
check("https://metadata.internal/token", "ghcr.io", false, "resolved private name")
check("https://auth.docker.io/token", "registry-1.docker.io", true, "resolved public")
check("https://localtest.internal/token", "registry.internal", true, "local registry by dns")

return container.package_version({ image = "alpine", tags = { "1.2.3" } })
"#;
    let (pkg, calls) = eval_with_mock_http("realm-check", script, vec![]);
    assert_eq!(versions_of(&pkg), vec!["1.2.3"]);
    assert!(calls.is_empty());
}
