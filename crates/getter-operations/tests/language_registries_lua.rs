#![cfg(feature = "lua")]

use getter_core::lua::evaluate_package_directory_script_with_host_bindings;
use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::{RepositoryId, ResolvedPackage};
use std::fs;

fn eval_lua_package(pkg_slug: &str, script: &str) -> ResolvedPackage {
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
    evaluate_package_directory_script_with_host_bindings(
        &RepositoryId::new("local").unwrap(),
        pkg,
        &metadata,
        script_path,
        |lua| {
            let getter: mlua::Table = lua.globals().get("getter")?;
            let regex_fn = lua.create_function(|_, (pat, text): (String, String)| {
                let re = regex::Regex::new(&pat).map_err(mlua::Error::external)?;
                Ok(re.is_match(&text))
            })?;
            let regex_tbl = lua.create_table()?;
            regex_tbl.set("is_match", regex_fn)?;
            getter.set("regex", regex_tbl)?;
            Ok(())
        },
    )
    .unwrap()
}

fn versions_of(pkg: &ResolvedPackage) -> Vec<&str> {
    pkg.updates.iter().map(|u| u.version.as_str()).collect()
}

#[test]
fn npm_orders_versions_filters_prereleases_and_supports_dist_tag() {
    let script = r#"#!/bin/upa-lua v1
local npm = require("luaclass.npm")
local doc = {
  name = "@scope/demo",
  ["dist-tags"] = { latest = "2.1.0", next = "3.0.0-alpha.1" },
  versions = {
    ["1.2.0"] = { dist = { tarball = "https://registry.npmjs.org/@scope/demo/-/demo-1.2.0.tgz" } },
    ["1.10.0"] = { dist = { tarball = "https://registry.npmjs.org/@scope/demo/-/demo-1.10.0.tgz" } },
    ["2.1.0"] = { dist = { tarball = "https://registry.npmjs.org/@scope/demo/-/demo-2.1.0.tgz" } },
    ["3.0.0-alpha.1"] = { dist = { tarball = "https://registry.npmjs.org/@scope/demo/-/demo-3.0.0-alpha.1.tgz" } },
    ["2.0.0"] = { deprecated = "old", dist = { tarball = "https://registry.npmjs.org/@scope/demo/-/demo-2.0.0.tgz" } },
  },
}
local stable = npm.candidates_from_metadata(doc, { package = "@scope/demo", skip_deprecated = true })
local with_pre = npm.candidates_from_metadata(doc, { package = "@scope/demo", include_prereleases = true })
assert(#with_pre == 5 and with_pre[1].version == "3.0.0-alpha.1")
local tag_only = npm.candidates_from_metadata(doc, { package = "@scope/demo", dist_tag = "next" })
assert(#tag_only == 1 and tag_only[1].version == "3.0.0-alpha.1")
return package_version { name = "@scope/demo", source_priority = { "npm" }, updates = stable }
"#;
    let pkg = eval_lua_package("npm-demo", script);
    assert_eq!(versions_of(&pkg), vec!["2.1.0", "1.10.0", "1.2.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://registry.npmjs.org/@scope/demo/-/demo-2.1.0.tgz"
    );
}

#[test]
fn pypi_skips_yanked_and_handles_pep440_prereleases() {
    let script = r#"#!/bin/upa-lua v1
local pypi = require("luaclass.pypi")
local doc = {
  info = { name = "demo", version = "2.0.0" },
  releases = {
    ["1.9.0"] = { { url = "https://files.pythonhosted.org/demo-1.9.0.whl", filename = "demo-1.9.0.whl", yanked = false, digests = { sha256 = "aaaa" } } },
    ["1.10.0"] = { { url = "https://files.pythonhosted.org/demo-1.10.0.whl", filename = "demo-1.10.0.whl", yanked = false } },
    ["2.0.0"] = { { url = "https://files.pythonhosted.org/demo-2.0.0.whl", filename = "demo-2.0.0.whl", yanked = true } },
    ["2.1.0a1"] = { { url = "https://files.pythonhosted.org/demo-2.1.0a1.whl", filename = "demo-2.1.0a1.whl", yanked = false } },
    ["2.1.0.dev3"] = { { url = "https://files.pythonhosted.org/demo-2.1.0.dev3.whl", filename = "demo-2.1.0.dev3.whl", yanked = false } },
  },
}
local stable = pypi.candidates_from_metadata(doc, { package = "demo" })
local with_pre = pypi.candidates_from_metadata(doc, { package = "demo", use_pre_release = true })
assert(#with_pre == 4 and (with_pre[1].version == "2.1.0a1" or with_pre[1].version == "2.1.0.dev3"))
return package_version { name = "demo", source_priority = { "pypi" }, updates = stable }
"#;
    let pkg = eval_lua_package("pypi-demo", script);
    assert_eq!(versions_of(&pkg), vec!["1.10.0", "1.9.0"]);
    assert_eq!(pkg.updates[1].artifacts[0].sha256.as_deref(), Some("aaaa"));
}

#[test]
fn crates_io_skips_yanked_orders_semver_and_attaches_checksum() {
    let script = r#"#!/bin/upa-lua v1
local crates_io = require("luaclass.crates_io")
local doc = {
  crate = { name = "tokio" },
  versions = {
    { num = "1.9.0", yanked = false, dl_path = "/api/v1/crates/tokio/1.9.0/download", checksum = "1111" },
    { num = "1.40.0", yanked = false, dl_path = "/api/v1/crates/tokio/1.40.0/download", checksum = "2222", crate_size = 50000 },
    { num = "1.41.0", yanked = true, dl_path = "/api/v1/crates/tokio/1.41.0/download" },
    { num = "2.0.0-rc.1", yanked = false, dl_path = "/api/v1/crates/tokio/2.0.0-rc.1/download" },
  },
}
local stable = crates_io.candidates_from_response(doc, { crate = "tokio" })
local pre = crates_io.candidates_from_response(doc, { crate = "tokio", include_prereleases = true })
assert(#pre == 3 and pre[1].version == "2.0.0-rc.1")
return package_version { name = "tokio", source_priority = { "crates_io" }, updates = stable }
"#;
    let pkg = eval_lua_package("crates-demo", script);
    assert_eq!(versions_of(&pkg), vec!["1.40.0", "1.9.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://crates.io/api/v1/crates/tokio/1.40.0/download"
    );
    assert_eq!(pkg.updates[0].artifacts[0].sha256.as_deref(), Some("2222"));
}

#[test]
fn go_modules_escapes_uppercase_filters_pseudo_versions_and_orders() {
    let script = r#"#!/bin/upa-lua v1
local go_modules = require("luaclass.go_modules")
assert(go_modules.escape_module_path("github.com/Azure/azure-sdk") == "github.com/!azure/azure-sdk")
local list_text = table.concat({
  "v0.9.0",
  "v1.2.0",
  "v1.10.0",
  "v1.11.0-rc.1",
  "v0.0.0-20260102030405-abcdef012345",
}, "\n")
local stable = go_modules.candidates_from_list(list_text, { module = "github.com/Azure/azure-sdk" })
local with_pre = go_modules.candidates_from_list(list_text, { module = "github.com/Azure/azure-sdk", include_prereleases = true })
assert(#with_pre == 5 and with_pre[1].version == "v1.11.0-rc.1")
return package_version { name = "azure-sdk", source_priority = { "go_modules" }, updates = stable }
"#;
    let pkg = eval_lua_package("go-demo", script);
    assert_eq!(versions_of(&pkg), vec!["v1.10.0", "v1.2.0", "v0.9.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://proxy.golang.org/github.com/!azure/azure-sdk/@v/v1.10.0.zip"
    );
}

#[test]
fn maven_parses_metadata_xml_and_filters_snapshots_and_milestones() {
    let script = r#"#!/bin/upa-lua v1
local maven = require("luaclass.maven")
local xml = [[
<metadata>
  <groupId>org.example</groupId>
  <artifactId>demo-lib</artifactId>
  <versioning>
    <versions>
      <version>1.2.0</version>
      <version>1.10.0</version>
      <version>2.0.0-SNAPSHOT</version>
      <version>2.0.0-M1</version>
      <version>2.0.0.Beta1</version>
    </versions>
  </versioning>
</metadata>
]]
local stable = maven.candidates_from_metadata_xml(xml, { group = "org.example", artifact = "demo-lib" })
local pre = maven.candidates_from_metadata_xml(xml, { group = "org.example", artifact = "demo-lib", include_prereleases = true })
assert(#pre == 5)
return package_version { name = "demo-lib", source_priority = { "maven" }, updates = stable }
"#;
    let pkg = eval_lua_package("maven-demo", script);
    assert_eq!(versions_of(&pkg), vec!["1.10.0", "1.2.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://repo1.maven.org/maven2/org/example/demo-lib/1.10.0/demo-lib-1.10.0.jar"
    );
}

#[test]
fn rubygems_prefers_ruby_platform_and_filters_prereleases() {
    let script = r#"#!/bin/upa-lua v1
local rubygems = require("luaclass.rubygems")
local list = {
  { number = "3.2.0", prerelease = false, platform = "x86_64-linux", sha = "linuxsha" },
  { number = "3.2.0", prerelease = false, platform = "ruby", sha = "rubysha" },
  { number = "3.10.0", prerelease = false, platform = "ruby", sha = "newsha" },
  { number = "4.0.0.pre1", prerelease = true, platform = "ruby", sha = "presha" },
  { number = "3.11.0", prerelease = false, platform = "ruby", yanked = true },
}
local stable = rubygems.candidates_from_versions(list, { gem = "nokogiri" })
local pre = rubygems.candidates_from_versions(list, { gem = "nokogiri", include_prereleases = true })
assert(#pre == 3 and pre[1].version == "4.0.0.pre1")
return package_version { name = "nokogiri", source_priority = { "rubygems" }, updates = stable }
"#;
    let pkg = eval_lua_package("rubygems-demo", script);
    assert_eq!(versions_of(&pkg), vec!["3.10.0", "3.2.0"]);
    assert_eq!(
        pkg.updates[1].artifacts[0].sha256.as_deref(),
        Some("rubysha")
    );
}

#[test]
fn packagist_hackage_cpan_cran_luarocks_opam_fixtures() {
    let script = r#"#!/bin/upa-lua v1
local packagist = require("luaclass.packagist")
local pk = packagist.candidates_from_p2({
  packages = {
    ["monolog/monolog"] = {
      { version = "dev-main" },
      { version = "3.2.0", dist = { url = "https://example.invalid/monolog-3.2.0.zip" } },
      { version = "3.10.0", dist = { url = "https://example.invalid/monolog-3.10.0.zip" } },
      { version = "4.0.0-RC1" },
    },
  },
}, { package = "monolog/monolog" })
assert(#pk == 2 and pk[1].version == "3.10.0" and pk[2].version == "3.2.0")

local hackage = require("luaclass.hackage")
local hk = hackage.candidates_from_response({
  ["normal-version"] = { "3.1.2", "3.1.11" },
  ["deprecated-version"] = { "3.2.0" },
}, { package = "pandoc" })
assert(#hk == 2 and hk[1].version == "3.1.11")
local hk_dep = hackage.candidates_from_response({
  ["normal-version"] = { "3.1.2" },
  ["deprecated-version"] = { "3.2.0" },
}, { package = "pandoc", include_deprecated = true })
assert(#hk_dep == 2 and hk_dep[1].version == "3.2.0")

local cpan = require("luaclass.cpan")
local cp = cpan.candidates_from_response({
  hits = {
    hits = {
      { _source = { version = "1.30", maturity = "released", download_url = "https://cpan.metacpan.org/YAML-1.30.tar.gz" } },
      { _source = { version = "1.31_01", maturity = "developer", download_url = "https://cpan.metacpan.org/YAML-1.31_01.tar.gz" } },
      { _source = { version = "1.31", maturity = "released", download_url = "https://cpan.metacpan.org/YAML-1.31.tar.gz" } },
    },
  },
}, { distribution = "YAML" })
assert(#cp == 2 and cp[1].version == "1.31" and cp[2].version == "1.30")

local cran = require("luaclass.cran")
local cr = cran.candidates_from_response({
  name = "xml2",
  versions = { ["1.3.2"] = {}, ["1.3.10"] = {}, ["1.3.3"] = {} },
}, { package = "xml2" })
assert(#cr == 3 and cr[1].version == "1.3.10" and cr[1].artifacts[1].file_name == "xml2_1.3.10.tar.gz")

local luarocks = require("luaclass.luarocks")
local lr = luarocks.candidates_from_manifest({
  repository = {
    lpeg = {
      ["1.0.2-1"] = { { arch = "src" } },
      ["1.1.0-1"] = { { arch = "src" }, { arch = "rockspec" } },
      ["scm-1"] = { { arch = "rockspec" } },
    },
  },
}, { rock = "lpeg" })
assert(#lr == 2 and lr[1].version == "1.1.0-1" and lr[2].version == "1.0.2-1")
local lr_pre = luarocks.candidates_from_manifest({
  repository = { lpeg = { ["1.1.0-1"] = {}, ["scm-1"] = {} } },
}, { rock = "lpeg", include_prereleases = true })
assert(#lr_pre == 2)

local opam = require("luaclass.opam")
local op = opam.candidates_from_html([[
  <html><body>
    <a href="dune.3.9.0/">dune.3.9.0</a>
    <a href="dune.3.16.0/">dune.3.16.0</a>
    <a href="dune.3.17.0~alpha1/">dune.3.17.0~alpha1</a>
  </body></html>
]], { pkg = "dune" })
assert(#op == 2 and op[1].version == "3.16.0" and op[2].version == "3.9.0")
local op_pre = opam.candidates_from_html([[
  <a href="dune.3.16.0/">dune.3.16.0</a>
  <a href="dune.3.17.0~alpha1/">dune.3.17.0~alpha1</a>
]], { pkg = "dune", include_prereleases = true })
assert(#op_pre == 2 and op_pre[1].version == "3.17.0~alpha1")

return package_version { name = "dune", source_priority = { "opam" }, updates = op }
"#;
    let pkg = eval_lua_package("multi-registry-demo", script);
    assert_eq!(versions_of(&pkg), vec!["3.16.0", "3.9.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://opam.ocaml.org/packages/dune/dune.3.16.0/opam"
    );
}

#[test]
fn language_registry_package_end_to_end_via_http_cache() {
    let script = r#"#!/bin/upa-lua v1
local cache = {}
local calls = {}
getter.cache = {
  mode = function() return "refresh" end,
  get = function(k) return cache[k] end,
  put = function(e) cache[e.key] = { value = e.value, freshness = e.freshness } end,
  touch = function() end,
}
getter.http = {
  check_permission = function(req)
    calls[#calls + 1] = "perm:" .. tostring(req.permission_id) .. ":" .. tostring(req.url)
  end,
  get = function(req)
    calls[#calls + 1] = "get:" .. tostring(req.url)
    if string.find(req.url, "registry.npmjs.org/@scope%2Fpkg", 1, true) then
      return {
        status = 200,
        headers = { etag = '"v1"' },
        body = '{"name":"@scope/pkg","versions":{"1.0.0":{},"1.2.0":{},"2.0.0-beta.1":{}}}',
      }
    end
    return { status = 404, headers = {}, body = "" }
  end,
}
local npm = require("luaclass.npm")
local pkg = npm.package({ package = "@scope/pkg" })
assert(#calls == 2, "expected permission check + http get")
assert(calls[1] == "perm:npm:https://registry.npmjs.org/@scope%2Fpkg", calls[1])
return pkg
"#;
    let pkg = eval_lua_package("npm-e2e", script);
    assert_eq!(pkg.name, "@scope/pkg");
    assert_eq!(versions_of(&pkg), vec!["1.2.0", "1.0.0"]);
}
