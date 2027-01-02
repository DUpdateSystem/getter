#![cfg(feature = "lua")]

use std::collections::BTreeMap;
use std::fs;

use getter_core::lua::evaluate_package_directory_script_with_host_bindings;
use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::{RepositoryId, ResolvedPackage};

fn eval_with_routes(pkg_slug: &str, script: &str, routes: Vec<(&str, &str)>) -> ResolvedPackage {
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

    let route_map: BTreeMap<String, String> = routes
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();

    evaluate_package_directory_script_with_host_bindings(
        &RepositoryId::new("local").unwrap(),
        pkg,
        &metadata,
        script_path,
        move |lua| {
            let getter: mlua::Table = lua.globals().get("getter")?;
            let xml_tbl = lua.create_table()?;
            getter_core::xml_view::install_xml_view_helpers(lua, &xml_tbl)?;
            getter.set("xml", xml_tbl)?;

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
            let http_tbl = lua.create_table()?;
            http_tbl.set(
                "get",
                lua.create_function(move |lua, req: mlua::Table| {
                    let url: String = req.get("url")?;
                    let body = routes_clone
                        .get(&url)
                        .ok_or_else(|| mlua::Error::external(format!("unmocked URL: {url}")))?;
                    let out = lua.create_table()?;
                    out.set("status", 200u16)?;
                    out.set("ok", true)?;
                    out.set("body", body.clone())?;
                    out.set("headers", lua.create_table()?)?;
                    Ok(out)
                })?,
            )?;
            getter.set("http", http_tbl)?;
            Ok(())
        },
    )
    .unwrap()
}

fn versions_of(pkg: &ResolvedPackage) -> Vec<&str> {
    pkg.updates.iter().map(|u| u.version.as_str()).collect()
}

#[test]
fn arch_official_and_aur_work_host_independently() {
    let official = eval_with_routes(
        "arch-official",
        r#"#!/bin/upa-lua v1
local arch = require("luaclass.arch")
return arch.package_version({ package = "ripgrep", repo = "extra", strip_release = true })
"#,
        vec![(
            "https://archlinux.org/packages/search/json/?name=ripgrep&repo=extra",
            r#"{"results":[{"pkgname":"ripgrep","repo":"extra","arch":"x86_64","pkgver":"14.1.1","pkgrel":"1","epoch":0}]}"#,
        )],
    );
    assert_eq!(versions_of(&official), vec!["14.1.1"]);

    let aur = eval_with_routes(
        "arch-aur",
        r#"#!/bin/upa-lua v1
local arch = require("luaclass.arch")
return arch.package_version({ package = "yay-bin", aur = true })
"#,
        vec![(
            "https://aur.archlinux.org/rpc/v5/info?arg[]=yay-bin",
            r#"{"results":[{"Name":"yay-bin","Version":"12.4.2-1"}]}"#,
        )],
    );
    assert_eq!(versions_of(&aur), vec!["12.4.2-1"]);
}

#[test]
fn debian_and_ubuntu_work_host_independently() {
    let deb = eval_with_routes(
        "debian-demo",
        r#"#!/bin/upa-lua v1
local debian = require("luaclass.debian")
return debian.package_version({ package = "git", suite = "sid", strip_release = true })
"#,
        vec![(
            "https://sources.debian.org/api/src/git/",
            r#"{"package":"git","versions":[
                {"version":"1:2.47.2-1","suites":["sid","trixie"]},
                {"version":"1:2.39.5-0+deb12u2","suites":["bookworm"]}
            ]}"#,
        )],
    );
    assert_eq!(versions_of(&deb), vec!["2.47.2"]);

    let ubu = eval_with_routes(
        "ubuntu-demo",
        r#"#!/bin/upa-lua v1
local ubuntu = require("luaclass.ubuntu")
return ubuntu.package_version({ package = "curl", suite = "noble", strip_release = true })
"#,
        vec![(
            "https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&exact_match=true&status=Published&source_name=curl",
            r#"{"entries":[
                {"source_package_version":"8.5.0-2ubuntu10.6","pocket":"Updates","distro_series_link":"https://api.launchpad.net/1.0/ubuntu/noble"},
                {"source_package_version":"7.81.0-1ubuntu1.20","pocket":"Security","distro_series_link":"https://api.launchpad.net/1.0/ubuntu/jammy"}
            ]}"#,
        )],
    );
    assert_eq!(versions_of(&ubu), vec!["8.5.0"]);
}

#[test]
fn arbitrary_apt_repo_parses_deb822_packages_and_artifacts() {
    let packages_idx = "Package: other-pkg
Version: 9.9.9-1
Filename: pool/main/o/other/other_9.9.9-1_amd64.deb

Package: mytool
Version: 2.3.1-1
Filename: pool/main/m/mytool/mytool_2.3.1-1_amd64.deb
Size: 4096
SHA256: deadbeef

Package: mytool
Version: 2.4.0-1
Filename: pool/main/m/mytool/mytool_2.4.0-1_amd64.deb
Size: 8192
SHA256: cafebabe
";
    let pkg = eval_with_routes(
        "apt-demo",
        r#"#!/bin/upa-lua v1
local apt = require("luaclass.apt")
return apt.package_version({
  base_url = "https://deb.example.com/repo",
  suite = "stable",
  component = "main",
  arch = "amd64",
  package = "mytool",
  strip_release = true,
})
"#,
        vec![(
            "https://deb.example.com/repo/dists/stable/main/binary-amd64/Packages.gz",
            packages_idx,
        )],
    );
    assert_eq!(versions_of(&pkg), vec!["2.4.0", "2.3.1"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://deb.example.com/repo/pool/main/m/mytool/mytool_2.4.0-1_amd64.deb"
    );
    assert_eq!(
        pkg.updates[0].artifacts[0].sha256.as_deref(),
        Some("cafebabe")
    );
}

#[test]
fn arbitrary_rpm_repo_parses_repomd_and_primary_xml_via_xml_view() {
    let repomd = r#"<?xml version="1.0" encoding="UTF-8"?>
    <repomd xmlns="http://linux.duke.edu/metadata/repo">
      <data type="primary">
        <location href="repodata/abc123-primary.xml.gz"/>
      </data>
    </repomd>"#;
    let primary = r#"<?xml version="1.0" encoding="UTF-8"?>
    <metadata xmlns="http://linux.duke.edu/metadata/common" packages="2">
      <package type="rpm">
        <name>mytool</name>
        <arch>x86_64</arch>
        <version epoch="0" ver="3.1.0" rel="1.el9"/>
        <checksum type="sha256">1111aaaa</checksum>
        <size package="10240"/>
        <location href="Packages/mytool-3.1.0-1.el9.x86_64.rpm"/>
      </package>
      <package type="rpm">
        <name>mytool</name>
        <arch>x86_64</arch>
        <version epoch="0" ver="3.2.5" rel="1.el9"/>
        <checksum type="sha256">2222bbbb</checksum>
        <size package="20480"/>
        <location href="Packages/mytool-3.2.5-1.el9.x86_64.rpm"/>
      </package>
    </metadata>"#;

    let pkg = eval_with_routes(
        "rpm-demo",
        r#"#!/bin/upa-lua v1
local rpm = require("luaclass.rpm")
return rpm.package_version({
  base_url = "https://rpm.example.com/el9/x86_64",
  package = "mytool",
  arch = "x86_64",
  strip_release = true,
})
"#,
        vec![
            (
                "https://rpm.example.com/el9/x86_64/repodata/repomd.xml",
                repomd,
            ),
            (
                "https://rpm.example.com/el9/x86_64/repodata/abc123-primary.xml.gz",
                primary,
            ),
        ],
    );
    assert_eq!(versions_of(&pkg), vec!["3.2.5", "3.1.0"]);
    assert_eq!(
        pkg.updates[0].artifacts[0].url,
        "https://rpm.example.com/el9/x86_64/Packages/mytool-3.2.5-1.el9.x86_64.rpm"
    );
    assert_eq!(
        pkg.updates[0].artifacts[0].sha256.as_deref(),
        Some("2222bbbb")
    );
}
