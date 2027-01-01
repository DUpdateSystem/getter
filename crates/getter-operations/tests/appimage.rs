//! Tests for the generic AppImage update-detection source.

#![cfg(unix)]

use getter_operations::appimage::*;
use serde_json::{json, Value};
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Default)]
struct FixtureSpec {
    desktop: Option<String>,
    metainfo: Option<String>,
    upd_info: Option<String>,
    machine: u16,
}

fn squashfs(spec: &FixtureSpec) -> Vec<u8> {
    let mut writer = backhand::FilesystemWriter::default();
    let header = backhand::NodeHeader {
        permissions: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
    };
    if let Some(desktop) = &spec.desktop {
        writer
            .push_file(
                Cursor::new(desktop.clone().into_bytes()),
                "demo.desktop",
                header,
            )
            .unwrap();
    }
    if let Some(metainfo) = &spec.metainfo {
        writer.push_dir_all("usr/share/metainfo", header).unwrap();
        writer
            .push_file(
                Cursor::new(metainfo.clone().into_bytes()),
                "usr/share/metainfo/demo.metainfo.xml",
                header,
            )
            .unwrap();
    }
    writer
        .push_file(Cursor::new(b"#!/bin/sh\n".to_vec()), "AppRun", header)
        .unwrap();
    let mut out = Cursor::new(Vec::new());
    writer.write(&mut out).unwrap();
    out.into_inner()
}

/// Minimal ELF64 little-endian runtime with section headers, `.upd_info`, and
/// the appended squashfs payload, laid out like a type-2 AppImage.
fn build_appimage(spec: &FixtureSpec) -> Vec<u8> {
    let payload = squashfs(spec);
    let mut shstrtab: Vec<u8> = b"\0.shstrtab\0".to_vec();
    let upd_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".upd_info\0");

    let mut file = vec![0u8; 64];
    file[..4].copy_from_slice(b"\x7fELF");
    file[4] = 2; // ELFCLASS64
    file[5] = 1; // little endian
    file[6] = 1;
    file[8..11].copy_from_slice(b"AI\x02");
    let shstr_off = file.len() as u64;
    file.extend_from_slice(&shstrtab);
    let upd_off = file.len() as u64;
    let upd = spec.upd_info.clone().unwrap_or_default();
    file.extend_from_slice(upd.as_bytes());
    file.push(0);
    while file.len() % 8 != 0 {
        file.push(0);
    }
    let shoff = file.len() as u64;
    let mut shnum = 2u16;
    let mut sections: Vec<(u32, u32, u64, u64)> =
        vec![(0, 0, 0, 0), (1, 3, shstr_off, shstrtab.len() as u64)];
    if spec.upd_info.is_some() {
        sections.push((upd_name_off, 1, upd_off, upd.len() as u64 + 1));
        shnum += 1;
    }
    for (name, kind, off, size) in sections {
        let mut sh = vec![0u8; 64];
        sh[0..4].copy_from_slice(&name.to_le_bytes());
        sh[4..8].copy_from_slice(&kind.to_le_bytes());
        sh[24..32].copy_from_slice(&off.to_le_bytes());
        sh[32..40].copy_from_slice(&size.to_le_bytes());
        file.extend_from_slice(&sh);
    }
    file[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    let machine = if spec.machine == 0 { 62 } else { spec.machine };
    file[18..20].copy_from_slice(&machine.to_le_bytes());
    file[20..24].copy_from_slice(&1u32.to_le_bytes());
    file[40..48].copy_from_slice(&shoff.to_le_bytes());
    file[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    file[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    file[60..62].copy_from_slice(&shnum.to_le_bytes());
    file[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx
    file.extend_from_slice(&payload);
    file
}

fn write_fixture(dir: &Path, name: &str, spec: &FixtureSpec) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, build_appimage(spec)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn desktop(version: Option<&str>) -> String {
    let mut s = String::from("[Desktop Entry]\nName=Demo App\nIcon=demo\nType=Application\n");
    if let Some(v) = version {
        s.push_str(&format!("X-AppImage-Version={v}\n"));
    }
    s
}

fn metainfo(releases: &[&str]) -> String {
    let mut s = String::from(
        "<?xml version=\"1.0\"?>\n<component type=\"desktop\"><id>demo</id><releases>",
    );
    for r in releases {
        s.push_str(&format!("<release version=\"{r}\"/>"));
    }
    s.push_str("</releases></component>");
    s
}

#[test]
fn version_prefers_desktop_then_metainfo_then_filename() {
    let dir = tempfile::tempdir().unwrap();
    let all = write_fixture(
        dir.path(),
        "Demo-9.9.9-x86_64.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(Some("1.2.3"))),
            metainfo: Some(metainfo(&["2.0.0", "2.1.0"])),
            ..Default::default()
        },
    );
    let info = inspect_appimage(&all).unwrap();
    assert_eq!(info.version.as_deref(), Some("1.2.3"));
    assert_eq!(info.version_source, VersionSource::DesktopEntry);
    assert_eq!(info.name.as_deref(), Some("Demo App"));
    assert_eq!(info.icon.as_deref(), Some("demo"));
    assert_eq!(info.id.as_deref(), Some("demo"));
    assert_eq!(info.metainfo_version.as_deref(), Some("2.1.0"));

    let meta = write_fixture(
        dir.path(),
        "Demo-9.9.9-meta-x86_64.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(None)),
            metainfo: Some(metainfo(&["2.0.0", "2.1.0"])),
            ..Default::default()
        },
    );
    let info = inspect_appimage(&meta).unwrap();
    assert_eq!(info.version.as_deref(), Some("2.1.0"));
    assert_eq!(info.version_source, VersionSource::Metainfo);

    let named = write_fixture(
        dir.path(),
        "Demo-3.4.5-x86_64.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(None)),
            ..Default::default()
        },
    );
    let info = inspect_appimage(&named).unwrap();
    assert_eq!(info.version.as_deref(), Some("3.4.5"));
    assert_eq!(info.version_source, VersionSource::Filename);

    let unknown = write_fixture(
        dir.path(),
        "Demo-x86_64.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(None)),
            ..Default::default()
        },
    );
    let info = inspect_appimage(&unknown).unwrap();
    assert_eq!(info.version, None);
    assert_eq!(info.version_source, VersionSource::Unknown);
}

#[test]
fn parses_upd_info_and_suggests_binding() {
    match parse_update_information(
        "gh-releases-zsync|owner|repo|latest|Demo-*x86_64.AppImage.zsync",
    ) {
        UpdateInformation::GhReleasesZsync {
            owner,
            repo,
            suggested_binding,
            ..
        } => {
            assert_eq!(owner, "owner");
            assert_eq!(repo, "repo");
            assert_eq!(
                suggested_binding,
                AppImageBinding::Github {
                    owner: "owner".into(),
                    repo: "repo".into(),
                    api_base_url: None,
                    include: Some(r"^Demo-.*x86_64\.AppImage$".into()),
                    include_prereleases: false,
                }
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    match parse_update_information("zsync|https://example.com/Demo-x86_64.AppImage.zsync") {
        UpdateInformation::Zsync {
            suggested_binding, ..
        } => assert_eq!(
            suggested_binding,
            Some(AppImageBinding::Url {
                url: "https://example.com/Demo-x86_64.AppImage".into()
            })
        ),
        other => panic!("unexpected {other:?}"),
    }

    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(
        dir.path(),
        "Demo.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(Some("1.0"))),
            upd_info: Some(
                "gh-releases-zsync|DUpdateSystem|UpgradeAll|latest|UpgradeAll-x86_64.AppImage.zsync"
                    .into(),
            ),
            ..Default::default()
        },
    );
    let info = inspect_appimage(&path).unwrap();
    assert!(matches!(
        info.update_information,
        Some(UpdateInformation::GhReleasesZsync { .. })
    ));
}

#[test]
fn detects_architecture_from_elf_machine() {
    let dir = tempfile::tempdir().unwrap();
    for (machine, expected) in [(62u16, "x86_64"), (183, "aarch64"), (243, "riscv64")] {
        let path = write_fixture(
            dir.path(),
            &format!("Demo-{machine}.AppImage"),
            &FixtureSpec {
                desktop: Some(desktop(Some("1"))),
                machine,
                ..Default::default()
            },
        );
        assert_eq!(inspect_appimage(&path).unwrap().architecture, expected);
    }
    assert!(asset_matches_architecture("Demo-x86_64.AppImage", "x86_64"));
    assert!(asset_matches_architecture("Demo-amd64.AppImage", "x86_64"));
    assert!(!asset_matches_architecture(
        "Demo-aarch64.AppImage",
        "x86_64"
    ));
    assert!(asset_matches_architecture("Demo-arm64.AppImage", "aarch64"));
    assert!(asset_matches_architecture("Demo.AppImage", "aarch64"));
    assert!(!asset_matches_architecture(
        "Demo-x86_64.AppImage.zsync",
        "x86_64"
    ));
}

#[test]
fn rejects_non_appimage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.AppImage");
    fs::write(&path, b"not an elf").unwrap();
    assert!(inspect_appimage(&path).is_err());
}

fn rpc(data_dir: &Path, method: &str, params: Value) -> Value {
    let response = handle_json_rpc_at(
        data_dir,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
    );
    serde_json::from_str(&response).unwrap()
}

#[test]
fn tracks_lists_and_scans() {
    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(
        dir.path(),
        "Demo-1.0.0-x86_64.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(Some("1.0.0"))),
            upd_info: Some("gh-releases-zsync|o|r|latest|Demo-x86_64.AppImage.zsync".into()),
            ..Default::default()
        },
    );
    let added = rpc(data.path(), "appimage.add", json!({ "path": path }));
    assert!(added.get("error").is_none(), "{added}");
    assert_eq!(added["result"]["appimage"]["binding"]["kind"], "github");
    let listed = rpc(data.path(), "appimage.list", json!({}));
    assert_eq!(listed["result"]["appimages"].as_array().unwrap().len(), 1);
    assert_eq!(listed["result"]["platforms"], json!(["linux"]));
    let scanned = rpc(
        data.path(),
        "appimage.scan",
        json!({ "dirs": [dir.path()] }),
    );
    assert_eq!(scanned["result"]["appimages"][0]["tracked"], true);
    let check = rpc(data.path(), "appimage.check", json!({ "path": path }));
    assert!(
        check["result"]["results"][0]["status"].is_string(),
        "{check}"
    );
}

/// Serves a single file over HTTP for download tests.
fn serve_file(bytes: Vec<u8>) -> String {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in server.incoming().flatten() {
            let mut stream = stream;
            use std::io::{Read, Write};
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&bytes);
        }
    });
    format!("http://{addr}/Demo-2.0.0-x86_64.AppImage")
}

#[test]
fn update_replaces_file_atomically_and_keeps_mode() {
    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(
        dir.path(),
        "Demo-1.0.0-x86_64.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(Some("1.0.0"))),
            ..Default::default()
        },
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
    let newer = build_appimage(&FixtureSpec {
        desktop: Some(desktop(Some("2.0.0"))),
        ..Default::default()
    });
    let url = serve_file(newer);
    rpc(data.path(), "appimage.add", json!({ "path": path }));
    rpc(
        data.path(),
        "appimage.bind",
        json!({ "path": path, "binding": { "kind": "url", "url": url } }),
    );
    let updated = rpc(
        data.path(),
        "appimage.update",
        json!({ "path": path, "force": true }),
    );
    let result = &updated["result"]["results"][0];
    assert_eq!(result["updated"], true, "{updated}");
    let info = inspect_appimage(&path).unwrap();
    assert_eq!(info.version.as_deref(), Some("2.0.0"));
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o750);
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".part"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn read_only_directory_reports_update_without_replacing() {
    let data = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(
        dir.path(),
        "Demo-1.0.0-x86_64.AppImage",
        &FixtureSpec {
            desktop: Some(desktop(Some("1.0.0"))),
            ..Default::default()
        },
    );
    let newer = build_appimage(&FixtureSpec {
        desktop: Some(desktop(Some("2.0.0"))),
        ..Default::default()
    });
    let url = serve_file(newer);
    rpc(data.path(), "appimage.add", json!({ "path": path }));
    rpc(
        data.path(),
        "appimage.bind",
        json!({ "path": path, "binding": { "kind": "url", "url": url } }),
    );
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let updated = rpc(
        data.path(),
        "appimage.update",
        json!({ "path": path, "force": true }),
    );
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let result = &updated["result"]["results"][0];
    assert_eq!(result["updated"], false, "{updated}");
    assert_eq!(result["reason"], "directory_not_writable", "{updated}");
    assert_eq!(
        inspect_appimage(&path).unwrap().version.as_deref(),
        Some("1.0.0")
    );
}
