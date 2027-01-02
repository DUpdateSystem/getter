//! Generic AppImage update detection (Linux local source `appimage`).
//!
//! Reads type-2 AppImage metadata without mounting or executing the file:
//! the ELF header and section table are parsed with `goblin` to locate the
//! appended squashfs image and the optional `.upd_info` section, and the
//! squashfs payload is read with `backhand`.
//!
//! Version resolution order: top-level `.desktop` `X-AppImage-Version` ->
//! newest AppStream metainfo `<release version>` -> version parsed from the
//! file name -> unknown.
//!
//! A tracked AppImage can be bound to any getter source: a package in any
//! configured repository (GitHub, GitLab, Codeberg/Gitea/Forgejo, generic Git,
//! SourceForge, ...), direct GitHub/GitLab/Gitea release coordinates, or a
//! direct `.AppImage` download URL. Updating downloads the new file into the
//! same directory, verifies it with the download-integrity checks, preserves
//! the original file mode, and atomically renames it over the tracked path.
//! Nothing here escalates privileges.

use crate::download::{
    RuntimeDownloadResponseInfo, RuntimeDownloadSink, RuntimeDownloadTransport,
    RuntimeDownloadTransportRequest, UreqRuntimeDownloadTransport,
};
use crate::download_integrity::{verify_downloaded_file, HttpIntegrityHeaders};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Platform tag of the AppImage local source.
pub const APPIMAGE_PLATFORMS: &[&str] = &["linux"];
/// Provider id of the AppImage local source.
pub const APPIMAGE_PROVIDER_ID: &str = "appimage";

const STORE_FILE: &str = "appimages.json";
const MAX_METADATA_FILE: u64 = 4 * 1024 * 1024;
const PREFIX_READ_LIMIT: u64 = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Inspection
// ---------------------------------------------------------------------------

/// Update information embedded in the `.upd_info` ELF section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpdateInformation {
    GhReleasesZsync {
        raw: String,
        owner: String,
        repo: String,
        tag: String,
        pattern: String,
        suggested_binding: AppImageBinding,
    },
    Zsync {
        raw: String,
        url: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        suggested_binding: Option<AppImageBinding>,
    },
    Other {
        raw: String,
    },
}

/// Where the detected version came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionSource {
    DesktopEntry,
    Metainfo,
    Filename,
    Unknown,
}

/// Metadata read from an AppImage file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppImageInfo {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub appimage_type: u8,
    pub architecture: String,
    pub elf_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub version_source: VersionSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metainfo_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_information: Option<UpdateInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_unix: Option<u64>,
}

fn architecture_name(machine: u16, class64: bool) -> String {
    match machine {
        62 => "x86_64",
        183 => "aarch64",
        3 => "i686",
        40 if class64 => "aarch64",
        40 => "arm",
        243 => "riscv64",
        22 => "s390x",
        21 => "ppc64",
        8 => "mips",
        _ => "unknown",
    }
    .to_owned()
}

struct ElfLayout {
    appimage_type: u8,
    architecture: String,
    elf_class: String,
    payload_offset: u64,
    upd_info: Option<String>,
}

fn read_elf_layout(path: &Path) -> Result<(ElfLayout, u64, Option<u64>), String> {
    let mut file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    let size = meta.len();
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let mut ident = [0u8; 16];
    file.read_exact(&mut ident)
        .map_err(|_| format!("{} is not an AppImage (file too small)", path.display()))?;
    if &ident[..4] != b"\x7fELF" {
        return Err(format!(
            "{} is not an AppImage (not an ELF file)",
            path.display()
        ));
    }
    if &ident[8..10] != b"AI" {
        return Err(format!(
            "{} is not an AppImage (missing AppImage magic bytes)",
            path.display()
        ));
    }
    let appimage_type = ident[10];
    if appimage_type != 2 {
        return Err(format!(
            "{} is a type-{appimage_type} AppImage; only type-2 AppImages can be inspected",
            path.display()
        ));
    }
    // The ELF header sits at the start of the file; goblin needs the section
    // table to be inside the parsed slice, so parse the prefix that covers it.
    let header_bytes = ident_to_header_bytes(&mut file, &ident)?;
    let class64 = ident[4] == 2;
    let little = ident[5] != 2;
    let rd16 = |at: usize| -> u16 {
        let b = [header_bytes[at], header_bytes[at + 1]];
        if little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let (e_shoff, e_shentsize, e_shnum) = if class64 {
        let b: [u8; 8] = header_bytes[40..48].try_into().unwrap();
        (
            if little {
                u64::from_le_bytes(b)
            } else {
                u64::from_be_bytes(b)
            },
            rd16(58),
            rd16(60),
        )
    } else {
        let b: [u8; 4] = header_bytes[32..36].try_into().unwrap();
        (
            u64::from(if little {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            }),
            rd16(46),
            rd16(48),
        )
    };
    let e_machine = rd16(18);
    let sh_end = e_shoff.saturating_add(u64::from(e_shentsize) * u64::from(e_shnum));
    if e_shoff == 0 || e_shnum == 0 || sh_end > size {
        return Err(format!(
            "{} has no readable ELF section table; cannot locate the AppImage payload",
            path.display()
        ));
    }
    let prefix_len = sh_end.min(PREFIX_READ_LIMIT);
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut prefix = vec![0u8; prefix_len as usize];
    file.read_exact(&mut prefix)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let elf = goblin::elf::Elf::parse(&prefix)
        .map_err(|e| format!("cannot parse ELF sections of {}: {e}", path.display()))?;
    let mut upd_info = None;
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        if name == ".upd_info" {
            let start = sh.sh_offset;
            let end = start.saturating_add(sh.sh_size);
            let bytes: Vec<u8> = if end <= prefix_len {
                prefix[start as usize..end as usize].to_vec()
            } else if end <= size && sh.sh_size <= MAX_METADATA_FILE {
                let mut buf = vec![0u8; sh.sh_size as usize];
                file.seek(SeekFrom::Start(start))
                    .map_err(|e| e.to_string())?;
                file.read_exact(&mut buf).map_err(|e| e.to_string())?;
                buf
            } else {
                Vec::new()
            };
            let text = String::from_utf8_lossy(&bytes)
                .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                .to_owned();
            if !text.is_empty() {
                upd_info = Some(text);
            }
        }
    }
    Ok((
        ElfLayout {
            appimage_type,
            architecture: architecture_name(e_machine, class64),
            elf_class: if class64 { "64" } else { "32" }.to_owned(),
            payload_offset: sh_end,
            upd_info,
        },
        size,
        modified,
    ))
}

fn ident_to_header_bytes(file: &mut File, ident: &[u8; 16]) -> Result<Vec<u8>, String> {
    let len = if ident[4] == 2 { 64 } else { 52 };
    let mut buf = vec![0u8; len];
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    file.read_exact(&mut buf)
        .map_err(|e| format!("truncated ELF header: {e}"))?;
    Ok(buf)
}

/// Parses an AppImage update-information string.
pub fn parse_update_information(raw: &str) -> UpdateInformation {
    let raw_trimmed = raw.trim();
    let parts: Vec<&str> = raw_trimmed.split('|').map(str::trim).collect();
    match parts.first().copied().unwrap_or("") {
        "gh-releases-zsync" | "github-releases-zsync" if parts.len() >= 5 => {
            let (owner, repo, tag, pattern) = (parts[1], parts[2], parts[3], parts[4]);
            UpdateInformation::GhReleasesZsync {
                raw: raw_trimmed.to_owned(),
                owner: owner.to_owned(),
                repo: repo.to_owned(),
                tag: tag.to_owned(),
                pattern: pattern.to_owned(),
                suggested_binding: AppImageBinding::Github {
                    owner: owner.to_owned(),
                    repo: repo.to_owned(),
                    api_base_url: None,
                    include: asset_pattern_to_regex(pattern),
                    include_prereleases: tag == "latest-pre",
                },
            }
        }
        "zsync" if parts.len() >= 2 => {
            let url = parts[1].to_owned();
            let suggested_binding = url
                .strip_suffix(".zsync")
                .filter(|u| u.to_ascii_lowercase().ends_with(".appimage"))
                .map(|u| AppImageBinding::Url { url: u.to_owned() });
            UpdateInformation::Zsync {
                raw: raw_trimmed.to_owned(),
                url,
                suggested_binding,
            }
        }
        _ => UpdateInformation::Other {
            raw: raw_trimmed.to_owned(),
        },
    }
}

/// Converts a zsync asset glob (e.g. `App-*x86_64.AppImage.zsync`) into an
/// asset include regex, or `None` when the pattern is empty.
fn asset_pattern_to_regex(pattern: &str) -> Option<String> {
    let pattern = pattern.trim();
    let pattern = pattern.strip_suffix(".zsync").unwrap_or(pattern);
    if pattern.is_empty() || pattern == "*" {
        return None;
    }
    let mut re = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' => re.push(c),
            c => {
                re.push('\\');
                re.push(c);
            }
        }
    }
    re.push('$');
    Some(re)
}

fn parse_desktop_entry(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut in_entry = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            map.entry(key.trim().to_owned())
                .or_insert_with(|| value.trim().to_owned());
        }
    }
    map
}

fn localized_name(map: &BTreeMap<String, String>) -> Option<String> {
    map.get("Name").filter(|v| !v.is_empty()).cloned()
}

/// Newest `<release version>` from an AppStream metainfo document.
fn newest_metainfo_release(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let mut best: Option<(Option<String>, String)> = None;
    for node in doc.descendants().filter(|n| n.has_tag_name("release")) {
        let Some(version) = node
            .attribute("version")
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        let date = node
            .attribute("date")
            .or_else(|| node.attribute("timestamp"))
            .map(str::to_owned);
        let newer = match &best {
            None => true,
            Some((best_date, best_version)) => match (&date, best_date) {
                (Some(d), Some(b)) if d != b => d > b,
                _ => {
                    getter_core::update::compare_versions(version, best_version)
                        == std::cmp::Ordering::Greater
                }
            },
        };
        if newer {
            best = Some((date, version.to_owned()));
        }
    }
    best.map(|(_, v)| v)
}

/// Extracts a version from an AppImage file name, e.g.
/// `Foo-1.2.3-x86_64.AppImage` -> `1.2.3`, `foo_v2.0.AppImage` -> `2.0`.
pub fn version_from_filename(file_name: &str) -> Option<String> {
    let stem = file_name
        .strip_suffix(".AppImage")
        .or_else(|| file_name.strip_suffix(".appimage"))
        .or_else(|| file_name.strip_suffix(".APPIMAGE"))
        .unwrap_or(file_name);
    let re =
        regex::Regex::new(r"(?:^|[-_. ])[vV]?(\d+(?:\.\d+)+(?:[-+~][A-Za-z0-9.]+)?)(?:[-_. ]|$)")
            .ok()?;
    let arch_tokens = [
        "x86_64", "amd64", "x64", "aarch64", "arm64", "armhf", "i686", "i386", "x86",
    ];
    let mut found = None;
    for caps in re.captures_iter(stem) {
        let v = caps.get(1)?.as_str().trim_end_matches(['.', '-', '_']);
        if arch_tokens.iter().any(|a| v.eq_ignore_ascii_case(a)) {
            continue;
        }
        // `3.4.5-x86_64`: an architecture suffix is not part of the version.
        let mut v = v.to_owned();
        if let Some((head, tail)) = v.rsplit_once('-') {
            if arch_tokens.iter().any(|a| tail.eq_ignore_ascii_case(a)) {
                v = head.to_owned();
            }
        }
        found = Some(v);
    }
    found
}

struct SquashContents {
    desktop_file: Option<String>,
    desktop: BTreeMap<String, String>,
    metainfo_version: Option<String>,
}

fn read_squashfs(path: &Path, offset: u64) -> Result<SquashContents, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let reader = backhand::FilesystemReader::from_reader_with_offset(BufReader::new(file), offset)
        .map_err(|e| {
            format!(
                "cannot read the squashfs payload of {}: {e}",
                path.display()
            )
        })?;
    let mut desktop_candidates: Vec<(String, Vec<u8>)> = Vec::new();
    let mut metainfo: Vec<String> = Vec::new();
    for node in reader.files() {
        let full = node.fullpath.to_string_lossy().to_string();
        let rel = full.trim_start_matches('/').to_owned();
        let backhand::InnerNode::File(inner) = &node.inner else {
            continue;
        };
        let is_top_desktop = !rel.contains('/') && rel.ends_with(".desktop");
        let is_metainfo = (rel.starts_with("usr/share/metainfo/")
            || rel.starts_with("usr/share/appdata/"))
            && rel.ends_with(".xml")
            && rel.matches('/').count() == 3;
        if !is_top_desktop && !is_metainfo {
            continue;
        }
        if inner.file_len() as u64 > MAX_METADATA_FILE {
            continue;
        }
        let mut buf = Vec::new();
        if reader.file(inner).reader().read_to_end(&mut buf).is_err() {
            continue;
        }
        if is_top_desktop {
            desktop_candidates.push((rel, buf));
        } else {
            metainfo.push(String::from_utf8_lossy(&buf).into_owned());
        }
    }
    desktop_candidates.sort_by(|a, b| a.0.cmp(&b.0));
    let chosen = desktop_candidates
        .iter()
        .find(|(_, bytes)| {
            parse_desktop_entry(&String::from_utf8_lossy(bytes)).contains_key("X-AppImage-Version")
        })
        .or_else(|| desktop_candidates.first());
    let (desktop_file, desktop) = match chosen {
        Some((name, bytes)) => (
            Some(name.clone()),
            parse_desktop_entry(&String::from_utf8_lossy(bytes)),
        ),
        None => (None, BTreeMap::new()),
    };
    let metainfo_version = metainfo
        .iter()
        .filter_map(|xml| newest_metainfo_release(xml))
        .reduce(|a, b| {
            if getter_core::update::compare_versions(&b, &a) == std::cmp::Ordering::Greater {
                b
            } else {
                a
            }
        });
    Ok(SquashContents {
        desktop_file,
        desktop,
        metainfo_version,
    })
}

/// Inspects an AppImage at any path without mounting or executing it.
pub fn inspect_appimage(path: &Path) -> Result<AppImageInfo, String> {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !path.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    let (layout, size, modified) = read_elf_layout(&path)?;
    let contents = read_squashfs(&path, layout.payload_offset)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let desktop_version = contents
        .desktop
        .get("X-AppImage-Version")
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let filename_version = version_from_filename(&file_name);
    let (version, version_source) = if let Some(v) = &desktop_version {
        (Some(v.clone()), VersionSource::DesktopEntry)
    } else if let Some(v) = &contents.metainfo_version {
        (Some(v.clone()), VersionSource::Metainfo)
    } else if let Some(v) = &filename_version {
        (Some(v.clone()), VersionSource::Filename)
    } else {
        (None, VersionSource::Unknown)
    };
    let id = contents
        .desktop_file
        .as_ref()
        .map(|f| f.trim_end_matches(".desktop").to_owned());
    Ok(AppImageInfo {
        path: path.to_string_lossy().into_owned(),
        file_name,
        size_bytes: size,
        appimage_type: layout.appimage_type,
        architecture: layout.architecture,
        elf_class: layout.elf_class,
        name: localized_name(&contents.desktop),
        id,
        icon: contents
            .desktop
            .get("Icon")
            .filter(|v| !v.is_empty())
            .cloned(),
        desktop_file: contents.desktop_file,
        version,
        version_source,
        desktop_version,
        metainfo_version: contents.metainfo_version,
        filename_version,
        update_information: layout.upd_info.as_deref().map(parse_update_information),
        modified_unix: modified,
    })
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// Common directories scanned for AppImages, resolved through the
/// `directories` crate (XDG-aware), never hardcoded.
pub fn default_scan_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Some(base) = directories::BaseDirs::new() else {
        return dirs;
    };
    let home = base.home_dir();
    dirs.push(home.join("Applications"));
    dirs.push(home.join("AppImages"));
    dirs.push(home.join(".local").join("bin"));
    dirs.push(base.data_dir().join("upgradeall"));
    dirs
}

/// Finds `.AppImage` files in `dirs` (non-recursive).
pub fn scan_dirs(dirs: &[PathBuf]) -> Vec<AppImageInfo> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .map(|e| e.eq_ignore_ascii_case("appimage"))
                        .unwrap_or(false)
            })
            .collect();
        paths.sort();
        for path in paths {
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen.insert(key) {
                continue;
            }
            if let Ok(info) = inspect_appimage(&path) {
                out.push(info);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Tracked AppImages and bindings
// ---------------------------------------------------------------------------

/// Source bound to a tracked AppImage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppImageBinding {
    /// A package in a configured getter repository (any provider).
    Package {
        package_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include: Option<String>,
    },
    Github {
        owner: String,
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_base_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include: Option<String>,
        #[serde(default)]
        include_prereleases: bool,
    },
    Gitlab {
        owner: String,
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_base_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include: Option<String>,
    },
    /// Codeberg, Gitea or Forgejo instance (`api_base_url` like `https://codeberg.org/api/v1`).
    Gitea {
        owner: String,
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_base_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include: Option<String>,
        #[serde(default)]
        include_prereleases: bool,
    },
    /// Direct download URL of a `.AppImage`.
    Url { url: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackedAppImage {
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<AppImageBinding>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    #[serde(default)]
    appimages: Vec<TrackedAppImage>,
}

fn store_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STORE_FILE)
}

fn load_store(data_dir: &Path) -> Result<Store, String> {
    let path = store_path(data_dir);
    match fs::read_to_string(&path) {
        Ok(text) if text.trim().is_empty() => Ok(Store::default()),
        Ok(text) => {
            serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

fn save_store(data_dir: &Path, store: &Store) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let path = store_path(data_dir);
    let tmp = data_dir.join(format!(".{STORE_FILE}.tmp"));
    let text = serde_json::to_string_pretty(store).map_err(|e| e.to_string())?;
    fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

fn normalize_path(path: &str) -> Result<String, String> {
    let p = Path::new(path.trim());
    if path.trim().is_empty() {
        return Err("missing AppImage path".to_owned());
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map_err(|e| e.to_string())?.join(p)
    };
    Ok(fs::canonicalize(&abs)
        .unwrap_or(abs)
        .to_string_lossy()
        .into_owned())
}

/// Adds an AppImage path to the tracked list.
pub fn add_appimage(
    data_dir: &Path,
    path: &str,
    binding: Option<AppImageBinding>,
) -> Result<Value, String> {
    let info = inspect_appimage(Path::new(path))?;
    let mut store = load_store(data_dir)?;
    let suggested = suggested_binding(&info);
    match store.appimages.iter_mut().find(|t| t.path == info.path) {
        Some(existing) => {
            if binding.is_some() {
                existing.binding = binding;
            }
        }
        None => store.appimages.push(TrackedAppImage {
            path: info.path.clone(),
            binding: binding.or(suggested),
        }),
    }
    store.appimages.sort_by(|a, b| a.path.cmp(&b.path));
    save_store(data_dir, &store)?;
    tracked_entry_json(data_dir, &info.path)
}

fn suggested_binding(info: &AppImageInfo) -> Option<AppImageBinding> {
    match &info.update_information {
        Some(UpdateInformation::GhReleasesZsync {
            suggested_binding, ..
        }) => Some(suggested_binding.clone()),
        Some(UpdateInformation::Zsync {
            suggested_binding, ..
        }) => suggested_binding.clone(),
        _ => None,
    }
}

/// Removes a tracked AppImage from the list (the file itself is kept).
pub fn remove_appimage(data_dir: &Path, path: &str) -> Result<Value, String> {
    let path = normalize_path(path)?;
    let mut store = load_store(data_dir)?;
    let before = store.appimages.len();
    store.appimages.retain(|t| t.path != path);
    save_store(data_dir, &store)?;
    Ok(json!({ "path": path, "removed": store.appimages.len() != before }))
}

/// Binds (or unbinds with `None`) a tracked AppImage to a source.
pub fn bind_appimage(
    data_dir: &Path,
    path: &str,
    binding: Option<AppImageBinding>,
) -> Result<Value, String> {
    let path = normalize_path(path)?;
    if let Some(binding) = &binding {
        validate_binding(binding)?;
    }
    let mut store = load_store(data_dir)?;
    let Some(entry) = store.appimages.iter_mut().find(|t| t.path == path) else {
        return Err(format!("{path} is not a tracked AppImage; add it first"));
    };
    entry.binding = binding;
    save_store(data_dir, &store)?;
    tracked_entry_json(data_dir, &path)
}

fn validate_binding(binding: &AppImageBinding) -> Result<(), String> {
    let include = match binding {
        AppImageBinding::Package {
            package_id,
            include,
            ..
        } => {
            if package_id.trim().is_empty() {
                return Err("binding requires 'package_id'".to_owned());
            }
            include
        }
        AppImageBinding::Github {
            owner,
            repo,
            include,
            ..
        }
        | AppImageBinding::Gitea {
            owner,
            repo,
            include,
            ..
        }
        | AppImageBinding::Gitlab {
            owner,
            repo,
            include,
            ..
        } => {
            if owner.trim().is_empty() || repo.trim().is_empty() {
                return Err("binding requires 'owner' and 'repo'".to_owned());
            }
            include
        }
        AppImageBinding::Url { url } => {
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err("binding URL must start with http:// or https://".to_owned());
            }
            &None
        }
    };
    if let Some(pattern) = include {
        regex::Regex::new(pattern)
            .map_err(|e| format!("invalid include regex '{pattern}': {e}"))?;
    }
    Ok(())
}

fn tracked_entry_json(data_dir: &Path, path: &str) -> Result<Value, String> {
    let store = load_store(data_dir)?;
    let entry = store
        .appimages
        .iter()
        .find(|t| t.path == path)
        .ok_or_else(|| format!("{path} is not a tracked AppImage"))?;
    Ok(json!({ "appimage": tracked_json(entry) }))
}

fn tracked_json(entry: &TrackedAppImage) -> Value {
    let mut value = match inspect_appimage(Path::new(&entry.path)) {
        Ok(info) => {
            let suggested = suggested_binding(&info);
            let mut v = serde_json::to_value(&info).unwrap_or_else(|_| json!({}));
            v["available"] = json!(true);
            v["suggested_binding"] = json!(suggested);
            v
        }
        Err(err) => json!({
            "path": entry.path,
            "file_name": Path::new(&entry.path).file_name().map(|n| n.to_string_lossy().into_owned()),
            "available": false,
            "error": err,
        }),
    };
    value["binding"] = json!(entry.binding);
    value["provider_id"] = json!(APPIMAGE_PROVIDER_ID);
    value["platforms"] = json!(APPIMAGE_PLATFORMS);
    value
}

/// Lists tracked AppImages with freshly detected metadata.
pub fn list_appimages(data_dir: &Path) -> Result<Value, String> {
    let store = load_store(data_dir)?;
    Ok(json!({
        "provider_id": APPIMAGE_PROVIDER_ID,
        "platforms": APPIMAGE_PLATFORMS,
        "appimages": store.appimages.iter().map(tracked_json).collect::<Vec<_>>(),
    }))
}

// ---------------------------------------------------------------------------
// Release lookup
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ReleaseAsset {
    name: String,
    url: String,
    sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct ReleaseInfo {
    version: String,
    prerelease: bool,
    assets: Vec<ReleaseAsset>,
}

fn http_get_string(data_dir: &Path, url: &str) -> Result<String, String> {
    let agent =
        crate::http_agent::getter_http_agent_for_data_dir(data_dir, Some(Duration::from_secs(60)))
            .map_err(|e| format!("HTTP client configuration error: {e}"))?;
    let mut response = agent
        .get(url)
        .header("User-Agent", "UpgradeAll-getter")
        .header("Accept", "application/json")
        .call()
        .map_err(|e| format!("request to {url} failed: {e}"))?;
    response
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("reading response from {url} failed: {e}"))
}

fn github_like_releases(body: &str) -> Result<Vec<ReleaseInfo>, String> {
    let releases: Vec<getter_providers::GithubRelease> =
        serde_json::from_str(body).map_err(|e| format!("cannot parse releases JSON: {e}"))?;
    Ok(releases
        .into_iter()
        .filter(|r| !r.draft)
        .map(|r| ReleaseInfo {
            version: r.tag_name.clone(),
            prerelease: r.prerelease,
            assets: r
                .assets
                .into_iter()
                .map(|a| ReleaseAsset {
                    name: a.name,
                    url: a.browser_download_url,
                    sha256: a.digest,
                })
                .collect(),
        })
        .collect())
}

fn fetch_releases(data_dir: &Path, binding: &AppImageBinding) -> Result<Vec<ReleaseInfo>, String> {
    match binding {
        AppImageBinding::Github {
            owner,
            repo,
            api_base_url,
            include_prereleases,
            ..
        } => {
            crate::permissions::require_builtin_source(data_dir, "github")
                .map_err(|e| e.to_string())?;
            let base = api_base_url
                .clone()
                .unwrap_or_else(|| "https://api.github.com".to_owned());
            let url = format!(
                "{}/repos/{}/{}/releases?per_page=30",
                base.trim_end_matches('/'),
                owner.trim(),
                repo.trim()
            );
            let mut releases = github_like_releases(&http_get_string(data_dir, &url)?)?;
            releases.retain(|r| *include_prereleases || !r.prerelease);
            Ok(releases)
        }
        AppImageBinding::Gitea {
            owner,
            repo,
            api_base_url,
            include_prereleases,
            ..
        } => {
            let base = api_base_url
                .clone()
                .unwrap_or_else(|| "https://codeberg.org/api/v1".to_owned());
            let host = crate::download::http_url_host(&base).unwrap_or_default();
            let source = if host == "codeberg.org" {
                "codeberg"
            } else {
                "gitea"
            };
            crate::permissions::require_builtin_source(data_dir, source)
                .map_err(|e| e.to_string())?;
            let url = format!(
                "{}/repos/{}/{}/releases?limit=30",
                base.trim_end_matches('/'),
                owner.trim(),
                repo.trim()
            );
            let mut releases = github_like_releases(&http_get_string(data_dir, &url)?)?;
            releases.retain(|r| *include_prereleases || !r.prerelease);
            Ok(releases)
        }
        AppImageBinding::Gitlab {
            owner,
            repo,
            api_base_url,
            ..
        } => {
            crate::permissions::require_builtin_source(data_dir, "gitlab")
                .map_err(|e| e.to_string())?;
            let base = api_base_url
                .clone()
                .unwrap_or_else(|| crate::gitlab_releases::DEFAULT_GITLAB_API_BASE_URL.to_owned());
            let project = format!("{}/{}", owner.trim(), repo.trim()).replace('/', "%2F");
            let url = format!("{}/projects/{project}/releases", base.trim_end_matches('/'));
            let releases = getter_providers::gitlab::parse_gitlab_releases_json(&http_get_string(
                data_dir, &url,
            )?)
            .map_err(|e| e.to_string())?;
            Ok(releases
                .into_iter()
                .filter(|r| !r.upcoming_release)
                .map(|r| ReleaseInfo {
                    version: r.tag_name.clone().or(r.name.clone()).unwrap_or_default(),
                    prerelease: false,
                    assets: r
                        .assets
                        .links
                        .into_iter()
                        .filter_map(|l| {
                            let url = l.url?;
                            let name = l
                                .name
                                .clone()
                                .unwrap_or_else(|| url.rsplit('/').next().unwrap_or("").to_owned());
                            Some(ReleaseAsset {
                                name,
                                url,
                                sha256: None,
                            })
                        })
                        .collect(),
                })
                .collect())
        }
        AppImageBinding::Package {
            package_id,
            repository_id,
            ..
        } => package_releases(data_dir, package_id, repository_id.as_deref()),
        AppImageBinding::Url { url } => Ok(vec![ReleaseInfo {
            version: String::new(),
            prerelease: false,
            assets: vec![ReleaseAsset {
                name: url
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(url)
                    .rsplit('/')
                    .next()
                    .unwrap_or("download.AppImage")
                    .to_owned(),
                url: url.clone(),
                sha256: None,
            }],
        }]),
    }
}

#[cfg(feature = "lua")]
fn package_releases(
    data_dir: &Path,
    package_id: &str,
    repository_id: Option<&str>,
) -> Result<Vec<ReleaseInfo>, String> {
    use std::str::FromStr;
    let package_id = getter_core::PackageId::from_str(package_id.trim())
        .map_err(|e| format!("invalid package_id '{package_id}': {e}"))?;
    let repository_id = repository_id
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| {
            getter_core::RepositoryId::from_str(r)
                .map_err(|e| format!("invalid repository_id '{r}': {e}"))
        })
        .transpose()?;
    crate::startup::bootstrap_data_dir(data_dir).map_err(|e| e.to_string())?;
    let db = getter_storage::MainDb::open(data_dir.join("main.db")).map_err(|e| e.to_string())?;
    let request = crate::runtime::RegisteredPackageUpdateActionRequest {
        package_id,
        repository_id,
        installed_version: None,
        pin_version: None,
        preferred_abis: Vec::new(),
        installed_version_code: None,
        invalid_version_regex: None,
        include_version_regex: None,
        version: None,
        artifact_name: None,
    };
    let evaluated = crate::runtime::evaluate_registered_package(
        data_dir,
        &db,
        &request,
        crate::provider_cache::ProviderCacheMode::ForceRefresh,
        Some(std::rc::Rc::new(
            crate::github_releases::UreqGithubReleaseTransport::with_data_dir(data_dir),
        )),
    )
    .map_err(|e| e.to_string())?;
    Ok(evaluated
        .package
        .updates
        .into_iter()
        .map(|candidate| ReleaseInfo {
            version: candidate.version,
            prerelease: false,
            assets: candidate
                .artifacts
                .into_iter()
                .map(|a| ReleaseAsset {
                    name: a.file_name.clone().unwrap_or_else(|| a.name.clone()),
                    url: a.url,
                    sha256: a.sha256,
                })
                .collect(),
        })
        .collect())
}

#[cfg(not(feature = "lua"))]
fn package_releases(
    _data_dir: &Path,
    _package_id: &str,
    _repository_id: Option<&str>,
) -> Result<Vec<ReleaseInfo>, String> {
    Err("binding to a repository package requires Lua support".to_owned())
}

fn binding_include(binding: &AppImageBinding) -> Option<&str> {
    match binding {
        AppImageBinding::Package { include, .. }
        | AppImageBinding::Github { include, .. }
        | AppImageBinding::Gitlab { include, .. }
        | AppImageBinding::Gitea { include, .. } => include.as_deref(),
        AppImageBinding::Url { .. } => None,
    }
}

fn arch_tokens(arch: &str) -> &'static [&'static str] {
    match arch {
        "x86_64" => &["x86_64", "amd64", "x64", "x86-64"],
        "aarch64" => &["aarch64", "arm64"],
        "i686" => &["i686", "i386", "x86"],
        "arm" => &["armhf", "armv7", "arm"],
        "riscv64" => &["riscv64"],
        _ => &[],
    }
}

const ALL_ARCH_TOKENS: &[&str] = &[
    "x86_64", "amd64", "x64", "x86-64", "aarch64", "arm64", "i686", "i386", "armhf", "armv7l",
    "riscv64",
];

fn contains_token(name: &str, token: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = name[start..].find(token) {
        let at = start + pos;
        let before = name[..at].chars().next_back();
        let after = name[at + token.len()..].chars().next();
        let boundary_before = before.map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
        let boundary_after = after.map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
        if boundary_before && boundary_after {
            return true;
        }
        start = at + token.len();
    }
    false
}

/// Whether an asset name is a `.AppImage` suitable for `arch`.
pub fn asset_matches_architecture(name: &str, arch: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".appimage") {
        return false;
    }
    let own = arch_tokens(arch);
    if own.iter().any(|t| contains_token(&lower, t)) {
        return true;
    }
    // Names an architecture, but not ours.
    !ALL_ARCH_TOKENS
        .iter()
        .filter(|t| !own.contains(t))
        .any(|t| contains_token(&lower, t))
}

fn select_asset<'a>(
    assets: &'a [ReleaseAsset],
    arch: &str,
    include: Option<&str>,
) -> Result<Option<&'a ReleaseAsset>, String> {
    let include = include
        .map(regex::Regex::new)
        .transpose()
        .map_err(|e| format!("invalid include regex: {e}"))?;
    let candidates: Vec<&ReleaseAsset> = assets
        .iter()
        .filter(|a| {
            let base = a.name.rsplit('/').next().unwrap_or(&a.name);
            let url_base = a
                .url
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .rsplit('/')
                .next()
                .unwrap_or("");
            (asset_matches_architecture(base, arch) || asset_matches_architecture(url_base, arch))
                && include.as_ref().map(|re| re.is_match(base)).unwrap_or(true)
        })
        .collect();
    let own = arch_tokens(arch);
    Ok(candidates
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            own.iter().any(|t| contains_token(&lower, t))
        })
        .copied()
        .or_else(|| candidates.first().copied()))
}

fn strip_tag_prefix(version: &str) -> String {
    let v = version.trim();
    v.strip_prefix('v')
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(v)
        .to_owned()
}

#[derive(Debug, Clone)]
struct ResolvedLatest {
    version: Option<String>,
    asset: Option<ReleaseAsset>,
}

fn resolve_latest(
    data_dir: &Path,
    binding: &AppImageBinding,
    arch: &str,
) -> Result<ResolvedLatest, String> {
    let releases = fetch_releases(data_dir, binding)?;
    let include = binding_include(binding);
    let mut best: Option<(String, ReleaseAsset)> = None;
    let mut unversioned: Option<ReleaseAsset> = None;
    for release in releases {
        let Some(asset) = select_asset(&release.assets, arch, include)? else {
            continue;
        };
        let mut version = strip_tag_prefix(&release.version);
        if version.is_empty() {
            if let Some(v) = version_from_filename(&asset.name) {
                version = v;
            }
        }
        if version.is_empty() {
            unversioned.get_or_insert_with(|| asset.clone());
            continue;
        }
        let better = match &best {
            None => true,
            Some((best_version, _)) => {
                getter_core::update::compare_versions(&version, best_version)
                    == std::cmp::Ordering::Greater
            }
        };
        if better {
            best = Some((version, asset.clone()));
        }
    }
    Ok(match best {
        Some((version, asset)) => ResolvedLatest {
            version: Some(version),
            asset: Some(asset),
        },
        None => ResolvedLatest {
            version: None,
            asset: unversioned,
        },
    })
}

// ---------------------------------------------------------------------------
// Check and update
// ---------------------------------------------------------------------------

fn directory_writable(dir: &Path) -> bool {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let probe = dir.join(format!(
        ".upgradeall-write-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn tracked(data_dir: &Path, path: &str) -> Result<TrackedAppImage, String> {
    let path = normalize_path(path)?;
    load_store(data_dir)?
        .appimages
        .into_iter()
        .find(|t| t.path == path)
        .ok_or_else(|| format!("{path} is not a tracked AppImage; add it first"))
}

fn targets(data_dir: &Path, path: Option<&str>) -> Result<Vec<TrackedAppImage>, String> {
    match path {
        Some(p) => Ok(vec![tracked(data_dir, p)?]),
        None => Ok(load_store(data_dir)?.appimages),
    }
}

fn check_one(data_dir: &Path, entry: &TrackedAppImage) -> Value {
    let info = match inspect_appimage(Path::new(&entry.path)) {
        Ok(info) => info,
        Err(err) => {
            return json!({ "path": entry.path, "status": "error", "error": err });
        }
    };
    let dir_writable = Path::new(&entry.path)
        .parent()
        .map(directory_writable)
        .unwrap_or(false);
    let Some(binding) = &entry.binding else {
        return json!({
            "path": entry.path,
            "status": "unbound",
            "current_version": info.version,
            "architecture": info.architecture,
            "directory_writable": dir_writable,
            "suggested_binding": suggested_binding(&info),
        });
    };
    let latest = match resolve_latest(data_dir, binding, &info.architecture) {
        Ok(latest) => latest,
        Err(err) => {
            return json!({
                "path": entry.path,
                "status": "error",
                "current_version": info.version,
                "binding": binding,
                "error": err,
            });
        }
    };
    let status = match (&latest.asset, &info.version, &latest.version) {
        (None, _, _) => "no_matching_asset",
        (Some(_), Some(current), Some(latest_version)) => {
            if getter_core::update::compare_versions(latest_version, current)
                == std::cmp::Ordering::Greater
            {
                "update_available"
            } else {
                "up_to_date"
            }
        }
        (Some(_), _, _) => "unknown_version",
    };
    json!({
        "path": entry.path,
        "status": status,
        "current_version": info.version,
        "current_version_source": info.version_source,
        "latest_version": latest.version,
        "architecture": info.architecture,
        "binding": binding,
        "asset": latest.asset.as_ref().map(|a| json!({
            "name": a.name,
            "url": a.url,
            "sha256": a.sha256,
        })),
        "directory_writable": dir_writable,
        "can_update": status == "update_available" && dir_writable,
    })
}

/// Checks one tracked AppImage, or all of them when `path` is `None`.
pub fn check_appimages(data_dir: &Path, path: Option<&str>) -> Result<Value, String> {
    let entries = targets(data_dir, path)?;
    Ok(json!({
        "results": entries.iter().map(|e| check_one(data_dir, e)).collect::<Vec<_>>(),
    }))
}

struct FileSink {
    file: File,
    info: HttpIntegrityHeaders,
}

impl RuntimeDownloadSink for FileSink {
    fn set_total_bytes(&mut self, _total_bytes: Option<u64>) -> Result<(), String> {
        Ok(())
    }
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.file.write_all(chunk).map_err(|e| e.to_string())
    }
    fn begin_response(&mut self, info: &RuntimeDownloadResponseInfo) -> Result<(), String> {
        self.info = HttpIntegrityHeaders {
            status: info.status,
            content_type: info.content_type.clone(),
            repr_digest: info.repr_digest.clone(),
            digest: info.digest.clone(),
            content_md5: info.content_md5.clone(),
        };
        Ok(())
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The `.zsync` URL for an update to `asset_url`: the `.zsync` file published
/// next to the selected asset, so it always describes exactly that asset.
fn zsync_url_for_update(asset_url: &str) -> Option<String> {
    crate::zsync_delta::sibling_zsync_url(asset_url)
}

/// Tries to update `target` with a zsync delta download, seeded by the
/// current file. Returns `None` when no zsync URL can be determined.
fn try_zsync_update(
    data_dir: &Path,
    target: &Path,
    asset_url: &str,
    expected_sha256: Option<&str>,
) -> Option<Result<Value, String>> {
    let zsync_url = zsync_url_for_update(asset_url)?;
    Some(zsync_download_and_replace(
        data_dir,
        &zsync_url,
        expected_sha256,
        target,
    ))
}

/// Delta-downloads the new AppImage next to `target`, verifies it, and
/// atomically replaces `target`, keeping its mode.
fn zsync_download_and_replace(
    data_dir: &Path,
    zsync_url: &str,
    expected_sha256: Option<&str>,
    target: &Path,
) -> Result<Value, String> {
    let dir = target
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", target.display()))?;
    let original_permissions = fs::metadata(target)
        .map_err(|e| format!("cannot stat {}: {e}", target.display()))?
        .permissions();
    let staged = dir.join(format!(
        ".{}.upgradeall-{}-{}.zsync-part",
        target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "appimage".to_owned()),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let delta = crate::zsync_delta::delta_download(data_dir, zsync_url, Some(target), &staged)?;
        let verified = verify_downloaded_file(
            &staged,
            "download.AppImage",
            &HttpIntegrityHeaders::default(),
            expected_sha256,
        )?;
        read_elf_layout(&staged).map_err(|e| format!("downloaded file rejected: {e}"))?;
        #[cfg(unix)]
        let permissions =
            fs::Permissions::from_mode((original_permissions.mode() | 0o100) & 0o7777);
        #[cfg(not(unix))]
        let permissions = original_permissions.clone();
        #[cfg(unix)]
        let mode_text = format!("{:o}", permissions.mode() & 0o7777);
        #[cfg(not(unix))]
        let mode_text = String::new();
        fs::set_permissions(&staged, permissions)
            .map_err(|e| format!("cannot set permissions on {}: {e}", staged.display()))?;
        fs::rename(&staged, target)
            .map_err(|e| format!("cannot replace {}: {e}", target.display()))?;
        if let Ok(dir_file) = File::open(dir) {
            let _ = dir_file.sync_all();
        }
        Ok(json!({
            "size_bytes": verified.size_bytes,
            "sha256": verified.sha256,
            "mode": mode_text,
            "method": "zsync",
            "zsync_url": zsync_url,
            "delta_downloaded_bytes": delta.downloaded_bytes,
        }))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

/// Downloads `url` and atomically replaces `target`, keeping its mode.
fn download_and_replace(
    transport: &dyn RuntimeDownloadTransport,
    url: &str,
    expected_sha256: Option<&str>,
    target: &Path,
) -> Result<Value, String> {
    let dir = target
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", target.display()))?;
    let original_permissions = fs::metadata(target)
        .map_err(|e| format!("cannot stat {}: {e}", target.display()))?
        .permissions();
    let tmp = dir.join(format!(
        ".{}.upgradeall-{}-{}.part",
        target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "appimage".to_owned()),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        let mut sink = FileSink {
            file,
            info: HttpIntegrityHeaders::default(),
        };
        let response = transport
            .fetch_resumable(&RuntimeDownloadTransportRequest { url }, None, &mut sink)
            .map_err(|e| e.to_string())?;
        if sink.info.status == 0 {
            sink.info.status = response.status;
        }
        sink.file.sync_all().map_err(|e| e.to_string())?;
        drop(sink.file);
        let verified =
            verify_downloaded_file(&tmp, "download.AppImage", &sink.info, expected_sha256)?;
        // The replacement must itself be a readable type-2 AppImage.
        read_elf_layout(&tmp).map_err(|e| format!("downloaded file rejected: {e}"))?;
        #[cfg(unix)]
        let permissions =
            fs::Permissions::from_mode((original_permissions.mode() | 0o100) & 0o7777);
        #[cfg(not(unix))]
        let permissions = original_permissions.clone();
        #[cfg(unix)]
        let mode_text = format!("{:o}", permissions.mode() & 0o7777);
        #[cfg(not(unix))]
        let mode_text = String::new();
        fs::set_permissions(&tmp, permissions)
            .map_err(|e| format!("cannot set permissions on {}: {e}", tmp.display()))?;
        fs::rename(&tmp, target)
            .map_err(|e| format!("cannot replace {}: {e}", target.display()))?;
        if let Ok(dir_file) = File::open(dir) {
            let _ = dir_file.sync_all();
        }
        Ok(json!({
            "size_bytes": verified.size_bytes,
            "sha256": verified.sha256,
            "mode": mode_text,
        }))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn update_one(
    data_dir: &Path,
    entry: &TrackedAppImage,
    transport: &dyn RuntimeDownloadTransport,
    force: bool,
) -> Value {
    let check = check_one(data_dir, entry);
    let status = check["status"].as_str().unwrap_or("error").to_owned();
    let eligible = status == "update_available"
        || (force && matches!(status.as_str(), "up_to_date" | "unknown_version"));
    if !eligible {
        let mut out = check;
        out["updated"] = json!(false);
        return out;
    }
    if check["directory_writable"] != json!(true) {
        let mut out = check;
        out["updated"] = json!(false);
        out["reason"] = json!("directory_not_writable");
        out["message"] = json!(
            "An update is available, but the folder containing this AppImage is not writable. Move it to a folder you own to update it."
        );
        return out;
    }
    let Some(url) = check["asset"]["url"].as_str().map(str::to_owned) else {
        let mut out = check;
        out["updated"] = json!(false);
        return out;
    };
    let sha = check["asset"]["sha256"].as_str().map(str::to_owned);
    let target = Path::new(&entry.path);
    let delta = try_zsync_update(data_dir, target, &url, sha.as_deref());
    let outcome = match delta {
        Some(Ok(download)) => Ok(download),
        Some(Err(err)) => {
            // Delta update failed (no .zsync file, server without range
            // support, verification failure, ...): use the full download.
            download_and_replace(transport, &url, sha.as_deref(), target).map(|mut download| {
                download["delta_error"] = json!(err);
                download
            })
        }
        None => download_and_replace(transport, &url, sha.as_deref(), target),
    };
    match outcome {
        Ok(download) => {
            let after = inspect_appimage(Path::new(&entry.path)).ok();
            json!({
                "path": entry.path,
                "status": "updated",
                "updated": true,
                "previous_version": check["current_version"],
                "current_version": after.as_ref().and_then(|a| a.version.clone()),
                "latest_version": check["latest_version"],
                "download": download,
                "appimage": after,
            })
        }
        Err(err) => json!({
            "path": entry.path,
            "status": "error",
            "updated": false,
            "current_version": check["current_version"],
            "latest_version": check["latest_version"],
            "error": err,
        }),
    }
}

/// Updates one tracked AppImage (or all) by replacing the file in place.
pub fn update_appimages(data_dir: &Path, path: Option<&str>, force: bool) -> Result<Value, String> {
    let entries = targets(data_dir, path)?;
    let transport = UreqRuntimeDownloadTransport::with_data_dir(data_dir);
    Ok(json!({
        "results": entries
            .iter()
            .map(|e| update_one(data_dir, e, &transport, force))
            .collect::<Vec<_>>(),
    }))
}

// ---------------------------------------------------------------------------
// JSON-RPC
// ---------------------------------------------------------------------------

fn rpc_ok(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
        .to_string()
}

fn param_str<'a>(params: &'a Value, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn param_binding(params: &Value) -> Result<Option<AppImageBinding>, String> {
    match params.get("binding") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let binding: AppImageBinding = serde_json::from_value(value.clone())
                .map_err(|e| format!("invalid binding: {e}"))?;
            validate_binding(&binding)?;
            Ok(Some(binding))
        }
    }
}

/// Handles `appimage.*` JSON-RPC methods.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_err(Value::Null, -32700, "invalid JSON");
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let path = param_str(&params, "path");
    let required_path = || path.ok_or_else(|| "missing required param 'path'".to_owned());

    let outcome: Result<Value, (i64, String)> = (|| match method {
        "appimage.inspect" => {
            let path = required_path().map_err(|e| (-32602, e))?;
            let info = inspect_appimage(Path::new(path)).map_err(|e| (-32000, e))?;
            let suggested = suggested_binding(&info);
            let mut v = serde_json::to_value(&info).map_err(|e| (-32000, e.to_string()))?;
            v["suggested_binding"] = json!(suggested);
            v["provider_id"] = json!(APPIMAGE_PROVIDER_ID);
            v["platforms"] = json!(APPIMAGE_PLATFORMS);
            Ok(v)
        }
        "appimage.scan" => {
            let dirs: Vec<PathBuf> = match params.get("dirs").and_then(Value::as_array) {
                Some(list) => list
                    .iter()
                    .filter_map(Value::as_str)
                    .map(PathBuf::from)
                    .collect(),
                None => default_scan_dirs(),
            };
            let tracked: Vec<String> = load_store(data_dir)
                .map_err(|e| (-32000, e))?
                .appimages
                .into_iter()
                .map(|t| t.path)
                .collect();
            let found: Vec<Value> = scan_dirs(&dirs)
                .into_iter()
                .map(|info| {
                    let suggested = suggested_binding(&info);
                    let mut v = serde_json::to_value(&info).unwrap_or_else(|_| json!({}));
                    v["tracked"] = json!(tracked.contains(&info.path));
                    v["suggested_binding"] = json!(suggested);
                    v
                })
                .collect();
            Ok(json!({
                "dirs": dirs.iter().map(|d| d.to_string_lossy()).collect::<Vec<_>>(),
                "appimages": found,
            }))
        }
        "appimage.list" => list_appimages(data_dir).map_err(|e| (-32000, e)),
        "appimage.add" => {
            let path = required_path().map_err(|e| (-32602, e))?;
            let binding = param_binding(&params).map_err(|e| (-32602, e))?;
            add_appimage(data_dir, path, binding).map_err(|e| (-32000, e))
        }
        "appimage.remove" => {
            let path = required_path().map_err(|e| (-32602, e))?;
            remove_appimage(data_dir, path).map_err(|e| (-32000, e))
        }
        "appimage.bind" => {
            let path = required_path().map_err(|e| (-32602, e))?;
            let binding = param_binding(&params).map_err(|e| (-32602, e))?;
            bind_appimage(data_dir, path, binding).map_err(|e| (-32000, e))
        }
        "appimage.check" => check_appimages(data_dir, path).map_err(|e| (-32000, e)),
        "appimage.update" => {
            let force = params
                .get("force")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            update_appimages(data_dir, path, force).map_err(|e| (-32000, e))
        }
        _ => Err((-32601, format!("method '{method}' not found"))),
    })();
    match outcome {
        Ok(value) => rpc_ok(id, value),
        Err((code, message)) => rpc_err(id, code, message),
    }
}
