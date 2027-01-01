//! Connects installed package inventories to rootless candidate-version sources.
use super::archive::{decompress_auto, visit_tar_entries};
use super::version::is_newer_version;
use super::{appman, flatpak, freebsd_pkg, SystemPackageManager, SystemPackageRecord};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

fn children(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .map(|es| es.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    out.sort();
    out
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn safe_component(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
}

type HttpCache = BTreeMap<String, (Instant, Option<Arc<Vec<u8>>>)>;

fn cached_small(url: &str, cache: bool) -> Option<Arc<Vec<u8>>> {
    static CACHE: OnceLock<Mutex<HttpCache>> = OnceLock::new();
    let store = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if cache {
        if let Ok(guard) = store.lock() {
            if let Some((at, value)) = guard.get(url) {
                if at.elapsed() < Duration::from_secs(600) {
                    return value.clone();
                }
            }
        }
    }
    let agent = crate::http_agent::getter_http_agent(Some(Duration::from_secs(if cache {
        12
    } else {
        60
    })));
    let mut req = agent
        .get(url)
        .header("User-Agent", "getter-system-packages");
    if url.starts_with("https://api.snapcraft.io/") {
        req = req.header("Snap-Device-Series", "16");
    }
    let value = req.call().ok().and_then(|mut resp| {
        let mut out = Vec::new();
        let limit = if cache {
            8 * 1024 * 1024
        } else {
            256 * 1024 * 1024
        };
        resp.body_mut()
            .as_reader()
            .take(limit + 1)
            .read_to_end(&mut out)
            .ok()?;
        (out.len() as u64 <= limit).then_some(Arc::new(out))
    });
    if cache {
        if let Ok(mut guard) = store.lock() {
            if guard.len() > 512 {
                guard.clear();
            }
            guard.insert(url.to_owned(), (Instant::now(), value.clone()));
        }
    }
    value
}

fn get_text(url: &str) -> Option<String> {
    cached_small(url, true).map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn get_json(url: &str) -> Option<Value> {
    serde_json::from_str(&get_text(url)?).ok()
}

fn set_candidate(pkg: &mut SystemPackageRecord, candidate: &str) {
    pkg.update_available = is_newer_version(&pkg.version, candidate);
    pkg.candidate_version = Some(candidate.to_owned());
}

fn parallel<F: Fn(&mut SystemPackageRecord) + Sync>(pkgs: &mut [SystemPackageRecord], f: F) {
    if pkgs.is_empty() {
        return;
    }
    let size = pkgs.len().div_ceil(8);
    std::thread::scope(|scope| {
        for chunk in pkgs.chunks_mut(size) {
            let f = &f;
            scope.spawn(move || {
                for p in chunk {
                    f(p);
                }
            });
        }
    });
}

/// A repository candidate for an RPM package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmCandidate {
    pub version: String,
    pub arch: String,
}

pub type RpmCandidates = BTreeMap<String, Vec<RpmCandidate>>;

fn rpm_evr(epoch: &str, version: &str, release: &str) -> String {
    let base = if release.is_empty() {
        version.to_owned()
    } else {
        format!("{version}-{release}")
    };
    match epoch.parse::<u64>() {
        Ok(e) if e > 0 => format!("{e}:{base}"),
        _ => base,
    }
}

fn add_rpm(
    out: &mut RpmCandidates,
    name: String,
    arch: String,
    version: String,
    wanted: &BTreeSet<String>,
) {
    if !wanted.is_empty() && !wanted.contains(&name) {
        return;
    }
    out.entry(name)
        .or_default()
        .push(RpmCandidate { version, arch });
}

/// Reads a DNF/YUM/Zypper primary database.
pub fn read_rpm_primary_sqlite(
    path: &Path,
    wanted: &BTreeSet<String>,
) -> Result<RpmCandidates, String> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare("SELECT name, arch, CAST(epoch AS TEXT), version, release FROM packages")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut out = RpmCandidates::new();
    for row in rows {
        let (name, arch, epoch, ver, rel) = row.map_err(|e| e.to_string())?;
        add_rpm(&mut out, name, arch, rpm_evr(&epoch, &ver, &rel), wanted);
    }
    Ok(out)
}

/// Parses RPM repository primary.xml or its decompressed SQLite equivalent.
pub fn parse_rpm_primary(bytes: &[u8], wanted: &BTreeSet<String>) -> Result<RpmCandidates, String> {
    let raw = if bytes.starts_with(b"SQLite format 3\0") {
        bytes.to_vec()
    } else {
        decompress_auto(bytes)?
    };
    if raw.starts_with(b"SQLite format 3\0") {
        let mut tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut tmp, &raw).map_err(|e| e.to_string())?;
        return read_rpm_primary_sqlite(tmp.path(), wanted);
    }
    let text = std::str::from_utf8(&raw).map_err(|e| e.to_string())?;
    let mut out = RpmCandidates::new();
    // Parse individual packages to avoid building a DOM for a repository-wide XML file.
    let mut rest = text;
    let mut found = false;
    while let Some(start) = rest.find("<package") {
        rest = &rest[start..];
        let Some(end) = rest.find("</package>") else {
            return Err("truncated RPM primary metadata".to_owned());
        };
        let end = end + "</package>".len();
        let chunk = &rest[..end];
        rest = &rest[end..];
        found = true;
        let doc = roxmltree::Document::parse(chunk).map_err(|e| e.to_string())?;
        let root = doc.root_element();
        let child = |tag: &str| {
            root.children()
                .find(|n| n.is_element() && n.tag_name().name() == tag)
        };
        let Some(name) = child("name").and_then(|n| n.text()) else {
            continue;
        };
        let arch = child("arch").and_then(|n| n.text()).unwrap_or("");
        if let Some(v) = child("version") {
            if let Some(ver) = v.attribute("ver") {
                add_rpm(
                    &mut out,
                    name.to_owned(),
                    arch.to_owned(),
                    rpm_evr(
                        v.attribute("epoch").unwrap_or("0"),
                        ver,
                        v.attribute("rel").unwrap_or(""),
                    ),
                    wanted,
                );
            }
        }
    }
    if !found && !text.contains("<metadata") {
        return Err("invalid RPM primary metadata".to_owned());
    }
    Ok(out)
}

fn merge_rpm(into: &mut RpmCandidates, from: RpmCandidates) {
    for (name, vals) in from {
        into.entry(name).or_default().extend(vals);
    }
}

fn scan_rpm_dir(dir: &Path, depth: usize, wanted: &BTreeSet<String>, out: &mut RpmCandidates) {
    if depth > 5 {
        return;
    }
    let entries = children(dir);
    let name_of = |p: &PathBuf| {
        p.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned()
    };
    let dbs: Vec<PathBuf> = entries
        .iter()
        .filter(|p| p.is_file() && name_of(p).contains("primary.sqlite"))
        .cloned()
        .collect();
    let mut loaded_db = false;
    // Prefer the most recently modified metadata when a cache retains old copies.
    let modified = |p: &PathBuf| fs::metadata(p).and_then(|m| m.modified()).ok();
    let mut dbs = dbs;
    dbs.sort_by_key(|p| std::cmp::Reverse(modified(p)));
    for p in dbs {
        let parsed = if name_of(&p).ends_with("primary.sqlite") {
            read_rpm_primary_sqlite(&p, wanted)
        } else {
            fs::read(&p)
                .map_err(|e| e.to_string())
                .and_then(|b| parse_rpm_primary(&b, wanted))
        };
        if let Ok(c) = parsed {
            merge_rpm(out, c);
            loaded_db = true;
            break;
        }
    }
    if !loaded_db {
        let mut xml: Vec<PathBuf> = entries
            .iter()
            .filter(|p| {
                p.is_file() && name_of(p).contains("primary.xml") && !name_of(p).ends_with(".zck")
            })
            .cloned()
            .collect();
        xml.sort_by_key(|p| std::cmp::Reverse(modified(p)));
        for p in xml {
            if let Some(c) = fs::read(p)
                .ok()
                .and_then(|b| parse_rpm_primary(&b, wanted).ok())
            {
                merge_rpm(out, c);
                break;
            }
        }
    }
    for p in entries {
        // Do not follow directory symlinks (DNF creates aliases to caches).
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
            scan_rpm_dir(&p, depth + 1, wanted, out);
        }
    }
}

/// Reads cached RPM repository metadata from the given cache roots.
pub fn read_rpm_caches(roots: &[PathBuf], wanted: &BTreeSet<String>) -> RpmCandidates {
    let mut out = RpmCandidates::new();
    let mut seen = BTreeSet::new();
    for root in roots {
        let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if seen.insert(canonical.clone()) {
            scan_rpm_dir(&canonical, 0, wanted, &mut out);
        }
    }
    out
}

/// Applies RPM candidates matching each installed package's architecture.
pub fn apply_rpm_candidates(pkgs: &mut [SystemPackageRecord], candidates: &RpmCandidates) {
    for pkg in pkgs {
        let Some(list) = candidates.get(&pkg.name) else {
            continue;
        };
        let mut best: Option<&str> = None;
        for c in list {
            let compatible = pkg
                .architecture
                .as_deref()
                .is_none_or(|a| a == c.arch || c.arch == "noarch" || c.arch.is_empty());
            if compatible && best.is_none_or(|b| is_newer_version(b, &c.version)) {
                best = Some(&c.version);
            }
        }
        if let Some(v) = best {
            set_candidate(pkg, v);
        }
    }
}

fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86" => "i686",
        other => other,
    }
}

fn remote_rpm_repo(base: &str, wanted: &BTreeSet<String>) -> Option<RpmCandidates> {
    let base = base.trim_end_matches('/');
    let index = cached_small(&format!("{base}/repodata/repomd.xml"), false)?;
    let text = std::str::from_utf8(&index).ok()?;
    let doc = roxmltree::Document::parse(text).ok()?;
    for kind in ["primary_db", "primary"] {
        let location = doc
            .descendants()
            .find(|n| n.has_tag_name("data") && n.attribute("type") == Some(kind))
            .and_then(|n| n.children().find(|c| c.has_tag_name("location")));
        if let Some(loc) = location {
            let Some(href) = loc.attribute("href") else {
                continue;
            };
            let root = loc
                .attributes()
                .find(|a| a.name() == "base")
                .map(|a| a.value())
                .unwrap_or(base);
            if let Some(bytes) =
                cached_small(&format!("{}/{href}", root.trim_end_matches('/')), false)
            {
                if let Ok(parsed) = parse_rpm_primary(&bytes, wanted) {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

fn metalink_repo(url: &str) -> Option<String> {
    let text = get_text(url)?;
    let doc = roxmltree::Document::parse(&text).ok()?;
    doc.descendants()
        .filter(|n| n.has_tag_name("url"))
        .filter_map(|n| n.text())
        .find_map(|u| {
            let u = u.trim();
            u.strip_suffix("/repodata/repomd.xml")
                .filter(|base| base.starts_with("https://") || base.starts_with("http://"))
                .map(str::to_owned)
        })
}

fn configured_rpm_repos() -> Vec<String> {
    let os = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut vars = BTreeMap::new();
    for line in os.lines() {
        if let Some((k, v)) = line.split_once('=') {
            vars.insert(
                k.to_owned(),
                v.trim_matches('"').trim_matches('\'').to_owned(),
            );
        }
    }
    let release = vars.get("VERSION_ID").cloned().unwrap_or_default();
    let arch = host_arch();
    let expand = |s: &str| {
        let mut s = s.to_owned();
        for (k, v) in [
            ("releasever_major", release.split('.').next().unwrap_or("")),
            ("releasever", release.as_str()),
            ("basearch", arch),
            ("arch", arch),
        ] {
            s = s
                .replace(&["$", "{", k, "}"].concat(), v)
                .replace(&format!("${k}"), v);
        }
        s
    };
    let mut files = children(Path::new("/etc/yum.repos.d"));
    files.extend(children(Path::new("/etc/zypp/repos.d")));
    let mut repos: Vec<BTreeMap<String, String>> = Vec::new();
    for f in files {
        if f.extension().and_then(|e| e.to_str()) != Some("repo") {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        let mut active = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') && line.ends_with(']') {
                repos.push(BTreeMap::new());
                active = true;
            } else if active && !line.starts_with('#') {
                if let Some((k, v)) = line.split_once('=') {
                    if let Some(repo) = repos.last_mut() {
                        repo.insert(k.trim().to_owned(), v.trim().to_owned());
                    }
                }
            }
        }
    }
    let mut urls = BTreeSet::new();
    for repo in repos {
        if matches!(
            repo.get("enabled").map(String::as_str),
            Some("0" | "false" | "no" | "off")
        ) {
            continue;
        }
        let base = repo
            .get("baseurl")
            .or_else(|| repo.get("url"))
            .and_then(|s| s.split_whitespace().next())
            .map(expand)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"));
        if let Some(base) = base {
            urls.insert(base);
        } else if let Some(m) = repo.get("metalink").or_else(|| repo.get("mirrorlist")) {
            let m = expand(m);
            if let Some(base) = metalink_repo(&m) {
                urls.insert(base);
            } else if let Some(list) = get_text(&m) {
                if let Some(line) = list
                    .lines()
                    .map(str::trim)
                    .find(|l| l.starts_with("https://"))
                {
                    urls.insert(line.to_owned());
                }
            }
        }
    }
    urls.into_iter().collect()
}

fn update_rpm(pkgs: &mut [SystemPackageRecord]) {
    let wanted: BTreeSet<String> = pkgs.iter().map(|p| p.name.clone()).collect();
    let mut roots: Vec<PathBuf> = [
        "/var/cache/libdnf5",
        "/var/cache/dnf",
        "/var/cache/yum",
        "/var/cache/zypp/raw",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Some(h) = home() {
        let cache = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| h.join(".cache"));
        roots.extend([cache.join("libdnf5"), cache.join("dnf"), cache.join("zypp")]);
    }
    let mut candidates = read_rpm_caches(&roots, &wanted);
    if candidates.is_empty() {
        for repo in configured_rpm_repos() {
            if let Some(c) = remote_rpm_repo(&repo, &wanted) {
                merge_rpm(&mut candidates, c);
            }
        }
    }
    apply_rpm_candidates(pkgs, &candidates);
}

/// Extracts a version from AppMan/AM's version marker, which commonly stores
/// the full release download URL.
pub fn normalize_appman_version(value: &str) -> String {
    let value = value.trim();
    if !(value.starts_with("https://") || value.starts_with("http://")) {
        return value.to_owned();
    }
    let clean = value.split(['?', '#']).next().unwrap_or(value);
    for marker in ["/releases/download/", "/-/archive/", "/archive/refs/tags/"] {
        if let Some((_, tail)) = clean.split_once(marker) {
            if let Some(tag) = tail.split('/').next().filter(|s| !s.is_empty()) {
                return strip_v(tag).to_owned();
            }
        }
    }
    let filename = clean.rsplit('/').next().unwrap_or(clean);
    let re =
        regex::Regex::new(r"(?:^|[^0-9])([0-9]+(?:\.[0-9]+)+(?:[-_](?:alpha|beta|rc)[0-9.]*)?)")
            .expect("static version regex");
    re.captures(filename)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| value.to_owned())
}

fn strip_v(v: &str) -> &str {
    let b = v.as_bytes();
    if b.len() > 1 && (b[0] == b'v' || b[0] == b'V') && b[1].is_ascii_digit() {
        &v[1..]
    } else {
        v
    }
}

/// Static upstream source declared by an AM updater script. Scripts are never executed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManSource {
    pub forge: String,
    pub repo: String,
}

pub fn parse_appman_source(script: &str) -> Option<AppManSource> {
    let re = regex::Regex::new(
        r#"https://(api\.github\.com/repos/|github\.com/|gitlab\.com/api/v4/projects/|gitlab\.com/|codeberg\.org/api/v1/repos/|codeberg\.org/)([A-Za-z0-9_.-]+(?:/|%2[Ff])[A-Za-z0-9_.-]+)"#,
    )
    .expect("static source regex");
    for line in script
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
    {
        if let Some(c) = re.captures(line) {
            let host = &c[1];
            let forge = if host.contains("gitlab") {
                "gitlab"
            } else if host.contains("codeberg") {
                "codeberg"
            } else {
                "github"
            };
            let repo = c[2].replace("%2F", "/").replace("%2f", "/");
            return Some(AppManSource {
                forge: forge.to_owned(),
                repo: repo.trim_end_matches(".git").to_owned(),
            });
        }
    }
    for line in script
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
    {
        for token in line.split_whitespace() {
            if let Some((key, val)) = token.split_once('=') {
                if matches!(key, "SITE" | "SITE2") {
                    let val = val.trim_matches(['"', '\'']);
                    if let Some((a, b)) = val.split_once('/') {
                        if safe_component(a) && safe_component(b) {
                            return Some(AppManSource {
                                forge: "github".to_owned(),
                                repo: val.to_owned(),
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

fn latest_appman_version(source: &AppManSource) -> Option<String> {
    let repo = &source.repo;
    let (latest, list) = match source.forge.as_str() {
        "gitlab" => {
            let encoded = repo.replace('/', "%2F");
            let u = format!("https://gitlab.com/api/v4/projects/{encoded}/releases?per_page=1");
            (u.clone(), u)
        }
        "codeberg" => (
            format!("https://codeberg.org/api/v1/repos/{repo}/releases/latest"),
            format!("https://codeberg.org/api/v1/repos/{repo}/releases?limit=1"),
        ),
        _ => (
            format!("https://api.github.com/repos/{repo}/releases/latest"),
            format!("https://api.github.com/repos/{repo}/releases?per_page=1"),
        ),
    };
    let data = if source.forge == "gitlab" {
        get_json(&list)?
    } else {
        get_json(&latest).or_else(|| get_json(&list))?
    };
    let release = if let Some(arr) = data.as_array() {
        arr.first()?
    } else {
        &data
    };
    release
        .get("tag_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| strip_v(s).to_owned())
}

fn am_arch() -> &'static str {
    std::env::consts::ARCH
}

fn update_appman(pkgs: &mut [SystemPackageRecord]) {
    let mut catalog = BTreeMap::new();
    let mut roots = Vec::new();
    if let Some(h) = home() {
        roots.push(h.join(".local/share/AM"));
        roots.push(h.join(".cache/appman"));
        roots.push(h.join(".cache/AM"));
    }
    for env in ["XDG_DATA_HOME", "XDG_CACHE_HOME"] {
        if let Some(p) = std::env::var_os(env) {
            roots.push(PathBuf::from(&p).join("AM"));
            roots.push(PathBuf::from(p).join("appman"));
        }
    }
    roots.push(PathBuf::from("/usr/lib/am"));
    for dir in appman::resolve_appman_dirs() {
        roots.push(dir.0);
    }
    for root in roots {
        for p in children(&root) {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_file()
                && (name.ends_with("-apps")
                    || name.ends_with("-appimages")
                    || name.ends_with("-portable"))
            {
                if let Ok(text) = fs::read_to_string(&p) {
                    catalog.extend(appman::parse_portable_linux_apps_list(&text));
                }
            }
        }
    }
    let base = "https://raw.githubusercontent.com/ivan-hc/AM/main/programs";
    if catalog.is_empty() {
        if let Some(text) = get_text(&format!("{base}/{}-apps", am_arch())) {
            catalog = appman::parse_portable_linux_apps_list(&text);
        }
    }
    let catalog = &catalog;
    parallel(pkgs, |pkg| {
        if let Some(entry) = catalog.get(&pkg.name) {
            pkg.description = Some(entry.description.clone());
        }
        let mut source = pkg.origin.as_deref().and_then(parse_appman_source);
        if source.is_none() && safe_component(&pkg.name) {
            let remote = format!("{base}/{}/{}", am_arch(), pkg.name);
            if let Some(script) = get_text(&remote) {
                source = parse_appman_source(&script);
            }
        }
        if let Some(candidate) = source.as_ref().and_then(latest_appman_version) {
            set_candidate(pkg, &candidate);
        }
    });
}

fn update_flatpak(pkgs: &mut [SystemPackageRecord]) {
    parallel(pkgs, |pkg| {
        if !safe_component(&pkg.name) {
            return;
        }
        if pkg
            .repository
            .as_deref()
            .is_some_and(|r| !matches!(r, "flathub" | "flathub-beta" | "flathub-stable"))
        {
            return;
        }
        let url = format!("{}/{}", flatpak::DEFAULT_FLATHUB_APPSTREAM_URL, pkg.name);
        if let Some(json) = get_text(&url) {
            if let Ok(Some(latest)) = flatpak::parse_flathub_appstream_latest_version(&json) {
                flatpak::apply_flathub_candidate(pkg, &latest);
                if let Ok(v) = serde_json::from_str::<Value>(&json) {
                    if pkg.description.is_none() {
                        pkg.description =
                            v.get("summary").and_then(Value::as_str).map(str::to_owned);
                    }
                }
            }
        }
    });
}

/// Reads public Snap manifests when snapd's state.json is restricted to root.
pub fn read_mounted_snaps(roots: &[PathBuf]) -> Result<Vec<SystemPackageRecord>, String> {
    let mut out: BTreeMap<String, SystemPackageRecord> = BTreeMap::new();
    for root in roots {
        for dir in children(root) {
            let current = dir.join("current");
            let Ok(text) = fs::read_to_string(current.join("meta/snap.yaml")) else {
                continue;
            };
            let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let field = |key: &str| {
                text.lines().find_map(|line| {
                    let v = line.strip_prefix(key)?.strip_prefix(':')?;
                    let v = v.trim().trim_matches(['"', '\'']);
                    (!v.is_empty()).then(|| v.to_owned())
                })
            };
            let revision = fs::read_link(&current)
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
            out.entry(name.to_owned())
                .or_insert_with(|| SystemPackageRecord {
                    manager: SystemPackageManager::Snap,
                    name: name.to_owned(),
                    version: field("version").unwrap_or_else(|| "unknown".to_owned()),
                    candidate_version: None,
                    architecture: None,
                    origin: revision.map(|r| format!("rev:{r}")),
                    description: field("summary"),
                    repository: None,
                    installed_size: None,
                    install_scope: super::InstallScope::System,
                    installed: true,
                    update_available: false,
                });
        }
    }
    Ok(out.into_values().collect())
}

pub fn snap_mount_dirs() -> Vec<PathBuf> {
    vec![PathBuf::from("/snap"), PathBuf::from("/var/lib/snapd/snap")]
}

/// Applies the matching channel and architecture from Snapcraft's v2 info API.
pub fn apply_snap_info(pkg: &mut SystemPackageRecord, info: &Value, architecture: &str) {
    let tracked = pkg.repository.as_deref().unwrap_or("latest/stable");
    let (track, risk) = tracked.split_once('/').unwrap_or((
        if matches!(tracked, "stable" | "candidate" | "beta" | "edge") {
            "latest"
        } else {
            tracked
        },
        if matches!(tracked, "stable" | "candidate" | "beta" | "edge") {
            tracked
        } else {
            "stable"
        },
    ));
    let risk = risk.split('/').next().unwrap_or(risk);
    let Some(channels) = info.get("channel-map").and_then(Value::as_array) else {
        return;
    };
    let candidate = channels.iter().find(|entry| {
        let c = &entry["channel"];
        let a = c["architecture"].as_str().unwrap_or("");
        c["track"].as_str() == Some(track)
            && c["risk"].as_str() == Some(risk)
            && c.get("branch")
                .and_then(Value::as_str)
                .is_none_or(|b| b.is_empty())
            && (a == architecture || a == "all")
    });
    if let Some(c) = candidate {
        if let Some(version) = c["version"].as_str() {
            set_candidate(pkg, version);
            let installed_rev = pkg
                .origin
                .as_deref()
                .and_then(|s| s.strip_prefix("rev:"))
                .and_then(|s| s.parse::<u64>().ok());
            if let (Some(installed), Some(next)) = (installed_rev, c["revision"].as_u64()) {
                pkg.update_available = next > installed;
            }
        }
    }
    if pkg.description.is_none() {
        pkg.description = info["snap"]["summary"].as_str().map(str::to_owned);
    }
}

fn update_snap(pkgs: &mut [SystemPackageRecord]) {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "armhf",
        "x86" => "i386",
        "powerpc64" => "ppc64el",
        other => other,
    };
    parallel(pkgs, |pkg| {
        if safe_component(&pkg.name) {
            let url = format!(
                "https://api.snapcraft.io/v2/snaps/info/{}?fields=version,revision,summary",
                pkg.name
            );
            if let Some(info) = get_json(&url) {
                apply_snap_info(pkg, &info, arch);
            }
        }
    });
}

/// Extracts a literal package version from a nixpkgs package.nix expression.
pub fn parse_nix_package_version(text: &str, package: &str) -> Option<String> {
    let re = regex::Regex::new(r#"(?m)^\s*(pname|version)\s*=\s*"([^"$]*)"\s*;"#)
        .expect("static Nix regex");
    let mut first = None;
    let mut current_name: Option<String> = None;
    for c in re.captures_iter(text) {
        match &c[1] {
            "pname" => current_name = Some(c[2].to_owned()),
            "version" => {
                if current_name.as_deref() == Some(package) {
                    return Some(c[2].to_owned());
                }
                if first.is_none() {
                    first = Some(c[2].to_owned());
                }
            }
            _ => {}
        }
    }
    first
}

fn nix_branch(pkg: &SystemPackageRecord) -> String {
    let Some(url) = pkg.repository.as_deref() else {
        return "nixpkgs-unstable".to_owned();
    };
    let branch = url
        .strip_prefix("flake:nixpkgs/")
        .or_else(|| url.strip_prefix("github:NixOS/nixpkgs/"));
    branch
        .map(|b| b.split('?').next().unwrap_or(b))
        .filter(|b| safe_component(b))
        .unwrap_or("nixpkgs-unstable")
        .to_owned()
}

fn update_nix(pkgs: &mut [SystemPackageRecord]) {
    let mut local = Vec::new();
    if let Some(h) = home() {
        local.push(h.join(".nix-defexpr/channels/nixpkgs"));
    }
    local.push(PathBuf::from(
        "/nix/var/nix/profiles/per-user/root/channels/nixpkgs",
    ));
    let local = &local;
    parallel(pkgs, |pkg| {
        // Only follow nixpkgs; custom flakes and pinned arbitrary sources may use different names.
        if pkg.repository.as_deref().is_some_and(|u| {
            !(u == "flake:nixpkgs"
                || u.starts_with("flake:nixpkgs/")
                || u.starts_with("github:NixOS/nixpkgs"))
        }) {
            return;
        }
        let attr = pkg
            .origin
            .as_deref()
            .and_then(|a| a.rsplit('.').next())
            .unwrap_or(&pkg.name)
            .to_owned();
        if !safe_component(&attr) || attr.len() < 2 {
            return;
        }
        let prefix = &attr[..2];
        let relative = format!("pkgs/by-name/{prefix}/{attr}/package.nix");
        let branch = nix_branch(pkg);
        let remote = format!("https://raw.githubusercontent.com/NixOS/nixpkgs/{branch}/{relative}");
        let text = get_text(&remote).or_else(|| {
            local
                .iter()
                .find_map(|root| fs::read_to_string(root.join(&relative)).ok())
        });
        if let Some(v) = text.and_then(|t| parse_nix_package_version(&t, &attr)) {
            set_candidate(pkg, &v);
        }
    });
}

/// Reads FreeBSD pkg's cached remote repository catalogues and SQLite databases.
pub fn read_freebsd_cached_candidates(
    db_dir: &Path,
    extra_dirs: &[PathBuf],
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut dirs = vec![db_dir.to_path_buf()];
    dirs.extend(extra_dirs.iter().cloned());
    dirs.extend(children(&db_dir.join("repos")));
    for dir in dirs {
        for p in children(&dir) {
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "local.sqlite" {
                continue;
            }
            let parsed = if (name == "db" && dir.parent().is_some_and(|d| d.ends_with("repos")))
                || (name.starts_with("repo-") && name.ends_with(".sqlite"))
            {
                read_freebsd_repo_db(&p).ok()
            } else if name == "packagesite.yaml" {
                fs::read(&p).ok().map(|b| {
                    freebsd_pkg::parse_freebsd_packagesite_yaml(&String::from_utf8_lossy(&b))
                })
            } else if name.starts_with("packagesite.") {
                fs::read(&p)
                    .ok()
                    .and_then(|b| freebsd_pkg::parse_freebsd_packagesite_archive(&b).ok())
            } else {
                None
            };
            if let Some(map) = parsed {
                merge_versions(&mut out, map);
            }
        }
    }
    out
}

fn merge_versions(into: &mut BTreeMap<String, String>, from: BTreeMap<String, String>) {
    for (name, version) in from {
        match into.get(&name) {
            Some(old) if !is_newer_version(old, &version) => {}
            _ => {
                into.insert(name, version);
            }
        }
    }
}

fn read_freebsd_repo_db(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare("SELECT name, version FROM packages")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| e.to_string())?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (n, v) = row.map_err(|e| e.to_string())?;
        out.insert(n, v);
    }
    Ok(out)
}

/// Merges a FreeBSD pkg UCL repository configuration into the repository map.
pub fn parse_freebsd_repo_config(text: &str, repos: &mut BTreeMap<String, (Option<String>, bool)>) {
    let Ok(block) = regex::Regex::new(r#"(?s)["']?([A-Za-z0-9_.-]+)["']?\s*[:=]?\s*\{([^{}]*)\}"#)
    else {
        return;
    };
    let url = regex::Regex::new(r#"(?:^|[\s,;{])url\s*[:=]\s*["']?([^"';,}\s]+)"#)
        .expect("static URL regex");
    let enabled = regex::Regex::new(r#"(?:^|[\s,;{])enabled\s*[:=]\s*["']?([A-Za-z0-9]+)"#)
        .expect("static enabled regex");
    let mut cleaned = String::new();
    for line in text.lines() {
        if !line.trim_start().starts_with('#') {
            cleaned.push_str(line);
            cleaned.push('\n');
        }
    }
    for c in block.captures_iter(&cleaned) {
        let entry = repos.entry(c[1].to_owned()).or_insert((None, true));
        if let Some(u) = url.captures(&c[2]) {
            entry.0 = Some(u[1].to_owned());
        }
        if let Some(e) = enabled.captures(&c[2]) {
            entry.1 = !matches!(
                e[1].to_ascii_lowercase().as_str(),
                "no" | "false" | "0" | "off"
            );
        }
    }
}

/// Derives the archive suffix for a packagesite download from meta.conf.
pub fn freebsd_packagesite_filename(meta: &str) -> String {
    let mut format = "tzst";
    let mut archive = "packagesite";
    for line in meta.lines().map(str::trim) {
        if let Some((k, v)) = line.split_once(['=', ':']) {
            let v = v
                .trim()
                .trim_end_matches([';', ','])
                .trim()
                .trim_matches(['"', '\'']);
            match k.trim() {
                "packing_format" => format = v,
                "manifests_archive" if safe_component(v) => archive = v,
                _ => {}
            }
        }
    }
    let suffix = match format {
        "tzst" => "zst",
        "txz" => "txz",
        "tbz" => "tbz",
        "tgz" => "tgz",
        "tar" => "tar",
        _ => "pkg",
    };
    format!("{archive}.{suffix}")
}

fn update_freebsd(pkgs: &mut [SystemPackageRecord]) {
    let mut candidates = read_freebsd_cached_candidates(
        Path::new("/var/db/pkg"),
        &[PathBuf::from("/var/cache/pkg")],
    );
    if candidates.is_empty() {
        let abi = pkgs
            .iter()
            .filter_map(|p| p.architecture.as_deref())
            .find(|a| a.starts_with("FreeBSD:") && !a.ends_with(":*"))
            .map(str::to_owned);
        if let Some(abi) = abi {
            let mut files = vec![PathBuf::from("/etc/pkg/FreeBSD.conf")];
            for dir in [
                "/usr/local/share/pkg/repos",
                "/etc/pkg/repos",
                "/usr/local/etc/pkg/repos",
            ] {
                files.extend(
                    children(Path::new(dir))
                        .into_iter()
                        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf")),
                );
            }
            let mut repos = BTreeMap::new();
            for f in files {
                if let Ok(text) = fs::read_to_string(f) {
                    parse_freebsd_repo_config(&text, &mut repos);
                }
            }
            if repos.is_empty() {
                repos.insert(
                    "FreeBSD".to_owned(),
                    (
                        Some("https://pkg.freebsd.org/${ABI}/quarterly".to_owned()),
                        true,
                    ),
                );
            }
            for (_, (url, enabled)) in repos {
                if !enabled {
                    continue;
                }
                let Some(url) = url else { continue };
                let url = url.replace("${ABI}", &abi).replace("$ABI", &abi);
                let url = url
                    .strip_prefix("pkg+")
                    .unwrap_or(&url)
                    .trim_end_matches('/');
                if !(url.starts_with("https://") || url.starts_with("http://")) || url.contains('$')
                {
                    continue;
                }
                let filename = get_text(&format!("{url}/meta.conf"))
                    .map(|m| freebsd_packagesite_filename(&m))
                    .unwrap_or_else(|| "packagesite.pkg".to_owned());
                let bytes = cached_small(&format!("{url}/{filename}"), false)
                    .or_else(|| cached_small(&format!("{url}/packagesite.pkg"), false));
                if let Some(bytes) = bytes {
                    let wanted: BTreeSet<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
                    let mut parsed = BTreeMap::new();
                    let _ = visit_tar_entries(&bytes, |name, data| {
                        if name == "packagesite.yaml" || name.ends_with("/packagesite.yaml") {
                            for (n, v) in freebsd_pkg::parse_freebsd_packagesite_yaml(
                                &String::from_utf8_lossy(data),
                            ) {
                                if wanted.contains(n.as_str()) {
                                    parsed.insert(n, v);
                                }
                            }
                        }
                    });
                    merge_versions(&mut candidates, parsed);
                }
            }
        }
    }
    for pkg in pkgs {
        if let Some(c) = candidates.get(&pkg.name) {
            set_candidate(pkg, c);
        }
    }
}

/// Enriches an installed inventory without requesting elevated privileges.
/// Network failures leave the locally installed inventory available.
pub fn enrich(manager: SystemPackageManager, pkgs: &mut [SystemPackageRecord], online: bool) {
    if !online || pkgs.is_empty() {
        return;
    }
    match manager {
        SystemPackageManager::Rpm => update_rpm(pkgs),
        SystemPackageManager::Flatpak => update_flatpak(pkgs),
        SystemPackageManager::Snap => update_snap(pkgs),
        SystemPackageManager::Nix => update_nix(pkgs),
        SystemPackageManager::AppMan => update_appman(pkgs),
        SystemPackageManager::FreeBsdPkg => update_freebsd(pkgs),
        _ => {}
    }
}
