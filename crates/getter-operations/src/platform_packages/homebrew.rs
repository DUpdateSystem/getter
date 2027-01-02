//! Direct Homebrew Cellar / Caskroom reader (macOS & Linuxbrew) + official JSON API client.
//!
//! Cross-platform (`["linux", "macos"]`):
//! - Scans `$HOMEBREW_PREFIX`, `/opt/homebrew`, `/usr/local`, `/home/linuxbrew/.linuxbrew`,
//!   and `~/.linuxbrew` for:
//!   - `Cellar/<formula>/<version>/INSTALL_RECEIPT.json` (formulae on macOS & Linux)
//!   - `Caskroom/<cask>/<version>` and `.metadata/<version>` (casks on macOS)
//! - Queries Homebrew's official JSON API:
//!   - `https://formulae.brew.sh/api/formula/<name>.json`
//!   - `https://formulae.brew.sh/api/cask/<name>.json`
//! - Runs `brew install` / `brew upgrade` rootless-first with standard escalation only on
//!   permission error.
//! - Locates `brew` by prefix, because apps started from Finder do not inherit the shell
//!   `PATH` that contains `/opt/homebrew/bin`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::privilege_escalation::{run_with_escalation, CommandSpec, EscalatedOutput};

use super::{InstalledPackage, PackageCandidate, PackageManagerKind, PlatformPackageError};

pub const DEFAULT_HOMEBREW_API_BASE: &str = "https://formulae.brew.sh/api";

/// Resolves Homebrew prefixes across macOS (Apple Silicon + Intel) and Linuxbrew.
pub fn resolve_homebrew_prefixes(root_override: Option<&Path>) -> Vec<PathBuf> {
    if let Some(root) = root_override {
        return vec![root.to_path_buf()];
    }
    let mut prefixes = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !prefixes.contains(&p) {
            prefixes.push(p);
        }
    };

    if let Some(env_prefix) = std::env::var_os("HOMEBREW_PREFIX").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(env_prefix));
    }
    push_unique(PathBuf::from("/opt/homebrew"));
    push_unique(PathBuf::from("/usr/local"));
    push_unique(PathBuf::from("/home/linuxbrew/.linuxbrew"));
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(home).join(".linuxbrew"));
    }
    prefixes
}

/// A Homebrew prefix together with the `brew` executable that manages it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomebrewInstallation {
    pub prefix: PathBuf,
    pub brew: PathBuf,
}

/// Returns the installation rooted at `prefix`, if it holds a `brew` executable and a
/// Homebrew directory. A lone `bin/brew` (e.g. a symlink in `~/bin`) is not a prefix.
pub fn homebrew_installation_at(prefix: &Path) -> Option<HomebrewInstallation> {
    let brew = prefix.join("bin").join("brew");
    let is_prefix = ["Cellar", "Caskroom", "Homebrew", "Library/Homebrew"]
        .iter()
        .any(|dir| prefix.join(dir).is_dir());
    (brew.is_file() && is_prefix).then(|| HomebrewInstallation {
        prefix: prefix.to_path_buf(),
        brew,
    })
}

/// Finds the active Homebrew installation: `$HOMEBREW_PREFIX`, then `brew` on `PATH`, then
/// the default prefixes.
pub fn find_homebrew() -> Option<HomebrewInstallation> {
    let from_env = std::env::var_os("HOMEBREW_PREFIX")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let from_path = which::which("brew")
        .ok()
        .and_then(|brew| Some(brew.parent()?.parent()?.to_path_buf()));
    from_env
        .into_iter()
        .chain(from_path)
        .chain(resolve_homebrew_prefixes(None))
        .find_map(|prefix| homebrew_installation_at(&prefix))
}

/// Path of the `brew` executable, or plain `brew` when no installation was found.
pub fn brew_program() -> String {
    find_homebrew().map_or_else(
        || "brew".to_owned(),
        |found| found.brew.display().to_string(),
    )
}

/// Runs a read-only `brew` command and returns its stdout when it succeeds. Metadata is only
/// refreshed by an explicit `brew update`, so automatic updates are disabled here.
pub(crate) fn run_brew_readonly(args: &[&str]) -> Option<String> {
    let output = Command::new(brew_program())
        .env("LC_ALL", "C")
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Scans a single Homebrew prefix (`Cellar/` and `Caskroom/`) for installed formulae and casks.
pub fn scan_homebrew_prefix(prefix: &Path) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let mut results = Vec::new();
    scan_cellar(&prefix.join("Cellar"), &mut results)?;
    scan_caskroom(&prefix.join("Caskroom"), &mut results)?;
    results.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.version.cmp(&b.version)));
    Ok(results)
}

fn scan_cellar(
    cellar_dir: &Path,
    out: &mut Vec<InstalledPackage>,
) -> Result<(), PlatformPackageError> {
    if !cellar_dir.is_dir() {
        return Ok(());
    }
    let formulae = fs::read_dir(cellar_dir).map_err(|source| PlatformPackageError::Io {
        path: cellar_dir.to_path_buf(),
        source,
    })?;
    for formula_entry in formulae.flatten() {
        let formula_dir = formula_entry.path();
        if !formula_dir.is_dir() {
            continue;
        }
        let Some(formula_name) = formula_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if formula_name.starts_with('.') {
            continue;
        }
        let Ok(ver_entries) = fs::read_dir(&formula_dir) else {
            continue;
        };
        let mut versions: Vec<(String, PathBuf)> = ver_entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_dir() {
                    return None;
                }
                let name = p.file_name()?.to_str()?.to_owned();
                if name.starts_with('.') {
                    return None;
                }
                Some((name, p))
            })
            .collect();
        versions.sort_by(|a, b| a.0.cmp(&b.0));

        // Old kegs stay until `brew cleanup`, so prefer the one linked from `opt/<formula>`.
        let linked = cellar_dir
            .parent()
            .and_then(|prefix| fs::read_link(prefix.join("opt").join(formula_name)).ok())
            .and_then(|target| Some(target.file_name()?.to_str()?.to_owned()))
            .and_then(|linked| versions.iter().position(|(name, _)| *name == linked));
        let picked = match linked {
            Some(index) => Some(versions.swap_remove(index)),
            None => versions.pop(),
        };
        let Some((dir_version, ver_dir)) = picked else {
            continue;
        };

        let mut metadata = BTreeMap::new();
        metadata.insert("kind".to_owned(), "formula".to_owned());
        let mut version = dir_version;
        let mut architecture = None;

        let receipt_path = ver_dir.join("INSTALL_RECEIPT.json");
        if let Ok(raw) = fs::read_to_string(&receipt_path) {
            if let Ok(receipt) = serde_json::from_str::<Value>(&raw) {
                if let Some(stable) = receipt
                    .pointer("/source/versions/stable")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    version = stable.to_owned();
                }
                if let Some(tap) = receipt
                    .pointer("/source/tap")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    metadata.insert("tap".to_owned(), tap.to_owned());
                }
                if let Some(on_req) = receipt.get("installed_on_request").and_then(Value::as_bool) {
                    metadata.insert("installed_on_request".to_owned(), on_req.to_string());
                }
                architecture = receipt
                    .get("arch")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
        }

        out.push(InstalledPackage {
            provider: PackageManagerKind::Homebrew,
            id: formula_name.to_owned(),
            name: formula_name.to_owned(),
            version,
            architecture,
            homepage: None,
            install_path: Some(ver_dir),
            metadata,
        });
    }
    Ok(())
}

fn scan_caskroom(
    caskroom_dir: &Path,
    out: &mut Vec<InstalledPackage>,
) -> Result<(), PlatformPackageError> {
    if !caskroom_dir.is_dir() {
        return Ok(());
    }
    let casks = fs::read_dir(caskroom_dir).map_err(|source| PlatformPackageError::Io {
        path: caskroom_dir.to_path_buf(),
        source,
    })?;
    for cask_entry in casks.flatten() {
        let cask_dir = cask_entry.path();
        if !cask_dir.is_dir() {
            continue;
        }
        let Some(cask_name) = cask_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if cask_name.starts_with('.') {
            continue;
        }

        // Collect version directories (skipping .metadata), falling back to .metadata/<version>.
        let mut versions = collect_non_dot_subdirs(&cask_dir);
        if versions.is_empty() {
            let meta_dir = cask_dir.join(".metadata");
            if meta_dir.is_dir() {
                versions = collect_non_dot_subdirs(&meta_dir);
            }
        }
        versions.sort_by(|a, b| a.0.cmp(&b.0));
        let Some((version, ver_dir)) = versions.pop() else {
            continue;
        };

        let mut metadata = BTreeMap::new();
        metadata.insert("kind".to_owned(), "cask".to_owned());

        out.push(InstalledPackage {
            provider: PackageManagerKind::Homebrew,
            id: format!("cask:{cask_name}"),
            name: cask_name.to_owned(),
            version,
            architecture: None,
            homepage: None,
            install_path: Some(ver_dir),
            metadata,
        });
    }
    Ok(())
}

fn collect_non_dot_subdirs(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_dir() {
                return None;
            }
            let name = p.file_name()?.to_str()?.to_owned();
            if name.starts_with('.') {
                return None;
            }
            Some((name, p))
        })
        .collect()
}

/// Lists installed Homebrew formulae and casks across all detected macOS / Linuxbrew prefixes.
pub fn list_installed_homebrew(
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let mut by_id: BTreeMap<String, InstalledPackage> = BTreeMap::new();
    for prefix in resolve_homebrew_prefixes(root_override) {
        if !prefix.is_dir() {
            continue;
        }
        for pkg in scan_homebrew_prefix(&prefix)? {
            by_id.insert(pkg.id.clone(), pkg);
        }
    }
    Ok(by_id.into_values().collect())
}

/// Parses a Homebrew `/api/formula/<name>.json` response into a candidate.
pub fn parse_homebrew_formula_json(
    json_str: &str,
) -> Result<PackageCandidate, PlatformPackageError> {
    let val: Value = serde_json::from_str(json_str).map_err(|err| PlatformPackageError::Parse {
        path: PathBuf::from("<homebrew-formula-api>"),
        message: err.to_string(),
    })?;
    formula_candidate(&val)
}

fn formula_candidate(val: &Value) -> Result<PackageCandidate, PlatformPackageError> {
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlatformPackageError::Parse {
            path: PathBuf::from("<homebrew-formula-api>"),
            message: "formula JSON missing 'name'".to_owned(),
        })?
        .to_owned();
    let version = val
        .pointer("/versions/stable")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlatformPackageError::Parse {
            path: PathBuf::from("<homebrew-formula-api>"),
            message: "formula JSON missing 'versions.stable'".to_owned(),
        })?
        .to_owned();

    let mut metadata = BTreeMap::new();
    metadata.insert("kind".to_owned(), "formula".to_owned());
    if let Some(tap) = val.get("tap").and_then(Value::as_str) {
        metadata.insert("tap".to_owned(), tap.to_owned());
    }
    if let Some(rev) = val.get("revision").and_then(Value::as_u64) {
        if rev > 0 {
            metadata.insert("revision".to_owned(), rev.to_string());
        }
    }

    Ok(PackageCandidate {
        provider: PackageManagerKind::Homebrew,
        id: name.clone(),
        name,
        version,
        download_url: val
            .pointer("/urls/stable/url")
            .and_then(Value::as_str)
            .map(str::to_owned),
        sha256: val
            .pointer("/urls/stable/checksum")
            .and_then(Value::as_str)
            .map(str::to_owned),
        homepage: val
            .get("homepage")
            .and_then(Value::as_str)
            .map(str::to_owned),
        description: val.get("desc").and_then(Value::as_str).map(str::to_owned),
        metadata,
    })
}

/// Parses a Homebrew `/api/cask/<token>.json` response into a candidate.
pub fn parse_homebrew_cask_json(json_str: &str) -> Result<PackageCandidate, PlatformPackageError> {
    let val: Value = serde_json::from_str(json_str).map_err(|err| PlatformPackageError::Parse {
        path: PathBuf::from("<homebrew-cask-api>"),
        message: err.to_string(),
    })?;
    cask_candidate(&val)
}

fn cask_candidate(val: &Value) -> Result<PackageCandidate, PlatformPackageError> {
    let token = val
        .get("token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlatformPackageError::Parse {
            path: PathBuf::from("<homebrew-cask-api>"),
            message: "cask JSON missing 'token'".to_owned(),
        })?
        .to_owned();
    let version = val
        .get("version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PlatformPackageError::Parse {
            path: PathBuf::from("<homebrew-cask-api>"),
            message: "cask JSON missing 'version'".to_owned(),
        })?
        .to_owned();
    let display_name = val
        .get("name")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .unwrap_or(&token)
        .to_owned();

    let mut metadata = BTreeMap::new();
    metadata.insert("kind".to_owned(), "cask".to_owned());

    Ok(PackageCandidate {
        provider: PackageManagerKind::Homebrew,
        id: format!("cask:{token}"),
        name: display_name,
        version,
        download_url: val.get("url").and_then(Value::as_str).map(str::to_owned),
        sha256: val
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| *s != "no_check")
            .map(str::to_owned),
        homepage: val
            .get("homepage")
            .and_then(Value::as_str)
            .map(str::to_owned),
        description: val.get("desc").and_then(Value::as_str).map(str::to_owned),
        metadata,
    })
}

/// Checks Homebrew official JSON API for a formula or cask (`"cask:<token>"` or `"<formula>"`).
pub fn check_homebrew_candidates(
    package_id: &str,
    cask_override: Option<bool>,
    api_base_url: Option<&str>,
) -> Result<Vec<PackageCandidate>, PlatformPackageError> {
    let trimmed = package_id.trim();
    if trimmed.is_empty() {
        return Err(PlatformPackageError::InvalidArgument(
            "homebrew package_id cannot be empty".to_owned(),
        ));
    }
    let (is_cask, name) = if let Some(rest) = trimmed.strip_prefix("cask:") {
        (true, rest.trim())
    } else {
        (cask_override.unwrap_or(false), trimmed)
    };
    let base = api_base_url
        .unwrap_or(DEFAULT_HOMEBREW_API_BASE)
        .trim_end_matches('/');
    let endpoint = if is_cask {
        format!("{base}/cask/{name}.json")
    } else {
        format!("{base}/formula/{name}.json")
    };

    let mut resp = ureq::get(&endpoint)
        .header("Accept", "application/json")
        .call()
        .map_err(|err| PlatformPackageError::Network {
            url: endpoint.clone(),
            message: err.to_string(),
        })?;
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|err| PlatformPackageError::Network {
            url: endpoint,
            message: err.to_string(),
        })?;
    let candidate = if is_cask {
        parse_homebrew_cask_json(&body)?
    } else {
        parse_homebrew_formula_json(&body)?
    };
    Ok(vec![candidate])
}

/// Parses `brew info --json=v2` into candidates keyed by id. Ids use the full name
/// (`user/tap/formula`) for packages outside the core taps, and `installed_version` is set in
/// the metadata of installed packages.
pub fn parse_brew_info_json(json_text: &str) -> BTreeMap<String, PackageCandidate> {
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return BTreeMap::new();
    };
    let entries = |key: &str| {
        val.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut out = BTreeMap::new();
    for item in entries("formulae") {
        let Ok(mut candidate) = formula_candidate(&item) else {
            continue;
        };
        if let Some(full_name) = item.get("full_name").and_then(Value::as_str) {
            candidate.id = full_name.to_owned();
        }
        // Kegs are named `<version>_<revision>`, which is also what `brew outdated` reports.
        if let Some(revision) = candidate.metadata.get("revision") {
            candidate.version = format!("{}_{revision}", candidate.version);
        }
        let installed = item.get("linked_keg").and_then(Value::as_str).or_else(|| {
            item.get("installed")?
                .as_array()?
                .last()?
                .get("version")?
                .as_str()
        });
        if let Some(version) = installed {
            candidate
                .metadata
                .insert("installed_version".to_owned(), version.to_owned());
        }
        out.insert(candidate.id.clone(), candidate);
    }
    for item in entries("casks") {
        let Ok(mut candidate) = cask_candidate(&item) else {
            continue;
        };
        if let Some(full_token) = item.get("full_token").and_then(Value::as_str) {
            candidate.id = format!("cask:{full_token}");
        }
        if let Some(tap) = item.get("tap").and_then(Value::as_str) {
            candidate.metadata.insert("tap".to_owned(), tap.to_owned());
        }
        if let Some(version) = item.get("installed").and_then(Value::as_str) {
            candidate
                .metadata
                .insert("installed_version".to_owned(), version.to_owned());
        }
        out.insert(candidate.id.clone(), candidate);
    }
    out
}

/// Orders search hits so that `limit` keeps the closest names: exact, then prefix, then the
/// rest in the order `brew search` returned them.
pub fn rank_search_ids(mut ids: Vec<String>, query: &str, limit: usize) -> Vec<String> {
    let query = query.to_ascii_lowercase();
    ids.sort_by_key(|id| {
        let short = homebrew_short_name(id).to_ascii_lowercase();
        if short == query {
            0
        } else if short.starts_with(&query) {
            1
        } else {
            2
        }
    });
    ids.truncate(limit);
    ids
}

/// Name without the `cask:` marker and the tap: `cask:user/tap/app` becomes `app`.
pub fn homebrew_short_name(id: &str) -> &str {
    let name = id.strip_prefix("cask:").unwrap_or(id);
    name.rsplit('/').next().unwrap_or(name)
}

/// Searches formulae and casks, then adds versions and descriptions via `brew info`.
pub fn search_homebrew(query: &str, limit: usize) -> Vec<PackageCandidate> {
    let mut ids = Vec::new();
    // Without a terminal `brew search` prints no headings, so each kind is queried on its own.
    for (flag, marker) in [("--formula", ""), ("--cask", "cask:")] {
        let stdout = run_brew_readonly(&["search", flag, "--", query]).unwrap_or_default();
        ids.extend(
            stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.contains(char::is_whitespace))
                .map(|name| format!("{marker}{name}")),
        );
    }
    let ids = rank_search_ids(ids, query, limit);

    let mut details = BTreeMap::new();
    for (flag, want_cask) in [("--formula", false), ("--cask", true)] {
        let names: Vec<&str> = ids
            .iter()
            .filter(|id| id.starts_with("cask:") == want_cask)
            .map(|id| id.strip_prefix("cask:").unwrap_or(id))
            .collect();
        details.extend(brew_info(flag, &names));
    }
    ids.into_iter()
        .map(|id| {
            details.remove(&id).unwrap_or_else(|| PackageCandidate {
                provider: PackageManagerKind::Homebrew,
                name: homebrew_short_name(&id).to_owned(),
                id,
                version: String::new(),
                download_url: None,
                sha256: None,
                homepage: None,
                description: None,
                metadata: BTreeMap::new(),
            })
        })
        .collect()
}

fn brew_info(flag: &str, names: &[&str]) -> BTreeMap<String, PackageCandidate> {
    let query = |names: &[&str]| {
        if names.is_empty() {
            return None;
        }
        let mut args = vec!["info", "--json=v2", flag, "--"];
        args.extend_from_slice(names);
        run_brew_readonly(&args)
    };
    // One unreadable package fails the whole call. Those are in third-party taps, so retry
    // with the core packages alone.
    query(names)
        .or_else(|| {
            let core: Vec<&str> = names.iter().copied().filter(|n| !n.contains('/')).collect();
            (core.len() < names.len()).then(|| query(&core)).flatten()
        })
        .map(|stdout| parse_brew_info_json(&stdout))
        .unwrap_or_default()
}

/// Builds the structured argv command for `brew install` or `brew upgrade`.
pub fn build_homebrew_command(package_id: &str, is_cask: bool, upgrade: bool) -> CommandSpec {
    let name = package_id.strip_prefix("cask:").unwrap_or(package_id);
    let subcmd = if upgrade { "upgrade" } else { "install" };
    if is_cask || package_id.starts_with("cask:") {
        CommandSpec::new("brew", [subcmd, "--cask", name])
    } else {
        CommandSpec::new("brew", [subcmd, name])
    }
}

/// Runs `brew install` / `brew upgrade` rootless-first with standard escalation fallback.
pub fn run_homebrew_operation(
    package_id: &str,
    is_cask: bool,
    upgrade: bool,
) -> Result<EscalatedOutput, PlatformPackageError> {
    let mut spec = build_homebrew_command(package_id, is_cask, upgrade);
    spec.program = brew_program();
    run_with_escalation(&spec).map_err(PlatformPackageError::from)
}
