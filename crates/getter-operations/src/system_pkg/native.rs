//! Native package manager refresh, search, and update-resolution adapters.
//!
//! Update decisions ALWAYS come from each package manager's own resolver
//! (respecting masks, keywords, slots, pinning, holds, repo priorities, and locks),
//! never from naive version string comparison.

use super::{
    appman, emerge, freebsd_ports, homebrew, pacman, rpm, updates, InstallScope,
    SystemPackageManager, SystemPackageRecord,
};
use crate::privilege::{
    run_rootless_then_escalate, CommandExecutionResult, CommandSpec, PrivilegeEscalator,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_SEARCH_LIMIT: usize = 100;

fn split_name_ver(token: &str) -> (String, String) {
    if let Some((name, ver)) = emerge::split_gentoo_pf(token) {
        return (name, ver);
    }
    if let Some((name, ver)) = token.rsplit_once('-') {
        if !name.is_empty() && ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return (name.to_owned(), ver.to_owned());
        }
    }
    (token.to_owned(), String::new())
}

/// Runs an unprivileged read-only command with `LC_ALL=C` and returns `(exit_code, stdout, stderr)`.
fn run_readonly_cmd(program: &str, args: &[&str]) -> Option<(i32, String, String)> {
    let output = Command::new(program)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .ok()?;
    Some((
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

/// Returns the user-owned temporary Pacman DB directory used for unprivileged syncs
/// (the same technique `checkupdates` uses so `pacman -Sy` never needs root).
pub fn pacman_temp_db_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let p = PathBuf::from(xdg.trim());
        if !p.as_os_str().is_empty() {
            return p.join("getter").join("pacman-db");
        }
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        return home.join(".cache").join("getter").join("pacman-db");
    }
    let user = std::env::var("USER").unwrap_or_else(|_| "user".to_owned());
    std::env::temp_dir().join(format!("getter-pacman-db-{user}"))
}

fn prepare_pacman_temp_db(tmp_db: &Path) -> Result<(), String> {
    fs::create_dir_all(tmp_db).map_err(|err| {
        format!(
            "failed to create temp pacman db '{}': {err}",
            tmp_db.display()
        )
    })?;
    let local_link = tmp_db.join("local");
    if !local_link.exists() && local_link.symlink_metadata().is_err() {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(pacman::DEFAULT_PACMAN_LOCAL_DIR, &local_link).map_err(
                |err| {
                    format!(
                        "failed to symlink '{}' -> '{}': {err}",
                        pacman::DEFAULT_PACMAN_LOCAL_DIR,
                        local_link.display()
                    )
                },
            )?;
        }
    }
    Ok(())
}

fn pacman_effective_dbpath() -> Option<PathBuf> {
    let tmp = pacman_temp_db_dir();
    let sync_dir = tmp.join("sync");
    if sync_dir.is_dir()
        && fs::read_dir(&sync_dir)
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
    {
        return Some(tmp);
    }
    None
}

/// Plans the metadata refresh command for a system package manager.
pub fn plan_refresh_command(manager: SystemPackageManager) -> (CommandSpec, bool) {
    match manager {
        SystemPackageManager::Apt => (CommandSpec::new("apt-get", ["update"]), false),
        SystemPackageManager::Apk => (CommandSpec::new("apk", ["update"]), false),
        SystemPackageManager::Rpm => {
            let frontend = rpm::detect_rpm_frontend();
            if frontend == "zypper" {
                (
                    CommandSpec::new("zypper", ["--non-interactive", "refresh"]),
                    false,
                )
            } else {
                // dnf/dnf5 can refresh user cache rootlessly; escalate only if denied.
                (CommandSpec::new(frontend, ["makecache", "--refresh"]), true)
            }
        }
        SystemPackageManager::Emerge => {
            if which::which("emaint").is_ok() {
                (CommandSpec::new("emaint", ["sync", "-a"]), false)
            } else {
                (CommandSpec::new("emerge", ["--sync"]), false)
            }
        }
        SystemPackageManager::Pacman => {
            if which::which("fakeroot").is_ok() {
                let tmp = pacman_temp_db_dir();
                (
                    CommandSpec::new(
                        "fakeroot",
                        [
                            "--",
                            "pacman",
                            "-Sy",
                            "--dbpath",
                            &tmp.display().to_string(),
                            "--logfile",
                            "/dev/null",
                        ],
                    ),
                    true,
                )
            } else {
                (CommandSpec::new("pacman", ["-Sy"]), false)
            }
        }
        SystemPackageManager::Aur => (CommandSpec::new("true", Vec::<&str>::new()), true),
        SystemPackageManager::Xbps => (CommandSpec::new("xbps-install", ["-S"]), false),
        SystemPackageManager::Flatpak => {
            (CommandSpec::new("flatpak", ["update", "--appstream"]), true)
        }
        SystemPackageManager::Snap => (CommandSpec::new("snap", ["refresh", "--list"]), true),
        SystemPackageManager::Homebrew => (
            CommandSpec::new(
                crate::platform_packages::homebrew::brew_program(),
                ["update"],
            ),
            true,
        ),
        SystemPackageManager::Nix => (CommandSpec::new("nix-channel", ["--update"]), true),
        SystemPackageManager::AppMan => {
            let (bin, _) = appman::detect_appman_binary();
            (CommandSpec::new(bin, ["-s"]), bin == "appman")
        }
        SystemPackageManager::FreeBsdPkg => (CommandSpec::new("pkg", ["update"]), false),
        SystemPackageManager::FreeBsdPorts => {
            let git_dir = Path::new(freebsd_ports::DEFAULT_FREEBSD_PORTS_DIR).join(".git");
            if git_dir.exists() {
                (
                    CommandSpec::new(
                        "git",
                        [
                            "-C",
                            freebsd_ports::DEFAULT_FREEBSD_PORTS_DIR,
                            "pull",
                            "--ff-only",
                        ],
                    ),
                    false,
                )
            } else {
                (CommandSpec::new("portsnap", ["fetch", "update"]), false)
            }
        }
    }
}

/// Refreshes package manager metadata, staying rootless whenever possible and escalating
/// on demand via standard OS mechanisms only when permission is denied.
pub fn refresh_manager(manager: SystemPackageManager) -> Result<CommandExecutionResult, String> {
    if manager == SystemPackageManager::Aur {
        return Ok(CommandExecutionResult {
            ok: true,
            executed_command: CommandSpec::new("aur-rpc-v5", Vec::<&str>::new()),
            exit_code: Some(0),
            stdout: "AUR RPC v5 is live; no local metadata sync required.".to_owned(),
            stderr: String::new(),
            escalated_with: PrivilegeEscalator::None,
        });
    }
    if manager == SystemPackageManager::Pacman && which::which("fakeroot").is_ok() {
        let tmp = pacman_temp_db_dir();
        prepare_pacman_temp_db(&tmp)?;
        let (spec, _) = plan_refresh_command(manager);
        return run_rootless_then_escalate(&spec, false);
    }
    let (spec, rootless_only) = plan_refresh_command(manager);
    let allow_escalation = !rootless_only
        || matches!(
            manager,
            SystemPackageManager::Rpm | SystemPackageManager::Flatpak
        );
    run_rootless_then_escalate(&spec, allow_escalation)
}

// ============================================================================
// Pure native update-check parsers (all unit-tested with fixture outputs)
// ============================================================================

/// Parses `LC_ALL=C apt list --upgradable` output into `package_name -> candidate_version`.
pub fn parse_apt_upgradable(output: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Listing") || trimmed.starts_with("WARNING:") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pkg_suite) = parts.next() else {
            continue;
        };
        let Some(candidate) = parts.next() else {
            continue;
        };
        let Some((name, _)) = pkg_suite.split_once('/') else {
            continue;
        };
        if !name.is_empty() && !candidate.is_empty() {
            out.insert(name.to_owned(), candidate.to_owned());
        }
    }
    out
}

/// Parses `apk version -l '<'` output into `(installed_name_ver, available_version)` pairs.
pub fn parse_apk_version_updates(output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Installed:") {
            continue;
        }
        let Some((left, right)) = trimmed.split_once('<') else {
            continue;
        };
        let installed_nvr = left.trim();
        let available = right.split_whitespace().next().unwrap_or_default().trim();
        if !installed_nvr.is_empty() && !available.is_empty() {
            out.push((installed_nvr.to_owned(), available.to_owned()));
        }
    }
    out
}

/// Parses `dnf/dnf5/yum repoquery --upgrades --quiet --queryformat '%{name}\t%{evr}\t%{arch}\n'`.
pub fn parse_dnf_repoquery_upgrades(output: &str) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let name = parts[0].trim();
        let evr = parts[1].trim();
        let arch = parts
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if !name.is_empty() && !evr.is_empty() {
            out.push((name.to_owned(), evr.to_owned(), arch));
        }
    }
    out
}

/// Parses `dnf/dnf5/yum check-update -q` fallback output.
pub fn parse_dnf_check_update(output: &str) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Obsoleting ")
            || trimmed.starts_with("Security:")
            || trimmed.starts_with("Last metadata ")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let (name, arch) = match cols[0].rsplit_once('.') {
            Some((n, a)) if !n.is_empty() && !a.is_empty() => (n, Some(a.to_owned())),
            _ => (cols[0], None),
        };
        let evr = cols[1];
        if !name.is_empty() && !evr.is_empty() {
            out.push((name.to_owned(), evr.to_owned(), arch));
        }
    }
    out
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle_dq = format!("{attr}=\"");
    if let Some(start) = tag.find(&needle_dq) {
        let rest = &tag[start + needle_dq.len()..];
        let end = rest.find('"')?;
        return Some(unescape_xml(&rest[..end]));
    }
    let needle_sq = format!("{attr}='");
    if let Some(start) = tag.find(&needle_sq) {
        let rest = &tag[start + needle_sq.len()..];
        let end = rest.find('\'')?;
        return Some(unescape_xml(&rest[..end]));
    }
    None
}

/// Parses `zypper --non-interactive --xmlout list-updates` XML output.
pub fn parse_zypper_xml_updates(xml: &str) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(idx) = rest.find("<update ") {
        let tail = &rest[idx..];
        let Some(end) = tail.find('>') else {
            break;
        };
        let tag = &tail[..=end];
        if let (Some(name), Some(edition)) = (
            extract_xml_attr(tag, "name"),
            extract_xml_attr(tag, "edition"),
        ) {
            let kind = extract_xml_attr(tag, "kind");
            if kind.as_deref().unwrap_or("package") == "package" {
                let arch = extract_xml_attr(tag, "arch");
                out.push((name, edition, arch));
            }
        }
        rest = &tail[end + 1..];
    }
    out
}

/// Parses `emerge --pretend --update --deep --newuse --color=n --nospinner @world` output.
///
/// Only includes packages Portage's own resolver schedules as upgrades (`U` flag without `D`
/// downgrade), so keyword-masked `9999` / `9999-r1` live ebuilds are never suggested unless
/// explicitly unmasked by the user's Portage configuration.
pub fn parse_emerge_pretend_updates(output: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        let Some(close_idx) = trimmed.find(']') else {
            continue;
        };
        let header = &trimmed[1..close_idx];
        let mut header_parts = header.split_whitespace();
        let Some(kind) = header_parts.next() else {
            continue;
        };
        if kind != "ebuild" && kind != "binary" {
            continue;
        }
        let flags: String = header_parts.collect();
        // Require upgrade flag 'U' and skip pure downgrades ('UD').
        if !flags.contains('U') || flags.contains('D') {
            continue;
        }
        let after = trimmed[close_idx + 1..].trim();
        let Some(raw_atom) = after.split_whitespace().next() else {
            continue;
        };
        let no_repo = raw_atom.split("::").next().unwrap_or(raw_atom);
        let no_slot = no_repo.split(':').next().unwrap_or(no_repo);
        let Some((cat, pkg_ver)) = no_slot.split_once('/') else {
            continue;
        };
        let (pkg, ver) = split_name_ver(pkg_ver);
        if !cat.is_empty() && !pkg.is_empty() && !ver.is_empty() {
            out.insert(format!("{cat}/{pkg}"), ver);
        }
    }
    out
}

/// Parses a single line from `portageq best_visible / <cat/pkg>` (e.g. `app-emulation/spice-0.16.1`).
pub fn parse_portageq_best_visible(output: &str) -> Option<(String, String)> {
    let line = output.lines().find(|l| !l.trim().is_empty())?.trim();
    let no_repo = line.split("::").next().unwrap_or(line);
    let no_slot = no_repo.split(':').next().unwrap_or(no_repo);
    let (cat, pkg_ver) = no_slot.split_once('/')?;
    let (pkg, ver) = split_name_ver(pkg_ver);
    if cat.is_empty() || pkg.is_empty() || ver.is_empty() {
        return None;
    }
    Some((format!("{cat}/{pkg}"), ver))
}

/// Parses `pacman -Qu` or `paru -Qua` / `yay -Qua` output into `name -> new_version`.
/// Skips lines marked `[ignored]`.
pub fn parse_pacman_qu(output: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("[ignored]") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 4 && cols[2] == "->" {
            out.insert(cols[0].to_owned(), cols[3].to_owned());
        }
    }
    out
}

/// Splits an XBPS `<pkgname>-<version>_<rev>` token into `(pkgname, version_rev)`.
fn split_xbps_pkgver(token: &str) -> Option<(String, String)> {
    let idx = token.rfind('-')?;
    let name = &token[..idx];
    let ver = &token[idx + 1..];
    if name.is_empty() || ver.is_empty() {
        return None;
    }
    Some((name.to_owned(), ver.to_owned()))
}

/// Parses `xbps-install -Mun` dry-run output into `(name, new_version)` pairs.
pub fn parse_xbps_dry_run_updates(output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 || cols[1] != "update" {
            continue;
        }
        if let Some((name, ver)) = split_xbps_pkgver(cols[0]) {
            out.push((name, ver));
        }
    }
    out
}

/// Parses `flatpak remote-ls --updates --columns=application,version,branch,installation`.
pub fn parse_flatpak_updates(output: &str) -> Vec<(String, String, Option<InstallScope>)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 2 {
            continue;
        }
        let app_id = cols[0].trim();
        let version = cols[1].trim();
        let branch = cols.get(2).map(|s| s.trim()).unwrap_or_default();
        let scope = cols
            .get(3)
            .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                "user" => Some(InstallScope::User),
                "system" => Some(InstallScope::System),
                _ => None,
            });
        let effective_ver = if !version.is_empty() {
            version
        } else if !branch.is_empty() {
            branch
        } else {
            continue;
        };
        if !app_id.is_empty() {
            out.push((app_id.to_owned(), effective_ver.to_owned(), scope));
        }
    }
    out
}

/// Parses `snap refresh --list` output into `snap_name -> candidate_version`.
pub fn parse_snap_refresh_list(output: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Name ")
            || trimmed.starts_with("All snaps up to date")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 2 && cols[0] != "Name" {
            out.insert(cols[0].to_owned(), cols[1].to_owned());
        }
    }
    out
}

/// Parses `nix-env -u --dry-run` output lines such as
/// `upgrading 'hello-2.12' to 'hello-2.12.1'`.
pub fn parse_nix_dry_run_updates(output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("upgrading '") else {
            continue;
        };
        let Some((old_full, tail)) = rest.split_once("' to '") else {
            continue;
        };
        let new_full = tail.trim_end_matches('\'');
        let (old_name, _) = split_name_ver(old_full);
        let (_, new_ver) = split_name_ver(new_full);
        if !old_name.is_empty() && !new_ver.is_empty() {
            out.push((old_name, new_ver));
        }
    }
    out
}

/// Parses `pkg version -vRL=` or `pkg version -vIL=` output into
/// `(installed_name_ver, candidate_version)` pairs.
pub fn parse_freebsd_pkg_version(output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((left, right)) = trimmed.split_once('<') else {
            continue;
        };
        let installed_nvr = left.trim();
        // Look for "(remote has X)", "(index has X)", or "(port has X)".
        let candidate = right
            .split("has ")
            .nth(1)
            .and_then(|tail| tail.split(')').next())
            .map(str::trim)
            .unwrap_or_default();
        if !installed_nvr.is_empty() && !candidate.is_empty() {
            out.push((installed_nvr.to_owned(), candidate.to_owned()));
        }
    }
    out
}

/// Resolves available updates using each package manager's own native resolver (rootless).
pub fn check_updates_native(manager: SystemPackageManager, pkgs: &mut [SystemPackageRecord]) {
    if pkgs.is_empty() {
        return;
    }
    match manager {
        SystemPackageManager::Apt => {
            if let Some((0, stdout, _)) = run_readonly_cmd("apt", &["list", "--upgradable"]) {
                let map = parse_apt_upgradable(&stdout);
                for pkg in pkgs.iter_mut() {
                    if let Some(cand) = map.get(&pkg.name) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::Apk => {
            if let Some((0, stdout, _)) = run_readonly_cmd("apk", &["version", "-l", "<"]) {
                let pairs = parse_apk_version_updates(&stdout);
                for pkg in pkgs.iter_mut() {
                    let expected = format!("{}-{}", pkg.name, pkg.version);
                    if let Some((_, cand)) = pairs.iter().find(|(nvr, _)| nvr == &expected) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::Rpm => {
            let frontend = rpm::detect_rpm_frontend();
            let updates = if frontend == "zypper" {
                run_readonly_cmd("zypper", &["--non-interactive", "--xmlout", "list-updates"])
                    .filter(|(code, _, _)| *code == 0 || *code == 100)
                    .map(|(_, stdout, _)| parse_zypper_xml_updates(&stdout))
                    .unwrap_or_default()
            } else {
                let from_rq = run_readonly_cmd(
                    frontend,
                    &[
                        "repoquery",
                        "--upgrades",
                        "--quiet",
                        "--queryformat",
                        "%{name}\t%{evr}\t%{arch}\n",
                    ],
                )
                .filter(|(code, _, _)| *code == 0)
                .map(|(_, stdout, _)| parse_dnf_repoquery_upgrades(&stdout));
                match from_rq {
                    Some(list) => list,
                    None => run_readonly_cmd(frontend, &["check-update", "-q"])
                        .filter(|(code, _, _)| *code == 0 || *code == 100)
                        .map(|(_, stdout, _)| parse_dnf_check_update(&stdout))
                        .unwrap_or_default(),
                }
            };
            for pkg in pkgs.iter_mut() {
                if let Some((_, evr, _)) = updates.iter().find(|(name, _, arch)| {
                    name == &pkg.name
                        && match (arch.as_deref(), pkg.architecture.as_deref()) {
                            (Some(a), Some(b)) => a == b || a == "noarch" || b == "noarch",
                            _ => true,
                        }
                }) {
                    pkg.candidate_version = Some(evr.clone());
                    pkg.update_available = true;
                }
            }
        }
        SystemPackageManager::Emerge => {
            if let Some((0, stdout, _)) = run_readonly_cmd(
                "emerge",
                &[
                    "--pretend",
                    "--update",
                    "--deep",
                    "--newuse",
                    "--color=n",
                    "--nospinner",
                    "@world",
                ],
            ) {
                let map = parse_emerge_pretend_updates(&stdout);
                for pkg in pkgs.iter_mut() {
                    if let Some(cand) = map.get(&pkg.name) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::Pacman => {
            let dbpath = pacman_effective_dbpath();
            let result = if let Some(ref tmp) = dbpath {
                let tmp_str = tmp.display().to_string();
                run_readonly_cmd("pacman", &["-Qu", "--dbpath", &tmp_str])
            } else {
                run_readonly_cmd("pacman", &["-Qu"])
            };
            // pacman -Qu returns 0 when updates exist, 1 when up to date.
            if let Some((0, stdout, _)) = result {
                let map = parse_pacman_qu(&stdout);
                for pkg in pkgs.iter_mut() {
                    if let Some(cand) = map.get(&pkg.name) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::Aur => {
            let helper = if which::which("paru").is_ok() {
                Some("paru")
            } else if which::which("yay").is_ok() {
                Some("yay")
            } else {
                None
            };
            if let Some(bin) = helper {
                if let Some((0, stdout, _)) = run_readonly_cmd(bin, &["-Qua"]) {
                    let map = parse_pacman_qu(&stdout);
                    for pkg in pkgs.iter_mut() {
                        if let Some(cand) = map.get(&pkg.name) {
                            pkg.candidate_version = Some(cand.clone());
                            pkg.update_available = true;
                        }
                    }
                }
            } else {
                let names: Vec<String> = pkgs.iter().map(|p| p.name.clone()).collect();
                if let Ok(info) =
                    pacman::fetch_aur_rpc_v5_info(pacman::DEFAULT_AUR_RPC_V5_URL, &names)
                {
                    pacman::enrich_aur_packages(pkgs, &info);
                }
            }
        }
        SystemPackageManager::Xbps => {
            if let Some((0, stdout, _)) = run_readonly_cmd("xbps-install", &["-Mun"]) {
                let map: BTreeMap<String, String> =
                    parse_xbps_dry_run_updates(&stdout).into_iter().collect();
                for pkg in pkgs.iter_mut() {
                    if let Some(cand) = map.get(&pkg.name) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::Flatpak => {
            if let Some((0, stdout, _)) = run_readonly_cmd(
                "flatpak",
                &[
                    "remote-ls",
                    "--updates",
                    "--columns=application,version,branch,installation",
                ],
            ) {
                let list = parse_flatpak_updates(&stdout);
                for pkg in pkgs.iter_mut() {
                    if let Some((_, cand, _)) = list.iter().find(|(app_id, _, scope)| {
                        app_id == &pkg.name && scope.is_none_or(|s| s == pkg.install_scope)
                    }) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::Snap => {
            if let Some((0, stdout, _)) = run_readonly_cmd("snap", &["refresh", "--list"]) {
                let map = parse_snap_refresh_list(&stdout);
                for pkg in pkgs.iter_mut() {
                    if let Some(cand) = map.get(&pkg.name) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::Homebrew => homebrew::check_homebrew_updates(pkgs),
        SystemPackageManager::Nix => {
            if let Some((0, stdout, stderr)) = run_readonly_cmd("nix-env", &["-u", "--dry-run"]) {
                let combined = format!("{stdout}\n{stderr}");
                let map: BTreeMap<String, String> =
                    parse_nix_dry_run_updates(&combined).into_iter().collect();
                for pkg in pkgs.iter_mut() {
                    if let Some(cand) = map.get(&pkg.name) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::AppMan => {
            // AppMan has no non-destructive dry-run flag; check each app's AM-updater source.
            updates::enrich(SystemPackageManager::AppMan, pkgs, true);
        }
        SystemPackageManager::FreeBsdPkg => {
            if let Some((0, stdout, _)) = run_readonly_cmd("pkg", &["version", "-vRL="]) {
                let pairs = parse_freebsd_pkg_version(&stdout);
                for pkg in pkgs.iter_mut() {
                    let expected = format!("{}-{}", pkg.name, pkg.version);
                    if let Some((_, cand)) = pairs.iter().find(|(nvr, _)| nvr == &expected) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
        SystemPackageManager::FreeBsdPorts => {
            if let Some((0, stdout, _)) = run_readonly_cmd("pkg", &["version", "-vIL="]) {
                let pairs = parse_freebsd_pkg_version(&stdout);
                for pkg in pkgs.iter_mut() {
                    let expected = format!("{}-{}", pkg.name, pkg.version);
                    if let Some((_, cand)) = pairs.iter().find(|(nvr, _)| nvr == &expected) {
                        pkg.candidate_version = Some(cand.clone());
                        pkg.update_available = true;
                    }
                }
            }
        }
    }
}

// ============================================================================
// Pure native search-all parsers (all unit-tested with fixture outputs)
// ============================================================================

fn make_search_record(
    manager: SystemPackageManager,
    name: String,
    version: String,
    description: Option<String>,
    repository: Option<String>,
    architecture: Option<String>,
) -> SystemPackageRecord {
    SystemPackageRecord {
        manager,
        name,
        version,
        candidate_version: None,
        architecture,
        origin: None,
        description,
        repository,
        installed_size: None,
        install_scope: if manager.is_rootless_install() {
            InstallScope::User
        } else {
            InstallScope::System
        },
        update_available: false,
        installed: false,
    }
}

/// Parses `apt-cache search -- <query>` lines (`<name> - <description>`).
pub fn parse_apt_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let Some((name, desc)) = line.split_once(" - ") else {
            continue;
        };
        let name = name.trim();
        if !name.is_empty() {
            out.push(make_search_record(
                SystemPackageManager::Apt,
                name.to_owned(),
                String::new(),
                Some(desc.trim().to_owned()),
                None,
                None,
            ));
        }
    }
    out
}

/// Parses `apk search -v -- <query>` lines (`<name>-<ver> - <description>`).
pub fn parse_apk_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let Some((nvr, desc)) = line.split_once(" - ") else {
            continue;
        };
        let (name, ver) = split_name_ver(nvr.trim());
        if !name.is_empty() {
            out.push(make_search_record(
                SystemPackageManager::Apk,
                name,
                ver,
                Some(desc.trim().to_owned()),
                None,
                None,
            ));
        }
    }
    out
}

/// Parses `dnf/dnf5/yum repoquery --quiet --queryformat '%{name}\t%{evr}\t%{arch}\t%{reponame}\t%{summary}\n'`.
pub fn parse_dnf_repoquery_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let name = parts[0].trim();
        if name.is_empty() || !seen.insert(name.to_owned()) {
            continue;
        }
        let evr = parts[1].trim().to_owned();
        let arch = parts
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let repo = parts
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let desc = parts
            .get(4)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.push(make_search_record(
            SystemPackageManager::Rpm,
            name.to_owned(),
            evr,
            desc,
            repo,
            arch,
        ));
    }
    out
}

/// Parses `zypper --non-interactive --xmlout search -- <query>` XML output.
pub fn parse_zypper_xml_search(xml: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut rest = xml;
    while let Some(idx) = rest.find("<solvable ") {
        let tail = &rest[idx..];
        let Some(end) = tail.find('>') else {
            break;
        };
        let tag = &tail[..=end];
        if let Some(name) = extract_xml_attr(tag, "name") {
            let kind = extract_xml_attr(tag, "kind");
            if kind.as_deref().unwrap_or("package") == "package" && seen.insert(name.clone()) {
                let version = extract_xml_attr(tag, "edition").unwrap_or_default();
                let desc = extract_xml_attr(tag, "summary");
                let repo = extract_xml_attr(tag, "repository");
                out.push(make_search_record(
                    SystemPackageManager::Rpm,
                    name,
                    version,
                    desc,
                    repo,
                    None,
                ));
            }
        }
        rest = &tail[end + 1..];
    }
    out
}

/// Parses `eix --format '<category>/<name>\t<bestversion:NAMEVERSION>\t<description>\n'` output.
pub fn parse_eix_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.is_empty() {
            continue;
        }
        let name = parts[0].trim();
        if !name.contains('/') {
            continue;
        }
        let ver = parts
            .get(1)
            .map(|s| {
                let s = s.trim();
                let (_, v) = split_name_ver(s);
                if v.is_empty() {
                    s.to_owned()
                } else {
                    v
                }
            })
            .unwrap_or_default();
        let desc = parts
            .get(2)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.push(make_search_record(
            SystemPackageManager::Emerge,
            name.to_owned(),
            ver,
            desc,
            None,
            None,
        ));
    }
    out
}

/// Parses `emerge --search --color=n --nospinner -- <query>` output.
pub fn parse_emerge_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    let mut current: Option<SystemPackageRecord> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("*  ") {
            if let Some(rec) = current.take() {
                out.push(rec);
            }
            let name = rest.split_whitespace().next().unwrap_or_default();
            if name.contains('/') {
                current = Some(make_search_record(
                    SystemPackageManager::Emerge,
                    name.to_owned(),
                    String::new(),
                    None,
                    None,
                    None,
                ));
            }
        } else if let Some(rec) = current.as_mut() {
            if let Some(ver) = trimmed.strip_prefix("Latest version available:") {
                rec.version = ver.trim().to_owned();
            } else if let Some(desc) = trimmed.strip_prefix("Description:") {
                rec.description = Some(desc.trim().to_owned());
            }
        }
    }
    if let Some(rec) = current {
        out.push(rec);
    }
    out
}

/// Parses `pacman -Ss -- <query>` two-line-per-package output.
pub fn parse_pacman_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    let mut lines = output.lines().peekable();
    while let Some(line) = lines.next() {
        if line.starts_with(' ') || line.starts_with('\t') || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let Some((repo, name)) = cols[0].split_once('/') else {
            continue;
        };
        let version = cols[1].to_owned();
        let desc = lines
            .peek()
            .filter(|next| next.starts_with(' ') || next.starts_with('\t'))
            .map(|next| next.trim().to_owned());
        if desc.is_some() {
            lines.next();
        }
        out.push(make_search_record(
            SystemPackageManager::Pacman,
            name.to_owned(),
            version,
            desc,
            Some(repo.to_owned()),
            None,
        ));
    }
    out
}

/// Parses AUR RPC v5 `/rpc/v5/search/<query>` JSON response.
pub fn parse_aur_search_json(json_text: &str) -> Vec<SystemPackageRecord> {
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return Vec::new();
    };
    let Some(results) = val.get("results").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in results {
        let Some(name) = item.get("Name").and_then(Value::as_str) else {
            continue;
        };
        let version = item
            .get("Version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let desc = item
            .get("Description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.push(make_search_record(
            SystemPackageManager::Aur,
            name.to_owned(),
            version,
            desc,
            Some("aur".to_owned()),
            None,
        ));
    }
    out
}

/// Parses `xbps-query -Rs -- <query>` output (`[-] <pkg>-<ver> <description>`).
pub fn parse_xbps_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("[*]")
            .or_else(|| trimmed.strip_prefix("[-]"))
            .map(str::trim);
        let Some(rest) = rest else {
            continue;
        };
        let mut parts = rest.splitn(2, char::is_whitespace);
        let Some(pkgver) = parts.next() else {
            continue;
        };
        let desc = parts
            .next()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some((name, ver)) = split_xbps_pkgver(pkgver) {
            out.push(make_search_record(
                SystemPackageManager::Xbps,
                name,
                ver,
                desc,
                None,
                None,
            ));
        }
    }
    out
}

/// Parses `flatpak search --columns=application,version,branch,remotes,name,description -- <query>`.
pub fn parse_flatpak_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("No matches found") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.is_empty() {
            continue;
        }
        let app_id = cols[0].trim();
        if app_id.is_empty() {
            continue;
        }
        let version = cols.get(1).map(|s| s.trim()).unwrap_or_default().to_owned();
        let repo = cols
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let desc = cols
            .get(5)
            .or_else(|| cols.get(4))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.push(make_search_record(
            SystemPackageManager::Flatpak,
            app_id.to_owned(),
            version,
            desc,
            repo,
            None,
        ));
    }
    out
}

/// Parses `snap find -- <query>` tabular output.
pub fn parse_snap_find(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Name ") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let name = cols[0].to_owned();
        let version = cols[1].to_owned();
        let desc = if cols.len() >= 5 {
            Some(cols[4..].join(" "))
        } else {
            None
        };
        out.push(make_search_record(
            SystemPackageManager::Snap,
            name,
            version,
            desc,
            Some("snapcraft".to_owned()),
            None,
        ));
    }
    out
}

/// Parses `nix search --json nixpkgs <query>` JSON object output.
pub fn parse_nix_search_json(json_text: &str) -> Vec<SystemPackageRecord> {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(json_text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (attr, info) in map {
        let name = info
            .get("pname")
            .and_then(Value::as_str)
            .unwrap_or(&attr)
            .to_owned();
        let version = info
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let desc = info
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.push(make_search_record(
            SystemPackageManager::Nix,
            name,
            version,
            desc,
            Some("nixpkgs".to_owned()),
            None,
        ));
    }
    out
}

/// Parses `appman -q <query>` / `am -q <query>` output.
pub fn parse_appman_search(output: &str) -> Vec<SystemPackageRecord> {
    appman::parse_portable_linux_apps_list(output)
        .into_values()
        .map(|entry| {
            make_search_record(
                SystemPackageManager::AppMan,
                entry.name,
                String::new(),
                Some(entry.description),
                Some("portable-linux-apps".to_owned()),
                None,
            )
        })
        .collect()
}

/// Parses `pkg search -- <query>` output (`<name>-<ver>   <comment>`).
pub fn parse_freebsd_pkg_search(output: &str) -> Vec<SystemPackageRecord> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(pkgver) = parts.next() else {
            continue;
        };
        let desc = parts
            .next()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let (name, ver) = split_name_ver(pkgver);
        if !name.is_empty() {
            out.push(make_search_record(
                SystemPackageManager::FreeBsdPkg,
                name,
                ver,
                desc,
                None,
                None,
            ));
        }
    }
    out
}

/// Searches all available packages via the package manager's native search (always rootless),
/// cross-referencing against the local installed DB so already-installed packages are marked.
pub fn search_packages(
    manager: SystemPackageManager,
    query: &str,
    limit: Option<usize>,
) -> Result<Vec<SystemPackageRecord>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    if q.contains('\0') || q.contains('\n') || q.contains('\r') {
        return Err("search query contains invalid control characters".to_owned());
    }
    let cap = limit.unwrap_or(DEFAULT_SEARCH_LIMIT).clamp(1, 500);

    let mut results = match manager {
        SystemPackageManager::Apt => run_readonly_cmd("apt-cache", &["search", "--", q])
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| parse_apt_search(&stdout))
            .unwrap_or_default(),
        SystemPackageManager::Apk => run_readonly_cmd("apk", &["search", "-v", "--", q])
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| parse_apk_search(&stdout))
            .unwrap_or_default(),
        SystemPackageManager::Rpm => {
            let frontend = rpm::detect_rpm_frontend();
            if frontend == "zypper" {
                run_readonly_cmd(
                    "zypper",
                    &["--non-interactive", "--xmlout", "search", "--", q],
                )
                .filter(|(code, _, _)| *code == 0 || *code == 104)
                .map(|(_, stdout, _)| parse_zypper_xml_search(&stdout))
                .unwrap_or_default()
            } else {
                let pattern = format!("*{q}*");
                run_readonly_cmd(
                    frontend,
                    &[
                        "repoquery",
                        "--quiet",
                        "--queryformat",
                        "%{name}\t%{evr}\t%{arch}\t%{reponame}\t%{summary}\n",
                        &pattern,
                    ],
                )
                .filter(|(code, _, _)| *code == 0)
                .map(|(_, stdout, _)| parse_dnf_repoquery_search(&stdout))
                .unwrap_or_default()
            }
        }
        SystemPackageManager::Emerge => {
            if which::which("eix").is_ok() {
                run_readonly_cmd(
                    "eix",
                    &[
                        "--format",
                        "<category>/<name>\t<bestversion:NAMEVERSION>\t<description>\n",
                        "--",
                        q,
                    ],
                )
                .filter(|(code, _, _)| *code == 0)
                .map(|(_, stdout, _)| parse_eix_search(&stdout))
                .unwrap_or_default()
            } else {
                run_readonly_cmd("emerge", &["--search", "--color=n", "--nospinner", "--", q])
                    .filter(|(code, _, _)| *code == 0)
                    .map(|(_, stdout, _)| parse_emerge_search(&stdout))
                    .unwrap_or_default()
            }
        }
        SystemPackageManager::Pacman => {
            let dbpath = pacman_effective_dbpath();
            let res = if let Some(ref tmp) = dbpath {
                let tmp_str = tmp.display().to_string();
                run_readonly_cmd("pacman", &["-Ss", "--dbpath", &tmp_str, "--", q])
            } else {
                run_readonly_cmd("pacman", &["-Ss", "--", q])
            };
            res.filter(|(code, _, _)| *code == 0)
                .map(|(_, stdout, _)| parse_pacman_search(&stdout))
                .unwrap_or_default()
        }
        SystemPackageManager::Aur => {
            let encoded: String = q
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            let url = format!("https://aur.archlinux.org/rpc/v5/search/{encoded}");
            let agent =
                crate::http_agent::getter_http_agent(Some(std::time::Duration::from_secs(12)));
            agent
                .get(&url)
                .header("User-Agent", "getter-system-packages")
                .call()
                .ok()
                .and_then(|mut resp| resp.body_mut().read_to_string().ok())
                .map(|body| parse_aur_search_json(&body))
                .unwrap_or_default()
        }
        SystemPackageManager::Xbps => run_readonly_cmd("xbps-query", &["-Rs", "--", q])
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| parse_xbps_search(&stdout))
            .unwrap_or_default(),
        SystemPackageManager::Flatpak => run_readonly_cmd(
            "flatpak",
            &[
                "search",
                "--columns=application,version,branch,remotes,name,description",
                "--",
                q,
            ],
        )
        .filter(|(code, _, _)| *code == 0)
        .map(|(_, stdout, _)| parse_flatpak_search(&stdout))
        .unwrap_or_default(),
        SystemPackageManager::Snap => run_readonly_cmd("snap", &["find", "--", q])
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| parse_snap_find(&stdout))
            .unwrap_or_default(),
        SystemPackageManager::Homebrew => homebrew::search_homebrew_packages(q, cap),
        SystemPackageManager::Nix => run_readonly_cmd("nix", &["search", "--json", "nixpkgs", q])
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| parse_nix_search_json(&stdout))
            .unwrap_or_default(),
        SystemPackageManager::AppMan => {
            let (bin, _) = appman::detect_appman_binary();
            run_readonly_cmd(bin, &["-q", q])
                .filter(|(code, _, _)| *code == 0)
                .map(|(_, stdout, _)| parse_appman_search(&stdout))
                .unwrap_or_default()
        }
        SystemPackageManager::FreeBsdPkg => run_readonly_cmd("pkg", &["search", "--", q])
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| parse_freebsd_pkg_search(&stdout))
            .unwrap_or_default(),
        SystemPackageManager::FreeBsdPorts => {
            let q_lower = q.to_ascii_lowercase();
            let ports_dir = Path::new(freebsd_ports::DEFAULT_FREEBSD_PORTS_DIR);
            let mut out = Vec::new();
            if let Ok(entries) = fs::read_dir(ports_dir) {
                if let Some(index_path) = entries.flatten().map(|e| e.path()).find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("INDEX-"))
                }) {
                    if let Ok(text) = fs::read_to_string(&index_path) {
                        for line in text.lines() {
                            let fields: Vec<&str> = line.split('|').collect();
                            if fields.len() < 4 {
                                continue;
                            }
                            let (name, ver) = split_name_ver(fields[0]);
                            let origin = fields[1].trim_start_matches("/usr/ports/").to_owned();
                            let comment = fields[3].trim().to_owned();
                            if name.to_ascii_lowercase().contains(&q_lower)
                                || origin.to_ascii_lowercase().contains(&q_lower)
                                || comment.to_ascii_lowercase().contains(&q_lower)
                            {
                                let mut rec = make_search_record(
                                    SystemPackageManager::FreeBsdPorts,
                                    name,
                                    ver,
                                    Some(comment),
                                    Some("ports".to_owned()),
                                    None,
                                );
                                rec.origin = Some(origin);
                                out.push(rec);
                                if out.len() >= cap {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            out
        }
    };

    results.truncate(cap);

    // Cross-reference against local installed inventory (fast, zero privileges).
    if let Ok(installed_list) = super::list_installed_with_options(manager, false) {
        let installed_map: BTreeMap<String, &SystemPackageRecord> =
            installed_list.iter().map(|p| (p.name.clone(), p)).collect();
        for rec in &mut results {
            if let Some(inst) = installed_map.get(&rec.name) {
                rec.installed = true;
                if !rec.version.is_empty() && rec.version != inst.version {
                    rec.candidate_version = Some(rec.version.clone());
                }
                rec.version = inst.version.clone();
                rec.install_scope = inst.install_scope;
            }
        }
    }

    Ok(results)
}
