//! Native refresh, search, and update-resolution adapters for Windows/macOS/Homebrew
//! package managers (`brew`, `winget`, `scoop`, `choco`, MSYS2 `pacman`).

use super::{PackageCandidate, PackageManagerKind, PlatformPackageError};
use crate::privilege_escalation::{run_with_escalation, CommandSpec, EscalatedOutput};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::Command;

/// An upgrade resolved directly by a platform package manager's native resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeOutdatedPackage {
    pub provider: String,
    pub id: String,
    pub name: String,
    pub installed_version: String,
    pub candidate_version: String,
    pub is_cask: bool,
}

fn run_readonly(program: &str, args: &[&str]) -> Option<(i32, String, String)> {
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

/// Refreshes metadata for a Windows/macOS/Homebrew package manager using its own CLI.
pub fn refresh_provider(kind: PackageManagerKind) -> Result<EscalatedOutput, PlatformPackageError> {
    let plan = match kind {
        PackageManagerKind::Homebrew => CommandSpec::new("brew", ["update"]),
        PackageManagerKind::Winget => CommandSpec::new("winget", ["source", "update"]),
        PackageManagerKind::Scoop => CommandSpec::new("scoop", ["update"]),
        PackageManagerKind::Chocolatey => CommandSpec::new("choco", ["source", "list"]),
        PackageManagerKind::Msys2 => CommandSpec::new("pacman", ["-Sy"]),
        PackageManagerKind::WindowsApps | PackageManagerKind::MacosApps => {
            return Err(PlatformPackageError::Unsupported {
                provider: kind.as_str(),
                reason: "installed-app inventory providers do not have a remote metadata index"
                    .to_owned(),
            });
        }
    };
    Ok(run_with_escalation(&plan)?)
}

/// Parses `brew outdated --json=v2` structured JSON output (both formulae and casks).
pub fn parse_brew_outdated_json(json_text: &str) -> Vec<NativeOutdatedPackage> {
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(formulae) = val.get("formulae").and_then(Value::as_array) {
        for item in formulae {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let installed = item
                .get("installed_versions")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(Value::as_str)
                .unwrap_or_default();
            let current = item
                .get("current_version")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !name.is_empty() && !current.is_empty() {
                out.push(NativeOutdatedPackage {
                    provider: "homebrew".to_owned(),
                    id: name.to_owned(),
                    name: name.to_owned(),
                    installed_version: installed.to_owned(),
                    candidate_version: current.to_owned(),
                    is_cask: false,
                });
            }
        }
    }
    if let Some(casks) = val.get("casks").and_then(Value::as_array) {
        for item in casks {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let installed = item
                .get("installed_versions")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(Value::as_str)
                .or_else(|| item.get("installed_versions").and_then(Value::as_str))
                .unwrap_or_default();
            let current = item
                .get("current_version")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !name.is_empty() && !current.is_empty() {
                out.push(NativeOutdatedPackage {
                    provider: "homebrew".to_owned(),
                    id: name.to_owned(),
                    name: name.to_owned(),
                    installed_version: installed.to_owned(),
                    candidate_version: current.to_owned(),
                    is_cask: true,
                });
            }
        }
    }
    out
}

/// Parses `winget upgrade --accept-source-agreements` tabular output.
pub fn parse_winget_upgrade_output(output: &str) -> Vec<NativeOutdatedPackage> {
    let mut out = Vec::new();
    let mut past_sep = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().all(|c| c == '-') && trimmed.len() >= 10 {
            past_sep = true;
            continue;
        }
        if !past_sep {
            continue;
        }
        if trimmed.ends_with("upgrades available.") || trimmed.starts_with("The following ") {
            break;
        }
        // Columns are separated by 2+ spaces: Name  Id  Version  Available  [Source]
        let cols: Vec<&str> = trimmed
            .split("  ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() >= 4 {
            out.push(NativeOutdatedPackage {
                provider: "winget".to_owned(),
                name: cols[0].to_owned(),
                id: cols[1].to_owned(),
                installed_version: cols[2].to_owned(),
                candidate_version: cols[3].to_owned(),
                is_cask: false,
            });
        }
    }
    out
}

/// Parses `choco outdated -r` pipe-delimited output (`name|current|available|pinned`).
pub fn parse_choco_outdated(output: &str) -> Vec<NativeOutdatedPackage> {
    let mut out = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.len() < 4 {
            continue;
        }
        if parts[3].eq_ignore_ascii_case("true") {
            continue;
        }
        let name = parts[0].trim();
        let installed = parts[1].trim();
        let available = parts[2].trim();
        if !name.is_empty() && !available.is_empty() {
            out.push(NativeOutdatedPackage {
                provider: "chocolatey".to_owned(),
                id: name.to_owned(),
                name: name.to_owned(),
                installed_version: installed.to_owned(),
                candidate_version: available.to_owned(),
                is_cask: false,
            });
        }
    }
    out
}

/// Parses `scoop status` tabular output.
pub fn parse_scoop_status(output: &str) -> Vec<NativeOutdatedPackage> {
    let mut out = Vec::new();
    let mut past_sep = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("----") {
            past_sep = true;
            continue;
        }
        if !past_sep {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 3 && cols[1] != cols[2] {
            out.push(NativeOutdatedPackage {
                provider: "scoop".to_owned(),
                id: cols[0].to_owned(),
                name: cols[0].to_owned(),
                installed_version: cols[1].to_owned(),
                candidate_version: cols[2].to_owned(),
                is_cask: false,
            });
        }
    }
    out
}

/// Resolves outdated packages using the platform package manager's native resolver (rootless).
pub fn list_outdated_native(
    kind: PackageManagerKind,
) -> Result<Vec<NativeOutdatedPackage>, PlatformPackageError> {
    match kind {
        PackageManagerKind::Homebrew => Ok(run_readonly("brew", &["outdated", "--json=v2"])
            .filter(|(c, _, _)| *c == 0)
            .map(|(_, stdout, _)| parse_brew_outdated_json(&stdout))
            .unwrap_or_default()),
        PackageManagerKind::Winget => Ok(run_readonly(
            "winget",
            &["upgrade", "--accept-source-agreements"],
        )
        .filter(|(c, _, _)| *c == 0)
        .map(|(_, stdout, _)| parse_winget_upgrade_output(&stdout))
        .unwrap_or_default()),
        PackageManagerKind::Scoop => Ok(run_readonly("scoop", &["status"])
            .filter(|(c, _, _)| *c == 0)
            .map(|(_, stdout, _)| parse_scoop_status(&stdout))
            .unwrap_or_default()),
        PackageManagerKind::Chocolatey => Ok(run_readonly("choco", &["outdated", "-r"])
            .filter(|(c, _, _)| *c == 0 || *c == 2)
            .map(|(_, stdout, _)| parse_choco_outdated(&stdout))
            .unwrap_or_default()),
        PackageManagerKind::Msys2 => {
            let map = run_readonly("pacman", &["-Qu"])
                .filter(|(c, _, _)| *c == 0)
                .map(|(_, stdout, _)| crate::system_pkg::native::parse_pacman_qu(&stdout))
                .unwrap_or_default();
            Ok(map
                .into_iter()
                .map(|(name, cand)| NativeOutdatedPackage {
                    provider: "msys2".to_owned(),
                    id: name.clone(),
                    name,
                    installed_version: String::new(),
                    candidate_version: cand,
                    is_cask: false,
                })
                .collect())
        }
        PackageManagerKind::WindowsApps | PackageManagerKind::MacosApps => Ok(Vec::new()),
    }
}

/// Searches available packages via the platform package manager's own CLI (rootless).
pub fn search_provider(
    kind: PackageManagerKind,
    query: &str,
) -> Result<Vec<PackageCandidate>, PlatformPackageError> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    match kind {
        PackageManagerKind::Homebrew => {
            let Some((0, stdout, _)) = run_readonly("brew", &["search", q]) else {
                return Ok(Vec::new());
            };
            let mut out = Vec::new();
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("==>") {
                    continue;
                }
                for token in trimmed.split_whitespace() {
                    out.push(PackageCandidate {
                        provider: PackageManagerKind::Homebrew,
                        id: token.to_owned(),
                        name: token.to_owned(),
                        version: String::new(),
                        download_url: None,
                        sha256: None,
                        homepage: None,
                        description: None,
                        metadata: BTreeMap::new(),
                    });
                }
            }
            Ok(out)
        }
        PackageManagerKind::Winget => {
            let Some((0, stdout, _)) =
                run_readonly("winget", &["search", "--accept-source-agreements", q])
            else {
                return Ok(Vec::new());
            };
            let mut out = Vec::new();
            let mut past_sep = false;
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.chars().all(|c| c == '-') && trimmed.len() >= 10 {
                    past_sep = true;
                    continue;
                }
                if !past_sep || trimmed.is_empty() {
                    continue;
                }
                let cols: Vec<&str> = trimmed
                    .split("  ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if cols.len() >= 3 {
                    out.push(PackageCandidate {
                        provider: PackageManagerKind::Winget,
                        id: cols[1].to_owned(),
                        name: cols[0].to_owned(),
                        version: cols[2].to_owned(),
                        download_url: None,
                        sha256: None,
                        homepage: None,
                        description: None,
                        metadata: BTreeMap::new(),
                    });
                }
            }
            Ok(out)
        }
        PackageManagerKind::Msys2 => {
            let records = run_readonly("pacman", &["-Ss", "--", q])
                .filter(|(c, _, _)| *c == 0)
                .map(|(_, stdout, _)| crate::system_pkg::native::parse_pacman_search(&stdout))
                .unwrap_or_default();
            Ok(records
                .into_iter()
                .map(|r| PackageCandidate {
                    provider: PackageManagerKind::Msys2,
                    id: r.name.clone(),
                    name: r.name,
                    version: r.version,
                    download_url: None,
                    sha256: None,
                    homepage: None,
                    description: r.description,
                    metadata: BTreeMap::new(),
                })
                .collect())
        }
        PackageManagerKind::Scoop | PackageManagerKind::Chocolatey => {
            let (bin, args): (&str, Vec<&str>) = if kind == PackageManagerKind::Scoop {
                ("scoop", vec!["search", q])
            } else {
                ("choco", vec!["search", "-r", q])
            };
            let Some((0, stdout, _)) = run_readonly(bin, &args) else {
                return Ok(Vec::new());
            };
            let mut out = Vec::new();
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("----") || trimmed.starts_with("Name ")
                {
                    continue;
                }
                if kind == PackageManagerKind::Chocolatey {
                    let parts: Vec<&str> = trimmed.split('|').collect();
                    if parts.len() >= 2 {
                        out.push(PackageCandidate {
                            provider: PackageManagerKind::Chocolatey,
                            id: parts[0].to_owned(),
                            name: parts[0].to_owned(),
                            version: parts[1].to_owned(),
                            download_url: None,
                            sha256: None,
                            homepage: None,
                            description: None,
                            metadata: BTreeMap::new(),
                        });
                    }
                } else {
                    let cols: Vec<&str> = trimmed.split_whitespace().collect();
                    if cols.len() >= 2 {
                        out.push(PackageCandidate {
                            provider: PackageManagerKind::Scoop,
                            id: cols[0].to_owned(),
                            name: cols[0].to_owned(),
                            version: cols[1].to_owned(),
                            download_url: None,
                            sha256: None,
                            homepage: None,
                            description: None,
                            metadata: BTreeMap::new(),
                        });
                    }
                }
            }
            Ok(out)
        }
        PackageManagerKind::WindowsApps | PackageManagerKind::MacosApps => Ok(Vec::new()),
    }
}
