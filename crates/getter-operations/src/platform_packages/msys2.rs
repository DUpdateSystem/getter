//! Direct MSYS2 pacman local database (`desc`) reader + MSYS2 pacman operations.
//!
//! Directly parses `$MSYS2_ROOT/var/lib/pacman/local/*/desc` (default `C:\msys64\var\lib\pacman\local`)
//! in pure Rust with zero subprocesses and zero elevation needed for reading.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::privilege_escalation::{run_with_escalation, CommandSpec, EscalatedOutput};

use super::{InstalledPackage, PackageManagerKind, PlatformPackageError};

/// Resolves MSYS2 pacman local database directories.
pub fn resolve_msys2_local_db_dirs(root_override: Option<&Path>) -> Vec<PathBuf> {
    if let Some(root) = root_override {
        let nested = root.join("var").join("lib").join("pacman").join("local");
        if nested.is_dir() {
            return vec![nested];
        }
        return vec![root.to_path_buf()];
    }
    let mut dirs = Vec::new();
    if let Some(root) = std::env::var_os("MSYS2_ROOT").filter(|v| !v.is_empty()) {
        dirs.push(
            PathBuf::from(root)
                .join("var")
                .join("lib")
                .join("pacman")
                .join("local"),
        );
    }
    for default_root in [r"C:\msys64", r"C:\msys32"] {
        let candidate = PathBuf::from(default_root)
            .join("var")
            .join("lib")
            .join("pacman")
            .join("local");
        if !dirs.contains(&candidate) {
            dirs.push(candidate);
        }
    }
    dirs
}

/// Parses an ALPM / pacman `desc` file into an installed package record.
///
/// Format:
/// ```text
/// %NAME%
/// mingw-w64-x86_64-gcc
///
/// %VERSION%
/// 14.2.0-1
/// ```
pub fn parse_pacman_desc(text: &str, entry_dir: Option<&Path>) -> Option<InstalledPackage> {
    let mut sections: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_key: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            current_key = None;
            continue;
        }
        if trimmed.starts_with('%') && trimmed.ends_with('%') && trimmed.len() > 2 {
            let key = trimmed[1..trimmed.len() - 1].to_ascii_uppercase();
            sections.entry(key.clone()).or_default();
            current_key = Some(key);
            continue;
        }
        if let Some(ref key) = current_key {
            sections
                .entry(key.clone())
                .or_default()
                .push(trimmed.to_owned());
        }
    }

    let first = |k: &str| -> Option<String> {
        sections
            .get(k)
            .and_then(|v| v.first())
            .filter(|s| !s.is_empty())
            .cloned()
    };

    let name = first("NAME")?;
    let version = first("VERSION").unwrap_or_else(|| "unknown".to_owned());
    let architecture = first("ARCH");
    let homepage = first("URL");

    let mut metadata = BTreeMap::new();
    if let Some(desc) = first("DESC") {
        metadata.insert("description".to_owned(), desc);
    }
    if let Some(size) = first("SIZE") {
        metadata.insert("size_bytes".to_owned(), size);
    }
    if let Some(installdate) = first("INSTALLDATE") {
        metadata.insert("install_date".to_owned(), installdate);
    }
    if let Some(deps) = sections.get("DEPENDS") {
        if !deps.is_empty() {
            metadata.insert("depends".to_owned(), deps.join(", "));
        }
    }

    Some(InstalledPackage {
        provider: PackageManagerKind::Msys2,
        id: name.clone(),
        name,
        version,
        architecture,
        homepage,
        install_path: entry_dir.map(Path::to_path_buf),
        metadata,
    })
}

/// Lists installed MSYS2 packages by directly reading `var/lib/pacman/local/*/desc`.
pub fn list_installed_msys2(
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let mut by_id: BTreeMap<String, InstalledPackage> = BTreeMap::new();
    for db_dir in resolve_msys2_local_db_dirs(root_override) {
        if !db_dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&db_dir).map_err(|source| PlatformPackageError::Io {
            path: db_dir.clone(),
            source,
        })?;
        for entry in entries.flatten() {
            let pkg_dir = entry.path();
            if !pkg_dir.is_dir() {
                continue;
            }
            let desc_path = pkg_dir.join("desc");
            if !desc_path.is_file() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&desc_path) {
                if let Some(pkg) = parse_pacman_desc(&raw, Some(&pkg_dir)) {
                    by_id.insert(pkg.id.clone(), pkg);
                }
            }
        }
    }
    Ok(by_id.into_values().collect())
}

/// Builds the structured argv command for MSYS2 `pacman` install or upgrade.
pub fn build_msys2_command(package_id: &str, upgrade: bool) -> CommandSpec {
    if upgrade {
        CommandSpec::new("pacman", ["-Syu", "--noconfirm", package_id])
    } else {
        CommandSpec::new("pacman", ["-S", "--noconfirm", package_id])
    }
}

/// Runs MSYS2 `pacman` install / upgrade rootless-first with UAC fallback.
pub fn run_msys2_operation(
    package_id: &str,
    upgrade: bool,
) -> Result<EscalatedOutput, PlatformPackageError> {
    let spec = build_msys2_command(package_id, upgrade);
    run_with_escalation(&spec).map_err(PlatformPackageError::from)
}
