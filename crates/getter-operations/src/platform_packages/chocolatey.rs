//! Direct Chocolatey `.nuspec` XML reader + Community Feed OData v2 API client.
//!
//! - Installed packages: directly parses `$ChocolateyInstall\lib\<pkg>\<pkg>.nuspec`
//!   (default `C:\ProgramData\chocolatey\lib`) via `roxmltree` (100% rootless).
//! - Upstream versions: queries Chocolatey Community Feed OData v2 XML API
//!   (`https://community.chocolatey.org/api/v2/FindPackagesById()?id='<id>'`).
//! - Install / upgrade: `choco install <id> -y` / `choco upgrade <id> -y` via
//!   `privilege_escalation::run_with_escalation` (rootless-first, UAC fallback).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::privilege_escalation::{run_with_escalation, CommandSpec, EscalatedOutput};

use super::{InstalledPackage, PackageCandidate, PackageManagerKind, PlatformPackageError};

pub const DEFAULT_CHOCOLATEY_API_BASE: &str = "https://community.chocolatey.org/api/v2";

/// Resolves Chocolatey's `lib` directory.
pub fn resolve_chocolatey_lib_dir(root_override: Option<&Path>) -> PathBuf {
    if let Some(root) = root_override {
        let lib = root.join("lib");
        return if lib.is_dir() {
            lib
        } else {
            root.to_path_buf()
        };
    }
    if let Some(base) = std::env::var_os("ChocolateyInstall").filter(|v| !v.is_empty()) {
        return PathBuf::from(base).join("lib");
    }
    PathBuf::from(r"C:\ProgramData\chocolatey\lib")
}

/// Parses a Chocolatey `.nuspec` XML file into an [`InstalledPackage`].
pub fn parse_nuspec_xml(
    xml: &str,
    nuspec_path: &Path,
) -> Result<InstalledPackage, PlatformPackageError> {
    let doc = roxmltree::Document::parse(xml).map_err(|err| PlatformPackageError::Parse {
        path: nuspec_path.to_path_buf(),
        message: format!("invalid .nuspec XML: {err}"),
    })?;

    let metadata_node = doc
        .root_element()
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "metadata")
        .ok_or_else(|| PlatformPackageError::Parse {
            path: nuspec_path.to_path_buf(),
            message: ".nuspec missing <metadata> element".to_owned(),
        })?;

    let child_text = |tag: &str| -> Option<String> {
        metadata_node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == tag)
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let id = child_text("id").ok_or_else(|| PlatformPackageError::Parse {
        path: nuspec_path.to_path_buf(),
        message: ".nuspec <metadata> missing <id>".to_owned(),
    })?;
    let version = child_text("version").unwrap_or_else(|| "unknown".to_owned());
    let name = child_text("title").unwrap_or_else(|| id.clone());
    let homepage = child_text("projectUrl");

    let mut metadata = BTreeMap::new();
    if let Some(authors) = child_text("authors") {
        metadata.insert("authors".to_owned(), authors);
    }
    if let Some(desc) = child_text("description") {
        metadata.insert("description".to_owned(), desc);
    }
    if let Some(tags) = child_text("tags") {
        metadata.insert("tags".to_owned(), tags);
    }

    Ok(InstalledPackage {
        provider: PackageManagerKind::Chocolatey,
        id,
        name,
        version,
        architecture: None,
        homepage,
        install_path: nuspec_path.parent().map(Path::to_path_buf),
        metadata,
    })
}

/// Lists installed Chocolatey packages by scanning `lib/<pkg>/*.nuspec`.
pub fn list_installed_chocolatey(
    root_override: Option<&Path>,
) -> Result<Vec<InstalledPackage>, PlatformPackageError> {
    let lib_dir = resolve_chocolatey_lib_dir(root_override);
    if !lib_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut packages = Vec::new();
    let entries = fs::read_dir(&lib_dir).map_err(|source| PlatformPackageError::Io {
        path: lib_dir.clone(),
        source,
    })?;
    for entry in entries.flatten() {
        let pkg_dir = entry.path();
        if !pkg_dir.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&pkg_dir) else {
            continue;
        };
        for file in files.flatten() {
            let path = file.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("nuspec"))
            {
                if let Ok(xml) = fs::read_to_string(&path) {
                    if let Ok(pkg) = parse_nuspec_xml(&xml, &path) {
                        packages.push(pkg);
                        break;
                    }
                }
            }
        }
    }
    packages.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(packages)
}

/// Parses a Chocolatey Community Feed OData v2 Atom/XML response into candidates.
pub fn parse_chocolatey_odata_feed(
    xml: &str,
) -> Result<Vec<PackageCandidate>, PlatformPackageError> {
    let doc = roxmltree::Document::parse(xml).map_err(|err| PlatformPackageError::Parse {
        path: PathBuf::from("<chocolatey-odata-feed>"),
        message: format!("invalid OData XML: {err}"),
    })?;

    let mut latest = Vec::new();
    let mut others = Vec::new();

    for entry in doc
        .root_element()
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "entry")
    {
        let title = entry
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "title")
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let download_url = entry
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "content")
            .and_then(|n| n.attribute("src"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let props = entry
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "properties");

        let prop_text = |name: &str| -> Option<String> {
            props?
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == name)
                .and_then(|n| n.text())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };

        let id = prop_text("Id")
            .or_else(|| title.clone())
            .unwrap_or_default();
        let Some(version) = prop_text("Version") else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        let is_latest =
            prop_text("IsLatestVersion").is_some_and(|v| v.eq_ignore_ascii_case("true"));

        let mut metadata = BTreeMap::new();
        metadata.insert("is_latest".to_owned(), is_latest.to_string());
        if let Some(hash_alg) = prop_text("PackageHashAlgorithm") {
            metadata.insert("hash_algorithm".to_owned(), hash_alg);
        }

        let candidate = PackageCandidate {
            provider: PackageManagerKind::Chocolatey,
            id: id.clone(),
            name: prop_text("Title").unwrap_or(id),
            version,
            download_url,
            sha256: prop_text("PackageHash"),
            homepage: prop_text("ProjectUrl"),
            description: prop_text("Description"),
            metadata,
        };

        if is_latest {
            latest.push(candidate);
        } else {
            others.push(candidate);
        }
    }

    latest.extend(others);
    Ok(latest)
}

/// Fetches upstream candidates for `package_id` from the Chocolatey Community Feed API.
pub fn check_chocolatey_candidates(
    package_id: &str,
    api_base_url: Option<&str>,
) -> Result<Vec<PackageCandidate>, PlatformPackageError> {
    let trimmed = package_id.trim();
    if trimmed.is_empty() {
        return Err(PlatformPackageError::InvalidArgument(
            "chocolatey package_id cannot be empty".to_owned(),
        ));
    }
    let base = api_base_url
        .unwrap_or(DEFAULT_CHOCOLATEY_API_BASE)
        .trim_end_matches('/');
    let escaped = trimmed.replace('\'', "''");
    let url = format!("{base}/FindPackagesById()?id='{escaped}'");

    let mut resp = ureq::get(&url)
        .header("Accept", "application/atom+xml,application/xml")
        .call()
        .map_err(|err| PlatformPackageError::Network {
            url: url.clone(),
            message: err.to_string(),
        })?;
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|err| PlatformPackageError::Network {
            url,
            message: err.to_string(),
        })?;
    parse_chocolatey_odata_feed(&body)
}

/// Builds the structured argv command for `choco install` or `choco upgrade`.
pub fn build_chocolatey_command(package_id: &str, upgrade: bool) -> CommandSpec {
    let subcmd = if upgrade { "upgrade" } else { "install" };
    CommandSpec::new("choco", [subcmd, package_id, "-y"])
}

/// Runs `choco install` / `choco upgrade` rootless-first with UAC fallback.
pub fn run_chocolatey_operation(
    package_id: &str,
    upgrade: bool,
) -> Result<EscalatedOutput, PlatformPackageError> {
    let spec = build_chocolatey_command(package_id, upgrade);
    run_with_escalation(&spec).map_err(PlatformPackageError::from)
}
