//! Provider executor scaffolding for the UpgradeAll getter rewrite.
//!
//! Real network/provider execution is intentionally deferred to later slices.
//! The current provider code is fixture-backed and keeps parsing/normalization in
//! Rust getter so Flutter and Android adapter glue do not learn provider formats.

pub mod coolapk;
pub mod gitlab;
pub mod gitlab_commit;
pub mod lsposed;

pub use coolapk::{
    coolapk_update_candidates, matches_coolapk_legacy_hub, parse_coolapk_detail,
    parse_coolapk_history, COOLAPK_API_BASE, COOLAPK_LEGACY_HUB_UUID, COOLAPK_PROVIDER_ID,
};
pub use getter_core as core;
pub use gitlab::{
    gitlab_release_update_candidates, matches_gitlab_legacy_hub, parse_gitlab_releases_json,
    GitlabRelease, DEFAULT_GITLAB_WEB_BASE_URL, GITLAB_LEGACY_HUB_UUID, GITLAB_PROVIDER_ID,
};
pub use gitlab_commit::{
    gitlab_commit_update_candidate, matches_gitlab_commit_legacy_hub, parse_gitlab_commits_json,
    GitlabCommit, GITLAB_COMMIT_LEGACY_HUB_UUID, GITLAB_COMMIT_PROVIDER_ID,
};
pub use lsposed::{
    lsposed_module, lsposed_update_candidates, lsposed_update_candidates_with_options,
    matches_lsposed_legacy_hub, parse_lsposed_modules_json, resolve_lsposed_endpoint,
    LsposedCandidateOptions, LsposedEndpoint, LsposedModule, LSPOSED_BACKUP_ENDPOINT_ID,
    LSPOSED_BACKUP_MODULES_URL, LSPOSED_CUSTOM_ENDPOINT_ID, LSPOSED_LEGACY_HUB_UUID,
    LSPOSED_MODULES_URL, LSPOSED_OFFICIAL_ENDPOINT_ID, LSPOSED_PROVIDER_ID,
};

use getter_core::{
    update::is_android_apk_artifact, ResolvedPackage, UpdateArtifact, UpdateCandidate,
};
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};

/// Mock provider that returns the static `updates` candidates materialized from
/// a resolved Lua package table.
///
/// This is development scaffolding, not the final live provider model. Keeping
/// it behind a provider-shaped boundary prevents operation code from treating
/// `package.updates` as the product update-check architecture.
#[derive(Debug, Default, Clone, Copy)]
pub struct StaticPackageUpdatesProvider;

impl StaticPackageUpdatesProvider {
    pub fn check_updates(self, package: &ResolvedPackage) -> Vec<UpdateCandidate> {
        package.updates.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdroidCatalog {
    pub endpoint: FdroidEndpoint,
    pub apps: Vec<FdroidApp>,
}

impl FdroidCatalog {
    pub fn app(&self, package_name: &str) -> Option<&FdroidApp> {
        self.apps
            .iter()
            .find(|app| app.package_name == package_name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdroidEndpoint {
    pub name: Option<String>,
    pub url: Option<String>,
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdroidApp {
    pub package_name: String,
    pub name: Option<String>,
    pub summary: Option<String>,
    pub packages: Vec<FdroidRelease>,
}

impl FdroidApp {
    pub fn update_candidates(&self, endpoint: &FdroidEndpoint) -> Vec<UpdateCandidate> {
        self.packages
            .iter()
            .map(|release| release.update_candidate(endpoint))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdroidRelease {
    pub version: String,
    pub version_code: Option<i64>,
    pub apk_name: String,
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

impl FdroidRelease {
    fn update_candidate(&self, endpoint: &FdroidEndpoint) -> UpdateCandidate {
        UpdateCandidate {
            version: self.version.clone(),
            version_code: self.version_code,
            changelog: None,
            channel: None,
            source: Some("fdroid".to_owned()),
            artifacts: vec![UpdateArtifact {
                name: self.apk_name.clone(),
                url: endpoint
                    .url
                    .as_deref()
                    .map(|base| fdroid_artifact_url(base, &self.apk_name))
                    .unwrap_or_else(|| self.apk_name.clone()),
                content_type: None,
                file_name: Some(self.apk_name.clone()),
                sha256: self.sha256.clone(),
                checksum_url: None,
                size: self.size,
                manual_only: false,
            }],
            install: None,
            depends: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FdroidCatalogError {
    #[error("failed to parse F-Droid catalog XML: {0}")]
    Xml(#[from] roxmltree::Error),
    #[error("failed to parse F-Droid catalog JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("F-Droid catalog is missing required field {field} for {context}")]
    MissingField {
        context: String,
        field: &'static str,
    },
    #[error("F-Droid catalog field {field} for {context} is invalid: {value}")]
    InvalidField {
        context: String,
        field: &'static str,
        value: String,
    },
}

pub fn parse_fdroid_index_xml(xml: &str) -> Result<FdroidCatalog, FdroidCatalogError> {
    let document = Document::parse(xml)?;
    let root = document.root_element();
    let repo = child_element(root, "repo");
    let endpoint = FdroidEndpoint {
        name: repo
            .and_then(|node| node.attribute("name"))
            .map(str::to_owned),
        url: repo
            .and_then(|node| node.attribute("url"))
            .map(str::to_owned),
        timestamp: repo
            .and_then(|node| node.attribute("timestamp"))
            .map(str::to_owned),
    };
    let apps = root
        .children()
        .filter(|node| node.has_tag_name("application"))
        .map(parse_fdroid_app)
        .collect::<Result<_, _>>()?;

    Ok(FdroidCatalog { endpoint, apps })
}

/// Parses an F-Droid index document, accepting either the v1 `index.xml`
/// format or the v2 `index-v2.json` format (detected from the first
/// non-whitespace character).
pub fn parse_fdroid_index_document(document: &str) -> Result<FdroidCatalog, FdroidCatalogError> {
    if document.trim_start().starts_with('{') {
        parse_fdroid_index_v2_json(document)
    } else {
        parse_fdroid_index_xml(document)
    }
}

/// The signed `entry.json` of an F-Droid v2 repository. It pins the expected
/// SHA-256 and size of `index-v2.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdroidEntry {
    pub timestamp: i64,
    pub version: i64,
    pub index: FdroidEntryFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdroidEntryFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

pub fn parse_fdroid_entry_json(json: &str) -> Result<FdroidEntry, FdroidCatalogError> {
    let entry: FdroidEntry = serde_json::from_str(json)?;
    if !entry.index.name.starts_with('/')
        || entry.index.name.contains("..")
        || entry.index.sha256.len() != 64
        || !entry
            .index
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(FdroidCatalogError::InvalidField {
            context: "entry.json".to_owned(),
            field: "index",
            value: format!("{}:{}", entry.index.name, entry.index.sha256),
        });
    }
    Ok(entry)
}

#[derive(Debug, Deserialize)]
struct V2Index {
    repo: V2Repo,
    #[serde(default)]
    packages: std::collections::BTreeMap<String, V2Package>,
}

#[derive(Debug, Deserialize)]
struct V2Repo {
    #[serde(default)]
    name: Option<serde_json::Value>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    timestamp: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct V2Package {
    #[serde(default)]
    metadata: V2Metadata,
    #[serde(default)]
    versions: std::collections::BTreeMap<String, V2Version>,
}

#[derive(Debug, Default, Deserialize)]
struct V2Metadata {
    #[serde(default)]
    name: Option<serde_json::Value>,
    #[serde(default)]
    summary: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct V2Version {
    file: V2File,
    manifest: V2Manifest,
}

#[derive(Debug, Deserialize)]
struct V2File {
    name: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct V2Manifest {
    #[serde(default)]
    version_name: Option<String>,
    #[serde(default)]
    version_code: Option<i64>,
}

/// Picks a display string from an F-Droid v2 localized map (`en-US` first,
/// then any English locale, then the first entry) or a plain string.
fn v2_localized(value: Option<&serde_json::Value>) -> Option<String> {
    let value = value?;
    if let Some(text) = value.as_str() {
        return Some(text.to_owned()).filter(|text| !text.trim().is_empty());
    }
    let map = value.as_object()?;
    map.get("en-US")
        .or_else(|| {
            map.iter()
                .find(|(key, _)| key.starts_with("en"))
                .map(|(_, value)| value)
        })
        .or_else(|| map.values().next())
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// Parses an F-Droid v2 `index-v2.json` into the same catalog model as the v1
/// XML index. Releases are ordered newest first by version code.
pub fn parse_fdroid_index_v2_json(json: &str) -> Result<FdroidCatalog, FdroidCatalogError> {
    let index: V2Index = serde_json::from_str(json)?;
    let endpoint = FdroidEndpoint {
        name: v2_localized(index.repo.name.as_ref()),
        url: index.repo.address,
        timestamp: index.repo.timestamp.map(|value| value.to_string()),
    };
    let mut apps = Vec::with_capacity(index.packages.len());
    for (package_name, package) in index.packages {
        if package_name.trim().is_empty() {
            return Err(FdroidCatalogError::MissingField {
                context: "packages".to_owned(),
                field: "id",
            });
        }
        let mut packages = Vec::with_capacity(package.versions.len());
        for version in package.versions.into_values() {
            let version_name =
                version
                    .manifest
                    .version_name
                    .ok_or_else(|| FdroidCatalogError::MissingField {
                        context: package_name.clone(),
                        field: "versionName",
                    })?;
            let apk_name = version.file.name.trim_start_matches('/').to_owned();
            if apk_name.is_empty() {
                return Err(FdroidCatalogError::MissingField {
                    context: package_name.clone(),
                    field: "file.name",
                });
            }
            packages.push(FdroidRelease {
                version: version_name,
                version_code: version.manifest.version_code,
                apk_name,
                sha256: version.file.sha256.filter(|value| !value.is_empty()),
                size: version.file.size,
            });
        }
        packages.sort_by_key(|release| std::cmp::Reverse(release.version_code));
        apps.push(FdroidApp {
            name: v2_localized(package.metadata.name.as_ref()),
            summary: v2_localized(package.metadata.summary.as_ref()),
            package_name,
            packages,
        });
    }
    Ok(FdroidCatalog { endpoint, apps })
}

fn parse_fdroid_app(app: Node<'_, '_>) -> Result<FdroidApp, FdroidCatalogError> {
    let package_name = app
        .attribute("id")
        .map(str::to_owned)
        .or_else(|| child_text(app, "id"))
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| FdroidCatalogError::MissingField {
            context: "application".to_owned(),
            field: "id",
        })?;
    let packages = app
        .children()
        .filter(|node| node.has_tag_name("package"))
        .map(|package| parse_fdroid_release(&package_name, package))
        .collect::<Result<_, _>>()?;

    Ok(FdroidApp {
        package_name,
        name: child_text(app, "name"),
        summary: child_text(app, "summary"),
        packages,
    })
}

fn parse_fdroid_release(
    package_name: &str,
    package: Node<'_, '_>,
) -> Result<FdroidRelease, FdroidCatalogError> {
    let version = required_child_text(package, package_name, "version")?;
    let apk_name = required_child_text(package, package_name, "apkname")?;
    let version_code = child_text(package, "versioncode")
        .map(|value| parse_i64(package_name, "versioncode", &value))
        .transpose()?;
    let size = child_text(package, "size")
        .map(|value| parse_u64(package_name, "size", &value))
        .transpose()?;
    let sha256 = package
        .children()
        .find(|node| node.has_tag_name("hash") && node.attribute("type") == Some("sha256"))
        .and_then(|node| node.text())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);

    Ok(FdroidRelease {
        version,
        version_code,
        apk_name,
        sha256,
        size,
    })
}

fn required_child_text(
    parent: Node<'_, '_>,
    context: &str,
    field: &'static str,
) -> Result<String, FdroidCatalogError> {
    child_text(parent, field).ok_or_else(|| FdroidCatalogError::MissingField {
        context: context.to_owned(),
        field,
    })
}

fn child_text(parent: Node<'_, '_>, tag: &str) -> Option<String> {
    child_element(parent, tag)
        .and_then(|node| node.text())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn child_element<'a>(parent: Node<'a, 'a>, tag: &str) -> Option<Node<'a, 'a>> {
    parent.children().find(|node| node.has_tag_name(tag))
}

fn parse_i64(context: &str, field: &'static str, value: &str) -> Result<i64, FdroidCatalogError> {
    value.parse().map_err(|_| FdroidCatalogError::InvalidField {
        context: context.to_owned(),
        field,
        value: value.to_owned(),
    })
}

fn parse_u64(context: &str, field: &'static str, value: &str) -> Result<u64, FdroidCatalogError> {
    value.parse().map_err(|_| FdroidCatalogError::InvalidField {
        context: context.to_owned(),
        field,
        value: value.to_owned(),
    })
}

fn fdroid_artifact_url(base: &str, apk_name: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), apk_name)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubRelease {
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub assets: Vec<GithubReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubCommit {
    pub sha: String,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub commit: GithubCommitDetails,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubCommitDetails {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub author: Option<GithubCommitActor>,
    #[serde(default)]
    pub committer: Option<GithubCommitActor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubCommitActor {
    #[serde(default)]
    pub date: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubLiveRevision {
    pub version: String,
    pub revision: String,
    pub live: bool,
    pub source: String,
    pub published_at: Option<String>,
    pub html_url: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GithubReleaseCandidateOptions {
    pub include_prereleases: bool,
    pub asset_filter: GithubAssetFilter,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GithubAssetFilter {
    pub include: Option<String>,
    pub exclude: Option<String>,
    /// When true, only installable Android APK assets are kept (rejecting
    /// `.asc`, `.sig`, `.apk.sig`, checksums, and non-APK files).
    pub apk_only: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum GithubProviderError {
    #[error("failed to parse GitHub provider JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid GitHub commit field {field}: {message}")]
    InvalidCommit {
        field: &'static str,
        message: String,
    },
    #[error("invalid GitHub asset {filter_kind} regex '{pattern}': {source}")]
    AssetFilterRegex {
        filter_kind: &'static str,
        pattern: String,
        #[source]
        source: regex::Error,
    },
}

pub fn parse_github_releases_json(json: &str) -> Result<Vec<GithubRelease>, GithubProviderError> {
    Ok(serde_json::from_str(json)?)
}

pub fn parse_github_commit_json(json: &str) -> Result<GithubCommit, GithubProviderError> {
    Ok(serde_json::from_str(json)?)
}

pub fn github_latest_commit_live_revision(
    commit: &GithubCommit,
) -> Result<GithubLiveRevision, GithubProviderError> {
    let revision = commit.sha.trim();
    if revision.is_empty() {
        return Err(GithubProviderError::InvalidCommit {
            field: "sha",
            message: "commit sha must not be empty".to_owned(),
        });
    }

    Ok(GithubLiveRevision {
        version: revision.to_owned(),
        revision: revision.to_owned(),
        live: true,
        source: "github".to_owned(),
        published_at: commit
            .commit
            .author
            .as_ref()
            .and_then(|author| author.date.clone())
            .or_else(|| {
                commit
                    .commit
                    .committer
                    .as_ref()
                    .and_then(|committer| committer.date.clone())
            }),
        html_url: commit.html_url.clone(),
        message: commit.commit.message.clone(),
    })
}

pub fn github_release_update_candidates(
    releases: &[GithubRelease],
    options: &GithubReleaseCandidateOptions,
) -> Result<Vec<UpdateCandidate>, GithubProviderError> {
    let filter = CompiledGithubAssetFilter::new(&options.asset_filter)?;
    Ok(releases
        .iter()
        .filter(|release| !release.draft)
        .filter(|release| options.include_prereleases || !release.prerelease)
        .filter_map(|release| github_release_update_candidate(release, &filter))
        .collect())
}

fn github_release_update_candidate(
    release: &GithubRelease,
    filter: &CompiledGithubAssetFilter,
) -> Option<UpdateCandidate> {
    let checksum_entries: Vec<(&str, &str)> = release
        .assets
        .iter()
        .map(|asset| (asset.name.as_str(), asset.browser_download_url.as_str()))
        .collect();
    let mut artifacts = release
        .assets
        .iter()
        .filter(|asset| filter.matches(asset))
        .map(|asset| github_asset_update_artifact(asset, &checksum_entries))
        .collect::<Vec<_>>();
    if filter.apk_only {
        for artifact in &mut artifacts {
            artifact.manual_only = !is_android_apk_artifact(artifact);
        }
        artifacts.sort_by_key(|artifact| artifact.manual_only);
    }
    if artifacts.is_empty() {
        return None;
    }

    Some(UpdateCandidate {
        version: release.tag_name.clone(),
        version_code: None,
        changelog: release.body.clone(),
        channel: release.prerelease.then(|| "prerelease".to_owned()),
        source: Some("github".to_owned()),
        artifacts,
        install: None,
        depends: Vec::new(),
    })
}

fn github_asset_update_artifact(
    asset: &GithubReleaseAsset,
    release_entries: &[(&str, &str)],
) -> UpdateArtifact {
    let sha256 = github_asset_sha256(asset.digest.as_deref());
    let checksum_url = if sha256.is_none() {
        find_companion_checksum_url(release_entries, &asset.name)
    } else {
        None
    };
    UpdateArtifact {
        name: asset.name.clone(),
        url: asset.browser_download_url.clone(),
        content_type: asset.content_type.clone(),
        file_name: Some(asset.name.clone()),
        sha256,
        checksum_url,
        size: asset.size,
        manual_only: false,
    }
}

fn github_asset_sha256(digest: Option<&str>) -> Option<String> {
    digest
        .and_then(|value| value.strip_prefix("sha256:"))
        .filter(|value| {
            value.len() == 64 && value.chars().all(|character| character.is_ascii_hexdigit())
        })
        .map(str::to_ascii_lowercase)
}

const CHECKSUM_MANIFEST_NAMES: &[&str] = &[
    "sha256sums",
    "sha256sums.txt",
    "sha256sum",
    "sha256sum.txt",
    "checksums.txt",
    "checksums.sha256",
    "checksums",
    "sha256.txt",
];

fn is_checksum_asset_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    CHECKSUM_MANIFEST_NAMES.contains(&lower.as_str())
        || lower.ends_with(".sha256")
        || lower.ends_with(".sha256sum")
        || lower.ends_with(".sha256.txt")
}

/// Finds the best companion SHA-256 checksum asset URL in `entries` (`(name, url)`)
/// for `asset_name`. Prefers exact sidecars (`<asset>.sha256`, `<asset>.sha256sum`,
/// `<asset>.sha256.txt`) over release-wide manifests (`SHA256SUMS`, `checksums.txt`, etc.).
pub fn find_companion_checksum_url(entries: &[(&str, &str)], asset_name: &str) -> Option<String> {
    let trimmed = asset_name.trim();
    if trimmed.is_empty() || is_checksum_asset_name(trimmed) {
        return None;
    }
    let target = trimmed.to_ascii_lowercase();
    let exact_sidecars = [
        format!("{target}.sha256"),
        format!("{target}.sha256sum"),
        format!("{target}.sha256.txt"),
    ];
    let mut manifest_url: Option<String> = None;
    for &(entry_name, entry_url) in entries {
        if entry_name.trim().is_empty() || entry_url.trim().is_empty() {
            continue;
        }
        let lower = entry_name.trim().to_ascii_lowercase();
        if exact_sidecars.iter().any(|sidecar| sidecar == &lower) {
            return Some(entry_url.to_owned());
        }
        if manifest_url.is_none() && CHECKSUM_MANIFEST_NAMES.contains(&lower.as_str()) {
            manifest_url = Some(entry_url.to_owned());
        }
    }
    manifest_url
}

struct CompiledGithubAssetFilter {
    include: Option<regex::Regex>,
    exclude: Option<regex::Regex>,
    apk_only: bool,
}

impl CompiledGithubAssetFilter {
    fn new(filter: &GithubAssetFilter) -> Result<Self, GithubProviderError> {
        Ok(Self {
            include: compile_github_asset_regex("include", filter.include.as_deref())?,
            exclude: compile_github_asset_regex("exclude", filter.exclude.as_deref())?,
            apk_only: filter.apk_only,
        })
    }

    fn matches(&self, asset: &GithubReleaseAsset) -> bool {
        // apk_only no longer drops assets here: non-APK assets are kept and
        // flagged `manual_only` so they stay available for manual selection,
        // matching the Lua provider.
        self.include
            .as_ref()
            .is_none_or(|include| include.is_match(&asset.name))
            && !self
                .exclude
                .as_ref()
                .is_some_and(|exclude| exclude.is_match(&asset.name))
    }
}

fn compile_github_asset_regex(
    filter_kind: &'static str,
    pattern: Option<&str>,
) -> Result<Option<regex::Regex>, GithubProviderError> {
    pattern
        .map(|pattern| {
            regex::Regex::new(pattern).map_err(|source| GithubProviderError::AssetFilterRegex {
                filter_kind,
                pattern: pattern.to_owned(),
                source,
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_core::PackagePermissions;

    const FDROID_FIXTURE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<fdroid>
  <repo name="F-Droid" timestamp="1700000000" url="https://f-droid.org/repo" />
  <application id="org.fdroid.fdroid">
    <id>org.fdroid.fdroid</id>
    <name>F-Droid</name>
    <summary>App repository client</summary>
    <package>
      <version>1.20.0</version>
      <versioncode>1020000</versioncode>
      <apkname>org.fdroid.fdroid_1020000.apk</apkname>
      <hash type="sha256">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</hash>
      <size>1234567</size>
    </package>
    <package>
      <version>1.19.0</version>
      <versioncode>1019000</versioncode>
      <apkname>org.fdroid.fdroid_1019000.apk</apkname>
      <hash type="sha256">bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</hash>
      <size>1111111</size>
    </package>
  </application>
</fdroid>
"#;

    #[test]
    fn static_provider_returns_package_declared_update_candidates() {
        let package = ResolvedPackage {
            id: "android/org.fdroid.fdroid".parse().unwrap(),
            name: "F-Droid".to_owned(),
            repository: "official".parse().unwrap(),
            installed: Vec::new(),
            permissions: PackagePermissions::default(),
            source_priority: Vec::new(),
            depends: Vec::new(),
            updates: vec![UpdateCandidate {
                version: "1.2.0".to_owned(),
                version_code: None,
                changelog: None,
                channel: Some("stable".to_owned()),
                source: Some("fixture".to_owned()),
                artifacts: Vec::new(),
                install: None,
                depends: Vec::new(),
            }],
        };

        let candidates = StaticPackageUpdatesProvider.check_updates(&package);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].version, "1.2.0");
        assert_eq!(candidates[0].source.as_deref(), Some("fixture"));
    }

    #[test]
    fn parses_fdroid_index_xml_into_catalog_facts() {
        let catalog = parse_fdroid_index_xml(FDROID_FIXTURE).unwrap();

        assert_eq!(catalog.endpoint.name.as_deref(), Some("F-Droid"));
        assert_eq!(
            catalog.endpoint.url.as_deref(),
            Some("https://f-droid.org/repo")
        );
        let app = catalog.app("org.fdroid.fdroid").unwrap();
        assert_eq!(app.name.as_deref(), Some("F-Droid"));
        assert_eq!(app.summary.as_deref(), Some("App repository client"));
        assert_eq!(app.packages.len(), 2);
        assert_eq!(app.packages[0].version, "1.20.0");
        assert_eq!(app.packages[0].version_code, Some(1020000));
        assert_eq!(
            app.packages[0].sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(app.packages[0].size, Some(1234567));
    }

    #[test]
    fn normalizes_fdroid_releases_to_update_candidates() {
        let catalog = parse_fdroid_index_xml(FDROID_FIXTURE).unwrap();
        let app = catalog.app("org.fdroid.fdroid").unwrap();

        let candidates = app.update_candidates(&catalog.endpoint);

        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].version, "1.20.0");
        assert_eq!(candidates[0].version_code, Some(1020000));
        assert_eq!(candidates[0].source.as_deref(), Some("fdroid"));
        let artifact = &candidates[0].artifacts[0];
        assert_eq!(artifact.name, "org.fdroid.fdroid_1020000.apk");
        assert_eq!(
            artifact.url,
            "https://f-droid.org/repo/org.fdroid.fdroid_1020000.apk"
        );
        assert_eq!(
            artifact.file_name.as_deref(),
            Some("org.fdroid.fdroid_1020000.apk")
        );
        assert_eq!(
            artifact.sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(artifact.size, Some(1234567));
    }

    #[test]
    fn malformed_fdroid_index_reports_parse_error() {
        let error = parse_fdroid_index_xml("<fdroid><application></fdroid>").unwrap_err();

        assert!(matches!(error, FdroidCatalogError::Xml(_)));
    }

    #[test]
    fn parses_github_releases_json_into_provider_facts() {
        let releases = parse_github_releases_json(GITHUB_RELEASES_FIXTURE).unwrap();

        assert_eq!(releases.len(), 3);
        let release = &releases[0];
        assert_eq!(release.tag_name, "v1.2.0");
        assert_eq!(release.name.as_deref(), Some("Release 1.2.0"));
        assert_eq!(release.body.as_deref(), Some("Release notes"));
        assert!(!release.draft);
        assert!(!release.prerelease);
        assert_eq!(
            release.published_at.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        assert_eq!(release.assets.len(), 3);
        let asset = &release.assets[0];
        assert_eq!(asset.name, "app-release.apk");
        assert_eq!(
            asset.content_type.as_deref(),
            Some("application/vnd.android.package-archive")
        );
        assert_eq!(asset.size, Some(1234));
        assert_eq!(
            asset.browser_download_url,
            "https://github.com/example/app/releases/download/v1.2.0/app-release.apk"
        );
        assert_eq!(
            asset.digest.as_deref(),
            Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn normalizes_github_release_assets_to_update_candidates_with_filters() {
        let releases = parse_github_releases_json(GITHUB_RELEASES_FIXTURE).unwrap();
        let options = GithubReleaseCandidateOptions {
            asset_filter: GithubAssetFilter {
                include: Some(r"\.apk$".to_owned()),
                exclude: Some("debug".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        };

        let candidates = github_release_update_candidates(&releases, &options).unwrap();

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].version, "v1.2.0");
        assert_eq!(candidates[0].changelog.as_deref(), Some("Release notes"));
        assert_eq!(candidates[0].source.as_deref(), Some("github"));
        assert_eq!(candidates[0].artifacts.len(), 1);
        let artifact = &candidates[0].artifacts[0];
        assert_eq!(artifact.name, "app-release.apk");
        assert_eq!(
            artifact.url,
            "https://github.com/example/app/releases/download/v1.2.0/app-release.apk"
        );
        assert_eq!(
            artifact.content_type.as_deref(),
            Some("application/vnd.android.package-archive")
        );
        assert_eq!(artifact.file_name.as_deref(), Some("app-release.apk"));
        assert_eq!(
            artifact.sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(artifact.size, Some(1234));
    }

    #[test]
    fn ignores_unrecognized_github_asset_digests() {
        let releases = parse_github_releases_json(GITHUB_INVALID_DIGEST_FIXTURE).unwrap();

        let candidates = github_release_update_candidates(
            &releases,
            &GithubReleaseCandidateOptions {
                asset_filter: GithubAssetFilter {
                    include: Some(r"\.apk$".to_owned()),
                    exclude: None,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(candidates[0].artifacts[0].sha256, None);
    }

    #[test]
    fn parses_github_commit_json_into_live_revision() {
        let commit = parse_github_commit_json(GITHUB_COMMIT_FIXTURE).unwrap();

        assert_eq!(commit.sha, "0123456789abcdef0123456789abcdef01234567");
        let revision = github_latest_commit_live_revision(&commit).unwrap();

        assert!(revision.live);
        assert_eq!(revision.source, "github");
        assert_eq!(revision.version, "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(
            revision.revision,
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(
            revision.published_at.as_deref(),
            Some("2026-06-02T03:04:05Z")
        );
        assert_eq!(revision.message.as_deref(), Some("Update app metadata"));
        assert_eq!(
            revision.html_url.as_deref(),
            Some("https://github.com/DUpdateSystem/UpgradeAll/commit/0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn falls_back_to_committer_date_for_live_revision() {
        let commit = parse_github_commit_json(
            r#"{
  "sha": "fedcba9876543210fedcba9876543210fedcba98",
  "commit": { "committer": { "date": "2026-06-03T03:04:05Z" } }
}"#,
        )
        .unwrap();

        let revision = github_latest_commit_live_revision(&commit).unwrap();

        assert_eq!(
            revision.published_at.as_deref(),
            Some("2026-06-03T03:04:05Z")
        );
    }

    #[test]
    fn omits_live_revision_date_when_commit_dates_are_missing() {
        let commit = parse_github_commit_json(
            r#"{
  "sha": "fedcba9876543210fedcba9876543210fedcba98",
  "commit": { "message": "No dates" }
}"#,
        )
        .unwrap();

        let revision = github_latest_commit_live_revision(&commit).unwrap();

        assert_eq!(revision.published_at, None);
    }

    #[test]
    fn rejects_empty_github_commit_sha() {
        let commit = parse_github_commit_json(r#"{ "sha": "", "commit": {} }"#).unwrap();

        let error = github_latest_commit_live_revision(&commit).unwrap_err();

        assert!(matches!(
            error,
            GithubProviderError::InvalidCommit { field: "sha", .. }
        ));
    }

    const GITHUB_RELEASES_FIXTURE: &str = r#"[
  {
    "tag_name": "v1.2.0",
    "name": "Release 1.2.0",
    "body": "Release notes",
    "draft": false,
    "prerelease": false,
    "published_at": "2026-06-01T00:00:00Z",
    "assets": [
      {
        "name": "app-release.apk",
        "content_type": "application/vnd.android.package-archive",
        "size": 1234,
        "browser_download_url": "https://github.com/example/app/releases/download/v1.2.0/app-release.apk",
        "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      },
      {
        "name": "app-debug.apk",
        "content_type": "application/vnd.android.package-archive",
        "size": 2345,
        "browser_download_url": "https://github.com/example/app/releases/download/v1.2.0/app-debug.apk"
      },
      {
        "name": "notes.txt",
        "content_type": "text/plain",
        "size": 345,
        "browser_download_url": "https://github.com/example/app/releases/download/v1.2.0/notes.txt"
      }
    ]
  },
  {
    "tag_name": "v1.3.0-beta1",
    "draft": false,
    "prerelease": true,
    "assets": [
      {
        "name": "app-beta.apk",
        "size": 456,
        "browser_download_url": "https://github.com/example/app/releases/download/v1.3.0-beta1/app-beta.apk"
      }
    ]
  },
  {
    "tag_name": "v1.4.0-draft",
    "draft": true,
    "prerelease": false,
    "assets": [
      {
        "name": "app-draft.apk",
        "size": 567,
        "browser_download_url": "https://github.com/example/app/releases/download/v1.4.0-draft/app-draft.apk"
      }
    ]
  }
]"#;

    const GITHUB_INVALID_DIGEST_FIXTURE: &str = r#"[
  {
    "tag_name": "v1.2.0",
    "draft": false,
    "prerelease": false,
    "assets": [
      {
        "name": "app-release.apk",
        "size": 1234,
        "browser_download_url": "https://github.com/example/app/releases/download/v1.2.0/app-release.apk",
        "digest": "sha256:not-a-valid-sha256"
      }
    ]
  }
]"#;

    const GITHUB_COMMIT_FIXTURE: &str = r#"{
  "sha": "0123456789abcdef0123456789abcdef01234567",
  "html_url": "https://github.com/DUpdateSystem/UpgradeAll/commit/0123456789abcdef0123456789abcdef01234567",
  "commit": {
    "message": "Update app metadata",
    "author": {
      "date": "2026-06-02T03:04:05Z"
    },
    "committer": {
      "date": "2026-06-02T04:05:06Z"
    }
  }
}"#;

    const FDROID_V2_FIXTURE: &str = r#"{
      "repo": {"name": {"en-US": "IzzyOnDroid F-Droid Repo"}, "address": "https://apt.izzysoft.de/fdroid/repo", "timestamp": 1796842270000},
      "packages": {
        "app.example": {
          "metadata": {"name": {"de": "Beispiel", "en-US": "Example"}, "summary": {"en-US": "Example app"}},
          "versions": {
            "aaa": {"file": {"name": "/app.example_1.apk", "sha256": "11", "size": 10}, "manifest": {"versionName": "1.0", "versionCode": 1}},
            "bbb": {"file": {"name": "/app.example_2.apk", "sha256": "22", "size": 20}, "manifest": {"versionName": "2.0", "versionCode": 2}}
          }
        }
      }
    }"#;

    #[test]
    fn parses_fdroid_v2_index_newest_first() {
        let catalog = parse_fdroid_index_document(FDROID_V2_FIXTURE).unwrap();
        assert_eq!(
            catalog.endpoint.url.as_deref(),
            Some("https://apt.izzysoft.de/fdroid/repo")
        );
        assert_eq!(
            catalog.endpoint.name.as_deref(),
            Some("IzzyOnDroid F-Droid Repo")
        );
        let app = catalog.app("app.example").unwrap();
        assert_eq!(app.name.as_deref(), Some("Example"));
        assert_eq!(app.summary.as_deref(), Some("Example app"));
        assert_eq!(app.packages[0].version, "2.0");
        assert_eq!(app.packages[0].apk_name, "app.example_2.apk");
        let candidates = app.update_candidates(&catalog.endpoint);
        assert_eq!(
            candidates[0].artifacts[0].url,
            "https://apt.izzysoft.de/fdroid/repo/app.example_2.apk"
        );
        assert_eq!(candidates[0].artifacts[0].sha256.as_deref(), Some("22"));
    }

    #[test]
    fn document_parser_still_accepts_v1_xml() {
        let catalog = parse_fdroid_index_document(FDROID_FIXTURE).unwrap();
        assert!(!catalog.apps.is_empty());
    }

    #[test]
    fn parses_and_validates_fdroid_entry_json() {
        let sha = "a".repeat(64);
        let entry = parse_fdroid_entry_json(&format!(
            r#"{{"timestamp": 1, "version": 20002, "index": {{"name": "/index-v2.json", "sha256": "{sha}", "size": 5, "numPackages": 1}}, "diffs": {{}}}}"#
        ))
        .unwrap();
        assert_eq!(entry.index.name, "/index-v2.json");
        assert_eq!(entry.index.size, 5);
        let error = parse_fdroid_entry_json(&format!(
            r#"{{"timestamp": 1, "version": 1, "index": {{"name": "/../x.json", "sha256": "{sha}", "size": 5}}}}"#
        ))
        .unwrap_err();
        assert!(matches!(error, FdroidCatalogError::InvalidField { .. }));
    }

    #[test]
    fn github_asset_filter_apk_only_excludes_keys_sigs_and_keeps_desktop_when_disabled() {
        let releases = vec![GithubRelease {
            tag_name: "2.3.15".to_owned(),
            name: None,
            body: None,
            draft: false,
            prerelease: false,
            published_at: None,
            assets: vec![
                GithubReleaseAsset {
                    name: "v2rayN-public-key.asc".to_owned(),
                    label: None,
                    browser_download_url: "https://example.invalid/v2rayN-public-key.asc"
                        .to_owned(),
                    content_type: Some("binary/octet-stream".to_owned()),
                    size: Some(547),
                    digest: None,
                },
                GithubReleaseAsset {
                    name: "v2rayNG_2.3.15_x86_64.apk".to_owned(),
                    label: None,
                    browser_download_url: "https://example.invalid/v2rayNG_2.3.15_x86_64.apk"
                        .to_owned(),
                    content_type: Some("application/vnd.android.package-archive".to_owned()),
                    size: Some(33514283),
                    digest: None,
                },
                GithubReleaseAsset {
                    name: "v2rayNG_2.3.15_x86_64.apk.sig".to_owned(),
                    label: None,
                    browser_download_url: "https://example.invalid/v2rayNG_2.3.15_x86_64.apk.sig"
                        .to_owned(),
                    content_type: Some("binary/octet-stream".to_owned()),
                    size: Some(171),
                    digest: None,
                },
                GithubReleaseAsset {
                    name: "app-2.3.15-x86_64.AppImage".to_owned(),
                    label: None,
                    browser_download_url: "https://example.invalid/app-2.3.15-x86_64.AppImage"
                        .to_owned(),
                    content_type: Some("application/octet-stream".to_owned()),
                    size: Some(1024),
                    digest: None,
                },
            ],
        }];

        let apk_candidates = github_release_update_candidates(
            &releases,
            &GithubReleaseCandidateOptions {
                include_prereleases: false,
                asset_filter: GithubAssetFilter {
                    apk_only: true,
                    ..Default::default()
                },
            },
        )
        .unwrap();
        assert_eq!(apk_candidates.len(), 1);
        // apk_only keeps non-APK assets, ordered after the APK and flagged
        // manual-only, so they remain available for manual selection.
        let artifacts = &apk_candidates[0].artifacts;
        assert_eq!(artifacts.len(), 4);
        assert_eq!(artifacts[0].name, "v2rayNG_2.3.15_x86_64.apk");
        assert!(!artifacts[0].manual_only);
        assert!(artifacts[1..].iter().all(|artifact| artifact.manual_only));

        let desktop_candidates = github_release_update_candidates(
            &releases,
            &GithubReleaseCandidateOptions {
                include_prereleases: false,
                asset_filter: GithubAssetFilter {
                    include: Some(r"\.AppImage$".to_owned()),
                    apk_only: false,
                    ..Default::default()
                },
            },
        )
        .unwrap();
        assert_eq!(desktop_candidates.len(), 1);
        assert_eq!(
            desktop_candidates[0].artifacts[0].name,
            "app-2.3.15-x86_64.AppImage"
        );
    }
}
