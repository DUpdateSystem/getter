//! Update selection helpers owned by getter core.

use crate::version::{
    self, compare_version_info, compare_version_info_total, compare_version_names, fuzzy_is_latest,
    process_version_string, VersionDisplaySpan, VersionFilterConfig,
};
use crate::{
    PackageId, PackageKind, SelectedUpdate, UpdateAction, UpdateArtifact, UpdateCandidate,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

pub const OFFLINE_UPDATE_CHECK_FORMAT: &str = "getter-offline-update-check";
pub const OFFLINE_UPDATE_CHECK_VERSION: u32 = 1;

/// User state that affects update selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSelectionPolicy {
    /// User-marked version string ("mark current version" / `pin_version`).
    ///
    /// - When an installed version is present: if the latest remote version
    ///   matches `pin_version`, the package is considered up to date;
    ///   otherwise normal comparison between installed and latest applies.
    /// - When no installed version is present: `pin_version` acts as the local
    ///   baseline version.
    #[serde(default, alias = "ignored_version")]
    pub pin_version: Option<String>,
    /// Ordered list of preferred Android ABIs (e.g. `["arm64-v8a", "armeabi-v7a"]`).
    /// When empty on Android builds, defaults to the running binary's ABI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_abis: Vec<String>,
    /// Optional local installed `version_code` (e.g. Android `versionCode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version_code: Option<i64>,
    /// Optional per-app regex of substrings to strip/ignore from version names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_version_regex: Option<String>,
    /// Optional per-app regex of substrings to always keep in version names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_version_regex: Option<String>,
    /// Whether built-in version extraction, Maven comparison, `version_code`
    /// priority, and fuzzy non-numeric fallback are enabled (default: `true`).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub builtin_version: bool,
    /// Preferred source order when merging candidates from multiple sources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_priority: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

impl Default for UpdateSelectionPolicy {
    fn default() -> Self {
        Self {
            pin_version: None,
            preferred_abis: Vec::new(),
            installed_version_code: None,
            invalid_version_regex: None,
            include_version_regex: None,
            builtin_version: true,
            source_priority: Vec::new(),
        }
    }
}

impl UpdateSelectionPolicy {
    pub fn version_filter(&self) -> VersionFilterConfig {
        VersionFilterConfig {
            invalid_regex: self.invalid_version_regex.clone(),
            include_regex: self.include_version_regex.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfflineUpdateCheckFixture {
    pub format: String,
    pub version: u32,
    pub package_id: PackageId,
    #[serde(default)]
    pub installed_version: Option<String>,
    #[serde(default, alias = "ignored_version")]
    pub pin_version: Option<String>,
    #[serde(default)]
    pub candidates: Vec<UpdateCandidate>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfflineUpdateCheckResult {
    pub network_required: bool,
    pub package_id: PackageId,
    #[serde(default)]
    pub installed_version: Option<String>,
    #[serde(default)]
    pub effective_local_version: Option<String>,
    pub policy: UpdateSelectionPolicy,
    pub status: UpdateCheckStatus,
    #[serde(default)]
    pub selected: Option<SelectedUpdate>,
    pub actions: Vec<UpdateAction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_version_spans: Vec<VersionDisplaySpan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub latest_version_spans: Vec<VersionDisplaySpan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheckStatus {
    UpdateAvailable,
    UpToDate,
    NoCandidates,
}

#[derive(Debug, thiserror::Error)]
pub enum OfflineUpdateCheckError {
    #[error("unsupported update check fixture format '{0}'")]
    UnsupportedFormat(String),
    #[error("unsupported update check fixture version {found}; expected {expected}")]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("selected update candidate '{version}' has no actionable artifacts")]
    MissingSelectedArtifact { version: String },
    #[error("offline update check could not apply Lua artifact ordering: {0}")]
    ArtifactOrdering(String),
    #[error(
        "selected update candidate '{version}' has no Android APK compatible with device ABI ({})",
        preferred_abis.join(", ")
    )]
    NoCompatibleAndroidApk {
        version: String,
        preferred_abis: Vec<String>,
    },
}

pub fn run_offline_update_check(
    fixture: OfflineUpdateCheckFixture,
) -> Result<OfflineUpdateCheckResult, OfflineUpdateCheckError> {
    if fixture.format != OFFLINE_UPDATE_CHECK_FORMAT {
        return Err(OfflineUpdateCheckError::UnsupportedFormat(fixture.format));
    }
    if fixture.version != OFFLINE_UPDATE_CHECK_VERSION {
        return Err(OfflineUpdateCheckError::UnsupportedVersion {
            found: fixture.version,
            expected: OFFLINE_UPDATE_CHECK_VERSION,
        });
    }

    let policy = UpdateSelectionPolicy {
        pin_version: fixture.pin_version,
        ..Default::default()
    };
    #[allow(unused_mut)]
    let mut candidates = fixture.candidates;
    // Offline fixtures never run package Lua; apply the shared Lua ABI
    // ordering so GitHub/GitLab Android release assets are ranked like the
    // live package path instead of keeping the caller's first artifact.
    #[cfg(feature = "lua")]
    crate::lua::order_offline_fixture_candidates_with_lua(
        &fixture.package_id,
        &mut candidates,
        &policy.preferred_abis,
    )
    .map_err(OfflineUpdateCheckError::ArtifactOrdering)?;
    check_updates_offline(
        fixture.package_id,
        fixture.installed_version,
        candidates,
        policy,
    )
}

/// Merge and sort update candidates from one or more sources.
///
/// - Applies `process_version_string` with `filter` and `builtin`.
/// - When `builtin` is enabled, candidates whose processed version is empty
///   are dropped.
/// - Candidates sharing the same processed name are merged into one entry
///   ordered by `source_priority`, with each artifact tagged
///   with its `source` so callers/UI can offer per-source downloads. Different
///   real `version_code`s remain separate entries.
/// - Ordering follows legacy UpgradeAll across all sources: coded candidates
///   are ordered by `version_code` (then version name). Uncoded candidates are
///   ordered by version name and merged into that list by name. Latest first.
///
/// Returns `(merged_candidates, diagnostics)`.
pub fn merge_and_sort_candidates(
    candidates: &[UpdateCandidate],
    source_priority: &[String],
    filter: &VersionFilterConfig,
    builtin: bool,
) -> (Vec<UpdateCandidate>, Vec<String>) {
    let mut diagnostics = Vec::new();
    let mut seen_diag = HashSet::new();

    #[derive(Clone)]
    struct Annotated {
        index: usize,
        processed_name: String,
        candidate: UpdateCandidate,
    }

    /// Fold `next` into `combined`, filling missing metadata and
    /// appending artifacts that are not already present.
    fn merge_candidate_into(combined: &mut Annotated, next: Annotated) {
        let src = next.candidate.source;
        if combined.candidate.version_code.is_none() && next.candidate.version_code.is_some() {
            combined.candidate.version_code = next.candidate.version_code;
        }
        if combined.candidate.changelog.is_none() && next.candidate.changelog.is_some() {
            combined.candidate.changelog = next.candidate.changelog;
        }
        if combined.candidate.channel.is_none() && next.candidate.channel.is_some() {
            combined.candidate.channel = next.candidate.channel;
        }
        if combined.candidate.install.is_none() && next.candidate.install.is_some() {
            combined.candidate.install = next.candidate.install;
        }
        let mut seen_art: HashSet<(String, String)> = combined
            .candidate
            .artifacts
            .iter()
            .map(|a| (a.name.clone(), a.url.clone()))
            .collect();
        for mut art in next.candidate.artifacts {
            if art.source.is_none() {
                art.source = src.clone();
            }
            let key = (art.name.clone(), art.url.clone());
            if seen_art.insert(key) {
                combined.candidate.artifacts.push(art);
            }
        }
        combined.index = combined.index.min(next.index);
    }

    let mut annotated = Vec::with_capacity(candidates.len());
    for (index, candidate) in candidates.iter().enumerate() {
        let processed = process_version_string(&candidate.version, filter, builtin);
        for warn in processed.warnings {
            if seen_diag.insert(warn.clone()) {
                diagnostics.push(warn);
            }
        }
        if builtin
            && processed.name.trim().is_empty()
            && (!filter.is_empty() || candidate.version.trim().is_empty())
        {
            continue;
        }
        annotated.push(Annotated {
            index,
            processed_name: processed.name,
            candidate: candidate.clone(),
        });
    }

    let source_rank = |src: Option<&str>| -> usize {
        src.and_then(|s| source_priority.iter().position(|item| item == s))
            .unwrap_or(usize::MAX)
    };

    // Different real version codes identify different APKs, even across sources.
    // In opt-out mode retain the original grouping.
    let mut codes_by_name: BTreeMap<(String, Option<String>), HashSet<i64>> = BTreeMap::new();
    for item in &annotated {
        if let Some(code) = item.candidate.version_code {
            let source = if builtin {
                None
            } else {
                item.candidate.source.clone()
            };
            codes_by_name
                .entry((item.processed_name.clone(), source))
                .or_default()
                .insert(code);
        }
    }

    let mut groups: BTreeMap<(String, Option<i64>), Vec<Annotated>> = BTreeMap::new();
    for item in annotated {
        let source = if builtin {
            None
        } else {
            item.candidate.source.clone()
        };
        let split = codes_by_name
            .get(&(item.processed_name.clone(), source))
            .is_some_and(|codes| codes.len() > 1);
        let key = (
            item.processed_name.clone(),
            if split {
                item.candidate.version_code
            } else {
                None
            },
        );
        groups.entry(key).or_default().push(item);
    }

    let mut merged = Vec::with_capacity(groups.len());
    for mut items in groups.into_values() {
        items.sort_by(|a, b| {
            source_rank(a.candidate.source.as_deref())
                .cmp(&source_rank(b.candidate.source.as_deref()))
                .then_with(|| a.index.cmp(&b.index))
        });
        let mut iter = items.into_iter();
        let mut combined = iter.next().expect("group is non-empty");
        for art in &mut combined.candidate.artifacts {
            if art.source.is_none() {
                art.source = combined.candidate.source.clone();
            }
        }
        for next in iter {
            merge_candidate_into(&mut combined, next);
        }
        merged.push(combined);
    }

    let by_name = |a: &Annotated, b: &Annotated| -> Ordering {
        compare_version_names(&b.processed_name, &a.processed_name, builtin)
            .unwrap_or_else(|| compare_versions_raw(&b.processed_name, &a.processed_name))
    };
    let tie = |a: &Annotated, b: &Annotated| -> Ordering {
        source_rank(a.candidate.source.as_deref())
            .cmp(&source_rank(b.candidate.source.as_deref()))
            .then_with(|| a.index.cmp(&b.index))
    };

    // Legacy VersionInfo.compareToOrError, across all sources: differing real
    // version codes decide; equal codes fall back to version names.
    let (mut coded, mut uncoded): (Vec<Annotated>, Vec<Annotated>) = merged
        .into_iter()
        .partition(|item| builtin && item.candidate.version_code.is_some());
    coded.sort_by(|a, b| {
        b.candidate
            .version_code
            .cmp(&a.candidate.version_code)
            .then_with(|| by_name(a, b))
            .then_with(|| tie(a, b))
    });
    uncoded.sort_by(|a, b| by_name(a, b).then_with(|| tie(a, b)));

    // Two-way merge preserves the total code order of coded candidates while
    // inserting uncoded candidates by version name.
    let mut result = Vec::with_capacity(coded.len() + uncoded.len());
    let mut coded = coded.into_iter().peekable();
    let mut uncoded = uncoded.into_iter().peekable();
    loop {
        let take_coded = match (coded.peek(), uncoded.peek()) {
            (Some(c), Some(u)) => by_name(c, u).then_with(|| tie(c, u)) != Ordering::Greater,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        let next = if take_coded {
            coded.next()
        } else {
            uncoded.next()
        };
        result.push(next.expect("selected list is non-empty").candidate);
    }

    (result, diagnostics)
}

pub fn check_updates_offline(
    package_id: PackageId,
    installed_version: Option<String>,
    candidates: Vec<UpdateCandidate>,
    policy: UpdateSelectionPolicy,
) -> Result<OfflineUpdateCheckResult, OfflineUpdateCheckError> {
    let filter = policy.version_filter();
    let builtin = policy.builtin_version;
    let (merged_candidates, mut diagnostics) =
        merge_and_sort_candidates(&candidates, &policy.source_priority, &filter, builtin);

    let effective_local_version = policy
        .pin_version
        .clone()
        .or_else(|| installed_version.clone());

    let installed_processed = effective_local_version
        .as_deref()
        .map(|v| process_version_string(v, &filter, builtin));
    if let Some(ref proc_v) = installed_processed {
        for w in &proc_v.warnings {
            if !diagnostics.contains(w) {
                diagnostics.push(w.clone());
            }
        }
    }

    let latest_processed = merged_candidates
        .first()
        .map(|c| process_version_string(&c.version, &filter, builtin));

    let selected = select_update_from_merged(
        package_id.clone(),
        installed_version.as_deref(),
        &merged_candidates,
        &policy,
    );
    let status = update_check_status(selected.as_ref(), &merged_candidates);
    let actions = match selected.as_ref() {
        Some(selected) => {
            if selected.artifact.is_none()
                && !selected.candidate.artifacts.is_empty()
                && selected
                    .candidate
                    .artifacts
                    .iter()
                    .all(|artifact| artifact.manual_only)
            {
                // Every artifact is manual-only: report the candidate without
                // automatic actions instead of failing the check.
            } else if selected.artifact.is_none() {
                return Err(OfflineUpdateCheckError::MissingSelectedArtifact {
                    version: selected.candidate.version.clone(),
                });
            }
            update_actions_for_selected(selected)
        }
        None => Vec::new(),
    };

    Ok(OfflineUpdateCheckResult {
        network_required: false,
        package_id,
        installed_version,
        effective_local_version,
        policy,
        status,
        selected,
        actions,
        installed_version_spans: installed_processed.map(|p| p.spans).unwrap_or_default(),
        latest_version_spans: latest_processed.map(|p| p.spans).unwrap_or_default(),
        version_diagnostics: diagnostics,
    })
}

pub fn update_actions_for_selected(selected: &SelectedUpdate) -> Vec<UpdateAction> {
    let Some(artifact) = selected.artifact.as_ref() else {
        return Vec::new();
    };
    let file_name = artifact_file_name(artifact);
    vec![
        UpdateAction::Download {
            url: artifact.url.clone(),
            file_name: file_name.clone(),
        },
        UpdateAction::Install {
            installer: installer_for_package_kind(selected.package_id.kind()).to_owned(),
            file: file_name,
        },
    ]
}

fn artifact_file_name(artifact: &UpdateArtifact) -> String {
    artifact
        .file_name
        .as_ref()
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| artifact.name.clone())
}

fn installer_for_package_kind(kind: PackageKind) -> &'static str {
    match kind {
        PackageKind::Android => "android_package",
        PackageKind::Magisk => "magisk_module",
        PackageKind::Generic => "generic_file",
    }
}

fn update_check_status(
    selected: Option<&SelectedUpdate>,
    candidates: &[UpdateCandidate],
) -> UpdateCheckStatus {
    if candidates.is_empty() {
        UpdateCheckStatus::NoCandidates
    } else if selected.is_some() {
        UpdateCheckStatus::UpdateAvailable
    } else {
        UpdateCheckStatus::UpToDate
    }
}

/// Compare human-facing version strings using a deterministic token ordering.
///
/// This intentionally starts small: digit runs compare numerically, ASCII text
/// runs compare case-insensitively, common separators are ignored, and a text
/// suffix such as `beta` or `rc` sorts before the final release with the same
/// numeric prefix.
///
/// Examples:
///
/// - `1.10` > `1.2`
/// - `1.0.0` == `1.0`
/// - `1.0.0-beta` < `1.0.0`
pub fn compare_versions(left: &str, right: &str) -> Ordering {
    compare_version_info_total(left, None, right, None, true)
}

pub fn compare_versions_raw(left: &str, right: &str) -> Ordering {
    version::compare_versions_raw(left, right)
}

/// Returns `true` if an asset represents an installable Android APK.
///
/// Rejects non-APK files such as `.asc`, `.sig`, `.apk.sig`, `.sha256`,
/// desktop installers (`.AppImage`, `.tar.gz`, `.deb`, `.exe`), and archives.
pub fn is_android_apk_name(
    name: &str,
    file_name: Option<&str>,
    url: &str,
    content_type: Option<&str>,
) -> bool {
    let ends_with_apk = |value: &str| value.trim().to_ascii_lowercase().ends_with(".apk");
    // Mirror the Lua classification (luaclass.release_assets): a specific MIME
    // type decides on its own, so a ".apk" name cannot override it. Generic and
    // ZIP-container types, and non-MIME values, are not decisive.
    if let Some(decision) = mime_apk_decision(content_type) {
        return decision;
    }
    // GitLab release links use the link label (e.g. "Release 1.2") as `name`
    // and `file_name`, so also look at the URL's file name.
    if file_name.is_some_and(ends_with_apk) || ends_with_apk(name) {
        return true;
    }
    let url_basename = url
        .split(['?', '#'])
        .next()
        .and_then(|path| path.rsplit('/').next())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    url_basename.is_some_and(ends_with_apk)
}

/// `Some(true)`/`Some(false)` when the MIME type decides whether an asset is an
/// APK, `None` when it is missing, generic, a ZIP-container type or not a MIME.
fn mime_apk_decision(content_type: Option<&str>) -> Option<bool> {
    let raw = content_type?;
    let mime = raw
        .split(';')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    if !mime.contains('/') {
        return None;
    }
    const NON_DECISIVE: [&str; 9] = [
        "application/octet-stream",
        "binary/octet-stream",
        "application/binary",
        "application/zip",
        "application/x-zip",
        "application/x-zip-compressed",
        "application/zip-compressed",
        "application/java-archive",
        "application/x-java-archive",
    ];
    if mime == "*/*" || NON_DECISIVE.contains(&mime.as_str()) {
        return None;
    }
    Some(matches!(
        mime.as_str(),
        "application/vnd.android.package-archive" | "application/apk" | "application/x-apk"
    ))
}

/// Returns `true` if an [`UpdateArtifact`] is an installable Android APK.
pub fn is_android_apk_artifact(artifact: &UpdateArtifact) -> bool {
    is_android_apk_name(
        &artifact.name,
        artifact.file_name.as_deref(),
        &artifact.url,
        artifact.content_type.as_deref(),
    )
}

/// Select the best update candidate for a package.
///
/// The selected candidate is the highest version that is newer than the
/// effective local baseline. The effective baseline is normally the observed
/// installed version; callers pass `pin_version` instead when the user has set
/// a baseline override. If no baseline is known, the highest candidate is
/// selected.
pub fn select_update(
    package_id: PackageId,
    installed_version: Option<&str>,
    candidates: &[UpdateCandidate],
    policy: &UpdateSelectionPolicy,
) -> Option<SelectedUpdate> {
    let filter = policy.version_filter();
    let (merged, _) = merge_and_sort_candidates(
        candidates,
        &policy.source_priority,
        &filter,
        policy.builtin_version,
    );
    select_update_from_merged(package_id, installed_version, &merged, policy)
}

fn select_update_from_merged(
    package_id: PackageId,
    installed_version: Option<&str>,
    merged_candidates: &[UpdateCandidate],
    policy: &UpdateSelectionPolicy,
) -> Option<SelectedUpdate> {
    if merged_candidates.is_empty() {
        return None;
    }

    let filter = policy.version_filter();
    let builtin = policy.builtin_version;

    // Candidates whose artifacts are all flagged `manual_only` by Lua are
    // skipped while another candidate still has an artifact that automatic
    // selection may use. If none has one, the newest is kept so its artifacts
    // stay visible for manual selection.
    let auto_usable = |candidate: &UpdateCandidate| {
        candidate.artifacts.is_empty()
            || candidate
                .artifacts
                .iter()
                .any(|artifact| !artifact.manual_only)
    };
    let pool: Vec<&UpdateCandidate> = if merged_candidates.iter().any(auto_usable) {
        merged_candidates
            .iter()
            .filter(|c| auto_usable(c))
            .collect()
    } else {
        merged_candidates.iter().collect()
    };

    let latest = *pool.first()?;
    let latest_processed = process_version_string(&latest.version, &filter, builtin).name;

    let installed = installed_version
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let marked = policy
        .pin_version
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let processed_remote_names: Vec<String> = pool
        .iter()
        .map(|c| process_version_string(&c.version, &filter, builtin).name)
        .collect();

    // Mark-current-version semantics:
    // 1) With an installed version AND a marked version: if latest matches
    //    the marked version, treat as up to date; otherwise compare installed
    //    against latest.
    if let (Some(_inst), Some(mark)) = (installed, marked) {
        let mark_processed = process_version_string(mark, &filter, builtin).name;
        let matches_mark = match compare_version_names(&latest_processed, &mark_processed, builtin)
        {
            Some(Ordering::Equal) => true,
            Some(_) => false,
            None => latest_processed == mark_processed,
        };
        if matches_mark {
            return None;
        }
    }

    // 2) Effective baseline: installed version if present, else marked version.
    let (baseline_raw, baseline_code) = match installed {
        Some(inst) => (Some(inst), policy.installed_version_code),
        None => (marked, None),
    };

    if let Some(base) = baseline_raw {
        let base_processed = process_version_string(base, &filter, builtin).name;
        match compare_version_info(
            &latest_processed,
            latest.version_code,
            &base_processed,
            baseline_code,
            builtin,
        ) {
            Some(Ordering::Greater) => {}
            Some(Ordering::Equal | Ordering::Less) => return None,
            None => {
                let remote_refs: Vec<&str> =
                    processed_remote_names.iter().map(String::as_str).collect();
                if fuzzy_is_latest(&base_processed, &remote_refs) {
                    return None;
                }
            }
        }
    }

    let candidate = latest.clone();
    let artifact = select_artifact_for_package(&candidate);
    Some(SelectedUpdate {
        package_id,
        artifact,
        candidate,
    })
}

/// Runner artifact selection primitive: chooses the first artifact not marked
/// `manual_only`. Provider-specific APK/ABI ranking belongs in `luaclass`.
fn select_artifact_for_package(candidate: &UpdateCandidate) -> Option<UpdateArtifact> {
    candidate
        .artifacts
        .iter()
        .find(|artifact| !artifact.manual_only)
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_numeric_segments_numerically() {
        assert_eq!(compare_versions("1.10", "1.2"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_versions("2", "10"), Ordering::Less);
    }

    #[test]
    fn compares_mixed_prefixed_and_unprefixed_versions() {
        assert_eq!(compare_versions("v0.2.4", "0.0.6"), Ordering::Greater);
        assert_eq!(compare_versions("0.0.6", "v0.2.4"), Ordering::Less);
        assert_eq!(compare_versions("V0.2.4", "0.2.4"), Ordering::Equal);
        assert_eq!(compare_versions("v0.2.4.0", "0.2.4"), Ordering::Equal);
        assert_eq!(compare_versions("v0.2.4-beta", "0.2.4"), Ordering::Less);
        // Only a leading v directly followed by a digit is a version prefix.
        assert_eq!(compare_versions("vault", "vault"), Ordering::Equal);
        assert_eq!(compare_versions("1.0-v2", "v1.0-v2"), Ordering::Equal);
        assert_eq!(compare_versions("1.0-v2", "1.0-2"), Ordering::Less);
    }

    #[test]
    fn clover_mixed_release_tags_select_latest_version() {
        let versions = [
            "v0.2.4", "v0.2.3", "v0.2.2", "v0.2.1", "v0.1.0", "v0.0.9", "v0.0.8", "v0.0.7",
            "0.0.6", "v0.0.5", "v0.0.1",
        ];
        for installed in [None, Some("0.0.5"), Some("0.2.3")] {
            let result = check_updates_offline(
                "android/ceui.lisa.slinky".parse().unwrap(),
                installed.map(str::to_owned),
                versions.iter().map(|v| candidate(v)).collect(),
                UpdateSelectionPolicy::default(),
            )
            .unwrap();
            assert_eq!(result.status, UpdateCheckStatus::UpdateAvailable);
            assert_eq!(result.selected.unwrap().candidate.version, "v0.2.4");
            assert!(!result.actions.is_empty());
        }
        let current = check_updates_offline(
            "android/ceui.lisa.slinky".parse().unwrap(),
            Some("0.2.4".to_owned()),
            versions.iter().map(|v| candidate(v)).collect(),
            UpdateSelectionPolicy::default(),
        )
        .unwrap();
        assert_eq!(current.status, UpdateCheckStatus::UpToDate);
        assert!(current.selected.is_none());
    }

    #[test]
    fn treats_prerelease_suffix_as_older_than_release() {
        assert_eq!(compare_versions("1.0.0-beta", "1.0.0"), Ordering::Less);
        assert_eq!(
            compare_versions("1.0.0-rc1", "1.0.0-beta2"),
            Ordering::Greater
        );
    }

    #[test]
    fn selects_highest_newer_candidate() {
        let selected = select_update(
            "android/org.fdroid.fdroid".parse().unwrap(),
            Some("1.0.0"),
            &[candidate("1.0.1"), candidate("1.2.0"), candidate("0.9.0")],
            &UpdateSelectionPolicy::default(),
        )
        .unwrap();

        assert_eq!(selected.candidate.version, "1.2.0");
    }

    #[test]
    fn pin_version_overrides_comparison_baseline() {
        let result = check_updates_offline(
            "android/org.fdroid.fdroid".parse().unwrap(),
            Some("1.0.0".to_owned()),
            vec![candidate("1.1.0"), candidate("1.2.0")],
            UpdateSelectionPolicy {
                pin_version: Some("1.2.0".to_owned()),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(result.status, UpdateCheckStatus::UpToDate);
        assert_eq!(result.installed_version.as_deref(), Some("1.0.0"));
        assert_eq!(result.effective_local_version.as_deref(), Some("1.2.0"));
        assert!(result.selected.is_none());
    }

    #[test]
    fn returns_none_when_no_candidate_is_newer() {
        assert!(select_update(
            "android/org.fdroid.fdroid".parse().unwrap(),
            Some("2.0.0"),
            &[candidate("1.9.0"), candidate("2.0.0")],
            &UpdateSelectionPolicy::default(),
        )
        .is_none());
    }

    #[test]
    fn unknown_installed_version_selects_highest_candidate() {
        let selected = select_update(
            "android/org.fdroid.fdroid".parse().unwrap(),
            None,
            &[candidate("1.0.0-beta"), candidate("1.0.0")],
            &UpdateSelectionPolicy::default(),
        )
        .unwrap();

        assert_eq!(selected.candidate.version, "1.0.0");
        assert_eq!(
            selected.artifact.as_ref().unwrap().file_name.as_deref(),
            Some("app.apk")
        );
    }

    #[test]
    fn offline_update_check_reports_update_available_with_actions() {
        let result = run_offline_update_check(OfflineUpdateCheckFixture {
            format: OFFLINE_UPDATE_CHECK_FORMAT.to_owned(),
            version: OFFLINE_UPDATE_CHECK_VERSION,
            package_id: "android/org.fdroid.fdroid".parse().unwrap(),
            installed_version: Some("1.0.0".to_owned()),
            pin_version: None,
            candidates: vec![candidate("1.0.1"), candidate("1.2.0")],
        })
        .unwrap();

        assert_eq!(result.status, UpdateCheckStatus::UpdateAvailable);
        assert_eq!(result.selected.as_ref().unwrap().candidate.version, "1.2.0");
        assert_eq!(
            result.actions,
            vec![
                UpdateAction::Download {
                    url: "https://example.invalid/1.2.0.apk".to_owned(),
                    file_name: "app.apk".to_owned()
                },
                UpdateAction::Install {
                    installer: "android_package".to_owned(),
                    file: "app.apk".to_owned()
                }
            ]
        );
    }

    #[test]
    fn offline_update_check_reports_up_to_date() {
        let result = check_updates_offline(
            "android/org.fdroid.fdroid".parse().unwrap(),
            Some("2.0.0".to_owned()),
            vec![candidate("1.9.0"), candidate("2.0.0")],
            UpdateSelectionPolicy::default(),
        )
        .unwrap();

        assert_eq!(result.status, UpdateCheckStatus::UpToDate);
        assert!(result.selected.is_none());
        assert!(result.actions.is_empty());
    }

    #[test]
    fn offline_update_check_uses_pin_version_as_baseline() {
        let result = check_updates_offline(
            "android/org.fdroid.fdroid".parse().unwrap(),
            Some("1.0.0".to_owned()),
            vec![candidate("1.1.0"), candidate("1.2.0"), candidate("1.3.0")],
            UpdateSelectionPolicy {
                pin_version: Some("1.2.0".to_owned()),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(result.status, UpdateCheckStatus::UpdateAvailable);
        assert_eq!(result.selected.as_ref().unwrap().candidate.version, "1.3.0");
        assert_eq!(result.effective_local_version.as_deref(), Some("1.2.0"));
    }

    #[test]
    fn offline_update_check_reports_no_candidates() {
        let result = check_updates_offline(
            "android/org.fdroid.fdroid".parse().unwrap(),
            Some("1.0.0".to_owned()),
            Vec::new(),
            UpdateSelectionPolicy::default(),
        )
        .unwrap();

        assert_eq!(result.status, UpdateCheckStatus::NoCandidates);
        assert!(result.selected.is_none());
        assert!(result.actions.is_empty());
    }

    #[test]
    fn offline_update_check_rejects_selected_candidate_without_artifacts() {
        let error = check_updates_offline(
            "android/org.fdroid.fdroid".parse().unwrap(),
            Some("1.0.0".to_owned()),
            vec![UpdateCandidate {
                version: "1.2.0".to_owned(),
                version_code: None,
                changelog: None,
                channel: None,
                source: None,
                artifacts: Vec::new(),
                install: None,
                depends: Vec::new(),
            }],
            UpdateSelectionPolicy::default(),
        )
        .unwrap_err();

        assert!(matches!(
            error,
            OfflineUpdateCheckError::MissingSelectedArtifact { .. }
        ));
    }

    #[test]
    fn offline_update_check_rejects_wrong_contract() {
        let error = run_offline_update_check(OfflineUpdateCheckFixture {
            format: "wrong".to_owned(),
            version: OFFLINE_UPDATE_CHECK_VERSION,
            package_id: "android/org.fdroid.fdroid".parse().unwrap(),
            installed_version: None,
            pin_version: None,
            candidates: Vec::new(),
        })
        .unwrap_err();

        assert!(matches!(
            error,
            OfflineUpdateCheckError::UnsupportedFormat(_)
        ));
    }

    fn candidate(version: &str) -> UpdateCandidate {
        UpdateCandidate {
            version: version.to_owned(),
            version_code: None,
            changelog: None,
            channel: None,
            source: None,
            artifacts: vec![UpdateArtifact {
                name: "APK".to_owned(),
                url: format!("https://example.invalid/{version}.apk"),
                content_type: None,
                file_name: Some("app.apk".to_owned()),
                sha256: None,
                checksum_url: None,
                size: None,
                manual_only: false,
                source: None,
            }],
            install: None,
            depends: Vec::new(),
        }
    }

    fn apk_artifact(name: &str) -> UpdateArtifact {
        UpdateArtifact {
            name: name.to_owned(),
            url: format!("https://github.com/2dust/v2rayNG/releases/download/2.3.15/{name}"),
            content_type: Some("application/vnd.android.package-archive".to_owned()),
            file_name: Some(name.to_owned()),
            sha256: None,
            checksum_url: None,
            size: None,
            manual_only: false,
            source: None,
        }
    }

    fn non_apk_artifact(name: &str) -> UpdateArtifact {
        UpdateArtifact {
            name: name.to_owned(),
            url: format!("https://github.com/2dust/v2rayNG/releases/download/2.3.15/{name}"),
            content_type: Some("binary/octet-stream".to_owned()),
            file_name: Some(name.to_owned()),
            sha256: None,
            checksum_url: None,
            size: None,
            manual_only: false,
            source: None,
        }
    }

    #[test]
    fn android_release_without_any_apk_keeps_first_artifact_for_explicit_asset_filters() {
        let pkg: PackageId = "android/github/2dust/v2rayNG/com.v2ray.ang"
            .parse()
            .unwrap();

        let non_apk_only = UpdateCandidate {
            version: "2.3.15".to_owned(),
            version_code: None,
            changelog: None,
            channel: None,
            source: Some("github".to_owned()),
            artifacts: vec![
                non_apk_artifact("v2rayN-public-key.asc"),
                non_apk_artifact("checksums.sha256"),
            ],
            install: None,
            depends: Vec::new(),
        };
        // An explicit `asset` filter may deliberately select a non-APK bundle,
        // so a release without any APK keeps the provider's first artifact.
        let res = check_updates_offline(
            pkg.clone(),
            None,
            vec![non_apk_only],
            UpdateSelectionPolicy {
                preferred_abis: vec!["arm64-v8a".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            res.selected.unwrap().artifact.unwrap().name,
            "v2rayN-public-key.asc"
        );
    }

    #[test]
    fn generic_desktop_package_still_selects_non_apk_assets() {
        let pkg: PackageId = "generic/example-desktop".parse().unwrap();
        let candidate = UpdateCandidate {
            version: "1.0.0".to_owned(),
            version_code: None,
            changelog: None,
            channel: None,
            source: Some("github".to_owned()),
            artifacts: vec![UpdateArtifact {
                name: "example-1.0.0-x86_64.AppImage".to_owned(),
                url: "https://example.invalid/example-1.0.0-x86_64.AppImage".to_owned(),
                content_type: Some("application/octet-stream".to_owned()),
                file_name: Some("example-1.0.0-x86_64.AppImage".to_owned()),
                sha256: None,
                checksum_url: None,
                size: None,
                manual_only: false,
                source: None,
            }],
            install: None,
            depends: Vec::new(),
        };
        let res =
            check_updates_offline(pkg, None, vec![candidate], UpdateSelectionPolicy::default())
                .unwrap();
        assert_eq!(
            res.selected.unwrap().artifact.unwrap().name,
            "example-1.0.0-x86_64.AppImage"
        );
    }
    fn artifact_with(
        name: &str,
        file_name: Option<&str>,
        url: &str,
        content_type: Option<&str>,
    ) -> UpdateArtifact {
        UpdateArtifact {
            name: name.to_owned(),
            url: url.to_owned(),
            content_type: content_type.map(str::to_owned),
            file_name: file_name.map(str::to_owned),
            sha256: None,
            checksum_url: None,
            size: None,
            manual_only: false,
            source: None,
        }
    }

    fn candidate_from(source: Option<&str>, artifacts: Vec<UpdateArtifact>) -> UpdateCandidate {
        UpdateCandidate {
            version: "2.0.0".to_owned(),
            version_code: None,
            changelog: None,
            channel: None,
            source: source.map(str::to_owned),
            artifacts,
            install: None,
            depends: Vec::new(),
        }
    }

    fn selected_artifact_name(
        package: &str,
        candidate: UpdateCandidate,
        preferred_abis: &[&str],
    ) -> Option<String> {
        let result = check_updates_offline(
            package.parse().unwrap(),
            None,
            vec![candidate],
            UpdateSelectionPolicy {
                preferred_abis: preferred_abis.iter().map(|abi| (*abi).to_owned()).collect(),
                ..Default::default()
            },
        )
        .unwrap();
        result
            .selected
            .and_then(|selected| selected.artifact)
            .map(|artifact| artifact.name)
    }

    const ARM64: &[&str] = &["arm64-v8a", "armeabi-v7a"];

    #[test]
    fn google_play_keeps_base_apk_before_abi_split_with_preferred_abis() {
        // Google Play lists the base APK first, then splits such as
        // config.arm64_v8a, then OBBs.
        let candidate = candidate_from(
            Some("google_play"),
            vec![
                artifact_with(
                    "base",
                    Some("com.example.app.apk"),
                    "https://play.example.invalid/base",
                    Some("application/vnd.android.package-archive"),
                ),
                artifact_with(
                    "config.arm64_v8a",
                    Some("com.example.app-config.arm64_v8a.apk"),
                    "https://play.example.invalid/split",
                    Some("application/vnd.android.package-archive"),
                ),
                artifact_with(
                    "main.obb",
                    Some("com.example.app-main.obb"),
                    "https://play.example.invalid/obb",
                    Some("application/octet-stream"),
                ),
            ],
        );
        assert_eq!(
            selected_artifact_name("android/google_play/com.example.app", candidate, ARM64)
                .as_deref(),
            Some("base")
        );
    }

    #[test]
    fn ordered_providers_and_custom_scripts_keep_first_artifact_with_preferred_abis() {
        let package = "android/example/com.example.app";
        // gitlab-commit artifacts are commit pages (text/html), not APKs.
        let commit = candidate_from(
            Some("gitlab-commit"),
            vec![artifact_with(
                "1a2b3c4.commit",
                Some("1a2b3c4.commit"),
                "https://gitlab.example.invalid/group/proj/-/commit/1a2b3c4",
                Some("text/html"),
            )],
        );
        assert_eq!(
            selected_artifact_name(package, commit, ARM64).as_deref(),
            Some("1a2b3c4.commit")
        );

        // Custom/legacy scripts may return extensionless URLs or dotted names.
        let custom = candidate_from(
            None,
            vec![
                artifact_with(
                    "App 1.2 download",
                    None,
                    "https://example.invalid/download?id=42",
                    None,
                ),
                artifact_with(
                    "app-arm64-v8a.apk",
                    Some("app-arm64-v8a.apk"),
                    "https://example.invalid/app-arm64-v8a.apk",
                    None,
                ),
            ],
        );
        assert_eq!(
            selected_artifact_name(package, custom, ARM64).as_deref(),
            Some("App 1.2 download")
        );

        // F-Droid, CoolApk and LSPosed already choose their artifact.
        for source in ["fdroid", "coolapk", "lsposed"] {
            let candidate = candidate_from(
                Some(source),
                vec![artifact_with(
                    "chosen bundle",
                    Some("chosen.apks"),
                    "https://example.invalid/chosen",
                    None,
                )],
            );
            assert_eq!(
                selected_artifact_name(package, candidate, ARM64).as_deref(),
                Some("chosen bundle"),
                "{source}"
            );
        }
    }

    #[test]
    fn github_release_with_command_or_declared_installer_keeps_first_artifact() {
        let package = "android/github/example/app/com.example.app";
        for install in [
            serde_json::json!({"executable": "sh", "args": ["install.sh"]}),
            serde_json::json!({"kind": "android_apk", "artifact": {"artifact": "bundle.zip"}}),
        ] {
            let mut candidate = candidate_from(
                Some("github"),
                vec![
                    non_apk_artifact("bundle.zip"),
                    apk_artifact("app-arm64-v8a.apk"),
                ],
            );
            candidate.install = Some(crate::InstallerDeclaration::new(install.clone()));
            assert_eq!(
                selected_artifact_name(package, candidate, ARM64).as_deref(),
                Some("bundle.zip"),
                "{install}"
            );
        }
    }

    #[test]
    fn android_apk_name_helper_recognizes_url_extension_and_content_type() {
        assert!(is_android_apk_name(
            "Release 1.2",
            Some("Release 1.2"),
            "https://gitlab.example.invalid/group/app/-/releases/1.2/downloads/app-1.2-arm64-v8a.apk",
            None,
        ));
        assert!(is_android_apk_name(
            "Download v1.2",
            Some("Download v1.2"),
            "https://example.invalid/download/12345",
            Some("application/vnd.android.package-archive"),
        ));
        assert!(!is_android_apk_name(
            "app-arm64-v8a.apk.sig",
            Some("app-arm64-v8a.apk.sig"),
            "https://example.invalid/app-arm64-v8a.apk.sig",
            Some("binary/octet-stream"),
        ));
    }

    #[test]
    fn github_release_explicitly_selected_apks_bundle_is_kept_with_preferred_abis() {
        let candidate = candidate_from(Some("github"), vec![non_apk_artifact("app-1.0.0.apks")]);
        assert_eq!(
            selected_artifact_name(
                "android/github/example/app/com.example.app",
                candidate,
                ARM64
            )
            .as_deref(),
            Some("app-1.0.0.apks")
        );
    }
    #[cfg(feature = "lua")]
    #[test]
    fn offline_fixture_github_release_apks_are_ordered_by_preferred_abi_in_lua() {
        let fixture = |package_id: &str, source: Option<&str>| OfflineUpdateCheckFixture {
            format: OFFLINE_UPDATE_CHECK_FORMAT.to_owned(),
            version: OFFLINE_UPDATE_CHECK_VERSION,
            package_id: package_id.parse().unwrap(),
            installed_version: Some("1.0.0".to_owned()),
            pin_version: None,
            candidates: vec![UpdateCandidate {
                version: "2.0.0".to_owned(),
                version_code: None,
                changelog: None,
                channel: None,
                source: source.map(str::to_owned),
                artifacts: vec![
                    apk_artifact("app-x86_64.apk"),
                    apk_artifact("app-armeabi-v7a.apk"),
                    apk_artifact("app-arm64-v8a.apk"),
                ],
                install: None,
                depends: Vec::new(),
            }],
        };
        let selected = |fixture: OfflineUpdateCheckFixture, abis: &[&str]| -> Option<String> {
            crate::lua::with_preferred_android_abis(
                &abis.iter().map(|abi| (*abi).to_owned()).collect::<Vec<_>>(),
                || run_offline_update_check(fixture),
            )
            .unwrap()
            .selected
            .and_then(|s| s.artifact)
            .map(|a| a.name)
        };
        let arm64: &[&str] = &["arm64-v8a", "armeabi-v7a"];
        assert_eq!(
            selected(
                fixture("android/gitlab/group/app/com.example.app", Some("gitlab")),
                arm64
            )
            .as_deref(),
            Some("app-arm64-v8a.apk")
        );
        assert_eq!(
            selected(
                fixture("android/github/example/app/com.example.app", Some("github")),
                &["x86_64"]
            )
            .as_deref(),
            Some("app-x86_64.apk")
        );
        // Sources outside the former runner scope keep the caller's order.
        assert_eq!(
            selected(
                fixture("android/google_play/com.example.app", Some("google_play")),
                arm64
            )
            .as_deref(),
            Some("app-x86_64.apk")
        );
    }

    #[test]
    fn version_code_takes_priority_over_version_name() {
        let package_id: PackageId = "android/com.example.vc".parse().unwrap();
        let mut cand = candidate("1.0.0");
        cand.version_code = Some(200);
        let policy = UpdateSelectionPolicy {
            installed_version_code: Some(100),
            ..Default::default()
        };
        let selected = select_update(package_id.clone(), Some("2.0.0"), &[cand.clone()], &policy)
            .expect("higher version_code should win over lower version name");
        assert_eq!(selected.candidate.version_code, Some(200));

        let same_code_policy = UpdateSelectionPolicy {
            installed_version_code: Some(200),
            ..Default::default()
        };
        assert!(select_update(package_id, Some("2.0.0"), &[cand], &same_code_policy).is_none());
    }

    #[test]
    fn fuzzy_non_numeric_version_matching() {
        let package_id: PackageId = "generic/nightly".parse().unwrap();
        let candidates = vec![candidate("release-zeta"), candidate("release-alpha")];
        assert!(select_update(
            package_id.clone(),
            Some("release-zet"),
            &candidates,
            &UpdateSelectionPolicy::default()
        )
        .is_none());
        let sel = select_update(
            package_id,
            Some("release-alph"),
            &candidates,
            &UpdateSelectionPolicy::default(),
        );
        assert!(sel.is_some());
    }

    #[test]
    fn mark_current_version_with_and_without_installed() {
        let package_id: PackageId = "android/com.example.mark".parse().unwrap();
        let candidates = vec![candidate("v2.0.0")];

        let marked_2 = UpdateSelectionPolicy {
            pin_version: Some("2.0.0".to_owned()),
            ..Default::default()
        };
        assert!(select_update(package_id.clone(), Some("1.0.0"), &candidates, &marked_2).is_none());

        let marked_15 = UpdateSelectionPolicy {
            pin_version: Some("1.5.0".to_owned()),
            ..Default::default()
        };
        let sel = select_update(package_id.clone(), Some("1.0.0"), &candidates, &marked_15)
            .expect("should offer update to 2.0.0");
        assert_eq!(sel.candidate.version, "v2.0.0");

        // Stale mark (1.5.0) when already installed 2.5.0 -> latest 2.0.0 != 1.5.0 -> compare 2.0.0 vs 2.5.0 -> up to date!
        assert!(
            select_update(package_id.clone(), Some("2.5.0"), &candidates, &marked_15).is_none()
        );

        // Without installed, marked 2.0.0 acts as baseline -> up to date
        assert!(select_update(package_id.clone(), None, &candidates, &marked_2).is_none());

        // Without installed, marked 1.5.0 acts as baseline -> update available
        let sel_no_inst = select_update(package_id, None, &candidates, &marked_15)
            .expect("should offer update from marked baseline 1.5.0");
        assert_eq!(sel_no_inst.candidate.version, "v2.0.0");
    }

    #[test]
    fn multi_source_merge_groups_same_version_in_priority_order() {
        let mut fd = candidate("2.0.0");
        fd.source = Some("fdroid".to_owned());
        fd.artifacts[0].name = "app-fdroid.apk".to_owned();
        fd.artifacts[0].url = "https://f-droid.org/app.apk".to_owned();

        let mut gh = candidate("v2.0.0");
        gh.source = Some("github".to_owned());
        gh.artifacts[0].name = "app-gh.apk".to_owned();
        gh.artifacts[0].url = "https://github.com/app.apk".to_owned();

        let mut old = candidate("v1.5.0");
        old.source = Some("github".to_owned());

        let priority = vec!["github".to_owned(), "fdroid".to_owned()];
        let (merged, diags) = merge_and_sort_candidates(
            &[fd, gh, old],
            &priority,
            &VersionFilterConfig::default(),
            true,
        );
        assert!(diags.is_empty());
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].source.as_deref(), Some("github"));
        assert_eq!(merged[0].artifacts.len(), 2);
        assert_eq!(merged[0].artifacts[0].source.as_deref(), Some("github"));
        assert_eq!(merged[0].artifacts[1].source.as_deref(), Some("fdroid"));
        assert_eq!(merged[1].version, "v1.5.0");
    }

    #[test]
    fn regex_rules_drop_empty_remote_and_return_spans() {
        let res = check_updates_offline(
            "android/com.example.re".parse().unwrap(),
            Some("nightly-1.2.0".to_owned()),
            vec![candidate("only-garbage"), candidate("nightly-1.3.0")],
            UpdateSelectionPolicy {
                invalid_version_regex: Some("only-garbage|nightly-".to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(res.status, UpdateCheckStatus::UpdateAvailable);
        assert_eq!(
            res.selected.as_ref().unwrap().candidate.version,
            "nightly-1.3.0"
        );
        assert!(!res.installed_version_spans.is_empty());
        assert!(!res.latest_version_spans.is_empty());
        assert!(res.version_diagnostics.is_empty());
    }

    #[test]
    fn cross_source_version_codes_order_before_names() {
        let mut c_fd = candidate("1.2.0");
        c_fd.source = Some("fdroid".to_owned());
        c_fd.version_code = Some(1020000);

        let mut c_cool = candidate("2.0.0");
        c_cool.source = Some("coolapk".to_owned());
        c_cool.version_code = Some(25);

        let mut c_mid = candidate("1.5.0");
        c_mid.source = Some("github".to_owned());
        c_mid.version_code = None;

        let (merged, _) = merge_and_sort_candidates(
            &[c_fd, c_cool, c_mid],
            &[
                "fdroid".to_owned(),
                "coolapk".to_owned(),
                "github".to_owned(),
            ],
            &VersionFilterConfig::default(),
            true,
        );
        let versions: Vec<&str> = merged.iter().map(|c| c.version.as_str()).collect();
        // The coded F-Droid 1.2.0 (1020000) precedes CoolApk 2.0.0 (25);
        // uncoded GitHub 1.5.0 is merged by name.
        assert_eq!(versions, vec!["1.5.0", "1.2.0", "2.0.0"]);
    }

    #[test]
    fn multi_source_merge_combines_version_code_and_none_preserving_priority() {
        let mut c_gh = candidate("1.2.0");
        c_gh.source = Some("github".to_owned());
        c_gh.version_code = None;
        c_gh.artifacts[0].name = "gh.apk".to_owned();
        c_gh.artifacts[0].url = "https://github.invalid/gh.apk".to_owned();

        let mut c_fd = candidate("1.2.0");
        c_fd.source = Some("fdroid".to_owned());
        c_fd.version_code = Some(1020000);
        c_fd.artifacts[0].name = "fd.apk".to_owned();
        c_fd.artifacts[0].url = "https://fdroid.invalid/fd.apk".to_owned();

        let priority = vec!["github".to_owned(), "fdroid".to_owned()];
        let (merged, _) = merge_and_sort_candidates(
            &[c_fd, c_gh],
            &priority,
            &VersionFilterConfig::default(),
            true,
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].source.as_deref(), Some("github"));
        assert_eq!(merged[0].version_code, Some(1020000));
        assert_eq!(merged[0].artifacts.len(), 2);
        assert_eq!(merged[0].artifacts[0].name, "gh.apk");
        assert_eq!(merged[0].artifacts[0].source.as_deref(), Some("github"));
        assert_eq!(merged[0].artifacts[1].name, "fd.apk");
        assert_eq!(merged[0].artifacts[1].source.as_deref(), Some("fdroid"));
    }

    #[test]
    fn non_numeric_candidates_are_not_silently_dropped() {
        let c1 = candidate("nightly-main");
        let c2 = candidate("nightly-prev");
        let (merged, _) =
            merge_and_sort_candidates(&[c1, c2], &[], &VersionFilterConfig::default(), true);
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn same_source_orders_by_version_code_like_legacy() {
        // Legacy VersionInfo.compareToOrError: both sides have version_code
        // and they differ, so the code decides even if the names disagree.
        let mut a = candidate("2.0");
        a.source = Some("fdroid".to_owned());
        a.version_code = Some(100);
        let mut b = candidate("1.9.9");
        b.source = Some("fdroid".to_owned());
        b.version_code = Some(101);
        let mut d1 = candidate("2024.01.02");
        d1.source = Some("coolapk".to_owned());
        d1.version_code = Some(7);
        let mut d2 = candidate("2024.01.03");
        d2.source = Some("coolapk".to_owned());
        d2.version_code = Some(6);
        let (merged, _) =
            merge_and_sort_candidates(&[a, b], &[], &VersionFilterConfig::default(), true);
        let versions: Vec<&str> = merged.iter().map(|c| c.version.as_str()).collect();
        assert_eq!(versions, vec!["1.9.9", "2.0"]);

        let (merged, _) =
            merge_and_sort_candidates(&[d2, d1], &[], &VersionFilterConfig::default(), true);
        let versions: Vec<&str> = merged.iter().map(|c| c.version.as_str()).collect();
        assert_eq!(versions, vec!["2024.01.02", "2024.01.03"]);

        // builtin=false ignores version_code and compares raw names.
        let mut a = candidate("2.0");
        a.source = Some("fdroid".to_owned());
        a.version_code = Some(100);
        let mut b = candidate("1.9.9");
        b.source = Some("fdroid".to_owned());
        b.version_code = Some(101);
        let (merged, _) =
            merge_and_sort_candidates(&[a, b], &[], &VersionFilterConfig::default(), false);
        let versions: Vec<&str> = merged.iter().map(|c| c.version.as_str()).collect();
        assert_eq!(versions, vec!["2.0", "1.9.9"]);
    }

    #[test]
    fn same_source_code_order_survives_cross_source_name_merge() {
        // fdroid: "1.9.9" (101) is newer than "2.0" (100) by code.
        // github "1.95" sits between them by name. The fdroid order must hold.
        let mut a = candidate("2.0");
        a.source = Some("fdroid".to_owned());
        a.version_code = Some(100);
        let mut b = candidate("1.9.9");
        b.source = Some("fdroid".to_owned());
        b.version_code = Some(101);
        let mut c = candidate("1.95");
        c.source = Some("github".to_owned());
        let (merged, _) =
            merge_and_sort_candidates(&[a, c, b], &[], &VersionFilterConfig::default(), true);
        let versions: Vec<&str> = merged.iter().map(|c| c.version.as_str()).collect();
        let b_pos = versions.iter().position(|v| *v == "1.9.9").unwrap();
        let a_pos = versions.iter().position(|v| *v == "2.0").unwrap();
        assert!(b_pos < a_pos, "{versions:?}");
        assert_eq!(versions.len(), 3);
    }

    #[test]
    fn cross_source_real_version_codes_take_priority() {
        let make = |source: &str, version: &str, code: Option<i64>| {
            let mut c = candidate(version);
            c.source = Some(source.to_owned());
            c.version_code = code;
            c
        };
        let versions = |items: &[UpdateCandidate]| -> Vec<String> {
            items.iter().map(|c| c.version.clone()).collect()
        };

        // Google Play falls back to the numeric code when the name is absent.
        let items = vec![
            make("fdroid", "3.0", Some(90)),
            make("google_play", "80", Some(80)),
            make("github", "100.0", None),
            make("coolapk", "2.0", Some(85)),
            make("github", "1.0", None),
        ];
        let (merged, _) =
            merge_and_sort_candidates(&items, &[], &VersionFilterConfig::default(), true);
        let mut reversed = items.clone();
        reversed.reverse();
        let (again, _) =
            merge_and_sort_candidates(&reversed, &[], &VersionFilterConfig::default(), true);
        let codes: Vec<i64> = merged.iter().filter_map(|c| c.version_code).collect();
        assert_eq!(codes, vec![90, 85, 80]);
        assert_eq!(versions(&merged), versions(&again));
        assert_eq!(versions(&merged), vec!["100.0", "3.0", "2.0", "80", "1.0"]);

        // Same name with different codes in different sources stays separate.
        let same_name = vec![
            make("fdroid", "2.0", Some(10)),
            make("coolapk", "2.0", Some(20)),
        ];
        let (merged, _) = merge_and_sort_candidates(
            &same_name,
            &["fdroid".to_owned(), "coolapk".to_owned()],
            &VersionFilterConfig::default(),
            true,
        );
        let codes: Vec<i64> = merged.iter().filter_map(|c| c.version_code).collect();
        assert_eq!(codes, vec![20, 10]);

        let policy = UpdateSelectionPolicy {
            installed_version_code: Some(89),
            ..Default::default()
        };
        let id: PackageId = "android/com.example.vc".parse().unwrap();
        let coded: Vec<UpdateCandidate> = items
            .iter()
            .filter(|c| c.version_code.is_some())
            .cloned()
            .collect();
        let selected = select_update(id.clone(), Some("9.0"), &coded, &policy)
            .expect("higher candidate code is an update");
        assert_eq!(selected.candidate.version_code, Some(90));
        let newer_installed = UpdateSelectionPolicy {
            installed_version_code: Some(102),
            ..Default::default()
        };
        assert!(select_update(id, Some("0.1"), &coded, &newer_installed).is_none());
    }
}
