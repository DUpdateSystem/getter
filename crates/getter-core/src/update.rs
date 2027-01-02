//! Update selection helpers owned by getter core.

use crate::{
    PackageId, PackageKind, SelectedUpdate, UpdateAction, UpdateArtifact, UpdateCandidate,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

pub const OFFLINE_UPDATE_CHECK_FORMAT: &str = "getter-offline-update-check";
pub const OFFLINE_UPDATE_CHECK_VERSION: u32 = 1;

/// User state that affects update selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSelectionPolicy {
    /// User-selected local version override used as the comparison baseline.
    #[serde(default, alias = "ignored_version")]
    pub pin_version: Option<String>,
    /// Ordered list of preferred Android ABIs (e.g. `["arm64-v8a", "armeabi-v7a"]`).
    /// When empty on Android builds, defaults to the running binary's ABI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_abis: Vec<String>,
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
    check_updates_offline(
        fixture.package_id,
        fixture.installed_version,
        fixture.candidates,
        policy,
    )
}

pub fn check_updates_offline(
    package_id: PackageId,
    installed_version: Option<String>,
    candidates: Vec<UpdateCandidate>,
    policy: UpdateSelectionPolicy,
) -> Result<OfflineUpdateCheckResult, OfflineUpdateCheckError> {
    let effective_local_version = policy
        .pin_version
        .clone()
        .or_else(|| installed_version.clone());
    let selected = select_update(
        package_id.clone(),
        effective_local_version.as_deref(),
        &candidates,
        &policy,
    );
    let status = update_check_status(selected.as_ref(), &candidates);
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
                if uses_release_asset_apk_selection(&selected.package_id, &selected.candidate)
                    && selected
                        .candidate
                        .artifacts
                        .iter()
                        .any(is_android_apk_artifact)
                {
                    let abis = effective_android_abis(&policy.preferred_abis);
                    if !abis.is_empty() {
                        return Err(OfflineUpdateCheckError::NoCompatibleAndroidApk {
                            version: selected.candidate.version.clone(),
                            preferred_abis: abis,
                        });
                    }
                }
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
    let left = tokenize_version(left);
    let right = tokenize_version(right);
    let max_len = left.len().max(right.len());

    for index in 0..max_len {
        match (left.get(index), right.get(index)) {
            (Some(left), Some(right)) => {
                let ordering = left.cmp(right);
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            (Some(VersionToken::Number(value)), None) if *value == 0 => continue,
            (None, Some(VersionToken::Number(value))) if *value == 0 => continue,
            (Some(VersionToken::Text(_)), None) => return Ordering::Less,
            (None, Some(VersionToken::Text(_))) => return Ordering::Greater,
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => break,
        }
    }

    Ordering::Equal
}

/// Select the best update candidate for a package.
///
/// The selected candidate is the highest version that is newer than the
/// effective local baseline. The effective baseline is normally the observed
/// installed version; callers pass `pin_version` instead when the user has set
/// a baseline override. If no baseline is known, the highest candidate is
/// selected.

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
    if url_basename.is_some_and(ends_with_apk) {
        return true;
    }
    false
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

/// Returns the default ordered Android ABI preference list for the current
/// target. On non-Android builds this is empty so desktop/CLI hosts are not
/// restricted to a single Android ABI unless configured explicitly.
pub fn default_android_abis() -> Vec<String> {
    #[cfg(target_os = "android")]
    {
        match std::env::consts::ARCH {
            "aarch64" => vec!["arm64-v8a".to_owned(), "armeabi-v7a".to_owned()],
            "arm" => vec!["armeabi-v7a".to_owned()],
            "x86_64" => vec!["x86_64".to_owned(), "x86".to_owned()],
            "x86" => vec!["x86".to_owned()],
            "riscv64" => vec!["riscv64".to_owned()],
            _ => Vec::new(),
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        Vec::new()
    }
}

fn effective_android_abis(preferred_abis: &[String]) -> Vec<String> {
    let normalized: Vec<String> = preferred_abis
        .iter()
        .filter_map(|abi| canonical_android_abi(abi).map(str::to_owned))
        .collect();
    if !normalized.is_empty() {
        normalized
    } else {
        default_android_abis()
    }
}

fn canonical_android_abi(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "arm64-v8a" | "arm64_v8a" | "arm64v8a" | "arm64" | "aarch64" | "armv8a" | "armv8"
        | "v8a" => Some("arm64-v8a"),
        "armeabi-v7a" | "armeabi_v7a" | "armeabiv7a" | "armv7a" | "armv7" | "v7a" | "armeabi"
        | "arm32" => Some("armeabi-v7a"),
        "x86_64" | "x86-64" | "amd64" | "x64" => Some("x86_64"),
        "x86" | "i686" | "i386" | "ia32" => Some("x86"),
        "riscv64" => Some("riscv64"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DetectedAndroidAbi {
    Universal,
    Unspecified,
    Specific(Vec<&'static str>),
}

/// Detects the Android ABI(s) encoded in an APK filename (without `.apk`).
fn detect_android_apk_abi(filename: &str) -> DetectedAndroidAbi {
    let stem = filename.trim().to_ascii_lowercase();
    let stem = stem.strip_suffix(".apk").unwrap_or(&stem);
    let tokens: Vec<&str> = stem
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();

    let mut abis: Vec<&'static str> = Vec::new();
    let mut push_abi = |abi: &'static str| {
        if !abis.contains(&abi) {
            abis.push(abi);
        }
    };

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        let next = tokens.get(i + 1).copied();
        match (tok, next) {
            ("arm64", Some("v8a")) => {
                push_abi("arm64-v8a");
                i += 2;
                continue;
            }
            ("armeabi", Some("v7a")) => {
                push_abi("armeabi-v7a");
                i += 2;
                continue;
            }
            ("x86", Some("64")) => {
                push_abi("x86_64");
                i += 2;
                continue;
            }
            _ => {}
        }
        if let Some(abi) = canonical_android_abi(tok) {
            push_abi(abi);
        }
        i += 1;
    }

    if !abis.is_empty() {
        return DetectedAndroidAbi::Specific(abis);
    }

    if tokens
        .iter()
        .any(|t| matches!(*t, "universal" | "all" | "noarch" | "fat" | "multi"))
    {
        return DetectedAndroidAbi::Universal;
    }

    DetectedAndroidAbi::Unspecified
}

fn select_android_apk_artifact(
    candidate: &UpdateCandidate,
    preferred_abis: &[String],
    trust_lua_classification: bool,
) -> Option<UpdateArtifact> {
    let apks: Vec<(usize, &UpdateArtifact)> = candidate
        .artifacts
        .iter()
        .enumerate()
        .filter(|(_, artifact)| trust_lua_classification || is_android_apk_artifact(artifact))
        .collect();
    if apks.is_empty() {
        return None;
    }

    let abis = effective_android_abis(preferred_abis);
    if !abis.is_empty() {
        let primary = abis[0].as_str();
        apks.into_iter()
            .filter_map(|(idx, artifact)| {
                let file_name = artifact_file_name(artifact);
                let rank = match detect_android_apk_abi(&file_name) {
                    DetectedAndroidAbi::Specific(found) => {
                        if found.contains(&primary) {
                            (0usize, 0usize, idx)
                        } else {
                            let pos =
                                abis.iter().enumerate().skip(1).find_map(|(p, abi)| {
                                    found.contains(&abi.as_str()).then_some(p)
                                })?;
                            (2usize, pos, idx)
                        }
                    }
                    DetectedAndroidAbi::Universal | DetectedAndroidAbi::Unspecified => {
                        (1usize, 0usize, idx)
                    }
                };
                Some((rank, artifact))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, artifact)| artifact.clone())
    } else {
        // Non-Android host without explicit ABI preference: prefer universal /
        // arch-agnostic APKs first, then arm64-v8a, then the first APK.
        apks.into_iter()
            .min_by_key(|(idx, artifact)| {
                let file_name = artifact_file_name(artifact);
                let tier = match detect_android_apk_abi(&file_name) {
                    DetectedAndroidAbi::Unspecified | DetectedAndroidAbi::Universal => 0usize,
                    DetectedAndroidAbi::Specific(found) if found.contains(&"arm64-v8a") => 1usize,
                    DetectedAndroidAbi::Specific(_) => 2usize,
                };
                (tier, *idx)
            })
            .map(|(_, artifact)| artifact.clone())
    }
}

pub fn select_update(
    package_id: PackageId,
    installed_version: Option<&str>,
    candidates: &[UpdateCandidate],
    policy: &UpdateSelectionPolicy,
) -> Option<SelectedUpdate> {
    let selectable: Vec<&UpdateCandidate> = candidates
        .iter()
        .filter(|candidate| is_selectable(candidate, installed_version, policy))
        .collect();
    // Candidates whose artifacts are all flagged `manual_only` by Lua are
    // skipped while a newer-or-older candidate still has an artifact that
    // automatic selection may use. If none has one, the newest is kept so its
    // artifacts stay visible for manual selection.
    let auto_usable = |candidate: &&UpdateCandidate| {
        candidate.artifacts.is_empty()
            || candidate
                .artifacts
                .iter()
                .any(|artifact| !artifact.manual_only)
    };
    let pool: Vec<&UpdateCandidate> = if selectable.iter().any(auto_usable) {
        selectable.iter().copied().filter(auto_usable).collect()
    } else {
        selectable
    };
    pool.into_iter()
        .max_by(|left, right| compare_versions(&left.version, &right.version))
        .cloned()
        .map(|candidate| {
            let artifact =
                select_artifact_for_package(&package_id, &candidate, &policy.preferred_abis);
            SelectedUpdate {
                package_id,
                artifact,
                candidate,
            }
        })
}

fn is_selectable(
    candidate: &UpdateCandidate,
    installed_version: Option<&str>,
    policy: &UpdateSelectionPolicy,
) -> bool {
    let _ = policy;

    match installed_version {
        Some(installed) => compare_versions(&candidate.version, installed) == Ordering::Greater,
        None => true,
    }
}

/// Returns `true` when a candidate's artifacts are alternative release assets
/// of an Android APK package from GitHub or GitLab releases (including GitHub
/// autogen, which uses the GitHub release provider).
///
/// Providers that already return an ordered or pre-chosen artifact set (Google
/// Play lists the base APK before ABI splits and OBBs; CoolApk, F-Droid and
/// LSPosed pick the APK themselves) and custom package scripts keep the
/// provider's first artifact.
fn uses_release_asset_apk_selection(package_id: &PackageId, candidate: &UpdateCandidate) -> bool {
    if package_id.kind() != PackageKind::Android {
        return false;
    }
    if !matches!(candidate.source.as_deref(), Some("github" | "gitlab")) {
        return false;
    }
    if let Some(install) = candidate.install.as_ref() {
        // Magisk modules ship as .zip, command installers consume whatever the
        // script declared, and an explicit `android_apk` installer names the
        // artifact to install.
        if matches!(
            install.parse(),
            Ok(crate::Installer::MagiskModule(_)
                | crate::Installer::Command(_)
                | crate::Installer::AndroidApk(_))
        ) {
            return false;
        }
    }
    !package_id.name.as_str().contains("/magisk/")
}

fn select_artifact_for_package(
    package_id: &PackageId,
    candidate: &UpdateCandidate,
    preferred_abis: &[String],
) -> Option<UpdateArtifact> {
    let lua_classified = candidate
        .artifacts
        .iter()
        .any(|artifact| artifact.manual_only);
    if lua_classified {
        // Generic primitive: honour the Lua-provided `manual_only` flag by
        // selecting only among the remaining artifacts.
        let mut automatic = candidate.clone();
        automatic.artifacts.retain(|artifact| !artifact.manual_only);
        if automatic.artifacts.is_empty() {
            return None;
        }
        if uses_release_asset_apk_selection(package_id, &automatic) {
            // Lua already decided which artifacts are automatic APK choices;
            // only rank those by ABI instead of re-classifying by file name.
            return select_android_apk_artifact(&automatic, preferred_abis, true);
        }
        return select_artifact_for_package(package_id, &automatic, preferred_abis);
    }
    if uses_release_asset_apk_selection(package_id, candidate)
        && candidate.artifacts.iter().any(is_android_apk_artifact)
    {
        // Only APKs of incompatible ABIs remain: report no artifact.
        return select_android_apk_artifact(candidate, preferred_abis, false);
    }
    // No APK at all (e.g. an explicit `asset` filter selected a .zip/.apks):
    // keep the provider's first artifact.
    candidate.artifacts.first().cloned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VersionToken {
    Number(u128),
    Text(String),
}

impl Ord for VersionToken {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Number(left), Self::Number(right)) => left.cmp(right),
            (Self::Text(left), Self::Text(right)) => left.cmp(right),
            (Self::Number(_), Self::Text(_)) => Ordering::Greater,
            (Self::Text(_), Self::Number(_)) => Ordering::Less,
        }
    }
}

impl PartialOrd for VersionToken {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn tokenize_version(version: &str) -> Vec<VersionToken> {
    // Release tags may mix prefixed and unprefixed versions, such as
    // CeuiLiSA/Pixiv-Clover's old `0.0.6` and newer `v0.2.4`.
    let mut chars = version.char_indices();
    let version = match (chars.next(), chars.next()) {
        (Some((_, 'v' | 'V')), Some((index, next))) if next.is_ascii_digit() => &version[index..],
        _ => version,
    };
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut current_kind: Option<TokenKind> = None;

    for ch in version.chars() {
        let kind = TokenKind::from_char(ch);
        match (kind, current_kind) {
            (Some(kind), Some(existing)) if kind == existing => current.push(ch),
            (Some(kind), Some(_)) => {
                push_token(&mut tokens, &current, current_kind.expect("kind exists"));
                current.clear();
                current.push(ch);
                current_kind = Some(kind);
            }
            (Some(kind), None) => {
                current.push(ch);
                current_kind = Some(kind);
            }
            (None, Some(existing)) => {
                push_token(&mut tokens, &current, existing);
                current.clear();
                current_kind = None;
            }
            (None, None) => {}
        }
    }

    if let Some(kind) = current_kind {
        push_token(&mut tokens, &current, kind);
    }

    tokens
}

fn push_token(tokens: &mut Vec<VersionToken>, value: &str, kind: TokenKind) {
    match kind {
        TokenKind::Number => tokens.push(VersionToken::Number(parse_u128_lossy(value))),
        TokenKind::Text => tokens.push(VersionToken::Text(value.to_ascii_lowercase())),
    }
}

fn parse_u128_lossy(value: &str) -> u128 {
    value.parse::<u128>().unwrap_or(u128::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Number,
    Text,
}

impl TokenKind {
    fn from_char(ch: char) -> Option<Self> {
        if ch.is_ascii_digit() {
            Some(Self::Number)
        } else if ch.is_ascii_alphabetic() {
            Some(Self::Text)
        } else {
            None
        }
    }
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
        }
    }

    #[test]
    fn android_update_ignores_asc_and_sig_and_selects_matching_abi_apk() {
        let candidate = UpdateCandidate {
            version: "2.3.15".to_owned(),
            version_code: None,
            changelog: None,
            channel: None,
            source: Some("github".to_owned()),
            artifacts: vec![
                non_apk_artifact("v2rayN-public-key.asc"),
                apk_artifact("v2rayNG_2.3.15_arm64-v8a.apk"),
                non_apk_artifact("v2rayNG_2.3.15_arm64-v8a.apk.sig"),
                apk_artifact("v2rayNG_2.3.15_armeabi-v7a.apk"),
                apk_artifact("v2rayNG_2.3.15_universal.apk"),
                apk_artifact("v2rayNG_2.3.15_x86.apk"),
                apk_artifact("v2rayNG_2.3.15_x86_64.apk"),
            ],
            install: None,
            depends: Vec::new(),
        };
        let pkg: PackageId = "android/github/2dust/v2rayNG/com.v2ray.ang"
            .parse()
            .unwrap();

        let x86_64_res = check_updates_offline(
            pkg.clone(),
            None,
            vec![candidate.clone()],
            UpdateSelectionPolicy {
                preferred_abis: vec!["x86_64".to_owned(), "x86".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            x86_64_res.selected.unwrap().artifact.unwrap().name,
            "v2rayNG_2.3.15_x86_64.apk"
        );

        let arm64_res = check_updates_offline(
            pkg.clone(),
            None,
            vec![candidate.clone()],
            UpdateSelectionPolicy {
                preferred_abis: vec!["arm64-v8a".to_owned(), "armeabi-v7a".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            arm64_res.selected.unwrap().artifact.unwrap().name,
            "v2rayNG_2.3.15_arm64-v8a.apk"
        );

        // Recognizes widely used shorthand ABI names like "v8a" and "arm64".
        let shorthand = UpdateCandidate {
            artifacts: vec![apk_artifact("app-v7a.apk"), apk_artifact("app-v8a.apk")],
            ..candidate.clone()
        };
        let v8a_res = check_updates_offline(
            pkg.clone(),
            None,
            vec![shorthand],
            UpdateSelectionPolicy {
                preferred_abis: vec!["arm64-v8a".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            v8a_res.selected.unwrap().artifact.unwrap().name,
            "app-v8a.apk"
        );

        // Falls back to universal when primary ABI is absent.
        let universal_only = UpdateCandidate {
            artifacts: vec![
                non_apk_artifact("v2rayN-public-key.asc"),
                apk_artifact("v2rayNG_2.3.15_arm64-v8a.apk"),
                apk_artifact("v2rayNG_2.3.15_universal.apk"),
            ],
            ..candidate.clone()
        };
        let fallback_res = check_updates_offline(
            pkg,
            None,
            vec![universal_only],
            UpdateSelectionPolicy {
                preferred_abis: vec!["x86_64".to_owned(), "x86".to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            fallback_res.selected.unwrap().artifact.unwrap().name,
            "v2rayNG_2.3.15_universal.apk"
        );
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

        let wrong_abi = UpdateCandidate {
            version: "2.3.15".to_owned(),
            version_code: None,
            changelog: None,
            channel: None,
            source: Some("github".to_owned()),
            artifacts: vec![apk_artifact("v2rayNG_2.3.15_arm64-v8a.apk")],
            install: None,
            depends: Vec::new(),
        };
        let err = check_updates_offline(
            pkg,
            None,
            vec![wrong_abi],
            UpdateSelectionPolicy {
                preferred_abis: vec!["x86_64".to_owned()],
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, OfflineUpdateCheckError::NoCompatibleAndroidApk { .. }),
            "expected NoCompatibleAndroidApk, got {err:?}"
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
    fn gitlab_labels_extensionless_urls_and_content_type_confirmed_apks_are_recognized() {
        let package = "android/gitlab/group/app/com.example.app";
        // GitLab markdown link: label "Release 1.2", URL ends in .apk.
        let labelled = candidate_from(
            Some("gitlab"),
            vec![
                artifact_with(
                    "Source code",
                    Some("Source code"),
                    "https://gitlab.example.invalid/group/app/-/archive/1.2/app-1.2.zip",
                    None,
                ),
                artifact_with(
                    "Release 1.2",
                    Some("Release 1.2"),
                    "https://gitlab.example.invalid/group/app/-/releases/1.2/downloads/app-1.2-arm64-v8a.apk",
                    None,
                ),
            ],
        );
        assert_eq!(
            selected_artifact_name(package, labelled, ARM64).as_deref(),
            Some("Release 1.2")
        );

        // Content type confirms an APK although neither name nor URL ends in .apk.
        let typed = candidate_from(
            Some("github"),
            vec![
                non_apk_artifact("checksums.txt"),
                artifact_with(
                    "Download v1.2",
                    Some("Download v1.2"),
                    "https://example.invalid/download/12345",
                    Some("application/vnd.android.package-archive"),
                ),
            ],
        );
        assert_eq!(
            selected_artifact_name(package, typed, ARM64).as_deref(),
            Some("Download v1.2")
        );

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

    #[test]
    fn gitlab_release_assets_still_rank_by_preferred_abi() {
        let candidate = candidate_from(
            Some("gitlab"),
            vec![
                apk_artifact("app-x86_64.apk"),
                apk_artifact("app-armeabi-v7a.apk"),
                apk_artifact("app-arm64-v8a.apk"),
            ],
        );
        assert_eq!(
            selected_artifact_name("android/gitlab/group/app/com.example.app", candidate, ARM64)
                .as_deref(),
            Some("app-arm64-v8a.apk")
        );
    }
}
