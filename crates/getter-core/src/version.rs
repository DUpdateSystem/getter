//! Built-in version extraction, regex filtering, Maven-like comparison,
//! `version_code` priority, and fuzzy non-numeric matching.
//!
//! Restores the legacy Kotlin UpgradeAll version pipeline while allowing Lua
//! rules and providers to opt out per call (`getter.version.compare(a, b, false)`
//! or `package_version { ..., builtin_version = false }`).

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::sync::OnceLock;

/// Strict dotted version regex (legacy `VERSION_NUMBER_STRICT_MATCH_REGEX`,
/// tightened so trailing words like "for Android" are not captured).
const VERSION_NUMBER_STRICT_PATTERN: &str = r"\d+(?:\.\d+)+(?:[.\-+_]+[A-Za-z0-9]+|[A-Za-z][A-Za-z0-9]*| +(?i:alpha|beta|rc|cr|milestone|snapshot|dev|pre|preview|canary|nightly|post|sp|ga|final|release)(?:[.\-+_ ]*\d+)?)*";

/// Fallback single-number version regex (legacy `VERSION_NUMBER_MATCH_REGEX`,
/// tightened so trailing words like "for Android" are not captured).
const VERSION_NUMBER_LOOSE_PATTERN: &str = r"\d+(?:\.\d+)*(?:[.\-+_]+[A-Za-z0-9]+|[A-Za-z][A-Za-z0-9]*| +(?i:alpha|beta|rc|cr|milestone|snapshot|dev|pre|preview|canary|nightly|post|sp|ga|final|release)(?:[.\-+_ ]*\d+)?)*";

fn strict_version_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(VERSION_NUMBER_STRICT_PATTERN).expect("valid strict version regex")
    })
}

fn loose_version_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(VERSION_NUMBER_LOOSE_PATTERN).expect("valid loose version regex"))
}

/// Per-package regex rules applied to both local and remote version strings
/// when built-in version handling is enabled.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFilterConfig {
    /// Regex matching substrings to discard before default version extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_regex: Option<String>,
    /// Regex matching substrings on the raw string to forcibly retain (takes
    /// precedence over `invalid_regex` and default extraction).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_regex: Option<String>,
}

impl VersionFilterConfig {
    pub fn is_empty(&self) -> bool {
        self.invalid_regex
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
            && self
                .include_regex
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
    }
}

/// Contiguous run of characters in a version string with an active/dimmed flag
/// for UI rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionDisplaySpan {
    pub text: String,
    pub active: bool,
}

/// Result of processing a raw version string through the built-in pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedVersion {
    pub raw: String,
    pub name: String,
    pub char_mask: Vec<(char, bool)>,
    pub spans: Vec<VersionDisplaySpan>,
    pub warnings: Vec<String>,
}

/// Extracts the first dotted version substring, falling back to a single
/// numeric version substring. Returns `None` if no numeric version is present.
pub fn match_versioning_string(input: &str) -> Option<(usize, usize, &str)> {
    let m = strict_version_regex()
        .find(input)
        .or_else(|| loose_version_regex().find(input))?;
    Some((m.start(), m.end(), m.as_str()))
}

fn byte_offsets_to_char_indices(s: &str) -> Vec<usize> {
    s.char_indices().map(|(byte_idx, _)| byte_idx).collect()
}

fn byte_range_to_char_range(
    char_byte_offsets: &[usize],
    start: usize,
    end: usize,
) -> (usize, usize) {
    let cs = char_byte_offsets.partition_point(|&b| b < start);
    let ce = char_byte_offsets.partition_point(|&b| b < end);
    (cs, ce)
}

fn build_display_spans(char_mask: &[(char, bool)]) -> Vec<VersionDisplaySpan> {
    let mut spans: Vec<VersionDisplaySpan> = Vec::new();
    for &(ch, active) in char_mask {
        if let Some(last) = spans.last_mut() {
            if last.active == active {
                last.text.push(ch);
                continue;
            }
        }
        spans.push(VersionDisplaySpan {
            text: ch.to_string(),
            active,
        });
    }
    spans
}

/// Processes a raw version string according to `filter` and `builtin`.
///
/// When `builtin` is `false`, returns the raw string untouched with all
/// characters marked active.
///
/// When `builtin` is `true`:
/// 1. Marks matches of `filter.invalid_regex` inactive on the raw string.
/// 2. Runs default numeric version extraction on the remaining active chars.
/// 3. Marks matches of `filter.include_regex` active on the raw string
///    (include takes precedence over invalid and default extraction).
///
/// Invalid regexes are recorded in `warnings` and ignored without failing.
pub fn process_version_string(
    raw: &str,
    filter: &VersionFilterConfig,
    builtin: bool,
) -> ProcessedVersion {
    if !builtin {
        let char_mask: Vec<(char, bool)> = raw.chars().map(|c| (c, true)).collect();
        let spans = build_display_spans(&char_mask);
        return ProcessedVersion {
            raw: raw.to_owned(),
            name: raw.to_owned(),
            char_mask,
            spans,
            warnings: Vec::new(),
        };
    }

    let chars: Vec<char> = raw.chars().collect();
    let char_offsets = byte_offsets_to_char_indices(raw);
    let mut warnings = Vec::new();

    // Step 1: pre-clean by invalid_regex
    let mut pre_active = vec![true; chars.len()];
    if let Some(pattern) = filter.invalid_regex.as_deref().filter(|s| !s.is_empty()) {
        match Regex::new(pattern) {
            Ok(re) => {
                for m in re.find_iter(raw) {
                    let (cs, ce) = byte_range_to_char_range(&char_offsets, m.start(), m.end());
                    for flag in &mut pre_active[cs..ce] {
                        *flag = false;
                    }
                }
            }
            Err(err) => {
                warnings.push(format!("invalid_version_regex '{pattern}': {err}"));
            }
        }
    }

    // Build pre-cleaned string with char index mapping back to raw
    let mut pre_clean = String::with_capacity(raw.len());
    let mut index_map = Vec::with_capacity(chars.len());
    for (idx, &ch) in chars.iter().enumerate() {
        if pre_active[idx] {
            pre_clean.push(ch);
            index_map.push(idx);
        }
    }

    // Step 2: default numeric version extraction on pre-cleaned string
    let mut finish_active = vec![false; chars.len()];
    if let Some((bs, be, _)) = match_versioning_string(&pre_clean) {
        let pre_offsets = byte_offsets_to_char_indices(&pre_clean);
        let (cs, ce) = byte_range_to_char_range(&pre_offsets, bs, be);
        for &raw_idx in &index_map[cs..ce] {
            finish_active[raw_idx] = true;
        }
    }

    // Step 3: include_regex on raw string (takes precedence over invalid)
    let mut include_active = vec![false; chars.len()];
    if let Some(pattern) = filter.include_regex.as_deref().filter(|s| !s.is_empty()) {
        match Regex::new(pattern) {
            Ok(re) => {
                for m in re.find_iter(raw) {
                    let (cs, ce) = byte_range_to_char_range(&char_offsets, m.start(), m.end());
                    for flag in &mut include_active[cs..ce] {
                        *flag = true;
                    }
                }
            }
            Err(err) => {
                warnings.push(format!("include_version_regex '{pattern}': {err}"));
            }
        }
    }

    // If neither default numeric extraction nor include_regex matched anything,
    // preserve the pre-cleaned non-numeric text (if non-empty) so fuzzy matching
    // can still compare non-numeric versions. If invalid_regex stripped the entire
    // string, pre_clean is empty and the candidate will be dropped.
    let any_selected = finish_active.iter().any(|&b| b) || include_active.iter().any(|&b| b);
    if !any_selected && !pre_clean.trim().is_empty() {
        finish_active = pre_active;
    }

    let char_mask: Vec<(char, bool)> = chars
        .into_iter()
        .enumerate()
        .map(|(i, ch)| (ch, finish_active[i] || include_active[i]))
        .collect();
    let name: String = char_mask
        .iter()
        .filter_map(|&(ch, active)| active.then_some(ch))
        .collect();
    let spans = build_display_spans(&char_mask);

    ProcessedVersion {
        raw: raw.to_owned(),
        name,
        char_mask,
        spans,
        warnings,
    }
}

/// Compares two version strings using the legacy Maven `ComparableVersion`
/// algorithm (via `maven-version`) when `builtin` is `true`, or raw token
/// comparison when `builtin` is `false`.
///
/// In built-in mode, returns `None` if either side has no extractable numeric
/// version (and the strings are not identical), allowing callers to fall back
/// to fuzzy matching.
fn parse_epoch_prefix(raw: &str) -> (u64, &str) {
    let trimmed = raw.trim();
    if let Some((head, rest)) = trimmed.split_once(':') {
        if !head.is_empty() && head.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(epoch) = head.parse::<u64>() {
                return (epoch, rest);
            }
        }
    }
    (0, trimmed)
}

fn parse_trailing_paren_build(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_suffix(')')?;
    let (_, inner) = rest.rsplit_once('(')?;
    let digits = inner.trim();
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        digits.parse::<u64>().ok()
    } else {
        None
    }
}

fn strip_semver_build_metadata(s: &str) -> &str {
    match s.split_once('+') {
        Some((head, _)) if !head.is_empty() => head,
        _ => s,
    }
}

fn normalize_maven_qualifiers(raw: &str) -> (String, u8) {
    static DEV_RE: OnceLock<Regex> = OnceLock::new();
    static POST_RE: OnceLock<Regex> = OnceLock::new();
    static PRE_RE: OnceLock<Regex> = OnceLock::new();
    static NIGHTLY_RE: OnceLock<Regex> = OnceLock::new();

    let dev_re = DEV_RE.get_or_init(|| Regex::new(r"(?i)([.\-_ ]|^)dev(\d*\b)").unwrap());
    let post_re = POST_RE.get_or_init(|| Regex::new(r"(?i)([.\-_ ]|^)post(\d*\b)").unwrap());
    let pre_re =
        PRE_RE.get_or_init(|| Regex::new(r"(?i)([.\-_ ]|^)(?:preview|pre)(\d*\b)").unwrap());
    let nightly_re =
        NIGHTLY_RE.get_or_init(|| Regex::new(r"(?i)([.\-_ ]|^)(?:nightly|canary)(\d*\b)").unwrap());

    let mut out = strip_semver_build_metadata(raw.trim()).replace(' ', "-");
    let mut tie_rank: u8 = 2;
    if dev_re.is_match(&out) {
        out = dev_re.replace_all(&out, "-alpha${2}").into_owned();
        tie_rank = 1;
    }
    if post_re.is_match(&out) {
        out = post_re.replace_all(&out, "-sp${2}").into_owned();
    }
    if pre_re.is_match(&out) {
        out = pre_re.replace_all(&out, "-rc${2}").into_owned();
        if tie_rank == 2 {
            tie_rank = 1;
        }
    }
    if nightly_re.is_match(&out) {
        out = nightly_re.replace_all(&out, "-snapshot${2}").into_owned();
        if tie_rank == 2 {
            tie_rank = 1;
        }
    }
    (out, tie_rank)
}

pub fn compare_version_names(left: &str, right: &str, builtin: bool) -> Option<Ordering> {
    if left == right {
        return Some(Ordering::Equal);
    }
    if !builtin {
        return Some(compare_versions_raw(left, right));
    }
    let (l_epoch, l_body) = parse_epoch_prefix(left);
    let (r_epoch, r_body) = parse_epoch_prefix(right);
    let (_, _, m0) = match_versioning_string(l_body)?;
    let (_, _, m1) = match_versioning_string(r_body)?;
    if l_epoch != r_epoch {
        return Some(l_epoch.cmp(&r_epoch));
    }
    let (n0, r0) = normalize_maven_qualifiers(m0);
    let (n1, r1) = normalize_maven_qualifiers(m1);
    let ord = maven_version::compare_version(&n0, &n1).ok()?;
    if ord != Ordering::Equal {
        return Some(ord);
    }
    if r0 != r1 {
        return Some(r0.cmp(&r1));
    }
    if let (Some(lb), Some(rb)) = (
        parse_trailing_paren_build(l_body),
        parse_trailing_paren_build(r_body),
    ) {
        return Some(lb.cmp(&rb));
    }
    Some(Ordering::Equal)
}

/// Compares two versions with `version_code` priority:
/// when `builtin` is `true` and both sides carry a `version_code` that
/// differs, compares `version_code` directly; otherwise compares version names.
pub fn compare_version_info(
    left_name: &str,
    left_code: Option<i64>,
    right_name: &str,
    right_code: Option<i64>,
    builtin: bool,
) -> Option<Ordering> {
    if builtin {
        if let (Some(lc), Some(rc)) = (left_code, right_code) {
            if lc != rc {
                return Some(lc.cmp(&rc));
            }
        }
    }
    compare_version_names(left_name, right_name, builtin)
}

/// Total ordering wrapper over `compare_version_info` for sorting/max operations:
/// falls back to raw token comparison when built-in comparison returns `None`.
pub fn compare_version_info_total(
    left_name: &str,
    left_code: Option<i64>,
    right_name: &str,
    right_code: Option<i64>,
    builtin: bool,
) -> Ordering {
    compare_version_info(left_name, left_code, right_name, right_code, builtin)
        .unwrap_or_else(|| compare_versions_raw(left_name, right_name))
}

/// Fuzzy matching fallback for non-numeric versions (restores legacy
/// `Updater.isLatestVersionNumber` fallback).
///
/// Scores `local_name` against each remote candidate name using Jaro-Winkler
/// similarity (case-insensitive). Returns `true` if the best match (score > 0)
/// is at index 0 (the newest/top candidate).
pub fn fuzzy_is_latest(local_name: &str, remote_names: &[&str]) -> bool {
    if remote_names.is_empty() {
        return true;
    }
    let local_trimmed = local_name.trim();
    if local_trimmed.is_empty() {
        return false;
    }
    let local_lower = local_trimmed.to_ascii_lowercase();
    let mut best_index: Option<usize> = None;
    let mut best_score = 0.0_f64;

    for (index, remote) in remote_names.iter().enumerate() {
        let remote_lower = remote.trim().to_ascii_lowercase();
        if remote_lower.is_empty() {
            continue;
        }
        let score = strsim::jaro_winkler(&local_lower, &remote_lower);
        if score > best_score {
            best_score = score;
            best_index = Some(index);
        }
    }

    best_index == Some(0)
}

/// Deterministic raw token comparator (used when built-in version processing
/// is disabled or as a total-order fallback for uncomparable strings).
pub fn compare_versions_raw(left: &str, right: &str) -> Ordering {
    let left = tokenize_version_raw(left);
    let right = tokenize_version_raw(right);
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

fn tokenize_version_raw(version: &str) -> Vec<VersionToken> {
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
    fn extracts_strict_dotted_version_before_single_number() {
        assert_eq!(
            match_versioning_string("Release 2026 App v1.2.3-beta.1").map(|m| m.2),
            Some("1.2.3-beta.1")
        );
        assert_eq!(
            match_versioning_string("build 123").map(|m| m.2),
            Some("123")
        );
        assert_eq!(match_versioning_string("nightly-only"), None);
    }

    #[test]
    fn applies_invalid_and_include_regexes_with_char_spans() {
        let filter = VersionFilterConfig {
            invalid_regex: Some(r"SDK \d+\.\d+".to_owned()),
            include_regex: None,
        };
        let processed = process_version_string("SDK 35.1 release 2.3.1", &filter, true);
        assert_eq!(processed.name, "2.3.1");
        assert!(processed.warnings.is_empty());
        assert_eq!(
            processed.spans,
            vec![
                VersionDisplaySpan {
                    text: "SDK 35.1 release ".to_owned(),
                    active: false,
                },
                VersionDisplaySpan {
                    text: "2.3.1".to_owned(),
                    active: true,
                },
            ]
        );

        // include_regex takes precedence over invalid_regex and default extraction
        let filter2 = VersionFilterConfig {
            invalid_regex: Some("nightly".to_owned()),
            include_regex: Some("nightly".to_owned()),
        };
        let processed2 = process_version_string("stable-nightly", &filter2, true);
        assert_eq!(processed2.name, "nightly");
        assert_eq!(
            processed2.spans,
            vec![
                VersionDisplaySpan {
                    text: "stable-".to_owned(),
                    active: false,
                },
                VersionDisplaySpan {
                    text: "nightly".to_owned(),
                    active: true,
                },
            ]
        );
    }

    #[test]
    fn invalid_regex_is_ignored_with_warning() {
        let filter = VersionFilterConfig {
            invalid_regex: Some("[unclosed".to_owned()),
            include_regex: Some("(broken".to_owned()),
        };
        let processed = process_version_string("Release v1.2.3", &filter, true);
        assert_eq!(processed.name, "1.2.3");
        assert_eq!(processed.warnings.len(), 2);
    }

    #[test]
    fn builtin_false_preserves_raw_string_and_all_active_spans() {
        let filter = VersionFilterConfig {
            invalid_regex: Some("abc".to_owned()),
            include_regex: None,
        };
        let processed = process_version_string("abc123def", &filter, false);
        assert_eq!(processed.name, "abc123def");
        assert_eq!(
            processed.spans,
            vec![VersionDisplaySpan {
                text: "abc123def".to_owned(),
                active: true,
            }]
        );
    }

    #[test]
    fn maven_comparison_and_version_code_priority() {
        assert_eq!(
            compare_version_names("Release 1.10", "v1.2", true),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_version_names("1.0.0-alpha.1", "1.0.0-beta.1", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0-rc.1", "1.0.0", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0-ga", "1.0.0", true),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_version_names("1.0.0-sp1", "1.0.0", true),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_version_names("nightly-a", "nightly-b", true), None);
        assert_eq!(
            compare_version_names("nightly-a", "nightly-a", true),
            Some(Ordering::Equal)
        );

        // version_code priority when both present & different
        assert_eq!(
            compare_version_info("1.0", Some(10), "1.0", Some(11), true),
            Some(Ordering::Less)
        );
        // same version_code falls back to version_name
        assert_eq!(
            compare_version_info("1.0", Some(10), "1.1", Some(10), true),
            Some(Ordering::Less)
        );
        // missing version_code on one side falls back to version_name
        assert_eq!(
            compare_version_info("1.0", Some(10), "v1.1", None, true),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn fuzzy_matching_detects_latest_for_non_numeric_versions() {
        assert!(fuzzy_is_latest(
            "nightly-main",
            &["nightly-main", "stable-old"]
        ));
        assert!(!fuzzy_is_latest(
            "stable-old",
            &["nightly-main", "stable-old"]
        ));
        assert!(!fuzzy_is_latest("completely-different", &["aaa", "bbb"]));
    }

    #[test]
    fn maven_handles_paren_builds_epochs_and_date_versions() {
        // Parenthesized build numbers
        assert_eq!(
            compare_version_names("1.2.3 (45)", "1.2.3 (46)", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.2.3 (45)", "1.2.4 (1)", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("v1.0.0", "1.0", true),
            Some(Ordering::Equal)
        );

        // Epochs
        assert_eq!(
            compare_version_names("2:1.0.0", "1:9.9.9", true),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_version_names("1:1.0.0", "9.9.9", true),
            Some(Ordering::Greater)
        );

        // Date versions
        assert_eq!(
            compare_version_names("2026.12.01", "2026.12.02", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("2026-12-01", "2026-12-02", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("20261201", "20261202", true),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn regression_semver_pep440_revisions_and_trailing_words() {
        assert_eq!(
            compare_version_names("1.0.0-alpha", "1.0.0-alpha.1", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0-alpha.1", "1.0.0-beta.1", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0-beta.2", "1.0.0-beta.11", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0-pre.1", "1.0.0-rc.1", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0-preview.1", "1.0.0", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0-nightly.1", "1.0.0", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.0+build.123", "1.0.0", true),
            Some(Ordering::Equal)
        );

        assert_eq!(
            compare_version_names("1.0-1", "1.0", true),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_version_names("1.0-1", "1.0-2", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0-1", "1.0.1", true),
            Some(Ordering::Less)
        );

        assert_eq!(
            compare_version_names("1.0.dev1", "1.0.dev2", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.dev1", "1.0a1", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.dev1", "1.0", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0", "1.0.post1", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.post1", "1.0.post2", true),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_version_names("1.0.post1", "1.0.1", true),
            Some(Ordering::Less)
        );

        assert_eq!(
            match_versioning_string("1.2.3 for Android").map(|m| m.2),
            Some("1.2.3")
        );
        assert_eq!(
            compare_version_names("1.2.3 for Android", "1.2.3", true),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_version_names("1.2.3 for Android", "1.2.4", true),
            Some(Ordering::Less)
        );
        let proc =
            process_version_string("1.2.3 for Android", &VersionFilterConfig::default(), true);
        assert_eq!(proc.name, "1.2.3");
        assert_eq!(
            proc.spans,
            vec![
                VersionDisplaySpan {
                    text: "1.2.3".to_owned(),
                    active: true
                },
                VersionDisplaySpan {
                    text: " for Android".to_owned(),
                    active: false
                },
            ]
        );
        assert_eq!(
            match_versioning_string("1.2.3 beta 1").map(|m| m.2),
            Some("1.2.3 beta 1")
        );
        assert_eq!(
            compare_version_names("1.2.3 beta 1", "1.2.3", true),
            Some(Ordering::Less)
        );
    }
}
