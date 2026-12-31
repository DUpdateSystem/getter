//! BCP 47 language-tag validation, canonicalization, and fallback lookup.
//!
//! Lua `on_error(err, ctx)` remediations return localized text either as a plain
//! string or as a map keyed by BCP 47 language tags, for example
//! `{ ["en-US"] = "...", ["zh-Hans"] = "...", ["zh-Hant"] = "..." }`.
//! This module keeps those keys in canonical BCP 47 form and resolves the best
//! entry for a requested locale.

/// A parsed BCP 47 language tag (language, optional script, optional region,
/// variants; extension and private-use subtags are kept verbatim, lowercased).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageTag {
    pub language: String,
    pub extlangs: Vec<String>,
    pub script: Option<String>,
    pub region: Option<String>,
    pub variants: Vec<String>,
    /// Extension and private-use subtags (`u-...`, `x-...`), lowercased.
    pub tail: Vec<String>,
}

fn is_alpha(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphabetic())
}

fn is_alnum(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_variant(s: &str) -> bool {
    let len = s.len();
    if !is_alnum(s) {
        return false;
    }
    (5..=8).contains(&len) || (len == 4 && s.as_bytes()[0].is_ascii_digit())
}

/// Legacy language codes mapped to their modern equivalents.
fn map_legacy_language(language: &str) -> &str {
    match language {
        "in" => "id",
        "iw" => "he",
        "ji" => "yi",
        other => other,
    }
}

fn inferred_chinese_script(region: &str) -> Option<&'static str> {
    match region {
        "CN" | "SG" | "MY" => Some("Hans"),
        "TW" | "HK" | "MO" => Some("Hant"),
        _ => None,
    }
}

/// Parses and canonicalizes a BCP 47 language tag.
///
/// Accepts `_` as a separator (e.g. `pt_BR`), ignores case, maps legacy `in`
/// to `id`, and infers the script for Chinese regional tags (`zh-CN`/`zh-SG`
/// become `zh-Hans-CN`/`zh-Hans-SG`, `zh-TW`/`zh-HK`/`zh-MO` become
/// `zh-Hant-TW`/`zh-Hant-HK`/`zh-Hant-MO`). Returns `None` for empty or
/// malformed tags.
pub fn parse_language_tag(tag: &str) -> Option<LanguageTag> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('_', "-");
    let parts: Vec<&str> = normalized.split('-').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return None;
    }

    // Private-use-only tags such as `x-custom` are not language tags we key on.
    let language = parts[0];
    if !is_alpha(language) || !(2..=8).contains(&language.len()) || language.len() == 4 {
        return None;
    }
    let mut parsed = LanguageTag {
        language: map_legacy_language(&language.to_ascii_lowercase()).to_owned(),
        extlangs: Vec::new(),
        script: None,
        region: None,
        variants: Vec::new(),
        tail: Vec::new(),
    };

    let mut index = 1;
    // extlang: up to three 3-letter subtags, only after a 2-3 letter language.
    while index < parts.len()
        && parsed.language.len() <= 3
        && parsed.extlangs.len() < 3
        && parts[index].len() == 3
        && is_alpha(parts[index])
    {
        parsed.extlangs.push(parts[index].to_ascii_lowercase());
        index += 1;
    }
    if index < parts.len() && parts[index].len() == 4 && is_alpha(parts[index]) {
        let script = parts[index].to_ascii_lowercase();
        let mut chars = script.chars();
        let first = chars.next().unwrap().to_ascii_uppercase();
        parsed.script = Some(format!("{first}{}", chars.as_str()));
        index += 1;
    }
    if index < parts.len()
        && ((parts[index].len() == 2 && is_alpha(parts[index]))
            || (parts[index].len() == 3 && parts[index].bytes().all(|b| b.is_ascii_digit())))
    {
        parsed.region = Some(parts[index].to_ascii_uppercase());
        index += 1;
    }
    while index < parts.len() && is_variant(parts[index]) {
        let variant = parts[index].to_ascii_lowercase();
        if parsed.variants.contains(&variant) {
            return None;
        }
        parsed.variants.push(variant);
        index += 1;
    }
    while index < parts.len() {
        let part = parts[index];
        if part.len() == 1 && is_alnum(part) && !part.eq_ignore_ascii_case("x") {
            // extension: singleton followed by one or more 2-8 char subtags
            parsed.tail.push(part.to_ascii_lowercase());
            index += 1;
            let start = index;
            while index < parts.len()
                && (2..=8).contains(&parts[index].len())
                && is_alnum(parts[index])
            {
                parsed.tail.push(parts[index].to_ascii_lowercase());
                index += 1;
            }
            if index == start {
                return None;
            }
        } else if part.eq_ignore_ascii_case("x") {
            parsed.tail.push("x".to_owned());
            index += 1;
            let start = index;
            while index < parts.len()
                && (1..=8).contains(&parts[index].len())
                && is_alnum(parts[index])
            {
                parsed.tail.push(parts[index].to_ascii_lowercase());
                index += 1;
            }
            if index == start {
                return None;
            }
            break;
        } else {
            return None;
        }
    }
    if index != parts.len() {
        return None;
    }

    if parsed.language == "zh" && parsed.script.is_none() {
        if let Some(region) = parsed.region.as_deref() {
            parsed.script = inferred_chinese_script(region).map(str::to_owned);
        }
    }
    Some(parsed)
}

impl LanguageTag {
    /// Canonical string form, e.g. `zh-Hant-TW`, `pt-BR`, `en-US`.
    pub fn canonical(&self) -> String {
        let mut out = self.language.clone();
        for ext in &self.extlangs {
            out.push('-');
            out.push_str(ext);
        }
        if let Some(script) = &self.script {
            out.push('-');
            out.push_str(script);
        }
        if let Some(region) = &self.region {
            out.push('-');
            out.push_str(region);
        }
        for variant in &self.variants {
            out.push('-');
            out.push_str(variant);
        }
        for tail in &self.tail {
            out.push('-');
            out.push_str(tail);
        }
        out
    }

    /// Script used for matching. Bare `zh` (and `zh` with an unknown region)
    /// is treated as Simplified Chinese (`Hans`).
    fn effective_script(&self) -> Option<String> {
        if let Some(script) = &self.script {
            return Some(script.clone());
        }
        (self.language == "zh").then(|| "Hans".to_owned())
    }
}

/// Returns the canonical BCP 47 form of `tag`, or `None` if it is malformed.
pub fn canonicalize_language_tag(tag: &str) -> Option<String> {
    parse_language_tag(tag).map(|parsed| parsed.canonical())
}

/// Resolves the best matching entry of a locale-keyed map for `locale`.
///
/// `entries` yields `(key, value)` pairs; blank values are ignored. Keys that
/// are not valid BCP 47 tags are ignored for matching but still count as a
/// last-resort entry. See [`lookup_order`] for the fallback chain.
pub fn resolve_localized<'a, I>(entries: I, locale: Option<&str>) -> Option<&'a str>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let all: Vec<(&'a str, &'a str)> = entries
        .into_iter()
        .map(|(k, v)| (k, v.trim()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    if all.is_empty() {
        return None;
    }
    let parsed: Vec<(LanguageTag, &'a str)> = all
        .iter()
        .filter_map(|(k, v)| parse_language_tag(k).map(|tag| (tag, *v)))
        .collect();

    if let Some(requested) = locale.and_then(parse_language_tag) {
        if let Some(found) = lookup_requested(&parsed, &requested) {
            return Some(found);
        }
    }
    if let Some(found) = lookup_english(&parsed) {
        return Some(found);
    }
    // Last resort: first available entry in canonical-key order, matching the
    // serialized map order.
    let mut sorted: Vec<(String, &'a str)> = all
        .iter()
        .map(|(k, v)| {
            (
                canonicalize_language_tag(k).unwrap_or_else(|| (*k).to_owned()),
                *v,
            )
        })
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    sorted.first().map(|(_, v)| *v)
}

fn find_exact<'a>(parsed: &[(LanguageTag, &'a str)], canonical: &str) -> Option<&'a str> {
    parsed
        .iter()
        .find(|(tag, _)| tag.canonical() == canonical)
        .map(|(_, v)| *v)
}

fn lookup_requested<'a>(
    parsed: &[(LanguageTag, &'a str)],
    requested: &LanguageTag,
) -> Option<&'a str> {
    // 1. Exact canonical match.
    if let Some(found) = find_exact(parsed, &requested.canonical()) {
        return Some(found);
    }

    // 2. Progressive subtag stripping (extensions, variants, region, script).
    let mut stripped = requested.clone();
    loop {
        if !stripped.tail.is_empty() {
            stripped.tail.clear();
        } else if !stripped.variants.is_empty() {
            stripped.variants.pop();
        } else if stripped.region.is_some() {
            stripped.region = None;
        } else if stripped.script.is_some() {
            stripped.script = None;
        } else if !stripped.extlangs.is_empty() {
            stripped.extlangs.pop();
        } else {
            break;
        }
        let candidate = stripped.canonical();
        if candidate == requested.language && requested.language == "zh" {
            // Bare `zh` means Simplified; only accept it for non-Hant requests,
            // and prefer an explicit `zh-Hans` entry.
            if requested.effective_script().as_deref() == Some("Hans") {
                if let Some(found) = find_exact(parsed, "zh-Hans") {
                    return Some(found);
                }
                if let Some(found) = find_exact(parsed, "zh") {
                    return Some(found);
                }
            }
            continue;
        }
        if let Some(found) = find_exact(parsed, &candidate) {
            return Some(found);
        }
    }

    // 3. Same language (and, for Chinese, same script) fallback.
    let mut same: Vec<&(LanguageTag, &'a str)> = parsed
        .iter()
        .filter(|(tag, _)| tag.language == requested.language)
        .filter(|(tag, _)| {
            requested.language != "zh" || tag.effective_script() == requested.effective_script()
        })
        .collect();
    same.sort_by_key(|(tag, _)| tag.canonical());
    if let Some((_, found)) = same.first() {
        return Some(found);
    }

    None
}

fn lookup_english<'a>(parsed: &[(LanguageTag, &'a str)]) -> Option<&'a str> {
    if let Some(found) = find_exact(parsed, "en-US") {
        return Some(found);
    }
    if let Some(found) = find_exact(parsed, "en") {
        return Some(found);
    }
    let mut english: Vec<&(LanguageTag, &'a str)> = parsed
        .iter()
        .filter(|(tag, _)| tag.language == "en")
        .collect();
    english.sort_by_key(|(tag, _)| tag.canonical());
    english.first().map(|(_, v)| *v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_bcp47_tags() {
        let cases = [
            ("en", "en"),
            ("EN-us", "en-US"),
            ("en-GB", "en-GB"),
            ("zh", "zh"),
            ("zh-cn", "zh-Hans-CN"),
            ("zh_CN", "zh-Hans-CN"),
            ("zh-SG", "zh-Hans-SG"),
            ("zh-Hans", "zh-Hans"),
            ("zh-hans-cn", "zh-Hans-CN"),
            ("zh-TW", "zh-Hant-TW"),
            ("zh_HK", "zh-Hant-HK"),
            ("zh-MO", "zh-Hant-MO"),
            ("zh-Hant", "zh-Hant"),
            ("zh-Hant-TW", "zh-Hant-TW"),
            ("pt", "pt"),
            ("pt-br", "pt-BR"),
            ("pt_BR", "pt-BR"),
            ("in", "id"),
            ("in-ID", "id-ID"),
            ("sr-cyrl-rs", "sr-Cyrl-RS"),
            ("de-CH-1901", "de-CH-1901"),
            ("es-419", "es-419"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                canonicalize_language_tag(input).as_deref(),
                Some(expected),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_malformed_tags() {
        for bad in [
            "",
            "  ",
            "e",
            "english!",
            "en-",
            "-en",
            "en--US",
            "en_US_",
            "zh-Hans-",
            "x-private",
            "en-US-x",
            "12",
        ] {
            assert_eq!(canonicalize_language_tag(bad), None, "{bad:?}");
        }
    }

    fn resolve<'a>(entries: &[(&'a str, &'a str)], locale: Option<&str>) -> Option<&'a str> {
        resolve_localized(entries.iter().copied(), locale)
    }

    #[test]
    fn resolves_with_bcp47_fallback_chain() {
        let builtin = [("en-US", "EN"), ("zh-Hans", "HANS"), ("zh-Hant", "HANT")];
        for loc in ["zh", "zh-CN", "zh_CN", "zh-Hans", "zh-Hans-CN", "zh-SG"] {
            assert_eq!(resolve(&builtin, Some(loc)), Some("HANS"), "{loc}");
        }
        for loc in [
            "zh-TW",
            "zh_TW",
            "zh-HK",
            "zh-MO",
            "zh-Hant",
            "zh-Hant-TW",
            "zh-Hant-HK",
        ] {
            assert_eq!(resolve(&builtin, Some(loc)), Some("HANT"), "{loc}");
        }
        for loc in ["en", "en-US", "en-GB", "en_AU"] {
            assert_eq!(resolve(&builtin, Some(loc)), Some("EN"), "{loc}");
        }
        assert_eq!(resolve(&builtin, Some("fr-FR")), Some("EN"));
        assert_eq!(resolve(&builtin, None), Some("EN"));

        // Legacy bare keys still resolve.
        let legacy = [("en", "EN"), ("zh", "ZH")];
        assert_eq!(resolve(&legacy, Some("zh-CN")), Some("ZH"));
        assert_eq!(resolve(&legacy, Some("zh-Hans")), Some("ZH"));
        assert_eq!(resolve(&legacy, Some("en-GB")), Some("EN"));
        // A bare `zh` entry counts as Simplified, so a Traditional request
        // prefers English when available and only then the bare `zh` entry.
        assert_eq!(resolve(&legacy, Some("zh-TW")), Some("EN"));
        assert_eq!(resolve(&[("zh", "ZH")], Some("zh-TW")), Some("ZH"));

        // Traditional request never picks Simplified while English exists.
        let hans_en = [("en-US", "EN"), ("zh-Hans", "HANS")];
        assert_eq!(resolve(&hans_en, Some("zh-Hant")), Some("EN"));
        assert_eq!(resolve(&hans_en, Some("zh-TW")), Some("EN"));
        // ...but uses Simplified when nothing else is available.
        let hans_only = [("zh-Hans", "HANS")];
        assert_eq!(resolve(&hans_only, Some("zh-Hant")), Some("HANS"));

        // Portuguese.
        let pt = [("en-US", "EN"), ("pt-BR", "BR"), ("pt-PT", "PT")];
        assert_eq!(resolve(&pt, Some("pt-BR")), Some("BR"));
        assert_eq!(resolve(&pt, Some("pt_BR")), Some("BR"));
        assert_eq!(resolve(&pt, Some("pt-PT")), Some("PT"));
        assert_eq!(resolve(&pt, Some("pt")), Some("BR"));
        let pt_plain = [("en-US", "EN"), ("pt", "PT"), ("pt-BR", "BR")];
        assert_eq!(resolve(&pt_plain, Some("pt-PT")), Some("PT"));

        // Indonesian legacy code.
        let id = [("en-US", "EN"), ("id", "ID")];
        assert_eq!(resolve(&id, Some("in")), Some("ID"));
        assert_eq!(resolve(&id, Some("id-ID")), Some("ID"));
        let in_key = [("en-US", "EN"), ("in", "ID")];
        assert_eq!(resolve(&in_key, Some("id")), Some("ID"));

        // English defaults: en-US, then en, then any en-*.
        let en_gb = [("fr", "FR"), ("en-GB", "GB")];
        assert_eq!(resolve(&en_gb, Some("de")), Some("GB"));
        let no_en = [("fr", "FR"), ("de", "DE")];
        assert_eq!(resolve(&no_en, Some("ja")), Some("DE"));
        assert_eq!(resolve(&no_en, Some("fr-CA")), Some("FR"));
    }
}
