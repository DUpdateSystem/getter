//! Structured full-line comment annotations for `world` and `sets/*`.
//!
//! Only full-line comments are parsed (no inline comments):
//! - `# tags: favorite, work` — comma-separated `[A-Za-z0-9-]+` tokens
//! - `# note: ...` — free text; multiple lines join with `\n`
//! - `# pin-version: <raw>` — lossless baseline override, never a mask
//! - `# set-tags:` / `# set-note:` — set-header metadata before the first entry

use super::TextStateError;
use std::path::Path;

pub const FAVORITE_TAG: &str = "favorite";
pub const TAGS_PREFIX: &str = "# tags:";
pub const NOTE_PREFIX: &str = "# note:";
pub const PIN_VERSION_PREFIX: &str = "# pin-version:";
pub const INVALID_VERSION_REGEX_PREFIX: &str = "# invalid-version-regex:";
pub const INCLUDE_VERSION_REGEX_PREFIX: &str = "# include-version-regex:";
pub const SET_TAGS_PREFIX: &str = "# set-tags:";
pub const SET_NOTE_PREFIX: &str = "# set-note:";

/// Validated tag token with ASCII letters, digits, and `-`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParsedTag(String);

impl ParsedTag {
    pub fn parse_at(path: &Path, line: usize, raw: &str) -> Result<Self, TextStateError> {
        let token = raw.trim();
        validate_tag_token(path, line, token)?;
        Ok(Self(token.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn validate_tag_token(path: &Path, line: usize, token: &str) -> Result<(), TextStateError> {
    if token.is_empty() {
        return Err(TextStateError::parse(path, line, "tag token is empty"));
    }
    if !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(TextStateError::parse(
            path,
            line,
            format!("invalid tag token '{token}'; allowed characters are ASCII letters, digits, and '-'"),
        ));
    }
    Ok(())
}

/// Structured annotation lines attached immediately above an atom.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnnotationBlock {
    pub tags: Vec<String>,
    pub notes: Vec<String>,
    pub pin_version: Option<String>,
    pub invalid_version_regex: Option<String>,
    pub include_version_regex: Option<String>,
    /// Exact original comment lines making up this contiguous block.
    pub raw_lines: Vec<String>,
}

impl AnnotationBlock {
    pub fn is_empty(&self) -> bool {
        self.raw_lines.is_empty()
    }

    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|existing| existing == tag)
    }

    pub fn note_text(&self) -> Option<String> {
        if self.notes.is_empty() {
            None
        } else {
            Some(self.notes.join("\n"))
        }
    }

    pub fn render_lines(&self) -> Vec<String> {
        if !self.raw_lines.is_empty() {
            return self.raw_lines.clone();
        }
        self.format_structured_lines()
    }

    /// Rebuilds the structured comment block from `tags`, `notes`, and
    /// `pin_version`. Used when modifying an entry's annotations.
    pub fn rebuild_raw_lines(&mut self) {
        self.raw_lines = self.format_structured_lines();
    }

    fn format_structured_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.tags.is_empty() {
            lines.push(format!("{TAGS_PREFIX} {}", self.tags.join(", ")));
        }
        for note in &self.notes {
            lines.push(format!("{NOTE_PREFIX} {note}"));
        }
        if let Some(pin) = &self.pin_version {
            lines.push(format!("{PIN_VERSION_PREFIX} {pin}"));
        }
        if let Some(re) = &self.invalid_version_regex {
            lines.push(format!("{INVALID_VERSION_REGEX_PREFIX} {re}"));
        }
        if let Some(re) = &self.include_version_regex {
            lines.push(format!("{INCLUDE_VERSION_REGEX_PREFIX} {re}"));
        }
        lines
    }
}

/// Header annotations attached to a set file (`# set-tags:` and `# set-note:`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetAnnotations {
    pub tags: Vec<String>,
    pub notes: Vec<String>,
}

impl SetAnnotations {
    pub fn note_text(&self) -> Option<String> {
        if self.notes.is_empty() {
            None
        } else {
            Some(self.notes.join("\n"))
        }
    }
}

/// Result of attempting to parse a structured atom annotation comment line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructuredComment {
    Tags(Vec<String>),
    Note(String),
    PinVersion(String),
    InvalidVersionRegex(String),
    IncludeVersionRegex(String),
    Opaque,
}

/// Result of attempting to parse a set-header annotation comment line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetHeaderComment {
    Tags(Vec<String>),
    Note(String),
    NotHeader,
}

pub fn parse_tags_list(
    path: &Path,
    line: usize,
    rest: &str,
) -> Result<Vec<String>, TextStateError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(TextStateError::parse(path, line, "tags list is empty"));
    }
    let mut tags = Vec::new();
    for piece in trimmed.split(',') {
        let token = piece.trim();
        validate_tag_token(path, line, token)?;
        tags.push(token.to_owned());
    }
    Ok(tags)
}

pub fn parse_structured_comment(
    path: &Path,
    line: usize,
    raw_line: &str,
) -> Result<StructuredComment, TextStateError> {
    let trimmed = raw_line.trim_start();
    if let Some(rest) = trimmed.strip_prefix(TAGS_PREFIX) {
        return Ok(StructuredComment::Tags(parse_tags_list(path, line, rest)?));
    }
    if let Some(rest) = trimmed.strip_prefix(NOTE_PREFIX) {
        let text = rest.strip_prefix(' ').unwrap_or(rest).to_owned();
        return Ok(StructuredComment::Note(text));
    }
    if let Some(rest) = trimmed.strip_prefix(PIN_VERSION_PREFIX) {
        let ver = rest.trim();
        if ver.is_empty() {
            return Err(TextStateError::parse(
                path,
                line,
                "pin-version value is empty",
            ));
        }
        if ver.chars().any(char::is_whitespace) {
            return Err(TextStateError::parse(
                path,
                line,
                format!("pin-version '{ver}' must not contain whitespace"),
            ));
        }
        return Ok(StructuredComment::PinVersion(ver.to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix(INVALID_VERSION_REGEX_PREFIX) {
        let re = rest.strip_prefix(' ').unwrap_or(rest).trim_end();
        if re.is_empty() {
            return Err(TextStateError::parse(
                path,
                line,
                "invalid-version-regex value is empty",
            ));
        }
        return Ok(StructuredComment::InvalidVersionRegex(re.to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix(INCLUDE_VERSION_REGEX_PREFIX) {
        let re = rest.strip_prefix(' ').unwrap_or(rest).trim_end();
        if re.is_empty() {
            return Err(TextStateError::parse(
                path,
                line,
                "include-version-regex value is empty",
            ));
        }
        return Ok(StructuredComment::IncludeVersionRegex(re.to_owned()));
    }
    Ok(StructuredComment::Opaque)
}

pub fn parse_set_header_comment(
    path: &Path,
    line: usize,
    raw_line: &str,
) -> Result<SetHeaderComment, TextStateError> {
    let trimmed = raw_line.trim_start();
    if let Some(rest) = trimmed.strip_prefix(SET_TAGS_PREFIX) {
        return Ok(SetHeaderComment::Tags(parse_tags_list(path, line, rest)?));
    }
    if let Some(rest) = trimmed.strip_prefix(SET_NOTE_PREFIX) {
        let text = rest.strip_prefix(' ').unwrap_or(rest).to_owned();
        return Ok(SetHeaderComment::Note(text));
    }
    Ok(SetHeaderComment::NotHeader)
}
