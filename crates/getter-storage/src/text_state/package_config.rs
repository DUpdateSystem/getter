//! Portage `package.mask`, `package.unmask`, `package.accept_keywords`, and
//! `package.use` parsers, evaluators, and lossless writers.
//!
//! Comments and blank lines are preserved verbatim. Tags, notes, and
//! `# pin-version:` lines inside `package.*` are treated as opaque comments
//! and never interpreted as filters or pins (T7).

use super::atom::Atom;
use super::repos_conf::ReposConfDocument;
use super::{join_lines, load_portage_entry, split_lines, TextStateError};
use getter_core::{PackageId, RepositoryId};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

/// A single atom entry inside `package.mask` or `package.unmask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomListEntry {
    pub atom: Atom,
    pub raw: String,
    pub source_path: PathBuf,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AtomListItem {
    Blank,
    Comment(String),
    Entry(AtomListEntry),
}

/// Lossless `package.mask` or `package.unmask` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomListDocument {
    pub path: PathBuf,
    items: Vec<AtomListItem>,
}

impl AtomListDocument {
    pub fn empty(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            items: Vec::new(),
        }
    }

    /// Loads from a regular file or directory of files summed in lexical order.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        let files = load_portage_entry(path)?;
        if files.is_empty() {
            return Ok(Self::empty(path));
        }
        let mut items = Vec::new();
        for file in files {
            let doc = Self::parse(&file.path, &file.content)?;
            items.extend(doc.items);
        }
        Ok(Self {
            path: path.to_path_buf(),
            items,
        })
    }

    pub fn parse(path: impl AsRef<Path>, content: &str) -> Result<Self, TextStateError> {
        let path = path.as_ref().to_path_buf();
        let mut items = Vec::new();
        for (line_no, raw_line) in split_lines(content) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                items.push(AtomListItem::Blank);
                continue;
            }
            if trimmed.starts_with('#') {
                // Full-line comments (including any '# tags:', '# note:', '# pin-version:')
                // stay opaque on package.* files.
                items.push(AtomListItem::Comment(raw_line.to_owned()));
                continue;
            }
            let atom = Atom::parse_at(&path, line_no, trimmed)?;
            items.push(AtomListItem::Entry(AtomListEntry {
                atom,
                raw: raw_line.to_owned(),
                source_path: path.clone(),
                line: line_no,
            }));
        }
        Ok(Self { path, items })
    }

    pub fn entries(&self) -> Vec<&AtomListEntry> {
        self.items
            .iter()
            .filter_map(|item| match item {
                AtomListItem::Entry(entry) => Some(entry),
                _ => None,
            })
            .collect()
    }

    pub fn push_atom(&mut self, atom: Atom) {
        let raw = atom.to_string();
        self.items.push(AtomListItem::Entry(AtomListEntry {
            atom,
            raw,
            source_path: self.path.clone(),
            line: 0,
        }));
    }

    pub fn validate_repositories(
        &self,
        repos_conf: &ReposConfDocument,
    ) -> Result<(), TextStateError> {
        for entry in self.entries() {
            if let Some(repo) = &entry.atom.repository {
                if !repos_conf.contains_repo(repo.as_str()) {
                    return Err(TextStateError::validation(
                        &entry.source_path,
                        entry.line,
                        format!(
                            "repository alias '::{repo}' in '{}' is not defined in repos.conf",
                            entry.atom
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        let lines: Vec<String> = self
            .items
            .iter()
            .map(|item| match item {
                AtomListItem::Blank => String::new(),
                AtomListItem::Comment(raw) => raw.clone(),
                AtomListItem::Entry(entry) => entry.raw.clone(),
            })
            .collect();
        join_lines(&lines)
    }
}

/// Combined `package.mask` and `package.unmask` evaluator.
/// `unmask` cancels a matching `mask`, and never overrides keyword rejection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageMaskState {
    pub masks: Vec<Atom>,
    pub unmasks: Vec<Atom>,
}

impl PackageMaskState {
    pub fn from_documents(mask_doc: &AtomListDocument, unmask_doc: &AtomListDocument) -> Self {
        Self {
            masks: mask_doc
                .entries()
                .into_iter()
                .map(|e| e.atom.clone())
                .collect(),
            unmasks: unmask_doc
                .entries()
                .into_iter()
                .map(|e| e.atom.clone())
                .collect(),
        }
    }

    pub fn is_masked(
        &self,
        package_id: &PackageId,
        version: Option<&str>,
        repository: Option<&RepositoryId>,
    ) -> bool {
        let masked = self
            .masks
            .iter()
            .any(|atom| atom.matches(package_id, version, repository));
        if !masked {
            return false;
        }
        let unmasked = self
            .unmasks
            .iter()
            .any(|atom| atom.matches(package_id, version, repository));
        !unmasked
    }
}

/// Keyword tokens defined by `docs/design/config.md` and `docs/design/text-state.md`.
/// `~beta` and `~prerelease` are distinct; `live` is its own independent channel
/// and is NOT a keyword alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeywordToken {
    Stable,
    Beta,
    Prerelease,
    Any,
}

impl KeywordToken {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "~beta",
            Self::Prerelease => "~prerelease",
            Self::Any => "**",
        }
    }
}

impl fmt::Display for KeywordToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Incremental action on an accepted keyword set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeywordAction {
    Add(KeywordToken),
    Remove(KeywordToken),
    Clear,
}

impl fmt::Display for KeywordAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Add(token) => write!(f, "{token}"),
            Self::Remove(token) => write!(f, "-{token}"),
            Self::Clear => f.write_str("-*"),
        }
    }
}

/// Evaluated set of accepted keyword tokens for a package/version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeywordSet {
    tokens: BTreeSet<KeywordToken>,
}

impl Default for KeywordSet {
    fn default() -> Self {
        let mut tokens = BTreeSet::new();
        tokens.insert(KeywordToken::Stable);
        Self { tokens }
    }
}

impl KeywordSet {
    pub fn empty() -> Self {
        Self {
            tokens: BTreeSet::new(),
        }
    }

    pub fn apply(&mut self, action: KeywordAction) {
        match action {
            KeywordAction::Add(token) => {
                self.tokens.insert(token);
            }
            KeywordAction::Remove(token) => {
                self.tokens.remove(&token);
            }
            KeywordAction::Clear => {
                self.tokens.clear();
            }
        }
    }

    pub fn contains(&self, token: KeywordToken) -> bool {
        self.tokens.contains(&token)
    }

    /// Returns whether a keyword channel (`stable`, `~beta`, `~prerelease`)
    /// is accepted. `~beta` and `~prerelease` remain strictly separate.
    /// `live` is independent and not matched here.
    pub fn accepts(&self, token: KeywordToken) -> bool {
        self.tokens.contains(&KeywordToken::Any) || self.tokens.contains(&token)
    }

    pub fn iter(&self) -> impl Iterator<Item = KeywordToken> + '_ {
        self.tokens.iter().copied()
    }
}

/// A single entry in `package.accept_keywords` (or legacy `package.keywords`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptKeywordsEntry {
    pub atom: Atom,
    pub actions: Vec<KeywordAction>,
    pub raw: String,
    pub source_path: PathBuf,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AcceptKeywordsItem {
    Blank,
    Comment(String),
    Entry(AcceptKeywordsEntry),
}

/// Lossless `package.accept_keywords` (and `package.keywords`) document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptKeywordsDocument {
    pub path: PathBuf,
    items: Vec<AcceptKeywordsItem>,
}

impl AcceptKeywordsDocument {
    pub fn empty(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            items: Vec::new(),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        let files = load_portage_entry(path)?;
        if files.is_empty() {
            return Ok(Self::empty(path));
        }
        let mut items = Vec::new();
        for file in files {
            let doc = Self::parse(&file.path, &file.content)?;
            items.extend(doc.items);
        }
        Ok(Self {
            path: path.to_path_buf(),
            items,
        })
    }

    /// Loads legacy `package.keywords` followed by `package.accept_keywords` so
    /// `package.accept_keywords` overrides `package.keywords` (matching `portage(5)`).
    pub fn load_stack(
        legacy_keywords_path: impl AsRef<Path>,
        accept_keywords_path: impl AsRef<Path>,
    ) -> Result<Self, TextStateError> {
        let accept_path = accept_keywords_path.as_ref();
        let mut legacy = Self::load(legacy_keywords_path)?;
        let accept = Self::load(accept_path)?;
        legacy.items.extend(accept.items);
        legacy.path = accept_path.to_path_buf();
        Ok(legacy)
    }

    pub fn parse(path: impl AsRef<Path>, content: &str) -> Result<Self, TextStateError> {
        let path = path.as_ref().to_path_buf();
        let mut items = Vec::new();
        for (line_no, raw_line) in split_lines(content) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                items.push(AcceptKeywordsItem::Blank);
                continue;
            }
            if trimmed.starts_with('#') {
                items.push(AcceptKeywordsItem::Comment(raw_line.to_owned()));
                continue;
            }
            if trimmed.contains('#') {
                return Err(TextStateError::parse(
                    &path,
                    line_no,
                    "inline '#' comments are not allowed",
                ));
            }
            let mut parts = trimmed.split_whitespace();
            let atom_raw = parts.next().expect("non-empty line");
            let atom = Atom::parse_at(&path, line_no, atom_raw)?;
            let mut actions = Vec::new();
            for token in parts {
                actions.push(parse_keyword_action(&path, line_no, token)?);
            }
            if actions.is_empty() {
                return Err(TextStateError::parse(
                    &path,
                    line_no,
                    format!(
                        "package.accept_keywords entry '{atom_raw}' requires at least one keyword token"
                    ),
                ));
            }
            items.push(AcceptKeywordsItem::Entry(AcceptKeywordsEntry {
                atom,
                actions,
                raw: raw_line.to_owned(),
                source_path: path.clone(),
                line: line_no,
            }));
        }
        Ok(Self { path, items })
    }

    pub fn entries(&self) -> Vec<&AcceptKeywordsEntry> {
        self.items
            .iter()
            .filter_map(|item| match item {
                AcceptKeywordsItem::Entry(entry) => Some(entry),
                _ => None,
            })
            .collect()
    }

    /// Evaluates the effective keyword set for a package/version starting from `base`.
    pub fn evaluate(
        &self,
        base: KeywordSet,
        package_id: &PackageId,
        version: Option<&str>,
        repository: Option<&RepositoryId>,
    ) -> KeywordSet {
        let mut set = base;
        for entry in self.entries() {
            if entry.atom.matches(package_id, version, repository) {
                for action in &entry.actions {
                    set.apply(*action);
                }
            }
        }
        set
    }

    pub fn validate_repositories(
        &self,
        repos_conf: &ReposConfDocument,
    ) -> Result<(), TextStateError> {
        for entry in self.entries() {
            if let Some(repo) = &entry.atom.repository {
                if !repos_conf.contains_repo(repo.as_str()) {
                    return Err(TextStateError::validation(
                        &entry.source_path,
                        entry.line,
                        format!(
                            "repository alias '::{repo}' in '{}' is not defined in repos.conf",
                            entry.atom
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        let lines: Vec<String> = self
            .items
            .iter()
            .map(|item| match item {
                AcceptKeywordsItem::Blank => String::new(),
                AcceptKeywordsItem::Comment(raw) => raw.clone(),
                AcceptKeywordsItem::Entry(entry) => entry.raw.clone(),
            })
            .collect();
        join_lines(&lines)
    }
}

pub fn parse_keyword_action(
    path: &Path,
    line: usize,
    raw: &str,
) -> Result<KeywordAction, TextStateError> {
    if raw == "-*" {
        return Ok(KeywordAction::Clear);
    }
    if raw == "live" || raw == "~live" || raw == "-live" || raw == "-~live" {
        return Err(TextStateError::parse(
            path,
            line,
            format!("'{raw}' is not a valid keyword token; 'live' is an independent channel"),
        ));
    }
    if let Some(rest) = raw.strip_prefix('-') {
        let token = parse_keyword_token(path, line, rest)?;
        return Ok(KeywordAction::Remove(token));
    }
    Ok(KeywordAction::Add(parse_keyword_token(path, line, raw)?))
}

pub fn parse_keyword_token(
    path: &Path,
    line: usize,
    raw: &str,
) -> Result<KeywordToken, TextStateError> {
    match raw {
        "stable" => Ok(KeywordToken::Stable),
        "~beta" => Ok(KeywordToken::Beta),
        "~prerelease" => Ok(KeywordToken::Prerelease),
        "**" => Ok(KeywordToken::Any),
        _ => Err(TextStateError::parse(
            path,
            line,
            format!(
                "unknown keyword token '{raw}'; expected one of 'stable', '~beta', '~prerelease', '**', or '-*'"
            ),
        )),
    }
}

/// Incremental action on a package USE flag set. No flag names are defined yet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UseAction {
    Enable(String),
    Disable(String),
    Clear,
}

impl fmt::Display for UseAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enable(flag) => f.write_str(flag),
            Self::Disable(flag) => write!(f, "-{flag}"),
            Self::Clear => f.write_str("-*"),
        }
    }
}

/// Evaluated USE flag set for a package/version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UseFlagSet {
    flags: BTreeSet<String>,
}

impl UseFlagSet {
    pub fn apply(&mut self, action: &UseAction) {
        match action {
            UseAction::Enable(flag) => {
                self.flags.insert(flag.clone());
            }
            UseAction::Disable(flag) => {
                self.flags.remove(flag);
            }
            UseAction::Clear => {
                self.flags.clear();
            }
        }
    }

    pub fn is_enabled(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.flags.iter().map(String::as_str)
    }
}

/// A single entry in `package.use`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageUseEntry {
    pub atom: Atom,
    pub actions: Vec<UseAction>,
    pub raw: String,
    pub source_path: PathBuf,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PackageUseItem {
    Blank,
    Comment(String),
    Entry(PackageUseEntry),
}

/// Lossless `package.use` document (grammar retained; no flags defined yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageUseDocument {
    pub path: PathBuf,
    items: Vec<PackageUseItem>,
}

impl PackageUseDocument {
    pub fn empty(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            items: Vec::new(),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        let files = load_portage_entry(path)?;
        if files.is_empty() {
            return Ok(Self::empty(path));
        }
        let mut items = Vec::new();
        for file in files {
            let doc = Self::parse(&file.path, &file.content)?;
            items.extend(doc.items);
        }
        Ok(Self {
            path: path.to_path_buf(),
            items,
        })
    }

    pub fn parse(path: impl AsRef<Path>, content: &str) -> Result<Self, TextStateError> {
        let path = path.as_ref().to_path_buf();
        let mut items = Vec::new();
        for (line_no, raw_line) in split_lines(content) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                items.push(PackageUseItem::Blank);
                continue;
            }
            if trimmed.starts_with('#') {
                items.push(PackageUseItem::Comment(raw_line.to_owned()));
                continue;
            }
            if trimmed.contains('#') {
                return Err(TextStateError::parse(
                    &path,
                    line_no,
                    "inline '#' comments are not allowed",
                ));
            }
            let mut parts = trimmed.split_whitespace();
            let atom_raw = parts.next().expect("non-empty line");
            let atom = Atom::parse_at(&path, line_no, atom_raw)?;
            let mut actions = Vec::new();
            for token in parts {
                actions.push(parse_use_action(&path, line_no, token)?);
            }
            if actions.is_empty() {
                return Err(TextStateError::parse(
                    &path,
                    line_no,
                    format!("package.use entry '{atom_raw}' requires at least one flag token"),
                ));
            }
            items.push(PackageUseItem::Entry(PackageUseEntry {
                atom,
                actions,
                raw: raw_line.to_owned(),
                source_path: path.clone(),
                line: line_no,
            }));
        }
        Ok(Self { path, items })
    }

    pub fn entries(&self) -> Vec<&PackageUseEntry> {
        self.items
            .iter()
            .filter_map(|item| match item {
                PackageUseItem::Entry(entry) => Some(entry),
                _ => None,
            })
            .collect()
    }

    pub fn evaluate(
        &self,
        base: UseFlagSet,
        package_id: &PackageId,
        version: Option<&str>,
        repository: Option<&RepositoryId>,
    ) -> UseFlagSet {
        let mut set = base;
        for entry in self.entries() {
            if entry.atom.matches(package_id, version, repository) {
                for action in &entry.actions {
                    set.apply(action);
                }
            }
        }
        set
    }

    pub fn validate_repositories(
        &self,
        repos_conf: &ReposConfDocument,
    ) -> Result<(), TextStateError> {
        for entry in self.entries() {
            if let Some(repo) = &entry.atom.repository {
                if !repos_conf.contains_repo(repo.as_str()) {
                    return Err(TextStateError::validation(
                        &entry.source_path,
                        entry.line,
                        format!(
                            "repository alias '::{repo}' in '{}' is not defined in repos.conf",
                            entry.atom
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        let lines: Vec<String> = self
            .items
            .iter()
            .map(|item| match item {
                PackageUseItem::Blank => String::new(),
                PackageUseItem::Comment(raw) => raw.clone(),
                PackageUseItem::Entry(entry) => entry.raw.clone(),
            })
            .collect();
        join_lines(&lines)
    }
}

pub fn parse_use_action(path: &Path, line: usize, raw: &str) -> Result<UseAction, TextStateError> {
    if raw == "-*" {
        return Ok(UseAction::Clear);
    }
    if let Some(flag) = raw.strip_prefix('-') {
        validate_use_flag(path, line, flag)?;
        return Ok(UseAction::Disable(flag.to_owned()));
    }
    validate_use_flag(path, line, raw)?;
    Ok(UseAction::Enable(raw.to_owned()))
}

pub fn validate_use_flag(path: &Path, line: usize, flag: &str) -> Result<(), TextStateError> {
    let mut chars = flag.chars();
    let Some(first) = chars.next() else {
        return Err(TextStateError::parse(path, line, "USE flag name is empty"));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(TextStateError::parse(
            path,
            line,
            format!("invalid USE flag '{flag}': must start with an ASCII letter or digit"),
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-' | '@')) {
        return Err(TextStateError::parse(
            path,
            line,
            format!("invalid USE flag '{flag}'"),
        ));
    }
    Ok(())
}
