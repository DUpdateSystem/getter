//! Portage `world`, `world_sets`, and `sets/*` parsers and lossless writers.
//!
//! Preserves line order, blank lines, opaque comments, and duplicate entries on
//! round-trip. Structured comment blocks (`# tags:`, `# note:`, `# pin-version:`)
//! attach only when sitting contiguously immediately above an atom.
//!
//! **Important (T7):** `# pin-version:` only overrides the local comparison
//! baseline; it never locks or masks versions and is never inferred from or
//! converted to/from `package.mask`.

use super::annotations::{
    parse_set_header_comment, parse_structured_comment, validate_tag_token, AnnotationBlock,
    SetAnnotations, SetHeaderComment, StructuredComment, FAVORITE_TAG,
};
use super::atom::Atom;
use super::repos_conf::ReposConfDocument;
use super::{join_lines, split_lines, TextStateError};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const DISABLED_SET_NAME: &str = "disabled";
pub const AUTOGEN_SET_NAME: &str = "autogen";

/// A single atom entry inside `world` or `sets/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldEntry {
    pub atom: Atom,
    pub raw_atom: String,
    pub annotations: AnnotationBlock,
    pub line: usize,
}

impl WorldEntry {
    pub fn tags(&self) -> &[String] {
        &self.annotations.tags
    }

    pub fn is_favorite(&self) -> bool {
        self.annotations.has_tag(FAVORITE_TAG)
    }

    pub fn notes(&self) -> &[String] {
        &self.annotations.notes
    }

    pub fn note_text(&self) -> Option<String> {
        self.annotations.note_text()
    }

    /// Lossless local baseline version override from `# pin-version:`.
    /// Never locks versions and never maps to `package.mask`.
    pub fn pin_version(&self) -> Option<&str> {
        self.annotations.pin_version.as_deref()
    }

    pub fn invalid_version_regex(&self) -> Option<&str> {
        self.annotations.invalid_version_regex.as_deref()
    }

    pub fn include_version_regex(&self) -> Option<&str> {
        self.annotations.include_version_regex.as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
enum WorldItem {
    Blank,
    OpaqueComment(String),
    Entry(WorldEntry),
}

/// Lossless `var/lib/portage/world` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldDocument {
    pub path: PathBuf,
    items: Vec<WorldItem>,
}

impl WorldDocument {
    pub fn empty(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            items: Vec::new(),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::empty(path));
        }
        let content = fs::read_to_string(path).map_err(|source| TextStateError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(path, &content)
    }

    pub fn parse(path: impl AsRef<Path>, content: &str) -> Result<Self, TextStateError> {
        let path = path.as_ref().to_path_buf();
        let mut items = Vec::new();
        let mut pending = AnnotationBlock::default();

        for (line_no, raw_line) in split_lines(content) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                flush_unattached_as_opaque(&mut pending, &mut items);
                items.push(WorldItem::Blank);
                continue;
            }
            if trimmed.starts_with('#') {
                match parse_structured_comment(&path, line_no, raw_line)? {
                    StructuredComment::Tags(tags) => {
                        pending.tags.extend(tags);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::Note(note) => {
                        pending.notes.push(note);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::PinVersion(pin) => {
                        if pending.pin_version.is_some() {
                            return Err(TextStateError::parse(
                                &path,
                                line_no,
                                "duplicate '# pin-version:' line on the same atom",
                            ));
                        }
                        pending.pin_version = Some(pin);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::InvalidVersionRegex(re) => {
                        if pending.invalid_version_regex.is_some() {
                            return Err(TextStateError::parse(
                                &path,
                                line_no,
                                "duplicate '# invalid-version-regex:' line on the same atom",
                            ));
                        }
                        pending.invalid_version_regex = Some(re);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::IncludeVersionRegex(re) => {
                        if pending.include_version_regex.is_some() {
                            return Err(TextStateError::parse(
                                &path,
                                line_no,
                                "duplicate '# include-version-regex:' line on the same atom",
                            ));
                        }
                        pending.include_version_regex = Some(re);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::Opaque => {
                        // Opaque comment breaks contiguous structured block.
                        flush_unattached_as_opaque(&mut pending, &mut items);
                        items.push(WorldItem::OpaqueComment(raw_line.to_owned()));
                    }
                }
                continue;
            }

            let atom = Atom::parse_at(&path, line_no, trimmed)?;
            let annotations = std::mem::take(&mut pending);
            items.push(WorldItem::Entry(WorldEntry {
                atom,
                raw_atom: raw_line.to_owned(),
                annotations,
                line: line_no,
            }));
        }

        flush_unattached_as_opaque(&mut pending, &mut items);
        Ok(Self { path, items })
    }

    pub fn entries(&self) -> Vec<&WorldEntry> {
        self.items
            .iter()
            .filter_map(|item| match item {
                WorldItem::Entry(entry) => Some(entry),
                _ => None,
            })
            .collect()
    }

    pub fn filter_by_tag(&self, tag: &str) -> Vec<&WorldEntry> {
        self.entries()
            .into_iter()
            .filter(|entry| entry.annotations.has_tag(tag))
            .collect()
    }

    pub fn find_indices(&self, atom: &Atom) -> Vec<usize> {
        self.entries()
            .into_iter()
            .enumerate()
            .filter_map(|(idx, entry)| (&entry.atom == atom).then_some(idx))
            .collect()
    }

    pub fn push_entry(&mut self, atom: Atom, annotations: AnnotationBlock) {
        let mut annotations = annotations;
        if annotations.raw_lines.is_empty()
            && (!annotations.tags.is_empty()
                || !annotations.notes.is_empty()
                || annotations.pin_version.is_some()
                || annotations.invalid_version_regex.is_some()
                || annotations.include_version_regex.is_some())
        {
            annotations.rebuild_raw_lines();
        }
        let raw_atom = atom.to_string();
        self.items.push(WorldItem::Entry(WorldEntry {
            atom,
            raw_atom,
            annotations,
            line: 0,
        }));
    }

    pub fn set_tags(
        &mut self,
        entry_index: usize,
        tags: Vec<String>,
    ) -> Result<(), TextStateError> {
        let path = self.path.clone();
        for tag in &tags {
            validate_tag_token(&path, 0, tag)?;
        }
        let entry = self.entry_mut(entry_index)?;
        entry.annotations.tags = tags;
        entry.annotations.rebuild_raw_lines();
        Ok(())
    }

    pub fn add_tag(&mut self, entry_index: usize, tag: &str) -> Result<(), TextStateError> {
        let path = self.path.clone();
        validate_tag_token(&path, 0, tag)?;
        let entry = self.entry_mut(entry_index)?;
        if !entry.annotations.has_tag(tag) {
            entry.annotations.tags.push(tag.to_owned());
            entry.annotations.rebuild_raw_lines();
        }
        Ok(())
    }

    pub fn remove_tag(&mut self, entry_index: usize, tag: &str) -> Result<(), TextStateError> {
        let entry = self.entry_mut(entry_index)?;
        let before = entry.annotations.tags.len();
        entry.annotations.tags.retain(|t| t != tag);
        if entry.annotations.tags.len() != before {
            entry.annotations.rebuild_raw_lines();
        }
        Ok(())
    }

    pub fn set_note(
        &mut self,
        entry_index: usize,
        note: Option<&str>,
    ) -> Result<(), TextStateError> {
        let entry = self.entry_mut(entry_index)?;
        entry.annotations.notes = match note {
            Some(text) if !text.is_empty() => text
                .replace("\r\n", "\n")
                .split('\n')
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        entry.annotations.rebuild_raw_lines();
        Ok(())
    }

    pub fn set_pin_version(
        &mut self,
        entry_index: usize,
        pin_version: Option<&str>,
    ) -> Result<(), TextStateError> {
        let path = self.path.clone();
        if let Some(pin) = pin_version {
            validate_pin_version(&path, 0, pin)?;
        }
        let entry = self.entry_mut(entry_index)?;
        entry.annotations.pin_version = pin_version.map(str::to_owned);
        entry.annotations.rebuild_raw_lines();
        Ok(())
    }

    pub fn set_version_rules(
        &mut self,
        entry_index: usize,
        invalid_version_regex: Option<&str>,
        include_version_regex: Option<&str>,
    ) -> Result<(), TextStateError> {
        let path = self.path.clone();
        for (label, value) in [
            ("invalid-version-regex", invalid_version_regex),
            ("include-version-regex", include_version_regex),
        ] {
            if let Some(v) = value {
                if v.contains('\n') || v.contains('\r') {
                    return Err(TextStateError::parse(
                        &path,
                        0,
                        format!("{label} must not contain newlines"),
                    ));
                }
            }
        }
        let entry = self.entry_mut(entry_index)?;
        entry.annotations.invalid_version_regex = invalid_version_regex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        entry.annotations.include_version_regex = include_version_regex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        entry.annotations.rebuild_raw_lines();
        Ok(())
    }

    /// Removes the entry and its contiguous structured comment block while
    /// leaving surrounding opaque comments and blank lines untouched.
    pub fn remove_entry(&mut self, entry_index: usize) -> Result<WorldEntry, TextStateError> {
        let item_index = self.item_index_for_entry(entry_index)?;
        match self.items.remove(item_index) {
            WorldItem::Entry(entry) => Ok(entry),
            _ => unreachable!(),
        }
    }

    /// Validates that every `::repo` qualifier references a repository defined
    /// in `repos_conf`.
    pub fn validate_repositories(
        &self,
        repos_conf: &ReposConfDocument,
    ) -> Result<(), TextStateError> {
        for entry in self.entries() {
            if let Some(repo) = &entry.atom.repository {
                if !repos_conf.contains_repo(repo.as_str()) {
                    return Err(TextStateError::validation(
                        &self.path,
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
        let mut lines = Vec::new();
        for item in &self.items {
            match item {
                WorldItem::Blank => lines.push(String::new()),
                WorldItem::OpaqueComment(raw) => lines.push(raw.clone()),
                WorldItem::Entry(entry) => {
                    lines.extend(entry.annotations.render_lines());
                    lines.push(entry.raw_atom.clone());
                }
            }
        }
        join_lines(&lines)
    }

    fn item_index_for_entry(&self, entry_index: usize) -> Result<usize, TextStateError> {
        let mut seen = 0usize;
        for (idx, item) in self.items.iter().enumerate() {
            if matches!(item, WorldItem::Entry(_)) {
                if seen == entry_index {
                    return Ok(idx);
                }
                seen += 1;
            }
        }
        Err(TextStateError::IndexOutOfBounds {
            index: entry_index,
            len: seen,
        })
    }

    fn entry_mut(&mut self, entry_index: usize) -> Result<&mut WorldEntry, TextStateError> {
        let item_index = self.item_index_for_entry(entry_index)?;
        match &mut self.items[item_index] {
            WorldItem::Entry(entry) => Ok(entry),
            _ => unreachable!(),
        }
    }
}

fn flush_unattached_as_opaque(pending: &mut AnnotationBlock, items: &mut Vec<WorldItem>) {
    for raw in pending.raw_lines.drain(..) {
        items.push(WorldItem::OpaqueComment(raw));
    }
    pending.tags.clear();
    pending.notes.clear();
    pending.pin_version = None;
    pending.invalid_version_regex = None;
    pending.include_version_regex = None;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WorldSetsItem {
    Blank,
    Comment(String),
    SetRef {
        name: String,
        raw: String,
        line: usize,
    },
}

/// Lossless `var/lib/portage/world_sets` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldSetsDocument {
    pub path: PathBuf,
    items: Vec<WorldSetsItem>,
}

impl WorldSetsDocument {
    pub fn empty(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            items: Vec::new(),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::empty(path));
        }
        let content = fs::read_to_string(path).map_err(|source| TextStateError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(path, &content)
    }

    pub fn parse(path: impl AsRef<Path>, content: &str) -> Result<Self, TextStateError> {
        let path = path.as_ref().to_path_buf();
        let mut items = Vec::new();
        for (line_no, raw_line) in split_lines(content) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                items.push(WorldSetsItem::Blank);
                continue;
            }
            if trimmed.starts_with('#') {
                items.push(WorldSetsItem::Comment(raw_line.to_owned()));
                continue;
            }
            let name = parse_set_ref(&path, line_no, trimmed)?;
            items.push(WorldSetsItem::SetRef {
                name,
                raw: raw_line.to_owned(),
                line: line_no,
            });
        }
        Ok(Self { path, items })
    }

    pub fn set_names(&self) -> Vec<&str> {
        self.items
            .iter()
            .filter_map(|item| match item {
                WorldSetsItem::SetRef { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.set_names().contains(&name)
    }

    pub fn add_set(&mut self, name: &str) -> Result<(), TextStateError> {
        validate_set_name(&self.path, 0, name)?;
        if !self.contains(name) {
            self.items.push(WorldSetsItem::SetRef {
                name: name.to_owned(),
                raw: format!("@{name}"),
                line: 0,
            });
        }
        Ok(())
    }

    pub fn remove_set(&mut self, name: &str) {
        self.items.retain(
            |item| !matches!(item, WorldSetsItem::SetRef { name: existing, .. } if existing == name),
        );
    }

    pub fn to_text(&self) -> String {
        let lines: Vec<String> = self
            .items
            .iter()
            .map(|item| match item {
                WorldSetsItem::Blank => String::new(),
                WorldSetsItem::Comment(raw) => raw.clone(),
                WorldSetsItem::SetRef { raw, .. } => raw.clone(),
            })
            .collect();
        join_lines(&lines)
    }
}

/// An entry in `etc/portage/sets/<name>`: either an atom or a nested `@set`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SetEntry {
    Atom(WorldEntry),
    IncludeSet {
        name: String,
        raw: String,
        line: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
enum SetItem {
    Blank,
    Comment(String),
    Entry(SetEntry),
}

/// Lossless `etc/portage/sets/<name>` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDocument {
    pub path: PathBuf,
    pub set_annotations: SetAnnotations,
    items: Vec<SetItem>,
}

impl SetDocument {
    pub fn empty(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            set_annotations: SetAnnotations::default(),
            items: Vec::new(),
        }
    }

    pub fn load_or_empty(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::empty(path));
        }
        Self::load(path)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        let content = fs::read_to_string(path).map_err(|source| TextStateError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(path, &content)
    }

    pub fn parse(path: impl AsRef<Path>, content: &str) -> Result<Self, TextStateError> {
        let path = path.as_ref().to_path_buf();
        let mut set_annotations = SetAnnotations::default();
        let mut items = Vec::new();
        let mut pending = AnnotationBlock::default();
        let mut seen_entry = false;

        for (line_no, raw_line) in split_lines(content) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                flush_set_pending(&mut pending, &mut items);
                items.push(SetItem::Blank);
                continue;
            }
            if trimmed.starts_with('#') {
                if !seen_entry {
                    match parse_set_header_comment(&path, line_no, raw_line)? {
                        SetHeaderComment::Tags(tags) => {
                            flush_set_pending(&mut pending, &mut items);
                            set_annotations.tags.extend(tags);
                            items.push(SetItem::Comment(raw_line.to_owned()));
                            continue;
                        }
                        SetHeaderComment::Note(note) => {
                            flush_set_pending(&mut pending, &mut items);
                            set_annotations.notes.push(note);
                            items.push(SetItem::Comment(raw_line.to_owned()));
                            continue;
                        }
                        SetHeaderComment::NotHeader => {}
                    }
                }
                match parse_structured_comment(&path, line_no, raw_line)? {
                    StructuredComment::Tags(tags) => {
                        pending.tags.extend(tags);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::Note(note) => {
                        pending.notes.push(note);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::PinVersion(pin) => {
                        if pending.pin_version.is_some() {
                            return Err(TextStateError::parse(
                                &path,
                                line_no,
                                "duplicate '# pin-version:' line on the same atom",
                            ));
                        }
                        pending.pin_version = Some(pin);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::InvalidVersionRegex(re) => {
                        if pending.invalid_version_regex.is_some() {
                            return Err(TextStateError::parse(
                                &path,
                                line_no,
                                "duplicate '# invalid-version-regex:' line on the same atom",
                            ));
                        }
                        pending.invalid_version_regex = Some(re);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::IncludeVersionRegex(re) => {
                        if pending.include_version_regex.is_some() {
                            return Err(TextStateError::parse(
                                &path,
                                line_no,
                                "duplicate '# include-version-regex:' line on the same atom",
                            ));
                        }
                        pending.include_version_regex = Some(re);
                        pending.raw_lines.push(raw_line.to_owned());
                    }
                    StructuredComment::Opaque => {
                        flush_set_pending(&mut pending, &mut items);
                        items.push(SetItem::Comment(raw_line.to_owned()));
                    }
                }
                continue;
            }

            seen_entry = true;
            if trimmed.starts_with('@') {
                flush_set_pending(&mut pending, &mut items);
                let name = parse_set_ref(&path, line_no, trimmed)?;
                items.push(SetItem::Entry(SetEntry::IncludeSet {
                    name,
                    raw: raw_line.to_owned(),
                    line: line_no,
                }));
            } else {
                let atom = Atom::parse_at(&path, line_no, trimmed)?;
                let annotations = std::mem::take(&mut pending);
                items.push(SetItem::Entry(SetEntry::Atom(WorldEntry {
                    atom,
                    raw_atom: raw_line.to_owned(),
                    annotations,
                    line: line_no,
                })));
            }
        }

        flush_set_pending(&mut pending, &mut items);
        Ok(Self {
            path,
            set_annotations,
            items,
        })
    }

    pub fn entries(&self) -> Vec<&SetEntry> {
        self.items
            .iter()
            .filter_map(|item| match item {
                SetItem::Entry(entry) => Some(entry),
                _ => None,
            })
            .collect()
    }

    pub fn atoms(&self) -> Vec<&WorldEntry> {
        self.entries()
            .into_iter()
            .filter_map(|entry| match entry {
                SetEntry::Atom(world_entry) => Some(world_entry),
                SetEntry::IncludeSet { .. } => None,
            })
            .collect()
    }

    pub fn nested_sets(&self) -> Vec<&str> {
        self.entries()
            .into_iter()
            .filter_map(|entry| match entry {
                SetEntry::IncludeSet { name, .. } => Some(name.as_str()),
                SetEntry::Atom(_) => None,
            })
            .collect()
    }

    pub fn contains_atom(&self, atom: &Atom) -> bool {
        self.atoms().into_iter().any(|entry| &entry.atom == atom)
    }

    pub fn push_atom(&mut self, atom: Atom, annotations: AnnotationBlock) {
        let mut annotations = annotations;
        if annotations.raw_lines.is_empty()
            && (!annotations.tags.is_empty()
                || !annotations.notes.is_empty()
                || annotations.pin_version.is_some()
                || annotations.invalid_version_regex.is_some()
                || annotations.include_version_regex.is_some())
        {
            annotations.rebuild_raw_lines();
        }
        let raw_atom = atom.to_string();
        self.items.push(SetItem::Entry(SetEntry::Atom(WorldEntry {
            atom,
            raw_atom,
            annotations,
            line: 0,
        })));
    }

    /// Removes atom entries matching `predicate` along with their contiguous
    /// structured comment blocks, leaving surrounding opaque comments and blank
    /// lines untouched. Returns the number of entries removed.
    pub fn remove_matching_atoms<F>(&mut self, mut predicate: F) -> usize
    where
        F: FnMut(&WorldEntry) -> bool,
    {
        let mut removed = 0;
        self.items.retain(|item| match item {
            SetItem::Entry(SetEntry::Atom(entry)) if predicate(entry) => {
                removed += 1;
                false
            }
            _ => true,
        });
        removed
    }

    pub fn find_atom_indices(&self, atom: &Atom) -> Vec<usize> {
        self.entries()
            .into_iter()
            .enumerate()
            .filter_map(|(idx, entry)| match entry {
                SetEntry::Atom(e) if &e.atom == atom => Some(idx),
                _ => None,
            })
            .collect()
    }

    pub fn add_atom_tag(&mut self, entry_index: usize, tag: &str) -> Result<(), TextStateError> {
        let path = self.path.clone();
        validate_tag_token(&path, 0, tag)?;
        let atom_entry = self.atom_entry_mut(entry_index)?;
        if !atom_entry.annotations.has_tag(tag) {
            atom_entry.annotations.tags.push(tag.to_owned());
            atom_entry.annotations.rebuild_raw_lines();
        }
        Ok(())
    }

    pub fn remove_atom_tag(&mut self, entry_index: usize, tag: &str) -> Result<(), TextStateError> {
        let atom_entry = self.atom_entry_mut(entry_index)?;
        let before = atom_entry.annotations.tags.len();
        atom_entry.annotations.tags.retain(|t| t != tag);
        if atom_entry.annotations.tags.len() != before {
            atom_entry.annotations.rebuild_raw_lines();
        }
        Ok(())
    }

    pub fn set_atom_note(
        &mut self,
        entry_index: usize,
        note: Option<&str>,
    ) -> Result<(), TextStateError> {
        let atom_entry = self.atom_entry_mut(entry_index)?;
        atom_entry.annotations.notes = match note {
            Some(text) if !text.is_empty() => text
                .replace("\r\n", "\n")
                .split('\n')
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        atom_entry.annotations.rebuild_raw_lines();
        Ok(())
    }

    pub fn set_atom_pin_version(
        &mut self,
        entry_index: usize,
        pin_version: Option<&str>,
    ) -> Result<(), TextStateError> {
        let path = self.path.clone();
        if let Some(pin) = pin_version {
            validate_pin_version(&path, 0, pin)?;
        }
        let atom_entry = self.atom_entry_mut(entry_index)?;
        atom_entry.annotations.pin_version = pin_version.map(str::to_owned);
        atom_entry.annotations.rebuild_raw_lines();
        Ok(())
    }

    pub fn set_atom_version_rules(
        &mut self,
        entry_index: usize,
        invalid_version_regex: Option<&str>,
        include_version_regex: Option<&str>,
    ) -> Result<(), TextStateError> {
        let path = self.path.clone();
        for (label, value) in [
            ("invalid-version-regex", invalid_version_regex),
            ("include-version-regex", include_version_regex),
        ] {
            if let Some(v) = value {
                if v.contains('\n') || v.contains('\r') {
                    return Err(TextStateError::parse(
                        &path,
                        0,
                        format!("{label} must not contain newlines"),
                    ));
                }
            }
        }
        let atom_entry = self.atom_entry_mut(entry_index)?;
        atom_entry.annotations.invalid_version_regex = invalid_version_regex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        atom_entry.annotations.include_version_regex = include_version_regex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        atom_entry.annotations.rebuild_raw_lines();
        Ok(())
    }

    fn atom_entry_mut(&mut self, entry_index: usize) -> Result<&mut WorldEntry, TextStateError> {
        let mut seen = 0;
        let mut total = 0;
        for item in &mut self.items {
            if let SetItem::Entry(entry) = item {
                total += 1;
                if seen == entry_index {
                    if let SetEntry::Atom(atom_entry) = entry {
                        return Ok(atom_entry);
                    }
                    return Err(TextStateError::validation(
                        &self.path,
                        0,
                        format!("set entry index {entry_index} is not an atom"),
                    ));
                }
                seen += 1;
            }
        }
        Err(TextStateError::IndexOutOfBounds {
            index: entry_index,
            len: total,
        })
    }

    pub fn set_atom_annotations(
        &mut self,
        entry_index: usize,
        annotations: AnnotationBlock,
    ) -> Result<(), TextStateError> {
        let mut annotations = annotations;
        if annotations.raw_lines.is_empty()
            && (!annotations.tags.is_empty()
                || !annotations.notes.is_empty()
                || annotations.pin_version.is_some()
                || annotations.invalid_version_regex.is_some()
                || annotations.include_version_regex.is_some())
        {
            annotations.rebuild_raw_lines();
        }
        let mut seen = 0;
        let mut total = 0;
        for item in &mut self.items {
            if let SetItem::Entry(entry) = item {
                total += 1;
                if seen == entry_index {
                    if let SetEntry::Atom(atom_entry) = entry {
                        atom_entry.annotations = annotations;
                        return Ok(());
                    }
                    return Err(TextStateError::validation(
                        &self.path,
                        0,
                        format!("set entry index {entry_index} is not an atom"),
                    ));
                }
                seen += 1;
            }
        }
        Err(TextStateError::IndexOutOfBounds {
            index: entry_index,
            len: total,
        })
    }

    pub fn validate_repositories(
        &self,
        repos_conf: &ReposConfDocument,
    ) -> Result<(), TextStateError> {
        for entry in self.atoms() {
            if let Some(repo) = &entry.atom.repository {
                if !repos_conf.contains_repo(repo.as_str()) {
                    return Err(TextStateError::validation(
                        &self.path,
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
        let mut lines = Vec::new();
        for item in &self.items {
            match item {
                SetItem::Blank => lines.push(String::new()),
                SetItem::Comment(raw) => lines.push(raw.clone()),
                SetItem::Entry(SetEntry::Atom(entry)) => {
                    lines.extend(entry.annotations.render_lines());
                    lines.push(entry.raw_atom.clone());
                }
                SetItem::Entry(SetEntry::IncludeSet { raw, .. }) => {
                    lines.push(raw.clone());
                }
            }
        }
        join_lines(&lines)
    }
}

fn flush_set_pending(pending: &mut AnnotationBlock, items: &mut Vec<SetItem>) {
    for raw in pending.raw_lines.drain(..) {
        items.push(SetItem::Comment(raw));
    }
    pending.tags.clear();
    pending.notes.clear();
    pending.pin_version = None;
    pending.invalid_version_regex = None;
    pending.include_version_regex = None;
}

fn parse_set_ref(path: &Path, line: usize, trimmed: &str) -> Result<String, TextStateError> {
    if trimmed.contains('#') {
        return Err(TextStateError::parse(
            path,
            line,
            "inline '#' comments are not allowed",
        ));
    }
    let Some(name) = trimmed.strip_prefix('@') else {
        return Err(TextStateError::parse(
            path,
            line,
            format!("set reference must start with '@', found '{trimmed}'"),
        ));
    };
    validate_set_name(path, line, name)?;
    Ok(name.to_owned())
}

fn validate_pin_version(path: &Path, line: usize, pin: &str) -> Result<(), TextStateError> {
    if pin.is_empty() || pin.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TextStateError::validation(
            path,
            line,
            format!("invalid pin-version '{pin}'"),
        ));
    }
    Ok(())
}

fn validate_set_name(path: &Path, line: usize, name: &str) -> Result<(), TextStateError> {
    if name.is_empty() {
        return Err(TextStateError::parse(path, line, "set name is empty"));
    }
    if name.chars().any(char::is_whitespace)
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(TextStateError::parse(
            path,
            line,
            format!("invalid set name '{name}'"),
        ));
    }
    Ok(())
}

/// Expanded `@world` selection computed from `world`, `world_sets`, and `sets/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldSelection {
    pub atoms: Vec<Atom>,
    pub visited_sets: Vec<String>,
}

/// Expands `@world` (world atoms plus sets named in `world_sets`, recursively
/// expanding nested `@set` references with cycle detection). Sets like
/// `disabled` and `autogen` are excluded automatically unless explicitly listed
/// in `world_sets`.
pub fn resolve_world_selection(
    world: &WorldDocument,
    world_sets: &WorldSetsDocument,
    sets: &BTreeMap<String, SetDocument>,
) -> Result<WorldSelection, TextStateError> {
    let mut atoms: Vec<Atom> = world
        .entries()
        .into_iter()
        .map(|e| e.atom.clone())
        .collect();
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut visited_order = Vec::new();

    for set_name in world_sets.set_names() {
        expand_set(
            set_name,
            &world_sets.path,
            sets,
            &mut visited,
            &mut visiting,
            &mut visited_order,
            &mut atoms,
        )?;
    }

    Ok(WorldSelection {
        atoms,
        visited_sets: visited_order,
    })
}

fn expand_set(
    set_name: &str,
    referrer: &Path,
    sets: &BTreeMap<String, SetDocument>,
    visited: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    visited_order: &mut Vec<String>,
    out_atoms: &mut Vec<Atom>,
) -> Result<(), TextStateError> {
    if visited.contains(set_name) {
        return Ok(());
    }
    if !visiting.insert(set_name.to_owned()) {
        return Err(TextStateError::validation(
            referrer,
            0,
            format!("cyclic set inclusion involving '@{set_name}'"),
        ));
    }
    let Some(doc) = sets.get(set_name) else {
        return Err(TextStateError::validation(
            referrer,
            0,
            format!("referenced set '@{set_name}' does not exist"),
        ));
    };
    visited_order.push(set_name.to_owned());
    for entry in doc.entries() {
        match entry {
            SetEntry::Atom(world_entry) => out_atoms.push(world_entry.atom.clone()),
            SetEntry::IncludeSet { name, line, .. } => {
                if !sets.contains_key(name.as_str()) {
                    return Err(TextStateError::validation(
                        &doc.path,
                        *line,
                        format!("referenced set '@{name}' does not exist"),
                    ));
                }
                expand_set(
                    name,
                    &doc.path,
                    sets,
                    visited,
                    visiting,
                    visited_order,
                    out_atoms,
                )?;
            }
        }
    }
    visiting.remove(set_name);
    visited.insert(set_name.to_owned());
    Ok(())
}
