//! Portage `repos.conf` parser, validator, priority resolver, and writer.
//!
//! Matches `portage(5)` rules and `docs/design/text-state.md`:
//! - Comments begin with `#` (full-line only; there are no inline comments).
//! - Sections are `[alias]` (including `[DEFAULT]`). Display names are dropped.
//! - `# getter-autogen-target` directly above a section marks the autogen target.
//! - Default `autogen` is created only when autogen runs; a custom target must
//!   already exist. Target selection is independent of `priority`.
//! - Priority: higher wins; ties break lexicographically by alias.

use super::{join_lines, load_portage_entry, split_lines, TextStateError};
use getter_core::repository::{DEFAULT_GENERATED_REPOSITORY_ALIAS, LOCAL_REPOSITORY_ALIAS};
use getter_core::{RepositoryId, RepositoryPriority};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_SECTION_NAME: &str = "DEFAULT";
pub const AUTOGEN_TARGET_MARKER: &str = "# getter-autogen-target";

/// Default repository priority when neither user config nor SQL specifies one.
pub fn default_priority_for_alias(alias: &str) -> RepositoryPriority {
    match alias {
        LOCAL_REPOSITORY_ALIAS => RepositoryPriority::LOCAL,
        DEFAULT_GENERATED_REPOSITORY_ALIAS => RepositoryPriority::GENERATED_FALLBACK,
        _ => RepositoryPriority::DEFAULT,
    }
}

/// Source that won when resolving a repository's priority during migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrioritySource {
    ExplicitUser,
    Sql,
    Default,
}

/// Recorded when explicit user priority and SQL priority disagree during migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityConflict {
    pub alias: String,
    pub explicit_user: RepositoryPriority,
    pub sql: RepositoryPriority,
}

/// Result of resolving a single repository's priority during migration from `main.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPriority {
    pub alias: String,
    pub priority: RepositoryPriority,
    pub source: PrioritySource,
    pub conflict: Option<PriorityConflict>,
}

/// Resolves migration priority according to T15:
/// explicit user `priority` > SQL priority > default (`local`: 100, `autogen`: -1, others: 0).
/// Disagreement between explicit user and SQL priorities is returned as a conflict
/// so callers record it in the migration report instead of silently overwriting.
pub fn resolve_migration_priority(
    alias: &str,
    explicit_user: Option<RepositoryPriority>,
    sql_priority: Option<RepositoryPriority>,
) -> ResolvedPriority {
    match (explicit_user, sql_priority) {
        (Some(user), Some(sql)) => ResolvedPriority {
            alias: alias.to_owned(),
            priority: user,
            source: PrioritySource::ExplicitUser,
            conflict: (user != sql).then(|| PriorityConflict {
                alias: alias.to_owned(),
                explicit_user: user,
                sql,
            }),
        },
        (Some(user), None) => ResolvedPriority {
            alias: alias.to_owned(),
            priority: user,
            source: PrioritySource::ExplicitUser,
            conflict: None,
        },
        (None, Some(sql)) => ResolvedPriority {
            alias: alias.to_owned(),
            priority: sql,
            source: PrioritySource::Sql,
            conflict: None,
        },
        (None, None) => ResolvedPriority {
            alias: alias.to_owned(),
            priority: default_priority_for_alias(alias),
            source: PrioritySource::Default,
            conflict: None,
        },
    }
}

/// Selects the winning repository alias from `(alias, priority)` candidates.
/// Higher priority wins; equal priorities break lexicographically by alias.
pub fn resolve_repository_winner<'a>(
    candidates: impl IntoIterator<Item = (&'a str, RepositoryPriority)>,
) -> Option<&'a str> {
    candidates
        .into_iter()
        .max_by(|(alias_a, prio_a), (alias_b, prio_b)| {
            prio_a
                .cmp_winner(*prio_b)
                .then_with(|| alias_b.cmp(alias_a))
        })
        .map(|(alias, _)| alias)
}

/// Compares two `(alias, priority)` pairs in winner-first order.
fn cmp_repo_rank(
    alias_a: &str,
    prio_a: RepositoryPriority,
    alias_b: &str,
    prio_b: RepositoryPriority,
) -> Ordering {
    prio_b.cmp_winner(prio_a).then_with(|| alias_a.cmp(alias_b))
}

/// A parsed repository (or `[DEFAULT]`) section inside `repos.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReposConfSection {
    pub name: String,
    pub is_autogen_target: bool,
    pub attributes: BTreeMap<String, String>,
    pub source_path: PathBuf,
    pub line: usize,
}

impl ReposConfSection {
    pub fn is_default(&self) -> bool {
        self.name == DEFAULT_SECTION_NAME
    }

    pub fn location(&self) -> Option<&str> {
        self.attributes.get("location").map(String::as_str)
    }

    pub fn main_repo(&self) -> Option<&str> {
        self.attributes.get("main-repo").map(String::as_str)
    }

    pub fn explicit_priority(&self) -> Option<RepositoryPriority> {
        self.attributes
            .get("priority")
            .and_then(|v| v.parse::<i32>().ok())
            .map(RepositoryPriority::new)
    }

    pub fn effective_priority(&self) -> RepositoryPriority {
        self.explicit_priority()
            .unwrap_or_else(|| default_priority_for_alias(&self.name))
    }

    /// Returns `auto-sync` (defaults to `true` / `yes` when unset).
    pub fn auto_sync(&self) -> bool {
        match self.attributes.get("auto-sync").map(String::as_str) {
            Some(v) => !v.eq_ignore_ascii_case("no"),
            None => true,
        }
    }

    /// Returns `masters` in declared left-to-right order (rightmost wins).
    pub fn masters(&self) -> Vec<&str> {
        self.attributes
            .get("masters")
            .map(|v| v.split_whitespace().collect())
            .unwrap_or_default()
    }

    /// Returns `sync-type` (`None` when unset or empty, meaning do not sync).
    pub fn sync_type(&self) -> Option<&str> {
        self.attributes
            .get("sync-type")
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Returns `sync-git-branch` (`None` when unset or empty, meaning the
    /// remote's default branch).
    pub fn sync_git_branch(&self) -> Option<&str> {
        self.attributes
            .get("sync-git-branch")
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Returns `packages-subdir` (`None` when unset or empty, meaning packages
    /// live directly under `location`).
    ///
    /// The value is a validated relative path (see
    /// [`validate_packages_subdir`]); when set, package discovery, resolution,
    /// and evaluation use `<location>/<packages-subdir>` as the package
    /// repository root, so `luaclass/` and `.metadata/` are resolved relative
    /// to that subdirectory as well.
    pub fn packages_subdir(&self) -> Option<&str> {
        self.attributes
            .get("packages-subdir")
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    pub fn sync_uri(&self) -> Option<&str> {
        self.attributes
            .get("sync-uri")
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Returns the explicit `sync-hooks-only-on-change` setting on this section,
    /// or `None` when unset (allowing `[DEFAULT]` inheritance).
    pub fn explicit_sync_hooks_only_on_change(&self) -> Option<bool> {
        self.attributes
            .get("sync-hooks-only-on-change")
            .map(|v| v.eq_ignore_ascii_case("yes"))
    }

    /// Returns `sync-hooks-only-on-change` on this section without checking
    /// `[DEFAULT]` (defaults to `false` / `no` when unset).
    pub fn sync_hooks_only_on_change(&self) -> bool {
        self.explicit_sync_hooks_only_on_change().unwrap_or(false)
    }
}

/// Lossless line-level item inside a single `repos.conf` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReposConfEntry {
    Blank,
    Comment(String),
    AutogenTargetMarker,
    SectionHeader {
        name: String,
        raw: String,
    },
    Attribute {
        section: String,
        key: String,
        value: String,
        raw: String,
    },
}

/// Parsed `repos.conf` document preserving comments, blank lines, section
/// ordering, and unknown attributes on round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReposConfDocument {
    pub path: PathBuf,
    source_files: Vec<PathBuf>,
    entries: Vec<ReposConfEntry>,
    sections: BTreeMap<String, ReposConfSection>,
    section_order: Vec<String>,
    section_sources: BTreeMap<String, PathBuf>,
    autogen_target: Option<(String, PathBuf, usize)>,
}

impl ReposConfDocument {
    /// Creates an empty `repos.conf` document bound to `path`.
    pub fn empty(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            source_files: Vec::new(),
            entries: Vec::new(),
            sections: BTreeMap::new(),
            section_order: Vec::new(),
            section_sources: BTreeMap::new(),
            autogen_target: None,
        }
    }

    /// Parses a single `repos.conf` file string.
    pub fn parse(path: impl AsRef<Path>, content: &str) -> Result<Self, TextStateError> {
        let path = path.as_ref().to_path_buf();
        let mut entries = Vec::new();
        let mut sections: BTreeMap<String, ReposConfSection> = BTreeMap::new();
        let mut section_order = Vec::new();
        let mut current_section: Option<String> = None;
        let mut pending_autogen_marker: Option<usize> = None;
        let mut autogen_target: Option<(String, PathBuf, usize)> = None;

        for (line_no, raw_line) in split_lines(content) {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                if let Some(marker_line) = pending_autogen_marker.take() {
                    return Err(TextStateError::parse(
                        &path,
                        marker_line,
                        format!(
                            "'{AUTOGEN_TARGET_MARKER}' must appear immediately above a repository section"
                        ),
                    ));
                }
                entries.push(ReposConfEntry::Blank);
                continue;
            }

            if trimmed == AUTOGEN_TARGET_MARKER {
                if pending_autogen_marker.is_some() {
                    return Err(TextStateError::parse(
                        &path,
                        line_no,
                        format!("duplicate '{AUTOGEN_TARGET_MARKER}' marker"),
                    ));
                }
                pending_autogen_marker = Some(line_no);
                entries.push(ReposConfEntry::AutogenTargetMarker);
                continue;
            }

            if trimmed.starts_with('#') {
                if let Some(marker_line) = pending_autogen_marker.take() {
                    return Err(TextStateError::parse(
                        &path,
                        marker_line,
                        format!(
                            "'{AUTOGEN_TARGET_MARKER}' must appear immediately above a repository section"
                        ),
                    ));
                }
                entries.push(ReposConfEntry::Comment(raw_line.to_owned()));
                continue;
            }

            if let Some(rest) = trimmed.strip_prefix('[') {
                let Some(name) = rest.strip_suffix(']') else {
                    return Err(TextStateError::parse(
                        &path,
                        line_no,
                        format!("malformed section header '{trimmed}'"),
                    ));
                };
                let name = name.trim();
                if name.is_empty() {
                    return Err(TextStateError::parse(
                        &path,
                        line_no,
                        "section name is empty",
                    ));
                }
                if name != DEFAULT_SECTION_NAME {
                    name.parse::<RepositoryId>().map_err(|error| {
                        TextStateError::parse(
                            &path,
                            line_no,
                            format!("invalid repository alias '{name}': {error}"),
                        )
                    })?;
                }
                let marked_autogen = pending_autogen_marker.take();
                if marked_autogen.is_some() && name == DEFAULT_SECTION_NAME {
                    return Err(TextStateError::parse(
                        &path,
                        line_no,
                        format!("'{AUTOGEN_TARGET_MARKER}' cannot mark [{DEFAULT_SECTION_NAME}]"),
                    ));
                }
                if let Some(marker_line) = marked_autogen {
                    if let Some((existing, _, existing_line)) = &autogen_target {
                        return Err(TextStateError::validation(
                            &path,
                            marker_line,
                            format!(
                                "multiple '{AUTOGEN_TARGET_MARKER}' markers: '{existing}' (line {existing_line}) and '{name}'"
                            ),
                        ));
                    }
                    autogen_target = Some((name.to_owned(), path.clone(), marker_line));
                }

                let section = sections.entry(name.to_owned()).or_insert_with(|| {
                    section_order.push(name.to_owned());
                    ReposConfSection {
                        name: name.to_owned(),
                        is_autogen_target: false,
                        attributes: BTreeMap::new(),
                        source_path: path.clone(),
                        line: line_no,
                    }
                });
                if marked_autogen.is_some() {
                    section.is_autogen_target = true;
                }
                current_section = Some(name.to_owned());
                entries.push(ReposConfEntry::SectionHeader {
                    name: name.to_owned(),
                    raw: raw_line.to_owned(),
                });
                continue;
            }

            if let Some(marker_line) = pending_autogen_marker.take() {
                return Err(TextStateError::parse(
                    &path,
                    marker_line,
                    format!(
                        "'{AUTOGEN_TARGET_MARKER}' must appear immediately above a repository section"
                    ),
                ));
            }

            let Some(section_name) = current_section.clone() else {
                return Err(TextStateError::parse(
                    &path,
                    line_no,
                    format!("attribute outside any section: '{trimmed}'"),
                ));
            };
            let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
                return Err(TextStateError::parse(
                    &path,
                    line_no,
                    format!("expected 'key = value', found '{trimmed}'"),
                ));
            };
            let key = raw_key.trim();
            let value = raw_value.trim();
            if key.is_empty() {
                return Err(TextStateError::parse(
                    &path,
                    line_no,
                    "attribute name is empty",
                ));
            }

            validate_attribute(&path, line_no, &section_name, key, value)?;

            if let Some(section) = sections.get_mut(&section_name) {
                section.attributes.insert(key.to_owned(), value.to_owned());
            }
            entries.push(ReposConfEntry::Attribute {
                section: section_name,
                key: key.to_owned(),
                value: value.to_owned(),
                raw: raw_line.to_owned(),
            });
        }

        if let Some(marker_line) = pending_autogen_marker {
            return Err(TextStateError::parse(
                &path,
                marker_line,
                format!(
                    "'{AUTOGEN_TARGET_MARKER}' must appear immediately above a repository section"
                ),
            ));
        }

        let section_sources = section_order
            .iter()
            .map(|name| (name.clone(), path.clone()))
            .collect();
        Ok(Self {
            source_files: vec![path.clone()],
            path,
            entries,
            sections,
            section_order,
            section_sources,
            autogen_target,
        })
    }

    /// Loads `repos.conf` from a regular file or directory of files summed in
    /// lexical order. Later files override matching section attributes and any
    /// earlier file's `# getter-autogen-target` marker (same-file duplicates
    /// remain a line-numbered parse error).
    pub fn load(path: impl AsRef<Path>) -> Result<Self, TextStateError> {
        let path = path.as_ref();
        let files = load_portage_entry(path)?;
        if files.is_empty() {
            return Ok(Self::empty(path));
        }

        let mut merged = Self {
            path: path.to_path_buf(),
            source_files: Vec::with_capacity(files.len()),
            entries: Vec::new(),
            sections: BTreeMap::new(),
            section_order: Vec::new(),
            section_sources: BTreeMap::new(),
            autogen_target: None,
        };

        for file in files {
            let doc = Self::parse(&file.path, &file.content)?;
            let file_path = file.path;
            merged.source_files.push(file_path.clone());
            let incoming_autogen = doc.autogen_target.clone();
            for name in doc.section_order {
                let incoming = doc.sections.get(&name).expect("section exists");
                merged
                    .section_sources
                    .insert(name.clone(), file_path.clone());
                if let Some(existing) = merged.sections.get_mut(&name) {
                    for (k, v) in &incoming.attributes {
                        existing.attributes.insert(k.clone(), v.clone());
                    }
                } else {
                    let mut inserted = incoming.clone();
                    inserted.is_autogen_target = false;
                    merged.section_order.push(name.clone());
                    merged.sections.insert(name, inserted);
                }
            }
            // In a repos.conf/ directory, a marker in a later-loaded file
            // overrides any earlier file's marker. Same-file duplicates are
            // rejected by Self::parse().
            if let Some((alias, marker_path, marker_line)) = incoming_autogen {
                if let Some((prev_alias, _, _)) = &merged.autogen_target {
                    if let Some(prev_section) = merged.sections.get_mut(prev_alias) {
                        prev_section.is_autogen_target = false;
                    }
                }
                if let Some(target_section) = merged.sections.get_mut(&alias) {
                    target_section.is_autogen_target = true;
                }
                merged.autogen_target = Some((alias, marker_path, marker_line));
            }
            merged.entries.extend(doc.entries);
        }

        Ok(merged)
    }

    /// Source files that contributed to this document in lexical load order.
    pub fn source_files(&self) -> &[PathBuf] {
        &self.source_files
    }

    /// Returns `true` when loaded from multiple files in a `repos.conf/`
    /// directory. Callers mutating stacked configuration should parse and
    /// rewrite a specific target file rather than calling `to_text()` on the
    /// merged document.
    pub fn is_stacked(&self) -> bool {
        self.source_files.len() > 1
    }

    /// Returns `true` when `self.path` exists on disk as a directory
    /// (`repos.conf/`), regardless of how many drop-in files it currently holds.
    pub fn is_directory(&self) -> bool {
        self.path.is_dir()
    }

    /// Returns the last drop-in file that defined or overrode `alias`, if any.
    pub fn section_source_file(&self, alias: &str) -> Option<&Path> {
        self.section_sources.get(alias).map(PathBuf::as_path)
    }

    /// Returns the drop-in file that currently owns the effective
    /// `# getter-autogen-target` marker, if explicitly set.
    pub fn autogen_target_source_file(&self) -> Option<&Path> {
        self.autogen_target.as_ref().map(|(_, p, _)| p.as_path())
    }

    pub fn main_repo(&self) -> Option<&str> {
        self.sections
            .get(DEFAULT_SECTION_NAME)
            .and_then(ReposConfSection::main_repo)
    }

    /// Returns `[DEFAULT] sync-hooks-only-on-change` (defaults to `false` / `no`).
    pub fn default_sync_hooks_only_on_change(&self) -> bool {
        self.sections
            .get(DEFAULT_SECTION_NAME)
            .and_then(ReposConfSection::explicit_sync_hooks_only_on_change)
            .unwrap_or(false)
    }

    /// Returns the effective `sync-hooks-only-on-change` value for `alias`:
    /// section override > `[DEFAULT]` > `false` (`no`).
    pub fn effective_sync_hooks_only_on_change(&self, alias: &str) -> bool {
        self.sections
            .get(alias)
            .and_then(ReposConfSection::explicit_sync_hooks_only_on_change)
            .unwrap_or_else(|| self.default_sync_hooks_only_on_change())
    }

    pub fn section(&self, alias: &str) -> Option<&ReposConfSection> {
        self.sections.get(alias)
    }

    pub fn contains_repo(&self, alias: &str) -> bool {
        alias != DEFAULT_SECTION_NAME && self.sections.contains_key(alias)
    }

    pub fn repository_sections(&self) -> Vec<&ReposConfSection> {
        self.section_order
            .iter()
            .filter(|name| name.as_str() != DEFAULT_SECTION_NAME)
            .filter_map(|name| self.sections.get(name))
            .collect()
    }

    /// Returns the configured autogen target alias (explicitly marked via
    /// `# getter-autogen-target`, or the default `autogen`). Target selection
    /// is independent of repository priority.
    pub fn autogen_target_alias(&self) -> &str {
        self.autogen_target
            .as_ref()
            .map(|(alias, _, _)| alias.as_str())
            .unwrap_or(DEFAULT_GENERATED_REPOSITORY_ALIAS)
    }

    pub fn has_explicit_autogen_target(&self) -> bool {
        self.autogen_target.is_some()
    }

    /// Validates the autogen target rule:
    /// - The default `autogen` repository is created only when autogen runs and
    ///   need not already exist.
    /// - A custom marked target MUST already exist on disk.
    pub fn validate_autogen_target<F>(&self, repo_exists: F) -> Result<&str, TextStateError>
    where
        F: Fn(&str) -> bool,
    {
        let Some((alias, marker_path, marker_line)) = &self.autogen_target else {
            return Ok(DEFAULT_GENERATED_REPOSITORY_ALIAS);
        };
        if alias != DEFAULT_GENERATED_REPOSITORY_ALIAS && !repo_exists(alias) {
            return Err(TextStateError::validation(
                marker_path,
                *marker_line,
                format!(
                    "custom autogen target repository '{alias}' must already exist (only default '{DEFAULT_GENERATED_REPOSITORY_ALIAS}' is created on demand)"
                ),
            ));
        }
        Ok(alias.as_str())
    }

    /// Returns repositories sorted winner-first (higher priority first, then
    /// lexicographic alias tie-break).
    pub fn ranked_repositories(&self) -> Vec<(&str, RepositoryPriority)> {
        let mut list: Vec<(&str, RepositoryPriority)> = self
            .repository_sections()
            .into_iter()
            .map(|s| (s.name.as_str(), s.effective_priority()))
            .collect();
        list.sort_by(|(a_alias, a_prio), (b_alias, b_prio)| {
            cmp_repo_rank(a_alias, *a_prio, b_alias, *b_prio)
        });
        list
    }

    /// Updates or inserts an attribute on an existing section while preserving
    /// surrounding comments and formatting.
    pub fn set_attribute(
        &mut self,
        section_name: &str,
        key: &str,
        value: &str,
    ) -> Result<(), TextStateError> {
        let section = self.sections.get(section_name).ok_or_else(|| {
            TextStateError::validation(
                &self.path,
                0,
                format!("unknown repos.conf section '{section_name}'"),
            )
        })?;
        validate_attribute(&self.path, section.line, section_name, key, value)?;

        let formatted = format!("{key} = {value}");
        let mut updated = false;
        let mut last_idx_in_section: Option<usize> = None;
        let mut in_section = false;

        for (idx, entry) in self.entries.iter_mut().enumerate() {
            match entry {
                ReposConfEntry::SectionHeader { name, .. } => {
                    in_section = name == section_name;
                    if in_section {
                        last_idx_in_section = Some(idx);
                    }
                }
                ReposConfEntry::Attribute {
                    section,
                    key: entry_key,
                    value: entry_value,
                    raw,
                } if in_section && section == section_name => {
                    last_idx_in_section = Some(idx);
                    if entry_key == key {
                        *entry_value = value.to_owned();
                        *raw = formatted.clone();
                        updated = true;
                        break;
                    }
                }
                _ => {}
            }
        }

        if !updated {
            let insert_at = last_idx_in_section
                .map(|i| i + 1)
                .unwrap_or(self.entries.len());
            self.entries.insert(
                insert_at,
                ReposConfEntry::Attribute {
                    section: section_name.to_owned(),
                    key: key.to_owned(),
                    value: value.to_owned(),
                    raw: formatted,
                },
            );
        }

        if let Some(section) = self.sections.get_mut(section_name) {
            section.attributes.insert(key.to_owned(), value.to_owned());
        }
        Ok(())
    }

    /// Inserts a new repository section if absent, preserving all existing
    /// entries and comments.
    pub fn ensure_section(&mut self, alias: &str) -> Result<(), TextStateError> {
        if alias != DEFAULT_SECTION_NAME {
            alias.parse::<RepositoryId>().map_err(|error| {
                TextStateError::validation(
                    &self.path,
                    0,
                    format!("invalid repos.conf section alias '{alias}': {error}"),
                )
            })?;
        }
        if self.sections.contains_key(alias) {
            return Ok(());
        }
        if !self.entries.is_empty() && !matches!(self.entries.last(), Some(ReposConfEntry::Blank)) {
            self.entries.push(ReposConfEntry::Blank);
        }
        self.entries.push(ReposConfEntry::SectionHeader {
            name: alias.to_owned(),
            raw: format!("[{alias}]"),
        });
        self.section_order.push(alias.to_owned());
        self.section_sources
            .insert(alias.to_owned(), self.path.clone());
        self.sections.insert(
            alias.to_owned(),
            ReposConfSection {
                name: alias.to_owned(),
                attributes: BTreeMap::new(),
                is_autogen_target: false,
                source_path: self.path.clone(),
                line: 0,
            },
        );
        Ok(())
    }

    /// Sets a repository's `priority` attribute.
    pub fn set_priority(
        &mut self,
        alias: &str,
        priority: RepositoryPriority,
    ) -> Result<(), TextStateError> {
        self.set_attribute(alias, "priority", &priority.value().to_string())
    }

    /// Moves or sets the `# getter-autogen-target` marker directly above the
    /// named repository section.
    pub fn set_autogen_target(&mut self, alias: &str) -> Result<(), TextStateError> {
        if alias == DEFAULT_SECTION_NAME || !self.sections.contains_key(alias) {
            return Err(TextStateError::validation(
                &self.path,
                0,
                format!("unknown repository section '{alias}' for autogen target"),
            ));
        }
        self.entries
            .retain(|e| !matches!(e, ReposConfEntry::AutogenTargetMarker));
        for section in self.sections.values_mut() {
            section.is_autogen_target = section.name == alias;
        }
        let pos = self
            .entries
            .iter()
            .position(|e| matches!(e, ReposConfEntry::SectionHeader { name, .. } if name == alias))
            .expect("section header present");
        self.entries
            .insert(pos, ReposConfEntry::AutogenTargetMarker);
        let line = self.sections.get(alias).map(|s| s.line).unwrap_or(0);
        self.autogen_target = Some((alias.to_owned(), self.path.clone(), line));
        Ok(())
    }

    /// Serializes the document back to text, preserving untouched comments,
    /// blank lines, section order, and raw attribute lines.
    pub fn to_text(&self) -> String {
        let lines: Vec<String> = self
            .entries
            .iter()
            .map(|entry| match entry {
                ReposConfEntry::Blank => String::new(),
                ReposConfEntry::Comment(raw) => raw.clone(),
                ReposConfEntry::AutogenTargetMarker => AUTOGEN_TARGET_MARKER.to_owned(),
                ReposConfEntry::SectionHeader { raw, .. } => raw.clone(),
                ReposConfEntry::Attribute { raw, .. } => raw.clone(),
            })
            .collect();
        join_lines(&lines)
    }
}

/// Validates a git branch name using `git check-ref-format --branch` rules
/// (syntactically, without spawning git).
pub fn validate_git_branch_name(branch: &str) -> Result<(), &'static str> {
    if branch.is_empty() {
        return Err("branch name must not be empty");
    }
    if branch == "@" {
        return Err("branch name must not be '@'");
    }
    if branch.starts_with('-') {
        return Err("branch name must not start with '-'");
    }
    if branch.starts_with('/') || branch.ends_with('/') {
        return Err("branch name must not start or end with '/'");
    }
    if branch.ends_with('.') {
        return Err("branch name must not end with '.'");
    }
    if branch.contains("..") {
        return Err("branch name must not contain '..'");
    }
    if branch.contains("@{") {
        return Err("branch name must not contain '@{'");
    }
    if branch.contains("//") {
        return Err("branch name must not contain '//'");
    }
    if branch.chars().any(|c| {
        c.is_control()
            || c == ' '
            || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\' | '\u{7f}')
    }) {
        return Err("branch name contains a forbidden character");
    }
    for component in branch.split('/') {
        if component.starts_with('.') {
            return Err("branch name components must not start with '.'");
        }
        if component.ends_with(".lock") {
            return Err("branch name components must not end with '.lock'");
        }
    }
    Ok(())
}

/// Validates a `packages-subdir` value: a non-empty relative path made only
/// of normal components.
///
/// Rejects empty values, absolute paths (leading `/`), Windows drive prefixes
/// (`C:`), `.` or `..` components, empty components (`//`, trailing `/`),
/// backslashes, and NUL bytes.
pub fn validate_packages_subdir(value: &str) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("path must not be empty");
    }
    if value.contains('\0') {
        return Err("path must not contain NUL bytes");
    }
    if value.contains('\\') {
        return Err("path must not contain backslashes; use '/' separators");
    }
    if value.starts_with('/') {
        return Err("path must be relative (no leading '/')");
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err("path must not start with a Windows drive prefix");
    }
    for component in value.split('/') {
        match component {
            "" => return Err("path must not contain empty components"),
            "." => return Err("path must not contain '.' components"),
            ".." => return Err("path must not contain '..' components"),
            _ => {}
        }
    }
    if Path::new(value).is_absolute()
        || !Path::new(value)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err("path must be a relative path of normal components");
    }
    Ok(())
}

fn validate_attribute(
    path: &Path,
    line: usize,
    section_name: &str,
    key: &str,
    value: &str,
) -> Result<(), TextStateError> {
    match key {
        "priority" => {
            value.parse::<i32>().map_err(|_| {
                TextStateError::parse(
                    path,
                    line,
                    format!("invalid integer priority '{value}' in [{section_name}]"),
                )
            })?;
        }
        "auto-sync" => {
            if !value.eq_ignore_ascii_case("yes") && !value.eq_ignore_ascii_case("no") {
                return Err(TextStateError::parse(
                    path,
                    line,
                    format!(
                        "invalid auto-sync value '{value}' in [{section_name}]; expected 'yes' or 'no'"
                    ),
                ));
            }
        }
        "sync-hooks-only-on-change" => {
            if !value.eq_ignore_ascii_case("yes") && !value.eq_ignore_ascii_case("no") {
                return Err(TextStateError::parse(
                    path,
                    line,
                    format!(
                        "invalid sync-hooks-only-on-change value '{value}' in [{section_name}]; expected 'yes' or 'no'"
                    ),
                ));
            }
        }
        "main-repo" => {
            if !value.is_empty() {
                value.parse::<RepositoryId>().map_err(|error| {
                    TextStateError::parse(
                        path,
                        line,
                        format!("invalid main-repo alias '{value}' in [{section_name}]: {error}"),
                    )
                })?;
            }
        }
        "sync-git-branch" => {
            if !value.is_empty() {
                if let Err(reason) = validate_git_branch_name(value) {
                    return Err(TextStateError::parse(
                        path,
                        line,
                        format!("invalid sync-git-branch '{value}' in [{section_name}]: {reason}"),
                    ));
                }
            }
        }
        "packages-subdir" => {
            if !value.is_empty() {
                if let Err(reason) = validate_packages_subdir(value) {
                    return Err(TextStateError::parse(
                        path,
                        line,
                        format!("invalid packages-subdir '{value}' in [{section_name}]: {reason}"),
                    ));
                }
            }
        }
        "masters" => {
            for master in value.split_whitespace() {
                master.parse::<RepositoryId>().map_err(|error| {
                    TextStateError::parse(
                        path,
                        line,
                        format!("invalid master alias '{master}' in [{section_name}]: {error}"),
                    )
                })?;
            }
        }
        _ => {}
    }
    Ok(())
}
