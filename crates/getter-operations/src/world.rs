//! Portage-style `world` and `sets/*` query and annotation operations.
//!
//! Reads and updates `var/lib/portage/world`, `var/lib/portage/world_sets`,
//! and `etc/portage/sets/*`. All mutations validate tags (`[A-Za-z0-9-]+`),
//! preserve opaque comments/blank lines/order and `# pin-version:`, hold
//! `ConfigLock`, write via `atomic_write`, and never touch `package.mask`.

use crate::text_state_store;
use getter_core::repository::RepositoryPackageDirectoryLayout;
use getter_core::{PackageId, RepositoryId};
use getter_storage::text_state::annotations::validate_tag_token;
use getter_storage::text_state::{
    atomic_write, is_ignored_portage_member, AcceptKeywordsDocument, Atom, AtomListDocument,
    ConfigLock, KeywordToken, PackageMaskState, SetDocument, SetEntry, TextStateError,
    TextStateLayout, VersionOp, WorldDocument, WorldEntry, WorldSetsDocument, AUTOGEN_SET_NAME,
    DISABLED_SET_NAME, ETC_PORTAGE_DIR, SETS_DIR_NAME, VAR_LIB_PORTAGE_DIR, WORLD_FILE_NAME,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum WorldOperationError {
    #[error("invalid atom '{0}'")]
    InvalidAtom(String),
    #[error("invalid tag '{0}'; allowed characters are ASCII letters, digits, and '-'")]
    InvalidTag(String),
    #[error("invalid set name '{0}'")]
    InvalidSet(String),
    #[error("invalid pin version '{0}'; must be non-empty and contain no whitespace or control characters")]
    InvalidPinVersion(String),
    #[error("{0}")]
    NotFound(String),
    #[error("config error: {0}")]
    Config(String),
    #[error(transparent)]
    TextState(#[from] TextStateError),
}

impl WorldOperationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidAtom(_) => "world.invalid_atom",
            Self::InvalidTag(_) => "world.invalid_tag",
            Self::InvalidSet(_) => "world.invalid_set",
            Self::InvalidPinVersion(_) => "world.invalid_pin_version",
            Self::NotFound(_) => "world.not_found",
            Self::Config(_) => "config.error",
            Self::TextState(_) => "storage.error",
        }
    }

    pub fn rpc_code(&self) -> i64 {
        match self {
            Self::InvalidAtom(_)
            | Self::InvalidTag(_)
            | Self::InvalidSet(_)
            | Self::InvalidPinVersion(_) => -32602,
            Self::NotFound(_) => -32004,
            Self::Config(_) => crate::config_rpc::CONFIG_ERROR_RPC_CODE,
            Self::TextState(_) => -32603,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorldListEntry {
    pub atom: String,
    pub package_id: String,
    pub repository: Option<String>,
    pub resolved_repository: Option<String>,
    pub tags: Vec<String>,
    pub notes: Vec<String>,
    pub pin_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_version_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_version_regex: Option<String>,
    pub source: String,
    pub source_file: String,
    pub sets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorldListResult {
    pub entries: Vec<WorldListEntry>,
    pub selected_sets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorldEntryDetail {
    pub atom: String,
    pub package_id: String,
    pub repository: Option<String>,
    pub resolved_repository: Option<String>,
    pub tags: Vec<String>,
    pub notes: Vec<String>,
    pub note: Option<String>,
    pub pin_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_version_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_version_regex: Option<String>,
    pub sets: Vec<String>,
    pub in_world: bool,
    pub enabled: bool,
    pub disabled: bool,
    pub source: String,
    pub source_file: String,
    pub package_resolution: String,
    pub masked: bool,
    pub visible_versions: Vec<String>,
    pub accepted_keywords: Vec<String>,
}

/// Lists entries from `world` + selected `world_sets`, or from a specific
/// `set` (accepting optional leading `@`, `disabled`, `autogen`, or
/// `world`), optionally filtered by `tag`.
pub fn list(
    data_dir: &Path,
    tag: Option<&str>,
    set: Option<&str>,
) -> Result<WorldListResult, WorldOperationError> {
    if let Some(tag) = tag {
        validate_tag(tag)?;
    }
    let normalized_set = match set {
        Some(raw) => Some(normalize_set_name(raw)?),
        None => None,
    };

    let state_layout = text_state_store::layout(data_dir);
    let repos = text_state_store::list_repositories(data_dir)?;
    let unresolved = crate::legacy_room::UnresolvedBindings::load(&state_layout)?;
    let world = WorldDocument::load(&state_layout.world)?;
    let world_sets = WorldSetsDocument::load(&state_layout.world_sets)?;
    let all_sets = load_all_sets(&state_layout)?;

    let mut selected_sets = Vec::new();
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut selected_entries = Vec::new();
    for set_name in world_sets.set_names() {
        expand_set_with_source(
            set_name,
            &state_layout.world_sets,
            &all_sets,
            &mut visited,
            &mut visiting,
            &mut selected_sets,
            &mut selected_entries,
        )?;
    }

    let sets_by_pkg = build_sets_by_package(&all_sets);

    let mut raw_entries: Vec<(WorldEntry, String, String)> = Vec::new();
    match normalized_set.as_deref() {
        Some("world") => {
            for entry in world.entries() {
                raw_entries.push((entry.clone(), "world".to_owned(), world_source_file_rel()));
            }
        }
        Some(set_name) => {
            if !all_sets.contains_key(set_name) {
                return Err(WorldOperationError::NotFound(format!(
                    "set '@{set_name}' does not exist"
                )));
            }
            let mut set_visited = BTreeSet::new();
            let mut set_visiting = BTreeSet::new();
            let mut set_order = Vec::new();
            expand_set_with_source(
                set_name,
                &state_layout.sets_dir,
                &all_sets,
                &mut set_visited,
                &mut set_visiting,
                &mut set_order,
                &mut raw_entries,
            )?;
        }
        None => {
            for entry in world.entries() {
                raw_entries.push((entry.clone(), "world".to_owned(), world_source_file_rel()));
            }
            raw_entries.extend(selected_entries);
        }
    }

    let mut entries = Vec::new();
    for (entry, source, source_file) in raw_entries {
        if let Some(tag) = tag {
            if !entry.annotations.has_tag(tag) {
                continue;
            }
        }
        let resolved_repository =
            text_state_store::resolve_package(data_dir, &repos, &unresolved, &entry.atom, false)
                .0
                .map(String::from);
        let pkg_sets = sets_by_pkg
            .get(&entry.atom.package_id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        entries.push(WorldListEntry {
            atom: entry.raw_atom.trim().to_owned(),
            package_id: entry.atom.package_id.to_string(),
            repository: entry
                .atom
                .repository
                .as_ref()
                .map(|r| r.as_str().to_owned()),
            resolved_repository,
            tags: entry.tags().to_vec(),
            notes: entry.notes().to_vec(),
            pin_version: entry.pin_version().map(str::to_owned),
            invalid_version_regex: entry.invalid_version_regex().map(str::to_owned),
            include_version_regex: entry.include_version_regex().map(str::to_owned),
            source,
            source_file,
            sets: pkg_sets,
        });
    }

    Ok(WorldListResult {
        entries,
        selected_sets,
    })
}

/// Shows one entry's full annotations, set memberships, disabled/enabled
/// status, derived resolution, and mask/keyword visibility.
pub fn show(
    data_dir: &Path,
    atom_or_package: &str,
) -> Result<WorldEntryDetail, WorldOperationError> {
    let selector = parse_selector(atom_or_package)?;
    let state_layout = text_state_store::layout(data_dir);
    let repos = text_state_store::list_repositories(data_dir)?;
    let unresolved = crate::legacy_room::UnresolvedBindings::load(&state_layout)?;
    let world = WorldDocument::load(&state_layout.world)?;
    let world_sets = WorldSetsDocument::load(&state_layout.world_sets)?;
    let all_sets = load_all_sets(&state_layout)?;

    let mut selected_set_order = Vec::new();
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut _ignored = Vec::new();
    for set_name in world_sets.set_names() {
        expand_set_with_source(
            set_name,
            &state_layout.world_sets,
            &all_sets,
            &mut visited,
            &mut visiting,
            &mut selected_set_order,
            &mut _ignored,
        )?;
    }
    let selected_set_names: BTreeSet<String> = selected_set_order.iter().cloned().collect();

    let mut matches: Vec<(WorldEntry, String, String, Option<String>)> = Vec::new();
    for entry in world.entries() {
        if entry_matches_selector(entry, &selector) {
            matches.push((
                entry.clone(),
                "world".to_owned(),
                world_source_file_rel(),
                None,
            ));
        }
    }
    for set_name in &selected_set_order {
        if let Some(doc) = all_sets.get(set_name) {
            for entry in doc.atoms() {
                if entry_matches_selector(entry, &selector) {
                    matches.push((
                        entry.clone(),
                        format!("@{set_name}"),
                        set_source_file_rel(set_name),
                        Some(set_name.clone()),
                    ));
                }
            }
        }
    }
    for (set_name, doc) in &all_sets {
        if selected_set_names.contains(set_name) {
            continue;
        }
        for entry in doc.atoms() {
            if entry_matches_selector(entry, &selector) {
                matches.push((
                    entry.clone(),
                    format!("@{set_name}"),
                    set_source_file_rel(set_name),
                    Some(set_name.clone()),
                ));
            }
        }
    }

    let Some((primary, primary_source, primary_source_file, _)) = matches.first().cloned() else {
        return Err(WorldOperationError::NotFound(format!(
            "package or atom '{}' is not present in world or sets",
            atom_or_package.trim()
        )));
    };

    let package_id = primary.atom.package_id.clone();
    let in_world = matches.iter().any(|(_, _, _, set_name)| set_name.is_none());
    let in_selected_set = matches.iter().any(|(_, _, _, set_name)| {
        set_name
            .as_ref()
            .is_some_and(|name| selected_set_names.contains(name))
    });
    let mut sets = BTreeSet::new();
    for (_, _, _, set_name) in &matches {
        if let Some(name) = set_name {
            sets.insert(name.clone());
        }
    }
    let disabled = all_sets.get(DISABLED_SET_NAME).is_some_and(|doc| {
        doc.atoms()
            .into_iter()
            .any(|e| e.atom.package_id == package_id)
    });
    let enabled = (in_world || in_selected_set) && !disabled;

    let mut tags = Vec::new();
    let mut seen_tags = HashSet::new();
    for (entry, _, _, _) in &matches {
        for tag in entry.tags() {
            if seen_tags.insert(tag.clone()) {
                tags.push(tag.clone());
            }
        }
    }

    let notes = if !primary.notes().is_empty() {
        primary.notes().to_vec()
    } else {
        matches
            .iter()
            .find(|(entry, _, _, _)| !entry.notes().is_empty())
            .map(|(entry, _, _, _)| entry.notes().to_vec())
            .unwrap_or_default()
    };
    let note = (!notes.is_empty()).then(|| notes.join("\n"));

    let pin_version = primary.pin_version().map(str::to_owned).or_else(|| {
        matches
            .iter()
            .find_map(|(entry, _, _, _)| entry.pin_version().map(str::to_owned))
    });
    let invalid_version_regex = primary
        .invalid_version_regex()
        .map(str::to_owned)
        .or_else(|| {
            matches
                .iter()
                .find_map(|(entry, _, _, _)| entry.invalid_version_regex().map(str::to_owned))
        });
    let include_version_regex = primary
        .include_version_regex()
        .map(str::to_owned)
        .or_else(|| {
            matches
                .iter()
                .find_map(|(entry, _, _, _)| entry.include_version_regex().map(str::to_owned))
        });

    let (resolved_repo_id, resolution) = text_state_store::resolve_package(
        data_dir,
        &repos,
        &unresolved,
        &primary.atom,
        all_sets.get(AUTOGEN_SET_NAME).is_some_and(|doc| {
            doc.atoms()
                .iter()
                .any(|entry| entry.atom.package_id == package_id)
        }),
    );

    let mask_doc = AtomListDocument::load(&state_layout.package_mask)?;
    let unmask_doc = AtomListDocument::load(&state_layout.package_unmask)?;
    let mask_state = PackageMaskState::from_documents(&mask_doc, &unmask_doc);
    let accept_keywords = AcceptKeywordsDocument::load_stack(
        &state_layout.package_keywords,
        &state_layout.package_accept_keywords,
    )?;

    let effective_repo = resolved_repo_id
        .as_ref()
        .or(primary.atom.repository.as_ref());
    let base_config_keywords = crate::config::load_runtime_effective_config_for_package(
        data_dir,
        &package_id,
        None,
        effective_repo,
    )
    .map_err(|err| WorldOperationError::Config(err.to_string()))?
    .accept_keywords;
    let base_keywords =
        accept_keywords.evaluate(base_config_keywords, &package_id, None, effective_repo);
    let accepted_keywords: Vec<String> = base_keywords
        .iter()
        .map(|tok| tok.as_str().to_owned())
        .collect();

    let discovered_versions = resolved_repo_id
        .as_ref()
        .map(|repo_id| discover_package_versions(data_dir, &repos, repo_id, &package_id))
        .unwrap_or_default();
    let mut visible_versions = Vec::new();
    for version in &discovered_versions {
        if mask_state.is_masked(&package_id, Some(version), effective_repo) {
            continue;
        }
        if let Some(keyword) = keyword_for_version(version) {
            let version_config_keywords = crate::config::load_runtime_effective_config_for_package(
                data_dir,
                &package_id,
                Some(version),
                effective_repo,
            )
            .map_err(|err| WorldOperationError::Config(err.to_string()))?
            .accept_keywords;
            let effective = accept_keywords.evaluate(
                version_config_keywords,
                &package_id,
                Some(version),
                effective_repo,
            );
            if !effective.accepts(keyword) {
                continue;
            }
        }
        visible_versions.push(version.clone());
    }
    let masked = mask_state.is_masked(&package_id, None, effective_repo)
        || (!discovered_versions.is_empty()
            && discovered_versions
                .iter()
                .all(|version| mask_state.is_masked(&package_id, Some(version), effective_repo)));

    Ok(WorldEntryDetail {
        atom: primary.raw_atom.trim().to_owned(),
        package_id: package_id.to_string(),
        repository: primary
            .atom
            .repository
            .as_ref()
            .map(|r| r.as_str().to_owned()),
        resolved_repository: resolved_repo_id.as_ref().map(|r| r.as_str().to_owned()),
        tags,
        notes,
        note,
        pin_version,
        invalid_version_regex,
        include_version_regex,
        sets: sets.into_iter().collect(),
        in_world,
        enabled,
        disabled,
        source: primary_source,
        source_file: primary_source_file,
        package_resolution: resolution.as_str().to_owned(),
        masked,
        visible_versions,
        accepted_keywords,
    })
}

/// Adds and/or removes validated tags on a `world` or `sets/*` entry under
/// `ConfigLock` + `atomic_write`, preserving opaque comments, blank lines,
/// order, `# note:`, and `# pin-version:`.
pub fn tag(
    data_dir: &Path,
    atom_or_package: &str,
    add: &[String],
    remove: &[String],
) -> Result<WorldEntryDetail, WorldOperationError> {
    let selector = parse_selector(atom_or_package)?;
    for tag in add {
        validate_tag(tag)?;
    }
    for tag in remove {
        validate_tag(tag)?;
    }

    let state_layout = text_state_store::layout(data_dir);
    {
        let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
        let target = find_mutable_entry(&state_layout, &selector)?.ok_or_else(|| {
            WorldOperationError::NotFound(format!(
                "package or atom '{}' is not present in world or sets",
                atom_or_package.trim()
            ))
        })?;
        match target {
            MutableTarget::World { mut doc, index } => {
                let before = doc.entries()[index].tags().to_vec();
                for tag in add {
                    doc.add_tag(index, tag)?;
                }
                for tag in remove {
                    doc.remove_tag(index, tag)?;
                }
                if doc.entries()[index].tags() != before.as_slice() {
                    atomic_write(&doc.path, &doc.to_text())?;
                }
            }
            MutableTarget::Set { mut doc, index } => {
                let before = match doc.entries()[index] {
                    SetEntry::Atom(ref entry) => entry.tags().to_vec(),
                    SetEntry::IncludeSet { .. } => unreachable!(),
                };
                for tag in add {
                    doc.add_atom_tag(index, tag)?;
                }
                for tag in remove {
                    doc.remove_atom_tag(index, tag)?;
                }
                let after = match doc.entries()[index] {
                    SetEntry::Atom(ref entry) => entry.tags(),
                    SetEntry::IncludeSet { .. } => unreachable!(),
                };
                if after != before.as_slice() {
                    atomic_write(&doc.path, &doc.to_text())?;
                }
            }
        }
    }

    show(data_dir, atom_or_package)
}

/// Adds an atom or package id to `var/lib/portage/world` under `ConfigLock`
/// + `atomic_write` (idempotent: if already present in `world`, keeps it as-is).
///
/// Used to promote an auto-installed dependency to a manually selected `@world`
/// package so `depclean` / `autoremove` will keep it.
pub fn add(
    data_dir: &Path,
    atom_or_package: &str,
) -> Result<WorldEntryDetail, WorldOperationError> {
    let selector = parse_selector(atom_or_package)?;
    let state_layout = text_state_store::layout(data_dir);
    {
        let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
        let mut doc = WorldDocument::load(&state_layout.world)?;
        let already_present = doc.entries().iter().any(|entry| {
            entry.atom.package_id == selector.package_id
                && (selector.repository.is_none() || entry.atom.repository == selector.repository)
        });
        if !already_present {
            doc.push_entry(
                selector.clone(),
                getter_storage::text_state::AnnotationBlock::default(),
            );
            atomic_write(&doc.path, &doc.to_text())?;
        }
    }
    show(data_dir, atom_or_package)
}

/// Sets or clears `# note:` lines on a `world` or `sets/*` entry under
/// `ConfigLock` + `atomic_write`, preserving opaque comments, blank lines,
/// order, `# tags:`, and `# pin-version:`.
pub fn note(
    data_dir: &Path,
    atom_or_package: &str,
    text: Option<&str>,
) -> Result<WorldEntryDetail, WorldOperationError> {
    let selector = parse_selector(atom_or_package)?;
    let state_layout = text_state_store::layout(data_dir);
    {
        let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
        let target = find_mutable_entry(&state_layout, &selector)?.ok_or_else(|| {
            WorldOperationError::NotFound(format!(
                "package or atom '{}' is not present in world or sets",
                atom_or_package.trim()
            ))
        })?;
        match target {
            MutableTarget::World { mut doc, index } => {
                let before = doc.entries()[index].notes().to_vec();
                doc.set_note(index, text)?;
                if doc.entries()[index].notes() != before.as_slice() {
                    atomic_write(&doc.path, &doc.to_text())?;
                }
            }
            MutableTarget::Set { mut doc, index } => {
                let before = match doc.entries()[index] {
                    SetEntry::Atom(ref entry) => entry.notes().to_vec(),
                    SetEntry::IncludeSet { .. } => unreachable!(),
                };
                doc.set_atom_note(index, text)?;
                let after = match doc.entries()[index] {
                    SetEntry::Atom(ref entry) => entry.notes(),
                    SetEntry::IncludeSet { .. } => unreachable!(),
                };
                if after != before.as_slice() {
                    atomic_write(&doc.path, &doc.to_text())?;
                }
            }
        }
    }

    show(data_dir, atom_or_package)
}

/// Sets or clears `# pin-version:` on a `world` or `sets/*` entry under
/// `ConfigLock` + `atomic_write`, preserving opaque comments, blank lines,
/// order, duplicates, `# tags:`, and `# note:`.
///
/// `# pin-version:` only overrides the local comparison baseline and never
/// touches `package.mask` (T7).
pub fn set_pin_version(
    data_dir: &Path,
    atom_or_package: &str,
    pin_version: Option<&str>,
) -> Result<WorldEntryDetail, WorldOperationError> {
    let selector = parse_selector(atom_or_package)?;
    if let Some(pin) = pin_version {
        if pin.is_empty() || pin.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(WorldOperationError::InvalidPinVersion(pin.to_owned()));
        }
    }

    let state_layout = text_state_store::layout(data_dir);
    {
        let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
        let target = find_mutable_entry(&state_layout, &selector)?.ok_or_else(|| {
            WorldOperationError::NotFound(format!(
                "package or atom '{}' is not present in world or sets",
                atom_or_package.trim()
            ))
        })?;
        match target {
            MutableTarget::World { mut doc, index } => {
                let before = doc.entries()[index].pin_version().map(str::to_owned);
                doc.set_pin_version(index, pin_version)?;
                if doc.entries()[index].pin_version().map(str::to_owned) != before {
                    atomic_write(&doc.path, &doc.to_text())?;
                }
            }
            MutableTarget::Set { mut doc, index } => {
                let before = match doc.entries()[index] {
                    SetEntry::Atom(ref entry) => entry.pin_version().map(str::to_owned),
                    SetEntry::IncludeSet { .. } => unreachable!(),
                };
                doc.set_atom_pin_version(index, pin_version)?;
                let after = match doc.entries()[index] {
                    SetEntry::Atom(ref entry) => entry.pin_version().map(str::to_owned),
                    SetEntry::IncludeSet { .. } => unreachable!(),
                };
                if after != before {
                    atomic_write(&doc.path, &doc.to_text())?;
                }
            }
        }
    }

    show(data_dir, atom_or_package)
}

/// Sets or clears per-package version regex filters (`# invalid-version-regex:`
/// and `# include-version-regex:`) in `world` or `sets/*`.
pub fn set_version_rules(
    data_dir: &Path,
    atom_or_package: &str,
    invalid_version_regex: Option<&str>,
    include_version_regex: Option<&str>,
) -> Result<WorldEntryDetail, WorldOperationError> {
    let selector = parse_selector(atom_or_package)?;
    let state_layout = text_state_store::layout(data_dir);
    {
        let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
        let target = find_mutable_entry(&state_layout, &selector)?.ok_or_else(|| {
            WorldOperationError::NotFound(format!(
                "package or atom '{}' is not present in world or sets",
                atom_or_package.trim()
            ))
        })?;
        match target {
            MutableTarget::World { mut doc, index } => {
                doc.set_version_rules(index, invalid_version_regex, include_version_regex)?;
                atomic_write(&doc.path, &doc.to_text())?;
            }
            MutableTarget::Set { mut doc, index } => {
                doc.set_atom_version_rules(index, invalid_version_regex, include_version_regex)?;
                atomic_write(&doc.path, &doc.to_text())?;
            }
        }
    }
    show(data_dir, atom_or_package)
}

/// Handles JSON-RPC requests for `world.list`, `world.show`, `world.tag`,
/// and `world.note`.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(value) => value,
        Err(_) => return rpc_error(None, -32700, "parse error"),
    };
    let id = value.get("id").cloned();
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "world.list" => {
            let tag = match parse_optional_string(&params, "tag") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            let set = match parse_optional_string(&params, "set") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            list(data_dir, tag, set).and_then(|res| {
                serde_json::to_value(res)
                    .map_err(|e| WorldOperationError::InvalidAtom(e.to_string()))
            })
        }
        "world.add" | "world.select" => {
            let Some(atom) = params.get("atom").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "invalid params: 'atom' string is required");
            };
            add(data_dir, atom).and_then(|res| {
                serde_json::to_value(res)
                    .map_err(|e| WorldOperationError::InvalidAtom(e.to_string()))
            })
        }
        "world.show" => {
            let Some(atom) = params.get("atom").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "invalid params: 'atom' string is required");
            };
            show(data_dir, atom).and_then(|res| {
                serde_json::to_value(res)
                    .map_err(|e| WorldOperationError::InvalidAtom(e.to_string()))
            })
        }
        "world.tag" => {
            let Some(atom) = params.get("atom").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "invalid params: 'atom' string is required");
            };
            let add = match parse_optional_string_array(&params, "add") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            let remove = match parse_optional_string_array(&params, "remove") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            tag(data_dir, atom, &add, &remove).and_then(|res| {
                serde_json::to_value(res)
                    .map_err(|e| WorldOperationError::InvalidAtom(e.to_string()))
            })
        }
        "world.version_rules" => {
            let Some(atom) = params.get("atom").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "invalid params: 'atom' string is required");
            };
            let invalid = match parse_optional_string(&params, "invalid_version_regex") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            let include = match parse_optional_string(&params, "include_version_regex") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, msg),
            };
            set_version_rules(data_dir, atom, invalid.as_deref(), include.as_deref()).and_then(
                |res| {
                    serde_json::to_value(res)
                        .map_err(|e| WorldOperationError::InvalidAtom(e.to_string()))
                },
            )
        }
        "world.note" => {
            let Some(atom) = params.get("atom").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "invalid params: 'atom' string is required");
            };
            let clear = params
                .get("clear")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let text = if clear {
                None
            } else {
                match params.get("text") {
                    Some(Value::String(s)) => {
                        if s.is_empty() {
                            None
                        } else {
                            Some(s.as_str())
                        }
                    }
                    Some(Value::Null) => None,
                    Some(_) => {
                        return rpc_error(
                            id,
                            -32602,
                            "invalid params: 'text' must be a string or null",
                        );
                    }
                    None => {
                        return rpc_error(
                            id,
                            -32602,
                            "invalid params: 'text' or 'clear: true' is required",
                        );
                    }
                }
            };
            note(data_dir, atom, text).and_then(|res| {
                serde_json::to_value(res)
                    .map_err(|e| WorldOperationError::InvalidAtom(e.to_string()))
            })
        }
        _ => return rpc_error(id, -32601, "method not found"),
    };

    match result {
        Ok(result) => rpc_result(id, result),
        Err(error) => rpc_error(id, error.rpc_code(), &error.to_string()),
    }
}

fn parse_optional_string<'a>(
    params: &'a Value,
    key: &str,
) -> Result<Option<&'a str>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err("invalid params"),
    }
}

fn parse_optional_string_array(params: &Value, key: &str) -> Result<Vec<String>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or("invalid params: tag arrays must contain strings")
            })
            .collect(),
        Some(_) => Err("invalid params: tag arrays must be arrays of strings"),
    }
}

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": { "code": code, "message": message },
    })
    .to_string()
}

enum MutableTarget {
    World { doc: WorldDocument, index: usize },
    Set { doc: SetDocument, index: usize },
}

fn find_mutable_entry(
    state_layout: &TextStateLayout,
    selector: &Atom,
) -> Result<Option<MutableTarget>, TextStateError> {
    let world = WorldDocument::load(&state_layout.world)?;
    if let Some(index) = world
        .entries()
        .into_iter()
        .position(|entry| entry_matches_selector(entry, selector))
    {
        return Ok(Some(MutableTarget::World { doc: world, index }));
    }

    let world_sets = WorldSetsDocument::load(&state_layout.world_sets)?;
    let all_sets = load_all_sets(state_layout)?;

    let mut selected_order = Vec::new();
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut _ignored = Vec::new();
    for set_name in world_sets.set_names() {
        expand_set_with_source(
            set_name,
            &state_layout.world_sets,
            &all_sets,
            &mut visited,
            &mut visiting,
            &mut selected_order,
            &mut _ignored,
        )?;
    }

    for set_name in &selected_order {
        if let Some(doc) = all_sets.get(set_name) {
            if let Some(index) = doc.entries().into_iter().position(|entry| match entry {
                SetEntry::Atom(atom_entry) => entry_matches_selector(atom_entry, selector),
                SetEntry::IncludeSet { .. } => false,
            }) {
                return Ok(Some(MutableTarget::Set {
                    doc: doc.clone(),
                    index,
                }));
            }
        }
    }

    let selected_names: BTreeSet<&str> = selected_order.iter().map(String::as_str).collect();
    for (set_name, doc) in all_sets {
        if selected_names.contains(set_name.as_str()) {
            continue;
        }
        if let Some(index) = doc.entries().into_iter().position(|entry| match entry {
            SetEntry::Atom(atom_entry) => entry_matches_selector(atom_entry, selector),
            SetEntry::IncludeSet { .. } => false,
        }) {
            return Ok(Some(MutableTarget::Set { doc, index }));
        }
    }

    Ok(None)
}

fn validate_tag(tag: &str) -> Result<(), WorldOperationError> {
    validate_tag_token(Path::new("<input>"), 0, tag)
        .map_err(|_| WorldOperationError::InvalidTag(tag.to_owned()))
}

fn normalize_set_name(raw: &str) -> Result<String, WorldOperationError> {
    let name = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    if name.is_empty()
        || name.chars().any(char::is_whitespace)
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(WorldOperationError::InvalidSet(raw.to_owned()));
    }
    Ok(name.to_owned())
}

fn parse_selector(raw: &str) -> Result<Atom, WorldOperationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WorldOperationError::InvalidAtom(raw.to_owned()));
    }
    Atom::parse_at(Path::new("<input>"), 1, trimmed)
        .map_err(|error| WorldOperationError::InvalidAtom(error.to_string()))
}

fn entry_matches_selector(entry: &WorldEntry, selector: &Atom) -> bool {
    if selector.op != VersionOp::None {
        return entry.atom == *selector;
    }
    if selector.repository.is_some() {
        return entry.atom.package_id == selector.package_id
            && entry.atom.repository == selector.repository;
    }
    entry.atom.package_id == selector.package_id
}

fn world_source_file_rel() -> String {
    format!("{VAR_LIB_PORTAGE_DIR}/{WORLD_FILE_NAME}")
}

fn set_source_file_rel(name: &str) -> String {
    format!("{ETC_PORTAGE_DIR}/{SETS_DIR_NAME}/{name}")
}

fn load_all_sets(
    state_layout: &TextStateLayout,
) -> Result<BTreeMap<String, SetDocument>, TextStateError> {
    let mut sets = BTreeMap::new();
    if !state_layout.sets_dir.is_dir() {
        return Ok(sets);
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(&state_layout.sets_dir).map_err(|source| TextStateError::Read {
        path: state_layout.sets_dir.clone(),
        source,
    })? {
        let entry = entry.map_err(|source| TextStateError::Read {
            path: state_layout.sets_dir.clone(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if is_ignored_portage_member(name_str) {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        entries.push((name_str.to_owned(), path));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, path) in entries {
        sets.insert(name, SetDocument::load(&path)?);
    }
    Ok(sets)
}

fn build_sets_by_package(
    all_sets: &BTreeMap<String, SetDocument>,
) -> HashMap<PackageId, BTreeSet<String>> {
    let mut map: HashMap<PackageId, BTreeSet<String>> = HashMap::new();
    for (set_name, doc) in all_sets {
        for entry in doc.atoms() {
            map.entry(entry.atom.package_id.clone())
                .or_default()
                .insert(set_name.clone());
        }
    }
    map
}

#[allow(clippy::too_many_arguments)]
fn expand_set_with_source(
    set_name: &str,
    referrer: &Path,
    all_sets: &BTreeMap<String, SetDocument>,
    visited: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    visited_order: &mut Vec<String>,
    out_entries: &mut Vec<(WorldEntry, String, String)>,
) -> Result<(), TextStateError> {
    if visited.contains(set_name) {
        return Ok(());
    }
    if !visiting.insert(set_name.to_owned()) {
        return Err(TextStateError::Parse {
            path: referrer.to_path_buf(),
            line: 0,
            reason: format!("cyclic set inclusion involving '@{set_name}'"),
        });
    }
    let Some(doc) = all_sets.get(set_name) else {
        return Err(TextStateError::Parse {
            path: referrer.to_path_buf(),
            line: 0,
            reason: format!("referenced set '@{set_name}' does not exist"),
        });
    };
    visited_order.push(set_name.to_owned());
    let source = format!("@{set_name}");
    let source_file = set_source_file_rel(set_name);
    for entry in doc.entries() {
        match entry {
            SetEntry::Atom(world_entry) => {
                out_entries.push((world_entry.clone(), source.clone(), source_file.clone()));
            }
            SetEntry::IncludeSet { name, .. } => {
                expand_set_with_source(
                    name,
                    &doc.path,
                    all_sets,
                    visited,
                    visiting,
                    visited_order,
                    out_entries,
                )?;
            }
        }
    }
    visiting.remove(set_name);
    visited.insert(set_name.to_owned());
    Ok(())
}

fn discover_package_versions(
    data_dir: &Path,
    repos: &[text_state_store::ConfiguredRepository],
    repo_id: &RepositoryId,
    package_id: &PackageId,
) -> Vec<String> {
    let Some(repo) = repos.iter().find(|r| &r.id == repo_id) else {
        return Vec::new();
    };
    let root = repo.path.as_ref().map(PathBuf::from).unwrap_or_else(|| {
        text_state_store::layout(data_dir)
            .repo_root
            .join(repo.id.as_str())
    });
    let Ok(layout) = RepositoryPackageDirectoryLayout::load(&root) else {
        return Vec::new();
    };
    let Some(pkg) = layout.package(package_id) else {
        return Vec::new();
    };
    pkg.version_scripts
        .iter()
        .map(|script| script.version.clone())
        .collect()
}

/// Classifies a candidate's explicit channel (when present) or version string
/// into a keyword channel under **C5**.
/// `live` is independent and returns `None`. `~beta` and `~prerelease`
/// remain distinct.
pub(crate) fn keyword_for_channel_or_version(
    channel: Option<&str>,
    version: &str,
) -> Option<KeywordToken> {
    if let Some(raw_channel) = channel {
        let lower = raw_channel.trim().to_ascii_lowercase();
        match lower.as_str() {
            "live" => return None,
            "~beta" | "beta" => return Some(KeywordToken::Beta),
            "~prerelease" | "prerelease" => return Some(KeywordToken::Prerelease),
            "stable" => return Some(KeywordToken::Stable),
            _ => {}
        }
    }
    keyword_for_version(version)
}

/// Classifies a version string's keyword channel conservatively.
/// `live` is independent and returns `None`. `~beta` and `~prerelease`
/// remain distinct.
pub(crate) fn keyword_for_version(version: &str) -> Option<KeywordToken> {
    let lower = version.to_ascii_lowercase();
    if lower == "live" {
        return None;
    }
    if lower.contains("beta") {
        Some(KeywordToken::Beta)
    } else if lower.contains("alpha")
        || lower.contains("prerelease")
        || lower.contains("pre")
        || lower.contains("rc")
    {
        Some(KeywordToken::Prerelease)
    } else {
        Some(KeywordToken::Stable)
    }
}
