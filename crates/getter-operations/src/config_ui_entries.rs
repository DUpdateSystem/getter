//! Structured Portage text-state read/edit RPCs for `docs/design/config-ui.md`:
//! `config.list_entries`, `atom.add`, `atom.remove`, `sets.add`, `sets.remove`,
//! `world_sets.add`, `world_sets.remove`, `tags.set`, and `notes.set`.
//!
//! All mutations enforce `base_hash` optimistic locking, refuse `advanced` files
//! with `config.advanced`, run the Save validation/format pipeline, preserve
//! comments and unrelated annotations (including **T7** `# pin-version:` vs
//! `package.mask` separation), reject symlinks/path traversal, and write
//! atomically.

use crate::config_format::{
    classify_file, sha256_hex, validate_and_format_for_save, ConfigDiagnostic, ConfigFileKind,
    ConfigMode,
};
use crate::config_ui_rpc::{
    atomic_write_safe, classify_single_path, load_referenced_env_names,
    read_existing_bytes_and_hash, require_string_param, resolve_file_kind, resolve_safe_path,
    validate_relative_path, ConfigUiRpcError,
};
use crate::permissions::validate_permission_id;
use getter_storage::text_state::annotations::validate_tag_token;
use getter_storage::text_state::{
    AcceptKeywordsDocument, Atom, AtomListDocument, KeywordAction, MirrorsDocument,
    PackageEnvDocument, PackageLicenseDocument, PackageUseDocument, ReposConfDocument, SetDocument,
    SetEntry, UseAction, WorldDocument, WorldSetsDocument,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

const WORLD_REL_PATH: &str = "var/lib/portage/world";
const WORLD_SETS_REL_PATH: &str = "var/lib/portage/world_sets";
const REPOS_CONF_REL_PATH: &str = "etc/portage/repos.conf";
const SETS_DIR_REL_PREFIX: &str = "etc/portage/sets/";

/// Response returned by `config.list_entries`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ListEntriesResponse {
    pub file: String,
    pub path: String,
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    pub exists: bool,
    pub readonly: bool,
    pub base_hash: String,
    pub entries: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_annotations: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<Value>,
}

/// Response returned by `atom.add` and `sets.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AtomAddResponse {
    pub file: String,
    pub path: String,
    pub mode: ConfigMode,
    pub base_hash: String,
    pub atom: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
}

/// Response returned by `atom.remove` and `sets.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AtomRemoveResponse {
    pub file: String,
    pub path: String,
    pub mode: ConfigMode,
    pub base_hash: String,
    pub removed_atom: String,
    pub removed_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
}

/// Response returned by `world_sets.add` and `world_sets.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorldSetEditResponse {
    pub file: String,
    pub path: String,
    pub set: String,
    pub mode: ConfigMode,
    pub base_hash: String,
    pub changed: bool,
}

/// Response returned by `tags.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TagsSetResponse {
    pub file: String,
    pub path: String,
    pub line: usize,
    pub tags: Vec<String>,
    pub mode: ConfigMode,
    pub base_hash: String,
}

/// Response returned by `notes.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotesSetResponse {
    pub file: String,
    pub path: String,
    pub line: usize,
    pub text: String,
    pub notes: Vec<String>,
    pub mode: ConfigMode,
    pub base_hash: String,
}

/// Resolves a short logical file identifier (`package.mask`, `world`,
/// `sets/<name>`, ...) or full data-dir-relative path into a validated
/// relative path.
pub(crate) fn resolve_logical_file_path(raw: &str) -> Result<String, ConfigUiRpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigUiRpcError::InvalidPath {
            path: raw.to_owned(),
            message: "file must be non-empty".to_owned(),
        });
    }
    if trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(ConfigUiRpcError::InvalidPath {
            path: raw.to_owned(),
            message: "file contains disallowed characters".to_owned(),
        });
    }
    let mapped = match trimmed {
        "package.mask"
        | "package.unmask"
        | "package.accept_keywords"
        | "package.use"
        | "package.license"
        | "package.env"
        | "mirrors"
        | "repos.conf" => format!("etc/portage/{trimmed}"),
        "permissions" => "etc/permissions".to_owned(),
        "world" => WORLD_REL_PATH.to_owned(),
        "world_sets" => WORLD_SETS_REL_PATH.to_owned(),
        s if s.starts_with("sets/")
            || s.starts_with("package.mask/")
            || s.starts_with("package.unmask/")
            || s.starts_with("package.accept_keywords/")
            || s.starts_with("package.use/")
            || s.starts_with("package.license/")
            || s.starts_with("package.env/")
            || s.starts_with("repos.conf/") =>
        {
            format!("etc/portage/{s}")
        }
        other => other.to_owned(),
    };
    validate_relative_path(&mapped, false)
}

fn short_logical_name(rel_path: &str) -> String {
    if rel_path == WORLD_REL_PATH {
        return "world".to_owned();
    }
    if rel_path == WORLD_SETS_REL_PATH {
        return "world_sets".to_owned();
    }
    if rel_path == "etc/permissions" {
        return "permissions".to_owned();
    }
    if let Some(rest) = rel_path.strip_prefix("etc/portage/") {
        return rest.to_owned();
    }
    rel_path.to_owned()
}

fn validate_rpc_set_name(raw: &str) -> Result<String, ConfigUiRpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('.')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(ConfigUiRpcError::InvalidPath {
            path: raw.to_owned(),
            message:
                "invalid set name; expected [A-Za-z0-9_.-]+ without leading '.' or path separators"
                    .to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn ensure_text_state_editable_and_hash(
    data_dir: &Path,
    rel_path: &str,
    expected_base_hash: &str,
) -> Result<(ConfigFileKind, String, String), ConfigUiRpcError> {
    let full_path = resolve_safe_path(data_dir, rel_path)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let (kind, _) = resolve_file_kind(rel_path, &env_lookup)?;
    if !kind.is_user_editable() {
        return Err(ConfigUiRpcError::ReadonlyFile {
            path: rel_path.to_owned(),
        });
    }

    let (bytes_opt, actual_base_hash) = read_existing_bytes_and_hash(&full_path, rel_path)?;
    if actual_base_hash != expected_base_hash {
        return Err(ConfigUiRpcError::Conflict {
            path: rel_path.to_owned(),
            expected_base_hash: expected_base_hash.to_owned(),
            actual_base_hash,
        });
    }

    let text = match bytes_opt {
        Some(bytes) => String::from_utf8(bytes).map_err(|_| ConfigUiRpcError::InvalidUtf8 {
            path: rel_path.to_owned(),
        })?,
        None => String::new(),
    };

    let cls = classify_file(kind, Path::new(rel_path), &text);
    if cls.mode != ConfigMode::Simple {
        return Err(ConfigUiRpcError::Advanced {
            path: rel_path.to_owned(),
            reasons: cls.reasons,
        });
    }

    Ok((kind, text, actual_base_hash))
}

fn parse_and_validate_atom(
    data_dir: &Path,
    rel_path: &str,
    line: usize,
    raw_atom: &str,
) -> Result<Atom, ConfigUiRpcError> {
    let trimmed = raw_atom.trim();
    if trimmed.is_empty() {
        return Err(single_invalid_error(
            rel_path,
            line,
            "atom.invalid",
            BTreeMap::from([("reason".to_owned(), "atom must be non-empty".to_owned())]),
        ));
    }
    let atom = Atom::parse_at(Path::new(rel_path), line, trimmed).map_err(|err| {
        single_invalid_error(
            rel_path,
            line,
            "atom.invalid",
            BTreeMap::from([
                ("atom".to_owned(), trimmed.to_owned()),
                ("reason".to_owned(), err.to_string()),
            ]),
        )
    })?;

    if let Some(repo) = &atom.repository {
        if let Ok(repos_path) = resolve_safe_path(data_dir, REPOS_CONF_REL_PATH) {
            if repos_path.is_file() {
                if let Ok(doc) = ReposConfDocument::load(&repos_path) {
                    if !doc.repository_sections().is_empty() && !doc.contains_repo(repo.as_str()) {
                        return Err(single_invalid_error(
                            rel_path,
                            line,
                            "atom.unknown_repo",
                            BTreeMap::from([
                                ("atom".to_owned(), trimmed.to_owned()),
                                ("repo".to_owned(), repo.as_str().to_owned()),
                            ]),
                        ));
                    }
                }
            }
        }
    }

    Ok(atom)
}

fn single_invalid_error(
    rel_path: &str,
    line: usize,
    message_i18n: &str,
    args: BTreeMap<String, String>,
) -> ConfigUiRpcError {
    let line = line.max(1);
    ConfigUiRpcError::Invalid {
        path: rel_path.to_owned(),
        diagnostics: vec![ConfigDiagnostic::error(
            line,
            1,
            line,
            1,
            message_i18n,
            args,
        )],
    }
}

fn validate_format_and_commit(
    data_dir: &Path,
    rel_path: &str,
    kind: ConfigFileKind,
    candidate_text: &str,
) -> Result<(ConfigMode, String, String), ConfigUiRpcError> {
    let out =
        validate_and_format_for_save(kind, Path::new(rel_path), candidate_text).map_err(|err| {
            ConfigUiRpcError::Invalid {
                path: rel_path.to_owned(),
                diagnostics: err.diagnostics,
            }
        })?;
    atomic_write_safe(data_dir, rel_path, &out.formatted)?;
    Ok((out.mode, out.base_hash, out.formatted))
}

fn atom_entry_json(entry: &getter_storage::text_state::WorldEntry) -> Value {
    json!({
        "kind": "atom",
        "line": entry.line,
        "atom": entry.atom.to_string(),
        "raw": entry.raw_atom,
        "package_id": entry.atom.package_id.to_string(),
        "repository": entry.atom.repository.as_ref().map(|r| r.as_str()),
        "version_op": (!entry.atom.op.prefix().is_empty()).then_some(entry.atom.op.prefix()),
        "version": entry.atom.version,
        "tags": entry.tags(),
        "favorite": entry.is_favorite(),
        "note": entry.note_text(),
        "notes": entry.notes(),
        "pin_version": entry.pin_version(),
    })
}

fn keyword_action_string(action: &KeywordAction) -> String {
    action.to_string()
}

fn use_action_string(action: &UseAction) -> String {
    action.to_string()
}

/// Lists structured entries in file order with line numbers, tags, notes,
/// `# pin-version:`, and the file's classified `mode`.
pub fn config_list_entries(
    data_dir: &Path,
    raw_file: &str,
) -> Result<ListEntriesResponse, ConfigUiRpcError> {
    let rel = resolve_logical_file_path(raw_file)?;
    let full_path = resolve_safe_path(data_dir, &rel)?;
    let env_lookup = load_referenced_env_names(data_dir);
    let cls = classify_single_path(&full_path, &rel, &env_lookup)?;
    let (bytes_opt, base_hash) = read_existing_bytes_and_hash(&full_path, &rel)?;

    let mut reasons: Vec<Value> = cls
        .reasons
        .iter()
        .filter_map(|r| serde_json::to_value(r).ok())
        .collect();

    if !cls.exists || bytes_opt.is_none() {
        return Ok(ListEntriesResponse {
            file: short_logical_name(&rel),
            path: rel,
            kind: cls.kind,
            mode: cls.mode,
            exists: false,
            readonly: cls.readonly,
            base_hash,
            entries: Vec::new(),
            set_annotations: None,
            reasons,
        });
    }

    let text = String::from_utf8(bytes_opt.unwrap())
        .map_err(|_| ConfigUiRpcError::InvalidUtf8 { path: rel.clone() })?;
    let path_obj = Path::new(&rel);
    let mut entries = Vec::new();
    let mut set_annotations = None;

    let parse_err = match cls.kind {
        ConfigFileKind::PackageMask | ConfigFileKind::PackageUnmask => {
            match AtomListDocument::parse(path_obj, &text) {
                Ok(doc) => {
                    for entry in doc.entries() {
                        entries.push(json!({
                            "line": entry.line,
                            "atom": entry.atom.to_string(),
                            "raw": entry.raw,
                            "package_id": entry.atom.package_id.to_string(),
                            "repository": entry.atom.repository.as_ref().map(|r| r.as_str()),
                            "version_op": (!entry.atom.op.prefix().is_empty()).then_some(entry.atom.op.prefix()),
                            "version": entry.atom.version,
                        }));
                    }
                    None
                }
                Err(err) => Some(err.to_string()),
            }
        }
        ConfigFileKind::PackageAcceptKeywords => {
            match AcceptKeywordsDocument::parse(path_obj, &text) {
                Ok(doc) => {
                    for entry in doc.entries() {
                        let actions: Vec<String> =
                            entry.actions.iter().map(keyword_action_string).collect();
                        entries.push(json!({
                            "line": entry.line,
                            "atom": entry.atom.to_string(),
                            "raw": entry.raw,
                            "actions": actions,
                        }));
                    }
                    None
                }
                Err(err) => Some(err.to_string()),
            }
        }
        ConfigFileKind::PackageUse => match PackageUseDocument::parse(path_obj, &text) {
            Ok(doc) => {
                for entry in doc.entries() {
                    let actions: Vec<String> =
                        entry.actions.iter().map(use_action_string).collect();
                    entries.push(json!({
                        "line": entry.line,
                        "atom": entry.atom.to_string(),
                        "raw": entry.raw,
                        "actions": actions,
                    }));
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        ConfigFileKind::PackageLicense => match PackageLicenseDocument::parse(path_obj, &text) {
            Ok(doc) => {
                for entry in doc.entries() {
                    let actions: Vec<String> =
                        entry.actions.iter().map(|a| format!("{a:?}")).collect();
                    entries.push(json!({
                        "line": entry.line,
                        "atom": entry.atom.to_string(),
                        "raw": entry.raw,
                        "actions": actions,
                    }));
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        ConfigFileKind::PackageEnv => match PackageEnvDocument::parse(path_obj, &text) {
            Ok(doc) => {
                for entry in doc.entries() {
                    entries.push(json!({
                        "line": entry.line,
                        "atom": entry.atom.to_string(),
                        "raw": entry.raw,
                        "env_names": entry.env_names,
                    }));
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        ConfigFileKind::Mirrors => match MirrorsDocument::parse(path_obj, &text) {
            Ok(doc) => {
                for entry in doc.entries() {
                    entries.push(json!({
                        "line": entry.line,
                        "group": entry.group,
                        "uris": entry.uris,
                        "raw": entry.raw,
                    }));
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        ConfigFileKind::ReposConf => match ReposConfDocument::parse(path_obj, &text) {
            Ok(doc) => {
                for section in doc
                    .section("DEFAULT")
                    .into_iter()
                    .chain(doc.repository_sections())
                {
                    entries.push(json!({
                        "line": section.line,
                        "section": section.name,
                        "is_default": section.is_default(),
                        "is_autogen_target": section.is_autogen_target,
                        "priority": section.explicit_priority().map(|p| p.value()),
                        "effective_priority": section.effective_priority().value(),
                        "attributes": section.attributes,
                    }));
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        ConfigFileKind::Permissions => {
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let valid = validate_permission_id(trimmed).is_ok();
                entries.push(json!({
                    "line": idx + 1,
                    "permission_id": trimmed,
                    "raw": line,
                    "valid": valid,
                }));
            }
            None
        }
        ConfigFileKind::World => match WorldDocument::parse(path_obj, &text) {
            Ok(doc) => {
                for entry in doc.entries() {
                    entries.push(atom_entry_json(entry));
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        ConfigFileKind::WorldSets => match WorldSetsDocument::parse(path_obj, &text) {
            Ok(doc) => {
                let mut seen_sets = Vec::new();
                for (idx, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if let Some(set_name) = trimmed.strip_prefix('@') {
                        if doc.contains(set_name) {
                            seen_sets.push(set_name.to_owned());
                            entries.push(json!({
                                "line": idx + 1,
                                "set": set_name,
                                "raw": trimmed,
                            }));
                        }
                    }
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        ConfigFileKind::Set => match SetDocument::parse(path_obj, &text) {
            Ok(doc) => {
                if !doc.set_annotations.tags.is_empty() || !doc.set_annotations.notes.is_empty() {
                    set_annotations = Some(json!({
                        "tags": doc.set_annotations.tags,
                        "note": doc.set_annotations.note_text(),
                        "notes": doc.set_annotations.notes,
                    }));
                }
                for entry in doc.entries() {
                    match entry {
                        SetEntry::Atom(atom_entry) => {
                            entries.push(atom_entry_json(atom_entry));
                        }
                        SetEntry::IncludeSet { name, raw, line } => {
                            entries.push(json!({
                                "kind": "set",
                                "line": line,
                                "set": name,
                                "raw": raw,
                            }));
                        }
                    }
                }
                None
            }
            Err(err) => Some(err.to_string()),
        },
        other => {
            return Err(ConfigUiRpcError::UnsupportedPath {
                path: rel,
                message: format!(
                    "config.list_entries does not support file kind '{}'",
                    other.as_str()
                ),
            });
        }
    };

    if let Some(reason) = parse_err {
        reasons.push(json!({
            "line": 1,
            "column": 1,
            "message_i18n": "config.parse_error",
            "args": { "reason": reason },
        }));
    }

    Ok(ListEntriesResponse {
        file: short_logical_name(&rel),
        path: rel,
        kind: cls.kind,
        mode: cls.mode,
        exists: true,
        readonly: cls.readonly,
        base_hash,
        entries,
        set_annotations,
        reasons,
    })
}

/// Appends an atom to `package.mask`, `package.unmask`, `world`, or `sets/<name>`
/// without sorting, preserving comments and annotations.
pub fn atom_add(
    data_dir: &Path,
    raw_file: &str,
    raw_atom: &str,
    expected_base_hash: &str,
) -> Result<AtomAddResponse, ConfigUiRpcError> {
    let rel = resolve_logical_file_path(raw_file)?;
    atom_add_at_rel(data_dir, &rel, raw_atom, expected_base_hash, None)
}

fn atom_add_at_rel(
    data_dir: &Path,
    rel: &str,
    raw_atom: &str,
    expected_base_hash: &str,
    set_name: Option<String>,
) -> Result<AtomAddResponse, ConfigUiRpcError> {
    let (kind, text, _) = ensure_text_state_editable_and_hash(data_dir, rel, expected_base_hash)?;
    if !matches!(
        kind,
        ConfigFileKind::PackageMask
            | ConfigFileKind::PackageUnmask
            | ConfigFileKind::World
            | ConfigFileKind::Set
    ) {
        return Err(ConfigUiRpcError::UnsupportedPath {
            path: rel.to_owned(),
            message: format!("atom.add does not support file kind '{}'", kind.as_str()),
        });
    }

    let atom = parse_and_validate_atom(data_dir, rel, 1, raw_atom)?;
    let atom_text = atom.to_string();
    let path_obj = Path::new(rel);

    let candidate = match kind {
        ConfigFileKind::PackageMask | ConfigFileKind::PackageUnmask => {
            let mut doc = AtomListDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    rel,
                    1,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            doc.push_atom(atom);
            doc.to_text()
        }
        ConfigFileKind::World => {
            let mut doc = WorldDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    rel,
                    1,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            doc.push_entry(atom, Default::default());
            doc.to_text()
        }
        ConfigFileKind::Set => {
            let mut doc = SetDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    rel,
                    1,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            doc.push_atom(atom, Default::default());
            doc.to_text()
        }
        _ => unreachable!(),
    };

    let (mode, base_hash, formatted) = validate_format_and_commit(data_dir, rel, kind, &candidate)?;
    let lines: Vec<&str> = formatted.lines().collect();
    let line = lines
        .iter()
        .enumerate()
        .rev()
        .find(|(_, l)| l.trim() == atom_text)
        .map_or(lines.len().max(1), |(i, _)| i + 1);

    Ok(AtomAddResponse {
        file: short_logical_name(rel),
        path: rel.to_owned(),
        mode,
        base_hash,
        atom: atom_text,
        line,
        set: set_name,
    })
}

/// Removes the exact entry at 1-based `line` matching `atom` (and for
/// `world` / `sets/*`, removes its contiguous structured comment block).
pub fn atom_remove(
    data_dir: &Path,
    raw_file: &str,
    raw_atom: &str,
    line: usize,
    expected_base_hash: &str,
) -> Result<AtomRemoveResponse, ConfigUiRpcError> {
    let rel = resolve_logical_file_path(raw_file)?;
    atom_remove_at_rel(data_dir, &rel, raw_atom, line, expected_base_hash, None)
}

fn atom_remove_at_rel(
    data_dir: &Path,
    rel: &str,
    raw_atom: &str,
    line: usize,
    expected_base_hash: &str,
    set_name: Option<String>,
) -> Result<AtomRemoveResponse, ConfigUiRpcError> {
    if line == 0 {
        return Err(ConfigUiRpcError::InvalidParams(
            "'line' must be a positive 1-based integer".to_owned(),
        ));
    }
    let (kind, text, _) = ensure_text_state_editable_and_hash(data_dir, rel, expected_base_hash)?;
    if !matches!(
        kind,
        ConfigFileKind::PackageMask
            | ConfigFileKind::PackageUnmask
            | ConfigFileKind::World
            | ConfigFileKind::Set
    ) {
        return Err(ConfigUiRpcError::UnsupportedPath {
            path: rel.to_owned(),
            message: format!("atom.remove does not support file kind '{}'", kind.as_str()),
        });
    }

    let trimmed_atom = raw_atom.trim();
    let parsed_atom = Atom::parse_at(Path::new(rel), line, trimmed_atom).ok();
    let path_obj = Path::new(rel);

    let (candidate, removed_atom) = match kind {
        ConfigFileKind::PackageMask | ConfigFileKind::PackageUnmask => {
            let doc = AtomListDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            let Some(entry) = doc.entries().into_iter().find(|e| e.line == line) else {
                return Err(single_invalid_error(
                    rel,
                    line,
                    "atom.not_found_at_line",
                    BTreeMap::from([
                        ("atom".to_owned(), trimmed_atom.to_owned()),
                        ("line".to_owned(), line.to_string()),
                    ]),
                ));
            };
            let matches = entry.raw.trim() == trimmed_atom
                || parsed_atom.as_ref().is_some_and(|a| &entry.atom == a);
            if !matches {
                return Err(single_invalid_error(
                    rel,
                    line,
                    "atom.line_mismatch",
                    BTreeMap::from([
                        ("expected".to_owned(), trimmed_atom.to_owned()),
                        ("actual".to_owned(), entry.raw.clone()),
                        ("line".to_owned(), line.to_string()),
                    ]),
                ));
            }
            let removed = entry.raw.clone();
            let lines: Vec<&str> = text
                .lines()
                .enumerate()
                .filter_map(|(i, l)| (i + 1 != line).then_some(l))
                .collect();
            let out = if lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", lines.join("\n"))
            };
            (out, removed)
        }
        ConfigFileKind::World => {
            let mut doc = WorldDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            let Some((idx, entry)) = doc
                .entries()
                .into_iter()
                .enumerate()
                .find(|(_, e)| e.line == line)
            else {
                return Err(single_invalid_error(
                    rel,
                    line,
                    "atom.not_found_at_line",
                    BTreeMap::from([
                        ("atom".to_owned(), trimmed_atom.to_owned()),
                        ("line".to_owned(), line.to_string()),
                    ]),
                ));
            };
            let matches = entry.raw_atom.trim() == trimmed_atom
                || parsed_atom.as_ref().is_some_and(|a| &entry.atom == a);
            if !matches {
                return Err(single_invalid_error(
                    rel,
                    line,
                    "atom.line_mismatch",
                    BTreeMap::from([
                        ("expected".to_owned(), trimmed_atom.to_owned()),
                        ("actual".to_owned(), entry.raw_atom.clone()),
                        ("line".to_owned(), line.to_string()),
                    ]),
                ));
            }
            let removed = doc
                .remove_entry(idx)
                .map_err(|err| {
                    single_invalid_error(
                        rel,
                        line,
                        "config.parse_error",
                        BTreeMap::from([("reason".to_owned(), err.to_string())]),
                    )
                })?
                .raw_atom;
            (doc.to_text(), removed)
        }
        ConfigFileKind::Set => {
            let mut doc = SetDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            let Some(entry) = doc.entries().into_iter().find_map(|e| match e {
                SetEntry::Atom(a) if a.line == line => Some(a),
                _ => None,
            }) else {
                return Err(single_invalid_error(
                    rel,
                    line,
                    "atom.not_found_at_line",
                    BTreeMap::from([
                        ("atom".to_owned(), trimmed_atom.to_owned()),
                        ("line".to_owned(), line.to_string()),
                    ]),
                ));
            };
            let matches = entry.raw_atom.trim() == trimmed_atom
                || parsed_atom.as_ref().is_some_and(|a| &entry.atom == a);
            if !matches {
                return Err(single_invalid_error(
                    rel,
                    line,
                    "atom.line_mismatch",
                    BTreeMap::from([
                        ("expected".to_owned(), trimmed_atom.to_owned()),
                        ("actual".to_owned(), entry.raw_atom.clone()),
                        ("line".to_owned(), line.to_string()),
                    ]),
                ));
            }
            let removed = entry.raw_atom.clone();
            doc.remove_matching_atoms(|e| e.line == line);
            (doc.to_text(), removed)
        }
        _ => unreachable!(),
    };

    let (mode, base_hash, _) = validate_format_and_commit(data_dir, rel, kind, &candidate)?;
    Ok(AtomRemoveResponse {
        file: short_logical_name(rel),
        path: rel.to_owned(),
        mode,
        base_hash,
        removed_atom,
        removed_line: line,
        set: set_name,
    })
}

/// Appends an atom to `etc/portage/sets/<set>` (creating the file with no
/// header if missing).
pub fn sets_add(
    data_dir: &Path,
    raw_set: &str,
    raw_atom: &str,
    expected_base_hash: &str,
) -> Result<AtomAddResponse, ConfigUiRpcError> {
    let set_name = validate_rpc_set_name(raw_set)?;
    let rel = format!("{SETS_DIR_REL_PREFIX}{set_name}");
    atom_add_at_rel(data_dir, &rel, raw_atom, expected_base_hash, Some(set_name))
}

/// Removes an atom entry at 1-based `line` from `etc/portage/sets/<set>`.
pub fn sets_remove(
    data_dir: &Path,
    raw_set: &str,
    raw_atom: &str,
    line: usize,
    expected_base_hash: &str,
) -> Result<AtomRemoveResponse, ConfigUiRpcError> {
    let set_name = validate_rpc_set_name(raw_set)?;
    let rel = format!("{SETS_DIR_REL_PREFIX}{set_name}");
    atom_remove_at_rel(
        data_dir,
        &rel,
        raw_atom,
        line,
        expected_base_hash,
        Some(set_name),
    )
}

/// Adds an `@<set>` line to `var/lib/portage/world_sets`.
pub fn world_sets_add(
    data_dir: &Path,
    raw_set: &str,
    expected_base_hash: &str,
) -> Result<WorldSetEditResponse, ConfigUiRpcError> {
    let set_name = validate_rpc_set_name(raw_set)?;
    let (kind, text, _) =
        ensure_text_state_editable_and_hash(data_dir, WORLD_SETS_REL_PATH, expected_base_hash)?;
    let mut doc =
        WorldSetsDocument::parse(Path::new(WORLD_SETS_REL_PATH), &text).map_err(|err| {
            single_invalid_error(
                WORLD_SETS_REL_PATH,
                1,
                "config.parse_error",
                BTreeMap::from([("reason".to_owned(), err.to_string())]),
            )
        })?;
    let existed = doc.contains(&set_name);
    if !existed {
        doc.add_set(&set_name).map_err(|err| {
            single_invalid_error(
                WORLD_SETS_REL_PATH,
                1,
                "set.invalid_name",
                BTreeMap::from([
                    ("set".to_owned(), set_name.clone()),
                    ("reason".to_owned(), err.to_string()),
                ]),
            )
        })?;
    }
    let candidate = doc.to_text();
    let (mode, base_hash) = if existed {
        (ConfigMode::Simple, sha256_hex(text.as_bytes()))
    } else {
        let (mode, hash, _) =
            validate_format_and_commit(data_dir, WORLD_SETS_REL_PATH, kind, &candidate)?;
        (mode, hash)
    };
    Ok(WorldSetEditResponse {
        file: "world_sets".to_owned(),
        path: WORLD_SETS_REL_PATH.to_owned(),
        set: set_name,
        mode,
        base_hash,
        changed: !existed,
    })
}

/// Removes an `@<set>` line from `var/lib/portage/world_sets`.
pub fn world_sets_remove(
    data_dir: &Path,
    raw_set: &str,
    expected_base_hash: &str,
) -> Result<WorldSetEditResponse, ConfigUiRpcError> {
    let set_name = validate_rpc_set_name(raw_set)?;
    let (kind, text, _) =
        ensure_text_state_editable_and_hash(data_dir, WORLD_SETS_REL_PATH, expected_base_hash)?;
    let mut doc =
        WorldSetsDocument::parse(Path::new(WORLD_SETS_REL_PATH), &text).map_err(|err| {
            single_invalid_error(
                WORLD_SETS_REL_PATH,
                1,
                "config.parse_error",
                BTreeMap::from([("reason".to_owned(), err.to_string())]),
            )
        })?;
    let existed = doc.contains(&set_name);
    let (mode, base_hash) = if existed {
        doc.remove_set(&set_name);
        let candidate = doc.to_text();
        let (mode, hash, _) =
            validate_format_and_commit(data_dir, WORLD_SETS_REL_PATH, kind, &candidate)?;
        (mode, hash)
    } else {
        (ConfigMode::Simple, sha256_hex(text.as_bytes()))
    };
    Ok(WorldSetEditResponse {
        file: "world_sets".to_owned(),
        path: WORLD_SETS_REL_PATH.to_owned(),
        set: set_name,
        mode,
        base_hash,
        changed: existed,
    })
}

/// Rewrites only the `# tags:` line above the atom at 1-based `line` in
/// `world` or `sets/<name>`, preserving `# note:` and **T7** `# pin-version:`.
pub fn tags_set(
    data_dir: &Path,
    raw_file: &str,
    line: usize,
    raw_tags: &[String],
    expected_base_hash: &str,
) -> Result<TagsSetResponse, ConfigUiRpcError> {
    if line == 0 {
        return Err(ConfigUiRpcError::InvalidParams(
            "'line' must be a positive 1-based integer".to_owned(),
        ));
    }
    let rel = resolve_logical_file_path(raw_file)?;
    let (kind, text, _) = ensure_text_state_editable_and_hash(data_dir, &rel, expected_base_hash)?;
    if !matches!(kind, ConfigFileKind::World | ConfigFileKind::Set) {
        return Err(ConfigUiRpcError::UnsupportedPath {
            path: rel,
            message: format!("tags.set does not support file kind '{}'", kind.as_str()),
        });
    }

    let path_obj = Path::new(&rel);
    let mut tags = Vec::with_capacity(raw_tags.len());
    for raw in raw_tags {
        let token = raw.trim();
        validate_tag_token(path_obj, line, token).map_err(|err| {
            single_invalid_error(
                &rel,
                line,
                "tag.invalid",
                BTreeMap::from([
                    ("tag".to_owned(), token.to_owned()),
                    ("reason".to_owned(), err.to_string()),
                ]),
            )
        })?;
        if !tags.iter().any(|existing: &String| existing == token) {
            tags.push(token.to_owned());
        }
    }

    let candidate = match kind {
        ConfigFileKind::World => {
            let mut doc = WorldDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            let Some((idx, _)) = doc
                .entries()
                .into_iter()
                .enumerate()
                .find(|(_, e)| e.line == line)
            else {
                return Err(single_invalid_error(
                    &rel,
                    line,
                    "entry.not_found_at_line",
                    BTreeMap::from([("line".to_owned(), line.to_string())]),
                ));
            };
            doc.set_tags(idx, tags.clone()).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "tag.invalid",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            doc.to_text()
        }
        ConfigFileKind::Set => {
            let mut doc = SetDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            let Some((idx, existing_ann)) =
                doc.entries()
                    .into_iter()
                    .enumerate()
                    .find_map(|(i, e)| match e {
                        SetEntry::Atom(a) if a.line == line => Some((i, a.annotations.clone())),
                        _ => None,
                    })
            else {
                return Err(single_invalid_error(
                    &rel,
                    line,
                    "entry.not_found_at_line",
                    BTreeMap::from([("line".to_owned(), line.to_string())]),
                ));
            };
            let mut updated = existing_ann;
            updated.tags = tags.clone();
            updated.rebuild_raw_lines();
            doc.set_atom_annotations(idx, updated).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "tag.invalid",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            doc.to_text()
        }
        _ => unreachable!(),
    };

    let (mode, base_hash, _) = validate_format_and_commit(data_dir, &rel, kind, &candidate)?;
    Ok(TagsSetResponse {
        file: short_logical_name(&rel),
        path: rel,
        line,
        tags,
        mode,
        base_hash,
    })
}

/// Rewrites only the contiguous `# note:` lines above the atom at 1-based
/// `line` in `world` or `sets/<name>`. Empty text clears `# note:` lines
/// while preserving `# tags:` and **T7** `# pin-version:`.
pub fn notes_set(
    data_dir: &Path,
    raw_file: &str,
    line: usize,
    raw_text: &str,
    expected_base_hash: &str,
) -> Result<NotesSetResponse, ConfigUiRpcError> {
    if line == 0 {
        return Err(ConfigUiRpcError::InvalidParams(
            "'line' must be a positive 1-based integer".to_owned(),
        ));
    }
    let rel = resolve_logical_file_path(raw_file)?;
    let (kind, text, _) = ensure_text_state_editable_and_hash(data_dir, &rel, expected_base_hash)?;
    if !matches!(kind, ConfigFileKind::World | ConfigFileKind::Set) {
        return Err(ConfigUiRpcError::UnsupportedPath {
            path: rel,
            message: format!("notes.set does not support file kind '{}'", kind.as_str()),
        });
    }

    let normalized_text = raw_text.replace("\r\n", "\n");
    let note_opt = if normalized_text.trim().is_empty() {
        None
    } else {
        Some(normalized_text.as_str())
    };
    let notes: Vec<String> = match note_opt {
        Some(t) => t.split('\n').map(str::to_owned).collect(),
        None => Vec::new(),
    };

    let path_obj = Path::new(&rel);
    let (candidate, target_idx) = match kind {
        ConfigFileKind::World => {
            let mut doc = WorldDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            let Some((idx, _)) = doc
                .entries()
                .into_iter()
                .enumerate()
                .find(|(_, e)| e.line == line)
            else {
                return Err(single_invalid_error(
                    &rel,
                    line,
                    "entry.not_found_at_line",
                    BTreeMap::from([("line".to_owned(), line.to_string())]),
                ));
            };
            doc.set_note(idx, note_opt).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            (doc.to_text(), idx)
        }
        ConfigFileKind::Set => {
            let mut doc = SetDocument::parse(path_obj, &text).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            let Some((idx, _)) = doc
                .entries()
                .into_iter()
                .enumerate()
                .find_map(|(i, e)| match e {
                    SetEntry::Atom(a) if a.line == line => Some((i, ())),
                    _ => None,
                })
            else {
                return Err(single_invalid_error(
                    &rel,
                    line,
                    "entry.not_found_at_line",
                    BTreeMap::from([("line".to_owned(), line.to_string())]),
                ));
            };
            doc.set_atom_note(idx, note_opt).map_err(|err| {
                single_invalid_error(
                    &rel,
                    line,
                    "config.parse_error",
                    BTreeMap::from([("reason".to_owned(), err.to_string())]),
                )
            })?;
            (doc.to_text(), idx)
        }
        _ => unreachable!(),
    };

    let (mode, base_hash, formatted) =
        validate_format_and_commit(data_dir, &rel, kind, &candidate)?;
    let updated_line = match kind {
        ConfigFileKind::World => WorldDocument::parse(path_obj, &formatted)
            .ok()
            .and_then(|d| d.entries().get(target_idx).map(|e| e.line))
            .unwrap_or(line),
        ConfigFileKind::Set => SetDocument::parse(path_obj, &formatted)
            .ok()
            .and_then(|d| match d.entries().get(target_idx) {
                Some(SetEntry::Atom(a)) => Some(a.line),
                _ => None,
            })
            .unwrap_or(line),
        _ => line,
    };
    Ok(NotesSetResponse {
        file: short_logical_name(&rel),
        path: rel,
        line: updated_line,
        text: note_opt.unwrap_or("").to_owned(),
        notes,
        mode,
        base_hash,
    })
}

/// Parses `line` parameter as a positive 1-based integer.
pub(crate) fn require_line_param(params: &Value) -> Result<usize, ConfigUiRpcError> {
    params
        .get("line")
        .and_then(Value::as_u64)
        .filter(|&n| n >= 1)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| {
            ConfigUiRpcError::InvalidParams("'line' must be a positive 1-based integer".to_owned())
        })
}

pub(crate) fn require_string_array_param(
    params: &Value,
    key: &str,
) -> Result<Vec<String>, ConfigUiRpcError> {
    let arr = params
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| ConfigUiRpcError::InvalidParams(format!("'{key}' array is required")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(ConfigUiRpcError::InvalidParams(format!(
                "'{key}' entries must be strings"
            )));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

pub(crate) fn dispatch_entries_rpc(
    data_dir: &Path,
    method: &str,
    params: &Value,
) -> Option<Result<Value, ConfigUiRpcError>> {
    match method {
        "config.list_entries" => Some(
            require_string_param(params, "file")
                .and_then(|file| config_list_entries(data_dir, &file))
                .and_then(|resp| {
                    serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                        path: String::new(),
                        message: e.to_string(),
                    })
                }),
        ),
        "atom.add" => Some((|| {
            let file = require_string_param(params, "file")?;
            let atom = require_string_param(params, "atom")?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = atom_add(data_dir, &file, &atom, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: file,
                message: e.to_string(),
            })
        })()),
        "atom.remove" => Some((|| {
            let file = require_string_param(params, "file")?;
            let atom = require_string_param(params, "atom")?;
            let line = require_line_param(params)?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = atom_remove(data_dir, &file, &atom, line, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: file,
                message: e.to_string(),
            })
        })()),
        "sets.add" => Some((|| {
            let set = require_string_param(params, "set")?;
            let atom = require_string_param(params, "atom")?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = sets_add(data_dir, &set, &atom, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: set,
                message: e.to_string(),
            })
        })()),
        "sets.remove" => Some((|| {
            let set = require_string_param(params, "set")?;
            let atom = require_string_param(params, "atom")?;
            let line = require_line_param(params)?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = sets_remove(data_dir, &set, &atom, line, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: set,
                message: e.to_string(),
            })
        })()),
        "world_sets.add" => Some((|| {
            let set = require_string_param(params, "set")?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = world_sets_add(data_dir, &set, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: set,
                message: e.to_string(),
            })
        })()),
        "world_sets.remove" => Some((|| {
            let set = require_string_param(params, "set")?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = world_sets_remove(data_dir, &set, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: set,
                message: e.to_string(),
            })
        })()),
        "tags.set" => Some((|| {
            let file = require_string_param(params, "file")?;
            let line = require_line_param(params)?;
            let tags = require_string_array_param(params, "tags")?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = tags_set(data_dir, &file, line, &tags, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: file,
                message: e.to_string(),
            })
        })()),
        "notes.set" => Some((|| {
            let file = require_string_param(params, "file")?;
            let line = require_line_param(params)?;
            let text = require_string_param(params, "text")?;
            let base_hash = require_string_param(params, "base_hash")?;
            let resp = notes_set(data_dir, &file, line, &text, &base_hash)?;
            serde_json::to_value(resp).map_err(|e| ConfigUiRpcError::Io {
                path: file,
                message: e.to_string(),
            })
        })()),
        _ => None,
    }
}
