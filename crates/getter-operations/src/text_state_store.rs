//! Authoritative Portage-style plain-text state store for `getter-operations`.
//!
//! All user configuration and tracked-package state is read from and written to
//! the Portage layout under `{data-dir}/etc/portage` and
//! `{data-dir}/var/lib/portage` under `ConfigLock` using `atomic_write`:
//! - Repositories, priorities, and `# getter-autogen-target` -> `repos.conf`
//!   (file or drop-in directory; mutations on stacked directories target a
//!   single file without flattening other drop-ins).
//! - Tracked packages, `favorite`, `# pin-version:`, `@disabled`, `@autogen` ->
//!   `world`, `world_sets`, `sets/disabled`, `sets/autogen`.
//! - `# pin-version:` is never read from or written to `package.mask` (T7).
//! - `repo/metadata.jsonc` is consulted at most once during the initial
//!   migration (before `var/lib/getter/migrations/text-state-v1` exists).

use crate::autogen::AutogenOperationError;
use crate::legacy_room::UnresolvedBindings;
use getter_core::repository::{
    default_repository_priority, DEFAULT_GENERATED_REPOSITORY_ALIAS, PACKAGE_METADATA_FILE,
    REPOSITORY_ROOT_METADATA_FILE, REPOSITORY_ROOT_METADATA_VERSION, REPO_API_VERSION_V1,
};
use getter_core::{PackageId, RepositoryId, RepositoryPriority};
use getter_storage::text_state::{
    atomic_write, default_priority_for_alias, migrate_autogen_transaction_commits,
    migrate_main_db_to_text_state, text_state_stamp_path, AnnotationBlock, Atom, ConfigLock,
    MigrationError, MigrationOptions, MigrationOutcome, ReposConfDocument, SetDocument, SetEntry,
    TextStateError, TextStateLayout, WorldDocument, WorldEntry, WorldSetsDocument,
    AUTOGEN_SET_NAME, DISABLED_SET_NAME, FAVORITE_TAG,
};
use getter_storage::{
    MainDb, StoredPackageResolution, StoredRepository, StoredTrackedPackage, TrackedPackageUpsert,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Dedicated drop-in file created/updated for new sections or autogen target
/// overrides when `etc/portage/repos.conf` is a directory.
pub const REPOS_CONF_DROP_IN_FILE: &str = "99-getter.conf";

/// Repository entry projected from `etc/portage/repos.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredRepository {
    pub id: RepositoryId,
    pub name: String,
    pub priority: RepositoryPriority,
    pub api_version: String,
    pub path: Option<String>,
    pub revision: Option<String>,
}

impl From<ConfiguredRepository> for StoredRepository {
    fn from(repo: ConfiguredRepository) -> Self {
        Self {
            id: repo.id,
            name: repo.name,
            priority: repo.priority,
            api_version: repo.api_version,
            path: repo.path,
            revision: repo.revision,
        }
    }
}

/// Canonical text-state layout for `data_dir`.
pub fn layout(data_dir: &Path) -> TextStateLayout {
    TextStateLayout::new(data_dir)
}

#[derive(Debug, Deserialize)]
struct LegacyRootMetadata {
    version: u32,
    #[serde(default)]
    generated_repository: Option<String>,
    #[serde(default)]
    priority: BTreeMap<String, i32>,
}

fn load_legacy_root_metadata(
    data_dir: &Path,
) -> Result<Option<LegacyRootMetadata>, MigrationError> {
    let path = layout(data_dir)
        .repo_root
        .join(REPOSITORY_ROOT_METADATA_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(&path).map_err(|source| TextStateError::Read {
        path: path.clone(),
        source,
    })?;
    let raw: LegacyRootMetadata =
        serde_json::from_reader(json_comments::StripComments::new(bytes.as_slice()))?;
    if raw.version != REPOSITORY_ROOT_METADATA_VERSION {
        return Err(MigrationError::TextState(TextStateError::Parse {
            path,
            line: 1,
            reason: format!(
                "unsupported legacy repository metadata version {} (expected {})",
                raw.version, REPOSITORY_ROOT_METADATA_VERSION
            ),
        }));
    }
    Ok(Some(raw))
}

/// Runs the one-time `main.db` -> text-state migration (if the
/// `text-state-v1` stamp does not yet exist) and ensures any legacy SQL
/// `autogen_transaction_commits` rows for existing autogen repo directories
/// are stamped as `.autogen-transaction-*/COMMITTED`.
///
/// `repo/metadata.jsonc` is read only when the migration stamp does not exist
/// and `read_legacy_metadata` is `true`. After migration completes,
/// `repos.conf` is the sole authority for repository priorities and the
/// autogen target.
pub fn run_startup_migration(
    data_dir: &Path,
    db: &MainDb,
    read_legacy_metadata: bool,
) -> Result<MigrationOutcome, MigrationError> {
    let state_layout = layout(data_dir);
    let stamp_exists = text_state_stamp_path(&state_layout).exists();

    let mut deferred_custom_autogen: Option<(RepositoryId, PathBuf, RepositoryPriority)> = None;
    let outcome = if stamp_exists {
        migrate_main_db_to_text_state(db, &state_layout, &MigrationOptions::default())?
    } else {
        let mut options = MigrationOptions::default();
        if read_legacy_metadata {
            if let Some(legacy) = load_legacy_root_metadata(data_dir)? {
                let repo_ids: BTreeSet<String> = db
                    .repositories()?
                    .into_iter()
                    .map(|r| r.id.to_string())
                    .collect();
                for (alias, prio) in &legacy.priority {
                    options
                        .explicit_repo_priorities
                        .insert(alias.clone(), RepositoryPriority::new(*prio));
                }
                if let Some(target_alias) = legacy.generated_repository {
                    if repo_ids.contains(&target_alias) {
                        options.autogen_target = Some(target_alias);
                    } else if let Ok(repo_id) = target_alias.parse::<RepositoryId>() {
                        let candidate_path = state_layout.repo_root.join(repo_id.as_str());
                        if candidate_path.is_dir() {
                            let prio = legacy
                                .priority
                                .get(repo_id.as_str())
                                .copied()
                                .map(RepositoryPriority::new)
                                .unwrap_or_else(|| default_repository_priority(repo_id.as_str()));
                            options.migration_notes.push(format!(
                                "legacy generated_repository '{target_alias}' exists on disk without a main.db row; added to repos.conf with # getter-autogen-target"
                            ));
                            deferred_custom_autogen = Some((repo_id, candidate_path, prio));
                        } else {
                            options.migration_notes.push(format!(
                                "legacy generated_repository '{target_alias}' was neither in main.db nor present on disk; skipped autogen target marker"
                            ));
                        }
                    }
                }
            }
        }
        migrate_main_db_to_text_state(db, &state_layout, &options)?
    };

    if let Some((repo_id, repo_path, prio)) = deferred_custom_autogen {
        upsert_repository(
            data_dir,
            &repo_id,
            Some(&repo_path),
            Some(prio),
            Some(false),
            true,
        )?;
    }

    // Ensure any existing autogen repository directories have COMMITTED stamps
    // for legacy SQL autogen_transaction_commits rows before recovery runs.
    let mut autogen_dirs = vec![state_layout
        .repo_root
        .join(DEFAULT_GENERATED_REPOSITORY_ALIAS)];
    if let Ok(doc) = ReposConfDocument::load(&state_layout.repos_conf) {
        let alias = doc.autogen_target_alias();
        let path = resolve_repo_path(
            data_dir,
            alias,
            doc.section(alias).and_then(|s| s.location()),
        );
        if !autogen_dirs.contains(&path) {
            autogen_dirs.push(path);
        }
    }
    for dir in autogen_dirs {
        if dir.is_dir() {
            migrate_autogen_transaction_commits(db, &dir)?;
        }
    }

    Ok(outcome)
}

/// Resolves a configured repository `location` from `repos.conf` against `data_dir`.
///
/// Relative paths (such as `repo/autogen`) are joined onto `data_dir`; missing or
/// blank locations default to `{data_dir}/repo/<alias>`.
pub fn resolve_repo_path(
    data_dir: &Path,
    alias: &str,
    configured_location: Option<&str>,
) -> PathBuf {
    let state_layout = layout(data_dir);
    let Some(raw) = configured_location.map(str::trim).filter(|v| !v.is_empty()) else {
        return state_layout.repo_root.join(alias);
    };
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        data_dir.join(path)
    }
}

/// Loads `etc/portage/repos.conf` (file or drop-in directory).
pub fn load_repos_conf(data_dir: &Path) -> Result<ReposConfDocument, TextStateError> {
    ReposConfDocument::load(layout(data_dir).repos_conf)
}

/// Returns all configured repositories from `etc/portage/repos.conf`, sorted
/// winner-first (higher priority first, then lexicographic alias tie-break).
pub fn list_repositories(data_dir: &Path) -> Result<Vec<ConfiguredRepository>, TextStateError> {
    let doc = load_repos_conf(data_dir)?;
    let ranked = doc.ranked_repositories();
    let mut repos = Vec::with_capacity(ranked.len());
    for (alias, priority) in ranked {
        let Ok(id) = alias.parse::<RepositoryId>() else {
            continue;
        };
        let section = doc.section(alias);
        let mut path = section.and_then(|section| section.location()).map(|raw| {
            let p = Path::new(raw);
            if p.is_absolute() {
                raw.to_owned()
            } else {
                data_dir.join(p).to_string_lossy().into_owned()
            }
        });
        if let Some(subdir) = section.and_then(|section| section.packages_subdir()) {
            // `packages-subdir` moves the package repository root below the
            // checkout location. Materialize the default `{data-dir}/repo/<alias>`
            // location when `location` is unset so every consumer of `path`
            // (loader, resolver, evaluator) sees the same package root.
            let base = path
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| layout(data_dir).repo_root.join(alias));
            if let Err(reason) = check_packages_subdir_symlinks(&base, subdir) {
                return Err(TextStateError::Validation {
                    path: layout(data_dir).repos_conf,
                    line: section.map(|section| section.line).unwrap_or(0),
                    reason: format!(
                        "unsafe packages-subdir '{subdir}' for repository '{alias}': {reason}"
                    ),
                });
            }
            path = Some(base.join(subdir).to_string_lossy().into_owned());
        }
        repos.push(ConfiguredRepository {
            id,
            name: alias.to_owned(),
            priority,
            api_version: REPO_API_VERSION_V1.to_owned(),
            path,
            revision: None,
        });
    }
    Ok(repos)
}

/// Resolves the active autogen target repository strictly from `repos.conf`
/// (never from legacy `repo/metadata.jsonc`).
pub fn generated_repository_config(
    data_dir: &Path,
) -> Result<(RepositoryId, PathBuf, RepositoryPriority), AutogenOperationError> {
    let state_layout = layout(data_dir);
    let doc = ReposConfDocument::load(&state_layout.repos_conf)
        .map_err(|error| AutogenOperationError::Repository(error.to_string()))?;
    let target_alias = doc.autogen_target_alias().to_owned();
    let repo_id: RepositoryId =
        target_alias
            .parse()
            .map_err(|error: getter_core::RepositoryIdError| {
                AutogenOperationError::Repository(error.to_string())
            })?;
    let target_path = resolve_repo_path(
        data_dir,
        &target_alias,
        doc.section(&target_alias)
            .and_then(|section| section.location()),
    );

    if target_alias != DEFAULT_GENERATED_REPOSITORY_ALIAS && !target_path.is_dir() {
        return Err(AutogenOperationError::MissingGeneratedRepository {
            alias: repo_id,
            path: target_path,
        });
    }
    let priority = doc
        .section(&target_alias)
        .map(|section| section.effective_priority())
        .unwrap_or_else(|| default_priority_for_alias(&target_alias));
    Ok((repo_id, target_path, priority))
}

fn drop_in_file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
}

fn select_repos_conf_target_file(
    state_layout: &TextStateLayout,
    merged: &ReposConfDocument,
    alias: &str,
    mark_autogen_target: bool,
) -> PathBuf {
    if !merged.is_directory() {
        return state_layout.repos_conf.clone();
    }
    let drop_in = state_layout.repos_conf.join(REPOS_CONF_DROP_IN_FILE);
    let owner = merged.section_source_file(alias).map(Path::to_path_buf);
    if mark_autogen_target {
        if let Some(marker_file) = merged.autogen_target_source_file() {
            if let Some(ref owner_path) = owner {
                if drop_in_file_name(owner_path) >= drop_in_file_name(marker_file) {
                    return owner_path.clone();
                }
            }
            if drop_in_file_name(&drop_in) >= drop_in_file_name(marker_file) {
                return drop_in;
            }
            return marker_file.to_path_buf();
        }
    }
    owner.unwrap_or(drop_in)
}

/// Inserts or updates a repository section in `etc/portage/repos.conf` under
/// `ConfigLock` using `atomic_write`.
///
/// When `repos.conf` is a directory (stacked drop-ins), only the single
/// target file (the owning file of `id`, or `99-getter.conf` for new sections
/// and overriding `# getter-autogen-target`) is parsed and rewritten; all other
/// drop-in files remain untouched.
pub fn upsert_repository(
    data_dir: &Path,
    id: &RepositoryId,
    location: Option<&Path>,
    priority: Option<RepositoryPriority>,
    auto_sync: Option<bool>,
    mark_autogen_target: bool,
) -> Result<(), TextStateError> {
    let state_layout = layout(data_dir);
    let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
    upsert_repository_locked(
        &state_layout,
        id,
        location,
        priority,
        auto_sync,
        mark_autogen_target,
    )
}

pub(crate) fn upsert_repository_locked(
    state_layout: &TextStateLayout,
    id: &RepositoryId,
    location: Option<&Path>,
    priority: Option<RepositoryPriority>,
    auto_sync: Option<bool>,
    mark_autogen_target: bool,
) -> Result<(), TextStateError> {
    let merged = ReposConfDocument::load(&state_layout.repos_conf)?;
    let alias = id.as_str();
    let target_file =
        select_repos_conf_target_file(state_layout, &merged, alias, mark_autogen_target);

    let mut target_doc = if target_file.is_file() {
        let content = fs::read_to_string(&target_file).map_err(|source| TextStateError::Read {
            path: target_file.clone(),
            source,
        })?;
        ReposConfDocument::parse(&target_file, &content)?
    } else {
        ReposConfDocument::empty(&target_file)
    };

    target_doc.ensure_section(alias)?;
    if let Some(loc) = location {
        let portable = loc
            .strip_prefix(&state_layout.root)
            .ok()
            .filter(|rel| {
                !rel.as_os_str().is_empty()
                    && !rel.components().any(|c| matches!(c, Component::ParentDir))
            })
            .map(|rel| {
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/")
            });
        let value = portable.unwrap_or_else(|| loc.to_string_lossy().into_owned());
        target_doc.set_attribute(alias, "location", &value)?;
    }
    if let Some(prio) = priority {
        target_doc.set_priority(alias, prio)?;
    }
    if let Some(sync) = auto_sync {
        target_doc.set_attribute(alias, "auto-sync", if sync { "yes" } else { "no" })?;
    }
    if mark_autogen_target {
        target_doc.set_autogen_target(alias)?;
    }

    atomic_write(&target_file, &target_doc.to_text())?;
    Ok(())
}

/// Rejects symlink escapes when a repository uses `packages-subdir`.
///
/// The repository `location` itself and every existing component of
/// `packages-subdir` below it must not be a symlink, so the package root
/// `<location>/<packages-subdir>` cannot resolve outside the checkout.
/// Missing components are not an error (the repository is simply not synced
/// or has no packages yet).
pub fn check_packages_subdir_symlinks(location: &Path, subdir: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(location) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "repository location '{}' must not be a symlink",
                location.display()
            ));
        }
    }
    let mut current = location.to_path_buf();
    for component in subdir.split('/').filter(|c| !c.is_empty()) {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "symlink component rejected at '{}'",
                    current.display()
                ));
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(())
}

/// Checks whether a package directory exists inside `repo_root` without
/// requiring the `lua` feature.
pub fn package_exists_in_repo_dir(repo_root: &Path, package_id: &PackageId) -> bool {
    let mut candidate = repo_root.to_path_buf();
    let pkg_text = package_id.to_string();
    for component in Path::new(&pkg_text).components() {
        match component {
            Component::Normal(part) => candidate.push(part),
            _ => return false,
        }
    }
    candidate.join(PACKAGE_METADATA_FILE).is_file()
}

pub(crate) fn resolve_package(
    data_dir: &Path,
    repos: &[ConfiguredRepository],
    unresolved: &UnresolvedBindings,
    atom: &Atom,
    autogen: bool,
) -> (Option<RepositoryId>, StoredPackageResolution) {
    let missing = (None, StoredPackageResolution::MissingPackageDefinition);
    let present = |repo: &ConfiguredRepository| {
        let root = repo
            .path
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| layout(data_dir).repo_root.join(repo.id.as_str()));
        package_exists_in_repo_dir(&root, &atom.package_id)
    };
    let repo = match &atom.repository {
        Some(bound) => {
            let Some(repo) = repos.iter().find(|r| &r.id == bound) else {
                return missing;
            };
            if unresolved.contains(&atom.package_id, bound) {
                return missing;
            }
            present(repo).then_some(repo)
        }
        None => repos.iter().find(|repo| present(repo)),
    };
    if let Some(repo) = repo {
        (
            Some(repo.id.clone()),
            StoredPackageResolution::OfficialRepositoryPackage,
        )
    } else if autogen {
        (None, StoredPackageResolution::GenerateLocalPackage)
    } else {
        missing
    }
}

fn collect_set_entries_recursive(
    state_layout: &TextStateLayout,
    set_name: &str,
    referrer: &Path,
    visited: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    out: &mut Vec<WorldEntry>,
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
    let path = state_layout.set_path(set_name);
    let doc = SetDocument::load(&path)?;
    for entry in doc.entries() {
        match entry {
            SetEntry::Atom(atom_entry) => out.push(atom_entry.clone()),
            SetEntry::IncludeSet { name, .. } => {
                collect_set_entries_recursive(state_layout, name, &path, visited, visiting, out)?;
            }
        }
    }
    visiting.remove(set_name);
    visited.insert(set_name.to_owned());
    Ok(())
}

fn tracked_entries(
    state_layout: &TextStateLayout,
) -> Result<(Vec<WorldEntry>, Vec<WorldEntry>), TextStateError> {
    let world = WorldDocument::load(&state_layout.world)?;
    let world_sets = WorldSetsDocument::load(&state_layout.world_sets)?;
    let disabled_doc = SetDocument::load_or_empty(state_layout.set_path(DISABLED_SET_NAME))?;
    let disabled_entries: Vec<WorldEntry> = disabled_doc.atoms().into_iter().cloned().collect();
    let disabled_ids: HashSet<PackageId> = disabled_entries
        .iter()
        .map(|entry| entry.atom.package_id.clone())
        .collect();

    let mut active_entries: Vec<WorldEntry> = world.entries().into_iter().cloned().collect();
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    for set_name in world_sets.set_names() {
        collect_set_entries_recursive(
            state_layout,
            set_name,
            &state_layout.world_sets,
            &mut visited,
            &mut visiting,
            &mut active_entries,
        )?;
    }

    active_entries.retain(|entry| !disabled_ids.contains(&entry.atom.package_id));
    Ok((active_entries, disabled_entries))
}

/// Read the binding without probing package directories for every tracked entry.
#[cfg(feature = "lua")]
pub(crate) fn tracked_package_binding(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<Option<(RepositoryId, UnresolvedBindings)>, TextStateError> {
    let state_layout = layout(data_dir);
    let unresolved = UnresolvedBindings::load(&state_layout)?;
    let (active, disabled) = tracked_entries(&state_layout)?;
    Ok(active
        .into_iter()
        .chain(disabled)
        .find(|entry| &entry.atom.package_id == package_id)
        .and_then(|entry| entry.atom.repository)
        .map(|repo| (repo, unresolved)))
}

/// Lists tracked packages projected from `world`, `world_sets`, referenced
/// `sets/*`, `sets/disabled`, and `sets/autogen`.
///
/// `pin_version` is read exclusively from `# pin-version:` comments (never
/// from `package.mask`). `package_resolution` is derived from repository
/// contents on disk and `sets/autogen`.
pub fn list_tracked_packages(data_dir: &Path) -> Result<Vec<StoredTrackedPackage>, TextStateError> {
    Ok(list_tracked_packages_with_bindings(data_dir)?.0)
}

pub(crate) fn list_tracked_packages_with_bindings(
    data_dir: &Path,
) -> Result<(Vec<StoredTrackedPackage>, UnresolvedBindings), TextStateError> {
    let state_layout = layout(data_dir);
    let repos = list_repositories(data_dir)?;
    let (active_entries, disabled_entries) = tracked_entries(&state_layout)?;
    let autogen_doc = SetDocument::load_or_empty(state_layout.set_path(AUTOGEN_SET_NAME))?;

    let autogen_packages: HashSet<PackageId> = autogen_doc
        .atoms()
        .into_iter()
        .map(|entry| entry.atom.package_id.clone())
        .collect();

    let unresolved = UnresolvedBindings::load(&state_layout)?;
    let mut packages = Vec::new();
    for entry in active_entries {
        let (_, resolution) = resolve_package(
            data_dir,
            &repos,
            &unresolved,
            &entry.atom,
            autogen_packages.contains(&entry.atom.package_id),
        );
        packages.push(StoredTrackedPackage {
            package_id: entry.atom.package_id.clone(),
            enabled: true,
            favorite: entry.is_favorite(),
            pin_version: entry.pin_version().map(str::to_owned),
            invalid_version_regex: entry.invalid_version_regex().map(str::to_owned),
            include_version_regex: entry.include_version_regex().map(str::to_owned),
            repository_id: entry.atom.repository.clone(),
            package_resolution: resolution,
        });
    }
    for entry in disabled_entries {
        let (_, resolution) = resolve_package(
            data_dir,
            &repos,
            &unresolved,
            &entry.atom,
            autogen_packages.contains(&entry.atom.package_id),
        );
        packages.push(StoredTrackedPackage {
            package_id: entry.atom.package_id.clone(),
            enabled: false,
            favorite: entry.is_favorite(),
            pin_version: entry.pin_version().map(str::to_owned),
            invalid_version_regex: entry.invalid_version_regex().map(str::to_owned),
            include_version_regex: entry.include_version_regex().map(str::to_owned),
            repository_id: entry.atom.repository.clone(),
            package_resolution: resolution,
        });
    }
    Ok((packages, unresolved))
}

/// Finds a tracked package by `package_id` across enabled and disabled text
/// state.
pub fn find_tracked_package(
    data_dir: &Path,
    package_id: &PackageId,
) -> Result<Option<StoredTrackedPackage>, TextStateError> {
    Ok(list_tracked_packages(data_dir)?
        .into_iter()
        .find(|pkg| &pkg.package_id == package_id))
}

pub(crate) fn build_annotations_preserving(
    existing: Option<&AnnotationBlock>,
    favorite: bool,
    pin_version: Option<&str>,
) -> AnnotationBlock {
    build_annotations_preserving_with_rules(
        existing,
        favorite,
        pin_version,
        existing.and_then(|e| e.invalid_version_regex.as_deref()),
        existing.and_then(|e| e.include_version_regex.as_deref()),
    )
}

pub(crate) fn build_annotations_preserving_with_rules(
    existing: Option<&AnnotationBlock>,
    favorite: bool,
    pin_version: Option<&str>,
    invalid_version_regex: Option<&str>,
    include_version_regex: Option<&str>,
) -> AnnotationBlock {
    let mut block = existing.cloned().unwrap_or_default();
    if favorite && !block.has_tag(FAVORITE_TAG) {
        block.tags.push(FAVORITE_TAG.to_owned());
    } else if !favorite {
        block.tags.retain(|t| t != FAVORITE_TAG);
    }
    block.pin_version = pin_version.map(str::to_owned);
    block.invalid_version_regex = invalid_version_regex.map(str::to_owned);
    block.include_version_regex = include_version_regex.map(str::to_owned);
    block.rebuild_raw_lines();
    block
}

/// Adds or updates a tracked package in `world` or `sets/disabled` (and
/// `sets/autogen` when `package_resolution == GenerateLocalPackage`).
///
/// `pin_version` is written exclusively as `# pin-version:`; `package.mask` is
/// never touched.
pub fn upsert_tracked_package(
    data_dir: &Path,
    upsert: &TrackedPackageUpsert,
) -> Result<(), TextStateError> {
    let state_layout = layout(data_dir);
    let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
    upsert_tracked_package_locked(&state_layout, upsert)
}

fn upsert_tracked_package_locked(
    state_layout: &TextStateLayout,
    upsert: &TrackedPackageUpsert,
) -> Result<(), TextStateError> {
    let disabled_path = state_layout.set_path(DISABLED_SET_NAME);
    let autogen_path = state_layout.set_path(AUTOGEN_SET_NAME);
    let mut world = WorldDocument::load(&state_layout.world)?;
    let mut disabled = SetDocument::load_or_empty(&disabled_path)?;
    let mut autogen = SetDocument::load_or_empty(&autogen_path)?;
    let atom =
        Atom::unversioned(upsert.package_id.clone()).with_repository(upsert.repository_id.clone());

    let mut world_changed = false;
    let mut disabled_changed = false;
    let mut autogen_changed = false;

    if upsert.enabled {
        let mut prior_annotations: Option<AnnotationBlock> = None;
        if disabled.remove_matching_atoms(|entry| {
            if entry.atom.package_id == upsert.package_id {
                if prior_annotations.is_none() {
                    prior_annotations = Some(entry.annotations.clone());
                }
                true
            } else {
                false
            }
        }) > 0
        {
            disabled_changed = true;
        }
        let matching_world_idx = world
            .entries()
            .into_iter()
            .enumerate()
            .find(|(_, entry)| entry.atom.package_id == upsert.package_id)
            .map(|(idx, entry)| (idx, entry.annotations.clone(), entry.atom.clone()));
        if let Some((idx, existing_ann, existing_atom)) = matching_world_idx {
            let new_ann = build_annotations_preserving(
                Some(&existing_ann),
                upsert.favorite,
                upsert.pin_version.as_deref(),
            );
            if existing_atom != atom {
                world.remove_entry(idx)?;
                world.push_entry(atom.clone(), new_ann);
            } else {
                world.set_tags(idx, new_ann.tags)?;
                world.set_note(
                    idx,
                    (!new_ann.notes.is_empty())
                        .then(|| new_ann.notes.join("\n"))
                        .as_deref(),
                )?;
                world.set_pin_version(idx, new_ann.pin_version.as_deref())?;
                world.set_version_rules(
                    idx,
                    upsert
                        .invalid_version_regex
                        .as_deref()
                        .or(new_ann.invalid_version_regex.as_deref()),
                    upsert
                        .include_version_regex
                        .as_deref()
                        .or(new_ann.include_version_regex.as_deref()),
                )?;
            }
            world_changed = true;
        } else {
            let new_ann = build_annotations_preserving_with_rules(
                prior_annotations.as_ref(),
                upsert.favorite,
                upsert.pin_version.as_deref(),
                upsert.invalid_version_regex.as_deref().or_else(|| {
                    prior_annotations
                        .as_ref()
                        .and_then(|a| a.invalid_version_regex.as_deref())
                }),
                upsert.include_version_regex.as_deref().or_else(|| {
                    prior_annotations
                        .as_ref()
                        .and_then(|a| a.include_version_regex.as_deref())
                }),
            );
            world.push_entry(atom.clone(), new_ann);
            world_changed = true;
        }
    } else {
        let mut prior_annotations: Option<AnnotationBlock> = None;
        let matching_world: Vec<(usize, AnnotationBlock)> = world
            .entries()
            .into_iter()
            .enumerate()
            .filter(|(_, entry)| entry.atom.package_id == upsert.package_id)
            .map(|(idx, entry)| (idx, entry.annotations.clone()))
            .collect();
        for (idx, ann) in matching_world.into_iter().rev() {
            if prior_annotations.is_none() {
                prior_annotations = Some(ann);
            }
            world.remove_entry(idx)?;
            world_changed = true;
        }
        let matching_disabled_idx =
            disabled
                .entries()
                .into_iter()
                .enumerate()
                .find_map(|(idx, entry)| match entry {
                    SetEntry::Atom(e) if e.atom.package_id == upsert.package_id => {
                        Some((idx, e.annotations.clone(), e.atom.clone()))
                    }
                    _ => None,
                });
        if let Some((idx, existing_ann, existing_atom)) = matching_disabled_idx {
            let new_ann = build_annotations_preserving(
                Some(&existing_ann),
                upsert.favorite,
                upsert.pin_version.as_deref(),
            );
            if existing_atom != atom {
                disabled.remove_matching_atoms(|e| e.atom.package_id == upsert.package_id);
                disabled.push_atom(atom.clone(), new_ann);
            } else {
                disabled.set_atom_annotations(idx, new_ann)?;
            }
            disabled_changed = true;
        } else {
            let new_ann = build_annotations_preserving(
                prior_annotations.as_ref(),
                upsert.favorite,
                upsert.pin_version.as_deref(),
            );
            disabled.push_atom(atom.clone(), new_ann);
            disabled_changed = true;
        }
    }

    if upsert.package_resolution == StoredPackageResolution::GenerateLocalPackage
        && !autogen.contains_atom(&atom)
    {
        autogen.push_atom(atom, AnnotationBlock::default());
        autogen_changed = true;
    }

    if world_changed {
        atomic_write(&state_layout.world, &world.to_text())?;
    }
    if disabled_changed {
        atomic_write(&disabled_path, &disabled.to_text())?;
    }
    if autogen_changed {
        atomic_write(&autogen_path, &autogen.to_text())?;
    }
    Ok(())
}

/// Imports a batch of tracked packages into `world` / `sets/disabled` under a
/// single `ConfigLock`. `pin_version` is written exclusively as `# pin-version:`.
pub fn import_tracked_packages(
    data_dir: &Path,
    packages: &[TrackedPackageUpsert],
) -> Result<(), TextStateError> {
    let state_layout = layout(data_dir);
    let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
    for pkg in packages {
        upsert_tracked_package_locked(&state_layout, pkg)?;
    }
    Ok(())
}

/// Records newly generated packages in `world` (unless already tracked or
/// disabled) and `etc/portage/sets/autogen`.
pub fn add_generated_tracked_packages(
    data_dir: &Path,
    target_alias: &RepositoryId,
    package_ids: &[PackageId],
) -> Result<(), TextStateError> {
    let state_layout = layout(data_dir);
    let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
    let disabled_path = state_layout.set_path(DISABLED_SET_NAME);
    let autogen_path = state_layout.set_path(AUTOGEN_SET_NAME);
    let mut world = WorldDocument::load(&state_layout.world)?;
    let disabled = SetDocument::load_or_empty(&disabled_path)?;
    let mut autogen = SetDocument::load_or_empty(&autogen_path)?;

    let mut world_changed = false;
    let mut autogen_changed = false;

    for package_id in package_ids {
        let atom =
            Atom::unversioned(package_id.clone()).with_repository(Some(target_alias.clone()));
        let in_world = world
            .entries()
            .into_iter()
            .any(|entry| &entry.atom.package_id == package_id);
        let in_disabled = disabled
            .atoms()
            .into_iter()
            .any(|entry| &entry.atom.package_id == package_id);
        if !in_world && !in_disabled {
            world.push_entry(atom.clone(), AnnotationBlock::default());
            world_changed = true;
        }
        let in_autogen = autogen
            .atoms()
            .into_iter()
            .any(|entry| &entry.atom.package_id == package_id);
        if !in_autogen {
            autogen.push_atom(atom, AnnotationBlock::default());
            autogen_changed = true;
        }
    }

    if world_changed {
        atomic_write(&state_layout.world, &world.to_text())?;
    }
    if autogen_changed {
        atomic_write(&autogen_path, &autogen.to_text())?;
    }
    Ok(())
}

/// Removes a generated package from `etc/portage/sets/autogen` and removes any
/// matching `world` entry bound to `target_alias` (or unbound when tracked as
/// generated). Preserves unrelated entries bound to another repository.
pub fn remove_generated_tracked_package(
    data_dir: &Path,
    package_id: &PackageId,
    target_alias: &RepositoryId,
) -> Result<bool, TextStateError> {
    let state_layout = layout(data_dir);
    let _lock = ConfigLock::acquire(&state_layout.config_lock)?;
    let autogen_path = state_layout.set_path(AUTOGEN_SET_NAME);
    let mut autogen = SetDocument::load_or_empty(&autogen_path)?;
    let mut world = WorldDocument::load(&state_layout.world)?;

    let removed_from_autogen = autogen.remove_matching_atoms(|entry| {
        &entry.atom.package_id == package_id
            && entry
                .atom
                .repository
                .as_ref()
                .is_none_or(|repo| repo == target_alias)
    });

    let mut removed_from_world = false;
    if removed_from_autogen > 0 {
        let indices: Vec<usize> = world
            .entries()
            .into_iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                (&entry.atom.package_id == package_id
                    && entry
                        .atom
                        .repository
                        .as_ref()
                        .is_none_or(|repo| repo == target_alias))
                .then_some(idx)
            })
            .collect();
        for idx in indices.into_iter().rev() {
            world.remove_entry(idx)?;
            removed_from_world = true;
        }
    }

    if removed_from_autogen > 0 {
        atomic_write(&autogen_path, &autogen.to_text())?;
    }
    if removed_from_world {
        atomic_write(&state_layout.world, &world.to_text())?;
    }
    Ok(removed_from_autogen > 0 || removed_from_world)
}
