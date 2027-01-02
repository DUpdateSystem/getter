//! One-time migration from SQLite `main.db` to Portage-style plain-text state.
//!
//! Implements the migration contract from `docs/design/text-state.md`:
//! - Idempotent via `var/lib/getter/migrations/text-state-v1`.
//! - Preflights all five destinations. Reuses exact regular files after an
//!   interrupted migration without overwriting them.
//! - Holds `ConfigLock` across the entire migration and writes every file via
//!   `atomic_write`.
//! - Emits `repos.conf`, `world`, `world_sets`, `sets/disabled`, and
//!   `sets/autogen`.
//! - Never writes `pin_version` into `package.mask` (T7); pins are emitted
//!   exclusively as `# pin-version:` lines above atoms.
//! - Resolves repository priorities with T15 rules (explicit user > SQL >
//!   default) and writes disagreements into the migration report.
//! - Copies `migration_records` rows to `var/lib/getter/migrations/<id>` and
//!   `<id>.report`.
//! - Provides helpers to convert `autogen_transaction_commits` rows into
//!   `.autogen-transaction-*/COMMITTED` journal stamp files.
//! - Does not migrate transient task tables (`download_tasks`, `task_events`,
//!   `install_handoffs`) (T13).
//!
//! Note on stacked `repos.conf/` directories: this one-time migration refuses
//! to overwrite an existing non-empty `repos.conf` file or directory. Later
//! runtime mutations against a stacked `repos.conf/` directory must parse and
//! rewrite a specific target file rather than calling `to_text()` on a merged
//! `ReposConfDocument`.

use super::{
    atomic_write, is_ignored_portage_member, join_lines, resolve_migration_priority, Atom,
    ConfigLock, PrioritySource, ReposConfDocument, SetDocument, TextStateError, TextStateLayout,
    WorldDocument, WorldSetsDocument, AUTOGEN_SET_NAME, AUTOGEN_TARGET_MARKER,
    DEFAULT_SECTION_NAME, DISABLED_SET_NAME, FAVORITE_TAG, PIN_VERSION_PREFIX, TAGS_PREFIX,
};
use crate::{
    MainDb, StorageError, StoredPackageResolution, StoredRepository, StoredTrackedPackage,
};
use getter_core::repository::{DEFAULT_GENERATED_REPOSITORY_ALIAS, LOCAL_REPOSITORY_ALIAS};
use getter_core::RepositoryPriority;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Migration stamp identifier written under `var/lib/getter/migrations/`.
pub const TEXT_STATE_MIGRATION_ID: &str = "text-state-v1";

/// Stamp filename placed inside an `.autogen-transaction-*` directory once
/// committed, replacing SQL rows in `autogen_transaction_commits`.
pub const AUTOGEN_COMMITTED_STAMP_FILE: &str = "COMMITTED";

/// Prefix for autogen transaction journal directories.
pub const AUTOGEN_TRANSACTION_DIR_PREFIX: &str = ".autogen-transaction-";

/// Errors returned by one-time `main.db` -> text-state migration.
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    TextState(#[from] TextStateError),
    #[error(
        "refusing to overwrite conflicting destination '{path}' during text-state migration; move it first"
    )]
    DestinationNotEmpty { path: PathBuf },
    #[error("invalid autogen target '{alias}' for text-state migration")]
    InvalidAutogenTarget { alias: String },
    #[error("JSON error during migration: {0}")]
    Json(#[from] serde_json::Error),
}

/// Optional caller-supplied inputs for one-time migration.
#[derive(Debug, Clone, Default)]
pub struct MigrationOptions {
    /// Explicit user-configured repository priorities (e.g. from legacy
    /// `repo/metadata.jsonc`) compared against SQL `repositories.priority`
    /// under T15 rules.
    pub explicit_repo_priorities: BTreeMap<String, RepositoryPriority>,
    /// Optional explicit repository alias to mark with
    /// `# getter-autogen-target`. When `None`, marks `autogen` if present.
    pub autogen_target: Option<String>,
    /// Optional `[DEFAULT] main-repo` value. When `None`, sets
    /// `main-repo = official` if an `official` repository exists.
    pub main_repo: Option<String>,
    /// Optional extra `repos.conf` attributes per repository alias (for
    /// example `sync-type`, `sync-uri`, `masters`, `auto-sync`).
    pub extra_repo_attributes: BTreeMap<String, BTreeMap<String, String>>,
    /// Additional free-text notes recorded in the migration report (e.g.
    /// legacy `ignored_version` preservation notes).
    pub migration_notes: Vec<String>,
}

/// Recorded when explicit user priority and SQL priority disagree during
/// migration (T15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPriorityConflict {
    pub alias: String,
    pub explicit_user: i32,
    pub sql: i32,
    pub chosen: i32,
    pub source: &'static str,
}

/// Counts of transient task rows intentionally skipped during migration (T13).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkippedTaskCounts {
    pub download_tasks: usize,
    pub task_events: usize,
    pub install_handoffs: usize,
}

/// Structured migration report persisted as `text-state-v1.report`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub migration_id: String,
    pub migrated_repositories: Vec<String>,
    pub migrated_world_packages: usize,
    pub migrated_disabled_packages: usize,
    pub migrated_autogen_packages: usize,
    pub migrated_pin_versions: usize,
    pub priority_conflicts: Vec<MigrationPriorityConflict>,
    pub copied_migration_records: Vec<String>,
    pub migrated_autogen_commits: Vec<String>,
    pub skipped_tasks: SkippedTaskCounts,
    pub notes: Vec<String>,
}

impl MigrationReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "migration_id": self.migration_id,
            "migrated_repositories": self.migrated_repositories,
            "migrated_world_packages": self.migrated_world_packages,
            "migrated_disabled_packages": self.migrated_disabled_packages,
            "migrated_autogen_packages": self.migrated_autogen_packages,
            "migrated_pin_versions": self.migrated_pin_versions,
            "priority_conflicts": self.priority_conflicts.iter().map(|c| {
                json!({
                    "alias": c.alias,
                    "explicit_user": c.explicit_user,
                    "sql": c.sql,
                    "chosen": c.chosen,
                    "source": c.source,
                })
            }).collect::<Vec<_>>(),
            "copied_migration_records": self.copied_migration_records,
            "migrated_autogen_commits": self.migrated_autogen_commits,
            "skipped_tasks": {
                "download_tasks": self.skipped_tasks.download_tasks,
                "task_events": self.skipped_tasks.task_events,
                "install_handoffs": self.skipped_tasks.install_handoffs,
            },
            "notes": self.notes,
        })
    }

    pub fn to_json_pretty(&self) -> Result<String, MigrationError> {
        let mut out = serde_json::to_string_pretty(&self.to_json_value())?;
        out.push('\n');
        Ok(out)
    }
}

/// Summary returned by `migrate_main_db_to_text_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationOutcome {
    pub skipped: bool,
    pub stamp_path: PathBuf,
    pub report_path: PathBuf,
    pub wrote_files: Vec<PathBuf>,
    pub copied_migration_records: Vec<String>,
    pub migrated_autogen_commits: Vec<String>,
    pub report: MigrationReport,
}

/// Returns the stamp path `var/lib/getter/migrations/text-state-v1`.
pub fn text_state_stamp_path(layout: &TextStateLayout) -> PathBuf {
    layout.migrations_dir.join(TEXT_STATE_MIGRATION_ID)
}

/// Returns the report path `var/lib/getter/migrations/text-state-v1.report`.
pub fn text_state_report_path(layout: &TextStateLayout) -> PathBuf {
    layout
        .migrations_dir
        .join(format!("{TEXT_STATE_MIGRATION_ID}.report"))
}

/// Returns the stamp path `var/lib/getter/migrations/<migration_id>` after
/// validating `migration_id` against path traversal.
pub fn migration_stamp_path(
    layout: &TextStateLayout,
    migration_id: &str,
) -> Result<PathBuf, MigrationError> {
    validate_migration_record_id(&layout.migrations_dir, migration_id)?;
    Ok(layout.migrations_dir.join(migration_id))
}

/// Returns the report path `var/lib/getter/migrations/<migration_id>.report`
/// after validating `migration_id` against path traversal.
pub fn migration_report_path(
    layout: &TextStateLayout,
    migration_id: &str,
) -> Result<PathBuf, MigrationError> {
    validate_migration_record_id(&layout.migrations_dir, migration_id)?;
    Ok(layout.migrations_dir.join(format!("{migration_id}.report")))
}

/// Returns `true` if `var/lib/getter/migrations/<migration_id>` exists as a
/// regular file.
pub fn has_migration_stamp(layout: &TextStateLayout, migration_id: &str) -> bool {
    if validate_migration_record_id(&layout.migrations_dir, migration_id).is_err() {
        return false;
    }
    layout.migrations_dir.join(migration_id).is_file()
}

/// Writes `var/lib/getter/migrations/<migration_id>.report` and then the
/// stamp file `var/lib/getter/migrations/<migration_id>` atomically.
pub fn write_migration_record_stamp(
    layout: &TextStateLayout,
    migration_id: &str,
    source: &str,
    report_json: &str,
) -> Result<(PathBuf, PathBuf), MigrationError> {
    let stamp_path = migration_stamp_path(layout, migration_id)?;
    let report_path = migration_report_path(layout, migration_id)?;
    let mut report_body = report_json.to_owned();
    if !report_body.is_empty() && !report_body.ends_with('\n') {
        report_body.push('\n');
    }
    atomic_write(&report_path, &report_body)?;
    let completed_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stamp_body = format!("source = {source}\ncompleted_at_unix = {completed_at_unix}\n");
    atomic_write(&stamp_path, &stamp_body)?;
    Ok((stamp_path, report_path))
}

/// Runs the one-time migration from `main.db` into Portage-style text state.
///
/// Leaves SQL rows in place for later cutover. Safe to call repeatedly: once
/// `var/lib/getter/migrations/text-state-v1` exists, returns immediately with
/// `skipped: true` without modifying any file.
pub fn migrate_main_db_to_text_state(
    db: &MainDb,
    layout: &TextStateLayout,
    options: &MigrationOptions,
) -> Result<MigrationOutcome, MigrationError> {
    reject_symlinks(&layout.root, &layout.config_lock)?;
    let _lock = ConfigLock::acquire(&layout.config_lock)?;

    let stamp_path = text_state_stamp_path(layout);
    let report_path = text_state_report_path(layout);
    reject_symlinks(&layout.root, &stamp_path)?;
    if stamp_path.is_file() {
        return Ok(MigrationOutcome {
            skipped: true,
            stamp_path,
            report_path,
            wrote_files: Vec::new(),
            copied_migration_records: Vec::new(),
            migrated_autogen_commits: Vec::new(),
            report: MigrationReport {
                migration_id: TEXT_STATE_MIGRATION_ID.to_owned(),
                ..MigrationReport::default()
            },
        });
    }

    let disabled_path = layout.set_path(DISABLED_SET_NAME);
    let autogen_path = layout.set_path(AUTOGEN_SET_NAME);

    let repositories = db.repositories()?;
    let tracked_packages = db.tracked_packages()?;
    let migration_records = db.migration_records_with_timestamps()?;
    let (download_tasks, task_events, install_handoffs) = db.transient_task_counts()?;

    let mut report = MigrationReport {
        migration_id: TEXT_STATE_MIGRATION_ID.to_owned(),
        skipped_tasks: SkippedTaskCounts {
            download_tasks,
            task_events,
            install_handoffs,
        },
        notes: options.migration_notes.clone(),
        ..MigrationReport::default()
    };

    // Build and validate repos.conf.
    let repos_conf_text = build_repos_conf(&repositories, options, &mut report)?;
    ReposConfDocument::parse(&layout.repos_conf, &repos_conf_text)?;

    // Build and validate world, world_sets, sets/disabled, sets/autogen.
    let (world_text, world_sets_text, disabled_text, autogen_text) =
        build_world_and_sets(layout, &tracked_packages, &mut report);
    WorldDocument::parse(&layout.world, &world_text)?;
    WorldSetsDocument::parse(&layout.world_sets, &world_sets_text)?;
    SetDocument::parse(&disabled_path, &disabled_text)?;
    SetDocument::parse(&autogen_path, &autogen_text)?;

    if report.migrated_pin_versions > 0 {
        report.notes.push(
            "pin_version values were migrated as '# pin-version:' lines only; package.mask was not modified (legacy ignored_version columns are mapped to pin_version by MainDb::migrate)."
                .to_owned(),
        );
    }

    if download_tasks > 0 || task_events > 0 || install_handoffs > 0 {
        report.notes.push(format!(
            "skipped transient task tables (download_tasks={download_tasks}, task_events={task_events}, install_handoffs={install_handoffs}); already-downloaded files were left untouched (T13)."
        ));
    }

    // Preflight the complete batch before publishing even the first missing file.
    reject_symlinks(&layout.root, &report_path)?;
    let mut pending = Vec::new();
    for (path, contents) in [
        (&layout.repos_conf, &repos_conf_text),
        (&layout.world, &world_text),
        (&layout.world_sets, &world_sets_text),
        (&disabled_path, &disabled_text),
        (&autogen_path, &autogen_text),
    ] {
        reject_symlinks(&layout.root, path)?;
        if !destination_matches(path, contents)? {
            pending.push((path, contents));
        }
    }
    let mut wrote_files = Vec::new();
    for (path, contents) in pending {
        atomic_write(path, contents)?;
        wrote_files.push(path.clone());
    }

    // Copy migration_records rows into var/lib/getter/migrations/.
    let mut copied_migration_records = Vec::new();
    for record in &migration_records {
        validate_migration_record_id(&layout.migrations_dir, &record.id)?;
        let rec_stamp_path = layout.migrations_dir.join(&record.id);
        let rec_report_path = layout.migrations_dir.join(format!("{}.report", record.id));
        if !rec_stamp_path.exists() {
            let stamp_body = format!(
                "source = {}\ncompleted_at_unix = {}\n",
                record.source, record.completed_at_unix
            );
            atomic_write(&rec_stamp_path, &stamp_body)?;
        }
        if !rec_report_path.exists() {
            let mut report_body = record.report_json.clone();
            if !report_body.is_empty() && !report_body.ends_with('\n') {
                report_body.push('\n');
            }
            atomic_write(&rec_report_path, &report_body)?;
        }
        if record.id == "legacy-room-v17" {
            report.notes.push(
                "legacy-room-v17 migration record preserved; legacy ignored_version maps to pin_version, never package.mask (T7)."
                    .to_owned(),
            );
        }
        copied_migration_records.push(record.id.clone());
    }
    report.copied_migration_records = copied_migration_records.clone();

    // Migrate any matching autogen_transaction_commits rows into COMMITTED stamps.
    let mut migrated_autogen_commits = Vec::new();
    for repo in &repositories {
        if let Some(repo_path) = &repo.path {
            let migrated = migrate_autogen_transaction_commits(db, Path::new(repo_path))?;
            migrated_autogen_commits.extend(migrated);
        }
    }
    migrated_autogen_commits.sort();
    migrated_autogen_commits.dedup();
    report.migrated_autogen_commits = migrated_autogen_commits.clone();

    // Write migration report before the completion stamp.
    let report_json = report.to_json_pretty()?;
    atomic_write(&report_path, &report_json)?;

    // Write completion stamp LAST so partial failures remain retryable.
    let stamp_body = format!("migration_id = {TEXT_STATE_MIGRATION_ID}\nsource = main.db\n");
    atomic_write(&stamp_path, &stamp_body)?;

    Ok(MigrationOutcome {
        skipped: false,
        stamp_path,
        report_path,
        wrote_files,
        copied_migration_records,
        migrated_autogen_commits,
        report,
    })
}

/// Writes `COMMITTED` inside `transaction_dir` atomically, replacing a SQL row
/// in `autogen_transaction_commits`.
pub fn write_autogen_committed_stamp(
    transaction_dir: &Path,
    transaction_id: &str,
) -> Result<PathBuf, TextStateError> {
    validate_autogen_transaction_id(transaction_dir, transaction_id)?;
    let stamp_path = transaction_dir.join(AUTOGEN_COMMITTED_STAMP_FILE);
    atomic_write(&stamp_path, &format!("{transaction_id}\n"))?;
    Ok(stamp_path)
}

/// Returns `true` if `transaction_dir` contains the `COMMITTED` stamp file.
pub fn has_autogen_committed_stamp(transaction_dir: &Path) -> bool {
    transaction_dir.join(AUTOGEN_COMMITTED_STAMP_FILE).is_file()
}

/// Removes the `COMMITTED` stamp file inside `transaction_dir` if present.
pub fn remove_autogen_committed_stamp(transaction_dir: &Path) -> Result<(), TextStateError> {
    let stamp_path = transaction_dir.join(AUTOGEN_COMMITTED_STAMP_FILE);
    match fs::remove_file(&stamp_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(TextStateError::Write {
            path: stamp_path,
            source,
        }),
    }
}

/// Scans `repo_dir` for `.autogen-transaction-*` directories whose name
/// matches a committed row in `autogen_transaction_commits` and writes a
/// `COMMITTED` stamp file into each one that lacks it.
///
/// Does not roll back or delete transaction directories.
pub fn migrate_autogen_transaction_commits(
    db: &MainDb,
    repo_dir: &Path,
) -> Result<Vec<String>, MigrationError> {
    if !repo_dir.is_dir() {
        return Ok(Vec::new());
    }
    let commits = db.autogen_transaction_commits()?;
    if commits.is_empty() {
        return Ok(Vec::new());
    }

    let mut migrated = Vec::new();
    for commit in commits {
        validate_autogen_transaction_id(repo_dir, &commit.transaction_id)?;
        let tx_dir = repo_dir.join(&commit.transaction_id);
        let Ok(meta) = fs::symlink_metadata(&tx_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            return Err(TextStateError::validation(
                &tx_dir,
                0,
                "autogen transaction directory must not be a symbolic link",
            )
            .into());
        }
        if !meta.is_dir() {
            continue;
        }
        if !has_autogen_committed_stamp(&tx_dir) {
            write_autogen_committed_stamp(&tx_dir, &commit.transaction_id)?;
            migrated.push(commit.transaction_id);
        }
    }
    Ok(migrated)
}

// symlink_metadata alone only checks the last component, not e.g. sets/.
fn reject_symlinks(root: &Path, path: &Path) -> Result<(), MigrationError> {
    let mut current = root.to_path_buf();
    let relative = path.strip_prefix(root).map_err(|_| {
        TextStateError::validation(path, 0, "migration destination outside data directory")
    })?;
    for component in relative {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_symlink() => {
                return Err(MigrationError::DestinationNotEmpty { path: current });
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(TextStateError::Read {
                    path: current,
                    source,
                }
                .into())
            }
        }
    }
    Ok(())
}

fn destination_matches(path: &Path, expected: &str) -> Result<bool, MigrationError> {
    let read_error = |source| TextStateError::Read {
        path: path.to_path_buf(),
        source,
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(read_error(error).into()),
    };
    if meta.is_file()
        && meta.len() == expected.len() as u64
        && fs::read(path).map_err(read_error)? == expected.as_bytes()
    {
        return Ok(true);
    }
    if meta.is_dir() {
        // Preserve the conflicting drop-in path in the diagnostic.
        for entry in fs::read_dir(path).map_err(read_error)? {
            let entry = entry.map_err(read_error)?;
            if !entry
                .file_name()
                .to_str()
                .is_some_and(is_ignored_portage_member)
            {
                return Err(MigrationError::DestinationNotEmpty { path: entry.path() });
            }
        }
    }
    Err(MigrationError::DestinationNotEmpty {
        path: path.to_path_buf(),
    })
}

fn build_repos_conf(
    repositories: &[StoredRepository],
    options: &MigrationOptions,
    report: &mut MigrationReport,
) -> Result<String, MigrationError> {
    let mut lines = vec![
        "# Generated once from main.db; comments begin with '#'; no inline comments".to_owned(),
    ];

    let repo_ids: BTreeSet<&str> = repositories.iter().map(|r| r.id.as_str()).collect();
    let autogen_target = match options.autogen_target.as_deref() {
        Some(alias) => {
            if alias == DEFAULT_SECTION_NAME || !repo_ids.contains(alias) {
                return Err(MigrationError::InvalidAutogenTarget {
                    alias: alias.to_owned(),
                });
            }
            Some(alias)
        }
        None => repo_ids
            .contains(DEFAULT_GENERATED_REPOSITORY_ALIAS)
            .then_some(DEFAULT_GENERATED_REPOSITORY_ALIAS),
    };

    // Flag explicit overrides for repository aliases not present in main.db.
    for alias in options.explicit_repo_priorities.keys() {
        if !repo_ids.contains(alias.as_str()) {
            report.notes.push(format!(
                "explicit priority override for unknown repository '{alias}' was not applied (not present in main.db)"
            ));
        }
    }

    let main_repo = options
        .main_repo
        .as_deref()
        .or_else(|| repo_ids.contains("official").then_some("official"));
    if let Some(main_repo) = main_repo {
        lines.push(String::new());
        lines.push(format!("[{DEFAULT_SECTION_NAME}]"));
        lines.push(format!("main-repo = {main_repo}"));
    }

    // Emit repositories in deterministic alias order (priority lives explicitly on each section).
    let mut sorted_repos: Vec<&StoredRepository> = repositories.iter().collect();
    sorted_repos.sort_by_key(|r| r.id.as_str());

    for repo in sorted_repos {
        let alias = repo.id.as_str();
        let explicit_user = options.explicit_repo_priorities.get(alias).copied();
        let resolved = resolve_migration_priority(alias, explicit_user, Some(repo.priority));
        let source_label = match resolved.source {
            PrioritySource::ExplicitUser => "explicit_user",
            PrioritySource::Sql => "sql",
            PrioritySource::Default => "default",
        };

        lines.push(String::new());
        if autogen_target == Some(alias) {
            lines.push(AUTOGEN_TARGET_MARKER.to_owned());
        }
        lines.push(format!("[{alias}]"));
        if let Some(path) = &repo.path {
            lines.push(format!("location = {path}"));
        }
        if let Some(conflict) = resolved.conflict {
            report.priority_conflicts.push(MigrationPriorityConflict {
                alias: alias.to_owned(),
                explicit_user: conflict.explicit_user.value(),
                sql: conflict.sql.value(),
                chosen: resolved.priority.value(),
                source: source_label,
            });
            report.notes.push(format!(
                "priority conflict for repository '{alias}': explicit_user={}, sql={}; wrote {} ({source_label}) per T15",
                conflict.explicit_user.value(),
                conflict.sql.value(),
                resolved.priority.value(),
            ));
            lines.push(format!(
                "# migration-note: priority conflict explicit_user={} sql={} (chose {source_label})",
                conflict.explicit_user.value(),
                conflict.sql.value(),
            ));
        }
        lines.push(format!("priority = {}", resolved.priority.value()));

        let extras = options.extra_repo_attributes.get(alias);
        if let Some(extras) = extras {
            for (key, value) in extras {
                if key == "priority" || key == "location" {
                    continue;
                }
                lines.push(format!("{key} = {value}"));
            }
        }
        let has_auto_sync = extras.is_some_and(|m| m.contains_key("auto-sync"));
        if !has_auto_sync
            && (alias == LOCAL_REPOSITORY_ALIAS || alias == DEFAULT_GENERATED_REPOSITORY_ALIAS)
        {
            lines.push("auto-sync = no".to_owned());
        }

        report.migrated_repositories.push(alias.to_owned());
    }

    Ok(join_lines(&lines))
}

fn build_world_and_sets(
    _layout: &TextStateLayout,
    tracked_packages: &[StoredTrackedPackage],
    report: &mut MigrationReport,
) -> (String, String, String, String) {
    let mut world_lines = vec![
        "# Generated once from main.db; comments begin with '#'; no inline comments".to_owned(),
    ];
    let mut disabled_lines =
        vec!["# enabled = 0; kept out of @world so these packages are not selected".to_owned()];
    let mut autogen_lines =
        vec!["# generate_local_package; kept out of @world so autogen tracks targets".to_owned()];
    let world_sets_lines =
        vec!["# Selected sets (@disabled and @autogen are intentionally excluded)".to_owned()];

    for pkg in tracked_packages {
        let atom =
            Atom::unversioned(pkg.package_id.clone()).with_repository(pkg.repository_id.clone());
        let atom_text = atom.to_string();

        let target_lines = if pkg.enabled {
            report.migrated_world_packages += 1;
            &mut world_lines
        } else {
            report.migrated_disabled_packages += 1;
            &mut disabled_lines
        };

        let has_annotations = pkg.favorite
            || pkg.pin_version.is_some()
            || pkg.invalid_version_regex.is_some()
            || pkg.include_version_regex.is_some();
        if has_annotations {
            target_lines.push(String::new());
        }
        if pkg.favorite {
            target_lines.push(format!("{TAGS_PREFIX} {FAVORITE_TAG}"));
        }
        if let Some(pin) = &pkg.pin_version {
            report.migrated_pin_versions += 1;
            target_lines.push(format!("{PIN_VERSION_PREFIX} {pin}"));
        }
        target_lines.push(atom_text.clone());

        if pkg.package_resolution == StoredPackageResolution::GenerateLocalPackage {
            report.migrated_autogen_packages += 1;
            autogen_lines.push(atom_text);
        }
    }

    (
        join_lines(&world_lines),
        join_lines(&world_sets_lines),
        join_lines(&disabled_lines),
        join_lines(&autogen_lines),
    )
}

fn validate_migration_record_id(base: &Path, id: &str) -> Result<(), TextStateError> {
    if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
        return Err(TextStateError::validation(
            base,
            0,
            format!("invalid migration record id '{id}'"),
        ));
    }
    Ok(())
}

fn validate_autogen_transaction_id(base: &Path, tx_id: &str) -> Result<(), TextStateError> {
    if !tx_id.starts_with(AUTOGEN_TRANSACTION_DIR_PREFIX)
        || tx_id.contains('/')
        || tx_id.contains('\\')
        || tx_id.contains("..")
    {
        return Err(TextStateError::validation(
            base,
            0,
            format!("invalid autogen transaction id '{tx_id}'"),
        ));
    }
    Ok(())
}
