//! Getter-owned legacy Room migration operations.
//!
//! Platform layers may prepare/copy/checkpoint a legacy SQLite database and pass
//! its path to getter, but this module owns reading Room rows, mapping legacy app
//! records, writing tracked package state, recording migration completion, and
//! producing sanitized migration reports.

mod packages;

use crate::text_state_store as store;
use getter_core::repository::LOCAL_REPOSITORY_ALIAS;
use getter_core::{PackageId, RepositoryId};
use getter_storage::legacy_room::{
    map_legacy_app, read_legacy_room_database, LegacyRoomDbImport, LegacyRoomImportWarning,
    LegacyRoomReadError,
};
use getter_storage::text_state::{
    atomic_write, has_migration_stamp, write_migration_record_stamp, Atom, ConfigLock,
    TextStateError, TextStateLayout, WorldDocument,
};
use getter_storage::{
    CacheDb, MainDb, StorageError, StoredPackageResolution, StoredTrackedPackage,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAIN_DB_FILE: &str = "main.db";
const CACHE_DB_FILE: &str = "cache.db";
pub const MIGRATION_REPORTS_DIR: &str = "migration-reports";
pub const LEGACY_ROOM_MIGRATION_ID: &str = "legacy-room-v17";

#[derive(Debug, thiserror::Error)]
pub enum LegacyRoomOperationError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("unsupported legacy Room database")]
    UnsupportedDb { report_path: PathBuf },
    #[error("invalid legacy Room database")]
    InvalidDb { report_path: PathBuf },
}

impl LegacyRoomOperationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Storage(_) => "storage.error",
            Self::UnsupportedDb { .. } => "migration.unsupported_db",
            Self::InvalidDb { .. } => "migration.invalid_db",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::Storage(_) => "Getter storage operation failed",
            Self::UnsupportedDb { .. } => "Legacy Room database version is not supported",
            Self::InvalidDb { .. } => "Legacy Room database is invalid",
        }
    }

    pub fn detail(&self) -> Option<String> {
        match self {
            Self::Storage(detail) => Some(detail.clone()),
            Self::UnsupportedDb { .. } | Self::InvalidDb { .. } => None,
        }
    }

    pub fn report_path(&self) -> Option<&Path> {
        match self {
            Self::UnsupportedDb { report_path } | Self::InvalidDb { report_path } => {
                Some(report_path.as_path())
            }
            Self::Storage(_) => None,
        }
    }
}

impl From<TextStateError> for LegacyRoomOperationError {
    fn from(source: TextStateError) -> Self {
        Self::Storage(source.to_string())
    }
}

impl From<StorageError> for LegacyRoomOperationError {
    fn from(source: StorageError) -> Self {
        Self::Storage(source.to_string())
    }
}

pub type LegacyRoomOperationResult<T> = Result<T, LegacyRoomOperationError>;

/// Returns `true` if `legacy-room-v17` has already been imported, checking the
/// authoritative `var/lib/getter/migrations/legacy-room-v17` stamp first and
/// still honoring an older `main.db` `migration_records` row.
pub fn is_legacy_room_imported(data_dir: &Path, db: &MainDb) -> LegacyRoomOperationResult<bool> {
    let state_layout = crate::text_state_store::layout(data_dir);
    if has_migration_stamp(&state_layout, LEGACY_ROOM_MIGRATION_ID) {
        return Ok(true);
    }
    Ok(db.migration_record_exists(LEGACY_ROOM_MIGRATION_ID)?)
}

/// Atomically writes `var/lib/getter/migrations/legacy-room-v17.report` and the
/// `legacy-room-v17` completion stamp.
pub fn write_legacy_room_stamp(
    data_dir: &Path,
    source: &str,
    report_json: &str,
) -> LegacyRoomOperationResult<PathBuf> {
    let state_layout = crate::text_state_store::layout(data_dir);
    let (stamp_path, _) =
        write_migration_record_stamp(&state_layout, LEGACY_ROOM_MIGRATION_ID, source, report_json)
            .map_err(|error| LegacyRoomOperationError::Storage(error.to_string()))?;
    Ok(stamp_path)
}

fn cleanup_room_scratch(data_dir: &Path) -> std::io::Result<()> {
    use getter_storage::text_state::{MIGRATIONS_DIR, VAR_LIB_PORTAGE_DIR};

    let targets: [(&str, &[&str]); 3] = [
        (VAR_LIB_PORTAGE_DIR, &[".world.legacy-room-v17"]),
        (
            MIGRATIONS_DIR,
            &[
                LEGACY_ROOM_MIGRATION_ID,
                "legacy-room-v17.pending",
                "legacy-room-v17.report",
            ],
        ),
        (
            MIGRATION_REPORTS_DIR,
            &[
                "migration-imported.json",
                "migration-invalid_db.json",
                "migration-unsupported_db.json",
            ],
        ),
    ];
    if !fs::symlink_metadata(data_dir)?.is_dir() {
        return Ok(());
    }
    'target: for (relative, names) in targets {
        let mut dir = data_dir.to_path_buf();
        // Skip links and non-directories; publication owns report path errors.
        for component in Path::new(relative) {
            dir.push(component);
            match fs::symlink_metadata(&dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => continue 'target,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue 'target,
                Err(e) => return Err(e),
            }
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let filename = entry.file_name();
            let Some((name, pid)) = filename
                .to_str()
                .and_then(|s| s.strip_prefix('.'))
                .and_then(|s| s.strip_suffix(".tmp"))
                .and_then(|s| s.rsplit_once('.'))
            else {
                continue;
            };
            if names.contains(&name)
                && pid
                    .parse::<u32>()
                    .is_ok_and(|n| n != 0 && n.to_string() == pid)
                && entry.file_type()?.is_file()
            {
                fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(())
}

pub fn import_room_db_json(data_dir: &Path, legacy_db: &Path) -> LegacyRoomOperationResult<Value> {
    let db = open_main_db(data_dir)?;
    // Initialize text state before writing world. Otherwise the next startup
    // would reject nonempty migration destinations on a fresh installation.
    store::run_startup_migration(data_dir, &db, true)
        .map_err(|e| LegacyRoomOperationError::Storage(e.to_string()))?;
    let layout = store::layout(data_dir);
    let _lock = ConfigLock::acquire(&layout.config_lock)?;
    cleanup_room_scratch(data_dir).map_err(storage_error)?;
    if is_legacy_room_imported(data_dir, &db)? {
        let records = store::list_tracked_packages(data_dir)?;
        // Older installations may have completed Room import in main.db after
        // text-state migration. Restore only the worker's completion marker.
        if !has_migration_stamp(&layout, LEGACY_ROOM_MIGRATION_ID) {
            atomic_write(
                layout.migrations_dir.join(LEGACY_ROOM_MIGRATION_ID),
                "source = main.db\n",
            )?;
        }
        return Ok(json!({
            "already_imported": true,
            "imported_records": 0,
            "source_counts": {
                "app_rows": 0,
                "extra_app_rows": 0,
                "hub_rows": 0,
                "extra_hub_rows": 0,
            },
            "warnings": [],
            "apps": tracked_packages_json(records),
        }));
    }

    let stamp = layout.migrations_dir.join(LEGACY_ROOM_MIGRATION_ID);
    let pending = stamp.with_extension("pending");
    let staged_world = layout.world.with_file_name(".world.legacy-room-v17");
    // Only the publishing rename consumes the staged name. World itself may
    // have since been edited, even back to its exact pre-import contents.
    let staged = staged_world.try_exists().map_err(storage_error)?;
    let has_pending = pending.try_exists().map_err(storage_error)?;
    let retry_published = has_pending && !staged;
    let mut receipt: ImportReceipt = if retry_published {
        let contents = fs::read_to_string(&pending).map_err(storage_error)?;
        // The final rename may have failed after preparing the stamp body.
        if contents.starts_with("source = legacy-room-db\n") {
            let report =
                fs::read_to_string(stamp.with_extension("report")).map_err(storage_error)?;
            let mut receipt: ImportReceipt =
                serde_json::from_str(&report).map_err(storage_error)?;
            receipt.unresolved = UnresolvedBindings::from_stamp(&contents);
            receipt
        } else {
            serde_json::from_str(&contents).map_err(storage_error)?
        }
    } else {
        if staged {
            // Invalidate the old receipt before discarding an unpublished world.
            if has_pending {
                fs::remove_file(&pending).map_err(storage_error)?;
            }
            fs::remove_file(&staged_world).map_err(storage_error)?;
        }
        import_legacy_room_db(data_dir, legacy_db, &staged_world, &pending)?
    };
    let records = store::list_tracked_packages(data_dir)?;
    if let Some(mut check) = receipt.read_back.take() {
        for record in &records {
            check.expected.remove(&record_digest(record));
        }
        if !check.expected.is_empty()
            && (!retry_published
                || check.has_unchanged_entry(&layout.world, &receipt.unresolved)?)
        {
            return Err(storage_error("legacy import read-back mismatch"));
        }
        receipt.save(&pending)?;
    }
    let ImportReceipt {
        source_file_name,
        imported_records,
        source_counts,
        warnings,
        unresolved,
        ..
    } = receipt;
    let report_path = create_migration_report_with_source_counts(
        data_dir,
        source_file_name.as_deref(),
        "migration.imported",
        "Legacy Room database imported",
        imported_records as u64,
        records.len() as u64,
        &warnings,
        Some(&source_counts),
    )?;
    let report_json = fs::read_to_string(&report_path)
        .map_err(|e| LegacyRoomOperationError::Storage(e.to_string()))?;
    atomic_write(stamp.with_extension("report"), &format!("{report_json}\n"))?;
    let completed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut body = format!("source = legacy-room-db\ncompleted_at_unix = {completed}\n");
    for binding in unresolved.0 {
        body.push_str(&format!("unresolved = {binding}\n"));
    }
    atomic_write(&pending, &body)?;
    fs::rename(pending, stamp).map_err(storage_error)?;
    Ok(json!({
        "report_path": report_path,
        "imported_records": imported_records,
        "source_counts": source_counts,
        "warnings": warnings,
        "apps": tracked_packages_json(records),
    }))
}

pub fn report_list_json(data_dir: &Path) -> LegacyRoomOperationResult<Value> {
    open_initialized_storage(data_dir)?;
    Ok(json!({ "reports": list_migration_reports(data_dir)? }))
}

fn initialize_storage(data_dir: &Path) -> LegacyRoomOperationResult<()> {
    fs::create_dir_all(data_dir).map_err(|source| {
        LegacyRoomOperationError::Storage(format!("failed to create data directory: {source}"))
    })?;
    MainDb::open(data_dir.join(MAIN_DB_FILE))?;
    CacheDb::open(data_dir.join(CACHE_DB_FILE))?;
    Ok(())
}

fn open_initialized_storage(data_dir: &Path) -> LegacyRoomOperationResult<()> {
    initialize_storage(data_dir)
}

fn open_main_db(data_dir: &Path) -> LegacyRoomOperationResult<MainDb> {
    initialize_storage(data_dir)?;
    Ok(MainDb::open(data_dir.join(MAIN_DB_FILE))?)
}

fn storage_error(error: impl std::fmt::Display) -> LegacyRoomOperationError {
    LegacyRoomOperationError::Storage(error.to_string())
}

#[derive(Serialize, Deserialize)]
struct ImportReceipt {
    source_file_name: Option<String>,
    imported_records: usize,
    source_counts: Value,
    warnings: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_back: Option<ReadBack>,
    #[serde(default)]
    unresolved: UnresolvedBindings,
}

// Bind only imported package/alias pairs, never reserve a user repository name.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct UnresolvedBindings(HashSet<String>);

impl UnresolvedBindings {
    fn from_stamp(body: &str) -> Self {
        Self(
            body.lines()
                .filter_map(|line| line.strip_prefix("unresolved = ").map(str::to_owned))
                .collect(),
        )
    }

    pub(crate) fn load(layout: &TextStateLayout) -> Result<Self, TextStateError> {
        Ok(Self::load_if_present(layout)?.unwrap_or_default())
    }

    pub(crate) fn load_if_present(
        layout: &TextStateLayout,
    ) -> Result<Option<Self>, TextStateError> {
        let stamp = layout.migrations_dir.join(LEGACY_ROOM_MIGRATION_ID);
        // Read pending first: the final rename cannot leave a gap between these reads.
        for path in [stamp.with_extension("pending"), stamp] {
            let body = match fs::read_to_string(&path) {
                Ok(body) => body,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound || path.is_dir() => continue,
                Err(source) => return Err(TextStateError::Read { path, source }),
            };
            if body.starts_with('{') {
                let receipt: ImportReceipt =
                    serde_json::from_str(&body).map_err(|e| TextStateError::Parse {
                        path,
                        line: e.line(),
                        reason: e.to_string(),
                    })?;
                return Ok(Some(receipt.unresolved));
            }
            return Ok(Some(Self::from_stamp(&body)));
        }
        Ok(None)
    }

    fn key(id: &PackageId, repo: &RepositoryId) -> String {
        digest(format!("{id}::{repo}"))
    }

    pub(crate) fn contains(&self, id: &PackageId, repo: &RepositoryId) -> bool {
        !self.0.is_empty() && self.0.contains(&Self::key(id, repo))
    }
}

impl ImportReceipt {
    fn save(&self, pending: &Path) -> LegacyRoomOperationResult<()> {
        atomic_write(
            pending,
            &serde_json::to_string(self).map_err(storage_error)?,
        )?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct ReadBack {
    world: String,
    expected: HashSet<String>,
}

impl ReadBack {
    fn has_unchanged_entry(
        &self,
        path: &Path,
        unresolved: &UnresolvedBindings,
    ) -> LegacyRoomOperationResult<bool> {
        let world = match fs::read_to_string(path) {
            Ok(world) => world,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(storage_error(e)),
        };
        if digest(&world) == self.world {
            return Ok(true);
        }
        // Reconstruct import intent from world, independent of disabled sets and live repos.
        for entry in WorldDocument::parse(path, &world)?.entries() {
            let atom = &entry.atom;
            let Some(repo) = &atom.repository else {
                continue;
            };
            if atom.version.is_some() {
                continue;
            }
            let expected = StoredTrackedPackage {
                package_id: atom.package_id.clone(),
                enabled: true,
                favorite: entry.is_favorite(),
                pin_version: entry.pin_version().map(str::to_owned),
                invalid_version_regex: entry.invalid_version_regex().map(str::to_owned),
                include_version_regex: entry.include_version_regex().map(str::to_owned),
                repository_id: Some(repo.clone()),
                package_resolution: if unresolved.contains(&atom.package_id, repo) {
                    StoredPackageResolution::MissingPackageDefinition
                } else {
                    StoredPackageResolution::OfficialRepositoryPackage
                },
            };
            if self.expected.contains(&record_digest(&expected)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    getter_core::hex_lower(Sha256::digest(bytes))
}

fn record_digest(record: &StoredTrackedPackage) -> String {
    digest(
        json!([
            record.package_id.to_string(),
            record.enabled,
            record.favorite,
            record.pin_version,
            record.repository_id.as_ref().map(ToString::to_string),
            record.package_resolution.as_str(),
        ])
        .to_string(),
    )
}

fn import_legacy_room_db(
    data_dir: &Path,
    legacy_db: &Path,
    staged_world: &Path,
    pending: &Path,
) -> LegacyRoomOperationResult<ImportReceipt> {
    let import = read_legacy_room_database(legacy_db)
        .map_err(|source| legacy_db_import_error(data_dir, legacy_db, source))?;
    let imported_records = import.apps.len();
    let source_counts = source_counts_json(&import);
    let mut warnings = import_warnings_json(&import.warnings);
    if import.source_counts.app_rows > 0 && imported_records == 0 {
        let report_path = create_migration_report_with_source_counts(
            data_dir,
            legacy_db.file_name().and_then(|s| s.to_str()),
            "migration.invalid_db",
            "Legacy Room database has app rows but no importable app rows",
            0,
            0,
            &warnings,
            Some(&source_counts),
        )?;
        return Err(LegacyRoomOperationError::InvalidDb { report_path });
    }

    let layout = store::layout(data_dir);
    let repos = store::list_repositories(data_dir)?;
    let local: RepositoryId = LOCAL_REPOSITORY_ALIAS.parse().expect("valid local alias");
    let local_root = layout.repo_root.join(LOCAL_REPOSITORY_ALIAS);
    let configured_local = repos.iter().find(|r| r.id == local);
    // A bare atom would pick up any same-ID package, even on a later sync.
    let mut unresolved = RepositoryId::new("legacy-room-missing").expect("valid alias");
    let mut suffix = 0;
    while repos.iter().any(|repo| repo.id == unresolved) {
        suffix += 1;
        unresolved =
            RepositoryId::new(format!("legacy-room-missing-{suffix}")).expect("valid alias");
    }
    let mut need_local = false;
    let mut additions = WorldDocument::empty(&layout.world);
    let mut seen: HashMap<_, _> = store::list_tracked_packages(data_dir)?
        .into_iter()
        .map(|p| {
            (
                p.package_id,
                p.package_resolution == StoredPackageResolution::MissingPackageDefinition,
            )
        })
        .collect();
    let mut expected = HashSet::new();
    let mut protected = UnresolvedBindings::default();
    for app in &import.apps {
        let mapping = map_legacy_app(&app.app, Some(&app.user_state))
            .map_err(|source| LegacyRoomOperationError::Storage(source.to_string()))?;
        let id = mapping.package_id;
        let row = app.row_id;
        let missing = || {
            json!({
                "code": "legacy.missing_definition",
                "message": format!("No compatible source for legacy app row {row}. Tracking preserved. Rebind the world entry to a verified repository."),
            })
        };
        if let Some(&is_missing) = seen.get(&id) {
            warnings.push(json!({
                "code": "legacy.already_tracked",
                "message": format!("Kept existing state for legacy app row {row}"),
            }));
            if is_missing {
                warnings.push(missing());
            }
            continue;
        }
        let mut repository = None;
        if let Some(script) = packages::render(app) {
            repository = repos.iter().find_map(|repo| {
                let root = repo
                    .path
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| layout.repo_root.join(repo.id.as_str()));
                packages::matches_source(&root, &id, app, &script).then(|| repo.id.clone())
            });
            if repository.is_none() {
                if configured_local
                    .and_then(|r| r.path.as_deref())
                    .is_some_and(|p| Path::new(p) != local_root)
                    || !packages::uses_builtin_modules(&local_root)
                {
                    warnings.push(json!({"code":"legacy.custom_local", "message":format!("Custom local repository left unchanged for row {row}")}));
                } else {
                    store::check_packages_subdir_symlinks(data_dir, "repo/local")
                        .map_err(LegacyRoomOperationError::Storage)?;
                    let exists = local_root
                        .join(id.to_string())
                        .try_exists()
                        .map_err(|e| LegacyRoomOperationError::Storage(e.to_string()))?;
                    if !exists {
                        packages::install(&local_root, &id, app, &script)?;
                    }
                    // A retry can find an already published, not yet configured package.
                    if !exists || packages::matches_source(&local_root, &id, app, &script) {
                        need_local = true;
                        repository = Some(local.clone());
                    }
                }
            }
        }
        seen.insert(id.clone(), repository.is_none());
        if repository.is_none() {
            protected
                .0
                .insert(UnresolvedBindings::key(&id, &unresolved));
            warnings.push(missing());
        }
        let repository = repository.unwrap_or_else(|| unresolved.clone());
        let state = mapping.user_state;
        let annotations = store::build_annotations_preserving_with_rules(
            None,
            state.favorite,
            state.pin_version.as_deref(),
            state.invalid_version_regex.as_deref(),
            state.include_version_regex.as_deref(),
        );
        additions.push_entry(
            Atom::unversioned(id.clone()).with_repository(Some(repository.clone())),
            annotations,
        );
        expected.insert(record_digest(&StoredTrackedPackage {
            package_id: id,
            enabled: true,
            favorite: state.favorite,
            pin_version: state.pin_version,
            invalid_version_regex: state.invalid_version_regex,
            include_version_regex: state.include_version_regex,
            package_resolution: if repository == unresolved {
                StoredPackageResolution::MissingPackageDefinition
            } else {
                StoredPackageResolution::OfficialRepositoryPackage
            },
            repository_id: Some(repository),
        }));
    }
    if need_local && configured_local.is_none() {
        store::upsert_repository_locked(&layout, &local, None, None, Some(false), false)?;
    }
    let read_back = if expected.is_empty() {
        None
    } else {
        let mut world = WorldDocument::load(&layout.world)?.to_text();
        // An unattached trailing pin or tag must not bind to the first import.
        if !world.is_empty() {
            world.push('\n');
        }
        world.push_str(&additions.to_text());
        atomic_write(staged_world, &world)?;
        Some(ReadBack {
            world: digest(world),
            expected,
        })
    };
    let receipt = ImportReceipt {
        source_file_name: legacy_db
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned),
        imported_records,
        source_counts,
        warnings,
        read_back,
        unresolved: protected,
    };
    receipt.save(pending)?;
    if receipt.read_back.is_some() {
        fs::rename(staged_world, &layout.world).map_err(storage_error)?;
    }
    Ok(receipt)
}

fn legacy_db_import_error(
    data_dir: &Path,
    legacy_db: &Path,
    source: LegacyRoomReadError,
) -> LegacyRoomOperationError {
    let (code, unsupported) = match source {
        LegacyRoomReadError::UnsupportedVersion { .. } => ("migration.unsupported_db", true),
        LegacyRoomReadError::Sqlite(_) | LegacyRoomReadError::MissingRequiredTable(_) => {
            ("migration.invalid_db", false)
        }
    };
    let (name, detail) = match source {
        LegacyRoomReadError::Sqlite(_) => (None, "Could not read legacy Room database".to_owned()),
        _ => (
            legacy_db.file_name().and_then(|s| s.to_str()),
            source.to_string(),
        ),
    };
    match create_migration_report_with_source_counts(data_dir, name, code, &detail, 0, 0, &[], None)
    {
        Ok(report_path) if unsupported => LegacyRoomOperationError::UnsupportedDb { report_path },
        Ok(report_path) => LegacyRoomOperationError::InvalidDb { report_path },
        Err(error) => error,
    }
}

fn tracked_packages_json(packages: Vec<StoredTrackedPackage>) -> Vec<Value> {
    packages
        .into_iter()
        .map(|package| {
            json!({
                "id": package.package_id.to_string(),
                "enabled": package.enabled,
                "favorite": package.favorite,
                "pin_version": package.pin_version,
                "repository_id": package.repository_id.map(|id| id.to_string()),
                "package_resolution": package.package_resolution.as_str(),
            })
        })
        .collect()
}

fn source_counts_json(import: &LegacyRoomDbImport) -> Value {
    json!({
        "app_rows": import.source_counts.app_rows,
        "extra_app_rows": import.source_counts.extra_app_rows,
        "hub_rows": import.source_counts.hub_rows,
        "extra_hub_rows": import.source_counts.extra_hub_rows,
    })
}

fn migration_pin_version_notice() -> Value {
    json!({
        "code": "migration.renamed_ignored_version_to_pin_version",
        "message": "Legacy ignored version state was preserved as pin_version",
    })
}

fn import_warnings_json(warnings: &[LegacyRoomImportWarning]) -> Vec<Value> {
    warnings
        .iter()
        .map(|warning| {
            json!({
                "code": warning.code(),
                "message": warning.message(),
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn create_migration_report_with_source_counts(
    data_dir: &Path,
    source_file_name: Option<&str>,
    code: &str,
    detail: &str,
    imported_records: u64,
    tracked_records: u64,
    warnings: &[Value],
    source_counts: Option<&Value>,
) -> LegacyRoomOperationResult<PathBuf> {
    let reports_dir = data_dir.join(MIGRATION_REPORTS_DIR);
    fs::create_dir_all(&reports_dir).map_err(|source| {
        LegacyRoomOperationError::Storage(format!(
            "failed to create migration report directory: {source}"
        ))
    })?;
    let report_path = reports_dir.join(report_file_name(code));
    let report = MigrationReport {
        ok: code == "migration.imported",
        code,
        message: match code {
            "migration.invalid_db" => "Legacy Room database is invalid",
            "migration.unsupported_db" => "Legacy Room database version is not supported",
            "migration.imported" => "Legacy Room data imported",
            _ => "Legacy migration failed",
        },
        source_file_name,
        detail,
        imported_records,
        tracked_records,
        warnings,
        notices: migration_report_notices(code),
        source_counts,
    };
    let contents = serde_json::to_string_pretty(&report).map_err(|source| {
        LegacyRoomOperationError::Storage(format!("failed to serialize report: {source}"))
    })?;
    atomic_write(&report_path, &contents)?;
    Ok(report_path)
}

fn report_file_name(code: &str) -> String {
    format!("{}.json", code.replace('.', "-"))
}

fn migration_report_notices(code: &str) -> Vec<Value> {
    if code == "migration.imported" {
        vec![migration_pin_version_notice()]
    } else {
        Vec::new()
    }
}

fn list_migration_reports(data_dir: &Path) -> LegacyRoomOperationResult<Vec<Value>> {
    let reports_dir = data_dir.join(MIGRATION_REPORTS_DIR);
    if !reports_dir.exists() {
        return Ok(Vec::new());
    }

    let mut report_paths = fs::read_dir(&reports_dir)
        .map_err(|source| {
            LegacyRoomOperationError::Storage(format!("failed to read migration reports: {source}"))
        })?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| {
            LegacyRoomOperationError::Storage(format!(
                "failed to read migration report entry: {source}"
            ))
        })?;
    report_paths.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "json")
    });
    report_paths.sort();

    report_paths
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).map_err(|source| {
                LegacyRoomOperationError::Storage(format!(
                    "failed to read migration report '{}': {source}",
                    path.display()
                ))
            })?;
            let report: Value = serde_json::from_slice(&bytes).map_err(|source| {
                LegacyRoomOperationError::Storage(format!(
                    "failed to parse migration report '{}': {source}",
                    path.display()
                ))
            })?;
            Ok(json!({
                "ok": report.get("ok").and_then(Value::as_bool).unwrap_or(false),
                "code": report.get("code").and_then(Value::as_str).unwrap_or("migration.unknown"),
                "message": report.get("message").and_then(Value::as_str).unwrap_or("Legacy migration report"),
                "source_file_name": report
                    .get("source_file_name")
                    .or_else(|| report.get("bundle_file_name"))
                    .and_then(Value::as_str),
                "imported_records": report.get("imported_records").and_then(Value::as_u64).unwrap_or(0),
                "tracked_records": report.get("tracked_records").and_then(Value::as_u64).unwrap_or(0),
                "warnings": report
                    .get("warnings")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new())),
                "notices": report
                    .get("notices")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new())),
                "source_counts": report.get("source_counts").cloned().unwrap_or(Value::Null),
            }))
        })
        .collect()
}

#[derive(Debug, Serialize)]
struct MigrationReport<'a> {
    ok: bool,
    code: &'a str,
    message: &'a str,
    source_file_name: Option<&'a str>,
    detail: &'a str,
    imported_records: u64,
    tracked_records: u64,
    warnings: &'a [Value],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notices: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_counts: Option<&'a Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_room_db_rejects_malformed_db_with_report() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("legacy.db");
        fs::write(&db_path, b"not sqlite").unwrap();

        let error = import_room_db_json(&temp.path().join("getter"), &db_path).unwrap_err();

        assert!(matches!(error, LegacyRoomOperationError::InvalidDb { .. }));
        assert_eq!(error.code(), "migration.invalid_db");
        assert!(error.report_path().is_some_and(Path::exists));
    }
}
