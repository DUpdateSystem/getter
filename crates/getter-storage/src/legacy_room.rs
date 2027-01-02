//! Legacy Room migration mapping tests and pure mapping helpers.
//!
//! This module owns Rust-side interpretation of legacy Room data. Android and
//! Flutter adapters may locate/checkpoint/copy the old SQLite files, but package
//! identity, user-state mapping, warnings, and target semantics live here.

use getter_core::PackageId;
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

pub const LEGACY_ROOM_SUPPORTED_VERSION: u32 = 17;
const LEGACY_ANDROID_APP_TYPE: &str = "android_app_package";
const LEGACY_ANDROID_MAGISK_MODULE_TYPE: &str = "android_magisk_module";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyAppKind {
    Android,
    Magisk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyAppRecord {
    pub kind: LegacyAppKind,
    pub installed_id: String,
    pub official_package_available: bool,
    pub common_conversion_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyExtraAppRecord {
    pub ignored_version: Option<String>,
    pub favorite: bool,
    pub invalid_version_regex: Option<String>,
    pub include_version_regex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyAppMapping {
    pub package_id: PackageId,
    pub package_resolution: LegacyPackageResolution,
    pub user_state: LegacyUserStateMapping,
    pub warnings: Vec<LegacyMigrationWarning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyPackageResolution {
    OfficialRepositoryPackage,
    GenerateLocalPackage,
    MissingPackageDefinition,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyUserStateMapping {
    pub pin_version: Option<String>,
    pub favorite: bool,
    pub invalid_version_regex: Option<String>,
    pub include_version_regex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyMigrationWarning {
    MissingPackageDefinition { package_id: PackageId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyRoomDbImport {
    pub version: u32,
    pub source_counts: LegacyRoomSourceCounts,
    pub apps: Vec<LegacyRoomImportedApp>,
    pub warnings: Vec<LegacyRoomImportWarning>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyRoomSourceCounts {
    pub app_rows: u64,
    pub extra_app_rows: u64,
    pub hub_rows: u64,
    pub extra_hub_rows: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyRoomImportedApp {
    pub row_id: i64,
    pub name: String,
    pub project: Option<LegacyProject>,
    pub app: LegacyAppRecord,
    pub user_state: LegacyExtraAppRecord,
    /// Explicit source order, or the cloud/default order if none was stored.
    pub hub_uuids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyProject {
    pub provider_id: &'static str,
    pub owner: String,
    pub repo: String,
}

/// A legacy hub UUID getter knows how to name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyHubMapping {
    pub uuid: &'static str,
    pub provider_id: &'static str,
    pub endpoint_id: Option<&'static str>,
    /// True when the provider runs inside getter. False when it needs a proxy.
    pub in_getter: bool,
}

const LEGACY_HUBS: &[LegacyHubMapping] = &[
    LegacyHubMapping {
        uuid: "fd9b2602-62c5-4d55-bd1e-0d6537714ca0",
        provider_id: "github",
        endpoint_id: None,
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "56fca689-47a7-496a-b290-8bd717c06960",
        provider_id: "github",
        endpoint_id: Some("accelerator"),
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "a84e2fbe-1478-4db5-80ae-75d00454c7eb",
        provider_id: "gitlab",
        endpoint_id: None,
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "0aacd531-ebac-44d4-92da-5dfcb70e4592",
        provider_id: "gitlab-commit",
        endpoint_id: None,
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "6a6d590b-1809-41bf-8ce3-7e3f6c8da945",
        provider_id: "fdroid",
        endpoint_id: Some("official"),
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "a2631981-6de7-4d31-a172-ae934f53bf51",
        provider_id: "fdroid",
        endpoint_id: Some("izzyondroid"),
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "401e6259-2eab-46f0-8e8a-d2bfafedf5bf",
        provider_id: "lsposed",
        endpoint_id: None,
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "1c010cc9-cff8-4461-8993-a86cd190d377",
        provider_id: "coolapk",
        endpoint_id: None,
        in_getter: true,
    },
    LegacyHubMapping {
        uuid: "65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa",
        provider_id: "google-play",
        endpoint_id: None,
        in_getter: false,
    },
];

pub fn map_legacy_hub_uuid(uuid: &str) -> Option<&'static LegacyHubMapping> {
    LEGACY_HUBS
        .iter()
        .find(|hub| hub.uuid.eq_ignore_ascii_case(uuid))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyRoomImportWarning {
    SkippedApp {
        row_id: i64,
        reason: String,
    },
    SkippedExtraApp {
        row_id: i64,
        reason: String,
    },
    UnconvertedField {
        row_id: i64,
        field: &'static str,
    },
    DroppedHubRows {
        rows: u64,
    },
    DroppedExtraHubRows {
        rows: u64,
    },
    MappedLegacyHub {
        uuid: String,
        provider_id: String,
        endpoint_id: Option<String>,
    },
    UnmappedLegacyHub {
        uuid: String,
    },
}

impl LegacyRoomImportWarning {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SkippedApp { .. } => "legacy.skipped_app",
            Self::SkippedExtraApp { .. } => "legacy.skipped_extra_app",
            Self::UnconvertedField { .. } => "legacy.unconverted_field",
            Self::DroppedHubRows { .. } => "legacy.dropped_hub_rows",
            Self::DroppedExtraHubRows { .. } => "legacy.dropped_extra_hub_rows",
            Self::MappedLegacyHub { .. } => "legacy.mapped_hub",
            Self::UnmappedLegacyHub { .. } => "legacy.unmapped_hub",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::SkippedApp { row_id, reason } => {
                format!("Skipped legacy app row {row_id}: {reason}")
            }
            Self::SkippedExtraApp { row_id, reason } => {
                format!("Skipped legacy extra_app row {row_id}: {reason}")
            }
            Self::UnconvertedField { row_id, field } => {
                format!("Legacy app row {row_id}: {field} remains in the original database")
            }
            Self::DroppedHubRows { rows } => {
                format!(
                    "Legacy hub objects not copied (including auth and custom settings): {rows}"
                )
            }
            Self::DroppedExtraHubRows { rows } => {
                format!("Legacy global and URL replacement settings not copied: {rows}")
            }
            Self::MappedLegacyHub {
                provider_id,
                endpoint_id,
                ..
            } => format!(
                "Legacy hub maps to provider {provider_id}{}",
                endpoint_id
                    .as_ref()
                    .map(|endpoint| format!(" endpoint {endpoint}"))
                    .unwrap_or_default()
            ),
            Self::UnmappedLegacyHub { .. } => {
                "A legacy hub has no getter provider mapping".to_owned()
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LegacyRoomMappingError {
    #[error("legacy installed id is empty")]
    EmptyInstalledId,
    #[error("invalid legacy installed id")]
    InvalidInstalledId,
    #[error("failed to construct target package id: {0}")]
    PackageId(#[from] getter_core::PackageIdError),
}

#[derive(Debug, thiserror::Error)]
pub enum LegacyRoomReadError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("unsupported legacy Room database version {found}; expected {expected}")]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("legacy Room database is missing required table '{0}'")]
    MissingRequiredTable(&'static str),
}

pub fn map_legacy_app(
    app: &LegacyAppRecord,
    extra: Option<&LegacyExtraAppRecord>,
) -> Result<LegacyAppMapping, LegacyRoomMappingError> {
    let package_id = map_legacy_package_id(app.kind, &app.installed_id)?;
    let package_resolution = if app.official_package_available {
        LegacyPackageResolution::OfficialRepositoryPackage
    } else if app.common_conversion_available {
        LegacyPackageResolution::GenerateLocalPackage
    } else {
        LegacyPackageResolution::MissingPackageDefinition
    };
    let warnings = match package_resolution {
        LegacyPackageResolution::MissingPackageDefinition => {
            vec![LegacyMigrationWarning::MissingPackageDefinition {
                package_id: package_id.clone(),
            }]
        }
        _ => Vec::new(),
    };
    let user_state = LegacyUserStateMapping {
        pin_version: extra.and_then(|extra| extra.ignored_version.clone()),
        favorite: extra.is_some_and(|extra| extra.favorite),
        invalid_version_regex: extra.and_then(|extra| extra.invalid_version_regex.clone()),
        include_version_regex: extra.and_then(|extra| extra.include_version_regex.clone()),
    };
    Ok(LegacyAppMapping {
        package_id,
        package_resolution,
        user_state,
        warnings,
    })
}

pub fn map_legacy_package_id(
    kind: LegacyAppKind,
    installed_id: &str,
) -> Result<PackageId, LegacyRoomMappingError> {
    if installed_id.is_empty() {
        return Err(LegacyRoomMappingError::EmptyInstalledId);
    }
    // PackageId allows nested names. An installed id is exactly one file name.
    if !safe_segment(installed_id) {
        return Err(LegacyRoomMappingError::InvalidInstalledId);
    }
    let prefix = match kind {
        LegacyAppKind::Android => "android",
        LegacyAppKind::Magisk => "magisk",
    };
    Ok(format!("{prefix}/{installed_id}").parse()?)
}

pub fn read_legacy_room_database(path: &Path) -> Result<LegacyRoomDbImport, LegacyRoomReadError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let version = legacy_user_version(&conn)?;
    if version != LEGACY_ROOM_SUPPORTED_VERSION {
        return Err(LegacyRoomReadError::UnsupportedVersion {
            found: version,
            expected: LEGACY_ROOM_SUPPORTED_VERSION,
        });
    }
    if !table_exists(&conn, "app")? {
        return Err(LegacyRoomReadError::MissingRequiredTable("app"));
    }

    let mut warnings = Vec::new();
    report_transient_marks(&conn, &mut warnings)?;
    let hubs = read_hubs(&conn)?;
    let apps = read_apps(&conn, &hubs, &mut warnings)?;
    let source_counts = LegacyRoomSourceCounts {
        app_rows: table_row_count(&conn, "app")?.unwrap_or(0),
        extra_app_rows: table_row_count(&conn, "extra_app")?.unwrap_or(0),
        hub_rows: table_row_count(&conn, "hub")?.unwrap_or(0),
        extra_hub_rows: table_row_count(&conn, "extra_hub")?.unwrap_or(0),
    };
    if source_counts.hub_rows > 0 {
        warnings.push(LegacyRoomImportWarning::DroppedHubRows {
            rows: source_counts.hub_rows,
        });
        record_hub_mappings(&hubs, &mut warnings);
    }
    if source_counts.extra_hub_rows > 0 {
        warnings.push(LegacyRoomImportWarning::DroppedExtraHubRows {
            rows: source_counts.extra_hub_rows,
        });
    }

    Ok(LegacyRoomDbImport {
        version,
        source_counts,
        apps,
        warnings,
    })
}

fn legacy_user_version(conn: &Connection) -> Result<u32, LegacyRoomReadError> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(version)
}

fn read_apps(
    conn: &Connection,
    hubs: &[LegacyHub],
    warnings: &mut Vec<LegacyRoomImportWarning>,
) -> Result<Vec<LegacyRoomImportedApp>, LegacyRoomReadError> {
    let mut stmt = conn.prepare(
        r#"
SELECT id, app_id, ignore_version_number, star, enable_hub_list, name, cloud_config,
       invalid_version_number_field_regex, include_version_number_field_regex
FROM app
ORDER BY id ASC
"#,
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<i64>>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, Option<String>>(6)?,
            row.get::<_, Option<String>>(7)?,
            row.get::<_, Option<String>>(8)?,
        ))
    })?;

    let mut apps = Vec::new();
    for row in rows {
        let (
            row_id,
            app_id_json,
            ignored_version,
            star,
            enable_hub_list,
            name,
            cloud,
            exclude,
            include,
        ) = row?;
        let app_id = match parse_app_id_map(&app_id_json) {
            Ok(app_id) => app_id,
            Err(reason) => {
                warnings.push(LegacyRoomImportWarning::SkippedApp { row_id, reason });
                continue;
            }
        };
        let (kind, installed_id) = match installed_id_from_app_id(&app_id) {
            Ok(target) => target,
            Err(reason) => {
                warnings.push(LegacyRoomImportWarning::SkippedApp { row_id, reason });
                continue;
            }
        };
        if map_legacy_package_id(kind, &installed_id).is_err() {
            warnings.push(LegacyRoomImportWarning::SkippedApp {
                row_id,
                reason: "invalid installed id".into(),
            });
            continue;
        }
        let mut warn =
            |field| warnings.push(LegacyRoomImportWarning::UnconvertedField { row_id, field });
        let clean_regex = |raw: Option<String>,
                           label: &'static str,
                           warn: &mut dyn FnMut(&'static str)|
         -> Option<String> {
            raw.and_then(|s| {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return None;
                }
                if trimmed.contains('\n') || trimmed.contains('\r') {
                    warn(label);
                    return None;
                }
                Some(trimmed.to_owned())
            })
        };
        let invalid_version_regex = clean_regex(exclude, "invalid version filter", &mut warn);
        let include_version_regex = clean_regex(include, "include version filter", &mut warn);
        let config = cloud
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        if cloud.is_some() && config.is_none() {
            warn("cloud_config");
        }
        let config = config.unwrap_or_default();
        let mut hub_uuids = parse_hub_uuid_list(enable_hub_list.as_deref());
        // 0.20.1 AppEntity.getEnableSortHubList promotes the cloud source.
        if let Some(base) = config["base_hub_uuid"].as_str().filter(|s| !s.is_empty()) {
            hub_uuids.retain(|id| !id.eq_ignore_ascii_case(base));
            hub_uuids.insert(0, base.to_owned());
        }
        // 0.20.1 only falls back when the original list (including cloud) was
        // empty. Disabling a hub deletes its row but leaves app references.
        let explicit_sources = !hub_uuids.is_empty();
        if !explicit_sources {
            hub_uuids.extend(hubs.iter().map(|hub| hub.uuid.clone()));
        }
        // Resolve before exclusions: removing one project host must not move
        // its coordinates to the remaining host.
        let project = project_coordinates(&app_id, &config, &hub_uuids);
        let mut active = Vec::new();
        for uuid in hub_uuids {
            let Some(hub) = hubs.iter().find(|hub| hub.uuid.eq_ignore_ascii_case(&uuid)) else {
                if explicit_sources {
                    warn("disabled source");
                }
                continue;
            };
            let Some(mapping) = map_legacy_hub_uuid(&uuid) else {
                continue;
            };
            let coordinates = project
                .as_ref()
                .filter(|p| p.provider_id == mapping.provider_id);
            if LegacyHub::matches(&hub.ignored, &app_id, coordinates) {
                continue;
            }
            // The default GitHub host cannot reproduce the accelerator endpoint.
            if mapping.endpoint_id == Some("accelerator") {
                if explicit_sources {
                    warn("GitHub accelerator");
                }
                continue;
            }
            if project_provider(&uuid).is_some() && coordinates.is_none() {
                if explicit_sources {
                    warn("unresolved project source");
                }
                continue;
            }
            active.push(hub.uuid.clone());
        }
        let pin = ignored_version.filter(|v| {
            if v.trim().is_empty() {
                return false;
            }
            if v.chars().any(|c| c.is_whitespace() || c.is_control()) {
                warn("invalid version");
                return false;
            }
            true
        });
        apps.push(LegacyRoomImportedApp {
            row_id,
            name,
            project,
            app: LegacyAppRecord {
                kind,
                installed_id,
                official_package_available: false,
                common_conversion_available: false,
            },
            user_state: LegacyExtraAppRecord {
                ignored_version: pin,
                favorite: star.unwrap_or(0) != 0,
                invalid_version_regex,
                include_version_regex,
            },
            hub_uuids: active,
        });
    }
    Ok(apps)
}

fn parse_hub_uuid_list(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(raw)
        .unwrap_or_else(|_| raw.split_whitespace().map(str::to_owned).collect())
}

fn safe_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-+".contains(&c))
}

fn project_provider(uuid: &str) -> Option<&'static str> {
    match map_legacy_hub_uuid(uuid)?.provider_id {
        provider @ ("github" | "gitlab" | "gitlab-commit") => Some(provider),
        _ => None,
    }
}

fn project_coordinates(
    app: &HashMap<String, String>,
    config: &Value,
    hubs: &[String],
) -> Option<LegacyProject> {
    let info = &config["info"];
    let base = config["base_hub_uuid"].as_str().and_then(project_provider);
    let url = info["url"].as_str().and_then(|url| {
        let url = url.trim().split(['?', '#']).next()?.trim_end_matches('/');
        let (scheme, rest) = url.split_once("://")?;
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return None;
        }
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = host
            .strip_suffix(":443")
            .or_else(|| host.strip_suffix(":80"))
            .unwrap_or(host);
        if host.eq_ignore_ascii_case("github.com") {
            Some(("github", path))
        } else if host.eq_ignore_ascii_case("gitlab.com") {
            Some(("gitlab", path))
        } else {
            None
        }
    });
    let mut providers = hubs.iter().filter_map(|id| project_provider(id));
    let provider_id = match (base, url) {
        (Some(base), Some((host, _))) if base != host => return None,
        (Some(base), _) => base,
        (_, Some((host, _))) => host,
        _ => {
            let first = providers.next()?;
            if providers.any(|provider| provider != first) {
                return None;
            }
            first
        }
    };
    // A GitLab commit is not a GitHub or GitLab release.
    if provider_id == "gitlab-commit" {
        return None;
    }
    // Take a complete pair from one record, never half from each.
    let extra = &info["extra_map"];
    let (owner, repo) = app
        .get("owner")
        .zip(app.get("repo"))
        .map(|(owner, repo)| (owner.as_str(), repo.as_str()))
        .or_else(|| extra["owner"].as_str().zip(extra["repo"].as_str()))
        .or_else(|| url?.1.split_once('/'))?;
    (safe_segment(owner) && safe_segment(repo)).then(|| LegacyProject {
        provider_id,
        owner: owner.to_owned(),
        repo: repo.to_owned(),
    })
}

struct LegacyHub {
    uuid: String,
    ignored: Vec<Value>,
}

impl LegacyHub {
    fn matches(
        list: &[Value],
        app: &HashMap<String, String>,
        project: Option<&LegacyProject>,
    ) -> bool {
        list.iter().filter_map(Value::as_object).any(|keys| {
            !keys.is_empty()
                && keys.iter().all(|(key, value)| {
                    let actual = match (key.as_str(), project) {
                        ("owner", Some(p)) => Some(&p.owner),
                        ("repo", Some(p)) => Some(&p.repo),
                        _ => app.get(key),
                    };
                    actual.is_some_and(|s| value.as_str() == Some(s.as_str()))
                })
        })
    }
}

fn read_hubs(conn: &Connection) -> Result<Vec<LegacyHub>, LegacyRoomReadError> {
    if !table_exists(conn, "hub")? {
        return Ok(Vec::new());
    }
    // Match 0.20.1 HubDao.loadAll: HubManager preserves the query's enumeration order.
    let mut stmt = conn.prepare("SELECT * FROM hub")?;
    let rows = stmt.query_map([], |row| {
        let ignored: String = row.get("user_ignore_app_id_list")?;
        Ok(LegacyHub {
            uuid: row.get("uuid")?,
            ignored: serde_json::from_str(&ignored).unwrap_or_default(),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn record_hub_mappings(hubs: &[LegacyHub], warnings: &mut Vec<LegacyRoomImportWarning>) {
    for hub in hubs {
        let uuid = hub.uuid.clone();
        if let Some(mapped) = map_legacy_hub_uuid(&uuid) {
            warnings.push(LegacyRoomImportWarning::MappedLegacyHub {
                uuid,
                provider_id: mapped.provider_id.to_owned(),
                endpoint_id: mapped.endpoint_id.map(str::to_owned),
            });
        } else {
            warnings.push(LegacyRoomImportWarning::UnmappedLegacyHub { uuid });
        }
    }
}

// 0.20.1 VersionEntityUtils consults extra_app only for transient apps (id == 0).
// Joining it to tracked packages can resurrect a cleared ignore from another source.
fn report_transient_marks(
    conn: &Connection,
    warnings: &mut Vec<LegacyRoomImportWarning>,
) -> Result<(), LegacyRoomReadError> {
    if !table_exists(conn, "extra_app")? {
        return Ok(());
    }
    let mut stmt =
        conn.prepare("SELECT id FROM extra_app WHERE mark_version_number IS NOT NULL ORDER BY id")?;
    for id in stmt.query_map([], |row| row.get(0))? {
        warnings.push(LegacyRoomImportWarning::SkippedExtraApp {
            row_id: id?,
            reason: "transient source-specific mark retained in original database".into(),
        });
    }
    Ok(())
}

fn parse_app_id_map(value: &str) -> Result<HashMap<String, String>, String> {
    let value: Value = serde_json::from_str(value).map_err(|error| error.to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "app_id must be a JSON object".to_owned())?;
    let mut app_id = HashMap::new();
    for (key, value) in object {
        if let Some(value) = value.as_str().filter(|value| !value.is_empty()) {
            app_id.insert(key.clone(), value.to_owned());
        }
    }
    Ok(app_id)
}

fn installed_id_from_app_id(
    app_id: &HashMap<String, String>,
) -> Result<(LegacyAppKind, String), String> {
    if let Some(module_id) = app_id.get(LEGACY_ANDROID_MAGISK_MODULE_TYPE) {
        return Ok((LegacyAppKind::Magisk, module_id.clone()));
    }
    if let Some(package_name) = app_id.get(LEGACY_ANDROID_APP_TYPE) {
        return Ok((LegacyAppKind::Android, package_name.clone()));
    }
    Err(format!(
        "app_id has no supported '{}' or '{}' value",
        LEGACY_ANDROID_APP_TYPE, LEGACY_ANDROID_MAGISK_MODULE_TYPE
    ))
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, LegacyRoomReadError> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

fn table_row_count(conn: &Connection, table: &str) -> Result<Option<u64>, LegacyRoomReadError> {
    if !table_exists(conn, table)? {
        return Ok(None);
    }
    let count: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })?;
    let count = u64::try_from(count).map_err(|_| {
        LegacyRoomReadError::Sqlite(rusqlite::Error::IntegralValueOutOfRange(0, count))
    })?;
    Ok(Some(count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_legacy_app_maps_to_readable_android_package_id() {
        let mapping = map_legacy_app(
            &LegacyAppRecord {
                kind: LegacyAppKind::Android,
                installed_id: "org.fdroid.fdroid".to_owned(),
                official_package_available: true,
                common_conversion_available: false,
            },
            None,
        )
        .unwrap();

        assert_eq!(mapping.package_id.to_string(), "android/org.fdroid.fdroid");
        assert_eq!(
            mapping.package_resolution,
            LegacyPackageResolution::OfficialRepositoryPackage
        );
        assert!(mapping.warnings.is_empty());
    }

    #[test]
    fn magisk_legacy_app_maps_to_readable_magisk_package_id() {
        let mapping = map_legacy_app(
            &LegacyAppRecord {
                kind: LegacyAppKind::Magisk,
                installed_id: "zygisk-next".to_owned(),
                official_package_available: true,
                common_conversion_available: false,
            },
            None,
        )
        .unwrap();

        assert_eq!(mapping.package_id.to_string(), "magisk/zygisk-next");
    }

    #[test]
    fn common_unofficial_conversion_generates_local_package() {
        let mapping = map_legacy_app(
            &LegacyAppRecord {
                kind: LegacyAppKind::Android,
                installed_id: "com.example.private".to_owned(),
                official_package_available: false,
                common_conversion_available: true,
            },
            None,
        )
        .unwrap();

        assert_eq!(
            mapping.package_resolution,
            LegacyPackageResolution::GenerateLocalPackage
        );
        assert!(mapping.warnings.is_empty());
    }

    #[test]
    fn unmapped_complex_app_preserves_id_and_records_missing_definition_warning() {
        let mapping = map_legacy_app(
            &LegacyAppRecord {
                kind: LegacyAppKind::Android,
                installed_id: "com.example.unmapped".to_owned(),
                official_package_available: false,
                common_conversion_available: false,
            },
            None,
        )
        .unwrap();

        assert_eq!(
            mapping.package_resolution,
            LegacyPackageResolution::MissingPackageDefinition
        );
        assert_eq!(
            mapping.warnings,
            vec![LegacyMigrationWarning::MissingPackageDefinition {
                package_id: "android/com.example.unmapped".parse().unwrap(),
            }]
        );
    }

    #[test]
    fn extra_app_ignore_and_favorite_state_are_preserved_when_present() {
        let mapping = map_legacy_app(
            &LegacyAppRecord {
                kind: LegacyAppKind::Android,
                installed_id: "org.fdroid.fdroid".to_owned(),
                official_package_available: true,
                common_conversion_available: false,
            },
            Some(&LegacyExtraAppRecord {
                ignored_version: Some("1.2.3".to_owned()),
                favorite: true,
                invalid_version_regex: None,
                include_version_regex: None,
            }),
        )
        .unwrap();

        assert_eq!(mapping.user_state.pin_version.as_deref(), Some("1.2.3"));
        assert!(mapping.user_state.favorite);
    }

    #[test]
    fn known_legacy_hubs_map_to_getter_providers() {
        let official = map_legacy_hub_uuid("6a6d590b-1809-41bf-8ce3-7e3f6c8da945").unwrap();
        assert_eq!(official.provider_id, "fdroid");
        assert_eq!(official.endpoint_id, Some("official"));
        let izzy = map_legacy_hub_uuid("A2631981-6DE7-4D31-A172-AE934F53BF51").unwrap();
        assert_eq!(izzy.endpoint_id, Some("izzyondroid"));
        let accelerator = map_legacy_hub_uuid("56fca689-47a7-496a-b290-8bd717c06960").unwrap();
        assert_eq!(accelerator.provider_id, "github");
        assert!(
            !map_legacy_hub_uuid("65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa")
                .unwrap()
                .in_getter
        );
        assert!(map_legacy_hub_uuid("not-a-hub").is_none());
    }

    const FDROID: &str = "6a6d590b-1809-41bf-8ce3-7e3f6c8da945";
    const PLAY: &str = "65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa";
    const GITHUB: &str = "fd9b2602-62c5-4d55-bd1e-0d6537714ca0";
    const GITLAB: &str = "a84e2fbe-1478-4db5-80ae-75d00454c7eb";
    const GITLAB_COMMIT: &str = "0aacd531-ebac-44d4-92da-5dfcb70e4592";

    #[test]
    fn removed_hubs_do_not_return_or_trigger_default_sources() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("legacy.db");
        create_fixture_legacy_db(&path, 17);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!(r#"
            INSERT INTO hub(uuid, hub_config, auth, ignore_app_id_list, user_ignore_app_id_list, sort_point) VALUES
                ('{FDROID}', '{{}}', '{{}}', '[]', '[]', 10),
                ('{PLAY}', '{{}}', '{{}}', '[]', '[]', 20);
            UPDATE app SET enable_hub_list = '{PLAY} {FDROID}';
            INSERT INTO app(name, app_id, enable_hub_list, cloud_config) VALUES
                ('Only', '{{"android_app_package":"org.example.only"}}', '{PLAY}', NULL),
                ('Cloud', '{{"android_app_package":"org.example.cloud"}}', NULL, '{{"base_hub_uuid":"{PLAY}"}}'),
                ('Default', '{{"android_app_package":"org.example.default"}}', NULL, NULL);
        "#)).unwrap();
        let before = read_legacy_room_database(&path).unwrap();
        assert_eq!(before.apps[3].hub_uuids, [FDROID, PLAY]);
        conn.execute(
            "UPDATE hub SET ignore_app_id_list = ?1 WHERE uuid = ?2",
            [r#"[{"android_app_package":"org.example.default"}]"#, FDROID],
        )
        .unwrap();
        conn.execute(
            "UPDATE hub SET ignore_app_id_list = ?1 WHERE uuid = ?2",
            [r#"[{"android_app_package":"org.fdroid.fdroid"}]"#, PLAY],
        )
        .unwrap();
        let ignored = read_legacy_room_database(&path).unwrap();
        assert_eq!(ignored.apps[3].hub_uuids, [FDROID, PLAY]);
        assert_eq!(ignored.apps[0].hub_uuids, [PLAY, FDROID]);
        conn.execute("DELETE FROM hub WHERE uuid = ?1", [PLAY])
            .unwrap();
        let after = read_legacy_room_database(&path).unwrap();
        assert_eq!(after.apps.len(), 4);
        assert_eq!(after.apps[0].hub_uuids, [FDROID]);
        assert!(after.apps[1].hub_uuids.is_empty());
        assert!(after.apps[2].hub_uuids.is_empty());
        assert_eq!(after.apps[3].hub_uuids, [FDROID]);
        assert!(after.apps[0].user_state.favorite);
        assert_eq!(
            after.apps[0].user_state.ignored_version.as_deref(),
            Some("1.10.0")
        );
        assert!(after.warnings.iter().any(|warning| matches!(
            warning,
            LegacyRoomImportWarning::UnconvertedField {
                row_id: 2,
                field: "disabled source"
            }
        )));
        assert!(after.warnings.iter().all(|w| !w.message().contains(PLAY)));
    }

    #[test]
    fn gitlab_identity_cannot_be_reassigned_to_github() {
        let app = HashMap::from([
            ("owner".into(), "Team".into()),
            ("repo".into(), "Client".into()),
        ]);
        let github = GITHUB.to_owned();
        let commit = GITLAB_COMMIT.to_owned();
        let url = "HTTPS://GitLab.COM/Team/Client?ref=main";
        let config = serde_json::json!({"info":{"url":url}});
        let p = project_coordinates(&HashMap::new(), &config, &[github.clone(), GITLAB.into()])
            .unwrap();
        assert_eq!(
            (p.provider_id, p.owner.as_str(), p.repo.as_str()),
            ("gitlab", "Team", "Client")
        );
        let conflict = serde_json::json!({"base_hub_uuid":GITHUB,"info":{"url":url}});
        assert!(project_coordinates(&app, &conflict, std::slice::from_ref(&github)).is_none());
        let base = serde_json::json!({"base_hub_uuid":GITLAB_COMMIT});
        let mixed = [commit, github];
        assert!(project_coordinates(&app, &base, &mixed).is_none());
        assert!(project_coordinates(&app, &Value::Null, &mixed).is_none());
    }

    #[test]
    fn cloud_coordinates_obey_only_their_own_hub_exclusions() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("legacy.db");
        create_fixture_legacy_db(&path, 17);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!(r#"
            INSERT INTO hub(uuid, hub_config, auth, ignore_app_id_list, user_ignore_app_id_list) VALUES
                ('{GITHUB}', '{{}}', '{{}}', '[]', '[]'),
                ('{FDROID}', '{{}}', '{{}}', '[]', '[{{"owner":"sample","repo":"alpha"}}]');
            UPDATE app SET enable_hub_list = '{FDROID} {GITHUB}',
                cloud_config = '{{"base_hub_uuid":"{GITHUB}","info":{{"url":"https://github.com/sample/alpha"}}}}';
            INSERT INTO app(name, app_id, cloud_config) VALUES
                ('Extra', '{{"android_app_package":"org.example.extra"}}', '{{"base_hub_uuid":"{GITHUB}","info":{{"extra_map":{{"owner":"sample","repo":"alpha"}}}}}}');
        "#)).unwrap();
        let before = read_legacy_room_database(&path).unwrap();
        assert_eq!(before.apps[0].hub_uuids, [GITHUB, FDROID]);
        assert_eq!(before.apps[1].hub_uuids, [GITHUB]);
        conn.execute(
            "UPDATE hub SET user_ignore_app_id_list = ?1 WHERE uuid = ?2",
            [r#"[{"owner":"sample","repo":"alpha"}]"#, GITHUB],
        )
        .unwrap();
        let after = read_legacy_room_database(&path).unwrap();
        assert_eq!(after.apps[0].hub_uuids, [FDROID]);
        assert!(after.apps[1].hub_uuids.is_empty());
        assert!(after
            .warnings
            .iter()
            .all(|w| !w.message().contains("sample")));
    }

    #[test]
    fn persisted_app_ignore_wins_over_a_transient_mark() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("legacy.db");
        create_fixture_legacy_db(&db_path, LEGACY_ROOM_SUPPORTED_VERSION);

        let import = read_legacy_room_database(&db_path).unwrap();

        assert_eq!(import.version, LEGACY_ROOM_SUPPORTED_VERSION);
        assert_eq!(import.apps.len(), 1);
        assert_eq!(import.source_counts.app_rows, 1);
        assert_eq!(import.source_counts.extra_app_rows, 1);
        assert_eq!(import.source_counts.hub_rows, 1);
        assert_eq!(import.source_counts.extra_hub_rows, 1);
        assert_eq!(import.apps[0].app.kind, LegacyAppKind::Android);
        assert_eq!(import.apps[0].app.installed_id, "org.fdroid.fdroid");
        assert_eq!(
            import.apps[0].user_state.ignored_version.as_deref(),
            Some("1.10.0")
        );
        assert!(import.apps[0].user_state.favorite);
        assert!(import
            .warnings
            .iter()
            .any(|warning| matches!(warning, LegacyRoomImportWarning::DroppedHubRows { rows: 1 })));
        assert!(import.warnings.iter().any(|warning| matches!(
            warning,
            LegacyRoomImportWarning::UnmappedLegacyHub { uuid } if uuid == "legacy-hub"
        )));
        assert!(import.apps[0].hub_uuids.is_empty());
        assert!(import.warnings.iter().any(|warning| matches!(
            warning,
            LegacyRoomImportWarning::DroppedExtraHubRows { rows: 1 }
        )));
    }

    #[test]
    fn direct_room_reader_maps_magisk_app_id_rows() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("legacy.db");
        create_fixture_legacy_db(&db_path, LEGACY_ROOM_SUPPORTED_VERSION);
        let conn = Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM app", []).unwrap();
        conn.execute("DELETE FROM extra_app", []).unwrap();
        conn.execute(
            "INSERT INTO app(id, name, app_id, ignore_version_number, star) VALUES (1, 'Zygisk Next', ?1, NULL, 0)",
            [r#"{"android_magisk_module":"zygisk-next"}"#],
        )
        .unwrap();
        drop(conn);

        let import = read_legacy_room_database(&db_path).unwrap();

        assert_eq!(import.apps.len(), 1);
        assert_eq!(import.apps[0].app.kind, LegacyAppKind::Magisk);
        assert_eq!(import.apps[0].app.installed_id, "zygisk-next");
        let mapping =
            map_legacy_app(&import.apps[0].app, Some(&import.apps[0].user_state)).unwrap();
        assert_eq!(mapping.package_id.to_string(), "magisk/zygisk-next");
    }

    #[test]
    fn direct_room_reader_skips_invalid_app_rows_without_dropping_valid_apps() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("legacy.db");
        create_fixture_legacy_db(&db_path, LEGACY_ROOM_SUPPORTED_VERSION);
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO app(id, name, app_id, ignore_version_number, star) VALUES (2, 'Broken', 'not-json', NULL, 0)",
            [],
        )
        .unwrap();
        drop(conn);

        let import = read_legacy_room_database(&db_path).unwrap();

        assert_eq!(import.source_counts.app_rows, 2);
        assert_eq!(import.apps.len(), 1);
        assert_eq!(import.apps[0].app.installed_id, "org.fdroid.fdroid");
        assert!(import.warnings.iter().any(|warning| matches!(
            warning,
            LegacyRoomImportWarning::SkippedApp { row_id: 2, .. }
        )));
    }

    #[test]
    fn direct_room_reader_skips_malformed_optional_extra_app_rows() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("legacy.db");
        create_fixture_legacy_db(&db_path, LEGACY_ROOM_SUPPORTED_VERSION);
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO extra_app(id, app_id, mark_version_number) VALUES (2, 'not-json', '9.9.9')",
            [],
        )
        .unwrap();
        drop(conn);

        let import = read_legacy_room_database(&db_path).unwrap();

        assert_eq!(import.apps.len(), 1);
        assert!(import.warnings.iter().any(|warning| {
            matches!(
                warning,
                LegacyRoomImportWarning::SkippedExtraApp { row_id: 2, .. }
            )
        }));
    }

    #[test]
    fn direct_room_reader_rejects_unsupported_schema_version() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("legacy.db");
        create_fixture_legacy_db(&db_path, 16);

        let error = read_legacy_room_database(&db_path).unwrap_err();

        assert!(matches!(
            error,
            LegacyRoomReadError::UnsupportedVersion {
                found: 16,
                expected: LEGACY_ROOM_SUPPORTED_VERSION,
            }
        ));
    }

    fn create_fixture_legacy_db(path: &Path, version: u32) {
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "user_version", version).unwrap();
        conn.execute_batch(
            r#"
CREATE TABLE app (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    app_id TEXT NOT NULL,
    invalid_version_number_field_regex TEXT,
    include_version_number_field_regex TEXT,
    ignore_version_number TEXT,
    cloud_config TEXT,
    enable_hub_list TEXT,
    star INTEGER
);
CREATE TABLE extra_app (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id TEXT NOT NULL,
    mark_version_number TEXT
);
CREATE TABLE hub (
    uuid TEXT PRIMARY KEY,
    hub_config TEXT NOT NULL,
    auth TEXT NOT NULL,
    ignore_app_id_list TEXT NOT NULL,
    applications_mode INTEGER NOT NULL DEFAULT 0,
    user_ignore_app_id_list TEXT NOT NULL,
    sort_point INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE extra_hub (
    id TEXT PRIMARY KEY,
    enable_global INTEGER NOT NULL DEFAULT 0,
    url_replace_search TEXT,
    url_replace_string TEXT
);
"#,
        )
        .unwrap();
        let app_id = r#"{"android_app_package":"org.fdroid.fdroid"}"#;
        conn.execute(
            "INSERT INTO app(id, name, app_id, ignore_version_number, star) VALUES (1, 'F-Droid', ?1, '1.10.0', 1)",
            [app_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO extra_app(id, app_id, mark_version_number) VALUES (1, ?1, '1.20.0')",
            [app_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO hub(uuid, hub_config, auth, ignore_app_id_list, user_ignore_app_id_list) VALUES ('legacy-hub', '{}', '{}', '[]', '[]')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO extra_hub(id, enable_global, url_replace_search, url_replace_string) VALUES ('GLOBAL', 1, 'http://', 'https://')",
            [],
        )
        .unwrap();
    }
}
