//! Structured repository/package diagnostics for offline validation.
//!
//! Diagnostics are getter-owned DTOs used by CLI and future app bridges. They
//! describe what getter observed; Flutter should only render them.

use crate::lua::{evaluate_package_directory_script_with_host_bindings, LuaPackageError};
use crate::offline_provider_host::install_offline_stub_provider_host;
use crate::repository::{
    InvalidPackageDirectory, RepositoryLoadError, RepositoryPackageDirectoryLayout,
};
use crate::PackageId;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageValidationDiagnostic {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_id: Option<PackageId>,
    pub location: SourceLocation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryValidationReport {
    pub valid: bool,
    pub diagnostics: Vec<PackageValidationDiagnostic>,
    pub package_count: usize,
    pub network_required: bool,
}

impl RepositoryValidationReport {
    pub fn new(package_count: usize, diagnostics: Vec<PackageValidationDiagnostic>) -> Self {
        let valid = !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error);
        Self {
            valid,
            diagnostics,
            package_count,
            network_required: false,
        }
    }
}

/// Validate a repository path offline.
///
/// This intentionally loads and evaluates local Lua package files only. It must
/// not perform provider/network checks. Package scripts run with deterministic
/// offline stub `getter.provider.*` functions so provider-backed `luaclass`
/// modules can be validated without contacting providers.
pub fn validate_repository_path(path: impl AsRef<Path>) -> RepositoryValidationReport {
    validate_package_directory_repository_path(path.as_ref())
}

fn validate_package_directory_repository_path(root: &Path) -> RepositoryValidationReport {
    let layout = match RepositoryPackageDirectoryLayout::load(root) {
        Ok(layout) => layout,
        Err(error) => {
            return RepositoryValidationReport::new(0, vec![repository_load_diagnostic(error)])
        }
    };
    let mut diagnostics: Vec<_> = layout
        .invalid_packages
        .iter()
        .map(invalid_package_directory_diagnostic)
        .collect();
    let mut package_count = 0usize;
    let repository_id = "validation".parse().expect("static repository id is valid");
    for package in &layout.packages {
        let metadata = match layout.package_metadata(package) {
            Ok(metadata) => metadata,
            Err(error) => {
                diagnostics.push(repository_load_diagnostic(error));
                continue;
            }
        };
        if package.version_scripts.is_empty() {
            diagnostics.push(repository_load_diagnostic(
                RepositoryLoadError::MissingPackageVersionScript {
                    package_id: package.id.clone(),
                },
            ));
            continue;
        }
        let diagnostic_count_before = diagnostics.len();
        for script in &package.version_scripts {
            if let Err(error) = evaluate_package_directory_script_with_host_bindings(
                &repository_id,
                package,
                &metadata,
                script,
                install_offline_stub_provider_host,
            ) {
                diagnostics.push(lua_diagnostic(error, Some(package.id.clone())));
            }
        }
        if diagnostics.len() == diagnostic_count_before {
            package_count += 1;
        }
    }
    RepositoryValidationReport::new(package_count, diagnostics)
}

fn repository_load_diagnostic(error: RepositoryLoadError) -> PackageValidationDiagnostic {
    let (code, path, message) = match error {
        RepositoryLoadError::ReadRootMetadata { path, source } => (
            "repository.read_root_metadata",
            path,
            format!("failed to read repository root metadata: {source}"),
        ),
        RepositoryLoadError::ParseRootMetadata { path, source } => (
            "repository.parse_root_metadata",
            path,
            format!("failed to parse repository root metadata: {source}"),
        ),
        RepositoryLoadError::UnsupportedRootMetadataVersion {
            path,
            found,
            expected,
        } => (
            "repository.unsupported_root_metadata_version",
            path,
            format!("unsupported repository root metadata version {found}; expected {expected}"),
        ),
        RepositoryLoadError::ReadRepositoryRoot { path, source } => (
            "repository.read_root",
            path,
            format!("failed to read repository root: {source}"),
        ),
        RepositoryLoadError::RepositoryId(source) => (
            "repository.invalid_id",
            PathBuf::from("repo"),
            source.to_string(),
        ),
        RepositoryLoadError::MissingGeneratedRepository { alias, path } => (
            "repository.missing_generated_repository",
            path,
            format!("configured generated repository '{alias}' does not exist"),
        ),
        RepositoryLoadError::ReadPackagesDir { path, source } => (
            "repository.read_package_directory",
            path,
            format!("failed to read package directory: {source}"),
        ),
        RepositoryLoadError::InvalidPackagePath { path, reason } => {
            ("repository.invalid_package_path", path, reason)
        }
        RepositoryLoadError::PackageId { path, source } => (
            "repository.invalid_package_id",
            path,
            format!("invalid package id derived from path: {source}"),
        ),
        RepositoryLoadError::HashPackageFile { path, source } => (
            "repository.hash_package_file",
            path,
            format!("failed to hash package file: {source}"),
        ),
        RepositoryLoadError::InvalidPackageLocalFile { path, reason } => {
            ("package.local_file", path, reason)
        }
        RepositoryLoadError::ReadPackageMetadata { path, source } => (
            "package.read_metadata",
            path,
            format!("failed to read package metadata: {source}"),
        ),
        RepositoryLoadError::ParsePackageMetadata { path, source } => (
            "package.parse_metadata",
            path,
            format!("failed to parse package metadata: {source}"),
        ),
        RepositoryLoadError::InvalidPackageMetadata { path, reason } => (
            "package.metadata",
            path,
            reason,
        ),
        RepositoryLoadError::MissingPackageVersionScript { package_id } => (
            "package.missing_version_script",
            PathBuf::from(format!("{package_id}/metadata.jsonc")),
            format!("package '{package_id}' has no enabled version scripts"),
        ),
        RepositoryLoadError::AmbiguousPackageVersionScript { package_id } => (
            "package.ambiguous_version_script",
            PathBuf::from(format!("{package_id}/metadata.jsonc")),
            format!(
                "package '{package_id}' has multiple enabled version scripts; explicit version selection is not implemented"
            ),
        ),
        RepositoryLoadError::MissingLuaApiShebang { path, expected } => (
            "package.lua_api_shebang",
            path,
            format!("Lua version script is missing required shebang '{expected}'"),
        ),
    };
    diagnostic(code, message, path, None, None)
}

fn invalid_package_directory_diagnostic(
    package: &InvalidPackageDirectory,
) -> PackageValidationDiagnostic {
    diagnostic(
        "package.metadata",
        package.reason.clone(),
        package.metadata_path.clone(),
        None,
        package.id.clone(),
    )
}

fn lua_diagnostic(
    error: LuaPackageError,
    fallback_package_id: Option<PackageId>,
) -> PackageValidationDiagnostic {
    match error {
        LuaPackageError::ReadFile { path, source } => diagnostic(
            "package.read_file",
            format!("failed to read Lua package file: {source}"),
            path,
            None,
            fallback_package_id,
        ),
        LuaPackageError::Runtime { path, source } => diagnostic(
            "package.lua_runtime",
            format!("Lua runtime error: {source}"),
            path,
            None,
            fallback_package_id,
        ),
        LuaPackageError::NotATable { path } => diagnostic(
            "package.not_a_table",
            "Lua package did not return a table".to_owned(),
            path,
            None,
            fallback_package_id,
        ),
        LuaPackageError::UnsupportedValue {
            path,
            location,
            value_type,
        } => diagnostic(
            "package.unsupported_value",
            format!("unsupported Lua value at {location}: {value_type}"),
            path,
            Some(location),
            fallback_package_id,
        ),
        LuaPackageError::Schema { path, message } => {
            let field = schema_field_from_message(&message);
            diagnostic("package.schema", message, path, field, fallback_package_id)
        }
        LuaPackageError::Domain { path, message } => {
            diagnostic("package.domain", message, path, None, fallback_package_id)
        }
        LuaPackageError::Repository { path, source } => diagnostic(
            "package.repository",
            source.to_string(),
            path,
            None,
            fallback_package_id,
        ),
    }
}

fn schema_field_from_message(message: &str) -> Option<String> {
    let marker = "field '";
    let start = message.find(marker)? + marker.len();
    let end = message[start..].find('\'')?;
    Some(message[start..start + end].to_owned())
}

fn diagnostic(
    code: impl Into<String>,
    message: impl Into<String>,
    path: PathBuf,
    field: Option<String>,
    package_id: Option<PackageId>,
) -> PackageValidationDiagnostic {
    PackageValidationDiagnostic {
        severity: DiagnosticSeverity::Error,
        code: code.into(),
        message: message.into(),
        package_id,
        location: SourceLocation {
            path: path.to_string_lossy().to_string(),
            field,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn package_directory_repository_has_no_diagnostics() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{ "type": "android:app", "android": { "package_name": "org.fdroid.fdroid" } }"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("1.20.0.lua"),
            "#!/bin/upa-lua v1\nreturn package_version { installed = { { kind = \"android_package\", package_name = \"org.fdroid.fdroid\" } } }",
        )
        .unwrap();

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 1);
        assert!(report.diagnostics.is_empty());
        assert!(!report.network_required);
    }

    #[test]
    fn package_directory_without_shebang_is_reported_as_invalid() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{ "type": "android:app", "android": { "package_name": "org.fdroid.fdroid" } }"#,
        )
        .unwrap();
        fs::write(package_dir.join("1.20.0.lua"), "return package_version {}").unwrap();

        let report = validate_repository_path(temp.path());

        assert!(!report.valid);
        assert_eq!(report.diagnostics[0].code, "package.repository");
        assert!(report.diagnostics[0].message.contains("#!/bin/upa-lua v1"));
    }

    #[test]
    fn package_directory_validator_checks_each_version_script_without_selecting_one() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{ "type": "android:app", "android": { "package_name": "org.fdroid.fdroid" } }"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("1.20.0.lua"),
            "#!/bin/upa-lua v1\nreturn package_version { installed = { { kind = \"android_package\", package_name = \"org.fdroid.fdroid\" } } }",
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            "#!/bin/upa-lua v1\nreturn package_version { installed = { { kind = \"android_package\", package_name = \"org.fdroid.fdroid\" } } }",
        )
        .unwrap();

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 1);
    }

    #[test]
    fn package_directory_metadata_error_is_stable_package_diagnostic() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(package_dir.join("metadata.jsonc"), "[]").unwrap();

        let report = validate_repository_path(temp.path());

        assert!(!report.valid);
        assert_eq!(report.package_count, 0);
        assert_eq!(report.diagnostics[0].code, "package.metadata");
        assert_eq!(
            report.diagnostics[0]
                .package_id
                .as_ref()
                .unwrap()
                .to_string(),
            "android/app/org.fdroid.fdroid"
        );
    }

    #[test]
    fn lua_schema_error_is_stable_package_diagnostic() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{ "type": "android:app", "android": { "package_name": "org.fdroid.fdroid" } }"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            "#!/bin/upa-lua v1\nreturn package_version { source_priority = \"fdroid\" }",
        )
        .unwrap();

        let report = validate_repository_path(temp.path());
        assert!(!report.valid);
        assert_eq!(report.diagnostics[0].code, "package.schema");
        assert_eq!(
            report.diagnostics[0]
                .package_id
                .as_ref()
                .unwrap()
                .to_string(),
            "android/app/org.fdroid.fdroid"
        );
    }

    #[test]
    fn package_version_script_id_field_is_schema_diagnostic() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("android/app/org.fdroid.fdroid");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(
            package_dir.join("metadata.jsonc"),
            r#"{ "type": "android:app", "android": { "package_name": "org.fdroid.fdroid" } }"#,
        )
        .unwrap();
        fs::write(
            package_dir.join("9999.lua"),
            "#!/bin/upa-lua v1\nreturn package_version { id = \"android/app/org.fdroid.fdroid\" }",
        )
        .unwrap();

        let report = validate_repository_path(temp.path());
        assert!(!report.valid);
        assert_eq!(report.diagnostics[0].code, "package.schema");
        assert!(report.diagnostics[0]
            .message
            .contains("must not be declared"));
    }

    fn write_provider_package(root: &Path, id: &str, metadata: &str, script: &str) {
        let package_dir = root.join(id);
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(package_dir.join("metadata.jsonc"), metadata).unwrap();
        fs::write(package_dir.join("9999.lua"), script).unwrap();
    }

    const GITHUB_METADATA: &str = r#"{
  "type": "android:app",
  "android": { "package_name": "org.mozilla.firefox" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#;
    const FDROID_METADATA: &str = r#"{
  "type": "android:app",
  "android": { "package_name": "com.termux.float" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#;
    const GITHUB_SCRIPT: &str = r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
return github_android.package {
  name = "Firefox Browser",
  android_package = "org.mozilla.firefox",
  owner = "mozilla-mobile",
  repo = "fenix",
}
"#;
    const FDROID_SCRIPT: &str = r#"#!/bin/upa-lua v1
local fdroid = require("luaclass.fdroid_android")
return fdroid.package { package_name = "com.termux.float" }
"#;

    #[test]
    fn provider_backed_github_and_fdroid_luaclass_packages_validate_offline() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/github/mozilla-mobile/fenix/org.mozilla.firefox",
            GITHUB_METADATA,
            GITHUB_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/f-droid/app/com.termux.float",
            FDROID_METADATA,
            FDROID_SCRIPT,
        );

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 2);
        assert!(report.diagnostics.is_empty());
        assert!(!report.network_required);
    }

    #[test]
    fn stub_provider_candidates_flow_through_luaclass_install_and_schema() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/github/mozilla-mobile/fenix/org.mozilla.firefox",
            GITHUB_METADATA,
            r#"#!/bin/upa-lua v1
local github_android = require("luaclass.github_android_apk")
local installer = require("luaclass.installer")
local result = getter.provider.github.release_candidates {
  owner = "mozilla-mobile",
  repo = "fenix",
  asset = { include = "%.apk$" },
  include_prereleases = false,
}
assert(result.provider == "github" and result.request == "releases")
assert(#result.candidates == 1)
assert(getter_builtin.provider.github.release_candidates ~= nil)
assert(getter_builtin.provider.fdroid.update_candidates ~= nil)
assert(http_get == nil and getter_builtin.http_get == nil)
return github_android.package {
  android_package = "org.mozilla.firefox",
  owner = "mozilla-mobile",
  repo = "fenix",
  install = installer.android_apk { artifact = "offline-validation.apk" },
}
"#,
        );

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 1);
    }

    #[test]
    fn invalid_lua_in_provider_backed_package_still_fails_validation() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/github/mozilla-mobile/fenix/org.mozilla.firefox",
            GITHUB_METADATA,
            "#!/bin/upa-lua v1\nlocal github_android = require(\"luaclass.github_android_apk\")\nreturn github_android.package {\n",
        );

        let report = validate_repository_path(temp.path());

        assert!(!report.valid);
        assert_eq!(report.diagnostics[0].code, "package.lua_runtime");
    }

    #[test]
    fn missing_luaclass_required_provider_argument_still_fails_validation() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/github/mozilla-mobile/fenix/org.mozilla.firefox",
            GITHUB_METADATA,
            "#!/bin/upa-lua v1\nlocal github_android = require(\"luaclass.github_android_apk\")\nreturn github_android.package { owner = \"mozilla-mobile\" }\n",
        );
        write_provider_package(
            temp.path(),
            "android/f-droid/app/com.termux.float",
            FDROID_METADATA,
            "#!/bin/upa-lua v1\nlocal fdroid = require(\"luaclass.fdroid_android\")\nreturn fdroid.package {}\n",
        );

        let report = validate_repository_path(temp.path());

        assert!(!report.valid);
        assert_eq!(report.package_count, 0);
        assert_eq!(report.diagnostics.len(), 2, "{report:?}");
        assert!(report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code == "package.lua_runtime"));
    }

    #[test]
    fn malformed_direct_provider_arguments_still_fail_validation() {
        for call in [
            r#"getter.provider.github.release_candidates { owner = "o" }"#,
            r#"getter.provider.github.release_candidates { owner = "o", repo = "r", asset = "%.apk$" }"#,
            r#"getter.provider.github.release_candidates { owner = "o", repo = "r", include_prereleases = "yes" }"#,
            r#"getter.provider.github.release_candidates { owner = "o", repo = "r", endpoint_id = 3 }"#,
            r#"getter.provider.fdroid.update_candidates { package_name = "  " }"#,
            r#"getter.provider.fdroid.update_candidates("com.termux.float")"#,
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package(
                temp.path(),
                "android/f-droid/app/com.termux.float",
                FDROID_METADATA,
                &format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n"),
            );

            let report = validate_repository_path(temp.path());

            assert!(!report.valid, "{call} should fail: {report:?}");
            assert_eq!(report.diagnostics[0].code, "package.lua_runtime", "{call}");
        }
    }

    #[test]
    fn broken_metadata_and_invalid_permission_declarations_still_fail_validation() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/github/broken/json/org.example.broken",
            r#"{ "type": "android:app", "android": { "package_name": "org.example.broken" }"#,
            GITHUB_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/github/broken/permission/org.example.permission",
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.example.permission" },
  "lua": { "9999.lua": { "permission": ["allow_free_netwrok"] } }
}"#,
            GITHUB_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/github/broken/missing/org.example.missing",
            r#"{ "type": "android:app" }"#,
            GITHUB_SCRIPT,
        );

        let report = validate_repository_path(temp.path());

        assert!(!report.valid);
        assert_eq!(report.package_count, 0);
        assert_eq!(report.diagnostics.len(), 3, "{report:?}");
        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.code == "package.metadata"
                    || diagnostic.code == "package.parse_metadata"),
            "{report:?}"
        );
    }

    const GITLAB_METADATA: &str = r#"{
  "type": "android:app",
  "android": { "package_name": "com.aurora.store" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#;
    const GITLAB_SCRIPT: &str = r#"#!/bin/upa-lua v1
local gitlab_android = require("luaclass.gitlab_android_apk")
return gitlab_android.package {
  name = "Aurora Store",
  android_package = "com.aurora.store",
  owner = "AuroraOSS",
  repo = "AuroraStore",
}
"#;

    #[test]
    fn provider_backed_gitlab_luaclass_packages_validate_offline() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/gitlab/AuroraOSS/AuroraStore/com.aurora.store",
            GITLAB_METADATA,
            GITLAB_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/gitlab/group/subgroup/app/org.example.nested",
            r#"{
  "type": "android:app",
  "android": { "package_name": "org.example.nested" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#,
            r#"#!/bin/upa-lua v1
local gitlab_android = require("luaclass.gitlab_android_apk")
local installer = require("luaclass.installer")
local result = getter.provider.gitlab.release_candidates {
  owner = "group/subgroup",
  repo = "app",
  asset = { include = "[.]apk$" },
  web_base_url = "https://gitlab.example.org",
  api_base_url = "https://gitlab.example.org/api/v4",
}
assert(result.provider == "gitlab" and result.request == "releases")
assert(result.endpoint_id == "gitlab")
assert(#result.candidates == 1)
assert(getter_builtin.provider.gitlab.release_candidates ~= nil)
assert(http_get == nil and getter_builtin.http_get == nil)
return gitlab_android.package {
  android_package = "org.example.nested",
  owner = "group/subgroup",
  repo = "app",
  install = installer.android_apk { artifact = "offline-validation.apk" },
}
"#,
        );

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 2);
        assert!(report.diagnostics.is_empty());
        assert!(!report.network_required);
    }

    #[test]
    fn invalid_gitlab_packages_still_fail_offline_validation() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/gitlab/broken/missing-repo/com.aurora.store",
            GITLAB_METADATA,
            "#!/bin/upa-lua v1\nlocal gitlab_android = require(\"luaclass.gitlab_android_apk\")\nreturn gitlab_android.package { owner = \"AuroraOSS\" }\n",
        );
        write_provider_package(
            temp.path(),
            "android/gitlab/broken/lua/com.aurora.store",
            GITLAB_METADATA,
            "#!/bin/upa-lua v1\nlocal gitlab_android = require(\"luaclass.gitlab_android_apk\")\nreturn gitlab_android.package {\n",
        );
        write_provider_package(
            temp.path(),
            "android/gitlab/broken/metadata/com.aurora.store",
            r#"{ "type": "android:app", "android": { "package_name": "com.aurora.store" }"#,
            GITLAB_SCRIPT,
        );

        let report = validate_repository_path(temp.path());

        assert!(!report.valid);
        assert_eq!(report.package_count, 0);
        assert_eq!(report.diagnostics.len(), 3, "{report:?}");
    }

    #[test]
    fn malformed_direct_gitlab_provider_arguments_fail_offline_validation() {
        for call in [
            r#"getter.provider.gitlab.release_candidates { owner = "o" }"#,
            r#"getter.provider.gitlab.release_candidates { owner = "  ", repo = "r" }"#,
            r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", asset = "%.apk$" }"#,
            r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", asset = { include = 1 } }"#,
            r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", api_base_url = 3 }"#,
            r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", web_base_url = false }"#,
            r#"getter.provider.gitlab.release_candidates { owner = "o", repo = "r", endpoint_id = 3 }"#,
            r#"getter.provider.gitlab.release_candidates("o/r")"#,
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package(
                temp.path(),
                "android/gitlab/AuroraOSS/AuroraStore/com.aurora.store",
                GITLAB_METADATA,
                &format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n"),
            );

            let report = validate_repository_path(temp.path());

            assert!(!report.valid, "{call} should fail: {report:?}");
            assert_eq!(report.diagnostics[0].code, "package.lua_runtime", "{call}");
        }
    }

    const COOLAPK_METADATA: &str = r#"{
  "type": "android:app",
  "android": { "package_name": "mark.via" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#;
    const COOLAPK_SCRIPT: &str = r#"#!/bin/upa-lua v1
local coolapk_android = require("luaclass.coolapk_android_apk")
return coolapk_android.package {
  name = "Via浏览器",
  package_name = "mark.via",
}
"#;

    #[test]
    fn provider_backed_coolapk_luaclass_packages_validate_offline() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/coolapk/mark.via",
            COOLAPK_METADATA,
            COOLAPK_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/coolapk/com.wonderplay.mhwo",
            r#"{
  "type": "android:app",
  "android": { "package_name": "com.wonderplay.mhwo" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#,
            r#"#!/bin/upa-lua v1
local coolapk_android = require("luaclass.coolapk_android_apk")
local installer = require("luaclass.installer")
local result = getter.provider.coolapk.update_candidates {
  package_name = "com.wonderplay.mhwo",
  endpoint_id = "coolapk",
}
assert(result.provider == "coolapk" and result.request == "detail")
assert(result.endpoint_id == "coolapk")
assert(result.endpoint_url == "https://api2.coolapk.com")
assert(result.package_name == "com.wonderplay.mhwo" and result.available)
assert(#result.candidates == 1 and result.candidates[1].source == "coolapk")
assert(getter_builtin.provider.coolapk.update_candidates ~= nil)
assert(http_get == nil and getter_builtin.http_get == nil)
return coolapk_android.package {
  package_name = "com.wonderplay.mhwo",
  install = installer.android_apk { artifact = "com.wonderplay.mhwo.apk" },
}
"#,
        );

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 2);
        assert!(report.diagnostics.is_empty());
        assert!(!report.network_required);
    }

    #[test]
    fn invalid_coolapk_packages_still_fail_offline_validation() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/coolapk/missing-package-name",
            COOLAPK_METADATA,
            "#!/bin/upa-lua v1\nlocal coolapk_android = require(\"luaclass.coolapk_android_apk\")\nreturn coolapk_android.package { name = \"Via\" }\n",
        );
        write_provider_package(
            temp.path(),
            "android/coolapk/broken-lua",
            COOLAPK_METADATA,
            "#!/bin/upa-lua v1\nlocal coolapk_android = require(\"luaclass.coolapk_android_apk\")\nreturn coolapk_android.package {\n",
        );
        write_provider_package(
            temp.path(),
            "android/coolapk/broken-metadata",
            r#"{ "type": "android:app", "android": { "package_name": "mark.via" }"#,
            COOLAPK_SCRIPT,
        );

        let report = validate_repository_path(temp.path());

        assert!(!report.valid);
        assert_eq!(report.package_count, 0);
        assert_eq!(report.diagnostics.len(), 3, "{report:?}");
    }

    #[test]
    fn malformed_direct_coolapk_provider_arguments_fail_offline_validation() {
        for call in [
            r#"getter.provider.coolapk.update_candidates {}"#,
            r#"getter.provider.coolapk.update_candidates { package_name = "  " }"#,
            r#"getter.provider.coolapk.update_candidates { package_name = 3 }"#,
            r#"getter.provider.coolapk.update_candidates { package_name = "mark.via", endpoint_id = 3 }"#,
            r#"getter.provider.coolapk.update_candidates { package_name = "mark.via", endpoint_id = "mirror" }"#,
            r#"getter.provider.coolapk.update_candidates("mark.via")"#,
            r#"getter_builtin.provider.coolapk.update_candidates {}"#,
            r#"local c = require("luaclass.coolapk_android_apk"); c.package { package_name = "mark.via", endpoint_id = 1 }"#,
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package(
                temp.path(),
                "android/coolapk/mark.via",
                COOLAPK_METADATA,
                &format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n"),
            );

            let report = validate_repository_path(temp.path());

            assert!(!report.valid, "{call} should fail: {report:?}");
            assert_eq!(report.diagnostics[0].code, "package.lua_runtime", "{call}");
        }
    }

    const GOOGLE_PLAY_METADATA: &str = r#"{
  "type": "android:app",
  "android": { "package_name": "com.example.app" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#;
    const GOOGLE_PLAY_SCRIPT: &str = r#"#!/bin/upa-lua v1
local google_play_android = require("luaclass.google_play_android_apk")
return google_play_android.package {
  name = "Example",
  package_name = "com.example.app",
}
"#;
    const MAGISK_METADATA: &str = r#"{
  "type": "magisk:module",
  "magisk": { "module_id": "zygisk-sui" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#;
    const MAGISK_SCRIPT: &str = r#"#!/bin/upa-lua v1
local github_magisk = require("luaclass.github_magisk_module")
local installer = require("luaclass.installer")
return github_magisk.package {
  name = "[Magisk]Sui",
  owner = "RikkaApps",
  repo = "Sui",
  module_id = "zygisk-sui",
  asset = { include = "sui-zygisk" },
  install = installer.magisk_module { artifact = installer.artifact("offline-validation.apk") },
}
"#;

    #[test]
    fn provider_backed_google_play_and_magisk_luaclass_packages_validate_offline() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/google-play/com.example.app",
            GOOGLE_PLAY_METADATA,
            GOOGLE_PLAY_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/google-play/com.example.direct",
            GOOGLE_PLAY_METADATA,
            r#"#!/bin/upa-lua v1
local google_play_android = require("luaclass.google_play_android_apk")
assert(not getter.has_bridge("google_play"))
local result = getter_builtin.provider.google_play.update_candidates {
  package_name = "com.example.app",
  endpoint_id = "google_play",
  locale = "zh-CN",
}
assert(result.provider == "google_play" and result.request == "details")
assert(result.endpoint_id == "google_play" and result.available)
assert(result.package_name == "com.example.app")
assert(#result.candidates == 1 and result.candidates[1].source == "google_play")
assert(http_get == nil and getter_builtin.http_get == nil)
return google_play_android.package {
  package_name = "com.example.app",
  android_package = "com.example.app",
}
"#,
        );
        write_provider_package(
            temp.path(),
            "android/github/RikkaApps/Sui/magisk/zygisk-sui",
            MAGISK_METADATA,
            MAGISK_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/github/yc9559/uperf/magisk/uperf",
            r#"{
  "type": "magisk:module",
  "magisk": { "module_id": "uperf" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#,
            r#"#!/bin/upa-lua v1
local github_magisk = require("luaclass.github_magisk_module")
return github_magisk.package {
  name = "[Magisk]uperf",
  owner = "yc9559",
  repo = "uperf",
  module_id = "uperf",
  asset = { include = "^uperf" },
  include_prereleases = true,
}
"#,
        );

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 4);
        assert!(report.diagnostics.is_empty());
        assert!(!report.network_required);
    }

    #[test]
    fn invalid_google_play_and_magisk_provider_arguments_fail_offline_validation() {
        for (id, metadata, call) in [
            (
                "android/google-play/com.example.app",
                GOOGLE_PLAY_METADATA,
                r#"getter.provider.google_play.update_candidates {}"#,
            ),
            (
                "android/google-play/com.example.app",
                GOOGLE_PLAY_METADATA,
                r#"getter.provider.google_play.update_candidates { package_name = 3 }"#,
            ),
            (
                "android/google-play/com.example.app",
                GOOGLE_PLAY_METADATA,
                r#"getter.provider.google_play.update_candidates { package_name = "com.example.app", endpoint_id = "mirror" }"#,
            ),
            (
                "android/google-play/com.example.app",
                GOOGLE_PLAY_METADATA,
                r#"getter.provider.google_play.update_candidates { package_name = "com.example.app", locale = 1 }"#,
            ),
            (
                "android/google-play/com.example.app",
                GOOGLE_PLAY_METADATA,
                r#"getter_builtin.provider.google_play.update_candidates {}"#,
            ),
            (
                "android/google-play/com.example.app",
                GOOGLE_PLAY_METADATA,
                r#"local g = require("luaclass.google_play_android_apk"); return g.package { name = "Example" }"#,
            ),
            (
                "android/google-play/com.example.app",
                GOOGLE_PLAY_METADATA,
                r#"local g = require("luaclass.google_play_android_apk"); return g.package { package_name = "com.other.app" }"#,
            ),
            (
                "android/github/RikkaApps/Sui/magisk/zygisk-sui",
                MAGISK_METADATA,
                r#"local m = require("luaclass.github_magisk_module"); return m.package { owner = "RikkaApps", repo = "Sui" }"#,
            ),
            (
                "android/github/RikkaApps/Sui/magisk/zygisk-sui",
                MAGISK_METADATA,
                r#"local m = require("luaclass.github_magisk_module"); return m.package { owner = "RikkaApps", repo = "Sui", module_id = "zygisk-sui", include_prereleases = "yes" }"#,
            ),
            (
                "android/github/RikkaApps/Sui/magisk/zygisk-sui",
                MAGISK_METADATA,
                r#"local m = require("luaclass.github_magisk_module"); return m.package { owner = "RikkaApps", repo = "Sui", module_id = "other" }"#,
            ),
            (
                "android/github/RikkaApps/Sui/magisk/zygisk-sui",
                r#"{ "type": "magisk:module", "magisk": { "module_id": "zygisk-sui" }"#,
                MAGISK_SCRIPT,
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let script = if call.starts_with("#!") {
                call.to_owned()
            } else {
                format!("#!/bin/upa-lua v1\n{call}\nreturn package_version {{}}\n")
            };
            let script = if call.contains("return g.package") || call.contains("return m.package") {
                format!("#!/bin/upa-lua v1\n{call}\n")
            } else {
                script
            };
            write_provider_package(temp.path(), id, metadata, &script);

            let report = validate_repository_path(temp.path());

            assert!(!report.valid, "{call} should fail: {report:?}");
        }
    }

    const LSPOSED_METADATA: &str = r#"{
  "type": "android:app",
  "android": { "package_name": "io.github.vahuaer.bosshelper" },
  "lua": { "9999.lua": { "permission": ["allow_free_network"] } }
}"#;
    const LSPOSED_SCRIPT: &str = r#"#!/bin/upa-lua v1
local lsposed_android = require("luaclass.lsposed_android_apk")
return lsposed_android.package {
  name = "BOSS Auto",
  package_name = "io.github.vahuaer.bosshelper",
}
"#;

    #[test]
    fn provider_backed_lsposed_luaclass_packages_validate_offline() {
        let temp = tempfile::tempdir().unwrap();
        write_provider_package(
            temp.path(),
            "android/lsposed/io.github.vahuaer.bosshelper",
            LSPOSED_METADATA,
            LSPOSED_SCRIPT,
        );
        write_provider_package(
            temp.path(),
            "android/lsposed/backup",
            LSPOSED_METADATA,
            r#"#!/bin/upa-lua v1
local lsposed_android = require("luaclass.lsposed_android_apk")
local installer = require("luaclass.installer")
local result = getter.provider.lsposed.update_candidates {
  package_name = "io.github.vahuaer.bosshelper",
  endpoint_id = "backup",
  include_prereleases = true,
}
assert(result.provider == "lsposed" and result.request == "modules")
assert(result.endpoint_id == "backup" and result.available)
assert(result.endpoint_url == "https://backup.modules.lsposed.org/modules.json")
assert(result.package_name == "io.github.vahuaer.bosshelper")
assert(#result.candidates == 1 and result.candidates[1].source == "lsposed")
local custom = getter_builtin.provider.lsposed.update_candidates {
  package_name = "io.github.vahuaer.bosshelper",
  modules_url = "https://mirror.example/modules.json",
}
assert(custom.endpoint_id == "custom")
assert(http_get == nil and getter_builtin.http_get == nil)
return lsposed_android.package {
  package_name = "io.github.vahuaer.bosshelper",
  endpoint_id = "official",
  install = installer.android_apk { artifact = "io.github.vahuaer.bosshelper.apk" },
}
"#,
        );

        let report = validate_repository_path(temp.path());

        assert!(report.valid, "{report:?}");
        assert_eq!(report.package_count, 2);
        assert!(report.diagnostics.is_empty());
        assert!(!report.network_required);
    }

    #[test]
    fn malformed_lsposed_provider_arguments_fail_offline_validation() {
        for call in [
            r#"getter.provider.lsposed.update_candidates {}"#,
            r#"getter.provider.lsposed.update_candidates { package_name = "  " }"#,
            r#"getter.provider.lsposed.update_candidates { package_name = 3 }"#,
            r#"getter.provider.lsposed.update_candidates { package_name = "a.b", endpoint_id = 3 }"#,
            r#"getter.provider.lsposed.update_candidates { package_name = "a.b", endpoint_id = "mirror" }"#,
            r#"getter.provider.lsposed.update_candidates { package_name = "a.b", modules_url = "file:///tmp/modules.json" }"#,
            r#"getter.provider.lsposed.update_candidates { package_name = "a.b", endpoint_id = "backup", modules_url = "https://modules.lsposed.org/modules.json" }"#,
            r#"getter.provider.lsposed.update_candidates { package_name = "a.b", include_prereleases = "yes" }"#,
            r#"getter_builtin.provider.lsposed.update_candidates {}"#,
            r#"local l = require("luaclass.lsposed_android_apk"); l.package { name = "x" }"#,
            r#"local l = require("luaclass.lsposed_android_apk"); l.package { package_name = "a.b", include_prereleases = 1 }"#,
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_provider_package(
                temp.path(),
                "android/lsposed/broken",
                LSPOSED_METADATA,
                &format!(
                    "#!/bin/upa-lua v1
{call}
return package_version {{}}
"
                ),
            );

            let report = validate_repository_path(temp.path());

            assert!(!report.valid, "{call} should fail: {report:?}");
            assert_eq!(report.diagnostics[0].code, "package.lua_runtime", "{call}");
        }
    }
}
