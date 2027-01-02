//! Core domain model for the UpgradeAll getter rewrite.
//!
//! `getter-core` owns product/domain behavior. Flutter and Android code are
//! platform/UI adapters and must not reimplement package, repository, update or
//! storage rules.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

pub mod autogen;
#[cfg(feature = "lua")]
pub mod diagnostics;
pub mod generic_source;
#[cfg(feature = "lua")]
pub mod json_view;
pub mod locale;
#[cfg(feature = "lua")]
pub mod lua;
pub mod manifest;
#[cfg(feature = "lua")]
mod offline_provider_host;
pub mod peer;
pub mod provider_setup;
pub mod remediation;
pub mod repository;
pub mod runtime;
pub mod task;
pub mod update;
#[cfg(feature = "lua")]
pub mod xml_view;

/// Error returned when parsing or constructing a [`PackageId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackageIdError {
    #[error("package id is empty")]
    Empty,
    #[error("package id must be '<kind>/<name>'")]
    MissingSeparator,
    #[error("package id kind is empty")]
    EmptyKind,
    #[error("package id name is empty")]
    EmptyName,
    #[error("unsupported package kind '{0}'")]
    UnsupportedKind(String),
    #[error("package id kind '{0}' contains invalid characters")]
    InvalidKind(String),
    #[error("package id name '{0}' contains invalid characters")]
    InvalidName(String),
}

/// Known package target kinds in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageKind {
    Android,
    Magisk,
    Generic,
}

impl PackageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Magisk => "magisk",
            Self::Generic => "generic",
        }
    }
}

impl fmt::Display for PackageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PackageKind {
    type Err = PackageIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "android" => Ok(Self::Android),
            "magisk" => Ok(Self::Magisk),
            "generic" => Ok(Self::Generic),
            other => Err(PackageIdError::UnsupportedKind(other.to_owned())),
        }
    }
}

/// Readable package identifier such as `android/org.fdroid.fdroid`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageId {
    kind: PackageKind,
    name: String,
}

impl PackageId {
    pub fn new(kind: PackageKind, name: impl Into<String>) -> Result<Self, PackageIdError> {
        let name = name.into();
        validate_name(&name)?;
        Ok(Self { kind, name })
    }

    pub fn kind(&self) -> PackageKind {
        self.kind
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind, self.name)
    }
}

impl FromStr for PackageId {
    type Err = PackageIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty() {
            return Err(PackageIdError::Empty);
        }
        let (kind, name) = value
            .split_once('/')
            .ok_or(PackageIdError::MissingSeparator)?;
        if kind.is_empty() {
            return Err(PackageIdError::EmptyKind);
        }
        if name.is_empty() {
            return Err(PackageIdError::EmptyName);
        }
        validate_kind_segment(kind)?;
        validate_name(name)?;
        Ok(Self {
            kind: kind.parse()?,
            name: name.to_owned(),
        })
    }
}

impl TryFrom<String> for PackageId {
    type Error = PackageIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<PackageId> for String {
    fn from(value: PackageId) -> Self {
        value.to_string()
    }
}

/// Repository identifier such as `official`, `community`, `local`, or
/// `autogen`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RepositoryId(String);

impl RepositoryId {
    pub fn new(value: impl Into<String>) -> Result<Self, RepositoryIdError> {
        let value = value.into();
        validate_repository_id(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RepositoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RepositoryId {
    type Err = RepositoryIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<String> for RepositoryId {
    type Error = RepositoryIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<RepositoryId> for String {
    fn from(value: RepositoryId) -> Self {
        value.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepositoryIdError {
    #[error("repository id is empty")]
    Empty,
    #[error("repository id '{0}' contains invalid characters")]
    Invalid(String),
}

/// Higher repository priority wins during overlay resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RepositoryPriority(i32);

impl RepositoryPriority {
    pub const LOCAL: Self = Self(100);
    pub const DEFAULT: Self = Self(0);
    pub const GENERATED_FALLBACK: Self = Self(-1);

    pub const fn new(value: i32) -> Self {
        Self(value)
    }

    pub const fn value(self) -> i32 {
        self.0
    }

    pub fn cmp_winner(self, other: Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl Default for RepositoryPriority {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Ord for RepositoryPriority {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for RepositoryPriority {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Package metadata after repository resolution and Lua validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedPackage {
    pub id: PackageId,
    pub repository: RepositoryId,
    pub name: String,
    #[serde(default)]
    pub installed: Vec<InstalledTarget>,
    #[serde(default)]
    pub permissions: PackagePermissions,
    #[serde(default)]
    pub source_priority: Vec<String>,
    /// Static/offline update candidates declared by package Lua.
    ///
    /// This is a first mock-provider bridge toward ADR-0011 action issuance:
    /// getter still owns selection and action planning, while live provider
    /// execution remains a later runtime slice.
    #[serde(default)]
    pub updates: Vec<UpdateCandidate>,
    /// Optional Portage-style versioned dependency atoms declared by the package.
    #[serde(default, alias = "dependencies", skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<String>,
}

/// Installed target matched by a package, such as an Android package name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstalledTarget {
    AndroidPackage { package_name: String },
    MagiskModule { module_id: String },
    Generic { id: String },
}

/// Package permission declaration relevant to UI warnings and Lua host APIs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagePermissions {
    #[serde(default)]
    pub free_network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installer {
    AndroidApk(AndroidApkInstaller),
    MagiskModule(MagiskModuleInstaller),
    PortableArchive(PortableArchiveInstaller),
    NodePackage(NodePackageInstaller),
    PythonPackage(PythonPackageInstaller),
    Command(InstallerCommand),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerCommand {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<InstallerArg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidApkInstaller {
    pub artifact: InstallerArtifactReference,
}

/// Hands a downloaded module zip to the platform root module installer
/// (Magisk, KernelSU, or APatch on Android).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagiskModuleInstaller {
    pub artifact: InstallerArtifactReference,
}

/// Extracts a downloaded portable desktop archive (`.zip`, `.tar.gz`,
/// `.tar.xz`, `.tar.zst`) into a user-local directory and atomically replaces
/// a previous manual extraction, refusing to overwrite installations managed by
/// an external package manager (Scoop, Homebrew, Nix, Chocolatey, or OS pkg).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableArchiveInstaller {
    /// Optional artifact reference; defaults to the single downloaded artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<InstallerArtifactReference>,
    /// Executable binary file names or relative paths inside the extracted archive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<String>,
    /// Strip a single shared top-level directory from archive paths when extracting.
    #[serde(default)]
    pub strip_top_dir: bool,
    /// Optional destination directory override; defaults to getter's user-local portable app dir.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir: Option<String>,
    /// Package managers recommended for fresh installs (e.g. `["scoop", "homebrew", "nix"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_managers: Vec<String>,
    /// Optional mapping from package manager id (e.g. `"scoop"`, `"nix"`, `"homebrew"`)
    /// to the package name used when recommending or delegating upgrades.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub manager_packages: BTreeMap<String, String>,
}

/// Installs or upgrades a Node.js global package via npm, pnpm, Yarn 1, or Bun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePackageInstaller {
    /// Package name (e.g. `"@deepseek-ai/dsh"` or `"@earendil-works/pi-coding-agent"`).
    pub package: String,
    /// Optional preferred Node package manager (`"npm"`, `"pnpm"`, `"yarn"`, `"bun"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<String>,
    /// Optional Node environment id override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_id: Option<String>,
}

/// Installs or upgrades a Python package via pip, uv, uv_tool, pipx, or poetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonPackageInstaller {
    /// Package name (e.g. `"ruff"` or `"httpie"`).
    pub package: String,
    /// Optional preferred Python package manager (`"pip"`, `"uv"`, `"uv_tool"`, `"pipx"`, `"poetry"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<String>,
    /// Optional Python environment id override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InstallerArg {
    Literal(String),
    Artifact(InstallerArtifactReference),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerArtifactReference {
    pub artifact: String,
}

/// A getter-owned, deferred installer declaration. Package evaluation preserves
/// this JSON value; install operations validate it as an [`InstallerCommand`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InstallerDeclaration(serde_json::Value);

impl InstallerDeclaration {
    pub fn new(value: serde_json::Value) -> Self {
        Self(value)
    }

    pub fn as_json(&self) -> &serde_json::Value {
        &self.0
    }

    pub fn parse(&self) -> Result<Installer, serde_json::Error> {
        let mut value = self.0.clone();
        if let Some(object) = value.as_object_mut() {
            for array_field in ["args", "binaries", "recommended_managers"] {
                if let Some(field) = object.get_mut(array_field) {
                    if field.as_object().is_some_and(serde_json::Map::is_empty) {
                        *field = serde_json::Value::Array(Vec::new());
                    }
                }
            }
        }
        if value.get("kind").is_some() {
            #[derive(Deserialize)]
            #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
            enum TaggedInstaller {
                AndroidApk {
                    artifact: InstallerArtifactReference,
                },
                MagiskModule {
                    artifact: InstallerArtifactReference,
                },
                PortableArchive {
                    #[serde(default)]
                    artifact: Option<InstallerArtifactReference>,
                    #[serde(default)]
                    binaries: Vec<String>,
                    #[serde(default)]
                    strip_top_dir: bool,
                    #[serde(default)]
                    install_dir: Option<String>,
                    #[serde(default)]
                    recommended_managers: Vec<String>,
                    #[serde(default)]
                    manager_packages: BTreeMap<String, String>,
                },
                NodePackage {
                    package: String,
                    #[serde(default)]
                    manager: Option<String>,
                    #[serde(default)]
                    env_id: Option<String>,
                },
                PythonPackage {
                    package: String,
                    #[serde(default)]
                    manager: Option<String>,
                    #[serde(default)]
                    env_id: Option<String>,
                },
            }

            return serde_json::from_value(value).and_then(|installer| match installer {
                TaggedInstaller::AndroidApk { artifact } if artifact.artifact.trim().is_empty() => {
                    Err(<serde_json::Error as serde::de::Error>::custom(
                        "android_apk artifact reference must not be empty",
                    ))
                }
                TaggedInstaller::AndroidApk { artifact } => {
                    Ok(Installer::AndroidApk(AndroidApkInstaller { artifact }))
                }
                TaggedInstaller::MagiskModule { artifact }
                    if artifact.artifact.trim().is_empty() =>
                {
                    Err(<serde_json::Error as serde::de::Error>::custom(
                        "magisk_module artifact reference must not be empty",
                    ))
                }
                TaggedInstaller::MagiskModule { artifact } => {
                    Ok(Installer::MagiskModule(MagiskModuleInstaller { artifact }))
                }
                TaggedInstaller::PortableArchive {
                    artifact: Some(ref r),
                    ..
                } if r.artifact.trim().is_empty() => {
                    Err(<serde_json::Error as serde::de::Error>::custom(
                        "portable_archive artifact reference must not be empty",
                    ))
                }
                TaggedInstaller::PortableArchive {
                    artifact,
                    binaries,
                    strip_top_dir,
                    install_dir,
                    recommended_managers,
                    manager_packages,
                } => Ok(Installer::PortableArchive(PortableArchiveInstaller {
                    artifact,
                    binaries,
                    strip_top_dir,
                    install_dir,
                    recommended_managers,
                    manager_packages,
                })),
                TaggedInstaller::NodePackage { package, .. } if package.trim().is_empty() => {
                    Err(<serde_json::Error as serde::de::Error>::custom(
                        "node_package package name must not be empty",
                    ))
                }
                TaggedInstaller::NodePackage {
                    package,
                    manager,
                    env_id,
                } => Ok(Installer::NodePackage(NodePackageInstaller {
                    package,
                    manager,
                    env_id,
                })),
                TaggedInstaller::PythonPackage { package, .. } if package.trim().is_empty() => {
                    Err(<serde_json::Error as serde::de::Error>::custom(
                        "python_package package name must not be empty",
                    ))
                }
                TaggedInstaller::PythonPackage {
                    package,
                    manager,
                    env_id,
                } => Ok(Installer::PythonPackage(PythonPackageInstaller {
                    package,
                    manager,
                    env_id,
                })),
            });
        }
        serde_json::from_value(value).map(Installer::Command)
    }
}

/// Candidate version/update discovered by provider/package logic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateCandidate {
    pub version: String,
    #[serde(default)]
    pub version_code: Option<i64>,
    #[serde(default)]
    pub changelog: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub artifacts: Vec<UpdateArtifact>,
    #[serde(default)]
    pub install: Option<InstallerDeclaration>,
    /// Optional per-version Portage-style dependency atoms.
    #[serde(default, alias = "dependencies", skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateArtifact {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_url: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    /// Set by Lua rules/luaclasses: this asset is listed for manual selection
    /// only and is never picked by automatic selection. The runner does not
    /// interpret why; classification policy lives in Lua.
    #[serde(default, skip_serializing_if = "is_false")]
    pub manual_only: bool,
}

/// Candidate selected for update after package/user-state policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelectedUpdate {
    pub package_id: PackageId,
    pub candidate: UpdateCandidate,
    #[serde(default)]
    pub artifact: Option<UpdateArtifact>,
}

/// Executable update actions generated by the `resolve` lifecycle phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UpdateAction {
    Download { url: String, file_name: String },
    Install { installer: String, file: String },
    OpenUrl { url: String },
}

fn validate_kind_segment(value: &str) -> Result<(), PackageIdError> {
    if value
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        Ok(())
    } else {
        Err(PackageIdError::InvalidKind(value.to_owned()))
    }
}

fn validate_name(value: &str) -> Result<(), PackageIdError> {
    if value.is_empty() {
        return Err(PackageIdError::EmptyName);
    }
    if value.starts_with('/') || value.ends_with('/') || value.contains("//") {
        return Err(PackageIdError::InvalidName(value.to_owned()));
    }
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'))
    {
        Ok(())
    } else {
        Err(PackageIdError::InvalidName(value.to_owned()))
    }
}

fn validate_repository_id(value: &str) -> Result<(), RepositoryIdError> {
    if value.is_empty() {
        return Err(RepositoryIdError::Empty);
    }
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        Ok(())
    } else {
        Err(RepositoryIdError::Invalid(value.to_owned()))
    }
}

/// Lowercase hexadecimal encoding of raw bytes.
pub fn hex_lower(bytes: impl AsRef<[u8]>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = bytes.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_readable_android_package_id() {
        let id: PackageId = "android/org.fdroid.fdroid".parse().unwrap();
        assert_eq!(id.kind(), PackageKind::Android);
        assert_eq!(id.name(), "org.fdroid.fdroid");
        assert_eq!(id.to_string(), "android/org.fdroid.fdroid");
    }

    #[test]
    fn parses_readable_magisk_package_id() {
        let id: PackageId = "magisk/zygisk-next".parse().unwrap();
        assert_eq!(id.kind(), PackageKind::Magisk);
        assert_eq!(id.name(), "zygisk-next");
        assert_eq!(id.to_string(), "magisk/zygisk-next");
    }

    #[test]
    fn rejects_invalid_package_ids() {
        assert_eq!("".parse::<PackageId>(), Err(PackageIdError::Empty));
        assert_eq!(
            "android".parse::<PackageId>(),
            Err(PackageIdError::MissingSeparator)
        );
        assert_eq!(
            "/org.fdroid.fdroid".parse::<PackageId>(),
            Err(PackageIdError::EmptyKind)
        );
        assert_eq!(
            "android/".parse::<PackageId>(),
            Err(PackageIdError::EmptyName)
        );
        assert_eq!(
            "hub/org.fdroid.fdroid".parse::<PackageId>(),
            Err(PackageIdError::UnsupportedKind("hub".to_owned()))
        );
        assert!("android/org fdroid".parse::<PackageId>().is_err());
    }

    #[test]
    fn repository_priority_higher_number_wins() {
        assert!(RepositoryPriority::LOCAL > RepositoryPriority::DEFAULT);
        assert!(RepositoryPriority::DEFAULT > RepositoryPriority::GENERATED_FALLBACK);
        assert_eq!(RepositoryPriority::LOCAL.value(), 100);
        assert_eq!(RepositoryPriority::DEFAULT.value(), 0);
        assert_eq!(RepositoryPriority::GENERATED_FALLBACK.value(), -1);
    }

    #[test]
    fn parses_typed_installers_without_changing_legacy_command_shape() {
        let android = InstallerDeclaration::new(serde_json::json!({
            "kind": "android_apk",
            "artifact": { "artifact": "app.apk" }
        }));
        assert_eq!(
            android.parse().unwrap(),
            Installer::AndroidApk(AndroidApkInstaller {
                artifact: InstallerArtifactReference {
                    artifact: "app.apk".into(),
                },
            })
        );

        let command = InstallerDeclaration::new(serde_json::json!({
            "executable": "installer",
            "args": {}
        }));
        assert_eq!(
            command.parse().unwrap(),
            Installer::Command(InstallerCommand {
                executable: "installer".into(),
                args: Vec::new(),
            })
        );
    }

    #[test]
    fn rejects_incomplete_or_extended_android_apk_installers() {
        for value in [
            serde_json::json!({"kind": "android_apk"}),
            serde_json::json!({
                "kind": "android_apk",
                "artifact": {"artifact": "app.apk"},
                "surprise": true
            }),
            serde_json::json!({
                "kind": "android_apk",
                "artifact": {"artifact": "app.apk", "surprise": true}
            }),
        ] {
            assert!(InstallerDeclaration::new(value).parse().is_err());
        }
    }

    #[test]
    fn repository_id_accepts_named_repositories() {
        assert_eq!(RepositoryId::new("autogen").unwrap().as_str(), "autogen");
        assert_eq!(
            RepositoryId::new("community.1").unwrap().to_string(),
            "community.1"
        );
        assert!(RepositoryId::new("bad/repo").is_err());
    }
}
