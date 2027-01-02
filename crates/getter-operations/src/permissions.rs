//! Source and script permission grants.
//!
//! Grants are user state, so they live in a plain-text file rather than
//! SQLite. The file is `{data-dir}/etc/permissions`, one granted permission id
//! per line, in the same spirit as Portage's `/etc/portage/package.use` and
//! `/var/lib/portage/world`. SQLite remains a disposable cache.
//!
//! # File format
//!
//! ```text
//! # getter permission grants
//! # One granted permission id per line.
//! # Blank lines and '#' comments are preserved when getter rewrites the file.
//! # A '#" after the id is an inline comment.
//!
//! source:github
//! network:host:api.github.com  # official GitHub API
//! allow_free_network
//! install:android/com.example
//! ```
//!
//! Missing file means nothing is granted. Built-in sources are not inserted
//! automatically. Invalid ids are a parse error that names the line; they are
//! not skipped. Rewrites write a temporary file in the same directory, flush
//! it, and rename it over the grant file.
//!
//! Permission ids already declared by package metadata use the script model
//! (`allow_free_network` from `PackageLuaPermission`). Built-in sources add
//! `source:<id>` and `network:host:<host>`. A package version script that
//! declares an installer requests `install:<package-id>`.

use getter_core::repository::{
    PackageLuaPermission, RepositoryPackageDirectoryLayout, REPOSITORY_ROOT_DIR,
};
use getter_core::PackageId;
use getter_storage::CacheDb;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const PERMISSIONS_DIR: &str = "etc";
pub const PERMISSIONS_FILE_NAME: &str = "permissions";
pub const PERMISSION_REQUIRED_CODE: &str = "permission_required";
pub const PERMISSION_REQUIRED_PREFIX: &str = "getter.permission_required:";
pub const ALLOW_FREE_NETWORK_PERMISSION: &str =
    PackageLuaPermission::AllowFreeNetwork.permission_id();
pub const HOOK_POSTSYNC_PERMISSION: &str = "hook:postsync";
pub const HOOK_REPO_POSTSYNC_PERMISSION: &str = "hook:repo-postsync";

pub const PERMISSIONS_FILE_HEADER: &str = "\
# getter permission grants
# One granted permission id per line. Blank lines and # comments are kept.
# Built-in sources (GitHub, F-Droid, and the rest) are not granted until listed.
# Script ids match package metadata, for example allow_free_network.
# Install ids look like install:android/com.example.
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinSourcePermissions {
    pub source_id: &'static str,
    pub permission_ids: &'static [&'static str],
}

/// Built-in sources and the permission ids they require. Nothing here is
/// granted just because the source ships with getter.
pub const BUILTIN_SOURCES: &[BuiltinSourcePermissions] = &[
    BuiltinSourcePermissions {
        source_id: "github",
        permission_ids: &["source:github", "network:host:api.github.com"],
    },
    BuiltinSourcePermissions {
        source_id: "github:accelerator",
        permission_ids: &["source:github:accelerator", "network:host:api.github.com"],
    },
    BuiltinSourcePermissions {
        source_id: "gitlab",
        permission_ids: &["source:gitlab", "network:host:gitlab.com"],
    },
    BuiltinSourcePermissions {
        source_id: "gitlab-commit",
        permission_ids: &["source:gitlab-commit", "network:host:gitlab.com"],
    },
    BuiltinSourcePermissions {
        source_id: "codeberg",
        permission_ids: &["source:codeberg", "network:host:codeberg.org"],
    },
    BuiltinSourcePermissions {
        source_id: "gitea",
        permission_ids: &["source:gitea"],
    },
    BuiltinSourcePermissions {
        source_id: "git",
        permission_ids: &["source:git"],
    },
    BuiltinSourcePermissions {
        source_id: "perforce",
        permission_ids: &["source:perforce"],
    },
    BuiltinSourcePermissions {
        source_id: "telegram",
        permission_ids: &["source:telegram", "network:host:t.me"],
    },
    BuiltinSourcePermissions {
        source_id: "windows_apps",
        permission_ids: &["source:windows_apps"],
    },
    BuiltinSourcePermissions {
        source_id: "winget",
        permission_ids: &["source:winget"],
    },
    BuiltinSourcePermissions {
        source_id: "scoop",
        permission_ids: &["source:scoop"],
    },
    BuiltinSourcePermissions {
        source_id: "chocolatey",
        permission_ids: &["source:chocolatey", "network:host:community.chocolatey.org"],
    },
    BuiltinSourcePermissions {
        source_id: "msys2",
        permission_ids: &["source:msys2"],
    },
    BuiltinSourcePermissions {
        source_id: "macos_apps",
        permission_ids: &["source:macos_apps"],
    },
    BuiltinSourcePermissions {
        source_id: "homebrew",
        permission_ids: &["source:homebrew", "network:host:formulae.brew.sh"],
    },
    BuiltinSourcePermissions {
        source_id: "fdroid",
        permission_ids: &["source:fdroid", "network:host:f-droid.org"],
    },
    BuiltinSourcePermissions {
        source_id: "fdroid:izzyondroid",
        permission_ids: &["source:fdroid:izzyondroid", "network:host:apt.izzysoft.de"],
    },
    BuiltinSourcePermissions {
        source_id: "lsposed",
        permission_ids: &["source:lsposed", "network:host:modules.lsposed.org"],
    },
    BuiltinSourcePermissions {
        source_id: "coolapk",
        permission_ids: &["source:coolapk", "network:host:api2.coolapk.com"],
    },
    BuiltinSourcePermissions {
        source_id: "google_play",
        // Play traffic is performed by the host bridge, so the grant covers the
        // source and the bridge capability instead of a getter network host.
        permission_ids: &["source:google_play", "bridge:google_play"],
    },
    BuiltinSourcePermissions {
        source_id: "gitee",
        permission_ids: &["source:gitee", "network:host:gitee.com"],
    },
    BuiltinSourcePermissions {
        source_id: "bitbucket",
        permission_ids: &["source:bitbucket", "network:host:api.bitbucket.org"],
    },
    BuiltinSourcePermissions {
        source_id: "azure_devops",
        permission_ids: &["source:azure_devops", "network:host:dev.azure.com"],
    },
    BuiltinSourcePermissions {
        source_id: "sourceforge",
        permission_ids: &["source:sourceforge", "network:host:sourceforge.net"],
    },
    BuiltinSourcePermissions {
        source_id: "savannah",
        permission_ids: &["source:savannah", "network:host:download.savannah.gnu.org"],
    },
    BuiltinSourcePermissions {
        source_id: "launchpad",
        permission_ids: &["source:launchpad", "network:host:api.launchpad.net"],
    },
    BuiltinSourcePermissions {
        source_id: "ourproject",
        permission_ids: &["source:ourproject", "network:host:ourproject.org"],
    },
    BuiltinSourcePermissions {
        source_id: "npm",
        permission_ids: &["source:npm", "network:host:registry.npmjs.org"],
    },
    BuiltinSourcePermissions {
        source_id: "pypi",
        permission_ids: &["source:pypi", "network:host:pypi.org"],
    },
    BuiltinSourcePermissions {
        source_id: "crates_io",
        permission_ids: &["source:crates_io", "network:host:crates.io"],
    },
    BuiltinSourcePermissions {
        source_id: "go_modules",
        permission_ids: &["source:go_modules", "network:host:proxy.golang.org"],
    },
    BuiltinSourcePermissions {
        source_id: "maven",
        permission_ids: &["source:maven", "network:host:repo1.maven.org"],
    },
    BuiltinSourcePermissions {
        source_id: "rubygems",
        permission_ids: &["source:rubygems", "network:host:rubygems.org"],
    },
    BuiltinSourcePermissions {
        source_id: "packagist",
        permission_ids: &["source:packagist", "network:host:repo.packagist.org"],
    },
    BuiltinSourcePermissions {
        source_id: "hackage",
        permission_ids: &["source:hackage", "network:host:hackage.haskell.org"],
    },
    BuiltinSourcePermissions {
        source_id: "cpan",
        permission_ids: &["source:cpan", "network:host:fastapi.metacpan.org"],
    },
    BuiltinSourcePermissions {
        source_id: "cran",
        permission_ids: &["source:cran", "network:host:crandb.r-pkg.org"],
    },
    BuiltinSourcePermissions {
        source_id: "luarocks",
        permission_ids: &["source:luarocks", "network:host:luarocks.org"],
    },
    BuiltinSourcePermissions {
        source_id: "opam",
        permission_ids: &["source:opam", "network:host:opam.ocaml.org"],
    },
    BuiltinSourcePermissions {
        source_id: "container",
        permission_ids: &[
            "source:container",
            "network:host:registry-1.docker.io",
            "network:host:auth.docker.io",
        ],
    },
    BuiltinSourcePermissions {
        source_id: "sparkle",
        permission_ids: &["source:sparkle"],
    },
    BuiltinSourcePermissions {
        source_id: "repology",
        permission_ids: &["source:repology", "network:host:repology.org"],
    },
    BuiltinSourcePermissions {
        source_id: "anitya",
        permission_ids: &["source:anitya", "network:host:release-monitoring.org"],
    },
    BuiltinSourcePermissions {
        source_id: "vscode_marketplace",
        permission_ids: &[
            "source:vscode_marketplace",
            "network:host:marketplace.visualstudio.com",
        ],
    },
    BuiltinSourcePermissions {
        source_id: "open_vsx",
        permission_ids: &["source:open_vsx", "network:host:open-vsx.org"],
    },
    BuiltinSourcePermissions {
        source_id: "arch",
        permission_ids: &[
            "source:arch",
            "network:host:archlinux.org",
            "network:host:aur.archlinux.org",
        ],
    },
    BuiltinSourcePermissions {
        source_id: "debian",
        permission_ids: &["source:debian", "network:host:sources.debian.org"],
    },
    BuiltinSourcePermissions {
        source_id: "ubuntu",
        permission_ids: &["source:ubuntu", "network:host:api.launchpad.net"],
    },
    BuiltinSourcePermissions {
        source_id: "apt",
        permission_ids: &["source:apt"],
    },
    BuiltinSourcePermissions {
        source_id: "rpm",
        permission_ids: &["source:rpm"],
    },
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("permission required: {}", missing.join(", "))]
pub struct PermissionRequired {
    pub missing: Vec<String>,
}

impl PermissionRequired {
    pub fn code(&self) -> &'static str {
        PERMISSION_REQUIRED_CODE
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PermissionError {
    #[error("failed to read permission grants at {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write permission grants at {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid permission grant file {path}:{line}: {reason}")]
    Parse {
        path: PathBuf,
        line: usize,
        reason: String,
    },
    #[error(transparent)]
    Required(#[from] PermissionRequired),
    #[error("invalid permission id '{0}'")]
    InvalidId(String),
    #[error("{}", remote_grant_forbidden_message(.0))]
    RemoteGrantForbidden(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionStatus {
    pub id: String,
    pub requested: bool,
    pub granted: bool,
    pub subjects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionList {
    pub permissions: Vec<PermissionStatus>,
    pub pending: Vec<String>,
}

#[derive(Debug, Clone)]
struct GrantFile {
    path: PathBuf,
    lines: Vec<String>,
    granted: BTreeSet<String>,
}

pub fn permissions_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PERMISSIONS_DIR).join(PERMISSIONS_FILE_NAME)
}

fn remote_grant_forbidden_message(permission_id: &str) -> String {
    if is_command_permission(permission_id) {
        format!("command permission '{permission_id}' cannot be granted remotely")
    } else {
        format!("execution permission '{permission_id}' cannot be granted via JSON-RPC; grant it locally")
    }
}

/// Returns true if `permission_id` is a per-command execution grant.
/// Command permissions require an explicit local user grant and can never
/// be granted remotely or via `grant_all_pending`.
pub fn is_command_permission(permission_id: &str) -> bool {
    permission_id.starts_with("command:")
}

pub fn install_permission_id(package_id: &PackageId) -> String {
    format!("install:{package_id}")
}

pub fn format_permission_required(missing: &[String]) -> String {
    format!("{PERMISSION_REQUIRED_PREFIX}{}", missing.join(","))
}

pub fn missing_from_message(text: &str) -> Option<Vec<String>> {
    let start = text.find(PERMISSION_REQUIRED_PREFIX)?;
    let rest = &text[start + PERMISSION_REQUIRED_PREFIX.len()..];
    let end = rest
        .find(|character: char| character.is_whitespace() || character == '"' || character == '\'')
        .unwrap_or(rest.len());
    let missing = rest[..end]
        .split(',')
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    (!missing.is_empty()).then_some(missing)
}

/// Returns true for execution permissions (`exec:*`, such as
/// `exec:node-package-manager` and `exec:python-package-manager`) that must
/// ONLY be granted explicitly via local CLI/UI — never via `grant_all_pending`
/// and never remotely over JSON-RPC.
pub fn is_local_only_exec_permission(id: &str) -> bool {
    id.starts_with("exec:")
}

pub fn validate_permission_id(id: &str) -> Result<(), PermissionError> {
    let valid = !id.is_empty()
        && id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, ':' | '.' | '_' | '-' | '/')
        });
    if valid {
        Ok(())
    } else {
        Err(PermissionError::InvalidId(id.to_owned()))
    }
}

pub fn github_permission_ids(endpoint_id: &str, api_base_url: &str) -> Vec<String> {
    let mut ids = vec!["source:github".to_owned()];
    if endpoint_id == "accelerator" {
        ids.push("source:github:accelerator".to_owned());
    }
    if let Some(host) = host_of(api_base_url) {
        ids.push(format!("network:host:{host}"));
    }
    ids.dedup();
    ids
}

pub fn gitlab_permission_ids(api_base_url: &str) -> Vec<String> {
    let mut ids = vec!["source:gitlab".to_owned()];
    if let Some(host) = host_of(api_base_url) {
        ids.push(format!("network:host:{host}"));
    }
    ids.dedup();
    ids
}

pub fn fdroid_permission_ids(endpoint_id: &str, endpoint_url: &str) -> Vec<String> {
    let mut ids = vec!["source:fdroid".to_owned()];
    if endpoint_id == "izzyondroid" {
        ids.push("source:fdroid:izzyondroid".to_owned());
    }
    if let Some(host) = host_of(endpoint_url) {
        ids.push(format!("network:host:{host}"));
    }
    ids.dedup();
    ids
}

pub fn ensure_permissions_file(data_dir: &Path) -> Result<PathBuf, PermissionError> {
    let path = permissions_path(data_dir);
    if path.is_file() {
        return Ok(path);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| PermissionError::Write {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    atomic_write(&path, PERMISSIONS_FILE_HEADER)?;
    Ok(path)
}

pub fn grant(data_dir: &Path, permission_id: &str) -> Result<PermissionStatus, PermissionError> {
    validate_permission_id(permission_id)?;
    let mut file = GrantFile::load(&permissions_path(data_dir))?;
    if file.granted.insert(permission_id.to_owned()) {
        if file.lines.is_empty() {
            for line in PERMISSIONS_FILE_HEADER.lines() {
                file.lines.push(line.to_owned());
            }
        }
        file.lines.push(permission_id.to_owned());
        file.save()?;
    }
    status_for(data_dir, permission_id)
}

pub fn revoke(data_dir: &Path, permission_id: &str) -> Result<PermissionStatus, PermissionError> {
    validate_permission_id(permission_id)?;
    let mut file = GrantFile::load(&permissions_path(data_dir))?;
    if file.granted.remove(permission_id) {
        file.lines
            .retain(|line| permission_token(line) != Some(permission_id));
        file.save()?;
    }
    status_for(data_dir, permission_id)
}

pub fn list(
    data_dir: &Path,
    source_id: Option<&str>,
    pending_only: bool,
) -> Result<PermissionList, PermissionError> {
    let mut permissions = collect_statuses(data_dir)?;
    if let Some(source_id) = source_id {
        let allowed = builtin_ids_for_source(source_id);
        permissions.retain(|status| {
            status.subjects.iter().any(|subject| subject == source_id)
                || allowed.iter().any(|id| id == &status.id)
        });
    }
    if pending_only {
        permissions.retain(|status| status.requested && !status.granted);
    }
    let pending = permissions
        .iter()
        .filter(|status| status.requested && !status.granted)
        .map(|status| status.id.clone())
        .collect();
    Ok(PermissionList {
        permissions,
        pending,
    })
}

pub fn grant_all_pending(data_dir: &Path) -> Result<PermissionList, PermissionError> {
    let pending = list(data_dir, None, true)?;
    if !pending.pending.is_empty() {
        let mut file = GrantFile::load(&permissions_path(data_dir))?;
        if file.lines.is_empty() {
            for line in PERMISSIONS_FILE_HEADER.lines() {
                file.lines.push(line.to_owned());
            }
        }
        for id in &pending.pending {
            if is_local_only_exec_permission(id) || is_command_permission(id) {
                continue;
            }
            if file.granted.insert(id.clone()) {
                file.lines.push(id.clone());
            }
        }
        file.save()?;
    }
    list(data_dir, None, false)
}

pub fn require_ids(data_dir: &Path, ids: &[String]) -> Result<(), PermissionError> {
    for id in ids {
        validate_permission_id(id)?;
    }
    let granted = GrantFile::load(&permissions_path(data_dir))?.granted;
    let missing = ids
        .iter()
        .filter(|id| !granted.contains(id.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(PermissionRequired { missing }.into())
    }
}

pub fn require_builtin_source(data_dir: &Path, source_id: &str) -> Result<(), PermissionError> {
    let Some(spec) = BUILTIN_SOURCES
        .iter()
        .find(|spec| spec.source_id == source_id)
    else {
        return require_ids(data_dir, &[format!("source:{source_id}")]);
    };
    let ids = spec
        .permission_ids
        .iter()
        .map(|id| (*id).to_owned())
        .collect::<Vec<_>>();
    require_ids(data_dir, &ids)
}

pub fn require_script_permissions(
    data_dir: &Path,
    permissions: &[PackageLuaPermission],
) -> Result<(), PermissionError> {
    let ids = permissions
        .iter()
        .map(|permission| permission.permission_id().to_owned())
        .collect::<Vec<_>>();
    if ids.is_empty() {
        Ok(())
    } else {
        require_ids(data_dir, &ids)
    }
}

/// Returns the SHA-256-pinned permission id required for an external native extension.
pub fn ext_permission_id(name: &str, sha256_hex: &str) -> String {
    format!("ext:{name}:sha256:{sha256_hex}")
}

/// Requires an explicit SHA-256-pinned permission grant before loading an
/// external (non-bundled) native extension.
pub fn require_external_extension(
    data_dir: &Path,
    name: &str,
    sha256_hex: &str,
) -> Result<(), PermissionError> {
    require_ids(data_dir, &[ext_permission_id(name, sha256_hex)])
}

/// Returns the SHA-256-pinned permission id for an external native extension
/// scoped to one requesting package/source identity.
///
/// The scope is hashed so arbitrary repository/package identifiers always
/// produce a valid permission id.
pub fn ext_scoped_permission_id(scope: &str, name: &str, sha256_hex: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(scope.as_bytes());
    let mut scope_hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut scope_hex, "{byte:02x}");
    }
    format!("ext:scope:{scope_hex}:{name}:sha256:{sha256_hex}")
}

/// Requires an external-extension grant. When the requesting Lua evaluation
/// has a package/source identity (`scope`), only a grant tied to that identity
/// authorizes the load; a grant made for another package does not carry over.
/// Without an identity (direct host use), the unscoped grant is required.
pub fn require_external_extension_for_scope(
    data_dir: &Path,
    scope: Option<&str>,
    name: &str,
    sha256_hex: &str,
) -> Result<(), PermissionError> {
    match scope {
        Some(scope) => require_ids(
            data_dir,
            &[ext_scoped_permission_id(scope, name, sha256_hex)],
        ),
        None => require_external_extension(data_dir, name, sha256_hex),
    }
}

pub fn require_install(data_dir: &Path, package_id: &PackageId) -> Result<(), PermissionError> {
    require_ids(data_dir, &[install_permission_id(package_id)])
}

/// Requires explicit `hook:postsync` permission (never implicitly granted).
pub fn require_postsync_hook(data_dir: &Path) -> Result<(), PermissionError> {
    require_ids(data_dir, &[HOOK_POSTSYNC_PERMISSION.to_owned()])
}

/// Requires explicit `hook:repo-postsync` permission (never implicitly granted).
pub fn require_repo_postsync_hook(data_dir: &Path) -> Result<(), PermissionError> {
    require_ids(data_dir, &[HOOK_REPO_POSTSYNC_PERMISSION.to_owned()])
}

/// Requires a built-in source before a live fetch when the cache file lives in
/// a data directory. In-memory caches have no sibling grant file and skip the
/// check so fixture unit tests can exercise transport parsing.
pub fn enforce_builtin_before_live_fetch(
    cache: &CacheDb,
    source_id: &str,
) -> Result<(), PermissionError> {
    let Some(cache_path) = cache.path() else {
        return Ok(());
    };
    let Some(data_dir) = cache_path.parent() else {
        return Ok(());
    };
    require_builtin_source(data_dir, source_id)
}

pub fn permission_list_json(list: &PermissionList) -> Value {
    json!({
        "permissions": list.permissions.iter().map(permission_status_json).collect::<Vec<_>>(),
        "pending": list.pending,
    })
}

pub fn permission_status_json(status: &PermissionStatus) -> Value {
    json!({
        "id": status.id,
        "requested": status.requested,
        "granted": status.granted,
        "subjects": status.subjects,
    })
}

pub fn handle_json_rpc(data_dir: &Path, request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(value) => value,
        Err(_) => return rpc_error(None, -32700, "parse error"),
    };
    let id = value.get("id").cloned();
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
    let result = match method {
        "permissions.list" => list(
            data_dir,
            params.get("source").and_then(Value::as_str),
            params
                .get("pending")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        )
        .map(|listed| permission_list_json_at(data_dir, &listed)),
        "permissions.grant" => params
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| PermissionError::InvalidId(String::new()))
            .and_then(|permission_id| {
                if is_command_permission(permission_id) {
                    return Err(PermissionError::RemoteGrantForbidden(
                        permission_id.to_owned(),
                    ));
                }
                grant(data_dir, permission_id)
            })
            .map(|status| permission_status_json(&status)),
        "permissions.revoke" => params
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| PermissionError::InvalidId(String::new()))
            .and_then(|permission_id| revoke(data_dir, permission_id))
            .map(|status| permission_status_json(&status)),
        "permissions.grantAllPending" => {
            grant_all_pending(data_dir).map(|listed| permission_list_json_at(data_dir, &listed))
        }
        _ => return rpc_error(id, -32601, "method not found"),
    };
    match result {
        Ok(result) => rpc_result(id, result),
        Err(PermissionError::InvalidId(_)) => rpc_error(id, -32602, "invalid params"),
        Err(PermissionError::RemoteGrantForbidden(perm_id)) if !is_command_permission(&perm_id) => {
            rpc_error(
                id,
                -32002,
                &format!(
                    "local-only execution permission '{perm_id}' cannot be granted via JSON-RPC"
                ),
            )
        }
        Err(PermissionError::Required(required)) => {
            rpc_error(id, -32001, &format_permission_required(&required.missing))
        }
        Err(PermissionError::RemoteGrantForbidden(permission_id)) => rpc_error(
            id,
            -32002,
            &format!("command permission '{permission_id}' cannot be granted remotely"),
        ),
        Err(error) => rpc_error(id, -32603, &error.to_string()),
    }
}

/// Guards remote/exposed JSON-RPC servers (getter serve --expose) against
/// granting local-only execution permissions (exec:*) or reading arbitrary
/// local requirements files over the network. Local UIs (getter-ffi /
/// local_ipc) bypass this guard so explicit local grants still work.
pub fn reject_remote_local_only_rpc(request: &str) -> Option<String> {
    let value: Value = serde_json::from_str(request).ok()?;
    let id = value.get("id").cloned();
    let method = value.get("method").and_then(Value::as_str)?;
    let params = value.get("params");
    if method == "permissions.grant" {
        if let Some(perm_id) = params.and_then(|p| p.get("id")).and_then(Value::as_str) {
            if is_local_only_exec_permission(perm_id) {
                return Some(rpc_error(
                    id,
                    -32002,
                    &format!(
                        "local-only execution permission '{perm_id}' cannot be granted remotely; grant it locally"
                    ),
                ));
            }
        }
    }
    if method == "python.requirements.parse" || method == "node.project.lockfile" {
        return Some(rpc_error(
            id,
            -32002,
            &format!("{method} is restricted to local clients"),
        ));
    }
    None
}

pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    handle_json_rpc(data_dir, request)
}

fn permission_list_json_at(data_dir: &Path, listed: &PermissionList) -> Value {
    let mut value = permission_list_json(listed);
    value["path"] = json!(permissions_path(data_dir));
    value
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

fn status_for(data_dir: &Path, permission_id: &str) -> Result<PermissionStatus, PermissionError> {
    Ok(collect_statuses(data_dir)?
        .into_iter()
        .find(|status| status.id == permission_id)
        .unwrap_or(PermissionStatus {
            id: permission_id.to_owned(),
            requested: false,
            granted: GrantFile::load(&permissions_path(data_dir))?
                .granted
                .contains(permission_id),
            subjects: Vec::new(),
        }))
}

fn collect_statuses(data_dir: &Path) -> Result<Vec<PermissionStatus>, PermissionError> {
    let mut subjects: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (id, subject) in requested_permissions(data_dir)? {
        subjects.entry(id).or_default().insert(subject);
    }
    let granted = GrantFile::load(&permissions_path(data_dir))?.granted;
    for id in &granted {
        subjects.entry(id.clone()).or_default();
    }
    let requested = subjects
        .iter()
        .filter(|(_, subjects)| !subjects.is_empty())
        .map(|(id, _)| id.clone())
        .collect::<BTreeSet<_>>();
    let mut permissions = subjects
        .into_iter()
        .map(|(id, subjects)| PermissionStatus {
            requested: requested.contains(&id),
            granted: granted.contains(&id),
            subjects: subjects.into_iter().collect(),
            id,
        })
        .collect::<Vec<_>>();
    permissions.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(permissions)
}

fn requested_permissions(data_dir: &Path) -> Result<Vec<(String, String)>, PermissionError> {
    let mut requests = Vec::new();
    for spec in BUILTIN_SOURCES {
        for id in spec.permission_ids {
            requests.push(((*id).to_owned(), spec.source_id.to_owned()));
        }
    }
    for (perm_id, dir_label, entries) in [
        (
            HOOK_POSTSYNC_PERMISSION,
            "postsync.d",
            crate::hooks::discover_postsync_hook_files(data_dir).unwrap_or_default(),
        ),
        (
            HOOK_REPO_POSTSYNC_PERMISSION,
            "repo.postsync.d",
            crate::hooks::discover_repo_postsync_hook_files(data_dir).unwrap_or_default(),
        ),
    ] {
        for entry in entries {
            let Ok(source) = fs::read_to_string(&entry.path) else {
                continue;
            };
            let scanned = crate::hooks::scan_hook_source(&source);
            let target_name = if perm_id == HOOK_POSTSYNC_PERMISSION {
                "postsync"
            } else {
                "repo_postsync"
            };
            let has_enabled = scanned.defs.iter().any(|def| {
                def.name == target_name && !scanned.is_disabled(&def.name, Some(def.def_line))
            });
            if has_enabled {
                let file_name = entry
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("hook.lua");
                requests.push((perm_id.to_owned(), format!("{dir_label}/{file_name}")));
            }
        }
    }
    for path in package_repository_roots(data_dir)? {
        let Ok(layout) = RepositoryPackageDirectoryLayout::load_configured(&path) else {
            continue;
        };
        for package in &layout.packages {
            let Ok(metadata) = layout.package_metadata(package) else {
                continue;
            };
            if let Some(getter_core::generic_source::GenericSourceSpec::Command {
                program,
                args,
                use_shell,
                working_dir,
                ..
            }) = &metadata.source
            {
                let cmd_id = getter_core::generic_source::command_permission_id(
                    program,
                    args,
                    *use_shell,
                    working_dir.as_deref(),
                );
                requests.push((cmd_id, format!("command:{}", package.id)));
            }
            for script in &package.version_scripts {
                for permission in metadata.permissions_for(&script.file_name) {
                    requests.push((
                        permission.permission_id().to_owned(),
                        format!("script:{}:{}", package.id, script.file_name),
                    ));
                }
                if script_declares_install(&script.path) {
                    requests.push((format!("install:{}", package.id), package.id.to_string()));
                }
            }
        }
    }
    Ok(requests)
}

/// Package roots to scan for script permission declarations.
///
/// Configured repositories are resolved through `repos.conf`, so a repository
/// with `packages-subdir = packages` (the official rules repository) or a
/// custom `location` is scanned at its real package root. Directories directly
/// under `{data-dir}/repo` are kept as well for checkouts that are not
/// registered in `repos.conf`.
fn package_repository_roots(data_dir: &Path) -> Result<Vec<PathBuf>, PermissionError> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push = |root: PathBuf| {
        if !roots.contains(&root) {
            roots.push(root);
        }
    };
    if let Ok(repositories) = crate::text_state_store::list_repositories(data_dir) {
        for repository in repositories {
            let root = repository
                .path
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    data_dir
                        .join(REPOSITORY_ROOT_DIR)
                        .join(repository.id.as_str())
                });
            push(root);
        }
    }
    let repo_root = data_dir.join(REPOSITORY_ROOT_DIR);
    if repo_root.is_dir() {
        let entries = fs::read_dir(&repo_root).map_err(|source| PermissionError::Read {
            path: repo_root.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| PermissionError::Read {
                path: repo_root.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_dir() {
                push(path);
            }
        }
    }
    Ok(roots)
}

fn script_declares_install(path: &Path) -> bool {
    let Ok(source) = fs::read_to_string(path) else {
        return false;
    };
    source.lines().any(|line| {
        let code = line.split("--").next().unwrap_or(line);
        let compact = code.split_whitespace().collect::<String>();
        compact.contains("install=") || compact.contains("install{")
    })
}

fn builtin_ids_for_source(source_id: &str) -> Vec<String> {
    BUILTIN_SOURCES
        .iter()
        .find(|spec| spec.source_id == source_id)
        .map(|spec| {
            spec.permission_ids
                .iter()
                .map(|id| (*id).to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn host_of(url: &str) -> Option<String> {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let host = without_scheme
        .split(['/', ':', '?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

impl GrantFile {
    fn load(path: &Path) -> Result<Self, PermissionError> {
        if !path.exists() {
            return Ok(Self {
                path: path.to_path_buf(),
                lines: Vec::new(),
                granted: BTreeSet::new(),
            });
        }
        let text = fs::read_to_string(path).map_err(|source| PermissionError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let mut lines = Vec::new();
        let mut granted = BTreeSet::new();
        for (index, line) in text.lines().enumerate() {
            if let Some(token) = permission_token(line) {
                validate_permission_id(token).map_err(|error| PermissionError::Parse {
                    path: path.to_path_buf(),
                    line: index + 1,
                    reason: error.to_string(),
                })?;
                granted.insert(token.to_owned());
            }
            lines.push(line.to_owned());
        }
        Ok(Self {
            path: path.to_path_buf(),
            lines,
            granted,
        })
    }

    fn save(&self) -> Result<(), PermissionError> {
        let mut body = self.lines.join("\n");
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        atomic_write(&self.path, &body)
    }
}

fn permission_token(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let token = trimmed.split('#').next().unwrap_or(trimmed).trim();
    (!token.is_empty()).then_some(token)
}

fn atomic_write(path: &Path, contents: &str) -> Result<(), PermissionError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| PermissionError::Write {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let tmp_name = format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("permissions")
    );
    let tmp = path.with_file_name(tmp_name);
    let write_result = (|| {
        let mut file = File::create(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(PermissionError::Write {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_round_trip_in_text_and_keep_comments() {
        let temp = tempfile::tempdir().unwrap();
        let pending = list(temp.path(), None, true).unwrap();
        assert!(pending.pending.iter().any(|id| id == "source:github"));
        assert!(pending.permissions.iter().all(|status| !status.granted));

        grant(temp.path(), "source:github").unwrap();
        let text = fs::read_to_string(permissions_path(temp.path())).unwrap();
        assert!(text.contains("# getter permission grants"));
        assert!(text.contains("source:github\n"));

        fs::write(
            permissions_path(temp.path()),
            "# keep me\nsource:github # api\n\n# tail\n",
        )
        .unwrap();
        grant(temp.path(), "allow_free_network").unwrap();
        let text = fs::read_to_string(permissions_path(temp.path())).unwrap();
        assert!(text.contains("# keep me"));
        assert!(text.contains("source:github # api"));
        assert!(text.contains("# tail"));
        assert!(text.contains("allow_free_network"));

        revoke(temp.path(), "source:github").unwrap();
        let text = fs::read_to_string(permissions_path(temp.path())).unwrap();
        assert!(!text.contains("source:github"));
        assert!(text.contains("# keep me"));
        assert!(text.contains("allow_free_network"));
        assert!(text.contains("# tail"));
    }

    #[test]
    fn invalid_grant_line_names_the_line() {
        let temp = tempfile::tempdir().unwrap();
        let path = permissions_path(temp.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "# ok\nnot a permission\n").unwrap();
        let error = list(temp.path(), None, false).unwrap_err();
        let message = error.to_string();
        assert!(message.contains(":2:"), "{message}");
    }

    #[test]
    fn lists_script_permissions_of_repositories_with_packages_subdir() {
        let temp = tempfile::tempdir().unwrap();
        let package = temp
            .path()
            .join("repo/upgradeall-official/packages/android/github/2dust/v2rayNG/com.v2ray.ang");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("metadata.jsonc"),
            r#"{"type":"android:app","android":{"package_name":"com.v2ray.ang"},"lua":{"9999.lua":{"permission":["allow_free_network"]}}}"#,
        )
        .unwrap();
        fs::write(
            package.join("9999.lua"),
            "#!/bin/upa-lua v1
return {}
",
        )
        .unwrap();
        let conf = temp.path().join("etc/portage/repos.conf");
        fs::create_dir_all(conf.parent().unwrap()).unwrap();
        fs::write(
            &conf,
            "[upgradeall-official]
sync-type = git
packages-subdir = packages
",
        )
        .unwrap();

        let listed = list(temp.path(), None, false).unwrap();
        let network = listed
            .permissions
            .iter()
            .find(|status| status.id == "allow_free_network")
            .expect("allow_free_network is listed");
        assert!(network.requested);
        assert!(!network.granted);
        assert_eq!(
            network.subjects,
            vec!["script:android/github/2dust/v2rayNG/com.v2ray.ang:9999.lua".to_owned()]
        );
        let pending = list(temp.path(), None, true).unwrap();
        assert!(pending.pending.iter().any(|id| id == "allow_free_network"));
    }

    #[test]
    fn grant_all_pending_covers_builtins_and_package_declarations() {
        let temp = tempfile::tempdir().unwrap();
        let package = temp.path().join("repo/official/android/com.example");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("metadata.jsonc"),
            r#"{"type":"generic","generic":{"id":"com.example"},"lua":{"1.lua":{"permission":["allow_free_network"]}}}"#,
        )
        .unwrap();
        fs::write(
            package.join("1.lua"),
            "#!/bin/upa-lua v1\nreturn package_version { install = { executable = \"true\" } }\n",
        )
        .unwrap();

        let before = list(temp.path(), None, true).unwrap();
        assert!(before.pending.iter().any(|id| id == "allow_free_network"));
        assert!(before
            .pending
            .iter()
            .any(|id| id == "install:android/com.example"));
        assert!(before.pending.iter().any(|id| id == "source:fdroid"));

        let after = grant_all_pending(temp.path()).unwrap();
        assert!(after.pending.is_empty());
        assert!(after.permissions.iter().all(|status| status.granted));
        require_builtin_source(temp.path(), "coolapk").unwrap();
        require_script_permissions(temp.path(), &[PackageLuaPermission::AllowFreeNetwork]).unwrap();
    }

    #[test]
    fn missing_builtin_grant_is_typed() {
        let temp = tempfile::tempdir().unwrap();
        let error = require_builtin_source(temp.path(), "github").unwrap_err();
        let PermissionError::Required(required) = error else {
            panic!("expected permission required");
        };
        assert_eq!(required.code(), PERMISSION_REQUIRED_CODE);
        assert!(required.missing.iter().any(|id| id == "source:github"));
        assert!(required
            .missing
            .iter()
            .any(|id| id == "network:host:api.github.com"));
    }

    #[cfg(feature = "lua")]
    #[test]
    fn file_backed_github_fetch_does_not_call_transport_without_a_grant() {
        use crate::github_releases::{
            github_releases_json_with_transport, GithubReleaseOperationError,
            GithubReleaseTransport, GithubReleaseTransportError, GithubReleaseTransportRequest,
            GithubReleaseTransportResponse,
        };
        use std::cell::Cell;

        struct Calls(Cell<usize>);
        impl GithubReleaseTransport for Calls {
            fn fetch_releases(
                &self,
                _: &GithubReleaseTransportRequest<'_>,
            ) -> Result<GithubReleaseTransportResponse, GithubReleaseTransportError> {
                self.0.set(self.0.get() + 1);
                Ok(GithubReleaseTransportResponse {
                    body: "[]".to_owned(),
                    etag: None,
                    last_modified: None,
                })
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let cache = CacheDb::open(temp.path().join("cache.db")).unwrap();
        let transport = Calls(Cell::new(0));
        let error = github_releases_json_with_transport(
            &cache,
            &json!({"owner": "example", "repo": "app"}).to_string(),
            &transport,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            GithubReleaseOperationError::Permission(PermissionError::Required(_))
        ));
        assert_eq!(transport.0.get(), 0);

        grant_all_pending(temp.path()).unwrap();
        github_releases_json_with_transport(
            &cache,
            &json!({"owner": "example", "repo": "app"}).to_string(),
            &transport,
        )
        .unwrap();
        assert_eq!(transport.0.get(), 1);
    }

    #[test]
    fn json_rpc_grant_revoke_and_pending() {
        let temp = tempfile::tempdir().unwrap();
        let listed: Value = serde_json::from_str(&handle_json_rpc(
            temp.path(),
            r#"{"jsonrpc":"2.0","id":1,"method":"permissions.list","params":{"pending":true,"source":"lsposed"}}"#,
        ))
        .unwrap();
        assert!(listed["result"]["pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "source:lsposed"));

        let granted: Value = serde_json::from_str(&handle_json_rpc(
            temp.path(),
            r#"{"jsonrpc":"2.0","id":2,"method":"permissions.grant","params":{"id":"source:lsposed"}}"#,
        ))
        .unwrap();
        assert_eq!(granted["result"]["granted"], true);

        let cleared: Value = serde_json::from_str(&handle_json_rpc(
            temp.path(),
            r#"{"jsonrpc":"2.0","id":3,"method":"permissions.grantAllPending"}"#,
        ))
        .unwrap();
        assert!(cleared["result"]["pending"].as_array().unwrap().is_empty());

        let revoked: Value = serde_json::from_str(&handle_json_rpc(
            temp.path(),
            r#"{"jsonrpc":"2.0","id":4,"method":"permissions.revoke","params":{"id":"source:lsposed"}}"#,
        ))
        .unwrap();
        assert_eq!(revoked["result"]["granted"], false);

        let missing = handle_json_rpc(
            temp.path(),
            r#"{"jsonrpc":"2.0","id":5,"method":"permissions.nope"}"#,
        );
        assert!(missing.contains("-32601"));
        let text = fs::read_to_string(permissions_path(temp.path())).unwrap();
        assert!(text.contains("source:github"));
        assert!(!text
            .lines()
            .any(|line| permission_token(line) == Some("source:lsposed")));
    }

    #[test]
    fn sync_hook_permissions_are_not_implicitly_granted_and_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(HOOK_POSTSYNC_PERMISSION, "hook:postsync");
        assert_eq!(HOOK_REPO_POSTSYNC_PERMISSION, "hook:repo-postsync");

        // Absent hook dirs -> neither requested nor granted.
        let initial = list(temp.path(), None, false).unwrap();
        assert!(!initial
            .permissions
            .iter()
            .any(|p| p.id == HOOK_POSTSYNC_PERMISSION || p.id == HOOK_REPO_POSTSYNC_PERMISSION));
        assert_eq!(
            match require_postsync_hook(temp.path()).unwrap_err() {
                PermissionError::Required(req) => req.missing,
                other => panic!("unexpected error: {other}"),
            },
            vec!["hook:postsync".to_owned()]
        );
        assert_eq!(
            match require_repo_postsync_hook(temp.path()).unwrap_err() {
                PermissionError::Required(req) => req.missing,
                other => panic!("unexpected error: {other}"),
            },
            vec!["hook:repo-postsync".to_owned()]
        );

        // Leading-dot and disabled-only files do not request permissions.
        let ps_dir = temp.path().join("etc/portage/postsync.d");
        let rps_dir = temp.path().join("etc/portage/repo.postsync.d");
        fs::create_dir_all(&ps_dir).unwrap();
        fs::create_dir_all(&rps_dir).unwrap();
        fs::write(ps_dir.join(".hidden.lua"), "function postsync(ctx) end\n").unwrap();
        fs::write(
            ps_dir.join("00-disabled.lua"),
            "-- getter-hook: disabled\nfunction postsync(ctx) end\n",
        )
        .unwrap();
        fs::write(
            rps_dir.join(".hidden.lua"),
            "function repo_postsync(ctx) end\n",
        )
        .unwrap();
        let ignored = list(temp.path(), None, true).unwrap();
        assert!(!ignored
            .pending
            .iter()
            .any(|id| id == HOOK_POSTSYNC_PERMISSION));
        assert!(!ignored
            .pending
            .iter()
            .any(|id| id == HOOK_REPO_POSTSYNC_PERMISSION));

        // Enabled sync hooks become requested/pending, still NOT granted implicitly.
        fs::write(ps_dir.join("10-sync.lua"), "function postsync(ctx) end\n").unwrap();
        fs::write(
            rps_dir.join("10-repo.lua"),
            "function repo_postsync(ctx) end\n",
        )
        .unwrap();
        let pending = list(temp.path(), None, true).unwrap();
        assert!(pending.pending.iter().any(|id| id == "hook:postsync"));
        assert!(pending.pending.iter().any(|id| id == "hook:repo-postsync"));
        assert!(require_postsync_hook(temp.path()).is_err());
        assert!(require_repo_postsync_hook(temp.path()).is_err());

        // Explicit grant and revoke round-trip (including via JSON-RPC).
        let granted_ps: Value = serde_json::from_str(&handle_json_rpc(
            temp.path(),
            r#"{"jsonrpc":"2.0","id":1,"method":"permissions.grant","params":{"id":"hook:postsync"}}"#,
        ))
        .unwrap();
        assert_eq!(granted_ps["result"]["granted"], true);
        assert!(require_postsync_hook(temp.path()).is_ok());
        assert!(require_repo_postsync_hook(temp.path()).is_err());

        grant(temp.path(), HOOK_REPO_POSTSYNC_PERMISSION).unwrap();
        assert!(require_repo_postsync_hook(temp.path()).is_ok());

        let revoked_rps: Value = serde_json::from_str(&handle_json_rpc(
            temp.path(),
            r#"{"jsonrpc":"2.0","id":2,"method":"permissions.revoke","params":{"id":"hook:repo-postsync"}}"#,
        ))
        .unwrap();
        assert_eq!(revoked_rps["result"]["granted"], false);
        assert!(require_repo_postsync_hook(temp.path()).is_err());
    }

    #[test]
    fn exec_permissions_blocked_remotely_and_in_bulk_but_allowed_explicitly_locally() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();

        // Remote JSON-RPC guard must reject exec:* with -32002.
        for perm in ["exec:node-package-manager", "exec:python-package-manager"] {
            let req =
                json!({"jsonrpc":"2.0","id":1,"method":"permissions.grant","params":{"id":perm}})
                    .to_string();
            let resp = reject_remote_local_only_rpc(&req).expect("remote guard must reject exec:*");
            let parsed: Value = serde_json::from_str(&resp).unwrap();
            assert_eq!(parsed["error"]["code"], -32002);
            assert!(require_ids(data_dir, &[perm.to_owned()]).is_err());
        }

        // grant_all_pending must never grant exec:* permissions.
        grant_all_pending(data_dir).unwrap();
        assert!(require_ids(data_dir, &["exec:node-package-manager".to_owned()]).is_err());
        assert!(require_ids(data_dir, &["exec:python-package-manager".to_owned()]).is_err());

        // Local explicit permissions.grant (used by local Flutter UI via FFI / local IPC) MUST work.
        let local_resp = handle_json_rpc(
            data_dir,
            &json!({"jsonrpc":"2.0","id":2,"method":"permissions.grant","params":{"id":"exec:node-package-manager"}})
                .to_string(),
        );
        let parsed: Value = serde_json::from_str(&local_resp).unwrap();
        assert_eq!(parsed["result"]["granted"], true, "{parsed}");
        assert!(require_ids(data_dir, &["exec:node-package-manager".to_owned()]).is_ok());
    }
}
