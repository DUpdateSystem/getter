//! Declarative generic source definitions usable in `metadata.jsonc` without
//! writing Lua scripts.
//!
//! Supports five nvchecker-style source kinds:
//! - `regex`: regex extraction on an HTTP page body
//! - `http_header`: HTTP header extraction (HEAD without redirects by default)
//! - `html`: HTML/XML extraction via CSS selector or XPath
//! - `jq`: JSON extraction via a `jaq` (jq-compatible) filter
//! - `command`: local command execution guarded by an explicit per-command,
//!   non-remotely-grantable user permission, with no shell by default, timeout,
//!   and output cap.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Reference to a secret stored in getter's secret store to inject into an
/// outgoing HTTP header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHeaderSpec {
    /// Secret reference key (e.g. `custom.host.h_example__com.token`).
    pub secret_ref: String,
    /// Optional prefix prepended to the resolved secret (e.g. `"Bearer "`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

/// Shared HTTP request options for declarative generic sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpSourceRequest {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Headers whose values are populated from getter's secret store.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_headers: BTreeMap<String, SecretHeaderSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_data_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_redirects: Option<bool>,
}

/// Shared version filtering, ordering, and optional artifact template options.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFilterOptions {
    #[serde(default, alias = "use_pre_release")]
    pub include_prereleases: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Optional URL template containing `{version}` to attach a download artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_url_template: Option<String>,
}

/// Declarative generic source specification embedded in `metadata.jsonc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GenericSourceSpec {
    Regex {
        #[serde(flatten)]
        request: HttpSourceRequest,
        regex: String,
        #[serde(flatten)]
        filter: VersionFilterOptions,
    },
    HttpHeader {
        #[serde(flatten)]
        request: HttpSourceRequest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        regex: Option<String>,
        #[serde(flatten)]
        filter: VersionFilterOptions,
    },
    Html {
        #[serde(flatten)]
        request: HttpSourceRequest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        css: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        xpath: Option<String>,
        #[serde(default)]
        is_xml: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attribute: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        regex: Option<String>,
        #[serde(flatten)]
        filter: VersionFilterOptions,
    },
    Jq {
        #[serde(flatten)]
        request: HttpSourceRequest,
        filter: String,
        #[serde(flatten)]
        version_filter: VersionFilterOptions,
    },
    Command {
        program: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        /// Disabled by default. Only when explicitly `true` is a shell invoked,
        /// and this flag is bound into the per-command permission hash.
        #[serde(default)]
        use_shell: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_output_bytes: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        working_dir: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        regex: Option<String>,
        #[serde(flatten)]
        version_filter: VersionFilterOptions,
    },
}

impl GenericSourceSpec {
    pub const fn source_name(&self) -> &'static str {
        match self {
            Self::Regex { .. } => "regex",
            Self::HttpHeader { .. } => "http_header",
            Self::Html { .. } => "html",
            Self::Jq { .. } => "jq",
            Self::Command { .. } => "command",
        }
    }
}

/// Resolves `program` to the absolute executable path that would run it:
/// absolute paths are canonicalized when possible, bare names are looked up
/// on `PATH` (plus `.exe` on Windows). Returns `None` if it cannot be found.
pub fn resolve_command_program(program: &str) -> Option<String> {
    let canonical = |p: std::path::PathBuf| {
        std::fs::canonicalize(&p)
            .unwrap_or(p)
            .to_string_lossy()
            .into_owned()
    };
    let path = std::path::Path::new(program);
    if path.is_absolute() {
        return Some(canonical(path.to_path_buf()));
    }
    if program.contains('/') || program.contains('\\') {
        return None;
    }
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(canonical(candidate));
        }
        #[cfg(windows)]
        {
            let with_exe = dir.join(format!("{program}.exe"));
            if with_exe.is_file() {
                return Some(canonical(with_exe));
            }
        }
    }
    None
}

/// Computes the deterministic per-command permission id (`command:<sha256_prefix>`)
/// bound to `program`, `args`, `use_shell`, and `working_dir`.
///
/// Non-shell commands bind the resolved absolute executable path, so the grant
/// follows the actual binary rather than the whole `PATH`. Shell snippets
/// (`use_shell: true`) can invoke any command name, so they bind `PATH`.
pub fn command_permission_id(
    program: &str,
    args: &[String],
    use_shell: bool,
    working_dir: Option<&str>,
) -> String {
    let (bound_program, path_env) = if use_shell {
        (
            program.to_owned(),
            Some(std::env::var("PATH").unwrap_or_default()),
        )
    } else {
        (
            resolve_command_program(program).unwrap_or_else(|| program.to_owned()),
            None,
        )
    };
    let canonical = serde_json::json!({
        "program": bound_program,
        "args": args,
        "use_shell": use_shell,
        "working_dir": working_dir,
        "path": path_env,
    });
    let digest = Sha256::digest(canonical.to_string().as_bytes());
    let hex = crate::hex_lower(digest);
    format!("command:{}", &hex[..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_permission_id_binds_resolved_executable_not_path() {
        let bare = command_permission_id("sh", &[], false, None);
        let resolved = resolve_command_program("sh").expect("sh on PATH");
        assert!(std::path::Path::new(&resolved).is_absolute(), "{resolved}");
        let absolute = command_permission_id(&resolved, &[], false, None);
        assert_eq!(bare, absolute);
        // Shell snippets keep the program text and remain distinct from direct execution.
        let shell = command_permission_id("sh", &[], true, None);
        assert_ne!(bare, shell);
    }

    #[test]
    fn command_permission_id_binds_args_shell_and_cwd() {
        let a = command_permission_id("echo", &["1.0".into()], false, None);
        let b = command_permission_id("echo", &["1.0".into()], true, None);
        let c = command_permission_id("echo", &["2.0".into()], false, None);
        let d = command_permission_id("echo", &["1.0".into()], false, Some("/tmp"));
        assert!(a.starts_with("command:"));
        assert_eq!(a.len(), "command:".len() + 32);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }
}
