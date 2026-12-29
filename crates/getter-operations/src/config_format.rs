//! Canonical Lua formatter, template classifier, and Save validation core
//! implementing Slice 1 of `docs/design/config-ui.md`.
//!
//! Pure Rust (no `mlua` / LuaJIT C toolchain required): uses `stylua_lib` and
//! `full_moon` with `LuaJIT` syntax so Lua 5.1 config and hook files parse and
//! format identically to getter's LuaJIT runtime.
//!
//! Design invariants enforced here:
//! - **U8**: Canonical Lua formatting (2-space indent, 100 columns,
//!   `ForceDouble` quotes, `Always` call parentheses, Unix `\n` line endings,
//!   always trailing comma on multiline tables via StyLua, AST verification on).
//! - **Simple vs Advanced**: Whole-file template conformance on an in-memory
//!   formatted copy; comments and blank lines never make a file advanced and are
//!   preserved on Save. Disk is never touched by formatting or classification.
//! - **U1**: Hook files are always `advanced`; leading `.` dot-prefix and
//!   `-- getter-hook: disabled` markers are preserved intact.
//! - **U7**: `MAKEOPTS` `-jN` values above the UI slider max (e.g. `-j32`) are
//!   preserved and never truncated.
//! - Safe defaults for minor open items:
//!   - `config.unknown_variable` on Save validation warns without blocking.
//!   - `-unknown-features-warn` in `FEATURES` suppresses `config.feature_unknown`
//!     warnings while active (default `unknown-features-warn` stays on).

use crate::config::{is_known_variable, MakeOpts, KNOWN_FEATURES};
use crate::hooks::{classify_global_hook_name, HookFileKind, HookNameClassification};
use crate::permissions::validate_permission_id;
use full_moon::ast::{self, Ast, Expression, Field, LastStmt, Stmt, Var};
use full_moon::node::Node;
use full_moon::tokenizer::{StringLiteralQuoteType, Symbol, TokenReference, TokenType};
use getter_storage::text_state::{
    is_ignored_portage_member, parse_keyword_action, AcceptKeywordsDocument, AtomListDocument,
    MirrorsDocument, PackageEnvDocument, PackageLicenseDocument, PackageUseDocument,
    ReposConfDocument, SetDocument, TextStateError, WorldDocument, WorldSetsDocument,
    DEFAULT_SECTION_NAME,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use stylua_lib::{
    CallParenType, CollapseSimpleStatement, Config as StyluaConfig, IndentType, LineEndings,
    LuaVersion, OutputVerification, QuoteStyle,
};

/// Canonical **U8** indentation width (spaces).
pub const CANONICAL_INDENT_WIDTH: usize = 2;
/// Canonical **U8** target column width.
pub const CANONICAL_COLUMN_WIDTH: usize = 100;
/// Save validation error code returned when format, syntax, or semantic checks fail.
pub const CONFIG_INVALID_CODE: &str = "config.invalid";

/// Exact `repos.conf` attributes permitted in the simple UI template
/// (`docs/design/config-ui.md`).
pub const REPOS_CONF_TEMPLATE_ATTRIBUTES: &[&str] = &[
    "location",
    "priority",
    "auto-sync",
    "masters",
    "sync-type",
    "sync-uri",
    "main-repo",
];

/// Recognized variables that accept only a literal string in the config template.
pub const STRING_ONLY_VARIABLES: &[&str] = &[
    "DISTDIR",
    "PORTAGE_TMPDIR",
    "PORTAGE_LOGDIR",
    "EMERGE_DEFAULT_OPTS",
    "FETCHCOMMAND",
    "RESUMECOMMAND",
    "http_proxy",
    "https_proxy",
    "DOWNLOAD_RESUME",
    "DOWNLOAD_AUTO_RETRY_MAX_ATTEMPTS",
    "DOWNLOAD_RETRY_BACKOFF_MS",
    "TLS_CERT_PRIORITY",
    "TLS_EXTRA_CA_CERTS",
];

/// Recognized variables that accept either a string or an array of strings.
pub const STRING_OR_ARRAY_VARIABLES: &[&str] = &[
    "ACCEPT_KEYWORDS",
    "ACCEPT_LICENSE",
    "FEATURES",
    "USE",
    "GENTOO_MIRRORS",
    "TLS_EXTRA_CA_CERTS",
];

/// Supported configuration, hook, patch, and Portage text-state file kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ConfigFileKind {
    #[serde(rename = "make.conf")]
    MakeConf,
    #[serde(rename = "make.globals")]
    MakeGlobals,
    #[serde(rename = "make.defaults")]
    MakeDefaults,
    #[serde(rename = "env")]
    EnvConfig,
    #[serde(rename = "bashrc")]
    BashrcHook,
    #[serde(rename = "env_hook")]
    EnvHook,
    #[serde(rename = "postsync")]
    PostsyncHook,
    #[serde(rename = "repo.postsync")]
    RepoPostsyncHook,
    #[serde(rename = "patch")]
    Patch,
    #[serde(rename = "package.mask")]
    PackageMask,
    #[serde(rename = "package.unmask")]
    PackageUnmask,
    #[serde(rename = "package.accept_keywords")]
    PackageAcceptKeywords,
    #[serde(rename = "package.use")]
    PackageUse,
    #[serde(rename = "package.env")]
    PackageEnv,
    #[serde(rename = "package.license")]
    PackageLicense,
    #[serde(rename = "mirrors")]
    Mirrors,
    #[serde(rename = "world")]
    World,
    #[serde(rename = "world_sets")]
    WorldSets,
    #[serde(rename = "set")]
    Set,
    #[serde(rename = "repos.conf")]
    ReposConf,
    #[serde(rename = "permissions")]
    Permissions,
}

impl ConfigFileKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MakeConf => "make.conf",
            Self::MakeGlobals => "make.globals",
            Self::MakeDefaults => "make.defaults",
            Self::EnvConfig => "env",
            Self::BashrcHook => "bashrc",
            Self::EnvHook => "env_hook",
            Self::PostsyncHook => "postsync",
            Self::RepoPostsyncHook => "repo.postsync",
            Self::Patch => "patch",
            Self::PackageMask => "package.mask",
            Self::PackageUnmask => "package.unmask",
            Self::PackageAcceptKeywords => "package.accept_keywords",
            Self::PackageUse => "package.use",
            Self::PackageEnv => "package.env",
            Self::PackageLicense => "package.license",
            Self::Mirrors => "mirrors",
            Self::World => "world",
            Self::WorldSets => "world_sets",
            Self::Set => "set",
            Self::ReposConf => "repos.conf",
            Self::Permissions => "permissions",
        }
    }

    pub const fn is_lua_config(self) -> bool {
        matches!(
            self,
            Self::MakeConf | Self::MakeGlobals | Self::MakeDefaults | Self::EnvConfig
        )
    }

    pub const fn is_hook(self) -> bool {
        matches!(
            self,
            Self::BashrcHook | Self::EnvHook | Self::PostsyncHook | Self::RepoPostsyncHook
        )
    }

    pub const fn is_lua(self) -> bool {
        self.is_lua_config() || self.is_hook()
    }

    /// Shipped `make.globals.lua` is never editable by the simple UI form.
    pub const fn is_user_editable(self) -> bool {
        !matches!(self, Self::MakeGlobals)
    }

    pub const fn hook_file_kind(self) -> Option<HookFileKind> {
        match self {
            Self::BashrcHook => Some(HookFileKind::Bashrc),
            Self::EnvHook => Some(HookFileKind::PackageEnv),
            Self::PostsyncHook => Some(HookFileKind::Postsync),
            Self::RepoPostsyncHook => Some(HookFileKind::RepoPostsync),
            _ => None,
        }
    }

    /// Maps a data-directory-relative path to its unambiguous file kind.
    ///
    /// `etc/portage/env/*.lua` returns `None` because whether it is an early
    /// config file (`EnvConfig`) or late hook file (`EnvHook`) depends on
    /// `package.env`.
    pub fn from_rel_path(rel_path: &str) -> Option<Self> {
        let normalized = rel_path.replace('\\', "/");
        let trimmed = normalized.trim_start_matches('/').trim_start_matches("./");
        match trimmed {
            "usr/share/getter/make.globals.lua" => Some(Self::MakeGlobals),
            "etc/portage/make.conf.lua" => Some(Self::MakeConf),
            "etc/portage/profile/make.defaults.lua" => Some(Self::MakeDefaults),
            "etc/portage/bashrc.lua" | "etc/portage/.bashrc.lua" => Some(Self::BashrcHook),
            "etc/portage/package.mask" => Some(Self::PackageMask),
            "etc/portage/package.unmask" => Some(Self::PackageUnmask),
            "etc/portage/package.accept_keywords" => Some(Self::PackageAcceptKeywords),
            "etc/portage/package.use" => Some(Self::PackageUse),
            "etc/portage/package.env" => Some(Self::PackageEnv),
            "etc/portage/package.license" => Some(Self::PackageLicense),
            "etc/portage/mirrors" => Some(Self::Mirrors),
            "etc/portage/repos.conf" => Some(Self::ReposConf),
            "etc/permissions" => Some(Self::Permissions),
            "var/lib/portage/world" => Some(Self::World),
            "var/lib/portage/world_sets" => Some(Self::WorldSets),
            p if p.starts_with("etc/portage/make.conf/") && p.ends_with(".lua") => {
                Some(Self::MakeConf)
            }
            p if p.starts_with("etc/portage/profile/make.defaults/") && p.ends_with(".lua") => {
                Some(Self::MakeDefaults)
            }
            p if p.starts_with("etc/portage/postsync.d/") && p.ends_with(".lua") => {
                Some(Self::PostsyncHook)
            }
            p if p.starts_with("etc/portage/repo.postsync.d/") && p.ends_with(".lua") => {
                Some(Self::RepoPostsyncHook)
            }
            p if p.starts_with("etc/portage/patches/") => Some(Self::Patch),
            p if p.starts_with("etc/portage/package.mask/") => Some(Self::PackageMask),
            p if p.starts_with("etc/portage/package.unmask/") => Some(Self::PackageUnmask),
            p if p.starts_with("etc/portage/package.accept_keywords/") => {
                Some(Self::PackageAcceptKeywords)
            }
            p if p.starts_with("etc/portage/package.use/") => Some(Self::PackageUse),
            p if p.starts_with("etc/portage/package.env/") => Some(Self::PackageEnv),
            p if p.starts_with("etc/portage/package.license/") => Some(Self::PackageLicense),
            p if p.starts_with("etc/portage/repos.conf/") => Some(Self::ReposConf),
            p if p.starts_with("etc/portage/sets/") => Some(Self::Set),
            _ => None,
        }
    }
}

/// Whole-file UI mode returned by classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigMode {
    Simple,
    Advanced,
}

impl ConfigMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Advanced => "advanced",
        }
    }
}

/// Diagnostic severity level for Save validation and syntax checking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

/// Structured diagnostic matching `docs/design/config-ui.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiagnostic {
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub severity: DiagnosticSeverity,
    pub message_i18n: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

impl ConfigDiagnostic {
    pub fn error(
        line: usize,
        column: usize,
        end_line: usize,
        end_column: usize,
        message_i18n: impl Into<String>,
        args: BTreeMap<String, String>,
    ) -> Self {
        Self {
            line,
            column,
            end_line,
            end_column,
            severity: DiagnosticSeverity::Error,
            message_i18n: message_i18n.into(),
            args,
        }
    }

    pub fn warning(
        line: usize,
        column: usize,
        end_line: usize,
        end_column: usize,
        message_i18n: impl Into<String>,
        args: BTreeMap<String, String>,
    ) -> Self {
        Self {
            line,
            column,
            end_line,
            end_column,
            severity: DiagnosticSeverity::Warning,
            message_i18n: message_i18n.into(),
            args,
        }
    }

    pub fn is_error(&self) -> bool {
        self.severity == DiagnosticSeverity::Error
    }
}

/// Structured reason explaining why a file was classified as `advanced`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationReason {
    pub line: usize,
    pub column: usize,
    pub message_i18n: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

impl ClassificationReason {
    fn new(
        line: usize,
        column: usize,
        message_i18n: impl Into<String>,
        args: BTreeMap<String, String>,
    ) -> Self {
        Self {
            line,
            column,
            message_i18n: message_i18n.into(),
            args,
        }
    }
}

/// Result of classifying a single file as `simple` or `advanced`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileClassification {
    pub kind: ConfigFileKind,
    pub mode: ConfigMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<ClassificationReason>,
}

/// Successful output from the in-memory Save pipeline (format -> syntax -> validate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavePipelineOutput {
    pub kind: ConfigFileKind,
    pub formatted: String,
    pub base_hash: String,
    pub mode: ConfigMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ConfigDiagnostic>,
}

/// Failure output from the Save pipeline; caller must leave disk untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavePipelineError {
    pub code: String,
    pub diagnostics: Vec<ConfigDiagnostic>,
}

impl SavePipelineError {
    fn invalid(diagnostics: Vec<ConfigDiagnostic>) -> Self {
        Self {
            code: CONFIG_INVALID_CODE.to_owned(),
            diagnostics,
        }
    }
}

/// Returns lowercase hex SHA-256 of raw file bytes (used for `base_hash`).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Returns `true` if `path`'s file name starts with `.` (**U1** dot-prefix disable rule).
pub fn is_dot_prefixed_filename(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| is_ignored_portage_member(name) && name.starts_with('.'))
}

/// Returns the canonical **U8** StyLua configuration for getter.
///
/// `syntax` is fixed to `LuaJIT` (Lua 5.1 + LuaJIT extensions) and
/// `collapse_simple_statement` stays `Never`. StyLua always emits trailing commas
/// on multiline tables and omits them on single-line tables.
pub fn canonical_stylua_config() -> StyluaConfig {
    #[allow(deprecated)]
    StyluaConfig {
        syntax: LuaVersion::LuaJIT,
        indent_type: IndentType::Spaces,
        indent_width: CANONICAL_INDENT_WIDTH,
        column_width: CANONICAL_COLUMN_WIDTH,
        quote_style: QuoteStyle::ForceDouble,
        call_parentheses: CallParenType::Always,
        line_endings: LineEndings::Unix,
        collapse_simple_statement: CollapseSimpleStatement::Never,
        ..StyluaConfig::default()
    }
}

/// Parses Lua source under `LuaJIT` syntax and returns structured line/column
/// diagnostics on failure.
pub fn check_lua_syntax(source: &str) -> Result<Ast, Vec<ConfigDiagnostic>> {
    full_moon::parse_fallible(source, full_moon::LuaVersion::luajit())
        .into_result()
        .map_err(|errors| errors.iter().map(full_moon_error_to_diagnostic).collect())
}

/// Formats Lua source in memory using the canonical **U8** StyLua style.
///
/// Runs `OutputVerification::Full` so formatting can never alter AST semantics.
/// Never touches disk.
pub fn format_lua(source: &str) -> Result<String, Vec<ConfigDiagnostic>> {
    stylua_lib::format_code(
        source,
        canonical_stylua_config(),
        None,
        OutputVerification::Full,
    )
    .map_err(|err| match err {
        stylua_lib::Error::ParseError(errors) => {
            errors.iter().map(full_moon_error_to_diagnostic).collect()
        }
        stylua_lib::Error::VerificationAstError(errors) => {
            errors.iter().map(full_moon_error_to_diagnostic).collect()
        }
        stylua_lib::Error::VerificationAstDifference => {
            let mut args = BTreeMap::new();
            args.insert(
                "message".to_owned(),
                "formatted AST differed from input AST".to_owned(),
            );
            vec![ConfigDiagnostic::error(
                1,
                1,
                1,
                1,
                "config.format_verification_failed",
                args,
            )]
        }
    })
}

/// Canonicalizes non-Lua Portage text-state lines in memory:
/// normalizes line endings to LF, trims trailing whitespace on every line,
/// preserves comment text and line order, and ensures a single trailing newline
/// for non-empty input.
pub fn format_portage_lines(source: &str) -> String {
    if source.is_empty() {
        return String::new();
    }
    let normalized = source.replace("\r\n", "\n").replace('\r', "\n");
    let stripped = normalized.strip_suffix('\n').unwrap_or(&normalized);
    let mut lines: Vec<&str> = stripped.split('\n').map(str::trim_end).collect();
    while lines.last().is_some_and(|l| l.is_empty()) && lines.len() > 1 {
        lines.pop();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Classifies any supported configuration, hook, patch, or Portage text file
/// in memory without modifying disk.
pub fn classify_file(kind: ConfigFileKind, path: &Path, source: &str) -> FileClassification {
    if kind.is_hook() {
        return FileClassification {
            kind,
            mode: ConfigMode::Advanced,
            reasons: vec![ClassificationReason::new(
                1,
                1,
                "config.always_advanced_hook",
                BTreeMap::new(),
            )],
        };
    }
    if kind == ConfigFileKind::Patch {
        return FileClassification {
            kind,
            mode: ConfigMode::Advanced,
            reasons: vec![ClassificationReason::new(
                1,
                1,
                "config.always_advanced_patch",
                BTreeMap::new(),
            )],
        };
    }
    if kind.is_lua_config() {
        classify_lua_config(kind, source)
    } else {
        classify_portage_lines(kind, path, source)
    }
}

/// Returns `Simple` only when every member in a directory (such as `make.conf/`)
/// is `Simple`; one `Advanced` sibling hides the simple form for the directory.
pub fn classify_directory_mode(members: &[FileClassification]) -> ConfigMode {
    if members.iter().all(|m| m.mode == ConfigMode::Simple) {
        ConfigMode::Simple
    } else {
        ConfigMode::Advanced
    }
}

/// Classifies a Lua config file (`make.conf.lua`, `make.globals.lua`,
/// `make.defaults.lua`, or early `env/<name>.lua`) against the **config-ui.md**
/// preset template in memory.
///
/// Formats a copy in memory first so messy indentation/whitespace never forces
/// `advanced`. Comments and blank lines are ignored for classification.
pub fn classify_lua_config(kind: ConfigFileKind, source: &str) -> FileClassification {
    if kind.is_hook() {
        return FileClassification {
            kind,
            mode: ConfigMode::Advanced,
            reasons: vec![ClassificationReason::new(
                1,
                1,
                "config.always_advanced_hook",
                BTreeMap::new(),
            )],
        };
    }
    if kind == ConfigFileKind::Patch {
        return FileClassification {
            kind,
            mode: ConfigMode::Advanced,
            reasons: vec![ClassificationReason::new(
                1,
                1,
                "config.always_advanced_patch",
                BTreeMap::new(),
            )],
        };
    }

    let mut reasons = Vec::new();

    // Check raw AST for semicolons before formatting because StyLua can strip
    // redundant semicolons and config-ui.md treats ';' as non-template structure.
    let raw_ast = match check_lua_syntax(source) {
        Ok(ast) => ast,
        Err(diags) => {
            return FileClassification {
                kind,
                mode: ConfigMode::Advanced,
                reasons: diags
                    .into_iter()
                    .map(|d| ClassificationReason::new(d.line, d.column, d.message_i18n, d.args))
                    .collect(),
            };
        }
    };
    for (_stmt, semi) in raw_ast.nodes().stmts_with_semicolon() {
        if let Some(tok) = semi {
            let (line, column) = token_start_pos(tok);
            reasons.push(ClassificationReason::new(
                line,
                column,
                "config.unexpected_semicolon",
                BTreeMap::new(),
            ));
        }
    }
    if let Some((_last, Some(tok))) = raw_ast.nodes().last_stmt_with_semicolon() {
        let (line, column) = token_start_pos(tok);
        reasons.push(ClassificationReason::new(
            line,
            column,
            "config.unexpected_semicolon",
            BTreeMap::new(),
        ));
    }

    // Format a copy in memory (never writes disk) to guarantee U8 formatability.
    if let Err(diags) = format_lua(source) {
        return FileClassification {
            kind,
            mode: ConfigMode::Advanced,
            reasons: diags
                .into_iter()
                .map(|d| ClassificationReason::new(d.line, d.column, d.message_i18n, d.args))
                .collect(),
        };
    }

    // Walk raw_ast: comments and whitespace are token trivia (ignored), while
    // non-template constructs like `;` or `("/a")` are not masked by formatting.
    let ast = raw_ast;

    if let Some(last_stmt) = ast.nodes().last_stmt() {
        let (line, column) = last_stmt_pos(last_stmt);
        let mut args = BTreeMap::new();
        args.insert("statement".to_owned(), last_stmt_kind(last_stmt).to_owned());
        reasons.push(ClassificationReason::new(
            line,
            column,
            "config.unexpected_statement",
            args,
        ));
    }

    for stmt in ast.nodes().stmts() {
        match stmt {
            Stmt::Assignment(assignment) => {
                if assignment.variables().len() != 1 || assignment.expressions().len() != 1 {
                    let (line, column) = assignment_pos(assignment);
                    reasons.push(ClassificationReason::new(
                        line,
                        column,
                        "config.unexpected_assignment",
                        BTreeMap::new(),
                    ));
                    continue;
                }
                let var = assignment.variables().iter().next().unwrap();
                let var_name = match var {
                    Var::Name(tok) => tok.token().to_string(),
                    other => {
                        let (line, column) = var_pos(other);
                        reasons.push(ClassificationReason::new(
                            line,
                            column,
                            "config.unexpected_target",
                            BTreeMap::new(),
                        ));
                        continue;
                    }
                };
                if !is_known_variable(&var_name) {
                    let (line, column) = var_pos(var);
                    let mut args = BTreeMap::new();
                    args.insert("name".to_owned(), var_name);
                    reasons.push(ClassificationReason::new(
                        line,
                        column,
                        "config.unknown_variable",
                        args,
                    ));
                }
                let expr = assignment.expressions().iter().next().unwrap();
                if !is_template_value(expr) {
                    let (line, column) = expr_pos(expr);
                    let mut args = BTreeMap::new();
                    args.insert("expression".to_owned(), expr_kind(expr).to_owned());
                    reasons.push(ClassificationReason::new(
                        line,
                        column,
                        "config.unexpected_expression",
                        args,
                    ));
                }
            }
            other => {
                let (line, column) = stmt_pos(other);
                let mut args = BTreeMap::new();
                args.insert("statement".to_owned(), stmt_kind(other).to_owned());
                reasons.push(ClassificationReason::new(
                    line,
                    column,
                    "config.unexpected_statement",
                    args,
                ));
            }
        }
    }

    let mode = if reasons.is_empty() {
        ConfigMode::Simple
    } else {
        ConfigMode::Advanced
    };
    FileClassification {
        kind,
        mode,
        reasons,
    }
}

/// Classifies a non-Lua Portage line file (`package.*`, `mirrors`, `world`,
/// `world_sets`, `sets/<name>`, `repos.conf`) in memory without touching disk.
pub fn classify_portage_lines(
    kind: ConfigFileKind,
    path: &Path,
    source: &str,
) -> FileClassification {
    let canonical = format_portage_lines(source);
    let mut reasons = Vec::new();

    match kind {
        ConfigFileKind::PackageMask | ConfigFileKind::PackageUnmask => {
            if let Err(err) = AtomListDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::PackageAcceptKeywords => {
            if let Err(err) = AcceptKeywordsDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::PackageUse => {
            if let Err(err) = PackageUseDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::PackageEnv => {
            if let Err(err) = PackageEnvDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::PackageLicense => {
            if let Err(err) = PackageLicenseDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::Mirrors => {
            if let Err(err) = MirrorsDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::World => {
            if let Err(err) = WorldDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::WorldSets => {
            if let Err(err) = WorldSetsDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::Set => {
            if let Err(err) = SetDocument::parse(path, &canonical) {
                reasons.push(text_state_error_to_reason(err));
            }
        }
        ConfigFileKind::ReposConf => match ReposConfDocument::parse(path, &canonical) {
            Ok(doc) => {
                let mut sections = Vec::new();
                if let Some(default_sec) = doc.section(DEFAULT_SECTION_NAME) {
                    sections.push(default_sec);
                }
                sections.extend(doc.repository_sections());
                for section in sections {
                    for key in section.attributes.keys() {
                        if !REPOS_CONF_TEMPLATE_ATTRIBUTES.contains(&key.as_str()) {
                            let mut args = BTreeMap::new();
                            args.insert("section".to_owned(), section.name.clone());
                            args.insert("attribute".to_owned(), key.clone());
                            reasons.push(ClassificationReason::new(
                                section.line.max(1),
                                1,
                                "config.unknown_repos_conf_attribute",
                                args,
                            ));
                        }
                    }
                }
            }
            Err(err) => {
                reasons.push(text_state_error_to_reason(err));
            }
        },
        ConfigFileKind::Permissions => {
            for diag in validate_permissions_lines(&canonical) {
                reasons.push(ClassificationReason::new(
                    diag.line,
                    diag.column,
                    diag.message_i18n,
                    diag.args,
                ));
            }
        }
        other => {
            let mut args = BTreeMap::new();
            args.insert("kind".to_owned(), other.as_str().to_owned());
            reasons.push(ClassificationReason::new(
                1,
                1,
                "config.unexpected_file_kind",
                args,
            ));
        }
    }

    let mode = if reasons.is_empty() {
        ConfigMode::Simple
    } else {
        ConfigMode::Advanced
    };
    FileClassification {
        kind,
        mode,
        reasons,
    }
}

/// Runs the in-memory Save pipeline (format -> syntax check -> semantic validation
/// -> re-classify -> SHA-256 hash) without modifying disk.
///
/// Atomic file write and `base_hash` conflict checking live in the RPC layer.
pub fn validate_and_format_for_save(
    kind: ConfigFileKind,
    path: &Path,
    source: &str,
) -> Result<SavePipelineOutput, SavePipelineError> {
    if kind.is_lua_config() {
        return save_pipeline_lua_config(kind, path, source);
    }
    if kind.is_hook() {
        return save_pipeline_lua_hook(kind, source);
    }
    if kind == ConfigFileKind::Patch {
        // Never trim trailing whitespace on unified diffs (blank context lines matter).
        return Ok(SavePipelineOutput {
            kind,
            formatted: source.to_owned(),
            base_hash: sha256_hex(source.as_bytes()),
            mode: ConfigMode::Advanced,
            diagnostics: Vec::new(),
        });
    }
    save_pipeline_portage_lines(kind, path, source)
}

fn save_pipeline_lua_config(
    kind: ConfigFileKind,
    path: &Path,
    source: &str,
) -> Result<SavePipelineOutput, SavePipelineError> {
    let formatted = format_lua(source).map_err(SavePipelineError::invalid)?;
    let ast = check_lua_syntax(&formatted).map_err(SavePipelineError::invalid)?;
    let mut diagnostics = Vec::new();
    validate_lua_config_ast(path, &ast, &mut diagnostics);

    if diagnostics.iter().any(ConfigDiagnostic::is_error) {
        return Err(SavePipelineError::invalid(diagnostics));
    }

    // Classify the original source so raw semicolons aren't masked by StyLua formatting.
    let mode = classify_lua_config(kind, source).mode;
    let base_hash = sha256_hex(formatted.as_bytes());
    Ok(SavePipelineOutput {
        kind,
        formatted,
        base_hash,
        mode,
        diagnostics,
    })
}

fn save_pipeline_lua_hook(
    kind: ConfigFileKind,
    source: &str,
) -> Result<SavePipelineOutput, SavePipelineError> {
    let formatted = format_lua(source).map_err(SavePipelineError::invalid)?;
    let ast = check_lua_syntax(&formatted).map_err(SavePipelineError::invalid)?;
    let mut diagnostics = Vec::new();
    if let Some(hook_kind) = kind.hook_file_kind() {
        validate_lua_hook_ast(hook_kind, &ast, &mut diagnostics);
    }

    if diagnostics.iter().any(ConfigDiagnostic::is_error) {
        return Err(SavePipelineError::invalid(diagnostics));
    }

    let base_hash = sha256_hex(formatted.as_bytes());
    Ok(SavePipelineOutput {
        kind,
        formatted,
        base_hash,
        mode: ConfigMode::Advanced,
        diagnostics,
    })
}

fn save_pipeline_portage_lines(
    kind: ConfigFileKind,
    path: &Path,
    source: &str,
) -> Result<SavePipelineOutput, SavePipelineError> {
    let formatted = format_portage_lines(source);
    let parse_err = match kind {
        ConfigFileKind::PackageMask | ConfigFileKind::PackageUnmask => {
            AtomListDocument::parse(path, &formatted).err()
        }
        ConfigFileKind::PackageAcceptKeywords => {
            AcceptKeywordsDocument::parse(path, &formatted).err()
        }
        ConfigFileKind::PackageUse => PackageUseDocument::parse(path, &formatted).err(),
        ConfigFileKind::PackageEnv => PackageEnvDocument::parse(path, &formatted).err(),
        ConfigFileKind::PackageLicense => PackageLicenseDocument::parse(path, &formatted).err(),
        ConfigFileKind::Mirrors => MirrorsDocument::parse(path, &formatted).err(),
        ConfigFileKind::World => WorldDocument::parse(path, &formatted).err(),
        ConfigFileKind::WorldSets => WorldSetsDocument::parse(path, &formatted).err(),
        ConfigFileKind::Set => SetDocument::parse(path, &formatted).err(),
        ConfigFileKind::ReposConf => ReposConfDocument::parse(path, &formatted).err(),
        _ => None,
    };

    if let Some(err) = parse_err {
        return Err(SavePipelineError::invalid(vec![
            text_state_error_to_diagnostic(err),
        ]));
    }

    if kind == ConfigFileKind::Permissions {
        let diags = validate_permissions_lines(&formatted);
        if !diags.is_empty() {
            return Err(SavePipelineError::invalid(diags));
        }
    }

    let mode = classify_portage_lines(kind, path, &formatted).mode;
    let base_hash = sha256_hex(formatted.as_bytes());
    Ok(SavePipelineOutput {
        kind,
        formatted,
        base_hash,
        mode,
        diagnostics: Vec::new(),
    })
}

fn validate_permissions_lines(source: &str) -> Vec<ConfigDiagnostic> {
    let mut diagnostics = Vec::new();
    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let token = trimmed.split('#').next().unwrap_or(trimmed).trim();
        if token.is_empty() {
            continue;
        }
        if let Err(err) = validate_permission_id(token) {
            let col = raw_line.find(token).map_or(1, |pos| pos + 1);
            let mut args = BTreeMap::new();
            args.insert("id".to_owned(), token.to_owned());
            args.insert("reason".to_owned(), err.to_string());
            diagnostics.push(ConfigDiagnostic::error(
                line_no,
                col,
                line_no,
                col + token.len(),
                "permission.invalid_id",
                args,
            ));
        }
    }
    diagnostics
}

fn validate_lua_config_ast(path: &Path, ast: &Ast, diagnostics: &mut Vec<ConfigDiagnostic>) {
    let mut unknown_features_warn = true;
    let mut active_unknown_features: BTreeMap<String, (usize, usize, usize, usize)> =
        BTreeMap::new();

    for stmt in ast.nodes().stmts() {
        let Stmt::Assignment(assignment) = stmt else {
            continue;
        };
        if assignment.variables().len() != 1 || assignment.expressions().len() != 1 {
            continue;
        }
        let Some(Var::Name(name_tok)) = assignment.variables().iter().next() else {
            continue;
        };
        let var_name = name_tok.token().to_string();
        let (line, col, end_line, end_col) = token_range(name_tok);
        let expr = assignment.expressions().iter().next().unwrap();

        if var_name == "USE_ORDER" {
            let mut args = BTreeMap::new();
            args.insert("name".to_owned(), var_name);
            diagnostics.push(ConfigDiagnostic::error(
                line,
                col,
                end_line,
                end_col,
                "config.readonly_variable",
                args,
            ));
            continue;
        }

        if !is_known_variable(&var_name) {
            // Safe default: warn on unknown variable without blocking Save.
            let mut args = BTreeMap::new();
            args.insert("name".to_owned(), var_name);
            diagnostics.push(ConfigDiagnostic::warning(
                line,
                col,
                end_line,
                end_col,
                "config.unknown_variable",
                args,
            ));
            continue;
        }

        let (expr_line, expr_col, expr_end_line, expr_end_col) = expr_range(expr);

        if STRING_ONLY_VARIABLES.contains(&var_name.as_str()) {
            if is_template_value(expr) && extract_string_literal(expr).is_none() {
                let mut args = BTreeMap::new();
                args.insert("name".to_owned(), var_name);
                args.insert("expected".to_owned(), "string".to_owned());
                diagnostics.push(ConfigDiagnostic::error(
                    expr_line,
                    expr_col,
                    expr_end_line,
                    expr_end_col,
                    "config.invalid_value_type",
                    args,
                ));
            }
            continue;
        }

        if var_name == "MAKEOPTS" {
            if is_template_value(expr) {
                match extract_string_literal(expr) {
                    Some(raw) => {
                        // **U7**: MakeOpts::parse never caps or truncates -jN (e.g. -j32).
                        if let Err(err) = MakeOpts::parse(&raw, Some(path)) {
                            let mut args = BTreeMap::new();
                            args.insert("name".to_owned(), var_name);
                            args.insert("value".to_owned(), raw);
                            args.insert("reason".to_owned(), err.to_string());
                            diagnostics.push(ConfigDiagnostic::error(
                                expr_line,
                                expr_col,
                                expr_end_line,
                                expr_end_col,
                                "config.invalid_makeopts",
                                args,
                            ));
                        }
                    }
                    None => {
                        let mut args = BTreeMap::new();
                        args.insert("name".to_owned(), var_name);
                        args.insert("expected".to_owned(), "string".to_owned());
                        diagnostics.push(ConfigDiagnostic::error(
                            expr_line,
                            expr_col,
                            expr_end_line,
                            expr_end_col,
                            "config.invalid_value_type",
                            args,
                        ));
                    }
                }
            }
            continue;
        }

        if STRING_OR_ARRAY_VARIABLES.contains(&var_name.as_str()) {
            if !is_template_value(expr) {
                continue;
            }
            let Some(tokens) = extract_string_or_array_tokens(expr) else {
                let mut args = BTreeMap::new();
                args.insert("name".to_owned(), var_name);
                args.insert("expected".to_owned(), "string_or_string_array".to_owned());
                diagnostics.push(ConfigDiagnostic::error(
                    expr_line,
                    expr_col,
                    expr_end_line,
                    expr_end_col,
                    "config.invalid_value_type",
                    args,
                ));
                continue;
            };

            match var_name.as_str() {
                "ACCEPT_KEYWORDS" => {
                    for tok in tokens {
                        if let Err(err) = parse_keyword_action(path, expr_line, &tok) {
                            let mut args = BTreeMap::new();
                            args.insert("token".to_owned(), tok);
                            args.insert("reason".to_owned(), err.to_string());
                            diagnostics.push(ConfigDiagnostic::error(
                                expr_line,
                                expr_col,
                                expr_end_line,
                                expr_end_col,
                                "keyword.unknown",
                                args,
                            ));
                        }
                    }
                }
                "FEATURES" => {
                    for tok in tokens {
                        if tok == "-*" {
                            active_unknown_features.clear();
                            continue;
                        }
                        if let Some(removed) = tok.strip_prefix('-') {
                            match removed {
                                "userpriv" => {
                                    let mut args = BTreeMap::new();
                                    args.insert("token".to_owned(), tok);
                                    diagnostics.push(ConfigDiagnostic::warning(
                                        expr_line,
                                        expr_col,
                                        expr_end_line,
                                        expr_end_col,
                                        "config.feature_userpriv_forced",
                                        args,
                                    ));
                                }
                                "unknown-features-warn" => {
                                    unknown_features_warn = false;
                                }
                                _ => {
                                    active_unknown_features.remove(removed);
                                    if !KNOWN_FEATURES.contains(&removed) {
                                        active_unknown_features.insert(
                                            tok,
                                            (expr_line, expr_col, expr_end_line, expr_end_col),
                                        );
                                    }
                                }
                            }
                        } else if tok == "unknown-features-warn" {
                            unknown_features_warn = true;
                        } else if !KNOWN_FEATURES.contains(&tok.as_str()) {
                            active_unknown_features
                                .insert(tok, (expr_line, expr_col, expr_end_line, expr_end_col));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Emit config.feature_unknown warnings only when unknown-features-warn is active.
    if unknown_features_warn {
        for (tok, (line, col, end_line, end_col)) in active_unknown_features {
            let mut args = BTreeMap::new();
            args.insert("token".to_owned(), tok);
            diagnostics.push(ConfigDiagnostic::warning(
                line,
                col,
                end_line,
                end_col,
                "config.feature_unknown",
                args,
            ));
        }
    }
}

fn validate_lua_hook_ast(
    hook_kind: HookFileKind,
    ast: &Ast,
    diagnostics: &mut Vec<ConfigDiagnostic>,
) {
    let mut defined_globals: BTreeSet<String> = BTreeSet::new();

    for stmt in ast.nodes().stmts() {
        match stmt {
            Stmt::FunctionDeclaration(decl) => {
                let func_name = decl.name();
                // Skip dotted/method helpers like M.helper() or obj:method().
                if func_name.method_name().is_some() || func_name.names().len() != 1 {
                    continue;
                }
                let tok = func_name.names().iter().next().unwrap();
                let name = tok.token().to_string();
                let (line, col, end_line, end_col) = token_range(tok);
                defined_globals.insert(name.clone());
                if let HookNameClassification::Invalid { reason } =
                    classify_global_hook_name(hook_kind, &name)
                {
                    let mut args = BTreeMap::new();
                    args.insert("name".to_owned(), name);
                    args.insert("reason".to_owned(), reason);
                    diagnostics.push(ConfigDiagnostic::error(
                        line,
                        col,
                        end_line,
                        end_col,
                        "hook.invalid_name",
                        args,
                    ));
                }
            }
            Stmt::Assignment(assignment) => {
                if assignment.variables().len() != 1 || assignment.expressions().len() != 1 {
                    continue;
                }
                let Some(Var::Name(tok)) = assignment.variables().iter().next() else {
                    continue;
                };
                let expr = assignment.expressions().iter().next().unwrap();
                if !matches!(expr, Expression::Function(_)) {
                    continue;
                }
                let name = tok.token().to_string();
                let (line, col, end_line, end_col) = token_range(tok);
                defined_globals.insert(name.clone());
                if let HookNameClassification::Invalid { reason } =
                    classify_global_hook_name(hook_kind, &name)
                {
                    let mut args = BTreeMap::new();
                    args.insert("name".to_owned(), name);
                    args.insert("reason".to_owned(), reason);
                    diagnostics.push(ConfigDiagnostic::error(
                        line,
                        col,
                        end_line,
                        end_col,
                        "hook.invalid_name",
                        args,
                    ));
                }
            }
            _ => {}
        }
    }

    let required_entry = match hook_kind {
        HookFileKind::Postsync => Some("postsync"),
        HookFileKind::RepoPostsync => Some("repo_postsync"),
        _ => None,
    };
    if let Some(required) = required_entry {
        if !defined_globals.contains(required) {
            let mut args = BTreeMap::new();
            args.insert("name".to_owned(), required.to_owned());
            diagnostics.push(ConfigDiagnostic::error(
                1,
                1,
                1,
                1,
                "hook.missing_required_function",
                args,
            ));
        }
    }
}

fn is_template_scalar(expr: &Expression) -> bool {
    match expr {
        Expression::String(_) | Expression::Number(_) => true,
        Expression::Symbol(sym) => {
            matches!(sym.token_type(), TokenType::Symbol { symbol } if matches!(symbol, Symbol::True | Symbol::False))
        }
        _ => false,
    }
}

fn is_template_value(expr: &Expression) -> bool {
    if is_template_scalar(expr) {
        return true;
    }
    let Expression::TableConstructor(tbl) = expr else {
        return false;
    };
    tbl.fields().iter().all(|field| match field {
        Field::NoKey(val) => is_template_scalar(val),
        Field::NameKey { value, .. } => is_template_scalar(value),
        Field::ExpressionKey { key, value, .. } => {
            is_template_scalar(key) && is_template_scalar(value)
        }
        _ => false,
    })
}

fn extract_string_literal(expr: &Expression) -> Option<String> {
    let Expression::String(tok) = expr else {
        return None;
    };
    decode_lua_string_token(tok)
}

fn extract_string_or_array_tokens(expr: &Expression) -> Option<Vec<String>> {
    match expr {
        Expression::String(tok) => {
            let raw = decode_lua_string_token(tok)?;
            Some(raw.split_whitespace().map(str::to_owned).collect())
        }
        Expression::TableConstructor(tbl) => {
            let mut out = Vec::new();
            for field in tbl.fields() {
                let Field::NoKey(val) = field else {
                    return None;
                };
                let item = extract_string_literal(val)?;
                out.extend(item.split_whitespace().map(str::to_owned));
            }
            Some(out)
        }
        _ => None,
    }
}

fn decode_lua_string_token(tok: &TokenReference) -> Option<String> {
    match tok.token_type() {
        TokenType::StringLiteral {
            literal,
            quote_type,
            ..
        } => {
            if matches!(quote_type, StringLiteralQuoteType::Brackets) {
                return Some(literal.to_string());
            }
            Some(unescape_lua_quoted_string(literal.as_ref()))
        }
        _ => None,
    }
}

fn unescape_lua_quoted_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('0') => out.push('\0'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn full_moon_error_to_diagnostic(error: &full_moon::Error) -> ConfigDiagnostic {
    match error {
        full_moon::Error::AstError(ast_err) => {
            let (start, end) = ast_err.range();
            let mut args = BTreeMap::new();
            args.insert("token".to_owned(), ast_err.token().to_string());
            args.insert("message".to_owned(), ast_err.error_message().to_owned());
            ConfigDiagnostic::error(
                start.line(),
                start.character(),
                end.line(),
                end.character(),
                "config.syntax_error",
                args,
            )
        }
        full_moon::Error::TokenizerError(tok_err) => {
            let pos = tok_err.position();
            let mut args = BTreeMap::new();
            args.insert("message".to_owned(), tok_err.to_string());
            ConfigDiagnostic::error(
                pos.line(),
                pos.character(),
                pos.line(),
                pos.character(),
                "config.syntax_error",
                args,
            )
        }
    }
}

fn text_state_error_to_reason(err: TextStateError) -> ClassificationReason {
    let (line, reason) = match err {
        TextStateError::Parse { line, reason, .. }
        | TextStateError::Validation { line, reason, .. } => (line.max(1), reason),
        other => (1, other.to_string()),
    };
    let mut args = BTreeMap::new();
    args.insert("reason".to_owned(), reason);
    ClassificationReason::new(line, 1, "config.text_state_invalid", args)
}

fn text_state_error_to_diagnostic(err: TextStateError) -> ConfigDiagnostic {
    let (line, reason) = match err {
        TextStateError::Parse { line, reason, .. }
        | TextStateError::Validation { line, reason, .. } => (line.max(1), reason),
        other => (1, other.to_string()),
    };
    let mut args = BTreeMap::new();
    args.insert("reason".to_owned(), reason);
    ConfigDiagnostic::error(line, 1, line, 1, "config.text_state_invalid", args)
}

fn token_start_pos(tok: &TokenReference) -> (usize, usize) {
    let pos = tok.token().start_position();
    (pos.line(), pos.character())
}

fn token_range(tok: &TokenReference) -> (usize, usize, usize, usize) {
    let start = tok.token().start_position();
    let end = tok.token().end_position();
    (start.line(), start.character(), end.line(), end.character())
}

fn assignment_pos(assignment: &ast::Assignment) -> (usize, usize) {
    assignment
        .range()
        .map(|(s, _)| (s.line(), s.character()))
        .unwrap_or((1, 1))
}

fn var_pos(var: &Var) -> (usize, usize) {
    var.range()
        .map(|(s, _)| (s.line(), s.character()))
        .unwrap_or((1, 1))
}

fn expr_pos(expr: &Expression) -> (usize, usize) {
    expr.range()
        .map(|(s, _)| (s.line(), s.character()))
        .unwrap_or((1, 1))
}

fn expr_range(expr: &Expression) -> (usize, usize, usize, usize) {
    expr.range()
        .map(|(s, e)| (s.line(), s.character(), e.line(), e.character()))
        .unwrap_or((1, 1, 1, 1))
}

fn stmt_pos(stmt: &Stmt) -> (usize, usize) {
    stmt.range()
        .map(|(s, _)| (s.line(), s.character()))
        .unwrap_or((1, 1))
}

fn last_stmt_pos(last: &LastStmt) -> (usize, usize) {
    last.range()
        .map(|(s, _)| (s.line(), s.character()))
        .unwrap_or((1, 1))
}

fn stmt_kind(stmt: &Stmt) -> &'static str {
    match stmt {
        Stmt::Assignment(_) => "assignment",
        Stmt::Do(_) => "do",
        Stmt::FunctionCall(_) => "function_call",
        Stmt::FunctionDeclaration(_) => "function_declaration",
        Stmt::GenericFor(_) => "for",
        Stmt::If(_) => "if",
        Stmt::LocalAssignment(_) => "local",
        Stmt::LocalFunction(_) => "local_function",
        Stmt::NumericFor(_) => "for",
        Stmt::Repeat(_) => "repeat",
        Stmt::While(_) => "while",
        Stmt::Goto(_) => "goto",
        Stmt::Label(_) => "label",
        _ => "statement",
    }
}

fn last_stmt_kind(last: &LastStmt) -> &'static str {
    match last {
        LastStmt::Break(_) => "break",
        LastStmt::Return(_) => "return",
        _ => "last_statement",
    }
}

fn expr_kind(expr: &Expression) -> &'static str {
    match expr {
        Expression::BinaryOperator { .. } => "binary_operator",
        Expression::Function(_) => "function",
        Expression::FunctionCall(_) => "function_call",
        Expression::Number(_) => "number",
        Expression::Parentheses { .. } => "parentheses",
        Expression::String(_) => "string",
        Expression::Symbol(_) => "symbol",
        Expression::TableConstructor(_) => "table",
        Expression::UnaryOperator { .. } => "unary_operator",
        Expression::Var(_) => "var",
        _ => "expression",
    }
}
