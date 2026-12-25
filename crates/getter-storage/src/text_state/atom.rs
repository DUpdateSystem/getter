//! Portage-compatible dependency atom parser and formatter.
//!
//! Preserves full multi-segment getter `PackageId` values (including slashes)
//! and stores raw version strings losslessly without requiring digit-start or
//! PMS version grammar. Local `::alias` repository constraints are routing
//! bindings only and are never trust identities.

use super::TextStateError;
use getter_core::update::compare_versions;
use getter_core::{PackageId, RepositoryId};
use std::cmp::Ordering;
use std::fmt;
use std::path::Path;

/// Version comparison operator from PMS 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionOp {
    /// No version qualifier (matches all versions).
    None,
    /// `=` exact raw version match.
    Equals,
    /// `=pkg-prefix*` version prefix match.
    EqualsPrefix,
    /// `>=` greater than or equal.
    GreaterOrEqual,
    /// `<=` less than or equal.
    LessOrEqual,
    /// `>` strictly greater.
    Greater,
    /// `<` strictly less.
    Less,
    /// `~` version match (any `-rN` revision in Portage; exact version until
    /// getter has revisions).
    Tilde,
}

impl VersionOp {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Equals | Self::EqualsPrefix => "=",
            Self::GreaterOrEqual => ">=",
            Self::LessOrEqual => "<=",
            Self::Greater => ">",
            Self::Less => "<",
            Self::Tilde => "~",
        }
    }
}

/// Parsed Portage-style atom for getter packages.
///
/// The optional `repository` (`::alias`) is a local repository alias, not a
/// trust identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Atom {
    pub op: VersionOp,
    pub package_id: PackageId,
    /// Lossless raw version string (or prefix for `VersionOp::EqualsPrefix`).
    pub version: Option<String>,
    /// Optional `::alias` local repository constraint (not a trust identity).
    pub repository: Option<RepositoryId>,
}

impl Atom {
    pub fn unversioned(package_id: PackageId) -> Self {
        Self {
            op: VersionOp::None,
            package_id,
            version: None,
            repository: None,
        }
    }

    pub fn with_repository(mut self, repository: Option<RepositoryId>) -> Self {
        self.repository = repository;
        self
    }

    /// Parses an atom token with file path and 1-based line context for errors.
    ///
    /// When no known-package set is supplied, versioned atoms fall back to
    /// syntactic `-` splitting and error if more than one split is valid.
    pub fn parse_at(path: &Path, line: usize, raw: &str) -> Result<Self, TextStateError> {
        Self::parse_at_with_known_packages(path, line, raw, std::iter::empty::<&PackageId>())
    }

    /// Parses an atom token using known `PackageId`s from repository layout to
    /// resolve versioned splits without guesswork.
    ///
    /// Matching follows Portage's rule: strip the exact known `<package-id>-`
    /// prefix and preserve the remaining raw version string losslessly. Errors
    /// as ambiguous only when multiple distinct known package IDs match the
    /// prefix, or when no known package ID matches and multiple syntactic
    /// `-` splits are valid.
    pub fn parse_at_with_known_packages<'a>(
        path: &Path,
        line: usize,
        raw: &str,
        known_packages: impl IntoIterator<Item = &'a PackageId>,
    ) -> Result<Self, TextStateError> {
        let token = raw.trim();
        if token.is_empty() {
            return Err(TextStateError::parse(path, line, "atom is empty"));
        }
        if token.contains('#') {
            return Err(TextStateError::parse(
                path,
                line,
                "inline '#' comments are not allowed",
            ));
        }
        if token.chars().any(char::is_whitespace) {
            return Err(TextStateError::parse(
                path,
                line,
                format!("atom '{token}' must not contain whitespace"),
            ));
        }
        if token.starts_with("!!") || token.starts_with('!') {
            return Err(TextStateError::parse(
                path,
                line,
                format!("blocker atoms are not supported: '{token}'"),
            ));
        }
        if token.contains('[') || token.contains(']') {
            return Err(TextStateError::parse(
                path,
                line,
                format!("USE-dependency qualifiers are not supported: '{token}'"),
            ));
        }

        // Split optional '::repo' constraint first.
        let (before_repo, repository) = match token.split_once("::") {
            Some((left, right)) => {
                if right.contains("::") {
                    return Err(TextStateError::parse(
                        path,
                        line,
                        format!("multiple '::' repository qualifiers in '{token}'"),
                    ));
                }
                if right.contains(':') {
                    return Err(TextStateError::parse(
                        path,
                        line,
                        format!("slot qualifiers are not supported (only absent slot is allowed): '{token}'"),
                    ));
                }
                let repo = right.parse::<RepositoryId>().map_err(|error| {
                    TextStateError::parse(
                        path,
                        line,
                        format!("invalid repository alias '{right}' in '{token}': {error}"),
                    )
                })?;
                (left, Some(repo))
            }
            None => (token, None),
        };

        // Any remaining ':' indicates a slot qualifier.
        if before_repo.contains(':') {
            return Err(TextStateError::parse(
                path,
                line,
                format!(
                    "slot qualifiers are not supported (version_code is not a slot): '{token}'"
                ),
            ));
        }

        // Extract optional leading version operator.
        let (base_op, body) = if let Some(rest) = before_repo.strip_prefix(">=") {
            (VersionOp::GreaterOrEqual, rest)
        } else if let Some(rest) = before_repo.strip_prefix("<=") {
            (VersionOp::LessOrEqual, rest)
        } else if let Some(rest) = before_repo.strip_prefix('>') {
            (VersionOp::Greater, rest)
        } else if let Some(rest) = before_repo.strip_prefix('<') {
            (VersionOp::Less, rest)
        } else if let Some(rest) = before_repo.strip_prefix('~') {
            (VersionOp::Tilde, rest)
        } else if let Some(rest) = before_repo.strip_prefix('=') {
            (VersionOp::Equals, rest)
        } else {
            (VersionOp::None, before_repo)
        };

        if body.is_empty() {
            return Err(TextStateError::parse(
                path,
                line,
                format!("atom '{token}' is missing package id"),
            ));
        }

        if base_op == VersionOp::None {
            if body.contains('*') {
                return Err(TextStateError::parse(
                    path,
                    line,
                    format!("wildcard version requires '=' operator: '{token}'"),
                ));
            }
            let package_id = body.parse::<PackageId>().map_err(|error| {
                TextStateError::parse(
                    path,
                    line,
                    format!("invalid package id '{body}' in atom '{token}': {error}"),
                )
            })?;
            return Ok(Self {
                op: VersionOp::None,
                package_id,
                version: None,
                repository,
            });
        }

        let (op, split_target) = if base_op == VersionOp::Equals {
            if let Some(without_star) = body.strip_suffix('*') {
                (VersionOp::EqualsPrefix, without_star)
            } else {
                (VersionOp::Equals, body)
            }
        } else {
            if body.contains('*') {
                return Err(TextStateError::parse(
                    path,
                    line,
                    format!("'*' prefix wildcard is only allowed with '=' operator: '{token}'"),
                ));
            }
            (base_op, body)
        };

        // First match against known package IDs by stripping exact '<package-id>-' prefix.
        let mut known_matches: Vec<(PackageId, String)> = Vec::new();
        for pkg in known_packages {
            if known_matches.iter().any(|(seen, _)| seen == pkg) {
                continue;
            }
            if let Some(version) = strip_prefix_hyphen(split_target, &pkg.to_string()) {
                known_matches.push((pkg.clone(), version.to_owned()));
            }
        }

        match known_matches.len() {
            1 => {
                let (package_id, version) = known_matches.pop().expect("single known match");
                return Ok(Self {
                    op,
                    package_id,
                    version: Some(version),
                    repository,
                });
            }
            n if n > 1 => {
                known_matches.sort_by_key(|(a, _)| a.to_string());
                let formatted = known_matches
                    .iter()
                    .map(|(pkg, ver)| format!("('{pkg}', '{ver}')"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(TextStateError::parse(
                    path,
                    line,
                    format!(
                        "ambiguous version split in atom '{token}' (multiple known packages match); candidates: {formatted}"
                    ),
                ));
            }
            _ => {}
        }

        let mut candidates: Vec<(PackageId, String)> = Vec::new();
        for (idx, ch) in split_target.char_indices() {
            if ch != '-' {
                continue;
            }
            let left = &split_target[..idx];
            let right = &split_target[idx + 1..];
            if right.is_empty() {
                continue;
            }
            if let Ok(package_id) = left.parse::<PackageId>() {
                candidates.push((package_id, right.to_owned()));
            }
        }

        match candidates.len() {
            0 => Err(TextStateError::parse(
                path,
                line,
                format!("versioned atom '{token}' has no valid '<package-id>-<version>' split"),
            )),
            1 => {
                let (package_id, version) = candidates.pop().expect("single candidate");
                Ok(Self {
                    op,
                    package_id,
                    version: Some(version),
                    repository,
                })
            }
            _ => {
                let formatted = candidates
                    .iter()
                    .map(|(pkg, ver)| format!("('{pkg}', '{ver}')"))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(TextStateError::parse(
                    path,
                    line,
                    format!("ambiguous version split in atom '{token}'; candidates: {formatted}"),
                ))
            }
        }
    }

    /// Extracts the raw version string from `value` when the owning `package_id`
    /// is already known (e.g. from a repository directory). Strips the exact
    /// `<package-id>-` prefix without guessing across `-` separators.
    pub fn strip_known_package_version<'a>(
        path: &Path,
        line: usize,
        package_id: &PackageId,
        value: &'a str,
    ) -> Result<&'a str, TextStateError> {
        let pkg_str = package_id.to_string();
        strip_prefix_hyphen(value, &pkg_str).ok_or_else(|| {
            TextStateError::parse(
                path,
                line,
                format!("expected '{value}' to start with known package prefix '{pkg_str}-' and a non-empty version"),
            )
        })
    }

    /// Returns `true` if this atom matches the given package id and repository
    /// binding (ignoring version).
    pub fn matches_package(
        &self,
        package_id: &PackageId,
        repository: Option<&RepositoryId>,
    ) -> bool {
        if &self.package_id != package_id {
            return false;
        }
        match &self.repository {
            Some(required) => repository == Some(required),
            None => true,
        }
    }

    /// Returns `true` if this atom matches the given package id, version, and
    /// optional repository alias.
    pub fn matches(
        &self,
        package_id: &PackageId,
        version: Option<&str>,
        repository: Option<&RepositoryId>,
    ) -> bool {
        if !self.matches_package(package_id, repository) {
            return false;
        }
        let Some(target) = self.version.as_deref() else {
            return true;
        };
        let Some(actual) = version else {
            return false;
        };
        match self.op {
            VersionOp::None => true,
            // Exact raw string match for '=' and '~' (until getter has revisions).
            VersionOp::Equals | VersionOp::Tilde => actual == target,
            VersionOp::EqualsPrefix => actual.starts_with(target),
            VersionOp::GreaterOrEqual => compare_versions(actual, target) != Ordering::Less,
            VersionOp::LessOrEqual => compare_versions(actual, target) != Ordering::Greater,
            VersionOp::Greater => compare_versions(actual, target) == Ordering::Greater,
            VersionOp::Less => compare_versions(actual, target) == Ordering::Less,
        }
    }
}

impl fmt::Display for Atom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.op.prefix())?;
        write!(f, "{}", self.package_id)?;
        if let Some(version) = &self.version {
            write!(f, "-{version}")?;
            if self.op == VersionOp::EqualsPrefix {
                f.write_str("*")?;
            }
        }
        if let Some(repo) = &self.repository {
            write!(f, "::{repo}")?;
        }
        Ok(())
    }
}

fn strip_prefix_hyphen<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = value.strip_prefix(prefix)?.strip_prefix('-')?;
    (!rest.is_empty()).then_some(rest)
}
