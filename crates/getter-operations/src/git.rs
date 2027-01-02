//! Abstracted Git toolkit for `getter`.
//!
//! All runtime Git operations in `getter` (worktree inspection, cloning,
//! fetching, branch switching, fast-forwarding, and worktree checkout) flow
//! through the composable functions in this module rather than spawning a
//! system `git` binary.
//!
//! Implementation notes:
//! - Network remotes (`https://`, `http://`, `git://`) are handled in-process
//!   via pure-Rust `gix` (gitoxide) with `reqwest` + `rustls` (no OpenSSL, no
//!   libcurl, no libgit2 C build, and no system `git` binary on `PATH`).
//! - HTTPS certificate verification for Git follows the shared getter trust
//!   policy (`crate::tls_policy`): system trust store first by default, or
//!   bundled roots first when `TLS_CERT_PRIORITY=builtin`. `reqwest` 0.13 with
//!   its `rustls` feature would otherwise always use `rustls-platform-verifier`,
//!   which on Android panics unless the embedder initialized it. The policy's
//!   preconfigured rustls config is handed to `reqwest` instead.
//! - Each Git HTTP request has bounded connect and overall timeouts, and
//!   network clone/fetch retry a limited number of times on transient
//!   transport failures within an overall retry budget.
//! - Local `file://` remotes are handled in-process via direct `gix` object
//!   database transfer (requiring no `git-upload-pack` binary), so tests and
//!   offline mirrors also work with an empty `PATH`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs;
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gix::bstr::ByteSlice;
use gix::objs::Kind;
use gix::prelude::Write;
use gix::refs::transaction::PreviousValue;
use gix::ObjectId;
use thiserror::Error;

/// Tracking reference prefix used when fetching an explicit `sync-git-branch`.
pub const TRACKING_REF_PREFIX: &str = "refs/remotes/getter-sync";

/// Errors returned by the abstracted Git toolkit.
#[derive(Debug, Error)]
pub enum GitError {
    #[error("invalid git URI: {reason}")]
    InvalidUri { reason: String },

    #[error("invalid git branch name: {reason}")]
    InvalidBranch { reason: String },

    #[error("path '{}' is not a git work tree", path.display())]
    NotARepository { path: PathBuf },

    #[error("branch '{branch}' was not found on the remote")]
    RemoteBranchNotFound { branch: String },

    #[error("cannot fast-forward{} from {local} to {remote}", branch.as_deref().map(|b| format!(" branch '{b}'")).unwrap_or_default())]
    NotFastForward {
        branch: Option<String>,
        local: String,
        remote: String,
    },

    #[error("git I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("tag '{tag}' was not found on the remote")]
    RemoteTagNotFound { tag: String },

    #[error("git operation canceled")]
    Canceled,

    #[error("isolated SSH key '{key_ref}' is not configured in SecretStore")]
    MissingIsolatedSshKey { key_ref: String },

    #[error("git {operation} failed: {message}")]
    Backend {
        operation: &'static str,
        message: String,
    },
}

/// Options for [`clone_repo`].
#[derive(Debug, Clone)]
pub struct CloneOptions<'a> {
    pub uri: &'a str,
    pub dest: &'a Path,
    pub branch: Option<&'a str>,
    pub depth: Option<NonZeroU32>,
}

impl<'a> CloneOptions<'a> {
    /// Creates shallow clone options (`depth = 1`) targeting `uri` -> `dest`.
    pub fn shallow(uri: &'a str, dest: &'a Path, branch: Option<&'a str>) -> Self {
        Self {
            uri,
            dest,
            branch,
            depth: NonZeroU32::new(1),
        }
    }
}

/// Result of [`clone_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneOutcome {
    pub head_revision: Option<String>,
    pub checked_out_branch: Option<String>,
}

/// Options for [`sync_worktree`].
#[derive(Debug, Clone)]
pub struct FetchOptions<'a> {
    pub location: &'a Path,
    pub uri: &'a str,
    pub branch: Option<&'a str>,
}

/// Result of [`sync_worktree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncWorktreeOutcome {
    pub pre_rev: Option<String>,
    pub post_rev: Option<String>,
    pub checked_out_branch: Option<String>,
    pub changed: bool,
}

fn open_isolated(location: &Path) -> Result<gix::Repository, GitError> {
    let opts = gix::open::Options::isolated().config_overrides([
        "user.name=getter",
        "user.email=getter@local",
        "protocol.ext.allow=never",
    ]);
    gix::open_opts(location, opts).map_err(|_| GitError::NotARepository {
        path: location.to_path_buf(),
    })
}

/// Returns `true` if `location` is the root of a non-bare Git work tree.
pub fn is_worktree(location: &Path) -> bool {
    let Ok(repo) = open_isolated(location) else {
        return false;
    };
    repo.workdir().is_some()
}

/// Returns the 40-hex commit OID currently pointed to by `HEAD`, or `None` if
/// `HEAD` is unborn.
pub fn head_revision(location: &Path) -> Result<Option<String>, GitError> {
    resolve_ref(location, "HEAD")
}

/// Resolves a reference or revision name (e.g. `HEAD`, `FETCH_HEAD`,
/// `refs/heads/main`, `refs/remotes/getter-sync/<branch>`) to its hex OID.
/// Returns `Ok(None)` if the ref does not exist or is unborn.
pub fn resolve_ref(location: &Path, rev: &str) -> Result<Option<String>, GitError> {
    let repo = open_isolated(location)?;
    if rev == "FETCH_HEAD" {
        return read_fetch_head_oid(repo.git_dir());
    }
    if rev == "HEAD" {
        return match repo.head_id() {
            Ok(id) => Ok(Some(id.to_hex().to_string())),
            Err(_) => Ok(None),
        };
    }
    if let Ok(mut r) = repo.find_reference(rev) {
        if let Ok(id) = r.peel_to_id() {
            return Ok(Some(id.to_hex().to_string()));
        }
    }
    match repo.rev_parse_single(rev) {
        Ok(id) => Ok(Some(id.to_hex().to_string())),
        Err(_) => Ok(None),
    }
}

/// Returns the short branch name if `HEAD` is a symbolic reference to
/// `refs/heads/<branch>`, or `None` if detached or not a repository.
pub fn current_branch(location: &Path) -> Option<String> {
    let repo = open_isolated(location).ok()?;
    let head = repo.head().ok()?;
    let full = head.referent_name()?;
    let name = full.as_bstr().to_str().ok()?;
    let short = name.strip_prefix("refs/heads/")?;
    (!short.is_empty()).then(|| short.to_owned())
}

/// Returns `true` if `ancestor_oid` is equal to or an ancestor of
/// `descendant_oid` in `location`'s commit graph.
pub fn is_ancestor(
    location: &Path,
    ancestor_oid: &str,
    descendant_oid: &str,
) -> Result<bool, GitError> {
    if ancestor_oid == descendant_oid {
        return Ok(true);
    }
    let repo = open_isolated(location)?;
    let anc = ObjectId::from_hex(ancestor_oid.as_bytes()).map_err(|err| GitError::Backend {
        operation: "is_ancestor",
        message: format!("invalid ancestor oid '{ancestor_oid}': {err}"),
    })?;
    let desc = ObjectId::from_hex(descendant_oid.as_bytes()).map_err(|err| GitError::Backend {
        operation: "is_ancestor",
        message: format!("invalid descendant oid '{descendant_oid}': {err}"),
    })?;
    match repo.merge_base(anc, desc) {
        Ok(Some(base)) => Ok(base.detach() == anc),
        _ => Ok(false),
    }
}

// ---------------------------------------------------------------------------
// Network transport policy (TLS roots, timeouts, transient retries)
// ---------------------------------------------------------------------------

/// Connect budget (DNS, TCP and TLS handshake) for one Git HTTP request.
pub const GIT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Overall budget for one Git HTTP request (ref advertisement or pack).
pub const GIT_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum attempts (initial attempt plus retries) for a network clone/fetch.
pub const GIT_NETWORK_ATTEMPTS: usize = 3;

/// Wall-clock budget for all attempts of one network clone/fetch together.
/// A retry is only started while less than this has elapsed.
pub const GIT_NETWORK_RETRY_BUDGET: Duration = Duration::from_secs(180);

type GixHttpOptions = gix::protocol::transport::client::blocking_io::http::Options;
type GixReqwestOptions = gix::protocol::transport::client::blocking_io::http::reqwest::Options;

/// Transport options that make `gix`'s reqwest backend use the shared trust policy
/// and the bounded Git HTTP timeouts.
fn git_http_transport_options() -> Result<GixHttpOptions, String> {
    let tls = crate::tls_policy::rustls_client_config()?;
    // gix's reqwest backend ignores the `http.proxy` transport option (that is
    // only read by the curl backend), so the proxy is set on the reqwest client.
    let proxy = match crate::http_agent::configured_proxy_for_other_clients() {
        crate::http_agent::ConfiguredProxy::Default => None,
        crate::http_agent::ConfiguredProxy::Proxy { url, no_proxy } => {
            let mut proxy = reqwest::Proxy::all(&url)
                .map_err(|_| crate::http_agent::INVALID_PROXY_CONFIG_MESSAGE.to_owned())?;
            if let Some(no_proxy) = no_proxy.as_deref().filter(|value| !value.trim().is_empty()) {
                proxy = proxy.no_proxy(reqwest::NoProxy::from_string(no_proxy));
            }
            Some(proxy)
        }
        crate::http_agent::ConfiguredProxy::Invalid => {
            return Err(crate::http_agent::INVALID_PROXY_CONFIG_MESSAGE.to_owned());
        }
    };
    let reqwest_options = GixReqwestOptions {
        configure_client: Some(Box::new(move |builder| {
            let builder = builder
                .tls_backend_preconfigured(tls.clone())
                .connect_timeout(GIT_HTTP_CONNECT_TIMEOUT)
                .timeout(GIT_HTTP_REQUEST_TIMEOUT)
                // Mobile NATs and proxies silently drop idle keep-alive
                // connections; always open a fresh connection instead.
                .pool_max_idle_per_host(0);
            Ok(match &proxy {
                Some(proxy) => builder.proxy(proxy.clone()),
                None => builder,
            })
        })),
        configure_request: None,
    };
    Ok(GixHttpOptions {
        backend: Some(Arc::new(Mutex::new(reqwest_options))),
        ..GixHttpOptions::default()
    })
}

fn git_http_transport_options_with_basic_auth(
    basic_auth_header: Option<String>,
) -> Result<GixHttpOptions, String> {
    let tls = crate::tls_policy::rustls_client_config()?;
    let proxy = match crate::http_agent::configured_proxy_for_other_clients() {
        crate::http_agent::ConfiguredProxy::Default => None,
        crate::http_agent::ConfiguredProxy::Proxy { url, no_proxy } => {
            let mut proxy = reqwest::Proxy::all(&url)
                .map_err(|_| crate::http_agent::INVALID_PROXY_CONFIG_MESSAGE.to_owned())?;
            if let Some(no_proxy) = no_proxy.as_deref().filter(|value| !value.trim().is_empty()) {
                proxy = proxy.no_proxy(reqwest::NoProxy::from_string(no_proxy));
            }
            Some(proxy)
        }
        crate::http_agent::ConfiguredProxy::Invalid => {
            return Err(crate::http_agent::INVALID_PROXY_CONFIG_MESSAGE.to_owned());
        }
    };
    let configure_request = basic_auth_header.map(|header_value| {
        Box::new(
            move |req: &mut reqwest::blocking::Request| -> Result<(), gix::Error> {
                let val = reqwest::header::HeaderValue::from_str(&header_value)
                    .map_err(|err| gix::Error::from_error(std::io::Error::other(err)))?;
                req.headers_mut()
                    .insert(reqwest::header::AUTHORIZATION, val);
                Ok(())
            },
        )
            as Box<
                dyn FnMut(&mut reqwest::blocking::Request) -> Result<(), gix::Error> + Send + Sync,
            >
    });
    let reqwest_options = GixReqwestOptions {
        configure_client: Some(Box::new(move |builder| {
            let builder = builder
                .tls_backend_preconfigured(tls.clone())
                .connect_timeout(GIT_HTTP_CONNECT_TIMEOUT)
                .timeout(GIT_HTTP_REQUEST_TIMEOUT)
                .pool_max_idle_per_host(0);
            Ok(match &proxy {
                Some(proxy) => builder.proxy(proxy.clone()),
                None => builder,
            })
        })),
        configure_request,
    };
    Ok(GixHttpOptions {
        backend: Some(Arc::new(Mutex::new(reqwest_options))),
        ..GixHttpOptions::default()
    })
}

fn apply_git_http_transport_options(
    connection: &mut gix::remote::Connection<
        '_,
        '_,
        '_,
        Box<dyn gix::protocol::transport::client::blocking_io::Transport + Send>,
    >,
) -> Result<(), String> {
    let options = git_http_transport_options()?;
    connection.set_transport_options(Box::new(options));
    Ok(())
}

fn apply_git_http_transport_options_with_auth(
    connection: &mut gix::remote::Connection<
        '_,
        '_,
        '_,
        Box<dyn gix::protocol::transport::client::blocking_io::Transport + Send>,
    >,
    uri: &str,
    auth: &GitAuthOptions,
) -> Result<(), String> {
    let basic = auth.https_basic_auth_header_for_uri(uri);
    let options = git_http_transport_options_with_basic_auth(basic)?;
    connection.set_transport_options(Box::new(options));
    Ok(())
}

/// Redacts embedded `user:pass@` / `token@` userinfo from URLs so error
/// messages never leak credentials.
fn redact_uri_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_idx) = rest.find("://") {
        let after_scheme = scheme_idx + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let authority_end = rest
            .find(['/', '?', '#', ' ', '\'', '"', ')', ']', '>'])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_idx) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&authority[at_idx + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[authority_end..];
    }
    out.push_str(rest);
    out
}

/// Formats an error together with its `Error::source()` chain so wrapped
/// transport causes (TLS, timeout, EOF, DNS) are preserved for both users and
/// retry classification, while redacting any embedded URL credentials.
fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = current {
        let text = redact_uri_credentials(&e.to_string());
        let trimmed = text.trim();
        if !trimmed.is_empty() && !parts.iter().any(|prev| prev.contains(trimmed)) {
            parts.push(trimmed.to_owned());
        }
        current = e.source();
    }
    parts.join(": ")
}

/// Returns true when a network Git error message describes a transient
/// transport failure that is safe to retry.
fn is_transient_git_network_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    const PERMANENT: [&str; 17] = [
        "not found",
        "didn't exist",
        "authentication",
        "unauthorized",
        "forbidden",
        "permission denied",
        "certificate",
        "invalid peer",
        "unknown issuer",
        "unknown ca",
        "bad certificate",
        "self signed",
        "self-signed",
        "revoked",
        "expired",
        "status code: 40",
        "http status 4",
    ];
    if PERMANENT.iter().any(|needle| lower.contains(needle)) {
        return false;
    }
    const TRANSIENT: [&str; 22] = [
        "timed out",
        "timeout",
        "close_notify",
        "unexpected eof",
        "unexpected end of file",
        "handshake eof",
        "peer disconnected",
        "connection reset",
        "connection abort",
        "connection closed",
        "broken pipe",
        "connection refused",
        "temporary failure in name resolution",
        "dns error",
        "failed to lookup address",
        "network is unreachable",
        "host is unreachable",
        "error sending request",
        "error trying to connect",
        "transport handshake failed",
        "status code: 5",
        "http status 5",
    ];
    TRANSIENT.iter().any(|needle| lower.contains(needle))
}

fn is_transient_git_error(error: &GitError) -> bool {
    matches!(error, GitError::Backend { message, .. } if is_transient_git_network_error(message))
}

/// Runs a network Git `attempt`, retrying transient transport failures with a
/// short backoff while fewer than [`GIT_NETWORK_ATTEMPTS`] attempts were made
/// and less than [`GIT_NETWORK_RETRY_BUDGET`] has elapsed.
fn retry_transient_git_network<T>(
    mut attempt: impl FnMut() -> Result<T, GitError>,
) -> Result<T, GitError> {
    let started = Instant::now();
    let mut tries = 0usize;
    loop {
        tries += 1;
        match attempt() {
            Ok(value) => return Ok(value),
            Err(error) => {
                if tries >= GIT_NETWORK_ATTEMPTS
                    || started.elapsed() >= GIT_NETWORK_RETRY_BUDGET
                    || !is_transient_git_error(&error)
                {
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(500 * tries as u64));
            }
        }
    }
}

/// Removes partial state left in `dest` by a failed clone attempt so the next
/// retry sees the same empty/absent destination.
fn reset_partial_clone_dest(dest: &Path, existed_before: bool) {
    if !existed_before {
        let _ = fs::remove_dir_all(dest);
        return;
    }
    let Ok(entries) = fs::read_dir(dest) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Clones a Git repository into `options.dest` (which may not exist yet or may
/// be an existing empty directory) and checks out the target branch's worktree.
pub fn clone_repo(options: &CloneOptions<'_>) -> Result<CloneOutcome, GitError> {
    if let Some(local_src) = parse_file_uri(options.uri)? {
        return clone_from_local_repo(&local_src, options.dest, options.branch);
    }
    let existed_before = options.dest.exists();
    retry_transient_git_network(|| {
        let result = clone_from_network_repo(options);
        if let Err(ref err) = result {
            if is_transient_git_error(err) {
                reset_partial_clone_dest(options.dest, existed_before);
            }
        }
        result
    })
}

/// Fetches either `refs/heads/<branch>` into `refs/remotes/getter-sync/<branch>`
/// (when `branch` is `Some`) or the remote's default `HEAD` into `FETCH_HEAD`
/// (when `branch` is `None`), returning the fetched commit OID.
pub fn fetch_remote_ref(
    location: &Path,
    uri: &str,
    branch: Option<&str>,
) -> Result<Option<String>, GitError> {
    if let Some(local_src) = parse_file_uri(uri)? {
        return fetch_from_local_repo(location, &local_src, branch);
    }
    retry_transient_git_network(|| fetch_from_network_repo(location, uri, branch))
}

/// Materializes `target_oid`'s tree into `location`'s worktree and index,
/// removing tracked files (and now-empty parent directories) that were present
/// in the previous index but are absent from `target_oid`.
pub fn checkout_tree(location: &Path, target_oid: &str) -> Result<(), GitError> {
    let repo = open_isolated(location)?;
    let workdir = repo
        .workdir()
        .ok_or_else(|| GitError::NotARepository {
            path: location.to_path_buf(),
        })?
        .to_path_buf();

    let oid = ObjectId::from_hex(target_oid.as_bytes()).map_err(|err| GitError::Backend {
        operation: "checkout",
        message: format!("invalid commit oid '{target_oid}': {err}"),
    })?;
    let root_tree_id = repo
        .find_object(oid)
        .map_err(|err| GitError::Backend {
            operation: "checkout",
            message: format!("object '{target_oid}' not found: {err}"),
        })?
        .peel_to_tree()
        .map_err(|err| GitError::Backend {
            operation: "checkout",
            message: format!("object '{target_oid}' is not a treeish: {err}"),
        })?
        .id;

    let old_paths: Vec<PathBuf> = match repo.index_or_empty() {
        Ok(old_index) => old_index
            .entries()
            .iter()
            .filter_map(|e| {
                let rel = e.path(&old_index).to_str().ok()?;
                safe_relative_path(rel)
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let state = gix::index::State::from_tree(&root_tree_id, &repo.objects, Default::default())
        .map_err(|err| GitError::Backend {
            operation: "checkout",
            message: format!("failed to build index from tree {root_tree_id}: {err}"),
        })?;
    let mut index = gix::index::File::from_state(state, repo.index_path());

    let new_paths: BTreeSet<PathBuf> = index
        .entries()
        .iter()
        .filter_map(|e| {
            let rel = e.path(&index).to_str().ok()?;
            safe_relative_path(rel)
        })
        .collect();

    for old_rel in old_paths {
        if !new_paths.contains(&old_rel) {
            let full = workdir.join(&old_rel);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.is_file() || meta.file_type().is_symlink() {
                    let _ = fs::remove_file(&full);
                } else if meta.is_dir() {
                    let _ = fs::remove_dir_all(&full);
                }
            }
            prune_empty_parents(&workdir, full.parent());
        }
    }

    let mut opts = repo
        .checkout_options(gix::worktree::stack::state::attributes::Source::IdMapping)
        .map_err(|err| GitError::Backend {
            operation: "checkout",
            message: format!("failed to build checkout options: {err}"),
        })?;
    opts.overwrite_existing = true;
    opts.destination_is_initially_empty = false;

    let should_interrupt = AtomicBool::new(false);
    let objects = repo
        .objects
        .clone()
        .into_arc()
        .map_err(|err| GitError::Backend {
            operation: "checkout",
            message: format!("failed to share object database: {err}"),
        })?;
    let outcome = gix::worktree::state::checkout(
        &mut index,
        &workdir,
        objects,
        &gix::progress::Discard,
        &gix::progress::Discard,
        &should_interrupt,
        opts,
    )
    .map_err(|err| GitError::Backend {
        operation: "checkout",
        message: format!("worktree checkout failed: {err}"),
    })?;

    if !outcome.errors.is_empty() {
        let first = &outcome.errors[0];
        return Err(GitError::Backend {
            operation: "checkout",
            message: format!(
                "checkout error for '{}': {}",
                first.path.to_str_lossy(),
                first.error
            ),
        });
    }

    index
        .write(Default::default(), Default::default())
        .map_err(|err| GitError::Backend {
            operation: "checkout",
            message: format!("failed to write index: {err}"),
        })?;

    Ok(())
}

/// Updates the local branch ref and `HEAD` to `target_oid` (enforcing
/// fast-forward semantics when updating an existing branch, or creating/switching
/// when targeting a new branch), then checks out the worktree.
pub fn fast_forward_or_switch_branch(
    location: &Path,
    target_oid: &str,
    branch: Option<&str>,
) -> Result<(), GitError> {
    let repo = open_isolated(location)?;
    let target = ObjectId::from_hex(target_oid.as_bytes()).map_err(|err| GitError::Backend {
        operation: "update_ref",
        message: format!("invalid target oid '{target_oid}': {err}"),
    })?;

    match branch {
        Some(branch_name) => {
            let local_ref = format!("refs/heads/{branch_name}");
            let local_oid = resolve_ref(location, &local_ref)?;
            if let Some(existing_oid) = local_oid {
                if !is_ancestor(location, &existing_oid, target_oid)? {
                    return Err(GitError::NotFastForward {
                        branch: Some(branch_name.to_owned()),
                        local: existing_oid,
                        remote: target_oid.to_owned(),
                    });
                }
            }
            update_ref_direct(&repo, &local_ref, target, "update_ref")?;
            write_symbolic_head(repo.git_dir(), &local_ref)?;
            checkout_tree(location, target_oid)?;
        }
        None => {
            let current_oid = head_revision(location)?;
            if let Some(existing_oid) = current_oid {
                if !is_ancestor(location, &existing_oid, target_oid)? {
                    return Err(GitError::NotFastForward {
                        branch: current_branch(location),
                        local: existing_oid,
                        remote: target_oid.to_owned(),
                    });
                }
            }
            if let Some(branch_name) = current_branch(location) {
                let local_ref = format!("refs/heads/{branch_name}");
                update_ref_direct(&repo, &local_ref, target, "update_ref")?;
            } else {
                update_ref_direct(&repo, "HEAD", target, "update_ref")?;
            }
            checkout_tree(location, target_oid)?;
        }
    }

    Ok(())
}

/// High-level toolkit operation that fetches from `options.uri` and
/// fast-forwards or switches the existing worktree at `options.location`.
pub fn sync_worktree(options: &FetchOptions<'_>) -> Result<SyncWorktreeOutcome, GitError> {
    if !is_worktree(options.location) {
        return Err(GitError::NotARepository {
            path: options.location.to_path_buf(),
        });
    }
    let pre_rev = head_revision(options.location)?;
    let fetched = fetch_remote_ref(options.location, options.uri, options.branch)?;
    if let Some(target_oid) = fetched {
        fast_forward_or_switch_branch(options.location, &target_oid, options.branch)?;
    } else if let Some(branch) = options.branch {
        return Err(GitError::RemoteBranchNotFound {
            branch: branch.to_owned(),
        });
    }
    let post_rev = head_revision(options.location)?;
    let checked_out_branch = current_branch(options.location);
    let changed = pre_rev != post_rev;
    Ok(SyncWorktreeOutcome {
        pre_rev,
        post_rev,
        checked_out_branch,
        changed,
    })
}

// ---------------------------------------------------------------------------
// Network backend (gix + reqwest/rustls)
// ---------------------------------------------------------------------------

fn clone_from_network_repo(options: &CloneOptions<'_>) -> Result<CloneOutcome, GitError> {
    let safe_uri = redact_uri_credentials(options.uri);
    let should_interrupt = AtomicBool::new(false);
    let mut prepare = gix::prepare_clone(options.uri, options.dest)
        .map_err(|err| GitError::Backend {
            operation: "clone",
            message: format!(
                "failed to prepare clone from '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?
        .with_in_memory_config_overrides([
            "user.name=getter",
            "user.email=getter@local",
            "protocol.ext.allow=never",
        ])
        .configure_connection(|connection| {
            apply_git_http_transport_options(connection)
                .map_err(|err| gix::Error::from_error(std::io::Error::other(err)))
        });

    if let Some(depth) = options.depth {
        prepare = prepare.with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(depth));
    }
    if let Some(branch) = options.branch {
        prepare = prepare
            .with_ref_name(Some(branch))
            .map_err(|err| GitError::InvalidBranch {
                reason: format!("invalid branch '{branch}': {err}"),
            })?;
    }

    let (mut checkout, _fetch_outcome) = prepare
        .fetch_then_checkout(gix::progress::Discard, &should_interrupt)
        .map_err(|err| {
            let msg = format_error_chain(&err);
            if let Some(branch) = options.branch {
                if msg.contains("not found") || msg.contains("didn't exist") {
                    return GitError::RemoteBranchNotFound {
                        branch: branch.to_owned(),
                    };
                }
            }
            GitError::Backend {
                operation: "clone",
                message: format!("failed to fetch from '{safe_uri}': {msg}"),
            }
        })?;

    let (repo, checkout_outcome) = checkout
        .main_worktree(gix::progress::Discard, &should_interrupt)
        .map_err(|err| GitError::Backend {
            operation: "clone",
            message: format!("failed to checkout worktree: {}", format_error_chain(&err)),
        })?;

    if !checkout_outcome.errors.is_empty() {
        let first = &checkout_outcome.errors[0];
        return Err(GitError::Backend {
            operation: "clone",
            message: format!(
                "checkout error for '{}': {}",
                first.path.to_str_lossy(),
                first.error
            ),
        });
    }

    let head_rev = repo.head_id().ok().map(|id| id.to_hex().to_string());
    let checked_out_branch = current_branch(options.dest);

    if let Some(expected_branch) = options.branch {
        if head_rev.is_none() {
            return Err(GitError::RemoteBranchNotFound {
                branch: expected_branch.to_owned(),
            });
        }
    }

    Ok(CloneOutcome {
        head_revision: head_rev,
        checked_out_branch,
    })
}

fn fetch_from_network_repo(
    location: &Path,
    uri: &str,
    branch: Option<&str>,
) -> Result<Option<String>, GitError> {
    let safe_uri = redact_uri_credentials(uri);
    let repo = open_isolated(location)?;
    let should_interrupt = AtomicBool::new(false);

    let refspec_str = match branch {
        Some(b) => format!("+refs/heads/{b}:{TRACKING_REF_PREFIX}/{b}"),
        None => "HEAD".to_owned(),
    };

    let remote = repo
        .remote_at(uri)
        .map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!(
                "failed to configure remote '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?
        .with_fetch_tags(gix::remote::fetch::Tags::None)
        .with_refspecs([refspec_str.as_str()], gix::remote::Direction::Fetch)
        .map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!("failed to parse refspec '{refspec_str}': {err}"),
        })?;

    let mut connection = remote
        .connect(gix::remote::Direction::Fetch)
        .map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!(
                "failed to connect to '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?;
    apply_git_http_transport_options(&mut connection).map_err(|message| GitError::Backend {
        operation: "fetch",
        message: format!(
            "failed to configure HTTPS transport for '{safe_uri}': {}",
            redact_uri_credentials(&message)
        ),
    })?;

    let outcome = connection
        .prepare_fetch(gix::progress::Discard, Default::default())
        .map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!(
                "failed to prepare fetch from '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?
        .receive(gix::progress::Discard, &should_interrupt)
        .map_err(|err| {
            let msg = format_error_chain(&err);
            if let Some(branch_name) = branch {
                if msg.contains("None of the refspec") || msg.contains("matched any of") {
                    return GitError::RemoteBranchNotFound {
                        branch: branch_name.to_owned(),
                    };
                }
            }
            GitError::Backend {
                operation: "fetch",
                message: format!("failed to receive pack from '{safe_uri}': {msg}"),
            }
        })?;

    if let Some(branch_name) = branch {
        let tracking_ref = format!("{TRACKING_REF_PREFIX}/{branch_name}");
        let fetched = resolve_ref(location, &tracking_ref)?;
        if fetched.is_none() {
            return Err(GitError::RemoteBranchNotFound {
                branch: branch_name.to_owned(),
            });
        }
        return Ok(fetched);
    }

    let head_oid = outcome
        .ref_map
        .mappings
        .iter()
        .find_map(|m| m.remote.as_id().map(|id| id.to_hex().to_string()));
    if let Some(ref oid) = head_oid {
        write_fetch_head(repo.git_dir(), oid, uri)?;
    }
    Ok(head_oid)
}

// ---------------------------------------------------------------------------
// Local file:// backend (pure-Rust in-process ODB transfer; zero git binary)
// ---------------------------------------------------------------------------

fn parse_file_uri(uri: &str) -> Result<Option<PathBuf>, GitError> {
    let Some(rest) = uri.strip_prefix("file://") else {
        return Ok(None);
    };
    let path_str = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path_str.starts_with('/') {
        return Err(GitError::InvalidUri {
            reason: format!("file:// URI must specify an absolute path: '{uri}'"),
        });
    }
    Ok(Some(PathBuf::from(path_str)))
}

fn clone_from_local_repo(
    src_path: &Path,
    dest: &Path,
    branch: Option<&str>,
) -> Result<CloneOutcome, GitError> {
    let src_repo = open_isolated(src_path).map_err(|_| GitError::Backend {
        operation: "clone",
        message: format!(
            "local repository '{}' could not be opened",
            src_path.display()
        ),
    })?;

    let (target_oid, branch_name) = resolve_local_remote_target(&src_repo, branch)?;

    fs::create_dir_all(dest).map_err(|source| GitError::Io {
        context: format!("creating clone destination '{}'", dest.display()),
        source,
    })?;

    let dest_repo = gix::init(dest).map_err(|err| GitError::Backend {
        operation: "clone",
        message: format!(
            "failed to initialize repository at '{}': {err}",
            dest.display()
        ),
    })?;

    copy_reachable_objects(&src_repo, &dest_repo, target_oid)?;

    let local_ref = format!("refs/heads/{branch_name}");
    update_ref_direct(&dest_repo, &local_ref, target_oid, "clone")?;
    write_symbolic_head(dest_repo.git_dir(), &local_ref)?;

    let hex = target_oid.to_hex().to_string();
    checkout_tree(dest, &hex)?;

    Ok(CloneOutcome {
        head_revision: Some(hex),
        checked_out_branch: Some(branch_name),
    })
}

fn fetch_from_local_repo(
    location: &Path,
    src_path: &Path,
    branch: Option<&str>,
) -> Result<Option<String>, GitError> {
    let src_repo = open_isolated(src_path).map_err(|_| GitError::Backend {
        operation: "fetch",
        message: format!(
            "local repository '{}' could not be opened",
            src_path.display()
        ),
    })?;
    let dest_repo = open_isolated(location)?;

    let (target_oid, _branch_name) = resolve_local_remote_target(&src_repo, branch)?;
    copy_reachable_objects(&src_repo, &dest_repo, target_oid)?;

    let hex = target_oid.to_hex().to_string();
    if let Some(branch_name) = branch {
        let tracking_ref = format!("{TRACKING_REF_PREFIX}/{branch_name}");
        update_ref_direct(&dest_repo, &tracking_ref, target_oid, "fetch")?;
    } else {
        write_fetch_head(
            dest_repo.git_dir(),
            &hex,
            &format!("file://{}", src_path.display()),
        )?;
    }

    Ok(Some(hex))
}

fn resolve_local_remote_target(
    src_repo: &gix::Repository,
    branch: Option<&str>,
) -> Result<(ObjectId, String), GitError> {
    if let Some(branch_name) = branch {
        let full_ref = format!("refs/heads/{branch_name}");
        let mut r =
            src_repo
                .find_reference(&full_ref)
                .map_err(|_| GitError::RemoteBranchNotFound {
                    branch: branch_name.to_owned(),
                })?;
        let id = r.peel_to_id().map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!("failed to peel '{full_ref}': {err}"),
        })?;
        return Ok((id.detach(), branch_name.to_owned()));
    }

    let head = src_repo.head().map_err(|err| GitError::Backend {
        operation: "fetch",
        message: format!("failed to read remote HEAD: {err}"),
    })?;
    let branch_name = head
        .referent_name()
        .and_then(|n| n.as_bstr().to_str().ok())
        .and_then(|s| s.strip_prefix("refs/heads/"))
        .unwrap_or("master")
        .to_owned();
    let id = src_repo.head_id().map_err(|err| GitError::Backend {
        operation: "fetch",
        message: format!("remote HEAD has no commit: {err}"),
    })?;
    Ok((id.detach(), branch_name))
}

/// Copies all git objects reachable from `root_oid` in `src_repo` that are not
/// already present in `dest_repo`.
fn copy_reachable_objects(
    src_repo: &gix::Repository,
    dest_repo: &gix::Repository,
    root_oid: ObjectId,
) -> Result<(), GitError> {
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    queue.push_back(root_oid);

    while let Some(oid) = queue.pop_front() {
        if !visited.insert(oid) {
            continue;
        }
        if dest_repo.has_object(oid) {
            continue;
        }

        let obj = src_repo.find_object(oid).map_err(|err| GitError::Backend {
            operation: "transfer",
            message: format!("missing object {oid} in source repository: {err}"),
        })?;
        let kind = obj.kind;
        let data = obj.data.clone();

        dest_repo
            .write_buf(kind, &data)
            .map_err(|err| GitError::Backend {
                operation: "transfer",
                message: format!("failed to write object {oid} to destination: {err}"),
            })?;

        match kind {
            Kind::Commit => {
                let commit_ref = gix::objs::CommitRef::from_bytes(&data, src_repo.object_hash())
                    .map_err(|err| GitError::Backend {
                        operation: "transfer",
                        message: format!("failed to parse commit {oid}: {err}"),
                    })?;
                queue.push_back(commit_ref.tree());
                for parent in commit_ref.parents() {
                    queue.push_back(parent);
                }
            }
            Kind::Tree => {
                let tree_ref = gix::objs::TreeRef::from_bytes(&data, src_repo.object_hash())
                    .map_err(|err| GitError::Backend {
                        operation: "transfer",
                        message: format!("failed to parse tree {oid}: {err}"),
                    })?;
                for entry in tree_ref.entries {
                    if !entry.mode.is_commit() {
                        queue.push_back(entry.oid.to_owned());
                    }
                }
            }
            Kind::Tag => {
                let tag_ref = gix::objs::TagRef::from_bytes(&data, src_repo.object_hash())
                    .map_err(|err| GitError::Backend {
                        operation: "transfer",
                        message: format!("failed to parse tag {oid}: {err}"),
                    })?;
                queue.push_back(tag_ref.target());
            }
            Kind::Blob => {}
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Small filesystem/ref helpers
// ---------------------------------------------------------------------------

fn update_ref_direct(
    repo: &gix::Repository,
    ref_name: &str,
    target: ObjectId,
    operation: &'static str,
) -> Result<(), GitError> {
    let name = gix::refs::FullName::try_from(ref_name).map_err(|err| GitError::Backend {
        operation,
        message: format!("invalid ref name '{ref_name}': {err}"),
    })?;
    let edit = gix::refs::transaction::RefEdit {
        change: gix::refs::transaction::Change::Update {
            log: gix::refs::transaction::LogChange {
                mode: gix::refs::transaction::RefLog::AndReference,
                force_create_reflog: false,
                message: format!("getter git toolkit: {operation}").into(),
            },
            expected: PreviousValue::Any,
            new: gix::refs::Target::Object(target),
        },
        name,
        deref: false,
    };
    let committer = gix::actor::SignatureRef {
        name: "getter".into(),
        email: "getter@local".into(),
        time: "0 +0000",
    };
    repo.edit_references_as(Some(edit), Some(committer))
        .map_err(|err| GitError::Backend {
            operation,
            message: format!("failed to update '{ref_name}': {err}"),
        })?;
    Ok(())
}

fn write_symbolic_head(git_dir: &Path, target_ref: &str) -> Result<(), GitError> {
    let head_path = git_dir.join("HEAD");
    fs::write(&head_path, format!("ref: {target_ref}\n")).map_err(|source| GitError::Io {
        context: format!("writing symbolic HEAD at '{}'", head_path.display()),
        source,
    })
}

fn write_fetch_head(git_dir: &Path, oid: &str, uri: &str) -> Result<(), GitError> {
    let path = git_dir.join("FETCH_HEAD");
    fs::write(&path, format!("{oid}\t\t'{uri}'\n")).map_err(|source| GitError::Io {
        context: format!("writing FETCH_HEAD at '{}'", path.display()),
        source,
    })
}

fn read_fetch_head_oid(git_dir: &Path) -> Result<Option<String>, GitError> {
    let path = git_dir.join("FETCH_HEAD");
    let Ok(content) = fs::read_to_string(&path) else {
        return Ok(None);
    };
    let Some(first_line) = content.lines().next() else {
        return Ok(None);
    };
    let token = first_line.split_whitespace().next().unwrap_or("");
    if token.len() == 40 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(Some(token.to_owned()))
    } else {
        Ok(None)
    }
}

fn safe_relative_path(raw: &str) -> Option<PathBuf> {
    let p = Path::new(raw);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                if seg == ".git" {
                    return None;
                }
                clean.push(seg);
            }
            _ => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

fn prune_empty_parents(workdir: &Path, mut dir: Option<&Path>) {
    while let Some(cur) = dir {
        if cur == workdir || !cur.starts_with(workdir) {
            break;
        }
        if fs::remove_dir(cur).is_err() {
            break;
        }
        dir = cur.parent();
    }
}

// ---------------------------------------------------------------------------
// Remote tag listing & deterministic .zip source archive generation
// ---------------------------------------------------------------------------

/// Internal download URL prefix for Git tag source archives.
pub const GIT_ARCHIVE_URL_PREFIX: &str = "getter-git-archive://tag?";

/// A tag reference advertised by a remote Git repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTag {
    pub name: String,
    pub oid: String,
    /// Commit OID when the tag is an annotated tag object.
    pub peeled_oid: Option<String>,
}

/// Result of archiving a remote Git tag into a `.zip` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitArchiveOutcome {
    pub tag: String,
    pub commit_oid: String,
    pub entry_count: usize,
}

/// Parsed components of a `getter-git-archive://tag?...` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitArchiveUrl {
    pub remote_url: String,
    pub tag: String,
    pub root_prefix: Option<String>,
    pub source_id: Option<String>,
    pub ssh_key_ref: Option<String>,
    pub isolated_ssh_keys: bool,
}

fn percent_encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode_query_component(input: &str) -> Result<String, GitError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(GitError::InvalidUri {
                    reason: "incomplete percent-encoding in git archive URL".to_owned(),
                });
            }
            let hex =
                std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| GitError::InvalidUri {
                    reason: "invalid UTF-8 in percent-encoding".to_owned(),
                })?;
            let decoded = u8::from_str_radix(hex, 16).map_err(|_| GitError::InvalidUri {
                reason: format!("invalid percent-escape '%{hex}' in git archive URL"),
            })?;
            out.push(decoded);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| GitError::InvalidUri {
        reason: "decoded git archive URL parameter is not valid UTF-8".to_owned(),
    })
}

/// Builds a `getter-git-archive://tag?...` URL for downloading `tag` from `remote_url` as a `.zip`.
pub fn build_git_archive_url(remote_url: &str, tag: &str, root_prefix: Option<&str>) -> String {
    build_git_archive_url_with_ssh_key(remote_url, tag, root_prefix, None)
}

/// Builds a `getter-git-archive://tag?...` URL, optionally pinning an isolated `ssh_key_ref`.
pub fn build_git_archive_url_with_ssh_key(
    remote_url: &str,
    tag: &str,
    root_prefix: Option<&str>,
    ssh_key_ref: Option<&str>,
) -> String {
    build_git_archive_url_with_source(remote_url, tag, root_prefix, None, ssh_key_ref, false)
}

/// Builds a `getter-git-archive://tag?...` URL bound to an optional `source_id`,
/// pinned `ssh_key_ref`, and `isolated_ssh_keys` flag.
pub fn build_git_archive_url_with_source(
    remote_url: &str,
    tag: &str,
    root_prefix: Option<&str>,
    source_id: Option<&str>,
    ssh_key_ref: Option<&str>,
    isolated_ssh_keys: bool,
) -> String {
    let mut url = format!(
        "{GIT_ARCHIVE_URL_PREFIX}url={}&tag={}",
        percent_encode_query_component(remote_url),
        percent_encode_query_component(tag),
    );
    if let Some(prefix) = root_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        url.push_str("&name=");
        url.push_str(&percent_encode_query_component(prefix));
    }
    if let Some(sid) = source_id.map(str::trim).filter(|s| !s.is_empty()) {
        url.push_str("&source_id=");
        url.push_str(&percent_encode_query_component(sid));
    }
    if let Some(key_ref) = ssh_key_ref.map(str::trim).filter(|s| !s.is_empty()) {
        url.push_str("&ssh_key_ref=");
        url.push_str(&percent_encode_query_component(key_ref));
    }
    if isolated_ssh_keys {
        url.push_str("&isolated_ssh_keys=1");
    }
    url
}

/// Parses a `getter-git-archive://tag?...` URL. Returns `Ok(None)` for non-matching URLs.
pub fn parse_git_archive_url(url: &str) -> Result<Option<GitArchiveUrl>, GitError> {
    let Some(query) = url.strip_prefix(GIT_ARCHIVE_URL_PREFIX) else {
        return Ok(None);
    };
    let mut remote_url: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut root_prefix: Option<String> = None;
    let mut source_id: Option<String> = None;
    let mut ssh_key_ref: Option<String> = None;
    let mut isolated_ssh_keys = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let decoded = percent_decode_query_component(v)?;
        match k {
            "url" => remote_url = Some(decoded),
            "tag" => tag = Some(decoded),
            "name" => {
                if !decoded.trim().is_empty() {
                    root_prefix = Some(decoded);
                }
            }
            "source_id" => {
                if !decoded.trim().is_empty() {
                    source_id = Some(decoded);
                }
            }
            "ssh_key_ref" => {
                if !decoded.trim().is_empty() {
                    ssh_key_ref = Some(decoded);
                }
            }
            "isolated_ssh_keys" => {
                isolated_ssh_keys = decoded == "1" || decoded.eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }
    let remote_url =
        remote_url
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| GitError::InvalidUri {
                reason: "git archive URL missing 'url' parameter".to_owned(),
            })?;
    let tag = tag
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| GitError::InvalidUri {
            reason: "git archive URL missing 'tag' parameter".to_owned(),
        })?;
    validate_git_remote_uri(&remote_url)?;
    validate_git_tag_name(&tag)?;
    if let Some(ref key_ref) = ssh_key_ref {
        validate_git_ssh_key_ref(key_ref)?;
    }
    Ok(Some(GitArchiveUrl {
        remote_url,
        tag,
        root_prefix,
        source_id,
        ssh_key_ref,
        isolated_ssh_keys,
    }))
}

/// Extracts a clean repository name from a Git remote URL (stripping trailing `.git`).
pub fn repo_name_from_git_uri(uri: &str) -> String {
    let trimmed = uri.trim().trim_end_matches('/');
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let last = without_query.rsplit('/').next().unwrap_or("repo");
    let stripped = last.strip_suffix(".git").unwrap_or(last);
    let clean: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "repo".to_owned()
    } else {
        clean
    }
}

/// Non-secret metadata entry in the tagged SSH key registry (`etc/git_ssh_keys.json`).
///
/// Private key material and passphrases are NEVER stored here; they remain strictly
/// inside the host `SecretStore` under `secret_ref` / `passphrase_ref`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GitSshKeyEntry {
    pub id: String,
    pub label: String,
    /// Source IDs this key is bound to: `"all"` (shared across all Git/SSH sources)
    /// or specific source IDs such as `"git"`, `"git:company"`, `"gitlab:internal"`,
    /// or a remote hostname.
    pub source_ids: Vec<String>,
    pub secret_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_ref: Option<String>,
}

/// One resolved SSH key candidate ready for ephemeral `0600` transport use.
#[derive(Clone)]
pub struct GitSshKeyCandidate {
    pub key_ref: String,
    pub private_key: String,
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for GitSshKeyCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitSshKeyCandidate")
            .field("key_ref", &self.key_ref)
            .field("private_key", &"<redacted>")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Optional authentication material for remote Git operations.
///
/// Secrets are never printed in `Debug` output or error messages.
#[derive(Clone, Default)]
pub struct GitAuthOptions {
    pub https_username: Option<String>,
    pub https_password: Option<String>,
    /// Ordered list of matching SSH keys to try (supports multiple accounts/keys per repo).
    pub ssh_keys: Vec<GitSshKeyCandidate>,
}

impl std::fmt::Debug for GitAuthOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitAuthOptions")
            .field(
                "https_username",
                &self.https_username.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "https_password",
                &self.https_password.as_ref().map(|_| "<redacted>"),
            )
            .field("ssh_keys", &self.ssh_keys)
            .finish()
    }
}

/// Path to the non-secret tagged SSH key registry file under `data_dir`.
pub fn git_ssh_keys_registry_path(data_dir: &Path) -> PathBuf {
    data_dir.join("etc").join("git_ssh_keys.json")
}

/// Loads the non-secret tagged SSH key registry from `{data_dir}/etc/git_ssh_keys.json`.
/// Returns an empty list if the file does not exist yet.
pub fn load_git_ssh_key_registry(data_dir: &Path) -> Result<Vec<GitSshKeyEntry>, GitError> {
    let path = git_ssh_keys_registry_path(data_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path).map_err(|source| GitError::Io {
        context: format!("reading SSH key registry '{}'", path.display()),
        source,
    })?;
    serde_json::from_str(&raw).map_err(|err| GitError::Backend {
        operation: "ssh_registry",
        message: format!("failed to parse '{}': {err}", path.display()),
    })
}

/// Atomically persists the non-secret tagged SSH key registry under `{data_dir}/etc/git_ssh_keys.json`.
pub fn save_git_ssh_key_registry(
    data_dir: &Path,
    entries: &[GitSshKeyEntry],
) -> Result<(), GitError> {
    for entry in entries {
        validate_git_ssh_key_ref(&entry.secret_ref)?;
        if let Some(ref pref) = entry.passphrase_ref {
            getter_core::provider_setup::validate_secret_ref(pref).map_err(|err| {
                GitError::InvalidUri {
                    reason: format!("invalid passphrase_ref '{pref}': {err}"),
                }
            })?;
        }
    }
    let path = git_ssh_keys_registry_path(data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| GitError::Io {
            context: format!("creating '{}'", parent.display()),
            source,
        })?;
    }
    let json = serde_json::to_string_pretty(entries).map_err(|err| GitError::Backend {
        operation: "ssh_registry",
        message: format!("failed to serialize SSH key registry: {err}"),
    })?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, format!("{json}\n")).map_err(|source| GitError::Io {
        context: format!("writing '{}'", tmp_path.display()),
        source,
    })?;
    fs::rename(&tmp_path, &path).map_err(|source| GitError::Io {
        context: format!("renaming '{}' -> '{}'", tmp_path.display(), path.display()),
        source,
    })?;
    Ok(())
}

impl GitAuthOptions {
    /// Returns a `Basic ...` Authorization header value when HTTPS credentials are
    /// configured and `uri` is HTTPS (or loopback HTTP for local testing).
    pub fn https_basic_auth_header_for_uri(&self, uri: &str) -> Option<String> {
        let password = self
            .https_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let lower = uri.trim().to_ascii_lowercase();
        let is_https = lower.starts_with("https://");
        let is_loopback_http = lower.starts_with("http://")
            && crate::download::http_url_host(uri).is_some_and(|h| {
                h.eq_ignore_ascii_case("localhost")
                    || h == "::1"
                    || h.parse::<std::net::Ipv4Addr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
        if !is_https && !is_loopback_http {
            return None;
        }
        let username = self
            .https_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("git");
        use base64::Engine as _;
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        Some(format!("Basic {encoded}"))
    }
}

/// Sanitizes a Git remote host name for use in host-scoped `SecretStore` keys
/// such as `git.host.<sanitized_host>.ssh_key`.
pub fn sanitize_git_host_for_secret_ref(host: &str) -> String {
    host.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Returns the host-scoped isolated SSH key secret ref for `host`:
/// `git.host.<sanitized_host>.ssh_key`.
pub fn git_host_ssh_key_secret_ref(host: &str) -> String {
    format!(
        "git.host.{}.ssh_key",
        sanitize_git_host_for_secret_ref(host)
    )
}

/// Validates an explicit `ssh_key_ref` (must stay within the `git.ssh_key.*` or
/// `git.host.*` namespace and satisfy `validate_secret_ref`).
pub fn validate_git_ssh_key_ref(key_ref: &str) -> Result<(), GitError> {
    let trimmed = key_ref.trim();
    getter_core::provider_setup::validate_secret_ref(trimmed).map_err(|err| {
        GitError::InvalidUri {
            reason: format!("invalid ssh_key_ref '{trimmed}': {err}"),
        }
    })?;
    let allowed = trimmed == crate::provider_secrets::GIT_SSH_KEY_SECRET_REF
        || trimmed.starts_with("git.ssh_key.")
        || (trimmed.starts_with("git.host.") && trimmed.ends_with(".ssh_key"));
    if !allowed {
        return Err(GitError::InvalidUri {
            reason: format!(
                "ssh_key_ref '{trimmed}' must be 'git.ssh_key', 'git.ssh_key.<id>', or 'git.host.<host>.ssh_key'"
            ),
        });
    }
    Ok(())
}

fn extract_host_from_git_uri(uri: &str) -> Option<String> {
    let normalized = normalize_git_remote_uri(uri).ok()?;
    let lower = normalized.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("git://"))
        .or_else(|| lower.strip_prefix("ssh://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn lookup_passphrase_for_ssh_key_ref(data_dir: Option<&Path>, key_ref: &str) -> Option<String> {
    if key_ref == crate::provider_secrets::GIT_SSH_KEY_SECRET_REF {
        return crate::provider_secrets::lookup_secret(
            data_dir,
            crate::provider_secrets::GIT_SSH_PASSPHRASE_SECRET_REF,
        );
    }
    let dotted = format!("{key_ref}.passphrase");
    if let Some(p) = crate::provider_secrets::lookup_secret(data_dir, &dotted) {
        return Some(p);
    }
    if let Some(id) = key_ref.strip_prefix("git.ssh_key.") {
        let alt = format!("git.ssh_passphrase.{id}");
        if let Some(p) = crate::provider_secrets::lookup_secret(data_dir, &alt) {
            return Some(p);
        }
    }
    None
}

/// Loads Git HTTPS and shared default SSH credentials from the registered `SecretStore`.
pub fn load_git_auth_options(data_dir: Option<&Path>) -> GitAuthOptions {
    resolve_git_auth_options_for_uri(data_dir, "", None).unwrap_or_default()
}

/// Resolves Git auth options for `uri` with strict SSH key isolation:
///
/// 1. If `explicit_ssh_key_ref` is `Some(ref_name)`, ONLY that exact key ref is
///    looked up — it NEVER falls back to host-scoped or shared `git.ssh_key`.
///    If absent on an SSH remote, returns `Err(GitError::MissingIsolatedSshKey)`.
/// 2. Otherwise, checks host-scoped `git.host.<sanitized_host>.ssh_key` first,
///    then falls back to the shared default `git.ssh_key`.
pub fn resolve_git_auth_options_for_uri(
    data_dir: Option<&Path>,
    uri: &str,
    explicit_ssh_key_ref: Option<&str>,
) -> Result<GitAuthOptions, GitError> {
    resolve_git_auth_options_for_source(data_dir, uri, None, explicit_ssh_key_ref, false)
}

/// Resolves Git auth options for `uri` bound to `source_id` using the SSH key registry:
///
/// 1. If `explicit_ssh_key_ref` is set: ONLY that exact `secret_ref` is used (strict isolation).
/// 2. Otherwise:
///    - Keys in `etc/git_ssh_keys.json` whose `source_ids` contain `source_id` (default `"git"`)
///      or the remote hostname are added first (in registry order, supporting multiple accounts).
///    - Host-scoped `git.host.<sanitized_host>.ssh_key` is added next (if not already present).
///    - Unless `isolated_ssh_keys` is `true`, keys whose `source_ids` contain `"all"` and
///      legacy shared `git.ssh_key` (implicit `source_ids: ["all"]`) are appended as fallbacks.
///    - When `isolated_ssh_keys` is `true` and no key matches `source_id` on an SSH remote,
///      returns `Err(GitError::MissingIsolatedSshKey)`.
pub fn resolve_git_auth_options_for_source(
    data_dir: Option<&Path>,
    uri: &str,
    source_id: Option<&str>,
    explicit_ssh_key_ref: Option<&str>,
    isolated_ssh_keys: bool,
) -> Result<GitAuthOptions, GitError> {
    let https_username = crate::provider_secrets::lookup_secret(
        data_dir,
        crate::provider_secrets::GIT_USERNAME_SECRET_REF,
    );
    let https_password = crate::provider_secrets::lookup_secret(
        data_dir,
        crate::provider_secrets::GIT_PASSWORD_SECRET_REF,
    );

    let mut ssh_keys: Vec<GitSshKeyCandidate> = Vec::new();
    let mut seen_refs: HashSet<String> = HashSet::new();
    let push_key = |ssh_keys: &mut Vec<GitSshKeyCandidate>,
                    seen_refs: &mut HashSet<String>,
                    key_ref: &str,
                    passphrase_ref: Option<&str>| {
        if !seen_refs.insert(key_ref.to_owned()) {
            return;
        }
        if let Some(private_key) =
            crate::provider_secrets::lookup_multiline_secret(data_dir, key_ref)
        {
            let passphrase = passphrase_ref
                .and_then(|pref| crate::provider_secrets::lookup_secret(data_dir, pref))
                .or_else(|| lookup_passphrase_for_ssh_key_ref(data_dir, key_ref));
            ssh_keys.push(GitSshKeyCandidate {
                key_ref: key_ref.to_owned(),
                private_key,
                passphrase,
            });
        }
    };

    let registry = data_dir
        .map(load_git_ssh_key_registry)
        .transpose()?
        .unwrap_or_default();

    let effective_source_id = source_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("git");
    let remote_host = extract_host_from_git_uri(uri);

    if let Some(key_ref) = explicit_ssh_key_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_git_ssh_key_ref(key_ref)?;
        if let Some(key_host) = key_ref
            .strip_prefix("git.host.")
            .and_then(|rest| rest.strip_suffix(".ssh_key"))
        {
            if !uri.is_empty() {
                let expected_host = remote_host.as_deref().map(sanitize_git_host_for_secret_ref);
                if expected_host.as_deref() != Some(key_host) {
                    return Err(GitError::InvalidUri {
                        reason: format!(
                            "ssh_key_ref '{key_ref}' is scoped to another host and cannot be used with remote '{uri}'"
                        ),
                    });
                }
            }
        }
        let host_scoped = key_ref
            .strip_prefix("git.host.")
            .and_then(|rest| rest.strip_suffix(".ssh_key"))
            .is_some();
        if host_scoped && uri.trim().is_empty() {
            return Err(GitError::InvalidUri {
                reason: format!(
                    "ssh_key_ref '{key_ref}' is host-scoped and cannot be used without a remote URI"
                ),
            });
        }
        if isolated_ssh_keys && key_ref == crate::provider_secrets::GIT_SSH_KEY_SECRET_REF {
            return Err(GitError::InvalidUri {
                reason: format!(
                    "ssh_key_ref '{key_ref}' is the shared Git SSH key and cannot be used while isolated_ssh_keys is enabled"
                ),
            });
        }
        let mut explicit_passphrase_ref: Option<&str> = None;
        let registry_entry = registry
            .iter()
            .find(|entry| entry.secret_ref.trim() == key_ref);
        if registry_entry.is_none() {
            // Default-deny explicit refs that are not listed in the registry.
            // Host-scoped refs are bound by the remote host (checked above), and
            // the shared git.ssh_key is the implicit default when isolation is off.
            let shared_default =
                key_ref == crate::provider_secrets::GIT_SSH_KEY_SECRET_REF && !isolated_ssh_keys;
            if !host_scoped && !shared_default {
                return Err(GitError::InvalidUri {
                    reason: format!(
                        "ssh_key_ref '{key_ref}' is not listed in the Git SSH key registry"
                    ),
                });
            }
        }
        if let Some(entry) = registry_entry {
            let allowed = entry.source_ids.iter().any(|sid| {
                let sid = sid.trim();
                sid.eq_ignore_ascii_case("all")
                    || sid.eq_ignore_ascii_case(effective_source_id)
                    || remote_host
                        .as_deref()
                        .is_some_and(|host| sid.eq_ignore_ascii_case(host))
            });
            if !allowed {
                return Err(GitError::InvalidUri {
                    reason: format!(
                        "ssh_key_ref '{key_ref}' is not authorized for source '{effective_source_id}' or remote '{uri}'"
                    ),
                });
            }
            explicit_passphrase_ref = entry.passphrase_ref.as_deref();
        }
        push_key(
            &mut ssh_keys,
            &mut seen_refs,
            key_ref,
            explicit_passphrase_ref,
        );
        if ssh_keys.is_empty() && (uri.is_empty() || is_ssh_git_uri(uri)) {
            return Err(GitError::MissingIsolatedSshKey {
                key_ref: key_ref.to_owned(),
            });
        }
        return Ok(GitAuthOptions {
            https_username,
            https_password,
            ssh_keys,
        });
    }

    // 1. Keys explicitly bound to this source_id (supports multiple accounts in order).
    for entry in &registry {
        if entry
            .source_ids
            .iter()
            .any(|sid| sid.trim().eq_ignore_ascii_case(effective_source_id))
        {
            push_key(
                &mut ssh_keys,
                &mut seen_refs,
                &entry.secret_ref,
                entry.passphrase_ref.as_deref(),
            );
        }
    }

    // 2. Keys bound to the remote hostname (or host-scoped secret ref) when not isolated to another source_id.
    if !isolated_ssh_keys {
        if let Some(ref host) = remote_host {
            for entry in &registry {
                if entry
                    .source_ids
                    .iter()
                    .any(|sid| sid.trim().eq_ignore_ascii_case(host))
                {
                    push_key(
                        &mut ssh_keys,
                        &mut seen_refs,
                        &entry.secret_ref,
                        entry.passphrase_ref.as_deref(),
                    );
                }
            }
            let host_ref = git_host_ssh_key_secret_ref(host);
            push_key(&mut ssh_keys, &mut seen_refs, &host_ref, None);
        }

        // 3. Shared "all" keys in registry.
        for entry in &registry {
            if entry
                .source_ids
                .iter()
                .any(|sid| sid.trim().eq_ignore_ascii_case("all"))
            {
                push_key(
                    &mut ssh_keys,
                    &mut seen_refs,
                    &entry.secret_ref,
                    entry.passphrase_ref.as_deref(),
                );
            }
        }

        // 4. Backward-compatible legacy shared git.ssh_key (treated as source_ids: ["all"]).
        push_key(
            &mut ssh_keys,
            &mut seen_refs,
            crate::provider_secrets::GIT_SSH_KEY_SECRET_REF,
            Some(crate::provider_secrets::GIT_SSH_PASSPHRASE_SECRET_REF),
        );
    } else if ssh_keys.is_empty() && (uri.is_empty() || is_ssh_git_uri(uri)) {
        return Err(GitError::MissingIsolatedSshKey {
            key_ref: format!("source_id:{effective_source_id}"),
        });
    }

    Ok(GitAuthOptions {
        https_username,
        https_password,
        ssh_keys,
    })
}

/// Parses an SCP-style SSH Git remote such as `git@host:owner/repo.git` into
/// canonical `ssh://git@host/owner/repo.git`. Returns `None` if `uri` is not
/// SCP-style.
pub fn parse_scp_git_uri(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    if trimmed.contains("://") || trimmed.starts_with('/') {
        return None;
    }
    let (user_host, path) = trimmed.split_once(':')?;
    if path.is_empty() || user_host.contains('/') || user_host.contains('\\') {
        return None;
    }
    let (user, host) = user_host.split_once('@')?;
    if user.is_empty() || host.is_empty() || host.contains('@') {
        return None;
    }
    if path.starts_with('/') {
        Some(format!("ssh://{user}@{host}{path}"))
    } else {
        Some(format!("ssh://{user}@{host}/{path}"))
    }
}

/// Normalizes a supported Git remote URI (converting SCP-style `git@host:path`
/// to `ssh://git@host/path`) and validates its scheme.
pub fn normalize_git_remote_uri(uri: &str) -> Result<String, GitError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(GitError::InvalidUri {
            reason: "git URI must not be empty".to_owned(),
        });
    }
    if let Some(ssh_url) = parse_scp_git_uri(trimmed) {
        return Ok(ssh_url);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("git://")
        || lower.starts_with("ssh://")
        || lower.starts_with("file://")
    {
        Ok(trimmed.to_owned())
    } else {
        Err(GitError::InvalidUri {
            reason: format!(
                "unsupported git URI scheme (expected https://, http://, git://, ssh://, git@host:path, or file://): '{}'",
                redact_uri_credentials(trimmed)
            ),
        })
    }
}

fn validate_git_remote_uri(uri: &str) -> Result<(), GitError> {
    normalize_git_remote_uri(uri).map(|_| ())
}

fn is_ssh_git_uri(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    lower.starts_with("ssh://") || parse_scp_git_uri(uri).is_some()
}

/// Ephemeral `0700` directory holding a `0600` SSH private key file (and optional
/// `0700` askpass + wrapper scripts) for a single Git SSH operation.
///
/// Overwrites key/passphrase files with zeroes and removes the directory on drop.
pub struct EphemeralSshAuthGuard {
    dir: TempDirGuard,
    key_path: PathBuf,
    passphrase_path: Option<PathBuf>,
    ssh_command: String,
}

impl EphemeralSshAuthGuard {
    /// Creates an ephemeral SSH auth directory with restricted Unix permissions.
    pub fn create(private_key: &str, passphrase: Option<&str>) -> Result<Self, GitError> {
        let dir = TempDirGuard::new("getter-git-ssh")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).map_err(
                |source| GitError::Io {
                    context: format!("chmod 0700 '{}'", dir.path().display()),
                    source,
                },
            )?;
        }

        let key_path = dir.path().join("id_key");
        let mut normalized_key = private_key.trim().replace("\r\n", "\n");
        if !normalized_key.ends_with('\n') {
            normalized_key.push('\n');
        }
        write_restricted_file(&key_path, normalized_key.as_bytes(), 0o600)?;

        let passphrase_clean = passphrase.map(str::trim).filter(|s| !s.is_empty());
        let (passphrase_path, ssh_command) = if let Some(pass) = passphrase_clean {
            let pass_path = dir.path().join("passphrase");
            write_restricted_file(&pass_path, format!("{pass}\n").as_bytes(), 0o600)?;

            let askpass_path = dir.path().join("askpass.sh");
            let askpass_script = format!(
                "#!/bin/sh\ncat '{}'\n",
                shell_single_quote(&pass_path.to_string_lossy())
            );
            write_restricted_file(&askpass_path, askpass_script.as_bytes(), 0o700)?;

            let wrapper_path = dir.path().join("ssh_wrapper.sh");
            let wrapper_script = format!(
                "#!/bin/sh\nSSH_ASKPASS='{}' SSH_ASKPASS_REQUIRE=force DISPLAY=:0 exec ssh -i '{}' -o IdentitiesOnly=yes -o BatchMode=no -o StrictHostKeyChecking=accept-new \"$@\"\n",
                shell_single_quote(&askpass_path.to_string_lossy()),
                shell_single_quote(&key_path.to_string_lossy()),
            );
            write_restricted_file(&wrapper_path, wrapper_script.as_bytes(), 0o700)?;
            (Some(pass_path), wrapper_path.to_string_lossy().into_owned())
        } else {
            let wrapper_path = dir.path().join("ssh_wrapper.sh");
            let wrapper_script = format!(
                "#!/bin/sh\nexec ssh -i '{}' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new \"$@\"\n",
                shell_single_quote(&key_path.to_string_lossy()),
            );
            write_restricted_file(&wrapper_path, wrapper_script.as_bytes(), 0o700)?;
            (None, wrapper_path.to_string_lossy().into_owned())
        };

        Ok(Self {
            dir,
            key_path,
            passphrase_path,
            ssh_command,
        })
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    pub fn ssh_command(&self) -> &str {
        &self.ssh_command
    }

    pub fn dir_path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for EphemeralSshAuthGuard {
    fn drop(&mut self) {
        zeroize_and_remove(&self.key_path);
        if let Some(ref pass_path) = self.passphrase_path {
            zeroize_and_remove(pass_path);
        }
    }
}

fn shell_single_quote(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn write_restricted_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), GitError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(path)
            .map_err(|source| GitError::Io {
                context: format!("creating restricted file '{}'", path.display()),
                source,
            })?;
        std::io::Write::write_all(&mut file, bytes).map_err(|source| GitError::Io {
            context: format!("writing restricted file '{}'", path.display()),
            source,
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::write(path, bytes).map_err(|source| GitError::Io {
            context: format!("writing file '{}'", path.display()),
            source,
        })?;
    }
    Ok(())
}

fn zeroize_and_remove(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len().min(1024 * 1024) as usize;
        let _ = fs::write(path, vec![0u8; len]);
    }
    let _ = fs::remove_file(path);
}

fn open_scratch_bare_repo(
    path: &Path,
    ssh_command: Option<&str>,
) -> Result<gix::Repository, GitError> {
    gix::init_bare(path).map_err(|err| GitError::Backend {
        operation: "init",
        message: format!("failed to initialize scratch bare repo: {err}"),
    })?;
    let mut overrides = vec![
        "user.name=getter".to_owned(),
        "user.email=getter@local".to_owned(),
        "protocol.ext.allow=never".to_owned(),
    ];
    if let Some(cmd) = ssh_command {
        overrides.push(format!("core.sshCommand={cmd}"));
    }
    let opts = gix::open::Options::isolated().config_overrides(overrides);
    gix::open_opts(path, opts).map_err(|err| GitError::Backend {
        operation: "init",
        message: format!("failed to open scratch bare repo: {err}"),
    })
}

fn validate_git_tag_name(tag: &str) -> Result<(), GitError> {
    if tag.is_empty()
        || tag.starts_with('/')
        || tag.ends_with('/')
        || tag.contains("..")
        || tag.contains('\\')
        || tag
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(GitError::InvalidBranch {
            reason: format!("invalid git tag name '{tag}'"),
        });
    }
    Ok(())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, GitError> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|err| GitError::Backend {
            operation: "tempdir",
            message: format!("failed to generate random temp directory suffix: {err}"),
        })?;
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("{prefix}-{hex}"));
        fs::create_dir_all(&path).map_err(|source| GitError::Io {
            context: format!("creating temp git directory '{}'", path.display()),
            source,
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Lists remote `refs/tags/*` without cloning the repository.
///
/// Works for both network remotes (`https://`, `http://`, `git://`) via `gix`
/// handshake `ref_map` (pure `ls-remote`) and local `file://` repositories.
pub fn list_remote_tags(uri: &str) -> Result<Vec<RemoteTag>, GitError> {
    list_remote_tags_with_auth(uri, &GitAuthOptions::default())
}

/// Lists remote `refs/tags/*` with optional HTTPS or SSH private-key authentication.
pub fn list_remote_tags_with_auth(
    uri: &str,
    auth: &GitAuthOptions,
) -> Result<Vec<RemoteTag>, GitError> {
    let normalized = normalize_git_remote_uri(uri)?;
    if let Some(src_path) = parse_file_uri(&normalized)? {
        return list_local_tags(&src_path);
    }
    retry_transient_git_network(|| list_network_tags(&normalized, auth))
}

fn list_local_tags(src_path: &Path) -> Result<Vec<RemoteTag>, GitError> {
    let repo = open_isolated(src_path).map_err(|_| GitError::Backend {
        operation: "ls-remote",
        message: format!(
            "local repository '{}' could not be opened",
            src_path.display()
        ),
    })?;
    let refs = repo.references().map_err(|err| GitError::Backend {
        operation: "ls-remote",
        message: format!("failed to read references: {err}"),
    })?;
    let tag_iter = refs.tags().map_err(|err| GitError::Backend {
        operation: "ls-remote",
        message: format!("failed to iterate tags: {err}"),
    })?;
    let mut tags = Vec::new();
    for item in tag_iter {
        let mut reference = match item {
            Ok(r) => r,
            Err(_) => continue,
        };
        let full_name = reference.name().as_bstr().to_str_lossy();
        let Some(tag_name) = full_name.strip_prefix("refs/tags/") else {
            continue;
        };
        let tag_name = tag_name.to_owned();
        let raw_oid = reference.id().to_hex().to_string();
        let peeled_oid = reference
            .peel_to_id()
            .ok()
            .map(|id| id.to_hex().to_string())
            .filter(|peeled| peeled != &raw_oid);
        tags.push(RemoteTag {
            name: tag_name,
            oid: raw_oid,
            peeled_oid,
        });
    }
    tags.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(tags)
}

fn list_network_tags(uri: &str, auth: &GitAuthOptions) -> Result<Vec<RemoteTag>, GitError> {
    if is_ssh_git_uri(uri) && auth.ssh_keys.len() > 1 {
        let mut last_err = None;
        for candidate in &auth.ssh_keys {
            let single = GitAuthOptions {
                https_username: auth.https_username.clone(),
                https_password: auth.https_password.clone(),
                ssh_keys: vec![candidate.clone()],
            };
            match list_network_tags_single(uri, &single) {
                Ok(tags) => return Ok(tags),
                Err(err) => last_err = Some(err),
            }
        }
        return Err(last_err.unwrap_or_else(|| GitError::Backend {
            operation: "ls-remote",
            message: "all configured SSH keys failed".to_owned(),
        }));
    }
    list_network_tags_single(uri, auth)
}

fn list_network_tags_single(uri: &str, auth: &GitAuthOptions) -> Result<Vec<RemoteTag>, GitError> {
    let safe_uri = redact_uri_credentials(uri);
    let _ssh_guard = if is_ssh_git_uri(uri) {
        auth.ssh_keys
            .first()
            .map(|c| EphemeralSshAuthGuard::create(&c.private_key, c.passphrase.as_deref()))
            .transpose()?
    } else {
        None
    };
    let temp = TempDirGuard::new("getter-git-ls")?;
    let repo = open_scratch_bare_repo(
        temp.path(),
        _ssh_guard.as_ref().map(EphemeralSshAuthGuard::ssh_command),
    )?;
    let remote = repo.remote_at(uri).map_err(|err| GitError::Backend {
        operation: "ls-remote",
        message: format!(
            "failed to configure remote '{safe_uri}': {}",
            format_error_chain(&err)
        ),
    })?;
    let mut connection = remote
        .connect(gix::remote::Direction::Fetch)
        .map_err(|err| GitError::Backend {
            operation: "ls-remote",
            message: format!(
                "failed to connect to '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?;
    if !is_ssh_git_uri(uri) {
        apply_git_http_transport_options_with_auth(&mut connection, uri, auth).map_err(
            |message| GitError::Backend {
                operation: "ls-remote",
                message: format!(
                    "failed to configure HTTPS transport for '{safe_uri}': {}",
                    redact_uri_credentials(&message)
                ),
            },
        )?;
    }
    let (ref_map, _handshake) = connection
        .ref_map(gix::progress::Discard, Default::default())
        .map_err(|err| GitError::Backend {
            operation: "ls-remote",
            message: format!(
                "failed to list remote refs from '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?;

    let mut by_name: std::collections::BTreeMap<String, RemoteTag> =
        std::collections::BTreeMap::new();
    for r in &ref_map.remote_refs {
        match r {
            gix::protocol::handshake::Ref::Direct {
                full_ref_name,
                object,
            } => {
                if let Ok(full) = full_ref_name.to_str() {
                    if let Some(tag_name) = full.strip_prefix("refs/tags/") {
                        if let Some(base) = tag_name.strip_suffix("^{}") {
                            if let Some(entry) = by_name.get_mut(base) {
                                entry.peeled_oid = Some(object.to_hex().to_string());
                            }
                        } else {
                            by_name
                                .entry(tag_name.to_owned())
                                .or_insert_with(|| RemoteTag {
                                    name: tag_name.to_owned(),
                                    oid: object.to_hex().to_string(),
                                    peeled_oid: None,
                                });
                        }
                    }
                }
            }
            gix::protocol::handshake::Ref::Peeled {
                full_ref_name,
                tag,
                object,
            } => {
                if let Ok(full) = full_ref_name.to_str() {
                    if let Some(tag_name) = full.strip_prefix("refs/tags/") {
                        by_name.insert(
                            tag_name.to_owned(),
                            RemoteTag {
                                name: tag_name.to_owned(),
                                oid: tag.to_hex().to_string(),
                                peeled_oid: Some(object.to_hex().to_string()),
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }
    Ok(by_name.into_values().collect())
}

/// Fetches a single remote tag (shallow `depth = 1` for network remotes, direct
/// ODB read for `file://` remotes) and writes a deterministic `.zip` source
/// archive of its tree into `writer`.
pub fn archive_remote_tag_to_zip<W: std::io::Write + std::io::Seek>(
    uri: &str,
    tag: &str,
    root_prefix: Option<&str>,
    writer: W,
    cancel: Option<&AtomicBool>,
) -> Result<GitArchiveOutcome, GitError> {
    archive_remote_tag_to_zip_with_auth(
        uri,
        tag,
        root_prefix,
        writer,
        cancel,
        &GitAuthOptions::default(),
    )
}

/// Fetches a single remote tag with optional HTTPS or SSH private-key auth and
/// writes a deterministic `.zip` source archive of its tree into `writer`.
pub fn archive_remote_tag_to_zip_with_auth<W: std::io::Write + std::io::Seek>(
    uri: &str,
    tag: &str,
    root_prefix: Option<&str>,
    writer: W,
    cancel: Option<&AtomicBool>,
    auth: &GitAuthOptions,
) -> Result<GitArchiveOutcome, GitError> {
    let normalized = normalize_git_remote_uri(uri)?;
    validate_git_tag_name(tag)?;
    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
        return Err(GitError::Canceled);
    }

    if let Some(src_path) = parse_file_uri(&normalized)? {
        let repo = open_isolated(&src_path).map_err(|_| GitError::Backend {
            operation: "archive",
            message: format!(
                "local repository '{}' could not be opened",
                src_path.display()
            ),
        })?;
        return write_tag_from_repo_to_zip(&repo, tag, root_prefix, writer, cancel);
    }

    let safe_uri = redact_uri_credentials(&normalized);
    let _ssh_guard = if is_ssh_git_uri(&normalized) {
        auth.ssh_keys
            .first()
            .map(|c| EphemeralSshAuthGuard::create(&c.private_key, c.passphrase.as_deref()))
            .transpose()?
    } else {
        None
    };
    let temp = TempDirGuard::new("getter-git-archive")?;
    let repo = open_scratch_bare_repo(
        temp.path(),
        _ssh_guard.as_ref().map(EphemeralSshAuthGuard::ssh_command),
    )?;
    let refspec = format!("+refs/tags/{tag}:refs/tags/{tag}");
    let remote = repo
        .remote_at(normalized.as_str())
        .map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!(
                "failed to configure remote '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?
        .with_fetch_tags(gix::remote::fetch::Tags::None)
        .with_refspecs([refspec.as_str()], gix::remote::Direction::Fetch)
        .map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!("failed to parse tag refspec '{refspec}': {err}"),
        })?;

    let mut connection = remote
        .connect(gix::remote::Direction::Fetch)
        .map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!(
                "failed to connect to '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?;
    if !is_ssh_git_uri(&normalized) {
        apply_git_http_transport_options_with_auth(&mut connection, &normalized, auth).map_err(
            |message| GitError::Backend {
                operation: "archive",
                message: format!(
                    "failed to configure HTTPS transport for '{safe_uri}': {}",
                    redact_uri_credentials(&message)
                ),
            },
        )?;
    }

    let default_cancel = AtomicBool::new(false);
    let interrupt_flag = cancel.unwrap_or(&default_cancel);

    connection
        .prepare_fetch(gix::progress::Discard, Default::default())
        .map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!(
                "failed to prepare tag fetch from '{safe_uri}': {}",
                format_error_chain(&err)
            ),
        })?
        .with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(
            NonZeroU32::new(1).expect("1 is non-zero"),
        ))
        .receive(gix::progress::Discard, interrupt_flag)
        .map_err(|err| {
            if interrupt_flag.load(std::sync::atomic::Ordering::Relaxed) {
                return GitError::Canceled;
            }
            let msg = format_error_chain(&err);
            if msg.contains("not found") || msg.contains("didn't exist") {
                return GitError::RemoteTagNotFound {
                    tag: tag.to_owned(),
                };
            }
            GitError::Backend {
                operation: "archive",
                message: format!("failed to fetch tag '{tag}' from '{safe_uri}': {msg}"),
            }
        })?;

    write_tag_from_repo_to_zip(&repo, tag, root_prefix, writer, cancel)
}

fn write_tag_from_repo_to_zip<W: std::io::Write + std::io::Seek>(
    repo: &gix::Repository,
    tag: &str,
    root_prefix: Option<&str>,
    writer: W,
    cancel: Option<&AtomicBool>,
) -> Result<GitArchiveOutcome, GitError> {
    let full_ref = format!("refs/tags/{tag}");
    let mut reference =
        repo.find_reference(&full_ref)
            .map_err(|_| GitError::RemoteTagNotFound {
                tag: tag.to_owned(),
            })?;
    let peeled_id = reference.peel_to_id().map_err(|err| GitError::Backend {
        operation: "archive",
        message: format!("failed to peel tag '{tag}': {err}"),
    })?;
    let commit_oid = peeled_id.to_hex().to_string();
    let root_tree_id = repo
        .find_object(peeled_id)
        .map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!("failed to find object for tag '{tag}': {err}"),
        })?
        .peel_to_tree()
        .map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!("tag '{tag}' does not point to a tree: {err}"),
        })?
        .id;

    let state = gix::index::State::from_tree(&root_tree_id, &repo.objects, Default::default())
        .map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!("failed to walk tree for tag '{tag}': {err}"),
        })?;

    let mut entries: Vec<(String, ObjectId, bool)> = Vec::new();
    for entry in state.entries() {
        let is_blob = matches!(
            entry.mode,
            gix::index::entry::Mode::FILE | gix::index::entry::Mode::FILE_EXECUTABLE
        );
        if !is_blob {
            // Skip gitlinks/submodules and non-file entries.
            continue;
        }
        let Ok(raw_rel) = entry.path(&state).to_str() else {
            continue;
        };
        let Some(clean_rel) = safe_relative_path(raw_rel) else {
            continue;
        };
        let rel_posix = clean_rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(seg) => seg.to_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if rel_posix.is_empty() {
            continue;
        }
        let executable = entry
            .mode
            .contains(gix::index::entry::Mode::FILE_EXECUTABLE);
        entries.push((rel_posix, entry.id, executable));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let clean_prefix = root_prefix
        .map(str::trim)
        .map(|s| s.trim_matches('/'))
        .filter(|s| !s.is_empty() && !s.contains("..") && !s.contains('\\'));

    let mut zip = zip::ZipWriter::new(writer);
    let mut entry_count = 0usize;
    for (rel_path, blob_id, executable) in entries {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(GitError::Canceled);
        }
        let obj = repo.find_object(blob_id).map_err(|err| GitError::Backend {
            operation: "archive",
            message: format!("failed to read blob {blob_id} for '{rel_path}': {err}"),
        })?;
        let zip_path = match clean_prefix {
            Some(prefix) => format!("{prefix}/{rel_path}"),
            None => rel_path,
        };
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(if executable { 0o755 } else { 0o644 })
            .last_modified_time(zip::DateTime::default());
        zip.start_file(&zip_path, options)
            .map_err(|err| GitError::Backend {
                operation: "archive",
                message: format!("failed to start zip entry '{zip_path}': {err}"),
            })?;
        std::io::Write::write_all(&mut zip, &obj.data).map_err(|source| GitError::Io {
            context: format!("writing zip entry '{zip_path}'"),
            source,
        })?;
        entry_count += 1;
    }

    zip.finish().map_err(|err| GitError::Backend {
        operation: "archive",
        message: format!("failed to finalize zip archive: {err}"),
    })?;

    Ok(GitArchiveOutcome {
        tag: tag.to_owned(),
        commit_oid,
        entry_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git_cli(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-C"])
            .arg(dir)
            .args(args)
            .output()
            .expect("spawn git for test fixture");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn init_bare_fixture_with_two_commits() -> (tempfile::TempDir, String, String, String) {
        let root = tempfile::tempdir().unwrap();
        let bare = root.path().join("remote.git");
        let work = root.path().join("work");
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&work).unwrap();
        git_cli(&bare, &["init", "--bare", "-b", "main"]);
        git_cli(&work, &["init", "-b", "main"]);
        git_cli(&work, &["config", "user.name", "Tester"]);
        git_cli(&work, &["config", "user.email", "tester@example.invalid"]);
        git_cli(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);

        fs::write(work.join("hello.txt"), "v1\n").unwrap();
        git_cli(&work, &["add", "."]);
        git_cli(&work, &["commit", "-m", "c1"]);
        let c1 = git_cli(&work, &["rev-parse", "HEAD"]);
        git_cli(&work, &["push", "-u", "origin", "main"]);

        fs::write(work.join("hello.txt"), "v2\n").unwrap();
        git_cli(&work, &["add", "."]);
        git_cli(&work, &["commit", "-m", "c2"]);
        let c2 = git_cli(&work, &["rev-parse", "HEAD"]);
        git_cli(&work, &["push", "origin", "main"]);

        let uri = format!("file://{}", bare.display());
        (root, uri, c1, c2)
    }

    #[test]
    fn toolkit_local_clone_inspect_and_reject_non_fast_forward() {
        let (root, uri, c1, c2) = init_bare_fixture_with_two_commits();
        let dest = root.path().join("clone");
        assert!(!is_worktree(&dest));

        let cloned = clone_repo(&CloneOptions::shallow(&uri, &dest, Some("main"))).unwrap();
        assert_eq!(cloned.head_revision.as_deref(), Some(c2.as_str()));
        assert_eq!(cloned.checked_out_branch.as_deref(), Some("main"));
        assert!(is_worktree(&dest));
        assert_eq!(head_revision(&dest).unwrap().as_deref(), Some(c2.as_str()));
        assert_eq!(current_branch(&dest).as_deref(), Some("main"));
        assert!(is_ancestor(&dest, &c1, &c2).unwrap());
        assert!(!is_ancestor(&dest, &c2, &c1).unwrap());
        assert_eq!(fs::read_to_string(dest.join("hello.txt")).unwrap(), "v2\n");

        // Trying to fast-forward backwards from c2 -> c1 must be rejected.
        let err = fast_forward_or_switch_branch(&dest, &c1, Some("main")).unwrap_err();
        assert!(
            matches!(err, GitError::NotFastForward { .. }),
            "expected NotFastForward, got {err:?}"
        );
    }

    #[test]
    fn toolkit_empty_dir_clone_and_missing_branch_error() {
        let (root, uri, _c1, c2) = init_bare_fixture_with_two_commits();
        let empty_dest = root.path().join("empty_dest");
        fs::create_dir_all(&empty_dest).unwrap();

        let err = clone_repo(&CloneOptions::shallow(
            &uri,
            &empty_dest,
            Some("no-such-branch"),
        ))
        .unwrap_err();
        assert!(
            matches!(err, GitError::RemoteBranchNotFound { .. }),
            "expected RemoteBranchNotFound, got {err:?}"
        );

        let cloned = clone_repo(&CloneOptions::shallow(&uri, &empty_dest, None)).unwrap();
        assert_eq!(cloned.head_revision.as_deref(), Some(c2.as_str()));
        assert_eq!(cloned.checked_out_branch.as_deref(), Some("main"));
    }

    fn backend_error(message: &str) -> GitError {
        GitError::Backend {
            operation: "fetch",
            message: message.to_owned(),
        }
    }

    #[test]
    fn formats_error_source_chain_and_redacts_credentials() {
        #[derive(Debug, Error)]
        #[error("Transport handshake failed")]
        struct Outer(#[source] Inner);

        #[derive(Debug, Error)]
        #[error("error sending request for url (https://alice:s3cr3t@github.com/org/repo.git/info/refs)")]
        struct Inner(#[source] std::io::Error);

        let err = Outer(Inner(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "operation timed out",
        )));
        let formatted = format_error_chain(&err);
        assert!(
            formatted.contains("Transport handshake failed"),
            "{formatted}"
        );
        assert!(formatted.contains("operation timed out"), "{formatted}");
        assert!(
            formatted.contains("https://***@github.com/org/repo.git/info/refs"),
            "{formatted}"
        );
        assert!(!formatted.contains("alice"), "{formatted}");
        assert!(!formatted.contains("s3cr3t"), "{formatted}");

        assert_eq!(
            redact_uri_credentials("https://tok@example.com/a/b.git"),
            "https://***@example.com/a/b.git"
        );
        assert_eq!(
            redact_uri_credentials("https://example.com/a/b.git"),
            "https://example.com/a/b.git"
        );
    }

    #[test]
    fn reset_partial_clone_dest_cleans_failed_attempt_state() {
        let root = tempfile::tempdir().unwrap();

        let fresh = root.path().join("fresh");
        fs::create_dir_all(fresh.join(".git")).unwrap();
        fs::write(fresh.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        reset_partial_clone_dest(&fresh, false);
        assert!(!fresh.exists());

        let existing = root.path().join("existing");
        fs::create_dir_all(existing.join(".git")).unwrap();
        fs::write(existing.join("partial"), "x").unwrap();
        reset_partial_clone_dest(&existing, true);
        assert!(existing.is_dir());
        assert_eq!(fs::read_dir(&existing).unwrap().count(), 0);
    }

    #[test]
    fn classifies_transient_git_network_errors() {
        for message in [
            "failed to connect: operation timed out",
            "io: peer closed connection without sending TLS close_notify",
            "connection reset by peer",
            "unexpected end of file",
            "http status code: 503",
            "failed to fetch from 'https://github.com/org/repo.git': Transport handshake failed",
            "failed to fetch from 'https://github.com/org/repo.git': Transport handshake failed: error sending request for url: handshake eof",
        ] {
            assert!(is_transient_git_error(&backend_error(message)), "{message}");
        }
        for message in [
            "repository 'https://example.invalid/x.git' not found",
            "invalid peer certificate: UnknownIssuer",
            "Transport handshake failed: invalid peer certificate: UnknownIssuer",
            "Transport handshake failed: authentication required",
            "authentication required",
            "http status code: 404",
        ] {
            assert!(
                !is_transient_git_error(&backend_error(message)),
                "{message}"
            );
        }
        assert!(!is_transient_git_error(&GitError::RemoteBranchNotFound {
            branch: "timed out".to_owned(),
        }));
    }

    #[test]
    fn retries_transient_git_failures_and_stops_at_attempt_limit() {
        let calls = std::cell::Cell::new(0usize);
        let result: Result<u8, GitError> = retry_transient_git_network(|| {
            calls.set(calls.get() + 1);
            if calls.get() < 2 {
                Err(backend_error("connection reset by peer"))
            } else {
                Ok(7)
            }
        });
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls.get(), 2);

        let calls = std::cell::Cell::new(0usize);
        let result: Result<u8, GitError> = retry_transient_git_network(|| {
            calls.set(calls.get() + 1);
            Err(backend_error("operation timed out"))
        });
        assert!(result.is_err());
        assert_eq!(calls.get(), GIT_NETWORK_ATTEMPTS);

        let calls = std::cell::Cell::new(0usize);
        let result: Result<u8, GitError> = retry_transient_git_network(|| {
            calls.set(calls.get() + 1);
            Err(backend_error("repository not found"))
        });
        assert!(result.is_err());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn git_https_transport_uses_shared_trust_policy_and_bounded_timeouts() {
        let options = git_http_transport_options().expect("transport options");
        assert!(options.backend.is_some());
        assert!(crate::tls_policy::rustls_client_config().is_ok());
        assert!(GIT_HTTP_CONNECT_TIMEOUT <= Duration::from_secs(45));
        assert!(GIT_HTTP_REQUEST_TIMEOUT <= Duration::from_secs(120));
        assert!(GIT_NETWORK_RETRY_BUDGET <= Duration::from_secs(180));
    }

    #[test]
    #[ignore = "requires live HTTPS access to github.com; run with PATH=/nonexistent"]
    fn live_https_clone_and_resync_without_system_git() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("upgradeall-rules");
        let uri = "https://github.com/DUpdateSystem/UpgradeAll-rules.git";

        // 1. Fresh shallow clone of lua-packages-v1 over HTTPS (no git binary on PATH)
        let cloned = clone_repo(&CloneOptions::shallow(uri, &dest, Some("lua-packages-v1")))
            .expect("https shallow clone should succeed without system git");
        let rev = cloned.head_revision.expect("HEAD revision present");
        assert_eq!(rev.len(), 40);
        assert_eq!(
            cloned.checked_out_branch.as_deref(),
            Some("lua-packages-v1")
        );
        assert!(is_worktree(&dest));
        assert!(dest.join(".git").is_dir());

        // 2. Repeat sync of same branch -> unchanged
        let resync = sync_worktree(&FetchOptions {
            location: &dest,
            uri,
            branch: Some("lua-packages-v1"),
        })
        .expect("https repeat sync should succeed without system git");
        assert!(!resync.changed);
        assert_eq!(resync.pre_rev.as_deref(), Some(rev.as_str()));
        assert_eq!(resync.post_rev.as_deref(), Some(rev.as_str()));
        assert_eq!(
            resync.checked_out_branch.as_deref(),
            Some("lua-packages-v1")
        );

        // 3. Missing branch over HTTPS fails cleanly
        let missing = sync_worktree(&FetchOptions {
            location: &dest,
            uri,
            branch: Some("definitely-nonexistent-branch-xyz"),
        });
        assert!(
            matches!(missing, Err(GitError::RemoteBranchNotFound { .. })),
            "expected RemoteBranchNotFound, got {missing:?}"
        );
    }
}
