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
//! - Local `file://` remotes are handled in-process via direct `gix` object
//!   database transfer (requiring no `git-upload-pack` binary), so tests and
//!   offline mirrors also work with an empty `PATH`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs;
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;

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

/// Clones a Git repository into `options.dest` (which may not exist yet or may
/// be an existing empty directory) and checks out the target branch's worktree.
pub fn clone_repo(options: &CloneOptions<'_>) -> Result<CloneOutcome, GitError> {
    if let Some(local_src) = parse_file_uri(options.uri)? {
        return clone_from_local_repo(&local_src, options.dest, options.branch);
    }
    clone_from_network_repo(options)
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
    fetch_from_network_repo(location, uri, branch)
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
    let should_interrupt = AtomicBool::new(false);
    let mut prepare = gix::prepare_clone(options.uri, options.dest)
        .map_err(|err| GitError::Backend {
            operation: "clone",
            message: format!("failed to prepare clone from '{}': {err}", options.uri),
        })?
        .with_in_memory_config_overrides([
            "user.name=getter",
            "user.email=getter@local",
            "protocol.ext.allow=never",
        ]);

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
            let msg = err.to_string();
            if let Some(branch) = options.branch {
                if msg.contains("not found") || msg.contains("didn't exist") {
                    return GitError::RemoteBranchNotFound {
                        branch: branch.to_owned(),
                    };
                }
            }
            GitError::Backend {
                operation: "clone",
                message: format!("failed to fetch from '{}': {msg}", options.uri),
            }
        })?;

    let (repo, checkout_outcome) = checkout
        .main_worktree(gix::progress::Discard, &should_interrupt)
        .map_err(|err| GitError::Backend {
            operation: "clone",
            message: format!("failed to checkout worktree: {err}"),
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
            message: format!("failed to configure remote '{uri}': {err}"),
        })?
        .with_fetch_tags(gix::remote::fetch::Tags::None)
        .with_refspecs([refspec_str.as_str()], gix::remote::Direction::Fetch)
        .map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!("failed to parse refspec '{refspec_str}': {err}"),
        })?;

    let connection = remote
        .connect(gix::remote::Direction::Fetch)
        .map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!("failed to connect to '{uri}': {err}"),
        })?;

    let outcome = connection
        .prepare_fetch(gix::progress::Discard, Default::default())
        .map_err(|err| GitError::Backend {
            operation: "fetch",
            message: format!("failed to prepare fetch from '{uri}': {err}"),
        })?
        .receive(gix::progress::Discard, &should_interrupt)
        .map_err(|err| {
            let msg = err.to_string();
            if let Some(branch_name) = branch {
                if msg.contains("None of the refspec") || msg.contains("matched any of") {
                    return GitError::RemoteBranchNotFound {
                        branch: branch_name.to_owned(),
                    };
                }
            }
            GitError::Backend {
                operation: "fetch",
                message: format!("failed to receive pack from '{uri}': {msg}"),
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
