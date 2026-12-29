use getter_operations::handle_json_rpc_at;
use getter_operations::hooks::SyncHookPhaseStatus;
use getter_operations::sync::{
    sync_repositories, sync_repositories_with_backend, validate_git_sync_uri, GitCliSyncBackend,
    RepoSyncBackend, RepoSyncBackendError, RepoSyncBackendOutcome, RepoSyncEntryStatus,
    RepoSyncRequest, CODE_SYNC_GIT_FAILED, CODE_SYNC_REPO_NOT_FOUND, CODE_SYNC_UNSAFE_LOCATION,
    CODE_SYNC_UNSAFE_URI, CODE_SYNC_UNSUPPORTED_TYPE,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(["-C"])
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

struct BareGitFixture {
    _root: tempfile::TempDir,
    bare_dir: PathBuf,
    work_dir: PathBuf,
}

impl BareGitFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let bare_dir = root.path().join("upstream.git");
        let work_dir = root.path().join("work");
        fs::create_dir_all(&bare_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        run_git(&bare_dir, &["init", "--bare", "--initial-branch=main"]);
        run_git(&work_dir, &["init", "--initial-branch=main"]);
        run_git(&work_dir, &["config", "user.name", "Test Author"]);
        run_git(&work_dir, &["config", "user.email", "test@example.invalid"]);
        run_git(
            &work_dir,
            &["remote", "add", "origin", bare_dir.to_str().unwrap()],
        );

        Self {
            _root: root,
            bare_dir,
            work_dir,
        }
    }

    fn uri(&self) -> String {
        format!("file://{}", self.bare_dir.display())
    }

    fn commit_file(&self, rel: &str, contents: &str, msg: &str) -> String {
        let path = self.work_dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, contents).unwrap();
        run_git(&self.work_dir, &["add", rel]);
        run_git(&self.work_dir, &["commit", "-m", msg]);
        run_git(&self.work_dir, &["push", "-u", "origin", "main"]);
        run_git(&self.work_dir, &["rev-parse", "HEAD"])
    }
}

fn write_repos_conf(data_dir: &Path, content: &str) {
    let etc = data_dir.join("etc/portage");
    fs::create_dir_all(&etc).unwrap();
    fs::write(etc.join("repos.conf"), content).unwrap();
}

#[test]
fn real_local_git_bare_repo_clone_repeat_and_update() {
    let fixture = BareGitFixture::new();
    let rev1 = fixture.commit_file("README.md", "v1\n", "initial");

    let data_dir = tempfile::tempdir().unwrap();
    let dest = data_dir.path().join("repo/official");
    write_repos_conf(
        data_dir.path(),
        &format!(
            "[official]\nlocation = {}\nsync-type = git\nsync-uri = {}\nauto-sync = yes\n",
            dest.display(),
            fixture.uri()
        ),
    );

    // 1. Fresh clone -> changed = true, pre_rev = None, post_rev = rev1
    let first = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(first.changed_repos, vec!["official".to_owned()]);
    assert_eq!(first.repo_results.len(), 1);
    assert_eq!(
        first.repo_results[0].outcome,
        RepoSyncEntryStatus::Synced {
            changed: true,
            pre_rev: None,
            post_rev: Some(rev1.clone()),
        }
    );
    assert_eq!(fs::read_to_string(dest.join("README.md")).unwrap(), "v1\n");

    #[cfg(not(feature = "lua"))]
    {
        assert!(!first.sync_hooks.executed);
        assert!(first.sync_hooks.skipped_reason.is_some());
        let outcome = first.sync_hooks.outcome.as_ref().unwrap();
        assert_eq!(outcome.repo_outcomes[0].status, SyncHookPhaseStatus::NotRun);
        assert_eq!(outcome.postsync.status, SyncHookPhaseStatus::NotRun);
    }

    // 2. Repeat sync with no new commit -> changed = false
    let second = sync_repositories(data_dir.path(), None).unwrap();
    assert!(second.changed_repos.is_empty());
    assert_eq!(
        second.repo_results[0].outcome,
        RepoSyncEntryStatus::Synced {
            changed: false,
            pre_rev: Some(rev1.clone()),
            post_rev: Some(rev1.clone()),
        }
    );

    // 3. Push new commit -> changed = true with pre_rev != post_rev
    let rev2 = fixture.commit_file("README.md", "v2\n", "second");
    assert_ne!(rev1, rev2);
    let third = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(third.changed_repos, vec!["official".to_owned()]);
    assert_eq!(
        third.repo_results[0].outcome,
        RepoSyncEntryStatus::Synced {
            changed: true,
            pre_rev: Some(rev1),
            post_rev: Some(rev2),
        }
    );
    assert_eq!(fs::read_to_string(dest.join("README.md")).unwrap(), "v2\n");

    // PORTAGE_LOGDIR/sync logs persisted
    let sync_log_dir = data_dir.path().join("var/log/portage/sync");
    let repo_log = fs::read_to_string(sync_log_dir.join("repo-official.log")).unwrap();
    let summary_log = fs::read_to_string(sync_log_dir.join("summary.log")).unwrap();
    assert!(repo_log.contains("[sync] ok changed=true pre=none"));
    assert!(repo_log.contains("[sync] ok changed=false"));
    assert!(summary_log.contains("synced=1 changed=1"));
}

#[test]
fn validates_git_sync_uri_and_rejects_option_injection_and_non_git_schemes() {
    for bad in [
        "",
        "   ",
        "--upload-pack=id",
        "-ufoo",
        "ext::sh -c touch /tmp/pwn",
        "EXT::id",
        "ftp://example.invalid/repo.git",
        "rsync://example.invalid/repo",
        "file://relative/path",
        "file:///tmp/../etc/passwd",
        "https://example.invalid/repo with space.git",
        "https://example.invalid/repo\n.git",
        "not-a-uri",
        "https://",
        "file://",
    ] {
        let err = validate_git_sync_uri("bad", bad).expect_err(&format!("should reject '{bad}'"));
        assert_eq!(err.code(), CODE_SYNC_UNSAFE_URI);
    }

    for good in [
        "https://github.com/DUpdateSystem/getter.git",
        "http://example.invalid/repo.git",
        "ssh://git@example.invalid/org/repo.git",
        "git://example.invalid/repo.git",
        "file:///tmp/upstream.git",
        "git@github.com:DUpdateSystem/getter.git",
    ] {
        validate_git_sync_uri("good", good)
            .unwrap_or_else(|e| panic!("should accept '{good}': {e}"));
    }
}

#[test]
fn unsupported_sync_type_auto_sync_filter_and_partial_failure() {
    let fixture = BareGitFixture::new();
    let rev1 = fixture.commit_file("pkg.lua", "return {}\n", "init");

    let data_dir = tempfile::tempdir().unwrap();
    write_repos_conf(
        data_dir.path(),
        &format!(
            "[alpha]\nsync-type = rsync\nsync-uri = rsync://example.invalid/alpha\n\n             [beta]\nsync-type = git\nsync-uri = --upload-pack=id\n\n             [gamma]\nsync-type = git\nsync-uri = {}\nauto-sync = no\n\n             [local]\nauto-sync = no\n\n             [zeta]\nsync-type = git\nsync-uri = {}\n",
            fixture.uri(),
            fixture.uri()
        ),
    );

    // Default full sync skips auto-sync = no, fails alpha + beta, still syncs zeta!
    let report = sync_repositories(data_dir.path(), None).unwrap();
    let by_name: BTreeMap<_, _> = report
        .repo_results
        .iter()
        .map(|r| (r.repo.as_str(), &r.outcome))
        .collect();
    assert_eq!(report.repo_results.len(), 5);
    assert_eq!(
        report
            .repo_results
            .iter()
            .map(|r| r.repo.as_str())
            .collect::<Vec<_>>(),
        vec!["alpha", "beta", "gamma", "local", "zeta"]
    );

    match by_name["alpha"] {
        RepoSyncEntryStatus::Failed { code, .. } => assert_eq!(code, CODE_SYNC_UNSUPPORTED_TYPE),
        other => panic!("expected alpha unsupported failure, got {other:?}"),
    }
    match by_name["beta"] {
        RepoSyncEntryStatus::Failed { code, .. } => assert_eq!(code, CODE_SYNC_UNSAFE_URI),
        other => panic!("expected beta unsafe uri failure, got {other:?}"),
    }
    match by_name["gamma"] {
        RepoSyncEntryStatus::Skipped { reason } => assert!(reason.contains("auto-sync")),
        other => panic!("expected gamma skipped, got {other:?}"),
    }
    match by_name["local"] {
        RepoSyncEntryStatus::Skipped { reason } => assert!(reason.contains("auto-sync")),
        other => panic!("expected local skipped, got {other:?}"),
    }
    assert_eq!(
        by_name["zeta"],
        &RepoSyncEntryStatus::Synced {
            changed: true,
            pre_rev: None,
            post_rev: Some(rev1.clone()),
        }
    );
    assert_eq!(report.changed_repos, vec!["zeta".to_owned()]);
    // Default location used when omitted
    assert!(data_dir.path().join("repo/zeta/pkg.lua").is_file());

    // Explicit filter syncs auto-sync = no repo gamma and reports unknown repo failure without aborting.
    let explicit = sync_repositories(
        data_dir.path(),
        Some(&["gamma".to_owned(), "missing".to_owned()]),
    )
    .unwrap();
    let explicit_map: BTreeMap<_, _> = explicit
        .repo_results
        .iter()
        .map(|r| (r.repo.as_str(), &r.outcome))
        .collect();
    assert_eq!(
        explicit_map["gamma"],
        &RepoSyncEntryStatus::Synced {
            changed: true,
            pre_rev: None,
            post_rev: Some(rev1),
        }
    );
    match explicit_map["missing"] {
        RepoSyncEntryStatus::Failed { code, .. } => assert_eq!(code, CODE_SYNC_REPO_NOT_FOUND),
        other => panic!("expected missing repo failure, got {other:?}"),
    }

    // Failure lines persisted in PORTAGE_LOGDIR/sync/
    let alpha_log =
        fs::read_to_string(data_dir.path().join("var/log/portage/sync/repo-alpha.log")).unwrap();
    assert!(alpha_log.contains(CODE_SYNC_UNSUPPORTED_TYPE));
}

#[cfg(unix)]
#[test]
fn rejects_unsafe_locations_with_traversal_or_symlink() {
    let data_dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let repo_root = data_dir.path().join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    std::os::unix::fs::symlink(outside.path(), repo_root.join("linked")).unwrap();

    write_repos_conf(
        data_dir.path(),
        "[linked]\nsync-type = git\nsync-uri = https://example.invalid/a.git\n\n         [trav]\nlocation = /tmp/../etc\nsync-type = git\nsync-uri = https://example.invalid/b.git\n",
    );

    let report = sync_repositories(data_dir.path(), None).unwrap();
    for entry in &report.repo_results {
        match &entry.outcome {
            RepoSyncEntryStatus::Failed { code, .. } => assert_eq!(code, CODE_SYNC_UNSAFE_LOCATION),
            other => panic!(
                "expected unsafe location error for {}, got {other:?}",
                entry.repo
            ),
        }
    }
}

#[test]
fn custom_backend_handles_partial_failure_and_preserves_order() {
    struct FakeBackend;
    impl RepoSyncBackend for FakeBackend {
        fn sync_repo(
            &self,
            req: &RepoSyncRequest<'_>,
        ) -> Result<RepoSyncBackendOutcome, RepoSyncBackendError> {
            if req.repo == "b_fail" {
                return Err(RepoSyncBackendError::Failed {
                    repo: req.repo.to_owned(),
                    message: "network timeout".to_owned(),
                });
            }
            Ok(RepoSyncBackendOutcome {
                changed: req.repo == "c_changed",
                pre_rev: Some("aaa".to_owned()),
                post_rev: Some(if req.repo == "c_changed" {
                    "bbb".to_owned()
                } else {
                    "aaa".to_owned()
                }),
            })
        }
    }

    let data_dir = tempfile::tempdir().unwrap();
    write_repos_conf(
        data_dir.path(),
        "[c_changed]\nsync-type = git\nsync-uri = https://example.invalid/c.git\n\n         [b_fail]\nsync-type = git\nsync-uri = https://example.invalid/b.git\n\n         [a_same]\nsync-type = git\nsync-uri = https://example.invalid/a.git\n",
    );
    let report = sync_repositories_with_backend(data_dir.path(), None, &FakeBackend).unwrap();
    assert_eq!(
        report
            .repo_results
            .iter()
            .map(|r| r.repo.as_str())
            .collect::<Vec<_>>(),
        vec!["a_same", "b_fail", "c_changed"]
    );
    assert_eq!(report.changed_repos, vec!["c_changed".to_owned()]);
    match &report.repo_results[1].outcome {
        RepoSyncEntryStatus::Failed { code, error } => {
            assert_eq!(code, CODE_SYNC_GIT_FAILED);
            assert!(error.contains("network timeout"));
        }
        other => panic!("expected failure, got {other:?}"),
    }

    // Smoke-check direct GitCliSyncBackend on non-git existing directory
    let non_git = data_dir.path().join("repo/plain");
    fs::create_dir_all(&non_git).unwrap();
    fs::write(non_git.join("keep.txt"), "do not delete").unwrap();
    let err = GitCliSyncBackend::new()
        .sync_repo(&RepoSyncRequest {
            repo: "plain",
            sync_type: "git",
            sync_uri: "https://example.invalid/plain.git",
            location: &non_git,
            sync_git_branch: None,
        })
        .unwrap_err();
    assert_eq!(err.code(), CODE_SYNC_GIT_FAILED);
    assert_eq!(
        fs::read_to_string(non_git.join("keep.txt")).unwrap(),
        "do not delete"
    );
}

#[test]
fn json_rpc_repo_sync_and_unknown_method() {
    let fixture = BareGitFixture::new();
    let rev1 = fixture.commit_file("a.lua", "return {}\n", "init");

    let data_dir = tempfile::tempdir().unwrap();
    write_repos_conf(
        data_dir.path(),
        &format!(
            "[official]\nsync-type = git\nsync-uri = {}\n",
            fixture.uri()
        ),
    );

    let ok_resp: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        &json!({ "jsonrpc": "2.0", "id": 7, "method": "repo.sync", "params": {} }).to_string(),
    ))
    .unwrap();
    assert_eq!(ok_resp["id"], 7);
    assert_eq!(ok_resp["result"]["changed_repos"], json!(["official"]));
    assert_eq!(ok_resp["result"]["repo_results"][0]["status"], "synced");
    assert_eq!(ok_resp["result"]["repo_results"][0]["post_rev"], rev1);

    let bad_params: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        &json!({ "jsonrpc": "2.0", "id": 8, "method": "repo.sync", "params": { "repos": "nope" } })
            .to_string(),
    ))
    .unwrap();
    assert_eq!(bad_params["error"]["code"], -32602);

    let unknown: Value = serde_json::from_str(&handle_json_rpc_at(
        data_dir.path(),
        &json!({ "jsonrpc": "2.0", "id": 9, "method": "repo.bogus" }).to_string(),
    ))
    .unwrap();
    assert_eq!(unknown["error"]["code"], -32601);
}

#[cfg(feature = "lua")]
mod lua_sync_hook_tests {
    use super::*;
    use getter_operations::permissions::{
        grant, HOOK_POSTSYNC_PERMISSION, HOOK_REPO_POSTSYNC_PERMISSION,
    };

    fn write_sync_hooks(data_dir: &Path) {
        let etc = data_dir.join("etc/portage");
        let rps = etc.join("repo.postsync.d");
        let ps = etc.join("postsync.d");
        fs::create_dir_all(&rps).unwrap();
        fs::create_dir_all(&ps).unwrap();
        fs::write(
            rps.join("10-record.lua"),
            r#"function repo_postsync(ctx)
  ctx:log("repo=" .. tostring(ctx.repo) .. " uri=" .. tostring(ctx.sync_uri) .. " loc=" .. tostring(ctx.location) .. " changed=" .. tostring(ctx.changed))
end
"#,
        )
        .unwrap();
        fs::write(
            ps.join("10-global.lua"),
            r#"function postsync(ctx)
  ctx:log("global repo=" .. tostring(ctx.repo) .. " uri=" .. tostring(ctx.sync_uri) .. " loc=" .. tostring(ctx.location))
end
"#,
        )
        .unwrap();
    }

    #[test]
    fn missing_permissions_surface_permission_required_without_running_hooks() {
        let fixture = BareGitFixture::new();
        fixture.commit_file("pkg.lua", "return {}\n", "init");

        let data_dir = tempfile::tempdir().unwrap();
        write_repos_conf(
            data_dir.path(),
            &format!(
                "[official]\nsync-type = git\nsync-uri = {}\n",
                fixture.uri()
            ),
        );
        write_sync_hooks(data_dir.path());

        let report = sync_repositories(data_dir.path(), None).unwrap();
        assert!(report.sync_hooks.executed);
        let outcome = report.sync_hooks.outcome.as_ref().unwrap();
        assert_eq!(
            outcome.repo_outcomes[0].status,
            SyncHookPhaseStatus::PermissionRequired
        );
        assert_eq!(
            outcome.repo_outcomes[0].error.as_ref().unwrap().missing,
            vec![HOOK_REPO_POSTSYNC_PERMISSION.to_owned()]
        );
        assert_eq!(
            outcome.postsync.status,
            SyncHookPhaseStatus::PermissionRequired
        );
        assert_eq!(
            outcome.postsync.error.as_ref().unwrap().missing,
            vec![HOOK_POSTSYNC_PERMISSION.to_owned()]
        );
    }

    #[test]
    fn sync_hooks_only_on_change_with_transitive_masters_and_postsync_has_no_repo_fields() {
        let data_dir = tempfile::tempdir().unwrap();
        write_repos_conf(
            data_dir.path(),
            "[DEFAULT]\nsync-hooks-only-on-change = yes\n\n             [base]\nsync-type = git\nsync-uri = https://example.invalid/base.git\n\n             [mid]\nsync-type = git\nsync-uri = https://example.invalid/mid.git\nmasters = base\n\n             [leaf]\nsync-type = git\nsync-uri = https://example.invalid/leaf.git\nmasters = mid\n\n             [unrelated]\nsync-type = git\nsync-uri = https://example.invalid/unrelated.git\n",
        );
        write_sync_hooks(data_dir.path());
        grant(data_dir.path(), HOOK_REPO_POSTSYNC_PERMISSION).unwrap();
        grant(data_dir.path(), HOOK_POSTSYNC_PERMISSION).unwrap();

        struct SelectiveChangeBackend {
            base_changed: bool,
        }
        impl RepoSyncBackend for SelectiveChangeBackend {
            fn sync_repo(
                &self,
                req: &RepoSyncRequest<'_>,
            ) -> Result<RepoSyncBackendOutcome, RepoSyncBackendError> {
                let changed = self.base_changed && req.repo == "base";
                Ok(RepoSyncBackendOutcome {
                    changed,
                    pre_rev: Some("111".to_owned()),
                    post_rev: Some(if changed { "222" } else { "111" }.to_owned()),
                })
            }
        }

        // Case 1: nothing changed -> all skipped_no_change, postsync skipped_no_change
        let no_change = sync_repositories_with_backend(
            data_dir.path(),
            None,
            &SelectiveChangeBackend {
                base_changed: false,
            },
        )
        .unwrap();
        let nc = no_change.sync_hooks.outcome.as_ref().unwrap();
        assert!(nc
            .repo_outcomes
            .iter()
            .all(|r| r.status == SyncHookPhaseStatus::SkippedNoChange));
        assert_eq!(nc.postsync.status, SyncHookPhaseStatus::SkippedNoChange);

        // Case 2: base changed -> base, mid, leaf run; unrelated skipped_no_change; postsync sees no repo fields
        let changed = sync_repositories_with_backend(
            data_dir.path(),
            None,
            &SelectiveChangeBackend { base_changed: true },
        )
        .unwrap();
        let ch = changed.sync_hooks.outcome.as_ref().unwrap();
        let status_by_repo: BTreeMap<_, _> = ch
            .repo_outcomes
            .iter()
            .map(|r| (r.repo.as_str(), r.status))
            .collect();
        assert_eq!(status_by_repo["base"], SyncHookPhaseStatus::Succeeded);
        assert_eq!(status_by_repo["mid"], SyncHookPhaseStatus::Succeeded);
        assert_eq!(status_by_repo["leaf"], SyncHookPhaseStatus::Succeeded);
        assert_eq!(
            status_by_repo["unrelated"],
            SyncHookPhaseStatus::SkippedNoChange
        );
        assert_eq!(ch.postsync.status, SyncHookPhaseStatus::Succeeded);
        let global_msg = &ch.postsync.logs[0].message;
        assert_eq!(global_msg, "global repo=nil uri=nil loc=nil");

        // Logs persisted in PORTAGE_LOGDIR/sync/
        let sync_log_dir = data_dir.path().join("var/log/portage/sync");
        let leaf_log = fs::read_to_string(sync_log_dir.join("repo-leaf.log")).unwrap();
        let ps_log = fs::read_to_string(sync_log_dir.join("postsync.log")).unwrap();
        assert!(leaf_log.contains("repo=leaf"));
        assert!(ps_log.contains("global repo=nil uri=nil loc=nil"));
    }
}

// ---------------------------------------------------------------------------
// sync-git-branch and repo.packages
// ---------------------------------------------------------------------------

struct BranchFixture {
    _root: tempfile::TempDir,
    bare_dir: PathBuf,
    work_dir: PathBuf,
}

impl BranchFixture {
    /// Upstream with default branch `master` and a `lua-packages-v1` branch.
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let bare_dir = root.path().join("upstream.git");
        let work_dir = root.path().join("work");
        fs::create_dir_all(&bare_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        run_git(&bare_dir, &["init", "--bare", "--initial-branch=master"]);
        run_git(&work_dir, &["init", "--initial-branch=master"]);
        run_git(&work_dir, &["config", "user.name", "Test Author"]);
        run_git(&work_dir, &["config", "user.email", "test@example.invalid"]);
        run_git(
            &work_dir,
            &["remote", "add", "origin", bare_dir.to_str().unwrap()],
        );
        let fixture = Self {
            _root: root,
            bare_dir,
            work_dir,
        };
        fixture.commit_file("master", "README.md", "master\n", "master init");
        run_git(&fixture.work_dir, &["checkout", "-b", "lua-packages-v1"]);
        fixture.commit_package("lua-packages-v1", "android/app/zeta", Some("Zeta"), "zeta");
        fixture.commit_package("lua-packages-v1", "android/app/alpha", None, "alpha");
        run_git(&fixture.work_dir, &["checkout", "master"]);
        fixture.commit_package("master", "android/app/mainpkg", Some("Main"), "mainpkg");
        run_git(
            &fixture.bare_dir,
            &["symbolic-ref", "HEAD", "refs/heads/master"],
        );
        fixture
    }

    fn uri(&self) -> String {
        format!("file://{}", self.bare_dir.display())
    }

    fn commit_file(&self, branch: &str, rel: &str, contents: &str, msg: &str) -> String {
        let exists = Command::new("git")
            .args(["-C"])
            .arg(&self.work_dir)
            .args(["rev-parse", "--verify", "--quiet", branch])
            .output()
            .unwrap()
            .status
            .success();
        if exists {
            run_git(&self.work_dir, &["checkout", branch]);
        } else {
            run_git(&self.work_dir, &["checkout", "-b", branch]);
        }
        let path = self.work_dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        run_git(&self.work_dir, &["add", rel]);
        run_git(&self.work_dir, &["commit", "-m", msg]);
        run_git(&self.work_dir, &["push", "origin", branch]);
        run_git(&self.work_dir, &["rev-parse", "HEAD"])
    }

    fn commit_package(
        &self,
        branch: &str,
        pkg: &str,
        display_name: Option<&str>,
        package_name: &str,
    ) -> String {
        let display = display_name
            .map(|d| format!(", \"display_name\": \"{d}\""))
            .unwrap_or_default();
        let contents = format!(
            "{{ \"type\": \"android:app\", \"android\": {{ \"package_name\": \"{package_name}\" }}{display} }}"
        );
        let rel = format!("{pkg}/metadata.jsonc");
        let msg = format!("add {pkg} on {branch}");
        self.commit_file(branch, &rel, &contents, &msg)
    }

    fn branch_rev(&self, branch: &str) -> String {
        run_git(
            &self.bare_dir,
            &["rev-parse", &format!("refs/heads/{branch}")],
        )
    }
}

fn current_branch(location: &Path) -> String {
    run_git(location, &["symbolic-ref", "--short", "HEAD"])
}

fn head_rev(location: &Path) -> String {
    run_git(location, &["rev-parse", "HEAD"])
}

fn write_branch_repos_conf(data_dir: &Path, uri: &str, branch_line: &str) {
    write_repos_conf(
        data_dir,
        &format!("[lua]\nsync-type = git\nsync-uri = {uri}\n{branch_line}"),
    );
}

fn synced_post_rev(report: &getter_operations::sync::RepoSyncReport) -> Option<String> {
    match &report.repo_results[0].outcome {
        RepoSyncEntryStatus::Synced { post_rev, .. } => post_rev.clone(),
        other => panic!("expected synced, got {other:?}"),
    }
}

#[test]
fn sync_git_branch_initial_clone_checks_out_non_default_branch() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();
    write_branch_repos_conf(
        data_dir.path(),
        &fixture.uri(),
        "sync-git-branch = lua-packages-v1\n",
    );
    let dest = data_dir.path().join("repo/lua");

    let report = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(report.changed_repos, vec!["lua".to_owned()]);
    assert_eq!(
        synced_post_rev(&report),
        Some(fixture.branch_rev("lua-packages-v1"))
    );
    assert_eq!(current_branch(&dest), "lua-packages-v1");
    assert!(dest.join("android/app/alpha/metadata.jsonc").is_file());
    assert!(!dest.join("android/app/mainpkg").exists());
}

#[test]
fn sync_git_branch_subsequent_sync_pulls_new_commits_on_branch() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();
    write_branch_repos_conf(
        data_dir.path(),
        &fixture.uri(),
        "sync-git-branch = lua-packages-v1\n",
    );
    let dest = data_dir.path().join("repo/lua");
    sync_repositories(data_dir.path(), None).unwrap();

    let repeat = sync_repositories(data_dir.path(), None).unwrap();
    assert!(repeat.changed_repos.is_empty());
    assert_eq!(current_branch(&dest), "lua-packages-v1");

    // A new commit on master must not leak into the branch checkout.
    fixture.commit_file("master", "master-only.txt", "m\n", "master update");
    let unchanged = sync_repositories(data_dir.path(), None).unwrap();
    assert!(unchanged.changed_repos.is_empty());
    assert!(!dest.join("master-only.txt").exists());

    let new_rev =
        fixture.commit_package("lua-packages-v1", "android/app/beta", Some("Beta"), "beta");
    let updated = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(updated.changed_repos, vec!["lua".to_owned()]);
    assert_eq!(synced_post_rev(&updated), Some(new_rev.clone()));
    assert_eq!(head_rev(&dest), new_rev);
    assert_eq!(current_branch(&dest), "lua-packages-v1");
    assert!(dest.join("android/app/beta/metadata.jsonc").is_file());
}

#[test]
fn sync_git_branch_switches_branch_when_config_changes() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();
    write_branch_repos_conf(
        data_dir.path(),
        &fixture.uri(),
        "sync-git-branch = lua-packages-v1\n",
    );
    let dest = data_dir.path().join("repo/lua");
    sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(current_branch(&dest), "lua-packages-v1");

    // Switch to master (never fetched by the shallow branch clone).
    write_branch_repos_conf(
        data_dir.path(),
        &fixture.uri(),
        "sync-git-branch = master\n",
    );
    let switched = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(switched.changed_repos, vec!["lua".to_owned()]);
    assert_eq!(current_branch(&dest), "master");
    assert_eq!(head_rev(&dest), fixture.branch_rev("master"));
    assert!(dest.join("android/app/mainpkg/metadata.jsonc").is_file());
    assert!(!dest.join("android/app/alpha").exists());

    // Switch back to the previously checked-out local branch.
    write_branch_repos_conf(
        data_dir.path(),
        &fixture.uri(),
        "sync-git-branch = lua-packages-v1\n",
    );
    let back = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(back.changed_repos, vec!["lua".to_owned()]);
    assert_eq!(current_branch(&dest), "lua-packages-v1");
    assert_eq!(head_rev(&dest), fixture.branch_rev("lua-packages-v1"));
    assert!(dest.join("android/app/alpha/metadata.jsonc").is_file());

    // A checkout that started on the default branch can switch too.
    let other = tempfile::tempdir().unwrap();
    write_branch_repos_conf(other.path(), &fixture.uri(), "");
    let other_dest = other.path().join("repo/lua");
    sync_repositories(other.path(), None).unwrap();
    assert_eq!(current_branch(&other_dest), "master");
    write_branch_repos_conf(
        other.path(),
        &fixture.uri(),
        "sync-git-branch = lua-packages-v1\n",
    );
    sync_repositories(other.path(), None).unwrap();
    assert_eq!(current_branch(&other_dest), "lua-packages-v1");
    assert_eq!(head_rev(&other_dest), fixture.branch_rev("lua-packages-v1"));
}

#[test]
fn sync_without_sync_git_branch_uses_remote_default_branch() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();
    write_branch_repos_conf(data_dir.path(), &fixture.uri(), "");
    let dest = data_dir.path().join("repo/lua");

    let first = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(synced_post_rev(&first), Some(fixture.branch_rev("master")));
    assert_eq!(current_branch(&dest), "master");

    let new_rev = fixture.commit_file("master", "README.md", "master v2\n", "master v2");
    fixture.commit_package("lua-packages-v1", "android/app/gamma", None, "gamma");
    let second = sync_repositories(data_dir.path(), None).unwrap();
    assert_eq!(second.changed_repos, vec!["lua".to_owned()]);
    assert_eq!(head_rev(&dest), new_rev);
    assert_eq!(current_branch(&dest), "master");
    assert!(!dest.join("android/app/gamma").exists());
}

#[test]
fn sync_git_branch_missing_remote_branch_and_invalid_branch_fail() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();
    write_branch_repos_conf(
        data_dir.path(),
        &fixture.uri(),
        "sync-git-branch = does-not-exist\n",
    );
    let report = sync_repositories(data_dir.path(), None).unwrap();
    assert!(matches!(
        &report.repo_results[0].outcome,
        RepoSyncEntryStatus::Failed { code, .. } if code == CODE_SYNC_GIT_FAILED
    ));

    // Invalid branch names are rejected when repos.conf is parsed.
    write_branch_repos_conf(
        data_dir.path(),
        &fixture.uri(),
        "sync-git-branch = bad..name\n",
    );
    let err = sync_repositories(data_dir.path(), None).unwrap_err();
    assert!(err.to_string().contains("sync-git-branch"), "{err}");
}

#[test]
fn sync_git_branch_is_preserved_when_rewriting_repos_conf() {
    use getter_storage::text_state::ReposConfDocument;
    let content = "[lua]\nsync-type = git\nsync-uri = https://example.invalid/lua.git\nsync-git-branch = lua-packages-v1\n\n[other]\nlocation = /tmp/other\n";
    let mut doc = ReposConfDocument::parse("repos.conf", content).unwrap();
    assert_eq!(
        doc.section("lua").unwrap().sync_git_branch(),
        Some("lua-packages-v1")
    );
    assert_eq!(doc.to_text(), content);
    doc.set_attribute("lua", "priority", "5").unwrap();
    doc.set_attribute("other", "sync-git-branch", "release/v2")
        .unwrap();
    let text = doc.to_text();
    assert!(
        text.contains("sync-git-branch = lua-packages-v1\n"),
        "{text}"
    );
    assert!(text.contains("sync-git-branch = release/v2\n"), "{text}");
    let reparsed = ReposConfDocument::parse("repos.conf", &text).unwrap();
    assert_eq!(
        reparsed.section("other").unwrap().sync_git_branch(),
        Some("release/v2")
    );
    assert!(doc.set_attribute("lua", "sync-git-branch", "-bad").is_err());
}

fn rpc(data_dir: &Path, request: Value) -> Value {
    serde_json::from_str(&handle_json_rpc_at(data_dir, &request.to_string())).unwrap()
}

#[test]
fn json_rpc_repo_sync_accepts_branch_override_params() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();
    write_branch_repos_conf(data_dir.path(), &fixture.uri(), "");
    let dest = data_dir.path().join("repo/lua");

    let resp = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.sync", "params": { "repos": ["lua"], "sync_git_branch": "lua-packages-v1" } }),
    );
    assert_eq!(resp["result"]["repo_results"][0]["status"], "synced");
    assert_eq!(current_branch(&dest), "lua-packages-v1");

    let resp = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "repo.sync", "params": { "branch": "master" } }),
    );
    assert_eq!(resp["result"]["repo_results"][0]["status"], "synced");
    assert_eq!(current_branch(&dest), "master");

    let bad = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "repo.sync", "params": { "branch": "a..b" } }),
    );
    assert_eq!(bad["error"]["code"], -32602);

    let conflict = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "repo.sync", "params": { "branch": "master", "sync_git_branch": "lua-packages-v1" } }),
    );
    assert_eq!(conflict["error"]["code"], -32602);
    // Override does not rewrite repos.conf.
    let conf = fs::read_to_string(data_dir.path().join("etc/portage/repos.conf")).unwrap();
    assert!(!conf.contains("sync-git-branch"));
}

fn ids_of(result: &Value) -> Vec<(String, String)> {
    result["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["repo"].as_str().unwrap().to_owned(),
                p["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn json_rpc_repo_packages_lists_filters_and_orders_packages() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();
    let lua_dest = data_dir.path().join("repo/lua");
    write_repos_conf(
        data_dir.path(),
        &format!(
            "[main]\nsync-type = git\nsync-uri = {uri}\n\n[lua]\nsync-type = git\nsync-uri = {uri}\nsync-git-branch = lua-packages-v1\n",
            uri = fixture.uri()
        ),
    );
    sync_repositories(data_dir.path(), None).unwrap();

    fs::write(
        lua_dest.join("android/app/zeta/metadata.jsonc"),
        r#"{"type":"android:app","android":{"package_name":"zeta"},"display_name":"Zeta","platforms":["android","linux"]}"#,
    )
    .unwrap();
    fs::create_dir_all(lua_dest.join("android/app/broken")).unwrap();
    fs::write(
        lua_dest.join("android/app/broken/metadata.jsonc"),
        "{not json",
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc", lua_dest.join("android/app/escape")).unwrap();

    let all = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.packages" }),
    );
    assert_eq!(all["id"], 1);
    let result = &all["result"];
    let repos: Vec<&str> = result["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["repo"].as_str().unwrap())
        .collect();
    assert_eq!(repos, vec!["lua", "main"]);
    assert_eq!(result["repos"][0]["synced"], true);
    assert_eq!(result["repos"][0]["checked_out_branch"], "lua-packages-v1");
    assert_eq!(result["repos"][0]["sync_git_branch"], "lua-packages-v1");
    assert_eq!(
        result["repos"][0]["revision"],
        fixture.branch_rev("lua-packages-v1")
    );
    assert_eq!(result["repos"][0]["package_count"], 2);

    let ids = ids_of(result);
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    assert_eq!(
        ids,
        vec![
            ("lua".to_owned(), "android/app/alpha".to_owned()),
            ("lua".to_owned(), "android/app/zeta".to_owned()),
            ("main".to_owned(), "android/app/mainpkg".to_owned()),
        ]
    );

    let packages = result["packages"].as_array().unwrap();
    let zeta = packages
        .iter()
        .find(|p| p["repo"] == "lua" && p["id"] == "android/app/zeta")
        .unwrap();
    assert_eq!(zeta["display_name"], "Zeta");
    assert_eq!(zeta["kind"], "android");
    assert_eq!(zeta["name"], "app/zeta");
    assert_eq!(zeta["type"], "android:app");
    assert_eq!(zeta["platform_id"], "zeta");
    assert_eq!(zeta["platforms"], json!(["android", "linux"]));
    let alpha = packages
        .iter()
        .find(|p| p["repo"] == "lua" && p["id"] == "android/app/alpha")
        .unwrap();
    assert!(alpha.get("platforms").is_none());
    assert_eq!(alpha["display_name"], "android/app/alpha");

    assert_eq!(result["invalid_packages"].as_array().unwrap().len(), 1);
    assert_eq!(result["invalid_packages"][0]["repo"], "lua");
    assert_eq!(result["invalid_packages"][0]["path"], "android/app/broken");

    let again = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.packages", "params": {} }),
    );
    assert_eq!(again, all);

    let filtered = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "repo.packages", "params": { "repo": "main" } }),
    );
    let fres = &filtered["result"];
    assert_eq!(fres["repos"].as_array().unwrap().len(), 1);
    assert_eq!(fres["repos"][0]["repo"], "main");
    assert_eq!(fres["repos"][0]["package_count"], 1);
    assert_eq!(
        ids_of(fres),
        vec![("main".to_owned(), "android/app/mainpkg".to_owned())]
    );
    assert!(fres["invalid_packages"].as_array().unwrap().is_empty());

    let missing = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "repo.packages", "params": { "repo": "nope" } }),
    );
    assert_eq!(missing["error"]["code"], -32006);
    assert_eq!(
        missing["error"]["data"]["code"],
        "repo.packages.repo_not_found"
    );

    for bad in ["../main", "..", ".", "a/b"] {
        let resp = rpc(
            data_dir.path(),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "repo.packages", "params": { "repo": bad } }),
        );
        assert_eq!(resp["error"]["code"], -32602, "{bad}: {resp}");
    }
    let bad_type = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "repo.packages", "params": { "repo": ["main"] } }),
    );
    assert_eq!(bad_type["error"]["code"], -32602);
}

#[test]
fn json_rpc_repo_packages_reports_unsynced_and_empty_repositories() {
    let fixture = BranchFixture::new();
    let data_dir = tempfile::tempdir().unwrap();

    let empty = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.packages" }),
    );
    assert_eq!(empty["result"]["repos"], json!([]));
    assert_eq!(empty["result"]["packages"], json!([]));
    assert_eq!(empty["result"]["invalid_packages"], json!([]));

    write_branch_repos_conf(data_dir.path(), &fixture.uri(), "");
    let unsynced = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "repo.packages", "params": { "repo": "lua" } }),
    );
    assert_eq!(unsynced["result"]["repos"][0]["synced"], false);
    assert_eq!(unsynced["result"]["repos"][0]["package_count"], 0);
    assert_eq!(unsynced["result"]["packages"], json!([]));

    // Read-only: listing did not create the checkout.
    assert!(!data_dir.path().join("repo/lua").exists());
}

// ---------------------------------------------------------------------------
// packages-subdir
// ---------------------------------------------------------------------------

fn write_subdir_package(root: &Path, pkg: &str, display_name: &str) {
    let dir = root.join(pkg);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("metadata.jsonc"),
        format!(
            "{{ \"type\": \"android:app\", \"display_name\": \"{display_name}\", \"android\": {{ \"package_name\": \"{display_name}\" }} }}"
        ),
    )
    .unwrap();
    fs::write(
        dir.join("9999.lua"),
        "#!/bin/upa-lua v1\nreturn { version = \"1.0\" }\n",
    )
    .unwrap();
}

#[test]
fn packages_subdir_parses_validates_and_round_trips_repos_conf() {
    use getter_storage::text_state::repos_conf::validate_packages_subdir;
    use getter_storage::text_state::ReposConfDocument;

    let content = "[rules]\nlocation = /srv/rules\nsync-git-branch = lua-packages-v1\npackages-subdir = packages\n\n[nested]\npackages-subdir = vendor/lua/packages\n";
    let mut doc = ReposConfDocument::parse("repos.conf", content).unwrap();
    assert_eq!(
        doc.section("rules").unwrap().packages_subdir(),
        Some("packages")
    );
    assert_eq!(
        doc.section("nested").unwrap().packages_subdir(),
        Some("vendor/lua/packages")
    );
    assert_eq!(doc.to_text(), content);

    doc.set_attribute("nested", "priority", "5").unwrap();
    let text = doc.to_text();
    assert!(
        text.contains("packages-subdir = vendor/lua/packages\n"),
        "{text}"
    );
    let reparsed = ReposConfDocument::parse("repos.conf", &text).unwrap();
    assert_eq!(
        reparsed.section("nested").unwrap().packages_subdir(),
        Some("vendor/lua/packages")
    );
    doc.set_attribute("rules", "packages-subdir", "packages/android")
        .unwrap();
    assert_eq!(
        doc.section("rules").unwrap().packages_subdir(),
        Some("packages/android")
    );

    for ok in ["packages", "packages/android", "a.b/c-d_e"] {
        assert!(validate_packages_subdir(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "/packages",
        "../packages",
        "packages/..",
        "./packages",
        "packages/./x",
        "packages//x",
        "packages/",
        "C:packages",
        "c:/packages",
        "packages\\android",
        "pack\0ages",
    ] {
        assert!(
            validate_packages_subdir(bad).is_err(),
            "{bad:?} should be rejected"
        );
        if !bad.is_empty() {
            let conf = format!("[rules]\npackages-subdir = {bad}\n");
            let err = ReposConfDocument::parse("repos.conf", &conf).unwrap_err();
            assert!(
                err.to_string().contains("packages-subdir"),
                "{bad:?}: {err}"
            );
            let mut doc = ReposConfDocument::parse("repos.conf", "[rules]\n").unwrap();
            assert!(
                doc.set_attribute("rules", "packages-subdir", bad).is_err(),
                "{bad:?}"
            );
        }
    }
    // An empty value means unset.
    let doc = ReposConfDocument::parse("repos.conf", "[rules]\npackages-subdir =\n").unwrap();
    assert_eq!(doc.section("rules").unwrap().packages_subdir(), None);
}

#[test]
fn packages_subdir_moves_registered_repository_package_root() {
    use getter_core::repository::RepositoryPackageDirectoryLayout;
    use getter_operations::text_state_store::list_repositories;

    let data_dir = tempfile::tempdir().unwrap();
    let checkout = data_dir.path().join("checkouts/rules");
    write_subdir_package(&checkout.join("packages"), "android/github/app/one", "One");
    write_subdir_package(&checkout.join("packages"), "android/github/app/two", "Two");
    // A legacy tree beside `packages/` must not leak into discovery.
    fs::create_dir_all(checkout.join("rules")).unwrap();
    let plain = data_dir.path().join("checkouts/plain");
    write_subdir_package(&plain, "android/app/plain", "Plain");
    let default_loc = data_dir.path().join("repo/deflt");
    write_subdir_package(&default_loc.join("packages"), "android/app/three", "Three");

    write_repos_conf(
        data_dir.path(),
        &format!(
            "[rules]\nlocation = {}\npackages-subdir = packages\npriority = 10\n\n[plain]\nlocation = {}\n\n[deflt]\npackages-subdir = packages\n",
            checkout.display(),
            plain.display()
        ),
    );

    let repos = list_repositories(data_dir.path()).unwrap();
    let path_of = |alias: &str| {
        repos
            .iter()
            .find(|r| r.id.as_str() == alias)
            .unwrap()
            .path
            .clone()
            .unwrap()
    };
    assert_eq!(PathBuf::from(path_of("rules")), checkout.join("packages"));
    assert_eq!(PathBuf::from(path_of("plain")), plain);
    assert_eq!(
        PathBuf::from(path_of("deflt")),
        default_loc.join("packages")
    );

    let layout = RepositoryPackageDirectoryLayout::load(path_of("rules")).unwrap();
    let ids: Vec<String> = layout.packages.iter().map(|p| p.id.to_string()).collect();
    assert_eq!(
        ids,
        vec!["android/github/app/one", "android/github/app/two"]
    );
    assert!(layout.invalid_packages.is_empty());

    // Evaluation resolves the package through the registered repository and
    // finds repository `luaclass/` modules relative to the packages subdir.
    #[cfg(feature = "lua")]
    {
        fs::create_dir_all(checkout.join("packages/luaclass")).unwrap();
        fs::write(
            checkout.join("packages/luaclass/custom.lua"),
            "return { version = function() return \"7.7\" end }\n",
        )
        .unwrap();
        fs::write(
            checkout.join("packages/android/github/app/one/9999.lua"),
            "#!/bin/upa-lua v1\nlocal custom = require(\"luaclass.custom\")\nreturn { version = custom.version() }\n",
        )
        .unwrap();
        let layout = RepositoryPackageDirectoryLayout::load(path_of("rules")).unwrap();
        let pkg = layout
            .packages
            .iter()
            .find(|p| p.id.to_string() == "android/github/app/one")
            .unwrap();
        let metadata = layout.package_metadata(pkg).unwrap();
        let script = layout.unambiguous_version_script(pkg).unwrap();
        let eval = |pkg: &getter_core::repository::PackageDirectory| {
            getter_core::lua::evaluate_package_directory_script(
                &"rules".parse().unwrap(),
                pkg,
                &metadata,
                script,
            )
        };
        let resolved = eval(pkg).expect("repository luaclass under packages-subdir resolves");
        assert_eq!(resolved.id.to_string(), "android/github/app/one");
        // The same module placed at the checkout root is not visible: the
        // repository root for `luaclass/` is `<location>/<packages-subdir>`.
        fs::rename(
            checkout.join("packages/luaclass"),
            checkout.join("luaclass"),
        )
        .unwrap();
        assert!(
            eval(pkg).is_err(),
            "checkout-root luaclass must not be used"
        );
    }
}

#[test]
fn packages_subdir_symlink_escape_is_rejected_for_registered_repositories() {
    use getter_operations::text_state_store::list_repositories;

    let data_dir = tempfile::tempdir().unwrap();
    let outside = data_dir.path().join("outside");
    write_subdir_package(&outside, "android/app/leak", "Leak");
    let checkout = data_dir.path().join("checkouts/rules");
    fs::create_dir_all(&checkout).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, checkout.join("packages")).unwrap();
        write_repos_conf(
            data_dir.path(),
            &format!(
                "[rules]\nlocation = {}\npackages-subdir = packages\n",
                checkout.display()
            ),
        );
        let err = list_repositories(data_dir.path()).unwrap_err();
        assert!(err.to_string().contains("packages-subdir"), "{err}");
        assert!(err.to_string().contains("symlink"), "{err}");

        // Symlinked location itself is rejected too.
        let link = data_dir.path().join("checkouts/link");
        let real = data_dir.path().join("checkouts/real");
        write_subdir_package(&real.join("packages"), "android/app/x", "X");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write_repos_conf(
            data_dir.path(),
            &format!(
                "[rules]\nlocation = {}\npackages-subdir = packages\n",
                link.display()
            ),
        );
        let err = list_repositories(data_dir.path()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }
}

#[test]
fn json_rpc_repo_packages_honors_packages_subdir() {
    let data_dir = tempfile::tempdir().unwrap();
    let checkout = data_dir.path().join("repo/rules");
    write_subdir_package(&checkout.join("packages"), "android/github/app/one", "One");
    write_subdir_package(&checkout.join("packages"), "android/coolapk/two", "Two");
    fs::create_dir_all(checkout.join("packages/android/github/app/broken")).unwrap();
    fs::write(
        checkout.join("packages/android/github/app/broken/metadata.jsonc"),
        "{not json",
    )
    .unwrap();
    // Decoys at the checkout root must not be listed.
    write_subdir_package(&checkout, "android/app/decoy", "Decoy");
    let plain = data_dir.path().join("repo/plain");
    write_subdir_package(&plain, "android/app/plain", "Plain");

    write_repos_conf(
        data_dir.path(),
        &format!(
            "[rules]\nlocation = {}\npackages-subdir = packages\n\n[plain]\nlocation = {}\n",
            checkout.display(),
            plain.display()
        ),
    );
    let all = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.packages" }),
    );
    let result = &all["result"];
    assert_eq!(result["repos"][0]["repo"], "plain");
    assert!(
        result["repos"][0].get("packages_subdir").is_none(),
        "{result}"
    );
    assert_eq!(result["repos"][1]["repo"], "rules");
    assert_eq!(result["repos"][1]["packages_subdir"], "packages");
    assert_eq!(result["repos"][1]["location"], checkout.to_str().unwrap());
    assert_eq!(result["repos"][1]["package_count"], 2);
    let ids: Vec<(String, String)> = result["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["repo"].as_str().unwrap().to_owned(),
                p["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        ids,
        vec![
            ("plain".to_owned(), "android/app/plain".to_owned()),
            ("rules".to_owned(), "android/coolapk/two".to_owned()),
            ("rules".to_owned(), "android/github/app/one".to_owned()),
        ]
    );
    let invalid = result["invalid_packages"].as_array().unwrap();
    assert_eq!(invalid.len(), 1);
    assert_eq!(invalid[0]["path"], "android/github/app/broken");

    let filtered = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "repo.packages", "params": { "repo": "rules" } }),
    );
    assert_eq!(filtered["result"]["packages"].as_array().unwrap().len(), 2);
}

#[test]
fn json_rpc_repo_packages_rejects_packages_subdir_symlink_and_reports_invalid_config() {
    let data_dir = tempfile::tempdir().unwrap();
    let outside = data_dir.path().join("outside");
    write_subdir_package(&outside.join("android"), "app/leak", "Leak");
    let checkout = data_dir.path().join("repo/rules");
    fs::create_dir_all(checkout.join("vendor")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, checkout.join("packages")).unwrap();
        std::os::unix::fs::symlink(&outside, checkout.join("vendor/lua")).unwrap();
        for subdir in ["packages", "vendor/lua"] {
            write_repos_conf(
                data_dir.path(),
                &format!(
                    "[rules]\nlocation = {}\npackages-subdir = {subdir}\n",
                    checkout.display()
                ),
            );
            let all = rpc(
                data_dir.path(),
                json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.packages" }),
            );
            let entry = &all["result"]["repos"][0];
            assert!(
                entry["error"]
                    .as_str()
                    .unwrap()
                    .contains("repo.packages.unsafe_location"),
                "{subdir}: {all}"
            );
            assert!(
                all["result"]["packages"].as_array().unwrap().is_empty(),
                "{all}"
            );
        }
    }

    // Traversal in repos.conf is a config error for repo.packages.
    write_repos_conf(
        data_dir.path(),
        &format!(
            "[rules]\nlocation = {}\npackages-subdir = ../outside\n",
            checkout.display()
        ),
    );
    let all = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.packages" }),
    );
    assert_eq!(
        all["error"]["data"]["code"], "repo.packages.config_error",
        "{all}"
    );
    assert!(
        all["error"]["message"]
            .as_str()
            .unwrap()
            .contains("packages-subdir"),
        "{all}"
    );

    // Missing subdir directory is reported per repository.
    write_repos_conf(
        data_dir.path(),
        &format!(
            "[rules]\nlocation = {}\npackages-subdir = missing\n",
            checkout.display()
        ),
    );
    let all = rpc(
        data_dir.path(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "repo.packages" }),
    );
    assert!(
        all["result"]["repos"][0]["error"]
            .as_str()
            .unwrap()
            .contains("packages-subdir 'missing'"),
        "{all}"
    );
}
