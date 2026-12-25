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
