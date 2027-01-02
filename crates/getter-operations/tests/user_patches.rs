use getter_core::PackageId;
use getter_operations::config::RuntimeDirectories;
use getter_operations::patches::{
    apply_unified_patch_str, apply_user_patches, discover_source_patch_files,
    discover_user_patch_files, discover_user_patch_files_raw, eapply_user,
    prepare_work_copy_with_user_patches, UserPatchError, UserPatchSource, WorkCopy,
};
use std::fs;
use std::path::{Path, PathBuf};

fn pkg_id(raw: &str) -> PackageId {
    raw.parse().unwrap()
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn discovers_patches_in_posix_byte_order_skips_dot_and_filters_extensions() {
    let dir = tempfile::tempdir().unwrap();
    let id = pkg_id("android/app/org.fdroid.fdroid");
    let patch_dir = dir
        .path()
        .join("etc/portage/patches/android/app/org.fdroid.fdroid");
    fs::create_dir_all(&patch_dir).unwrap();

    // Ignored entries
    write_file(&patch_dir.join(".00-disabled.patch"), "");
    write_file(&patch_dir.join(".hidden.diff"), "");
    write_file(&patch_dir.join(".patch"), "");
    write_file(&patch_dir.join("README.md"), "");
    write_file(&patch_dir.join("override.lua"), "");
    fs::create_dir_all(patch_dir.join("subdir.patch")).unwrap();

    // Valid entries in unsorted order
    write_file(&patch_dir.join("z-last.diff"), "");
    write_file(&patch_dir.join("A-upper.patch"), "");
    write_file(&patch_dir.join("10-second.diff"), "");
    write_file(&patch_dir.join("02-first.patch"), "");

    let entries = discover_user_patch_files(dir.path(), &id, None).unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.file_name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "02-first.patch",
            "10-second.diff",
            "A-upper.patch",
            "z-last.diff",
        ]
    );
    assert!(entries.iter().all(|e| e.source == UserPatchSource::Generic));
}

#[test]
fn version_specific_patch_overrides_matching_filename_only() {
    let dir = tempfile::tempdir().unwrap();
    let id = pkg_id("android/app/org.fdroid.fdroid");
    let generic_dir = dir
        .path()
        .join("etc/portage/patches/android/app/org.fdroid.fdroid");
    let version_dir = dir
        .path()
        .join("etc/portage/patches/android/app/org.fdroid.fdroid-1.2.3");

    write_file(&generic_dir.join("10-shared.patch"), "generic");
    write_file(&generic_dir.join("20-generic-only.diff"), "generic-only");
    write_file(&version_dir.join("10-shared.patch"), "versioned");
    write_file(&version_dir.join("30-version-only.patch"), "version-only");

    let entries = discover_user_patch_files(dir.path(), &id, Some("1.2.3")).unwrap();
    let summary: Vec<(&str, UserPatchSource, &Path)> = entries
        .iter()
        .map(|e| (e.file_name.as_str(), e.source, e.path.as_path()))
        .collect();

    assert_eq!(
        summary,
        vec![
            (
                "10-shared.patch",
                UserPatchSource::VersionSpecific,
                version_dir.join("10-shared.patch").as_path()
            ),
            (
                "20-generic-only.diff",
                UserPatchSource::Generic,
                generic_dir.join("20-generic-only.diff").as_path()
            ),
            (
                "30-version-only.patch",
                UserPatchSource::VersionSpecific,
                version_dir.join("30-version-only.patch").as_path()
            ),
        ]
    );
}

#[test]
fn source_patches_merge_in_byte_order_and_mask_without_affecting_definition_patches() {
    let dir = tempfile::tempdir().unwrap();
    let id = pkg_id("android/app/org.example");
    let root = dir.path().join("etc/portage/patches");
    let generic = root.join(id.to_string());
    let specific = root.join(format!("{id}-1"));
    write_file(&generic.join("definition.patch"), "definition");
    write_file(&specific.join("definition.patch"), "");
    write_file(&generic.join("source/z.diff"), "generic");
    write_file(&generic.join("source/A.patch"), "generic");
    write_file(&generic.join("source/masked.patch"), "generic");
    write_file(&generic.join("source/empty.diff"), "");
    write_file(&specific.join("source/masked.patch"), "");
    write_file(&specific.join("source/z.diff"), "specific");
    write_file(&specific.join("source/10.patch"), "specific");
    write_file(&specific.join("source/.hidden.patch"), "hidden");
    write_file(&specific.join("source/README"), "ignored");

    let entries = discover_source_patch_files(dir.path(), &id, "1").unwrap();
    assert_eq!(
        entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>(),
        [
            specific.join("source/10.patch"),
            generic.join("source/A.patch"),
            specific.join("source/z.diff"),
        ]
    );
    assert_eq!(entries[1].source, UserPatchSource::Generic);
    assert_eq!(entries[2].source, UserPatchSource::VersionSpecific);

    let definitions = discover_user_patch_files(dir.path(), &id, Some("1")).unwrap();
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].path, specific.join("definition.patch"));
}

#[cfg(unix)]
#[test]
fn source_patches_reject_symlinks_at_every_level() {
    let id = pkg_id("android/app/org.example");
    for package in [id.to_string(), format!("{id}-1")] {
        let patch = PathBuf::from("etc/portage/patches")
            .join(package)
            .join("source/x.patch");
        for component in patch.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            let dir = tempfile::tempdir().unwrap();
            let link = dir.path().join(component);
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(dir.path().join("missing"), &link).unwrap();
            let err = discover_source_patch_files(dir.path(), &id, "1").unwrap_err();
            assert!(matches!(err, UserPatchError::SymlinkNotAllowed { path, .. } if path == link));
        }
    }
}

#[test]
fn rejects_slots_traversal_nul_and_conflicts_in_patch_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let id = pkg_id("android/app/org.example");

    // Slot in version or raw package id
    let err = discover_user_patch_files(dir.path(), &id, Some("1.0:0")).unwrap_err();
    assert!(matches!(err, UserPatchError::InvalidPath { .. }));
    assert!(err.to_string().contains("slot"));

    let err =
        discover_user_patch_files_raw(dir.path(), "android/app/org.example:0", None).unwrap_err();
    assert!(matches!(err, UserPatchError::InvalidPath { .. }));
    assert!(err.to_string().contains("slot"));

    // Traversal, absolute path, backslash, NUL, drive prefix
    for bad_id in [
        "",
        "../evil",
        "android/../evil",
        "/etc/passwd",
        r"android\app\foo",
        "android/app/foo\0bar",
        "C:/evil",
    ] {
        let err = discover_user_patch_files_raw(dir.path(), bad_id, None).unwrap_err();
        assert!(
            matches!(err, UserPatchError::InvalidPath { .. }),
            "expected InvalidPath for package id {bad_id:?}, got {err:?}"
        );
    }

    for bad_ver in ["", "../bad", "1/2", r"1\2", "1.0\0", ".", ".."] {
        assert!(matches!(
            discover_source_patch_files(dir.path(), &id, bad_ver),
            Err(UserPatchError::InvalidPath { .. })
        ));
        let err = discover_user_patch_files(dir.path(), &id, Some(bad_ver)).unwrap_err();
        assert!(
            matches!(err, UserPatchError::InvalidPath { .. }),
            "expected InvalidPath for version {bad_ver:?}, got {err:?}"
        );
    }

    // File where patch directory is expected -> Conflict
    write_file(
        &dir.path()
            .join("etc/portage/patches/android/app/org.example"),
        "not a dir",
    );
    let err = discover_user_patch_files(dir.path(), &id, None).unwrap_err();
    assert!(matches!(err, UserPatchError::Conflict { .. }));
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_in_patch_dir_and_source_package_dir() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("outside.patch");
    write_file(&outside_file, "");

    let id = pkg_id("android/app/org.example");
    let patch_dir = dir
        .path()
        .join("etc/portage/patches/android/app/org.example");
    fs::create_dir_all(&patch_dir).unwrap();
    symlink(&outside_file, patch_dir.join("10-escape.patch")).unwrap();

    let err = discover_user_patch_files(dir.path(), &id, None).unwrap_err();
    assert!(matches!(err, UserPatchError::SymlinkNotAllowed { .. }));

    // Symlinked patch directory component
    let dir2 = tempfile::tempdir().unwrap();
    let base = dir2.path().join("etc/portage/patches/android/app");
    fs::create_dir_all(&base).unwrap();
    symlink(outside.path(), base.join("org.example")).unwrap();
    let err = discover_user_patch_files(dir2.path(), &id, None).unwrap_err();
    assert!(matches!(err, UserPatchError::SymlinkNotAllowed { .. }));

    // Leading-dot symlink patch file is ignored under U1
    let dir3 = tempfile::tempdir().unwrap();
    let pd3 = dir3
        .path()
        .join("etc/portage/patches/android/app/org.example");
    fs::create_dir_all(&pd3).unwrap();
    symlink(&outside_file, pd3.join(".ignored.patch")).unwrap();
    assert!(discover_user_patch_files(dir3.path(), &id, None)
        .unwrap()
        .is_empty());

    // Symlink inside source package directory rejected by WorkCopy::create
    let pkg_dir = dir.path().join("repo/android/app/org.example");
    write_file(&pkg_dir.join("9999.lua"), "return {}\n");
    symlink(&outside_file, pkg_dir.join("escape.lua")).unwrap();
    let tmpdir = dir.path().join("var/tmp");
    let err = WorkCopy::create(&pkg_dir, &tmpdir).unwrap_err();
    assert!(matches!(err, UserPatchError::SymlinkNotAllowed { .. }));
}

#[test]
fn work_copy_isolates_repo_and_cleans_up_on_drop_and_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let repo_pkg = dir.path().join("repo/android/app/org.fdroid.fdroid");
    let original_lua = "return fdroid.package {\n  endpoint_id = \"official\",\n}\n";
    let original_meta = "{\n  \"name\": \"F-Droid\"\n}\n";
    write_file(&repo_pkg.join("9999.lua"), original_lua);
    write_file(&repo_pkg.join("metadata.jsonc"), original_meta);

    let dirs = RuntimeDirectories {
        distdir: dir.path().join("var/cache/distfiles"),
        portage_tmpdir: dir.path().join("var/tmp"),
        portage_logdir: dir.path().join("var/log/portage"),
    };

    let patch_dir = dir
        .path()
        .join("etc/portage/patches/android/app/org.fdroid.fdroid");
    write_file(
        &patch_dir.join("10-mirror.patch"),
        concat!(
            "--- a/9999.lua\n",
            "+++ b/9999.lua\n",
            "@@ -1,3 +1,3 @@\n",
            " return fdroid.package {\n",
            "-  endpoint_id = \"official\",\n",
            "+  endpoint_id = \"mirror\",\n",
            " }\n",
        ),
    );

    let work_path: PathBuf;
    {
        let work = WorkCopy::create_from_runtime_dirs(&repo_pkg, &dirs).unwrap();
        work_path = work.path().to_path_buf();
        assert!(work_path.starts_with(&dirs.portage_tmpdir));
        assert!(work_path.is_dir());

        let report = eapply_user(
            dir.path(),
            &pkg_id("android/app/org.fdroid.fdroid"),
            None,
            work.path(),
        )
        .unwrap();
        assert_eq!(report.applied.len(), 1);
        assert_eq!(report.applied[0].modified_files, vec!["9999.lua"]);

        let patched = fs::read_to_string(work.path().join("9999.lua")).unwrap();
        assert!(patched.contains("endpoint_id = \"mirror\""));
        assert_eq!(
            fs::read_to_string(work.path().join("metadata.jsonc")).unwrap(),
            original_meta
        );
        // Repo tree must stay untouched even while work copy is live.
        assert_eq!(
            fs::read_to_string(repo_pkg.join("9999.lua")).unwrap(),
            original_lua
        );
    }

    // Automatically removed on Drop.
    assert!(!work_path.exists());
    // Still untouched after Drop.
    assert_eq!(
        fs::read_to_string(repo_pkg.join("9999.lua")).unwrap(),
        original_lua
    );

    // Explicit cleanup() also removes directory.
    let work2 = WorkCopy::create_from_runtime_dirs(&repo_pkg, &dirs).unwrap();
    let work2_path = work2.path().to_path_buf();
    assert!(work2_path.exists());
    work2.cleanup().unwrap();
    assert!(!work2_path.exists());
}

#[test]
fn prepare_work_copy_applies_override_and_discards_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let id = pkg_id("android/app/org.example");
    let repo_pkg = dir.path().join("repo/android/app/org.example");
    let tmpdir = dir.path().join("var/tmp");
    write_file(&repo_pkg.join("9999.lua"), "line1\nline2\nline3\n");

    let generic_dir = dir
        .path()
        .join("etc/portage/patches/android/app/org.example");
    let version_dir = dir
        .path()
        .join("etc/portage/patches/android/app/org.example-2.0.0");

    // Generic patch changes line1 -> generic
    write_file(
        &generic_dir.join("10-first.patch"),
        concat!(
            "--- a/9999.lua\n",
            "+++ b/9999.lua\n",
            "@@ -1,2 +1,2 @@\n",
            "-line1\n",
            "+generic\n",
            " line2\n",
        ),
    );
    // Version-specific same name overrides line1 -> versioned
    write_file(
        &version_dir.join("10-first.patch"),
        concat!(
            "--- a/9999.lua\n",
            "+++ b/9999.lua\n",
            "@@ -1,2 +1,2 @@\n",
            "-line1\n",
            "+versioned\n",
            " line2\n",
        ),
    );
    // Generic second patch still runs after override
    write_file(
        &generic_dir.join("20-second.diff"),
        concat!(
            "--- old/9999.lua\t2026-12-25 12:00:00 +0800\n",
            "+++ new/9999.lua\t2026-12-25 12:01:00 +0800\n",
            "@@ -2,2 +2,2 @@\n",
            " line2\n",
            "-line3\n",
            "+tail\n",
        ),
    );

    let (work, report) =
        prepare_work_copy_with_user_patches(dir.path(), &id, Some("2.0.0"), &repo_pkg, &tmpdir)
            .unwrap();
    assert_eq!(report.applied.len(), 2);
    assert_eq!(
        fs::read_to_string(work.path().join("9999.lua")).unwrap(),
        "versioned\nline2\ntail\n"
    );
    drop(work);

    // Add a broken third patch -> must fail and leave no temp dir behind.
    write_file(
        &generic_dir.join("30-broken.patch"),
        concat!(
            "--- a/9999.lua\n",
            "+++ b/9999.lua\n",
            "@@ -1,1 +1,1 @@\n",
            "-does_not_match\n",
            "+boom\n",
        ),
    );
    let err =
        prepare_work_copy_with_user_patches(dir.path(), &id, Some("2.0.0"), &repo_pkg, &tmpdir)
            .unwrap_err();
    assert!(matches!(err, UserPatchError::HunkMismatch(_)));
    let remaining: Vec<_> = fs::read_dir(&tmpdir).unwrap().collect();
    assert!(remaining.is_empty(), "temp dir leaked: {remaining:?}");
}

#[test]
fn applies_multi_hunk_lua_comments_and_multi_file_create_modify_delete() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        &dir.path().join("9999.lua"),
        "-- header comment\nalpha\nbeta\ngamma\ndelta\nepsilon\n",
    );
    write_file(&dir.path().join("metadata.jsonc"), "{\n  \"a\": 1\n}\n");
    write_file(&dir.path().join("obsolete.lua"), "return nil\n");

    let patch = "\
diff --git a/9999.lua b/9999.lua
index 1111111..2222222 100644
--- a/9999.lua
+++ b/9999.lua
@@ -1,2 +1,2 @@ section
--- header comment
+-- updated comment
 alpha
@@ -4,3 +4,4 @@
 gamma
-delta
+DELTA
+DELTA2
 epsilon
diff --git a/metadata.jsonc b/metadata.jsonc
--- a/metadata.jsonc
+++ b/metadata.jsonc
@@ -1,3 +1,3 @@
 {
-  \"a\": 1
+  \"a\": 2
 }
diff --git a/sub/helper.lua b/sub/helper.lua
new file mode 100644
--- /dev/null
+++ b/sub/helper.lua
@@ -0,0 +1,2 @@
+local M = {}
+return M
diff --git a/obsolete.lua b/obsolete.lua
deleted file mode 100644
--- a/obsolete.lua
+++ /dev/null
@@ -1,1 +0,0 @@
-return nil
";

    let applied = apply_unified_patch_str(dir.path(), Path::new("multi.patch"), patch).unwrap();
    assert_eq!(applied.created_files, vec!["sub/helper.lua"]);
    assert_eq!(applied.modified_files, vec!["9999.lua", "metadata.jsonc"]);
    assert_eq!(applied.deleted_files, vec!["obsolete.lua"]);

    assert_eq!(
        fs::read_to_string(dir.path().join("9999.lua")).unwrap(),
        "-- updated comment\nalpha\nbeta\ngamma\nDELTA\nDELTA2\nepsilon\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("metadata.jsonc")).unwrap(),
        "{\n  \"a\": 2\n}\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("sub/helper.lua")).unwrap(),
        "local M = {}\nreturn M\n"
    );
    assert!(!dir.path().join("obsolete.lua").exists());
}

#[test]
fn handles_empty_file_create_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let create_patch = "--- /dev/null\n+++ b/empty.lua\n@@ -0,0 +0,0 @@\n";
    apply_unified_patch_str(dir.path(), Path::new("create.patch"), create_patch).unwrap();
    assert_eq!(fs::read(dir.path().join("empty.lua")).unwrap(), b"");

    let delete_patch = "--- a/empty.lua\n+++ /dev/null\n@@ -0,0 +0,0 @@\n";
    apply_unified_patch_str(dir.path(), Path::new("delete.patch"), delete_patch).unwrap();
    assert!(!dir.path().join("empty.lua").exists());
}

#[test]
fn handles_no_trailing_newline_markers_strictly() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("no_nl.lua"), "a\nb");

    // Add trailing newline
    let add_nl = "\
--- a/no_nl.lua
+++ b/no_nl.lua
@@ -1,2 +1,2 @@
 a
-b
\\ No newline at end of file
+b
";
    apply_unified_patch_str(dir.path(), Path::new("add-nl.patch"), add_nl).unwrap();
    assert_eq!(
        fs::read_to_string(dir.path().join("no_nl.lua")).unwrap(),
        "a\nb\n"
    );

    // Remove trailing newline
    let rm_nl = "\
--- a/no_nl.lua
+++ b/no_nl.lua
@@ -1,2 +1,2 @@
 a
-b
+c
\\ No newline at end of file
";
    apply_unified_patch_str(dir.path(), Path::new("rm-nl.patch"), rm_nl).unwrap();
    assert_eq!(
        fs::read_to_string(dir.path().join("no_nl.lua")).unwrap(),
        "a\nc"
    );

    // Omitting "\ No newline at end of file" when target lacks trailing newline must fail
    let missing_marker = "\
--- a/no_nl.lua
+++ b/no_nl.lua
@@ -1,2 +1,2 @@
 a
-c
+d
";
    let err =
        apply_unified_patch_str(dir.path(), Path::new("bad-nl.patch"), missing_marker).unwrap_err();
    assert!(matches!(err, UserPatchError::HunkMismatch(_)));

    // Create file without trailing newline
    let create_no_nl = "\
--- /dev/null
+++ b/created.lua
@@ -0,0 +1,1 @@
+return {}
\\ No newline at end of file
";
    apply_unified_patch_str(dir.path(), Path::new("c.patch"), create_no_nl).unwrap();
    assert_eq!(
        fs::read_to_string(dir.path().join("created.lua")).unwrap(),
        "return {}"
    );
}

#[test]
fn hunk_mismatch_reports_diagnostics_and_does_not_partially_apply_multi_file_patch() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("first.lua"), "ok\n");
    write_file(
        &dir.path().join("second.lua"),
        "line1\nactual_line\nline3\n",
    );

    let patch = "\
--- a/first.lua
+++ b/first.lua
@@ -1,1 +1,1 @@
-ok
+changed
--- a/second.lua
+++ b/second.lua
@@ -1,3 +1,3 @@
 line1
-wrong_line
+fixed
 line3
";

    let err = apply_unified_patch_str(dir.path(), Path::new("partial.patch"), patch).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("partial.patch"), "missing patch path: {msg}");
    assert!(msg.contains("second.lua"), "missing target path: {msg}");
    assert!(msg.contains("hunk #1"), "missing hunk index: {msg}");
    assert!(msg.contains("@@ -1,3 +1,3 @@"), "missing header: {msg}");
    assert!(msg.contains("target line 2"), "missing target line: {msg}");
    assert!(msg.contains("wrong_line"), "missing expected line: {msg}");
    assert!(msg.contains("actual_line"), "missing actual line: {msg}");

    // First file must remain completely untouched because staging failed on second file.
    assert_eq!(
        fs::read_to_string(dir.path().join("first.lua")).unwrap(),
        "ok\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("second.lua")).unwrap(),
        "line1\nactual_line\nline3\n"
    );
}

#[test]
fn rejects_p1_escapes_absolute_paths_drive_letters_and_backslashes() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("9999.lua"), "hello\n");

    let cases = [
        (
            "escape-prefix",
            "--- ../evil.lua\n+++ ../evil.lua\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "escape-target",
            "--- a/../evil.lua\n+++ b/../evil.lua\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "escape-deep",
            "--- a/sub/../../evil.lua\n+++ b/sub/../../evil.lua\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "abs-path",
            "--- /etc/passwd\n+++ /etc/passwd\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "double-slash",
            "--- //etc/passwd\n+++ //etc/passwd\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "no-p1-prefix",
            "--- 9999.lua\n+++ 9999.lua\n@@ -1,1 +1,1 @@\n-hello\n+world\n",
        ),
        (
            "drive-raw",
            "--- C:/evil.lua\n+++ C:/evil.lua\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "drive-after-p1",
            "--- a/C:/evil.lua\n+++ b/C:/evil.lua\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "backslash",
            "--- a\\..\\evil.lua\n+++ b\\..\\evil.lua\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
        (
            "dot-segment",
            "--- a/./9999.lua\n+++ b/./9999.lua\n@@ -1,1 +1,1 @@\n-hello\n+world\n",
        ),
        (
            "dir-trailing-slash",
            "--- a/sub/\n+++ b/sub/\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        ),
    ];

    for (name, patch) in cases {
        let err = apply_unified_patch_str(dir.path(), Path::new(name), patch).unwrap_err();
        assert!(
            matches!(err, UserPatchError::InvalidPath { .. }),
            "case '{name}' expected InvalidPath, got {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_inside_work_copy_during_patch_application() {
    use std::os::unix::fs::symlink;

    let work = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim.lua");
    write_file(&victim, "original\n");

    // Target file itself is a symlink
    symlink(&victim, work.path().join("link.lua")).unwrap();
    let patch_file = "\
--- a/link.lua
+++ b/link.lua
@@ -1,1 +1,1 @@
-original
+pwned
";
    let err =
        apply_unified_patch_str(work.path(), Path::new("sym1.patch"), patch_file).unwrap_err();
    assert!(matches!(err, UserPatchError::SymlinkNotAllowed { .. }));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "original\n");

    // Intermediate directory is a symlink
    symlink(outside.path(), work.path().join("symdir")).unwrap();
    let patch_dir = "\
--- /dev/null
+++ b/symdir/new.lua
@@ -0,0 +1,1 @@
+pwned
";
    let err = apply_unified_patch_str(work.path(), Path::new("sym2.patch"), patch_dir).unwrap_err();
    assert!(matches!(err, UserPatchError::SymlinkNotAllowed { .. }));
    assert!(!outside.path().join("new.lua").exists());
}

#[test]
fn rejects_nul_binary_rename_empty_and_malformed_patches() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("9999.lua"), "hello\n");

    // NUL byte
    let err = apply_unified_patch_str(dir.path(), Path::new("nul.patch"), "--- a/9999.lua\0")
        .unwrap_err();
    assert!(matches!(err, UserPatchError::BinaryPatch { .. }));

    // GIT binary patch
    let git_bin = "diff --git a/img.png b/img.png\nGIT binary patch\nliteral 1\n";
    let err = apply_unified_patch_str(dir.path(), Path::new("bin1.patch"), git_bin).unwrap_err();
    assert!(matches!(err, UserPatchError::BinaryPatch { .. }));

    // Binary files differ
    let bin_diff = "Binary files a/img.png and b/img.png differ\n";
    let err = apply_unified_patch_str(dir.path(), Path::new("bin2.patch"), bin_diff).unwrap_err();
    assert!(matches!(err, UserPatchError::BinaryPatch { .. }));

    // Git rename
    let rename = "diff --git a/old.lua b/new.lua\nrename from old.lua\nrename to new.lua\n";
    let err = apply_unified_patch_str(dir.path(), Path::new("rename.patch"), rename).unwrap_err();
    assert!(matches!(err, UserPatchError::Unsupported { .. }));

    // Empty / whitespace / header-only / truncated / garbage
    for (name, patch) in [
        ("empty.patch", ""),
        ("ws.patch", "   \n\t\n"),
        ("no-hunk.patch", "--- a/9999.lua\n+++ b/9999.lua\n"),
        (
            "truncated.patch",
            "--- a/9999.lua\n+++ b/9999.lua\n@@ -1,2 +1,2 @@\n-hello\n",
        ),
        ("garbage.patch", "just some random text\nnot a patch\n"),
    ] {
        let err = apply_unified_patch_str(dir.path(), Path::new(name), patch).unwrap_err();
        assert!(
            matches!(err, UserPatchError::InvalidPatch { .. }),
            "case '{name}' expected InvalidPatch, got {err:?}"
        );
    }
}

#[test]
fn crlf_patch_preserves_unix_newlines_and_lf_patch_rejects_crlf_target() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("unix.lua"), "line1\nline2\n");
    write_file(&dir.path().join("crlf.lua"), "line1\r\nline2\r\n");

    let crlf_patch =
        "--- a/unix.lua\r\n+++ b/unix.lua\r\n@@ -1,2 +1,2 @@\r\n line1\r\n-line2\r\n+line2_new\r\n";
    apply_unified_patch_str(dir.path(), Path::new("crlf.patch"), crlf_patch).unwrap();
    assert_eq!(
        fs::read_to_string(dir.path().join("unix.lua")).unwrap(),
        "line1\nline2_new\n"
    );

    let lf_patch = "--- a/crlf.lua\n+++ b/crlf.lua\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2_new\n";
    let err = apply_unified_patch_str(dir.path(), Path::new("lf.patch"), lf_patch).unwrap_err();
    assert!(matches!(err, UserPatchError::HunkMismatch(_)));
    assert_eq!(
        fs::read_to_string(dir.path().join("crlf.lua")).unwrap(),
        "line1\r\nline2\r\n"
    );
}

#[test]
fn apply_user_patches_is_noop_when_no_patches_exist() {
    let dir = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    write_file(&work.path().join("9999.lua"), "untouched\n");

    let report = apply_user_patches(
        dir.path(),
        &pkg_id("android/app/org.example"),
        Some("1.0.0"),
        work.path(),
    )
    .unwrap();
    assert!(report.applied.is_empty());
    assert_eq!(
        fs::read_to_string(work.path().join("9999.lua")).unwrap(),
        "untouched\n"
    );
}
