use getter_core::update::{check_updates_offline, UpdateCheckStatus, UpdateSelectionPolicy};
use getter_core::{PackageId, RepositoryId, RepositoryPriority, UpdateArtifact, UpdateCandidate};
use getter_storage::text_state::repos_conf::PrioritySource;
use getter_storage::text_state::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn pkg(id: &str) -> PackageId {
    id.parse().unwrap()
}

fn repo(id: &str) -> RepositoryId {
    id.parse().unwrap()
}

#[test]
fn repos_conf_parses_round_trips_and_preserves_comments() {
    let input = "\
# comments begin with #; no inline comments
[DEFAULT]
main-repo = official

[official]
location = /data/getter/repo/official
priority = 0
sync-type = git
sync-uri = https://example.invalid/getter-official.git#main
auto-sync = yes
x-custom = keep-me

[local]
location = /data/getter/repo/local
priority = 100
masters = official
auto-sync = no

# getter-autogen-target
[autogen]
location = /data/getter/repo/autogen
priority = -1
masters = official community
";

    let doc = ReposConfDocument::parse("repos.conf", input).unwrap();
    assert_eq!(doc.main_repo(), Some("official"));
    assert!(doc.contains_repo("official"));
    assert!(doc.contains_repo("local"));
    assert!(doc.contains_repo("autogen"));
    assert!(!doc.contains_repo("DEFAULT"));

    let official = doc.section("official").unwrap();
    assert_eq!(official.effective_priority(), RepositoryPriority::new(0));
    assert_eq!(official.sync_type(), Some("git"));
    // No inline comments: '#' stays part of the attribute value.
    assert_eq!(
        official.sync_uri(),
        Some("https://example.invalid/getter-official.git#main")
    );
    assert!(official.auto_sync());
    assert_eq!(
        official.attributes.get("x-custom").map(String::as_str),
        Some("keep-me")
    );

    let local = doc.section("local").unwrap();
    assert!(!local.auto_sync());
    assert_eq!(local.sync_type(), None);
    assert_eq!(local.masters(), vec!["official"]);

    let autogen = doc.section("autogen").unwrap();
    assert!(autogen.is_autogen_target);
    assert!(autogen.auto_sync()); // defaults to yes when unset
    assert_eq!(autogen.masters(), vec!["official", "community"]);
    assert_eq!(doc.autogen_target_alias(), "autogen");

    assert_eq!(doc.to_text(), input);
}

#[test]
fn t1_autogen_target_marker_and_independence_from_priority() {
    // No marker -> defaults to 'autogen', allowed even when it doesn't exist yet.
    let no_marker = "\
[official]
location = /repo/official
priority = 0
";
    let doc = ReposConfDocument::parse("repos.conf", no_marker).unwrap();
    assert_eq!(doc.autogen_target_alias(), "autogen");
    assert!(!doc.has_explicit_autogen_target());
    assert_eq!(doc.validate_autogen_target(|_| false).unwrap(), "autogen");

    // Explicit marker on default 'autogen' -> also allowed before directory exists.
    let default_marked = "\
# getter-autogen-target
[autogen]
location = /repo/autogen
priority = -1
";
    let doc = ReposConfDocument::parse("repos.conf", default_marked).unwrap();
    assert!(doc.has_explicit_autogen_target());
    assert_eq!(doc.validate_autogen_target(|_| false).unwrap(), "autogen");

    // Custom target independent of priority (lowest priority still selected).
    let custom_marked = "\
[official]
priority = 100

# getter-autogen-target
[my-gen]
priority = -50
";
    let doc = ReposConfDocument::parse("repos.conf", custom_marked).unwrap();
    assert_eq!(doc.autogen_target_alias(), "my-gen");
    let err = doc.validate_autogen_target(|_| false).unwrap_err();
    assert!(err.to_string().contains("must already exist"));
    assert_eq!(
        doc.validate_autogen_target(|alias| alias == "my-gen")
            .unwrap(),
        "my-gen"
    );

    // Marker above [DEFAULT] rejected.
    let bad_default = "# getter-autogen-target\n[DEFAULT]\nmain-repo = official\n";
    let err = ReposConfDocument::parse("repos.conf", bad_default).unwrap_err();
    assert!(err.to_string().contains("repos.conf:2"));

    // Marker separated by blank line rejected.
    let bad_gap = "# getter-autogen-target\n\n[autogen]\npriority = -1\n";
    let err = ReposConfDocument::parse("repos.conf", bad_gap).unwrap_err();
    assert!(err.to_string().contains("repos.conf:1"));

    // Duplicate markers within the same file rejected with line number.
    let dup = "# getter-autogen-target\n[a]\n# getter-autogen-target\n[b]\n";
    let err = ReposConfDocument::parse("repos.conf", dup).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("repos.conf:3"), "msg={msg}");
    assert!(
        msg.contains("multiple '# getter-autogen-target'"),
        "msg={msg}"
    );
}

#[test]
fn repos_conf_directory_stacking_skips_hidden_and_backup_files() {
    let dir = tempfile::tempdir().unwrap();
    let conf_dir = dir.path().join("repos.conf");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::write(
        conf_dir.join("01-base.conf"),
        "[official]\npriority = 0\nsync-type = git\n",
    )
    .unwrap();
    fs::write(
        conf_dir.join("02-override.conf"),
        "[official]\npriority = 20\n[extra]\npriority = 5\n",
    )
    .unwrap();
    fs::write(conf_dir.join(".hidden.conf"), "[hidden]\npriority = 999\n").unwrap();
    fs::write(
        conf_dir.join("03-backup.conf~"),
        "[backup]\npriority = 999\n",
    )
    .unwrap();

    let doc = ReposConfDocument::load(&conf_dir).unwrap();
    assert_eq!(
        doc.section("official").unwrap().effective_priority(),
        RepositoryPriority::new(20)
    );
    assert_eq!(doc.section("official").unwrap().sync_type(), Some("git"));
    assert!(doc.contains_repo("extra"));
    assert!(!doc.contains_repo("hidden"));
    assert!(!doc.contains_repo("backup"));
    assert!(doc.is_stacked());
    assert_eq!(doc.source_files().len(), 2);
}

#[test]
fn t1_repos_conf_cross_file_autogen_target_overrides_earlier_file() {
    let dir = tempfile::tempdir().unwrap();
    let conf_dir = dir.path().join("repos.conf");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::write(
        conf_dir.join("01-base.conf"),
        "# getter-autogen-target\n[first]\npriority = 10\n",
    )
    .unwrap();
    fs::write(
        conf_dir.join("02-override.conf"),
        "# getter-autogen-target\n[second]\npriority = -5\n",
    )
    .unwrap();

    let doc = ReposConfDocument::load(&conf_dir).unwrap();
    assert_eq!(doc.autogen_target_alias(), "second");
    assert!(doc.has_explicit_autogen_target());
    assert!(!doc.section("first").unwrap().is_autogen_target);
    assert!(doc.section("second").unwrap().is_autogen_target);

    // Same-file duplicate remains an error even inside repos.conf/.
    fs::write(
        conf_dir.join("03-bad.conf"),
        "# getter-autogen-target\n[a]\n# getter-autogen-target\n[b]\n",
    )
    .unwrap();
    let err = ReposConfDocument::load(&conf_dir).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("03-bad.conf:3"), "msg={msg}");
    assert!(
        msg.contains("multiple '# getter-autogen-target'"),
        "msg={msg}"
    );
}

#[test]
fn repos_conf_rejects_bad_priority_and_auto_sync_with_line_number() {
    let bad_prio = "[official]\npriority = nope\n";
    let err = ReposConfDocument::parse("etc/portage/repos.conf", bad_prio).unwrap_err();
    assert!(err.to_string().contains("etc/portage/repos.conf:2"));

    let bad_sync = "[official]\nauto-sync = maybe\n";
    let err = ReposConfDocument::parse("etc/portage/repos.conf", bad_sync).unwrap_err();
    assert!(err.to_string().contains("etc/portage/repos.conf:2"));

    let bad_hooks = "[DEFAULT]\nsync-hooks-only-on-change = true\n";
    let err = ReposConfDocument::parse("etc/portage/repos.conf", bad_hooks).unwrap_err();
    assert!(err.to_string().contains("etc/portage/repos.conf:2"));
    assert!(err.to_string().contains("sync-hooks-only-on-change"));
}

#[test]
fn repos_conf_sync_hooks_only_on_change_defaults_inherits_overrides_and_round_trips() {
    // Unset defaults to no (false).
    let unset = "[official]\nlocation = /data/repo/official\n";
    let doc = ReposConfDocument::parse("etc/portage/repos.conf", unset).unwrap();
    assert!(!doc.default_sync_hooks_only_on_change());
    assert!(!doc.effective_sync_hooks_only_on_change("official"));
    assert_eq!(
        doc.section("official")
            .unwrap()
            .explicit_sync_hooks_only_on_change(),
        None
    );

    // [DEFAULT] inheritance, case-insensitive yes/no, and per-repo override.
    let raw = "\
# comment preserved
[DEFAULT]
main-repo = official
sync-hooks-only-on-change = Yes

[official]
location = /data/repo/official
sync-uri = https://example.com/official.git

[mirror]
location = /data/repo/mirror
sync-hooks-only-on-change = NO
";
    let mut doc = ReposConfDocument::parse("etc/portage/repos.conf", raw).unwrap();
    assert!(doc.default_sync_hooks_only_on_change());
    assert!(doc.effective_sync_hooks_only_on_change("official"));
    assert!(!doc.effective_sync_hooks_only_on_change("mirror"));
    assert!(!doc.section("mirror").unwrap().sync_hooks_only_on_change());
    assert!(doc.effective_sync_hooks_only_on_change("unknown-repo"));
    assert_eq!(doc.to_text(), raw);

    // Updating via set_attribute validates and preserves formatting.
    doc.set_attribute("official", "sync-hooks-only-on-change", "no")
        .unwrap();
    assert!(!doc.effective_sync_hooks_only_on_change("official"));
    assert!(doc
        .set_attribute("official", "sync-hooks-only-on-change", "invalid")
        .is_err());

    // Directory stacking: later drop-in overrides [DEFAULT] and per-repo setting.
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("etc/portage/repos.conf");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("00-default.conf"),
        "[DEFAULT]\nsync-hooks-only-on-change = yes\n\n[official]\nlocation = /a\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("10-override.conf"),
        "[official]\nsync-hooks-only-on-change = no\n\n[extra]\nlocation = /b\n",
    )
    .unwrap();
    let stacked = ReposConfDocument::load(&dir).unwrap();
    assert!(stacked.default_sync_hooks_only_on_change());
    assert!(!stacked.effective_sync_hooks_only_on_change("official"));
    assert!(stacked.effective_sync_hooks_only_on_change("extra"));
}

#[test]
fn t15_priority_resolution_and_lexicographic_tie_break() {
    assert_eq!(
        default_priority_for_alias("local"),
        RepositoryPriority::new(100)
    );
    assert_eq!(
        default_priority_for_alias("autogen"),
        RepositoryPriority::new(-1)
    );
    assert_eq!(
        default_priority_for_alias("official"),
        RepositoryPriority::new(0)
    );
    assert_eq!(
        default_priority_for_alias("other"),
        RepositoryPriority::new(0)
    );

    // Explicit user beats SQL and records conflict when they disagree.
    let res = resolve_migration_priority(
        "official",
        Some(RepositoryPriority::new(10)),
        Some(RepositoryPriority::new(5)),
    );
    assert_eq!(res.priority, RepositoryPriority::new(10));
    assert_eq!(res.source, PrioritySource::ExplicitUser);
    assert_eq!(
        res.conflict,
        Some(PriorityConflict {
            alias: "official".into(),
            explicit_user: RepositoryPriority::new(10),
            sql: RepositoryPriority::new(5),
        })
    );

    // Matching user and SQL -> no conflict.
    let same = resolve_migration_priority(
        "official",
        Some(RepositoryPriority::new(5)),
        Some(RepositoryPriority::new(5)),
    );
    assert!(same.conflict.is_none());

    // SQL beats default.
    let from_sql = resolve_migration_priority("official", None, Some(RepositoryPriority::new(42)));
    assert_eq!(from_sql.priority, RepositoryPriority::new(42));
    assert_eq!(from_sql.source, PrioritySource::Sql);

    // Default fallback.
    let from_default = resolve_migration_priority("autogen", None, None);
    assert_eq!(from_default.priority, RepositoryPriority::new(-1));
    assert_eq!(from_default.source, PrioritySource::Default);

    // Higher wins; ties break lexicographically by alias.
    assert_eq!(
        resolve_repository_winner([
            ("official", RepositoryPriority::new(0)),
            ("local", RepositoryPriority::new(100)),
            ("autogen", RepositoryPriority::new(-1)),
        ]),
        Some("local")
    );
    assert_eq!(
        resolve_repository_winner([
            ("zebra", RepositoryPriority::new(10)),
            ("alpha", RepositoryPriority::new(10)),
            ("beta", RepositoryPriority::new(10)),
        ]),
        Some("alpha")
    );
}

#[test]
fn t4_t5_t12_atom_parsing_operators_slashes_repo_and_lossless_versions() {
    let p = Path::new("world");

    let cases = [
        (
            "android/app/org.fdroid.fdroid",
            VersionOp::None,
            "android/app/org.fdroid.fdroid",
            None,
            None,
        ),
        (
            "android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall",
            VersionOp::None,
            "android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall",
            None,
            None,
        ),
        (
            "=android/app/org.fdroid.fdroid-1.20.0",
            VersionOp::Equals,
            "android/app/org.fdroid.fdroid",
            Some("1.20.0"),
            None,
        ),
        (
            ">=android/app/org.fdroid.fdroid-1.20.0",
            VersionOp::GreaterOrEqual,
            "android/app/org.fdroid.fdroid",
            Some("1.20.0"),
            None,
        ),
        (
            "<=android/app/org.fdroid.fdroid-1.20.0",
            VersionOp::LessOrEqual,
            "android/app/org.fdroid.fdroid",
            Some("1.20.0"),
            None,
        ),
        (
            ">android/app/org.fdroid.fdroid-1.20.0",
            VersionOp::Greater,
            "android/app/org.fdroid.fdroid",
            Some("1.20.0"),
            None,
        ),
        (
            "<android/app/org.fdroid.fdroid-1.20.0",
            VersionOp::Less,
            "android/app/org.fdroid.fdroid",
            Some("1.20.0"),
            None,
        ),
        (
            "~android/app/org.fdroid.fdroid-1.20.0",
            VersionOp::Tilde,
            "android/app/org.fdroid.fdroid",
            Some("1.20.0"),
            None,
        ),
        (
            "=android/app/org.fdroid.fdroid-1.20*",
            VersionOp::EqualsPrefix,
            "android/app/org.fdroid.fdroid",
            Some("1.20"),
            None,
        ),
        (
            "android/com.example::official",
            VersionOp::None,
            "android/com.example",
            None,
            Some("official"),
        ),
        (
            "=android/app/org.fdroid.fdroid-v1.2.3_custom::local",
            VersionOp::Equals,
            "android/app/org.fdroid.fdroid",
            Some("v1.2.3_custom"),
            Some("local"),
        ),
        (
            "=generic/tool-nightly_abc",
            VersionOp::Equals,
            "generic/tool",
            Some("nightly_abc"),
            None,
        ),
    ];

    for (raw, op, expected_id, expected_ver, expected_repo) in cases {
        let atom = Atom::parse_at(p, 7, raw).unwrap();
        assert_eq!(atom.op, op, "raw={raw}");
        assert_eq!(atom.package_id.to_string(), expected_id, "raw={raw}");
        assert_eq!(atom.version.as_deref(), expected_ver, "raw={raw}");
        assert_eq!(
            atom.repository.as_ref().map(RepositoryId::as_str),
            expected_repo,
            "raw={raw}"
        );
        assert_eq!(atom.to_string(), raw, "round-trip failed for {raw}");
    }

    // Without operator, the whole token is treated as PackageId (including '-').
    let hyphen_pkg = Atom::parse_at(p, 1, "magisk/zygisk-next").unwrap();
    assert_eq!(hyphen_pkg.op, VersionOp::None);
    assert_eq!(hyphen_pkg.package_id.to_string(), "magisk/zygisk-next");
    assert_eq!(hyphen_pkg.version, None);

    // '~' matches exact version only until getter has revisions.
    let tilde = Atom::parse_at(p, 1, "~android/app/org.fdroid.fdroid-1.20.0").unwrap();
    assert!(tilde.matches(&pkg("android/app/org.fdroid.fdroid"), Some("1.20.0"), None));
    assert!(!tilde.matches(
        &pkg("android/app/org.fdroid.fdroid"),
        Some("1.20.0-r1"),
        None
    ));

    // '=*' prefix match.
    let prefix = Atom::parse_at(p, 1, "=android/app/org.fdroid.fdroid-1.20*").unwrap();
    assert!(prefix.matches(&pkg("android/app/org.fdroid.fdroid"), Some("1.20.0"), None));
    assert!(prefix.matches(&pkg("android/app/org.fdroid.fdroid"), Some("1.20.9"), None));
    assert!(!prefix.matches(&pkg("android/app/org.fdroid.fdroid"), Some("1.21.0"), None));
}

#[test]
fn t5_ambiguous_hyphen_split_lists_both_candidates_and_rejects() {
    let p = Path::new("package.mask");
    let err = Atom::parse_at(p, 3, "=android/foo-bar-1.0").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("package.mask:3"), "msg={msg}");
    assert!(msg.contains("ambiguous version split"), "msg={msg}");
    assert!(msg.contains("('android/foo', 'bar-1.0')"), "msg={msg}");
    assert!(msg.contains("('android/foo-bar', '1.0')"), "msg={msg}");

    let err2 = Atom::parse_at(p, 4, ">=android/app/foo-1.0-beta1").unwrap_err();
    let msg2 = err2.to_string();
    assert!(
        msg2.contains("('android/app/foo', '1.0-beta1')"),
        "msg={msg2}"
    );
    assert!(
        msg2.contains("('android/app/foo-1.0', 'beta1')"),
        "msg={msg2}"
    );
}

#[test]
fn t5_known_package_prefix_resolves_hyphenated_versions_without_guessing() {
    let p = Path::new("world");
    let foo = pkg("android/app/foo");
    let foo_10 = pkg("android/app/foo-1.0");
    let eselect = pkg("android/app-eselect/eselect-llvm");
    let other = pkg("android/app/other");

    // Known package strips exact '<package-id>-' prefix cleanly.
    let parsed =
        Atom::parse_at_with_known_packages(p, 1, ">=android/app/foo-1.0-beta1", [&foo, &other])
            .unwrap();
    assert_eq!(parsed.op, VersionOp::GreaterOrEqual);
    assert_eq!(parsed.package_id, foo);
    assert_eq!(parsed.version.as_deref(), Some("1.0-beta1"));

    // Duplicate entries in known_packages do not produce false ambiguity.
    let parsed_dup =
        Atom::parse_at_with_known_packages(p, 2, "=android/app/foo-nightly-abc-2026", [&foo, &foo])
            .unwrap();
    assert_eq!(parsed_dup.package_id, foo);
    assert_eq!(parsed_dup.version.as_deref(), Some("nightly-abc-2026"));

    // Multi-hyphen Gentoo-style package id resolves cleanly when known.
    let parsed_eselect = Atom::parse_at_with_known_packages(
        p,
        3,
        "=android/app-eselect/eselect-llvm-20220206::official",
        [&eselect],
    )
    .unwrap();
    assert_eq!(parsed_eselect.package_id, eselect);
    assert_eq!(parsed_eselect.version.as_deref(), Some("20220206"));
    assert_eq!(parsed_eselect.repository, Some(repo("official")));

    // Ambiguous ONLY when multiple distinct known packages match.
    let err =
        Atom::parse_at_with_known_packages(p, 4, ">=android/app/foo-1.0-beta1", [&foo, &foo_10])
            .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("world:4"), "msg={msg}");
    assert!(msg.contains("multiple known packages match"), "msg={msg}");
    assert!(
        msg.contains("('android/app/foo', '1.0-beta1')"),
        "msg={msg}"
    );
    assert!(
        msg.contains("('android/app/foo-1.0', 'beta1')"),
        "msg={msg}"
    );

    // When no known package matches, falls back to syntactic split rules.
    let fallback_err =
        Atom::parse_at_with_known_packages(p, 5, ">=android/app/foo-1.0-beta1", [&other])
            .unwrap_err();
    assert!(fallback_err.to_string().contains("ambiguous version split"));

    // Direct helper for known package directory entries.
    assert_eq!(
        Atom::strip_known_package_version(
            p,
            6,
            &eselect,
            "android/app-eselect/eselect-llvm-20220206"
        )
        .unwrap(),
        "20220206"
    );
    let strip_err =
        Atom::strip_known_package_version(p, 7, &eselect, "android/app-eselect/other-1.0")
            .unwrap_err();
    assert!(strip_err.to_string().contains("world:7"));
}

#[test]
fn atom_rejects_slots_blockers_use_deps_and_inline_comments() {
    let p = Path::new("world");

    for (line, bad, needle) in [
        (2, "android/app/org.fdroid.fdroid:0", "slot"),
        (3, "android/app/org.fdroid.fdroid:=", "slot"),
        (4, "android/app/org.fdroid.fdroid:0::official", "slot"),
        (5, "android/app/org.fdroid.fdroid::official:0", "slot"),
        (6, "!android/app/org.fdroid.fdroid", "blocker"),
        (7, "!!android/app/org.fdroid.fdroid", "blocker"),
        (8, "android/app/org.fdroid.fdroid[foo]", "USE-dependency"),
        (9, "android/app/org.fdroid.fdroid#comment", "inline '#'"),
        (
            10,
            ">=android/app/org.fdroid.fdroid-1.*",
            "only allowed with '='",
        ),
        (11, "android/app/org.fdroid.fdroid-1.*", "requires '='"),
        (12, "=android/app/org.fdroid.fdroid", "no valid"),
    ] {
        let err = Atom::parse_at(p, line, bad).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("world:{line}")),
            "raw={bad} msg={msg}"
        );
        assert!(msg.contains(needle), "raw={bad} msg={msg}");
    }
}

#[test]
fn t6_world_annotations_round_trip_and_edits() {
    let input = "\
# header comment separated by blank line

# tags: favorite, work
# note: store client; do not replace with a play build
# note: second line
# pin-version: 1.2
android/app/org.fdroid.fdroid

# opaque before duplicate
android/com.example::official
android/com.example::official

# tags: should-not-attach

android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall
";

    let mut world = WorldDocument::parse("world", input).unwrap();
    // Exact round-trip before modifications.
    assert_eq!(world.to_text(), input);

    let entries = world.entries();
    assert_eq!(entries.len(), 4);
    assert!(entries[0].is_favorite());
    assert_eq!(entries[0].tags(), &["favorite", "work"]);
    assert_eq!(
        entries[0].note_text().as_deref(),
        Some("store client; do not replace with a play build\nsecond line")
    );
    assert_eq!(entries[0].pin_version(), Some("1.2"));

    // Duplicates kept in order.
    assert_eq!(entries[1].atom.to_string(), "android/com.example::official");
    assert_eq!(entries[2].atom.to_string(), "android/com.example::official");

    // Header '# tags:' separated by blank line does NOT attach.
    assert!(entries[3].tags().is_empty());

    // Repository validation checks '::alias' against repos.conf.
    let repos = ReposConfDocument::parse("repos.conf", "[local]\npriority = 100\n").unwrap();
    let err = world.validate_repositories(&repos).unwrap_err();
    assert!(err.to_string().contains("world:10"));
    assert!(err.to_string().contains("::official"));

    let repos_ok = ReposConfDocument::parse("repos.conf", "[official]\npriority = 0\n").unwrap();
    world.validate_repositories(&repos_ok).unwrap();

    // Tag filter works.
    assert_eq!(world.filter_by_tag("favorite").len(), 1);
    assert_eq!(world.filter_by_tag("work").len(), 1);

    // Mutate entry 0 annotations and remove entry 1; opaque comments preserved.
    world.add_tag(0, "pinned-local").unwrap();
    world.remove_tag(0, "work").unwrap();
    world.set_pin_version(0, Some("v2.0-custom")).unwrap();
    world.remove_entry(1).unwrap();

    let out = world.to_text();
    assert!(out.contains("# header comment separated by blank line\n\n"));
    assert!(out.contains("# tags: favorite, pinned-local\n"));
    assert!(out.contains("# pin-version: v2.0-custom\n"));
    assert!(out.contains("# opaque before duplicate\nandroid/com.example::official\n"));
    assert!(out.contains("# tags: should-not-attach\n\nandroid/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall\n"));

    // Bad tag token errors with file and line number.
    let bad_tag = "# tags: bad_tag\nandroid/com.example\n";
    let err = WorldDocument::parse("var/lib/portage/world", bad_tag).unwrap_err();
    assert!(err.to_string().contains("var/lib/portage/world:1"));

    // Opaque comment breaks contiguous structured block attachment.
    let broken = "# tags: favorite\n# opaque break\nandroid/com.example\n";
    let w = WorldDocument::parse("world", broken).unwrap();
    assert!(w.entries()[0].tags().is_empty());
    assert_eq!(w.to_text(), broken);

    // Duplicate '# pin-version:' on the same atom errors.
    let dup_pin = "# pin-version: 1.0\n# pin-version: 2.0\nandroid/com.example\n";
    let err = WorldDocument::parse("world", dup_pin).unwrap_err();
    assert!(err.to_string().contains("world:2"));
}

#[test]
fn t6_world_sets_and_nested_sets_selection_and_cycle_detection() {
    let world = WorldDocument::parse("world", "android/com.root\n").unwrap();
    let world_sets_text = "# active sets\n@work\n";
    let world_sets = WorldSetsDocument::parse("world_sets", world_sets_text).unwrap();
    assert_eq!(world_sets.to_text(), world_sets_text);
    assert_eq!(world_sets.set_names(), vec!["work"]);

    let work_text = "\
# set-tags: office, core
# set-note: packages required for the office profile
# set-note: second line

# tags: favorite
android/com.example
@messaging
";
    let work = SetDocument::parse("sets/work", work_text).unwrap();
    assert_eq!(work.to_text(), work_text);
    assert_eq!(work.set_annotations.tags, vec!["office", "core"]);
    assert_eq!(
        work.set_annotations.note_text().as_deref(),
        Some("packages required for the office profile\nsecond line")
    );
    assert_eq!(work.atoms()[0].tags(), &["favorite"]);
    assert_eq!(work.nested_sets(), vec!["messaging"]);

    let messaging =
        SetDocument::parse("sets/messaging", "android/app/org.fdroid.fdroid\n").unwrap();
    let disabled = SetDocument::parse("sets/disabled", "android/com.disabled\n").unwrap();
    let autogen = SetDocument::parse("sets/autogen", "android/com.generated\n").unwrap();

    let mut sets = BTreeMap::new();
    sets.insert("work".into(), work);
    sets.insert("messaging".into(), messaging);
    sets.insert(DISABLED_SET_NAME.into(), disabled);
    sets.insert(AUTOGEN_SET_NAME.into(), autogen);

    let sel = resolve_world_selection(&world, &world_sets, &sets).unwrap();
    let ids: Vec<String> = sel.atoms.iter().map(|a| a.to_string()).collect();
    assert_eq!(
        ids,
        vec![
            "android/com.root",
            "android/com.example",
            "android/app/org.fdroid.fdroid",
        ]
    );
    assert!(!ids.contains(&"android/com.disabled".to_owned()));
    assert!(!ids.contains(&"android/com.generated".to_owned()));

    // Cycle detection.
    let mut cyclic = BTreeMap::new();
    cyclic.insert("a".into(), SetDocument::parse("sets/a", "@b\n").unwrap());
    cyclic.insert("b".into(), SetDocument::parse("sets/b", "@a\n").unwrap());
    let ws = WorldSetsDocument::parse("world_sets", "@a\n").unwrap();
    let err = resolve_world_selection(&world, &ws, &cyclic).unwrap_err();
    assert!(err.to_string().contains("cyclic set inclusion"));
}

#[test]
fn t7_pin_version_is_never_a_mask_and_only_overrides_baseline() {
    // World holds pin-version 1.2.
    let world = WorldDocument::parse(
        "world",
        "# pin-version: 1.2\nandroid/app/org.fdroid.fdroid\n",
    )
    .unwrap();
    let pin = world.entries()[0].pin_version().unwrap().to_owned();
    assert_eq!(pin, "1.2");

    // package.mask is empty; putting '# pin-version:' there is opaque and never a pin.
    let mask_text = "# pin-version: 9.9\n>=android/other-1.0\n";
    let mask_doc = AtomListDocument::parse("package.mask", mask_text).unwrap();
    let unmask_doc = AtomListDocument::empty("package.unmask");
    assert_eq!(mask_doc.to_text(), mask_text);
    let mask_state = PackageMaskState::from_documents(&mask_doc, &unmask_doc);
    assert!(!mask_state.is_masked(&pkg("android/app/org.fdroid.fdroid"), Some("1.3"), None));
    assert!(mask_state.is_masked(&pkg("android/other"), Some("1.0"), None));

    // Installed 1.0, pin 1.2, upstream 1.3 -> STILL reports update 1.3.
    let result = check_updates_offline(
        pkg("android/app/org.fdroid.fdroid"),
        Some("1.0".into()),
        vec![UpdateCandidate {
            version: "1.3".into(),
            version_code: None,
            changelog: None,
            channel: Some("stable".into()),
            source: None,
            artifacts: vec![UpdateArtifact {
                name: "app.apk".into(),
                url: "https://example.invalid/app.apk".into(),
                content_type: None,
                file_name: None,
                sha256: None,
                checksum_url: None,
                size: None,
                manual_only: false,
                source: None,
            }],
            install: None,
            depends: Vec::new(),
        }],
        UpdateSelectionPolicy {
            pin_version: Some(pin),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(result.status, UpdateCheckStatus::UpdateAvailable);
    assert_eq!(result.effective_local_version.as_deref(), Some("1.2"));
    assert_eq!(result.selected.unwrap().candidate.version, "1.3");
}

#[test]
fn t8_c5_accept_keywords_and_legacy_keywords_stacking() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir.path().join("package.keywords");
    let accept = dir.path().join("package.accept_keywords");

    fs::write(&legacy, "android/com.example ~beta\n").unwrap();
    let accept_text = "\
# ~beta and ~prerelease are separate; live is independent
android/com.example -~beta ~prerelease
android/app/org.fdroid.fdroid **
android/com.cleared -*
";
    fs::write(&accept, accept_text).unwrap();

    let stacked = AcceptKeywordsDocument::load_stack(&legacy, &accept).unwrap();
    let kw = stacked.evaluate(
        KeywordSet::default(),
        &pkg("android/com.example"),
        None,
        None,
    );
    assert!(kw.accepts(KeywordToken::Stable));
    assert!(!kw.accepts(KeywordToken::Beta)); // overridden by package.accept_keywords
    assert!(kw.accepts(KeywordToken::Prerelease)); // distinct from ~beta

    let any_kw = stacked.evaluate(
        KeywordSet::default(),
        &pkg("android/app/org.fdroid.fdroid"),
        None,
        None,
    );
    assert!(any_kw.accepts(KeywordToken::Beta));
    assert!(any_kw.accepts(KeywordToken::Prerelease));

    let cleared = stacked.evaluate(
        KeywordSet::default(),
        &pkg("android/com.cleared"),
        None,
        None,
    );
    assert!(!cleared.accepts(KeywordToken::Stable));

    // Round-trip of single file preserves comments verbatim.
    let single = AcceptKeywordsDocument::parse(&accept, accept_text).unwrap();
    assert_eq!(single.to_text(), accept_text);

    // 'live' / '~live' are rejected as independent channel, not keyword aliases.
    for bad in [
        "android/com.example live\n",
        "android/com.example ~live\n",
        "android/com.example -live\n",
    ] {
        let err = AcceptKeywordsDocument::parse("package.accept_keywords", bad).unwrap_err();
        assert!(
            err.to_string().contains("independent channel"),
            "bad={bad} err={err}"
        );
    }

    // Inline comment rejected.
    let err = AcceptKeywordsDocument::parse(
        "package.accept_keywords",
        "android/com.example ~beta # inline\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("inline '#'"));
}

#[test]
fn t9_t10_t11_mask_unmask_and_package_use() {
    let mask_text = "\
# hide 1.20.0 and newer
>=android/app/org.fdroid.fdroid-1.20.0
";
    let unmask_text = "\
# re-allow one version
=android/app/org.fdroid.fdroid-1.20.1
";
    let mask = AtomListDocument::parse("package.mask", mask_text).unwrap();
    let unmask = AtomListDocument::parse("package.unmask", unmask_text).unwrap();
    assert_eq!(mask.to_text(), mask_text);
    assert_eq!(unmask.to_text(), unmask_text);

    let state = PackageMaskState::from_documents(&mask, &unmask);
    assert!(!state.is_masked(&pkg("android/app/org.fdroid.fdroid"), Some("1.19.9"), None));
    assert!(state.is_masked(&pkg("android/app/org.fdroid.fdroid"), Some("1.20.0"), None));
    assert!(!state.is_masked(&pkg("android/app/org.fdroid.fdroid"), Some("1.20.1"), None));
    assert!(state.is_masked(&pkg("android/app/org.fdroid.fdroid"), Some("1.20.2"), None));

    // package.use grammar preserved, incremental override + '-*' clear.
    let use_text = "\
# no flag names are defined; the line shape is Portage's
android/com.example docs -examples
android/com.example -docs extra
";
    let use_doc = PackageUseDocument::parse("package.use", use_text).unwrap();
    assert_eq!(use_doc.to_text(), use_text);
    let flags = use_doc.evaluate(
        UseFlagSet::default(),
        &pkg("android/com.example"),
        None,
        None,
    );
    assert!(!flags.is_enabled("docs"));
    assert!(!flags.is_enabled("examples"));
    assert!(flags.is_enabled("extra"));

    // Inline comment rejected in package.use.
    let err =
        PackageUseDocument::parse("package.use", "android/com.example docs # bad\n").unwrap_err();
    assert!(err.to_string().contains("inline '#'"));
}

#[test]
fn layout_config_lock_and_atomic_write() {
    let dir = tempfile::tempdir().unwrap();
    let layout = TextStateLayout::new(dir.path());
    assert!(layout.repos_conf.ends_with("etc/portage/repos.conf"));
    assert!(layout.world.ends_with("var/lib/portage/world"));
    assert!(layout.world_sets.ends_with("var/lib/portage/world_sets"));
    assert!(layout.config_lock.ends_with("var/lib/portage/.config.lock"));
    assert!(layout.migrations_dir.ends_with("var/lib/getter/migrations"));
    assert!(layout.set_path("work").ends_with("etc/portage/sets/work"));

    {
        let _lock = ConfigLock::acquire(&layout.config_lock).unwrap();
        atomic_write(&layout.world, "android/com.example\n").unwrap();
    }
    let world = WorldDocument::load(&layout.world).unwrap();
    assert_eq!(world.entries().len(), 1);
    assert_eq!(world.entries()[0].atom.to_string(), "android/com.example");

    // Verify repo helper usage doesn't trigger unused warnings.
    assert_eq!(repo("official").as_str(), "official");
}

#[test]
fn package_env_parses_round_trips_stacks_dirs_and_validates() {
    let input = "\
# Early config env mappings
android/app/org.fdroid.fdroid fdroid custom/base
android/com.example ~prerelease-off

# Trailing comment preserved
";
    let doc = PackageEnvDocument::parse("package.env", input).unwrap();
    assert_eq!(doc.to_text(), input);
    assert_eq!(
        doc.matching_env_names(&pkg("android/app/org.fdroid.fdroid"), None, None),
        vec!["fdroid", "custom/base"]
    );
    assert_eq!(
        doc.matching_env_names(&pkg("android/com.example"), None, None),
        vec!["~prerelease-off"]
    );

    // Invalid lines rejected.
    let invalid_cases = [
        "android/com.example fdroid # inline comment\n",
        "android/com.example\n",
        "android/com.example fdroid.lua\n",
        "android/com.example foo:0\n",
        "android/com.example ../escape\n",
        "android/com.example /abs/path\n",
        "android/com.example .hidden\n",
        "android/com.example backup~\n",
    ];
    for case in invalid_cases {
        assert!(
            PackageEnvDocument::parse("package.env", case).is_err(),
            "expected error for package.env line: {case:?}"
        );
    }

    // Directory stacking in POSIX lexical order skipping '.' and '~' files.
    let dir = tempfile::tempdir().unwrap();
    let pe_dir = dir.path().join("package.env");
    fs::create_dir_all(&pe_dir).unwrap();
    fs::write(pe_dir.join("10-first"), "android/com.example first\n").unwrap();
    fs::write(pe_dir.join("20-second"), "android/com.example second\n").unwrap();
    fs::write(pe_dir.join(".ignored"), "android/com.example hidden\n").unwrap();
    fs::write(pe_dir.join("backup~"), "android/com.example backup\n").unwrap();

    let loaded = PackageEnvDocument::load(&pe_dir).unwrap();
    assert_eq!(
        loaded.matching_env_names(&pkg("android/com.example"), None, None),
        vec!["first", "second"]
    );

    // File + directory coexistence rejected by load_pair.
    let pe_file = dir.path().join("package.env.file");
    fs::write(&pe_file, "android/com.example solo\n").unwrap();
    let conflict = PackageEnvDocument::load_pair(&pe_file, &pe_dir).unwrap_err();
    assert!(conflict
        .to_string()
        .contains("keep only the file or the directory"));

    // Repository alias validation.
    let repos = ReposConfDocument::parse(
        "repos.conf",
        "[official]\nlocation = /repo/official\npriority = 0\n",
    )
    .unwrap();
    let with_missing_repo =
        PackageEnvDocument::parse("package.env", "android/com.example::missing fdroid\n").unwrap();
    assert!(with_missing_repo.validate_repositories(&repos).is_err());
    let with_valid_repo =
        PackageEnvDocument::parse("package.env", "android/com.example::official fdroid\n").unwrap();
    assert!(with_valid_repo.validate_repositories(&repos).is_ok());
}

#[test]
fn package_use_dir_stacking_tokens_and_load_pair_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let use_dir = dir.path().join("package.use");
    fs::create_dir_all(&use_dir).unwrap();
    fs::write(use_dir.join("10-base"), "android/com.example alpha beta\n").unwrap();
    fs::write(
        use_dir.join("20-override"),
        "android/com.example -beta gamma\n",
    )
    .unwrap();
    fs::write(use_dir.join(".skip"), "android/com.example nope\n").unwrap();
    fs::write(use_dir.join("old~"), "android/com.example old\n").unwrap();

    let doc = PackageUseDocument::load(&use_dir).unwrap();
    assert_eq!(
        doc.matching_action_tokens(&pkg("android/com.example"), None, None),
        vec!["alpha", "beta", "-beta", "gamma"]
    );

    let use_file = dir.path().join("package.use.file");
    fs::write(&use_file, "android/com.example solo\n").unwrap();
    assert!(PackageUseDocument::load_pair(&use_file, &use_dir).is_err());
}

#[test]
fn package_license_parses_round_trips_stacks_dirs_and_validates() {
    let input = "\
# Per-package license overrides
android/com.example -* @FREE Apache-2.0
android/com.other -GPL-2
";
    let doc = PackageLicenseDocument::parse("package.license", input).unwrap();
    assert_eq!(doc.to_text(), input);
    assert_eq!(
        doc.matching_action_tokens(&pkg("android/com.example"), None, None),
        vec!["-*", "@FREE", "Apache-2.0"]
    );

    // Invalid lines rejected.
    for bad in [
        "android/com.example MIT # inline\n",
        "android/com.example\n",
        "android/com.example @\n",
        "android/com.example bad/lic\n",
    ] {
        assert!(
            PackageLicenseDocument::parse("package.license", bad).is_err(),
            "expected error for package.license line: {bad:?}"
        );
    }

    // Directory stacking + ignores + load_pair conflict.
    let dir = tempfile::tempdir().unwrap();
    let lic_dir = dir.path().join("package.license");
    fs::create_dir_all(&lic_dir).unwrap();
    fs::write(lic_dir.join("10-base"), "android/com.example -* MIT\n").unwrap();
    fs::write(lic_dir.join("20-add"), "android/com.example Apache-2.0\n").unwrap();
    fs::write(lic_dir.join(".hidden"), "android/com.example *\n").unwrap();
    fs::write(lic_dir.join("bak~"), "android/com.example *\n").unwrap();

    let loaded = PackageLicenseDocument::load(&lic_dir).unwrap();
    assert_eq!(
        loaded.matching_action_tokens(&pkg("android/com.example"), None, None),
        vec!["-*", "MIT", "Apache-2.0"]
    );

    let lic_file = dir.path().join("package.license.file");
    fs::write(&lic_file, "android/com.example *\n").unwrap();
    assert!(PackageLicenseDocument::load_pair(&lic_file, &lic_dir).is_err());

    let repos = ReposConfDocument::parse(
        "repos.conf",
        "[official]\nlocation = /repo/official\npriority = 0\n",
    )
    .unwrap();
    let bad_repo =
        PackageLicenseDocument::parse("package.license", "android/com.example::nope MIT\n")
            .unwrap();
    assert!(bad_repo.validate_repositories(&repos).is_err());
}

#[test]
fn mirrors_parses_round_trips_stacks_dirs_validates_and_keeps_c2() {
    let input = "\
# Mirror groups
github https://ghproxy.example/ https://mirror.example/github/
custom https://files.example/distfiles
";
    let doc = MirrorsDocument::parse("mirrors", input).unwrap();
    assert_eq!(doc.to_text(), input);
    assert!(doc.has_group(GITHUB_MIRROR_GROUP));
    assert!(!doc.mirrors_replace_lua_url_rewriting());
    assert_eq!(
        doc.uris_for_group(GITHUB_MIRROR_GROUP),
        vec!["https://ghproxy.example/", "https://mirror.example/github/"]
    );

    // Invalid lines rejected.
    for bad in [
        "github https://a.example/ # inline\n",
        "github\n",
        "-bad https://a.example/\n",
        "github not-a-uri\n",
        "github javascript:alert(1)\n",
        "github https:///missing-host\n",
        "github file://\n",
    ] {
        assert!(
            MirrorsDocument::parse("mirrors", bad).is_err(),
            "expected error for mirrors line: {bad:?}"
        );
    }

    // Directory stacking, deduplication, ignores, and load_pair conflict.
    let dir = tempfile::tempdir().unwrap();
    let mirrors_dir = dir.path().join("mirrors");
    fs::create_dir_all(&mirrors_dir).unwrap();
    fs::write(
        mirrors_dir.join("10-base"),
        "github https://gh1.example/ https://gh2.example/\n",
    )
    .unwrap();
    fs::write(
        mirrors_dir.join("20-more"),
        "github https://gh2.example/ https://gh3.example/\nlocal file:///srv/distfiles\n",
    )
    .unwrap();
    fs::write(
        mirrors_dir.join(".ignored"),
        "github https://bad.example/\n",
    )
    .unwrap();
    fs::write(
        mirrors_dir.join("backup~"),
        "github https://bad2.example/\n",
    )
    .unwrap();

    let loaded = MirrorsDocument::load(&mirrors_dir).unwrap();
    assert_eq!(
        loaded.uris_for_group("github"),
        vec![
            "https://gh1.example/",
            "https://gh2.example/",
            "https://gh3.example/"
        ]
    );
    assert_eq!(
        loaded.uris_for_group("local"),
        vec!["file:///srv/distfiles"]
    );
    assert!(!loaded.mirrors_replace_lua_url_rewriting());

    let mirrors_file = dir.path().join("mirrors.file");
    fs::write(&mirrors_file, "github https://solo.example/\n").unwrap();
    assert!(MirrorsDocument::load_pair(&mirrors_file, &mirrors_dir).is_err());

    // TextStateLayout includes etc/portage/mirrors.
    let layout = TextStateLayout::new(dir.path());
    assert!(layout.mirrors.ends_with("etc/portage/mirrors"));
}
