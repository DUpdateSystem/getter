//! Integration tests for `getter_operations::config_format` (Slice 1 of `config-ui.md`).
//!
//! Runs purely in Rust without `lua`/`mlua` or external `stylua`/`make` toolchains.

use getter_operations::config_format::{
    classify_directory_mode, classify_file, classify_lua_config, classify_portage_lines,
    format_lua, format_portage_lines, is_dot_prefixed_filename, sha256_hex,
    validate_and_format_for_save, ConfigFileKind, ConfigMode, DiagnosticSeverity,
    CONFIG_INVALID_CODE,
};
use getter_operations::hooks::scan_hook_source;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn u8_formatting_rules_and_idempotency() {
    let input = concat!(
        "-- header comment\r\n",
        "local x = require 'foo.bar'\r\n",
        "local y = helper { a = 'b' }\r\n",
        "local escaped = 'it has \"quotes\" inside'\r\n",
        "local single = { 'a', 'b', 'c' }\r\n",
        "local multi = {\r\n",
        "\t    'alpha',\r\n",
        "\t    'beta'\r\n",
        "}\r\n",
        "if x then\r\n",
        "    return y\r\n",
        "end\r\n",
    );

    let formatted = format_lua(input).expect("format should succeed");
    assert!(
        !formatted.contains("\r"),
        "output must use LF newlines only"
    );
    assert!(formatted.contains("-- header comment\n"));
    assert!(formatted.contains("local x = require(\"foo.bar\")\n"));
    assert!(formatted.contains("local y = helper({ a = \"b\" })\n"));
    assert!(
        formatted.contains(r#"local escaped = "it has \"quotes\" inside""#),
        "ForceDouble must escape quotes instead of switching to single quotes: {formatted}"
    );
    assert!(
        formatted.contains("local single = { \"a\", \"b\", \"c\" }\n"),
        "single-line table must not get a trailing comma: {formatted}"
    );
    assert!(
        formatted.contains("local multi = {\n  \"alpha\",\n  \"beta\",\n}\n"),
        "multiline table must use 2-space indent and trailing comma: {formatted}"
    );
    assert!(formatted.contains("if x then\n  return y\nend\n"));

    // Idempotent.
    let second = format_lua(&formatted).expect("second format should succeed");
    assert_eq!(second, formatted);
}

#[test]
fn u8_column_width_100_wraps_long_table() {
    let line = format!(
        "GENTOO_MIRRORS = {{ \"{}\", \"{}\" }}\n",
        "https://mirror-one.example.com/distfiles/path/to/archive",
        "https://mirror-two.example.com/distfiles/path/to/archive",
    );
    assert!(line.len() > 100);
    let formatted = format_lua(&line).expect("format should succeed");
    assert!(
        formatted.contains("\n  \"https://mirror-one.example.com"),
        "expected wrap at column_width = 100: {formatted}"
    );
    assert!(
        formatted.contains(",\n}"),
        "wrapped multiline table must end with trailing comma: {formatted}"
    );
}

#[test]
fn luajit_syntax_parses_and_syntax_errors_have_line_and_column() {
    let luajit = "local n = 1LL\ngoto done\n::done::\n";
    let formatted = format_lua(luajit).expect("LuaJIT syntax should parse cleanly");
    assert!(formatted.contains("1LL"));
    assert!(formatted.contains("::done::"));

    let bad = "DISTDIR = \"/ok\"\nFEATURES = {\n  \"userpriv\"\n  broken\n";
    let diags = format_lua(bad).expect_err("syntax error must fail");
    assert!(!diags.is_empty());
    let first = &diags[0];
    assert_eq!(first.severity, DiagnosticSeverity::Error);
    assert_eq!(first.message_i18n, "config.syntax_error");
    assert!(first.line >= 3, "expected line >= 3, got {:?}", first);
    assert!(first.column >= 1, "expected column >= 1, got {:?}", first);
}

#[test]
fn classify_simple_lua_ignores_comments_and_messy_whitespace_without_touching_disk() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("make.conf.lua");
    let raw = concat!(
        "  -- user comment\r\n",
        "\tDISTDIR   =   '/data/getter/var/cache/distfiles'  -- trailing\r\n",
        "\r\n",
        "FEATURES={\r\n",
        "\t'userpriv',\r\n",
        "  -- inner comment\r\n",
        "  'test'\r\n",
        "}\r\n",
        "ACCEPT_KEYWORDS = 'stable ~beta'\r\n",
        "MAKEOPTS   =   '-j32'\r\n",
        "GENTOO_MIRRORS = { 'https://example.com/dist' }\r\n",
    );
    fs::write(&path, raw).expect("write");

    let cls = classify_file(ConfigFileKind::MakeConf, &path, raw);
    assert_eq!(cls.mode, ConfigMode::Simple, "reasons: {:?}", cls.reasons);
    assert!(cls.reasons.is_empty());

    // Classification must never mutate the file on disk.
    let after = fs::read_to_string(&path).expect("read back");
    assert_eq!(after, raw);
}

#[test]
fn classify_rejects_non_template_lua_structures() {
    let cases = [
        (
            "if true then DISTDIR = \"/a\" end",
            "config.unexpected_statement",
        ),
        ("for i = 1, 2 do end", "config.unexpected_statement"),
        ("while false do end", "config.unexpected_statement"),
        ("local x = 1", "config.unexpected_statement"),
        ("return {}", "config.unexpected_statement"),
        ("print(\"hi\")", "config.unexpected_statement"),
        (
            "DISTDIR = base .. \"/distfiles\"",
            "config.unexpected_expression",
        ),
        (
            "FEATURES = default_features()",
            "config.unexpected_expression",
        ),
        ("DISTDIR = other_var", "config.unexpected_expression"),
        ("DISTDIR = (\"/a\")", "config.unexpected_expression"),
        ("DISTDIR = nil", "config.unexpected_expression"),
        (
            "DISTDIR = { { \"nested\" } }",
            "config.unexpected_expression",
        ),
        ("DIST_DIR = \"/a\"", "config.unknown_variable"),
        (
            "DISTDIR = \"/a\"; MAKEOPTS = \"-j4\"",
            "config.unexpected_semicolon",
        ),
        ("DISTDIR = \"/a\";", "config.unexpected_semicolon"),
        ("a, b = 1, 2", "config.unexpected_assignment"),
        ("t.x = \"v\"", "config.unexpected_target"),
    ];

    for (src, expected_reason) in cases {
        let cls = classify_lua_config(ConfigFileKind::MakeConf, src);
        assert_eq!(
            cls.mode,
            ConfigMode::Advanced,
            "expected advanced for: {src}"
        );
        assert!(
            cls.reasons
                .iter()
                .any(|r| r.message_i18n == expected_reason),
            "expected reason '{expected_reason}' for '{src}', got {:?}",
            cls.reasons
        );
    }
}

#[test]
fn hooks_and_patches_are_always_advanced_and_make_globals_not_user_editable() {
    let hook_src = "function pre_pkg_pretend(ctx)\n  ctx:log(\"hi\")\nend\n";
    for kind in [
        ConfigFileKind::BashrcHook,
        ConfigFileKind::EnvHook,
        ConfigFileKind::PostsyncHook,
        ConfigFileKind::RepoPostsyncHook,
    ] {
        let cls = classify_file(kind, Path::new("hook.lua"), hook_src);
        assert_eq!(cls.mode, ConfigMode::Advanced);
    }
    let patch_cls = classify_file(
        ConfigFileKind::Patch,
        Path::new("01.patch"),
        "--- a/x\n+++ b/x\n",
    );
    assert_eq!(patch_cls.mode, ConfigMode::Advanced);

    assert!(!ConfigFileKind::MakeGlobals.is_user_editable());
    assert!(ConfigFileKind::MakeConf.is_user_editable());

    // Directory mode: one advanced sibling hides simple form for make.conf/.
    let simple = classify_lua_config(ConfigFileKind::MakeConf, "DISTDIR = \"/a\"\n");
    let advanced = classify_lua_config(ConfigFileKind::MakeConf, "DISTDIR = a .. b\n");
    assert_eq!(
        classify_directory_mode(std::slice::from_ref(&simple)),
        ConfigMode::Simple
    );
    assert_eq!(
        classify_directory_mode(&[simple, advanced]),
        ConfigMode::Advanced
    );
}

#[test]
fn u1_dot_prefix_and_disabled_marker_are_preserved() {
    assert!(is_dot_prefixed_filename(Path::new(
        "etc/portage/postsync.d/.10-note.lua"
    )));
    assert!(is_dot_prefixed_filename(Path::new(".bashrc.lua")));
    assert!(!is_dot_prefixed_filename(Path::new(
        "etc/portage/postsync.d/10-note.lua"
    )));

    let hook = concat!(
        "-- getter-hook: disabled\n",
        "function   postsync( ctx )\r\n",
        "  ctx:log( 'skipped' )\r\n",
        "end\r\n",
    );
    let saved = validate_and_format_for_save(
        ConfigFileKind::PostsyncHook,
        Path::new("etc/portage/postsync.d/10-note.lua"),
        hook,
    )
    .expect("disabled sync hook should still validate");

    assert_eq!(saved.mode, ConfigMode::Advanced);
    assert!(saved
        .formatted
        .contains("-- getter-hook: disabled\nfunction postsync(ctx)\n"));
    let scanned = scan_hook_source(&saved.formatted);
    assert!(
        scanned.is_disabled("postsync", Some(2)),
        "scanner must still detect disabled marker after U8 formatting"
    );
}

#[test]
fn u7_makeopts_above_slider_max_is_preserved_and_invalid_rejected() {
    let saved = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "MAKEOPTS = '-j32'\n",
    )
    .expect("-j32 must pass save pipeline");
    assert_eq!(saved.formatted, "MAKEOPTS = \"-j32\"\n");
    assert_eq!(saved.mode, ConfigMode::Simple);
    assert_eq!(saved.base_hash, sha256_hex(saved.formatted.as_bytes()));
    assert!(saved.diagnostics.is_empty());

    let err = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "MAKEOPTS = \"-j0\"\n",
    )
    .expect_err("-j0 must fail validation");
    assert_eq!(err.code, CONFIG_INVALID_CODE);
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.message_i18n == "config.invalid_makeopts"));
}

#[test]
fn save_pipeline_unknown_variable_warns_and_unknown_features_warn_toggle() {
    let unknown_var = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "DIST_DIR = '/tmp/d'\n",
    )
    .expect("unknown variable must warn, not block");
    assert_eq!(unknown_var.mode, ConfigMode::Advanced);
    assert!(unknown_var
        .diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Warning
            && d.message_i18n == "config.unknown_variable"
            && d.args.get("name").map(String::as_str) == Some("DIST_DIR")));

    // Default: unknown-features-warn is ON.
    let warn_on = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "FEATURES = \"userpriv mystery-feat\"\n",
    )
    .expect("unknown feature should warn without blocking");
    assert!(warn_on
        .diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Warning
            && d.message_i18n == "config.feature_unknown"
            && d.args.get("token").map(String::as_str) == Some("mystery-feat")));

    // -unknown-features-warn suppresses config.feature_unknown.
    let warn_off = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "FEATURES = \"-unknown-features-warn mystery-feat\"\n",
    )
    .expect("suppressed warning should succeed");
    assert!(
        !warn_off
            .diagnostics
            .iter()
            .any(|d| d.message_i18n == "config.feature_unknown"),
        "unexpected warnings: {:?}",
        warn_off.diagnostics
    );

    // Re-enabling unknown-features-warn turns warnings back on.
    let warn_again = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "FEATURES = { \"-unknown-features-warn\", \"mystery-feat\" }\nFEATURES = { \"mystery-feat\", \"unknown-features-warn\" }\n",
    )
    .expect("re-enabled warning should succeed");
    assert!(warn_again
        .diagnostics
        .iter()
        .any(|d| d.message_i18n == "config.feature_unknown"));

    // -userpriv warns.
    let forced = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "FEATURES = \"-userpriv\"\n",
    )
    .expect("-userpriv should warn, not block");
    assert!(forced
        .diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Warning
            && d.message_i18n == "config.feature_userpriv_forced"));
}

#[test]
fn save_pipeline_semantic_errors_and_dynamic_lua_allowed() {
    let readonly = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "USE_ORDER = \"env\"\n",
    )
    .expect_err("USE_ORDER is read-only");
    assert!(readonly
        .diagnostics
        .iter()
        .any(|d| d.message_i18n == "config.readonly_variable"));

    let bad_type = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "DISTDIR = 123\nFEATURES = { 1 }\n",
    )
    .expect_err("wrong literal types must fail");
    assert_eq!(
        bad_type
            .diagnostics
            .iter()
            .filter(|d| d.message_i18n == "config.invalid_value_type")
            .count(),
        2
    );

    let bad_kw = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "ACCEPT_KEYWORDS = \"not-a-real-keyword\"\n",
    )
    .expect_err("invalid keyword must fail");
    assert!(bad_kw
        .diagnostics
        .iter()
        .any(|d| d.message_i18n == "keyword.unknown"));

    // Hand-written dynamic Lua remains valid and is classified as advanced.
    let dynamic = validate_and_format_for_save(
        ConfigFileKind::MakeConf,
        Path::new("etc/portage/make.conf.lua"),
        "local base = '/data'\nDISTDIR = base .. '/distfiles'\n",
    )
    .expect("dynamic hand-written Lua stays valid");
    assert_eq!(dynamic.mode, ConfigMode::Advanced);
    assert!(dynamic
        .formatted
        .contains("local base = \"/data\"\nDISTDIR = base .. \"/distfiles\"\n"));
}

#[test]
fn hook_save_validation_checks_names_and_required_sync_functions() {
    let bare = validate_and_format_for_save(
        ConfigFileKind::BashrcHook,
        Path::new("etc/portage/bashrc.lua"),
        "function pkg_pretend(ctx) end\n",
    )
    .expect_err("bare phase name must fail");
    assert!(bare
        .diagnostics
        .iter()
        .any(|d| d.message_i18n == "hook.invalid_name"));

    let missing_sync = validate_and_format_for_save(
        ConfigFileKind::PostsyncHook,
        Path::new("etc/portage/postsync.d/10-empty.lua"),
        "local function helper() end\n",
    )
    .expect_err("postsync script must define postsync");
    assert!(missing_sync
        .diagnostics
        .iter()
        .any(|d| d.message_i18n == "hook.missing_required_function"));

    let wrong_sync = validate_and_format_for_save(
        ConfigFileKind::RepoPostsyncHook,
        Path::new("etc/portage/repo.postsync.d/10-wrong.lua"),
        "function postsync(ctx) end\n",
    )
    .expect_err("repo.postsync.d must not define postsync");
    assert!(wrong_sync
        .diagnostics
        .iter()
        .any(|d| d.message_i18n == "hook.invalid_name"));
}

#[test]
fn portage_lines_format_classify_and_repos_conf_template() {
    let raw_mask = "# keep me  \r\nandroid/com.example.app   \r\n\r\n";
    assert_eq!(
        format_portage_lines(raw_mask),
        "# keep me\nandroid/com.example.app\n"
    );
    let mask_cls = classify_portage_lines(
        ConfigFileKind::PackageMask,
        Path::new("etc/portage/package.mask"),
        raw_mask,
    );
    assert_eq!(mask_cls.mode, ConfigMode::Simple);

    let bad_mask_cls = classify_portage_lines(
        ConfigFileKind::PackageMask,
        Path::new("etc/portage/package.mask"),
        "# comment\ncom.example.app\n",
    );
    assert_eq!(bad_mask_cls.mode, ConfigMode::Advanced);
    assert_eq!(bad_mask_cls.reasons[0].line, 2);
    assert_eq!(
        bad_mask_cls.reasons[0].message_i18n,
        "config.text_state_invalid"
    );

    let bad_mask_save = validate_and_format_for_save(
        ConfigFileKind::PackageMask,
        Path::new("etc/portage/package.mask"),
        "# comment\ncom.example.app\n",
    )
    .expect_err("invalid atom must block save");
    assert_eq!(bad_mask_save.code, CONFIG_INVALID_CODE);
    assert_eq!(bad_mask_save.diagnostics[0].line, 2);

    let simple_repos = concat!(
        "# getter-autogen-target\n",
        "[autogen]\n",
        "location = /data/repos/autogen\n",
        "priority = -1\n",
        "auto-sync = yes\n",
        "masters = official\n",
        "sync-type = git\n",
        "sync-uri = https://example.com/repo.git\n",
    );
    assert_eq!(
        classify_portage_lines(
            ConfigFileKind::ReposConf,
            Path::new("etc/portage/repos.conf"),
            simple_repos
        )
        .mode,
        ConfigMode::Simple
    );

    let advanced_repos = format!("{simple_repos}sync-hooks-only-on-change = yes\n");
    let adv_cls = classify_portage_lines(
        ConfigFileKind::ReposConf,
        Path::new("etc/portage/repos.conf"),
        &advanced_repos,
    );
    assert_eq!(adv_cls.mode, ConfigMode::Advanced);
    assert!(adv_cls
        .reasons
        .iter()
        .any(|r| r.message_i18n == "config.unknown_repos_conf_attribute"
            && r.args.get("attribute").map(String::as_str) == Some("sync-hooks-only-on-change")));

    // Patch trailing spaces on blank context lines stay untouched.
    let diff = "--- a/f\n+++ b/f\n@@ -1,1 +1,1 @@\n \n";
    let patch_out = validate_and_format_for_save(
        ConfigFileKind::Patch,
        Path::new("etc/portage/patches/a/01.patch"),
        diff,
    )
    .expect("patch save");
    assert_eq!(patch_out.formatted, diff);
    assert_eq!(patch_out.mode, ConfigMode::Advanced);
}

#[test]
fn rel_path_kind_mapping() {
    assert_eq!(
        ConfigFileKind::from_rel_path("usr/share/getter/make.globals.lua"),
        Some(ConfigFileKind::MakeGlobals)
    );
    assert_eq!(
        ConfigFileKind::from_rel_path("etc/portage/make.conf/10-user.lua"),
        Some(ConfigFileKind::MakeConf)
    );
    assert_eq!(
        ConfigFileKind::from_rel_path("etc/portage/postsync.d/10-note.lua"),
        Some(ConfigFileKind::PostsyncHook)
    );
    assert_eq!(
        ConfigFileKind::from_rel_path("etc/portage/env/custom.lua"),
        None,
        "env/*.lua is ambiguous without package.env"
    );
}
