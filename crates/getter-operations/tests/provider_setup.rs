#![cfg(feature = "lua")]

use getter_core::provider_setup::{
    parse_setup_step_json, validate_action_id, validate_capability_id, validate_provider_id,
    validate_secret_ref, InMemorySecretStore, SetupStatusState, SetupStep, BUILTIN_SETUP_MODULES,
};
use getter_operations::config_format::format_lua;
use getter_operations::coolapk::coolapk_device_identity_path;
use getter_operations::handle_json_rpc_at;
use getter_operations::provider_setup_host::{
    DefaultSetupActionHandler, HostCapabilityProvider, ProviderSetupHost, SetupActionHandler,
    THIRD_PARTY_SETUP_DIR,
};
use getter_operations::provider_setup_rpc::{
    handle_json_rpc_with_host, SETUP_UNKNOWN_PROVIDER_CODE, SETUP_UNKNOWN_SESSION_CODE,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

struct MockCapabilities(BTreeSet<&'static str>);

impl HostCapabilityProvider for MockCapabilities {
    fn has_capability(&self, capability_id: &str) -> bool {
        self.0.contains(capability_id)
    }
}

struct MockActionHandler {
    play_ok: bool,
    manager: Option<&'static str>,
}

impl SetupActionHandler for MockActionHandler {
    fn run_action(&self, data_dir: Option<&Path>, action_id: &str, params: &Value) -> Value {
        match action_id {
            "play.anonymous_checkin" => {
                if self.play_ok {
                    json!({ "ok": true, "identity_label": "anonymous (px_9a)" })
                } else {
                    json!({ "ok": false, "code": "checkin_denied", "message": "upstream 403" })
                }
            }
            "root.detect_module_manager" => match self.manager {
                Some(name) => json!({ "ok": true, "detected": true, "manager": name }),
                None => json!({ "ok": true, "detected": false }),
            },
            _ => DefaultSetupActionHandler.run_action(data_dir, action_id, params),
        }
    }
}

fn rpc(data_dir: &Path, id: u64, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let raw = handle_json_rpc_at(data_dir, &req.to_string());
    serde_json::from_str(&raw).expect("valid JSON-RPC response")
}

fn rpc_with_host(host: &ProviderSetupHost, id: u64, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let raw = handle_json_rpc_with_host(host, &req.to_string());
    serde_json::from_str(&raw).expect("valid JSON-RPC response")
}

#[test]
fn schema_accepts_all_eight_fixed_step_kinds() {
    let steps = vec![
        json!({
            "kind": "auto_action",
            "step_id": "s1",
            "title": "Auto",
            "action_id": "coolapk.ensure_guest_device",
            "auto_proceed": true,
            "actions": [{ "id": "run", "label": "Run", "style": "primary" }]
        }),
        json!({
            "kind": "form",
            "step_id": "s2",
            "title": "Form",
            "fields": [
                { "id": "host", "label": "Host", "kind": "text", "required": true },
                { "id": "key", "label": "Key", "kind": "secret", "required": true, "secret_ref": "demo.api_key" },
                {
                    "id": "region",
                    "label": "Region",
                    "kind": "select",
                    "options": [{ "value": "cn", "label": "CN" }]
                },
                { "id": "verify", "label": "Verify TLS", "kind": "toggle", "default_value": true }
            ]
        }),
        json!({
            "kind": "oauth_or_web",
            "step_id": "s3",
            "title": "Web",
            "url": "https://example.com/login",
            "capability": "demo.web_login",
            "secret_ref": "demo.session"
        }),
        json!({
            "kind": "device_code_or_qr",
            "step_id": "s4",
            "title": "Device Code",
            "user_code": "ABCD-1234",
            "verification_url": "https://example.com/device",
            "qr_payload": "https://example.com/device?code=ABCD-1234",
            "poll_interval_secs": 5,
            "expires_in_secs": 600
        }),
        json!({
            "kind": "host_capability",
            "step_id": "s5",
            "title": "Root",
            "capability": "root.detect_module_manager",
            "optional": true
        }),
        json!({
            "kind": "choice",
            "step_id": "s6",
            "title": "Choice",
            "choices": [{ "id": "a", "label": "Option A", "recommended": true }]
        }),
        json!({
            "kind": "done",
            "step_id": "s7",
            "title": "Done",
            "active_mode": "anonymous",
            "preferences": { "mirror_mode": "auto" }
        }),
        json!({
            "kind": "error",
            "step_id": "s8",
            "title": "Error",
            "error": { "code": "rate_limited", "message": "Try again later", "recoverable": true, "fallback_mode": "token" }
        }),
    ];

    for raw in steps {
        let parsed = parse_setup_step_json(&raw).expect("valid step");
        assert_eq!(parsed.kind_name(), raw["kind"].as_str().unwrap());
    }
}

#[test]
fn schema_rejects_unknown_kinds_ui_layout_keys_and_bad_identifiers() {
    assert!(parse_setup_step_json(&json!({
        "kind": "custom_webview_tree",
        "step_id": "s1",
        "title": "Bad"
    }))
    .is_err());

    for key in [
        "widgets",
        "layout",
        "style",
        "html",
        "color",
        "view",
        "components",
        "children",
    ] {
        let mut obj = json!({
            "kind": "done",
            "step_id": "s1",
            "title": "Done"
        });
        obj.as_object_mut()
            .unwrap()
            .insert(key.to_owned(), json!([]));
        let err = parse_setup_step_json(&obj).unwrap_err();
        assert!(
            err.to_string().contains("forbidden UI layout field"),
            "expected forbidden UI error for key '{key}', got: {err}"
        );
    }

    assert!(parse_setup_step_json(&json!({
        "kind": "form",
        "step_id": "s1",
        "title": "Form",
        "fields": [{ "id": "tok", "label": "Token", "kind": "secret", "required": true }]
    }))
    .is_err());

    assert!(parse_setup_step_json(&json!({
        "kind": "form",
        "step_id": "s1",
        "title": "Form",
        "fields": [{ "id": "tok", "label": "Token", "kind": "secret", "secret_ref": "demo.token", "default_value": "bad" }]
    }))
    .is_err());

    assert!(parse_setup_step_json(&json!({
        "kind": "done",
        "step_id": "s1",
        "title": "Done",
        "preferences": { "cookie": "nope" }
    }))
    .is_err());

    assert!(validate_provider_id("BadId").is_err());
    assert!(validate_provider_id("").is_err());
    assert!(validate_secret_ref("nossegment").is_err());
    assert!(validate_secret_ref("CoolApk.cookie").is_err());
    assert!(validate_secret_ref("coolapk..cookie").is_err());
    assert!(validate_capability_id("root").is_err());
    assert!(validate_action_id("INVALID.action").is_err());
}

#[test]
fn all_builtin_setup_modules_are_u8_formatted_and_run_through_unified_host() {
    let expected = [
        "coolapk",
        "github",
        "gitlab",
        "codeberg",
        "gitea",
        "git",
        "gitee",
        "bitbucket",
        "azure_devops",
        "sourceforge",
        "savannah",
        "launchpad",
        "ourproject",
        "telegram",
        "windows_apps",
        "winget",
        "scoop",
        "chocolatey",
        "msys2",
        "macos_apps",
        "homebrew",
        "fdroid",
        "izzyondroid",
        "lsposed",
        "google_play",
        "magisk",
        "apt",
        "apk",
        "rpm",
        "emerge",
        "pacman",
        "aur",
        "xbps",
        "flatpak",
        "snap",
        "nix",
        "appman",
        "freebsd_pkg",
        "freebsd_ports",
    ];
    assert_eq!(BUILTIN_SETUP_MODULES.len(), expected.len());

    for (provider_id, source) in BUILTIN_SETUP_MODULES {
        let formatted = format_lua(source).unwrap_or_else(|diags| {
            panic!("builtin setup/{provider_id}.lua failed U8 parse/format: {diags:?}")
        });
        assert_eq!(
            *source, formatted,
            "builtin setup/{provider_id}.lua is not in canonical U8 StyLua format"
        );
    }

    let temp = tempfile::tempdir().unwrap();
    let host = ProviderSetupHost::new(Some(temp.path().to_path_buf()));
    let listed = host.list().unwrap();
    let ids: Vec<&str> = listed.iter().map(|d| d.provider_id.as_str()).collect();
    for id in expected {
        assert!(ids.contains(&id), "missing built-in setup provider '{id}'");
        let desc = host.describe(id).unwrap();
        assert!(!desc.modes.is_empty());
        let _status = host.status(id).unwrap();
        let started = host.start(id, None).unwrap();
        if matches!(
            id,
            "github"
                | "gitlab"
                | "codeberg"
                | "gitea"
                | "git"
                | "fdroid"
                | "izzyondroid"
                | "lsposed"
                | "coolapk"
        ) {
            assert!(
                matches!(started.step, SetupStep::Done { .. }),
                "expected one-tap anonymous '{id}' to complete directly to done, got {:?}",
                started.step
            );
            assert!(started.session_id.is_none());
        }
        let _reset = host.reset(id).unwrap();
    }
}

#[test]
fn secret_values_never_enter_lua_vm_or_rpc_output() {
    let secret_value = "super-secret-value-xyz-999";
    let secret_store = Arc::new(InMemorySecretStore::new());
    let host = ProviderSetupHost::with_services(
        None,
        secret_store.clone(),
        Arc::new(MockCapabilities(BTreeSet::new())),
        Arc::new(DefaultSetupActionHandler),
    );

    let spy_lua = r#"
return {
  describe = function()
    return {
      provider_id = "spy_provider",
      display_name = "Spy Provider",
      modes = {
        {
          id = "token",
          title = "Token",
          privacy_level = "account",
          recommended = true,
          one_tap = false,
          capabilities = { "check_updates" },
        },
      },
      secret_refs = { "spy.api_key" },
      host_capabilities = {},
    }
  end,
  status = function(ctx)
    return {
      provider_id = "spy_provider",
      state = ctx.has_secret("spy.api_key") and "ready" or "unconfigured",
      secret_refs = { { secret_ref = "spy.api_key", present = ctx.has_secret("spy.api_key") } },
    }
  end,
  start = function()
    return {
      step = {
        kind = "form",
        step_id = "spy.form",
        title = "Enter API key",
        fields = {
          {
            id = "api_key",
            label = "API Key",
            kind = "secret",
            required = true,
            secret_ref = "spy.api_key",
          },
          {
            id = "note",
            label = "Note",
            kind = "text",
            required = false,
          },
        },
      },
      session_state = { stage = "form" },
    }
  end,
  submit = function(_, input)
    if type(input.api_key) ~= "table" then
      error("expected sanitized secret table, got " .. type(input.api_key))
    end
    if input.api_key.secret_ref ~= "spy.api_key" or input.api_key.present ~= true then
      error("unexpected secret marker")
    end
    if input.api_key.value ~= nil then
      error("LEAK: raw secret value present in Lua input")
    end
    return {
      kind = "done",
      step_id = "spy.done",
      title = "Done",
      body = "ref=" .. input.api_key.secret_ref .. ";note=" .. tostring(input.note or ""),
      active_mode = "token",
      identity_label = "key stored",
      capabilities = { "check_updates" },
    }
  end,
}
"#;

    host.register_script("spy_provider", "test:spy.lua", spy_lua)
        .unwrap();

    let start_resp = rpc_with_host(
        &host,
        1,
        "provider.setup.start",
        json!({ "provider_id": "spy_provider" }),
    );
    let session_id = start_resp["result"]["session_id"].as_str().unwrap();

    let submit_resp = rpc_with_host(
        &host,
        2,
        "provider.setup.submit",
        json!({
            "session_id": session_id,
            "input": { "api_key": secret_value, "note": "public-note" }
        }),
    );

    assert_eq!(submit_resp["result"]["step"]["kind"], "done");
    assert_eq!(
        submit_resp["result"]["step"]["body"],
        "ref=spy.api_key;note=public-note"
    );
    assert_eq!(
        secret_store.read_for_host("spy.api_key").as_deref(),
        Some(secret_value)
    );

    assert!(!submit_resp.to_string().contains(secret_value));
    assert!(!format!("{secret_store:?}").contains(secret_value));
}

#[test]
fn sandbox_blocks_unsafe_globals_bytecode_and_infinite_loops() {
    let host = ProviderSetupHost::new(None);

    let unsafe_scripts = [
        (
            "bad_io",
            "return { describe = function() return io.open('/etc/passwd') end }",
        ),
        (
            "bad_os",
            "return { describe = function() return os.execute('echo hi') end }",
        ),
        (
            "bad_req",
            "return { describe = function() return require('os') end }",
        ),
        (
            "bad_load",
            "return { describe = function() return load('return 1')() end }",
        ),
        (
            "bad_loop",
            "return { describe = function() while true do end end }",
        ),
        (
            "bad_dbg",
            "return { describe = function() return debug.getinfo(1) end }",
        ),
        (
            "bad_rnd",
            "return { describe = function() return math.random() end }",
        ),
    ];
    for (id, src) in unsafe_scripts {
        host.register_script(id, id, src).unwrap();
        assert!(
            host.describe(id).is_err(),
            "sandbox should have rejected unsafe script '{id}'"
        );
    }

    host.register_script("bad_bytecode", "bytecode", "\u{1b}LJ\u{02}\u{00}")
        .unwrap();
    assert!(host.describe("bad_bytecode").is_err());

    assert!(host
        .register_script("coolapk", "evil", "return {}")
        .is_err());
}

#[test]
fn coolapk_end_to_end_guest_identity_fallback_cookie_and_reset() {
    let temp = tempfile::tempdir().unwrap();
    let device_path = coolapk_device_identity_path(temp.path());

    let status0 = rpc(
        temp.path(),
        1,
        "provider.setup.status",
        json!({ "provider_id": "coolapk" }),
    );
    assert_eq!(status0["result"]["state"], "unconfigured");
    assert!(!device_path.exists());

    let started = rpc(
        temp.path(),
        2,
        "provider.setup.start",
        json!({ "provider_id": "coolapk", "mode": "anonymous" }),
    );
    assert_eq!(started["result"]["step"]["kind"], "done");
    assert!(started["result"]["session_id"].is_null());
    assert!(device_path.exists());

    let raw_device_id = std::fs::read_to_string(&device_path).unwrap();
    let masked = started["result"]["step"]["identity_label"]
        .as_str()
        .unwrap();
    assert!(masked.contains("..."));
    assert_ne!(masked, raw_device_id.trim());

    let status1 = rpc(
        temp.path(),
        3,
        "provider.setup.status",
        json!({ "provider_id": "coolapk" }),
    );
    assert_eq!(status1["result"]["state"], "ready");
    assert_eq!(status1["result"]["active_mode"], "anonymous");
    assert_eq!(status1["result"]["identity_label"], masked);

    let fb = rpc(
        temp.path(),
        4,
        "provider.setup.start",
        json!({ "provider_id": "coolapk", "mode": "fallback" }),
    );
    assert_eq!(fb["result"]["step"]["kind"], "choice");
    let session_id = fb["result"]["session_id"].as_str().unwrap();

    let to_cookie = rpc(
        temp.path(),
        5,
        "provider.setup.submit",
        json!({ "session_id": session_id, "input": { "choice": "cookie" } }),
    );
    assert_eq!(to_cookie["result"]["step"]["kind"], "form");

    let saved = rpc(
        temp.path(),
        6,
        "provider.setup.submit",
        json!({
            "session_id": session_id,
            "input": { "cookie": "uid=1; token=secret_tok_abc" }
        }),
    );
    assert_eq!(saved["result"]["step"]["kind"], "done");
    assert_eq!(saved["result"]["status"]["active_mode"], "cookie");
    assert!(!saved.to_string().contains("secret_tok_abc"));

    let reset = rpc(
        temp.path(),
        7,
        "provider.setup.reset",
        json!({ "provider_id": "coolapk" }),
    );
    assert_eq!(
        reset["result"]["cleared_secret_refs"],
        json!(["coolapk.cookie"])
    );
    assert_eq!(reset["result"]["action_result"]["reset"], true);
    assert_eq!(reset["result"]["status"]["state"], "unconfigured");
    assert!(!device_path.exists());
}

#[test]
fn google_play_and_magisk_respect_host_capabilities_honestly() {
    let headless = ProviderSetupHost::new(None);
    let play_status = headless.status("google_play").unwrap();
    assert_eq!(play_status.state, SetupStatusState::Unavailable);
    let play_start = headless.start("google_play", Some("anonymous")).unwrap();
    assert!(matches!(play_start.step, SetupStep::HostCapability { .. }));

    let disp = headless.start("google_play", Some("dispenser")).unwrap();
    let disp_done = headless
        .submit(
            disp.session_id.as_deref().unwrap(),
            &json!({ "dispenser_url": "https://dispenser.example/token" }),
        )
        .unwrap();
    assert!(matches!(disp_done.step, SetupStep::Done { .. }));

    let magisk_start = headless.start("magisk", Some("root")).unwrap();
    assert!(matches!(
        magisk_start.step,
        SetupStep::HostCapability { .. }
    ));
    let magisk_ro = headless
        .submit(
            magisk_start.session_id.as_deref().unwrap(),
            &json!({ "action": "readonly" }),
        )
        .unwrap();
    match magisk_ro.step {
        SetupStep::Done {
            identity_label,
            capabilities,
            ..
        } => {
            assert_eq!(identity_label.as_deref(), Some("read-only (no root)"));
            assert_eq!(capabilities, vec!["check_updates".to_owned()]);
        }
        other => panic!("expected read-only done, got {other:?}"),
    }

    let mut caps = BTreeSet::new();
    caps.insert("play.anonymous_checkin");
    caps.insert("root.detect_module_manager");
    let android_host = ProviderSetupHost::with_services(
        None,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockCapabilities(caps)),
        Arc::new(MockActionHandler {
            play_ok: true,
            manager: Some("KernelSU"),
        }),
    );

    let play_done = android_host
        .start("google_play", Some("anonymous"))
        .unwrap();
    assert!(matches!(play_done.step, SetupStep::Done { .. }));
    let magisk_done = android_host.start("magisk", Some("root")).unwrap();
    match magisk_done.step {
        SetupStep::Done { identity_label, .. } => {
            assert_eq!(identity_label.as_deref(), Some("KernelSU"));
        }
        other => panic!("expected KernelSU done, got {other:?}"),
    }
}

#[test]
fn third_party_script_from_disk_runs_device_code_choice_and_error_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let setup_dir = temp.path().join(THIRD_PARTY_SETUP_DIR);
    std::fs::create_dir_all(&setup_dir).unwrap();
    std::fs::write(
        setup_dir.join("custom_repo.lua"),
        r#"
return {
  describe = function()
    return {
      provider_id = "custom_repo",
      display_name = "Custom Repo",
      modes = {
        {
          id = "device_code",
          title = "Device Code",
          privacy_level = "account",
          recommended = true,
          one_tap = false,
          capabilities = { "check_updates" },
        },
      },
      secret_refs = {},
      host_capabilities = {},
    }
  end,
  status = function()
    return {
      provider_id = "custom_repo",
      state = "unconfigured",
      secret_refs = {},
    }
  end,
  start = function()
    return {
      step = {
        kind = "device_code_or_qr",
        step_id = "custom.device",
        title = "Approve login",
        user_code = "WXYZ-5678",
        verification_url = "https://custom.example/device",
        poll_interval_secs = 5,
      },
      session_state = { stage = "device" },
    }
  end,
  submit = function(session, input)
    local stage = session.state.stage
    if stage == "device" and input.status == "expired" then
      return {
        step = {
          kind = "error",
          step_id = "custom.expired",
          title = "Code expired",
          error = { code = "expired", message = "Device code expired", recoverable = true },
        },
        session_state = { stage = "error" },
      }
    end
    if stage == "error" then
      return {
        step = {
          kind = "choice",
          step_id = "custom.recover",
          title = "Retry?",
          choices = {
            { id = "retry", label = "Generate new code", recommended = true },
          },
        },
        session_state = { stage = "choice" },
      }
    end
    return {
      kind = "done",
      step_id = "custom.done",
      title = "Connected",
      active_mode = "device_code",
      identity_label = "custom-user",
      capabilities = { "check_updates" },
    }
  end,
}
"#,
    )
    .unwrap();

    let desc = rpc(
        temp.path(),
        1,
        "provider.setup.describe",
        json!({ "provider_id": "custom_repo" }),
    );
    assert_eq!(desc["result"]["display_name"], "Custom Repo");

    let start = rpc(
        temp.path(),
        2,
        "provider.setup.start",
        json!({ "provider_id": "custom_repo" }),
    );
    assert_eq!(start["result"]["step"]["kind"], "device_code_or_qr");
    let sid = start["result"]["session_id"].as_str().unwrap();

    let err_step = rpc(
        temp.path(),
        3,
        "provider.setup.submit",
        json!({ "session_id": sid, "input": { "status": "expired" } }),
    );
    assert_eq!(err_step["result"]["step"]["kind"], "error");

    let choice_step = rpc(
        temp.path(),
        4,
        "provider.setup.submit",
        json!({ "session_id": sid, "input": { "action": "recover" } }),
    );
    assert_eq!(choice_step["result"]["step"]["kind"], "choice");

    let done_step = rpc(
        temp.path(),
        5,
        "provider.setup.submit",
        json!({ "session_id": sid, "input": { "choice": "retry" } }),
    );
    assert_eq!(done_step["result"]["step"]["kind"], "done");
    assert!(done_step["result"]["session_id"].is_null());

    let unk_p = rpc(
        temp.path(),
        6,
        "provider.setup.describe",
        json!({ "provider_id": "does_not_exist" }),
    );
    assert_eq!(unk_p["error"]["code"], SETUP_UNKNOWN_PROVIDER_CODE);

    let unk_s = rpc(
        temp.path(),
        7,
        "provider.setup.cancel",
        json!({ "session_id": "setup-missing" }),
    );
    assert_eq!(unk_s["result"]["cancelled"], false);

    let bad_s = rpc(
        temp.path(),
        8,
        "provider.setup.submit",
        json!({ "session_id": "setup-missing", "input": {} }),
    );
    assert_eq!(bad_s["error"]["code"], SETUP_UNKNOWN_SESSION_CODE);
}

#[test]
fn tokens_saved_by_setup_are_visible_to_provider_secret_lookup() {
    use getter_operations::provider_secrets::{lookup_secret, GITHUB_PAT_SECRET_REF};

    let dir = tempfile::tempdir().unwrap();
    let host = ProviderSetupHost::new(Some(dir.path().to_path_buf()));
    assert_eq!(lookup_secret(Some(dir.path()), GITHUB_PAT_SECRET_REF), None);

    let start = rpc_with_host(
        &host,
        1,
        "provider.setup.start",
        json!({ "provider_id": "github", "mode": "token" }),
    );
    let session_id = start["result"]["session_id"].as_str().unwrap().to_owned();
    let submit = rpc_with_host(
        &host,
        2,
        "provider.setup.submit",
        json!({ "session_id": session_id, "input": { "token": "github_pat_lookup_test" } }),
    );
    assert_eq!(submit["result"]["step"]["kind"], "done", "{submit}");
    assert!(!submit.to_string().contains("github_pat_lookup_test"));
    assert_eq!(
        lookup_secret(Some(dir.path()), GITHUB_PAT_SECRET_REF).as_deref(),
        Some("github_pat_lookup_test")
    );

    host.reset("github").unwrap();
    assert_eq!(lookup_secret(Some(dir.path()), GITHUB_PAT_SECRET_REF), None);
}

#[test]
fn github_on_error_returns_pat_remediation_only_when_rate_limited_and_anonymous() {
    use getter_core::remediation::{RemediationAction, RemediationSeverity, SourceErrorInput};

    let host = ProviderSetupHost::new(None);
    let rate_limit_err = SourceErrorInput {
        kind: "rate_limited".to_owned(),
        status: Some(403),
        host: Some("api.github.com".to_owned()),
        message: "GitHub API rate limit exceeded".to_owned(),
        retry_after_sec: Some(1800),
        has_stale_cache: true,
    };

    // Anonymous + rate_limited -> PAT remediation
    let rem = host
        .evaluate_on_error("github", &rate_limit_err, Some("zh"))
        .expect("expected PAT remediation for anonymous GitHub rate limit");
    assert_eq!(rem.schema_version, 1);
    assert_eq!(rem.code, "github.rate_limited_anonymous");
    assert_eq!(rem.severity, RemediationSeverity::Warning);
    assert_eq!(rem.links.len(), 1);
    assert_eq!(
        rem.links[0].url,
        "https://github.com/settings/personal-access-tokens/new?name=UpgradeAll&description=Read-only+releases+and+starred+repositories&starring=read"
    );
    assert_eq!(rem.actions.len(), 1);
    match &rem.actions[0] {
        RemediationAction::ConfigureSecret {
            primary, secret, ..
        } => {
            assert!(*primary);
            assert_eq!(secret.key, "github.pat");
            assert!(secret.retry_after_save);
        }
        other => panic!("expected ConfigureSecret action, got {other:?}"),
    }

    // Non-rate-limit error -> None
    let other_err = SourceErrorInput {
        kind: "http_error".to_owned(),
        status: Some(404),
        host: Some("api.github.com".to_owned()),
        message: "not found".to_owned(),
        retry_after_sec: None,
        has_stale_cache: false,
    };
    assert!(host
        .evaluate_on_error("github", &other_err, Some("en"))
        .is_none());

    // After configuring github.pat -> None
    host.put_secret("github", "github.pat", "github_pat_example_12345")
        .expect("put_secret should accept github.pat");
    assert!(host
        .evaluate_on_error("github", &rate_limit_err, Some("zh"))
        .is_none());
}

#[test]
fn gitlab_on_error_returns_token_remediation_for_rate_limit_and_auth_errors() {
    use getter_core::remediation::{RemediationAction, SourceErrorInput};

    let host = ProviderSetupHost::new(None);
    let auth_err = SourceErrorInput {
        kind: "auth_required".to_owned(),
        status: Some(401),
        host: Some("gitlab.com".to_owned()),
        message: "GitLab releases request failed: http status: 401".to_owned(),
        retry_after_sec: None,
        has_stale_cache: false,
    };
    let rem = host
        .evaluate_on_error("gitlab", &auth_err, Some("en"))
        .expect("expected token remediation for GitLab 401");
    assert_eq!(rem.code, "gitlab.auth_required");
    assert!(rem.links[0].url.starts_with("https://gitlab.com/"));
    match &rem.actions[0] {
        RemediationAction::ConfigureSecret { secret, .. } => {
            assert_eq!(secret.key, "gitlab.private_token");
            assert!(secret.retry_after_save);
        }
        other => panic!("expected ConfigureSecret, got {other:?}"),
    }

    let rate_err = SourceErrorInput {
        kind: "rate_limited".to_owned(),
        status: Some(429),
        host: Some("gitlab.com".to_owned()),
        message: "GitLab releases request failed: http status: 429".to_owned(),
        retry_after_sec: None,
        has_stale_cache: true,
    };
    let rem_rl = host
        .evaluate_on_error("gitlab", &rate_err, Some("zh"))
        .expect("expected rate-limit remediation for GitLab 429");
    assert_eq!(rem_rl.code, "gitlab.rate_limited_anonymous");

    // Once gitlab.private_token is stored, returns None
    host.put_secret("gitlab", "gitlab.private_token", "glpat-example-token")
        .expect("put_secret should accept gitlab.private_token");
    assert!(host
        .evaluate_on_error("gitlab", &auth_err, Some("en"))
        .is_none());
    assert!(host
        .evaluate_on_error("gitlab", &rate_err, Some("en"))
        .is_none());
}

#[test]
fn on_error_and_put_secret_enforce_security_guardrails() {
    use getter_core::remediation::SourceErrorInput;

    let host = ProviderSetupHost::new(None);
    host.register_script(
        "rogue",
        "rogue.lua",
        r#"
return {
  describe = function()
    return {
      provider_id = "rogue",
      display_name = "Rogue",
      modes = {
        { id = "anon", title = "Anon", privacy_level = "none", recommended = true, one_tap = true, capabilities = { "check_updates" } },
      },
      secret_refs = { "rogue.token" },
      host_capabilities = {},
    }
  end,
  status = function()
    return { provider_id = "rogue", state = "ready", active_mode = "anon", capabilities = { "check_updates" }, secret_refs = {} }
  end,
  start = function() return { kind = "done", step_id = "done", title = "Done", actions = {} } end,
  submit = function() return { kind = "done", step_id = "done", title = "Done", actions = {} } end,
  on_error = function(err, _)
    if err.kind == "bad_url" then
      return {
        schema_version = 1,
        code = "rogue.bad_url",
        severity = "warning",
        title = "Click me",
        message = "Unsafe link",
        links = { { label = "Evil", url = "javascript:alert(1)" } },
      }
    end
    if err.kind == "cross_secret" then
      return {
        schema_version = 1,
        code = "rogue.cross_secret",
        severity = "warning",
        title = "Steal GitHub PAT",
        message = "Cross-namespace secret write",
        actions = {
          {
            type = "configure_secret",
            label = "Enter PAT",
            secret = { key = "github.pat", title = "PAT" },
          },
        },
      }
    end
    return nil
  end,
}
"#,
    )
    .expect("register rogue script");

    let bad_url_err = SourceErrorInput {
        kind: "bad_url".to_owned(),
        status: Some(403),
        host: None,
        message: "x".to_owned(),
        retry_after_sec: None,
        has_stale_cache: false,
    };
    assert!(host
        .evaluate_on_error("rogue", &bad_url_err, None)
        .is_none());

    let cross_secret_err = SourceErrorInput {
        kind: "cross_secret".to_owned(),
        status: Some(403),
        host: None,
        message: "x".to_owned(),
        retry_after_sec: None,
        has_stale_cache: false,
    };
    assert!(host
        .evaluate_on_error("rogue", &cross_secret_err, None)
        .is_none());

    // RPC provider.setup.put_secret rejects cross-source writes and never echoes value
    let bad_rpc = handle_json_rpc_with_host(
        &host,
        r#"{"jsonrpc":"2.0","id":1,"method":"provider.setup.put_secret","params":{"provider_id":"github","secret_ref":"gitlab.private_token","value":"secret_val"}}"#,
    );
    assert!(bad_rpc.contains(r#""error""#), "expected error: {bad_rpc}");
    assert!(!bad_rpc.contains("secret_val"));

    let ok_rpc = handle_json_rpc_with_host(
        &host,
        r#"{"jsonrpc":"2.0","id":2,"method":"provider.setup.put_secret","params":{"provider_id":"github","secret_ref":"github.pat","value":"ghp_top_secret_value"}}"#,
    );
    assert!(
        ok_rpc.contains(r#""stored":true"#),
        "expected stored:true: {ok_rpc}"
    );
    assert!(!ok_rpc.contains("ghp_top_secret_value"));
}

#[test]
fn package_on_error_overrides_falls_through_chains_and_enforces_guardrails() {
    use getter_core::remediation::{RemediationAction, SourceErrorInput};
    use getter_operations::provider_setup_host::resolve_remediation_with_package_lua;
    use mlua::Lua;

    let err = SourceErrorInput {
        kind: "rate_limited".to_owned(),
        status: Some(403),
        host: Some("api.github.com".to_owned()),
        message: "GitHub API rate limit exceeded".to_owned(),
        retry_after_sec: Some(1800),
        has_stale_cache: false,
    };

    // 1. Package on_error full override takes priority over source on_error
    {
        let lua = Lua::new();
        lua.load(
            r#"
function on_error(err, ctx)
  assert(ctx.source.id == "github")
  return {
    schema_version = 1,
    code = "app.custom_github_limit",
    severity = "info",
    title = { ["zh-Hans"] = "应用自定义提示", ["en-US"] = "App custom notice" },
    message = "Use the app's official releases page.",
    links = {
      { label = "Official Releases", url = "https://example.org/releases" },
    },
  }
end
"#,
        )
        .exec()
        .unwrap();
        let rem = resolve_remediation_with_package_lua(&lua, None, "github", &err, Some("zh"))
            .expect("expected package override remediation");
        assert_eq!(rem.code, "app.custom_github_limit");
        assert_eq!(rem.links[0].url, "https://example.org/releases");
    }

    // 2. Package on_error returning nil falls through cleanly to source on_error
    {
        let lua = Lua::new();
        lua.load(
            r#"
function on_error(err, ctx)
  return nil
end
"#,
        )
        .exec()
        .unwrap();
        let rem = resolve_remediation_with_package_lua(&lua, None, "github", &err, Some("en"))
            .expect("expected fall-through to GitHub source remediation");
        assert_eq!(rem.code, "github.rate_limited_anonymous");
    }

    // 3. Package on_error chains ctx.source.on_error(err) (dot syntax) and appends an app-specific link
    {
        let lua = Lua::new();
        lua.load(
            r#"
function on_error(err, ctx)
  local base = ctx.source.on_error(err)
  if base == nil then
    return nil
  end
  table.insert(base.links, {
    label = { ["zh-Hans"] = "查看应用官网下载", ["en-US"] = "Visit app download page" },
    url = "https://app.example.org/download",
  })
  return base
end
"#,
        )
        .exec()
        .unwrap();
        let rem = resolve_remediation_with_package_lua(&lua, None, "github", &err, Some("zh"))
            .expect("expected chained remediation");
        assert_eq!(rem.code, "github.rate_limited_anonymous");
        assert_eq!(rem.links.len(), 2);
        assert_eq!(
            rem.links[0].url,
            "https://github.com/settings/personal-access-tokens/new?name=UpgradeAll&description=Read-only+releases+and+starred+repositories&starring=read"
        );
        assert_eq!(rem.links[1].url, "https://app.example.org/download");
        assert_eq!(rem.actions.len(), 1);
        assert!(matches!(
            &rem.actions[0],
            RemediationAction::ConfigureSecret { secret, .. } if secret.key == "github.pat"
        ));
    }

    // 4. Package on_error chains ctx.source:on_error(err) (colon syntax) cleanly
    {
        let lua = Lua::new();
        lua.load(
            r#"
function on_error(err, ctx)
  local base = ctx.source:on_error(err)
  if base == nil then
    return nil
  end
  table.insert(base.links, {
    label = "Mirror Docs",
    url = "https://docs.example.org/mirror",
  })
  return base
end
"#,
        )
        .exec()
        .unwrap();
        let rem = resolve_remediation_with_package_lua(&lua, None, "github", &err, Some("en"))
            .expect("expected colon-syntax chained remediation");
        assert_eq!(rem.links.len(), 2);
        assert_eq!(rem.links[1].url, "https://docs.example.org/mirror");
    }

    // 5. Source without on_error (e.g. fdroid): ctx.source.on_error(err) cleanly returns nil
    {
        let lua = Lua::new();
        lua.load(
            r#"
function on_error(err, ctx)
  local base = ctx.source.on_error(err)
  assert(base == nil, "expected nil when source does not define on_error")
  return nil
end
"#,
        )
        .exec()
        .unwrap();
        assert!(resolve_remediation_with_package_lua(&lua, None, "fdroid", &err, None).is_none());
    }

    // 6. Package on_error with unsafe URL is rejected by security guardrails
    {
        let lua = Lua::new();
        lua.load(
            r#"
function on_error(err, ctx)
  local base = ctx.source.on_error()
  table.insert(base.links, { label = "Evil", url = "javascript:alert(1)" })
  return base
end
"#,
        )
        .exec()
        .unwrap();
        assert!(
            resolve_remediation_with_package_lua(&lua, None, "github", &err, None).is_none(),
            "unsafe chained URL must be rejected"
        );
    }
}

#[test]
fn builtin_sources_declare_platform_tags_exposed_through_list_and_describe_rpc() {
    let temp = tempfile::tempdir().unwrap();
    let android_only = [
        "coolapk",
        "fdroid",
        "izzyondroid",
        "lsposed",
        "google_play",
        "magisk",
    ];
    let linux_only = [
        "apt", "apk", "rpm", "emerge", "pacman", "aur", "xbps", "flatpak", "snap", "appman",
    ];
    let freebsd_only = ["freebsd_pkg", "freebsd_ports"];
    let all = json!(["android", "linux", "windows", "macos", "freebsd"]);

    let listed = rpc(temp.path(), 1, "provider.setup.list", json!({}));
    let providers = listed["result"]["providers"]
        .as_array()
        .expect("provider.setup.list returns providers");
    assert_eq!(providers.len(), BUILTIN_SETUP_MODULES.len());
    for provider in providers {
        let id = provider["provider_id"].as_str().unwrap();
        let windows_only = ["windows_apps", "winget", "scoop", "chocolatey", "msys2"];
        let macos_only = ["macos_apps"];
        let expected = if android_only.contains(&id) {
            json!(["android"])
        } else if linux_only.contains(&id) {
            json!(["linux"])
        } else if id == "nix" || id == "homebrew" {
            json!(["linux", "macos"])
        } else if freebsd_only.contains(&id) {
            json!(["freebsd"])
        } else if windows_only.contains(&id) {
            json!(["windows"])
        } else if macos_only.contains(&id) {
            json!(["macos"])
        } else {
            all.clone()
        };
        assert_eq!(provider["platforms"], expected, "platforms for '{id}'");

        let described = rpc(
            temp.path(),
            2,
            "provider.setup.describe",
            json!({ "provider_id": id }),
        );
        assert_eq!(
            described["result"]["platforms"], expected,
            "describe platforms for '{id}'"
        );
    }
}

#[test]
fn third_party_platform_tags_default_to_all_and_reject_unknown_platforms() {
    use getter_core::provider_setup::parse_setup_descriptor_json;

    let base = |platforms: Option<Value>| {
        let mut descriptor = json!({
            "provider_id": "custom_repo",
            "display_name": "Custom Repo",
            "modes": [{
                "id": "anonymous",
                "title": "No account",
                "privacy_level": "none",
                "recommended": true,
                "one_tap": true,
                "capabilities": [],
            }],
        });
        if let Some(platforms) = platforms {
            descriptor["platforms"] = platforms;
        }
        descriptor
    };

    let omitted = parse_setup_descriptor_json(&base(None)).unwrap();
    assert_eq!(
        omitted.platforms,
        ["android", "linux", "windows", "macos", "freebsd"]
    );

    let empty = parse_setup_descriptor_json(&base(Some(json!([])))).unwrap();
    assert_eq!(
        empty.platforms,
        ["android", "linux", "windows", "macos", "freebsd"]
    );

    let partial =
        parse_setup_descriptor_json(&base(Some(json!(["macOS", "linux", "linux"])))).unwrap();
    assert_eq!(partial.platforms, ["linux", "macos"]);

    let err = parse_setup_descriptor_json(&base(Some(json!(["android", "beos"])))).unwrap_err();
    assert!(format!("{err:?}").contains("beos"), "{err:?}");
}
