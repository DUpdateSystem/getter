use getter_operations::hooks::{append_hook_logs_to_logdir, append_runtime_log_line};
use getter_operations::runtime_logs::{
    handle_json_rpc_with_buffer, redact_secrets, RuntimeLogBuffer, RuntimeLogQuery,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn messages(page: &getter_operations::runtime_logs::RuntimeLogsPage) -> Vec<String> {
    page.entries.iter().map(|e| e.message.clone()).collect()
}

fn ids(page: &getter_operations::runtime_logs::RuntimeLogsPage) -> Vec<u64> {
    page.entries.iter().map(|e| e.id).collect()
}

#[test]
fn ids_start_at_one_and_stay_monotonic_across_eviction() {
    let buffer = RuntimeLogBuffer::new(3);
    for i in 1..=5 {
        let id = buffer.record("info", "getter::test", &format!("m{i}"), None);
        assert_eq!(id, i);
    }
    let page = buffer.query(&RuntimeLogQuery::default());
    assert_eq!(ids(&page), vec![3, 4, 5]);
    assert_eq!(messages(&page), vec!["m3", "m4", "m5"]);
    assert_eq!(page.total_buffered, 3);
    assert_eq!(page.capacity, 3);
    assert_eq!(page.latest_id, 5);

    // Tail from before the eviction point reports the lost entries.
    let tail = buffer.query(&RuntimeLogQuery {
        since_id: Some(1),
        ..Default::default()
    });
    assert_eq!(ids(&tail), vec![3, 4, 5]);
    assert_eq!(tail.dropped_count, 1);
}

#[test]
fn clear_keeps_id_counter_advancing() {
    let buffer = RuntimeLogBuffer::new(10);
    buffer.record("info", "t", "a", None);
    buffer.record("info", "t", "b", None);
    assert_eq!(buffer.clear(), 2);
    assert!(buffer.is_empty());
    let id = buffer.record("info", "t", "c", None);
    assert_eq!(id, 3);
    let tail = buffer.query(&RuntimeLogQuery {
        since_id: Some(2),
        ..Default::default()
    });
    assert_eq!(ids(&tail), vec![3]);
    assert_eq!(tail.dropped_count, 0);

    buffer.clear();
    let after_clear = buffer.query(&RuntimeLogQuery {
        since_id: Some(1),
        ..Default::default()
    });
    assert!(after_clear.entries.is_empty());
    assert_eq!(after_clear.dropped_count, 2);
    assert_eq!(buffer.record("info", "t", "d", None), 4);
}

#[test]
fn since_id_pages_forward_without_skipping() {
    let buffer = RuntimeLogBuffer::new(100);
    for i in 1..=7 {
        buffer.record("info", "getter::test", &format!("m{i}"), None);
    }
    let first = buffer.query(&RuntimeLogQuery {
        since_id: Some(0),
        limit: Some(3),
        ..Default::default()
    });
    assert_eq!(ids(&first), vec![1, 2, 3]);
    assert_eq!(first.next_since_id, 3);
    assert_eq!(first.remaining, 4);

    let second = buffer.query(&RuntimeLogQuery {
        since_id: Some(first.next_since_id),
        limit: Some(3),
        ..Default::default()
    });
    assert_eq!(ids(&second), vec![4, 5, 6]);
    assert_eq!(second.next_since_id, 6);

    let third = buffer.query(&RuntimeLogQuery {
        since_id: Some(second.next_since_id),
        limit: Some(3),
        ..Default::default()
    });
    assert_eq!(ids(&third), vec![7]);
    assert_eq!(third.next_since_id, 7);
    assert_eq!(third.remaining, 0);

    let caught_up = buffer.query(&RuntimeLogQuery {
        since_id: Some(third.next_since_id),
        ..Default::default()
    });
    assert!(caught_up.entries.is_empty());
    assert_eq!(caught_up.next_since_id, 7);
}

#[test]
fn without_since_id_returns_newest_entries_chronologically() {
    let buffer = RuntimeLogBuffer::new(100);
    for i in 1..=5 {
        buffer.record("info", "getter::test", &format!("m{i}"), None);
    }
    let page = buffer.query(&RuntimeLogQuery {
        limit: Some(2),
        ..Default::default()
    });
    assert_eq!(ids(&page), vec![4, 5]);
    assert_eq!(page.next_since_id, 5);
}

#[test]
fn filters_by_minimum_level_and_target() {
    let buffer = RuntimeLogBuffer::new(100);
    buffer.record("debug", "getter::download", "d", None);
    buffer.record("info", "getter::download", "i", None);
    buffer.record("warn", "getter::sync", "w", None);
    buffer.record("error", "getter::provider::github", "e", None);
    buffer.record("WARNING", "getter::download", "w2", None);

    let warn_up = buffer.query(&RuntimeLogQuery {
        min_level: Some("warn".to_owned()),
        ..Default::default()
    });
    assert_eq!(messages(&warn_up), vec!["w", "e", "w2"]);

    let download = buffer.query(&RuntimeLogQuery {
        target: Some("download".to_owned()),
        ..Default::default()
    });
    assert_eq!(messages(&download), vec!["d", "i", "w2"]);

    let prefix = buffer.query(&RuntimeLogQuery {
        target: Some("getter::provider".to_owned()),
        min_level: Some("error".to_owned()),
        ..Default::default()
    });
    assert_eq!(messages(&prefix), vec!["e"]);
}

#[test]
fn limit_is_clamped_to_maximum() {
    let buffer = RuntimeLogBuffer::new(5000);
    for i in 0..1200 {
        buffer.record("info", "t", &format!("m{i}"), None);
    }
    let page = buffer.query(&RuntimeLogQuery {
        limit: Some(100_000),
        ..Default::default()
    });
    assert_eq!(page.entries.len(), 1000);
    assert_eq!(page.entries.last().unwrap().id, 1200);
}

#[test]
fn shrinking_capacity_evicts_oldest() {
    let buffer = RuntimeLogBuffer::new(5);
    for i in 1..=5 {
        buffer.record("info", "t", &format!("m{i}"), None);
    }
    buffer.set_capacity(2);
    let page = buffer.query(&RuntimeLogQuery::default());
    assert_eq!(ids(&page), vec![4, 5]);
    assert_eq!(buffer.record("info", "t", "m6", None), 6);
}

#[test]
fn timestamps_are_rfc3339_utc_with_millis() {
    let buffer = RuntimeLogBuffer::new(5);
    buffer.record("info", "t", "m", None);
    let page = buffer.query(&RuntimeLogQuery::default());
    let ts = &page.entries[0].timestamp;
    assert_eq!(ts.len(), 24, "{ts}");
    assert!(ts.ends_with('Z'), "{ts}");
    assert_eq!(&ts[10..11], "T");
    assert_eq!(&ts[19..20], ".");
}

#[test]
fn redacts_header_and_key_value_secrets() {
    let cases = [
        ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
        ("authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Proxy-Authorization: Basic cHJveHk6cHc=", "cHJveHk6cHc="),
        (
            "Cookie: SID=cookie-secret-1; HSID=cookie-secret-2",
            "cookie-secret-1",
        ),
        (
            "Cookie: SID=cookie-secret-1; HSID=cookie-secret-2",
            "cookie-secret-2",
        ),
        (
            "Set-Cookie: session=setcookie-secret; Path=/; HttpOnly",
            "setcookie-secret",
        ),
        ("X-App-Token: xapptoken-secret", "xapptoken-secret"),
        ("X-Api-Key=xapikey-secret", "xapikey-secret"),
        ("token=plain-token-secret", "plain-token-secret"),
        ("aas_token=aas-secret", "aas-secret"),
        ("auth_token: auth-secret", "auth-secret"),
        ("oauth_token=oauth-secret", "oauth-secret"),
        ("password=hunter2secret", "hunter2secret"),
        ("secret: topsecretvalue", "topsecretvalue"),
        ("github.pat=ghpat-secret-value", "ghpat-secret-value"),
        ("gitlab.pat=glpat-secret-value", "glpat-secret-value"),
        (
            r#"{"token": "json-token-secret", "ok": true}"#,
            "json-token-secret",
        ),
        (r#"{"password":"json-pass-secret"}"#, "json-pass-secret"),
        (
            "GET https://example.com/a?access_token=query-secret&x=1",
            "query-secret",
        ),
        (
            "request failed with Bearer bearer-secret-value",
            "bearer-secret-value",
        ),
        ("Basic basic-secret-value rejected", "basic-secret-value"),
        (
            "clone https://user:urlpassword@example.com/repo.git",
            "urlpassword",
        ),
    ];
    for (input, secret) in cases {
        let out = redact_secrets(input);
        assert!(!out.contains(secret), "{input:?} -> {out:?}");
        assert!(out.contains("[REDACTED]"), "{input:?} -> {out:?}");
    }
}

#[test]
fn redacts_token_literals() {
    let tokens = [
        "ghp_ABCDEFGHIJKLMNOP1234",
        "gho_ABCDEFGHIJKLMNOP1234",
        "ghu_ABCDEFGHIJKLMNOP1234",
        "ghs_ABCDEFGHIJKLMNOP1234",
        "ghr_ABCDEFGHIJKLMNOP1234",
        "github_pat_11ABCDEFG0abcdefghijkl_mnop",
        "glpat-ABCDEFGHIJKLMNOP1234",
    ];
    for token in tokens {
        let out = redact_secrets(&format!("using {token} for request"));
        assert_eq!(out, "using [REDACTED] for request", "{token}");
    }
}

#[test]
fn keeps_non_secret_text_intact() {
    for text in [
        "[retry] https://example.com/a.apk: timeout; retry 1/3 in 500 ms (kept 10 bytes)",
        "configure a GitHub token (github.pat) to raise the rate limit",
        "[mirror_fallback] https://ghproxy.example/x: download was rate limited",
    ] {
        assert_eq!(redact_secrets(text), text);
    }
}

#[test]
fn stored_entries_never_contain_secrets_in_messages_or_fields() {
    let buffer = RuntimeLogBuffer::new(100);
    let secrets = [
        "ghp_MESSAGESECRET0001",
        "field-auth-secret",
        "nested-cookie-secret",
        "array-token-secret",
        "numeric-token-secret",
    ];
    let mut fields = BTreeMap::new();
    fields.insert(
        "Authorization".to_owned(),
        json!("Bearer field-auth-secret"),
    );
    fields.insert(
        "headers".to_owned(),
        json!({ "Cookie": "SID=nested-cookie-secret", "Accept": "application/json" }),
    );
    fields.insert(
        "attempts".to_owned(),
        json!(["token=array-token-secret", { "aas_token": "numeric" }]),
    );
    fields.insert("access_token".to_owned(), json!(123456));
    fields.insert("password".to_owned(), json!("numeric-token-secret"));
    buffer.record(
        "warn",
        "getter::download",
        "auth failed with ghp_MESSAGESECRET0001",
        Some(fields),
    );
    let response = handle_json_rpc_with_buffer(
        &buffer,
        r#"{"jsonrpc":"2.0","id":1,"method":"runtime.logs","params":{}}"#,
    );
    for secret in secrets {
        assert!(!response.contains(secret), "{secret} leaked in {response}");
    }
    assert!(response.contains("application/json"));
    let parsed: Value = serde_json::from_str(&response).unwrap();
    let entry = &parsed["result"]["entries"][0];
    assert_eq!(entry["fields"]["Authorization"], "[REDACTED]");
    assert_eq!(entry["fields"]["headers"]["Cookie"], "[REDACTED]");
    assert_eq!(entry["fields"]["access_token"], "[REDACTED]");
}

#[test]
fn rpc_round_trip_filters_and_clears() {
    let buffer = RuntimeLogBuffer::new(100);
    buffer.record("debug", "getter::download", "one", None);
    buffer.record("info", "getter::download", "two", None);
    buffer.record("error", "getter::sync", "three", None);

    let call = |req: Value| -> Value {
        serde_json::from_str(&handle_json_rpc_with_buffer(&buffer, &req.to_string())).unwrap()
    };

    let resp = call(
        json!({"jsonrpc":"2.0","id":7,"method":"runtime.logs","params":{"level":"info","target":"download"}}),
    );
    assert_eq!(resp["id"], 7);
    let entries = resp["result"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["message"], "two");
    assert_eq!(entries[0]["level"], "info");
    assert_eq!(entries[0]["target"], "getter::download");
    assert_eq!(resp["result"]["next_since_id"], 3);
    assert_eq!(resp["result"]["total_buffered"], 3);

    let resp =
        call(json!({"jsonrpc":"2.0","id":8,"method":"runtime.logs","params":{"since_id":1}}));
    let got: Vec<u64> = resp["result"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_u64().unwrap())
        .collect();
    assert_eq!(got, vec![2, 3]);

    let resp =
        call(json!({"jsonrpc":"2.0","id":9,"method":"runtime.logs","params":{"level":"loud"}}));
    assert_eq!(resp["error"]["code"], -32602);
    let resp = call(json!({"jsonrpc":"2.0","id":10,"method":"runtime.logs","params":{"limit":0}}));
    assert_eq!(resp["error"]["code"], -32602);
    let resp =
        call(json!({"jsonrpc":"2.0","id":11,"method":"runtime.logs","params":{"since_id":-1}}));
    assert_eq!(resp["error"]["code"], -32602);

    let resp = call(json!({"jsonrpc":"2.0","id":12,"method":"runtime.logs.clear"}));
    assert_eq!(resp["result"]["cleared"], 3);
    let resp = call(json!({"jsonrpc":"2.0","id":13,"method":"runtime.logs"}));
    assert_eq!(resp["result"]["entries"].as_array().unwrap().len(), 0);
    assert_eq!(buffer.record("info", "t", "after", None), 4);
}

#[test]
fn runtime_logs_filter_exact_package_id_before_pagination() {
    let buffer = RuntimeLogBuffer::new(10);
    for package_id in [
        json!("app/foo-bin"),
        json!("app/foo"),
        json!("app/Foo"),
        json!("app/foo"),
        json!(42),
    ] {
        let fields = BTreeMap::from([("package_id".to_owned(), package_id)]);
        buffer.record("info", "getter::hooks", "app/foo", Some(fields));
    }
    buffer.record("info", "getter::hooks", "app/foo", None);

    let call = |params: Value| -> Value {
        let req = json!({"jsonrpc":"2.0","id":1,"method":"runtime.logs","params":params});
        serde_json::from_str(&handle_json_rpc_with_buffer(&buffer, &req.to_string())).unwrap()
    };
    let latest = call(json!({"package_id":"app/foo", "limit":1}));
    assert_eq!(latest["result"]["entries"][0]["id"], 4);
    assert_eq!(latest["result"]["next_since_id"], 6);

    let first = call(json!({"package_id":"app/foo", "since_id":0, "limit":1}));
    assert_eq!(first["result"]["entries"][0]["id"], 2);
    assert_eq!(first["result"]["remaining"], 1);
    let cursor = &first["result"]["next_since_id"];
    assert_eq!(cursor, 2);
    let second = call(json!({"package_id":"app/foo", "since_id":cursor, "limit":1}));
    assert_eq!(second["result"]["entries"][0]["id"], 4);
    assert_eq!(second["result"]["remaining"], 0);
    assert_eq!(second["result"]["next_since_id"], 6);

    assert_eq!(
        call(json!({}))["result"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
    assert_eq!(
        call(json!({"package_id":"42"}))["result"]["entries"],
        json!([])
    );
    assert_eq!(call(json!({"package_id":42}))["error"]["code"], -32602);
}

#[test]
fn portage_logdir_lines_are_mirrored_into_runtime_logs() {
    let dir = tempfile::tempdir().unwrap();
    let marker = format!("udb44-mirror-{}", std::process::id());
    let path = append_runtime_log_line(
        dir.path(),
        "downloads",
        &marker,
        &format!("[retry] {marker}: timeout; retry 1/3 Authorization: Bearer disk-secret-{marker}"),
    )
    .expect("log line written");
    // On-disk log behavior is unchanged.
    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(disk.contains(&format!("disk-secret-{marker}")));

    append_hook_logs_to_logdir(
        dir.path(),
        "hooks",
        &marker,
        &[],
        Some(&format!("{marker} hook failed")),
    );

    let resp: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir.path(),
        &json!({"jsonrpc":"2.0","id":1,"method":"runtime.logs","params":{"limit":1000}})
            .to_string(),
    ))
    .unwrap();
    let entries = resp["result"]["entries"].as_array().unwrap();
    let retry = entries
        .iter()
        .find(|e| e["fields"]["name"] == marker.as_str() && e["target"] == "getter::download")
        .expect("download line mirrored");
    assert_eq!(retry["level"], "warn");
    assert!(!retry["message"].as_str().unwrap().contains("disk-secret"));
    assert!(retry["message"].as_str().unwrap().contains("[REDACTED]"));

    let hook = entries
        .iter()
        .find(|e| e["fields"]["name"] == marker.as_str() && e["target"] == "getter::hooks")
        .expect("hook error mirrored");
    assert_eq!(hook["level"], "error");
    assert_eq!(hook["fields"]["package_id"], marker);
    assert!(retry["fields"].get("package_id").is_none());

    let clear: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir.path(),
        r#"{"jsonrpc":"2.0","id":2,"method":"runtime.logs.clear"}"#,
    ))
    .unwrap();
    assert!(clear["result"]["cleared"].as_u64().unwrap() >= 2);
}

#[test]
fn unknown_runtime_method_is_method_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let resp: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir.path(),
        r#"{"jsonrpc":"2.0","id":3,"method":"runtime.logs.nope"}"#,
    ))
    .unwrap();
    assert_eq!(resp["error"]["code"], -32601);
}
