use getter_core::provider_setup::{InMemorySecretStore, SecretStore};
use getter_operations::credentials_registry::{self, CredentialKind, UpsertCredentialInput};
use getter_operations::provider_discover::{self, ListStarredOptions};
use getter_operations::{handle_json_rpc_at, provider_secrets};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{mpsc, Arc};
use std::thread;

fn spawn_multi_mock_server(responses: Vec<String>) -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for resp in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}"), rx)
}

fn http_resp(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(body);
    out
}

#[test]
fn multiple_self_hosted_instances_and_strict_host_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemorySecretStore::new());
    provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

    // Add TWO self-hosted GitLab instances alongside official gitlab.com
    let add1: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0", "id": 1,
            "method": "provider.instances.add",
            "params": {
                "provider_id": "gitlab",
                "label": "Company GitLab",
                "base_url": "https://git.company.example",
                "slug": "company"
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(add1["result"]["instance"]["id"], "gitlab:company");

    let add2: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0", "id": 2,
            "method": "provider.instances.add",
            "params": {
                "provider_id": "gitlab",
                "label": "Homelab GitLab",
                "base_url": "https://gitlab.homelab.example",
                "slug": "homelab"
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(add2["result"]["instance"]["id"], "gitlab:homelab");

    // Official + 2 custom GitLab instances all listed
    let list_val: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0", "id": 3,
            "method": "provider.instances.list",
            "params": { "provider_id": "gitlab" }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(list_val["result"]["instances"].as_array().unwrap().len(), 3);

    // Cannot remove built-in official instance
    let rm_builtin: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0", "id": 4,
            "method": "provider.instances.remove",
            "params": { "id": "gitlab" }
        })
        .to_string(),
    ))
    .unwrap();
    assert!(rm_builtin["error"].is_object());

    // Bind distinct PATs to gitlab:company and gitlab:homelab
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("pat_company".to_owned()),
            kind: CredentialKind::Pat,
            label: "Company PAT".to_owned(),
            source_ids: vec!["gitlab:company".to_owned()],
            repo_regex: None,
            username_hint: None,
            secrets: BTreeMap::from([("token".to_owned(), "glpat-company-only".to_owned())]),
        },
    )
    .unwrap();
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("pat_homelab".to_owned()),
            kind: CredentialKind::Pat,
            label: "Homelab PAT".to_owned(),
            source_ids: vec!["gitlab:homelab".to_owned()],
            repo_regex: None,
            username_hint: None,
            secrets: BTreeMap::from([("token".to_owned(), "glpat-homelab-only".to_owned())]),
        },
    )
    .unwrap();

    // Strict isolation: gitlab:company PAT matches ONLY https://git.company.example
    let ok_company = credentials_registry::resolve_pats_for_request(
        dir.path(),
        "gitlab:company",
        "https://git.company.example/api/v4/projects",
        None,
        None,
    );
    assert_eq!(ok_company.len(), 1);
    assert_eq!(ok_company[0].2, "glpat-company-only");

    // Must NEVER resolve for gitlab.com, gitlab.homelab.example, mirror, or plaintext HTTP
    assert!(credentials_registry::resolve_pats_for_request(
        dir.path(),
        "gitlab:company",
        "https://gitlab.com/api/v4/projects",
        None,
        None
    )
    .is_empty());
    assert!(credentials_registry::resolve_pats_for_request(
        dir.path(),
        "gitlab:company",
        "https://gitlab.homelab.example/api/v4/projects",
        None,
        None
    )
    .is_empty());
    assert!(credentials_registry::resolve_pats_for_request(
        dir.path(),
        "gitlab:company",
        "http://git.company.example/api/v4/projects",
        None,
        None
    )
    .is_empty());

    // Plaintext metadata file must never contain secret values
    let raw_meta = std::fs::read_to_string(dir.path().join("etc/credentials.json")).unwrap();
    assert!(!raw_meta.contains("glpat-company-only"));
    assert!(!raw_meta.contains("glpat-homelab-only"));
}

#[test]
fn unified_credentials_regex_priority_legacy_bridge_and_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemorySecretStore::new());
    // Seed a legacy GitHub PAT directly in SecretStore
    store.put("github.pat", "ghp_legacy_seed").unwrap();
    provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

    // 1. Bidirectional legacy bridge: github.pat appears in credentials.list
    let list0: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "credentials.list", "params": {} })
            .to_string(),
    ))
    .unwrap();
    let creds0 = list0["result"]["credentials"].as_array().unwrap();
    assert!(creds0.iter().any(|c| c["id"] == "legacy_github_pat"));

    // 2. Invalid repo_regex is rejected
    let bad_regex: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0", "id": 2,
            "method": "credentials.upsert",
            "params": {
                "kind": "pat",
                "label": "Bad Regex",
                "source_ids": ["github"],
                "repo_regex": "[unclosed",
                "secrets": { "token": "ghp_bad" }
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(bad_regex["error"]["code"], -32602);

    // 3. Valid repo_regex scopes credential strictly to matching repos
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("org_only_pat".to_owned()),
            kind: CredentialKind::Pat,
            label: "MyOrg PAT".to_owned(),
            source_ids: vec!["github".to_owned()],
            repo_regex: Some("^my-org/.*".to_owned()),
            username_hint: None,
            secrets: BTreeMap::from([("token".to_owned(), "ghp_my_org_only".to_owned())]),
        },
    )
    .unwrap();

    let matched = credentials_registry::resolve_pats_for_request(
        dir.path(),
        "github",
        "https://api.github.com/repos/my-org/app/releases",
        Some("my-org/app"),
        None,
    );
    assert!(matched.iter().any(|(id, _, _)| id == "org_only_pat"));

    let unmatched = credentials_registry::resolve_pats_for_request(
        dir.path(),
        "github",
        "https://api.github.com/repos/other/app/releases",
        Some("other/app"),
        None,
    );
    assert!(!unmatched.iter().any(|(id, _, _)| id == "org_only_pat"));

    // 4. Priority ordering + automatic multi-account fallback on 401
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("gitee_acct_1".to_owned()),
            kind: CredentialKind::Pat,
            label: "Gitee Account 1".to_owned(),
            source_ids: vec!["gitee".to_owned()],
            repo_regex: None,
            username_hint: None,
            secrets: BTreeMap::from([("token".to_owned(), "gitee_expired_tok".to_owned())]),
        },
    )
    .unwrap();
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("gitee_acct_2".to_owned()),
            kind: CredentialKind::Pat,
            label: "Gitee Account 2".to_owned(),
            source_ids: vec!["gitee".to_owned()],
            repo_regex: None,
            username_hint: None,
            secrets: BTreeMap::from([("token".to_owned(), "gitee_good_tok".to_owned())]),
        },
    )
    .unwrap();

    // Set priority: acct_1 first, acct_2 second
    handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0", "id": 5,
            "method": "credentials.set_priority",
            "params": { "source_id": "gitee", "credential_ids": ["gitee_acct_1", "gitee_acct_2"] }
        })
        .to_string(),
    );

    let (base_url, rx) = spawn_multi_mock_server(vec![
        http_resp("401 Unauthorized", &[], r#"{"message":"401"}"#),
        http_resp(
            "200 OK",
            &[],
            r#"[{"full_name":"acme/demo","name":"demo","owner":{"login":"acme"},"html_url":"https://gitee.com/acme/demo","stargazers_count":9,"private":false}]"#,
        ),
    ]);

    let starred = provider_discover::list_starred_repositories(
        dir.path(),
        &ListStarredOptions {
            provider_id: "gitee".to_owned(),
            page: 1,
            per_page: 20,
            api_base_url: Some(base_url),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(starred.status, "ok");
    assert_eq!(starred.items.len(), 1);
    assert_eq!(starred.items[0].full_name, "acme/demo");
    let req1 = rx.recv().unwrap();
    let req2 = rx.recv().unwrap();
    assert!(req1.contains("Bearer gitee_expired_tok"));
    assert!(req2.contains("Bearer gitee_good_tok"));
}

#[test]
fn credentials_test_validates_ssh_key_password_and_pat() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemorySecretStore::new());
    provider_secrets::register_secret_store_for_data_dir(dir.path(), store);

    // Valid OpenSSH key
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("ssh_good".to_owned()),
            kind: CredentialKind::SshKey,
            label: "Good SSH Key".to_owned(),
            source_ids: vec!["all".to_owned()],
            repo_regex: None,
            username_hint: Some("git".to_owned()),
            secrets: BTreeMap::from([(
                "private_key".to_owned(),
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
                    .to_owned(),
            )]),
        },
    )
    .unwrap();

    // Malformed SSH key
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("ssh_bad".to_owned()),
            kind: CredentialKind::SshKey,
            label: "Bad SSH Key".to_owned(),
            source_ids: vec!["all".to_owned()],
            repo_regex: None,
            username_hint: None,
            secrets: BTreeMap::from([("private_key".to_owned(), "not-a-key".to_owned())]),
        },
    )
    .unwrap();

    let good_res: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({ "jsonrpc": "2.0", "id": 10, "method": "credentials.test", "params": { "id": "ssh_good" } }).to_string(),
    ))
    .unwrap();
    assert_eq!(good_res["result"]["valid"], true);
    assert_eq!(good_res["result"]["key_type"], "openssh");
    assert!(good_res["result"]["fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));
    assert!(!good_res.to_string().contains("BEGIN OPENSSH"));

    let bad_res: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({ "jsonrpc": "2.0", "id": 11, "method": "credentials.test", "params": { "id": "ssh_bad" } }).to_string(),
    ))
    .unwrap();
    assert_eq!(bad_res["result"]["valid"], false);
    assert_eq!(bad_res["result"]["status"], "invalid");

    // Azure DevOps PAT test via mock server
    credentials_registry::upsert_credential(
        dir.path(),
        UpsertCredentialInput {
            id: Some("az_pat".to_owned()),
            kind: CredentialKind::Pat,
            label: "Azure PAT".to_owned(),
            source_ids: vec!["azure_devops".to_owned()],
            repo_regex: None,
            username_hint: None,
            secrets: BTreeMap::from([("token".to_owned(), "az_secret_pat_123".to_owned())]),
        },
    )
    .unwrap();

    let (az_url, _rx) = spawn_multi_mock_server(vec![http_resp(
        "200 OK",
        &[],
        r#"{"authenticatedUser":{"customDisplayName":"Xiangzhe"}}"#,
    )]);
    let az_res: Value = serde_json::from_str(&handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0", "id": 12,
            "method": "credentials.test",
            "params": { "id": "az_pat", "api_base_url": az_url }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(az_res["result"]["valid"], true);
    assert_eq!(az_res["result"]["account"], "Xiangzhe");
    assert!(!az_res.to_string().contains("az_secret_pat_123"));
}
