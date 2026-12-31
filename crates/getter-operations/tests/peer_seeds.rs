use getter_operations::local_settings::{handle_json_rpc, local_node_id};
use serde_json::{json, Value};
use std::{fs, path::Path};

const SEEDS: &str = "var/lib/getter/peer/seeds.json";

fn request(params: Value) -> Value {
    json!({"jsonrpc":"2.0", "method":"local.settings", "id":1, "params":params})
}

fn call(dir: &Path, params: Value) -> Value {
    serde_json::from_str(&handle_json_rpc(dir, &request(params))).unwrap()
}

#[test]
fn legacy_addresses_are_imported_once_without_identity_authority_or_url_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let id = local_node_id(dir).unwrap();
    let initial = call(dir, json!({"action":"peer_list"}));
    assert_eq!(initial["result"]["legacy_imported"], false);
    let legacy = json!({"action":"peer_list", "legacy":[
        {"name":"Office","endpoint":"tcp://10.0.0.2:7420"},
        {"name":"Phone","endpoint":"https://login:private@Local.Example/rpc?token=private"},
        {"name":"Home","endpoint":"http://[::1]:8000/rpc"},
        {"name":"Fix address","endpoint":"not an endpoint"}
    ]});
    let imported = call(dir, legacy.clone());
    assert_eq!(imported["result"]["legacy_imported"], true);
    let peers = imported["result"]["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 4);
    assert!(peers.iter().all(|p| p.get("id") == Some(&Value::Null)));
    assert_eq!(peers[0]["seeds"][0], "10.0.0.2:7420");
    assert_eq!(peers[1]["seeds"][0], "local.example:443");
    assert_eq!(peers[2]["seeds"][0], "[::1]:8000");
    assert_eq!(peers[3]["seeds"], json!([]));
    assert_eq!(peers[3]["name"], "Fix address");
    assert!(!fs::read_to_string(dir.join(SEEDS))
        .unwrap()
        .contains("private"));
    let repaired = call(
        dir,
        json!({"action":"peer_save", "key":peers[3]["key"], "name":"Fixed", "address":"New.Host:12", "force":true}),
    );
    assert_eq!(repaired["result"]["peers"][3]["seeds"][0], "new.host:12");
    let removed = call(dir, json!({"action":"peer_remove", "key":peers[0]["key"]}));
    assert_eq!(removed["result"]["peers"].as_array().unwrap().len(), 3);
    assert_eq!(call(dir, legacy), removed);
    assert_eq!(local_node_id(dir).unwrap(), id);
    let backup = call(dir, json!({"action":"backup"}));
    assert!(backup["result"]["node_id_file"].is_object());
    assert!(!backup.to_string().contains("new.host"));
}

#[test]
fn old_absolute_names_and_bare_rpc_paths_keep_only_the_authority() {
    let temp = tempfile::tempdir().unwrap();
    let legacy = json!({"action":"peer_list", "legacy":[
        {"name":"Absolute", "endpoint":"tcp://Desk.Example.:7420"},
        {"name":"Bare", "endpoint":"desk:7420/rpc"},
        {"name":"Private", "endpoint":"user:private@[::1]:7000/rpc?token=private"},
        {"name":"Invalid", "endpoint":"desk..:7420"}
    ]});
    let imported = call(temp.path(), legacy);
    let seeds: Vec<_> = imported["result"]["peers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| &p["seeds"])
        .collect();
    assert_eq!(
        seeds,
        [
            &json!(["desk.example.:7420"]),
            &json!(["desk:7420"]),
            &json!(["[::1]:7000"]),
            &json!([])
        ]
    );
    let raw = json!({"action":"peer_save", "address":"desk:7420/rpc", "force":true});
    assert_eq!(call(temp.path(), raw)["error"]["code"], -32602);
}

#[test]
fn only_the_local_route_can_manage_seeds_and_force_does_not_establish_trust() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let save = json!({"action":"peer_save", "address":"host:7420", "name":"PC", "force":true});
    let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir,
        &request(save.clone()).to_string(),
    ))
    .unwrap();
    assert_eq!(remote["error"]["code"], -32601);
    let mut normal = save.clone();
    normal["force"] = json!(false);
    let failed = call(dir, normal);
    assert_eq!(failed["error"]["code"], -32001);
    assert!(failed["error"]["message"]
        .as_str()
        .unwrap()
        .contains("--force"));
    for field in ["id", "token", "grants", "verified"] {
        let mut forged = save.clone();
        forged[field] = json!("not allowed");
        assert_eq!(call(dir, forged)["error"]["code"], -32602);
    }
    assert!(!dir.join(SEEDS).exists());
    let saved = call(dir, save.clone());
    assert_eq!(saved["result"]["peers"][0].get("id"), Some(&Value::Null));
    assert_eq!(call(dir, save), saved);
    let blank = json!({"action":"peer_save", "key":saved["result"]["peers"][0]["key"],
        "name":"  ", "address":"changed:7000", "force":true});
    assert_eq!(call(dir, blank)["error"]["code"], -32602);
    assert_eq!(call(dir, json!({"action":"peer_list"})), saved);
}

#[test]
fn failed_contacts_never_save_or_suggest_force_for_identity_errors() {
    use getter_operations::local_settings::{
        handle_json_rpc_with_pairing,
        pairing::{Action, Failure},
    };
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let add = request(json!({"action":"peer_save", "address":"Desk:7420"}));
    for (failure, code) in [
        (Failure::Unreachable, -32010),
        (Failure::IdentityMismatch, -32011),
        (Failure::BindingMismatch, -32012),
        (Failure::Unconfirmed, -32014),
    ] {
        let result = handle_json_rpc_with_pairing(dir, &add, |action| {
            let Action::Connect(target) = action else {
                panic!("expected contact")
            };
            assert_eq!(target.address, "desk:7420");
            Err(failure.into())
        });
        let response: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(response["error"]["code"], code);
        assert_eq!(result.contains("--force"), code == -32010);
    }
    assert!(!dir.join(SEEDS).exists());
}

#[test]
fn a_local_decision_without_a_live_connection_never_creates_a_binding() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let answer = json!({"action":"peer_decide", "pairing_id":"old-attempt",
        "peer_fingerprint":"ab".repeat(32), "permissions":["control"]});
    assert_eq!(call(dir, answer.clone())["error"]["code"], -32014);
    let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir,
        &request(answer).to_string(),
    ))
    .unwrap();
    assert_eq!(remote["error"]["code"], -32601);
    assert!(!dir.join("var/lib/getter/peer/grants.json").exists());
    assert!(!dir.join(SEEDS).exists());
}

#[test]
fn peer_reconciliation_is_configured_only_by_the_local_host() {
    const INTERVAL: &str = "var/lib/getter/peer/reconcile-seconds.json";
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let read = || call(dir, json!({"action":"peer_reconcile"}));
    let set = |seconds: Value| json!({"action":"set_peer_reconcile", "seconds": seconds});
    assert_eq!(read()["result"]["seconds"], 0);
    let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir,
        &request(set(json!(60))).to_string(),
    ))
    .unwrap();
    assert_eq!(remote["error"]["code"], -32601);
    assert_eq!(read()["result"]["seconds"], 0);
    assert_eq!(call(dir, set(json!(120)))["result"]["seconds"], 120);
    for invalid in [
        json!(-1),
        json!(0.5),
        json!("1"),
        json!(4294967296_u64),
        Value::Null,
    ] {
        assert_eq!(call(dir, set(invalid))["error"]["code"], -32602);
    }
    assert_eq!(read()["result"]["seconds"], 120);
    let backup = call(dir, json!({"action":"backup"}));
    let files = backup["result"]["files"].as_array().expect("backup failed");
    for file in files {
        assert_ne!(file["path"].as_str().unwrap(), INTERVAL);
    }
    let path = dir.join(INTERVAL);
    for damaged in ["-1", "null", "{}", &" ".repeat(1025)] {
        fs::write(&path, damaged).unwrap();
        assert_eq!(read()["error"]["code"], -32603);
        assert_eq!(fs::read_to_string(&path).unwrap(), damaged);
    }
    assert_eq!(call(dir, set(json!(0)))["result"]["seconds"], 0);
    assert_eq!(read()["result"]["seconds"], 0);
}

#[test]
fn pairing_defaults_are_only_preselections_and_an_empty_selection_survives_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let defaults = json!({"action":"pairing_permissions"});
    let initial = call(dir, defaults.clone());
    let all = json!(["inventory", "cache", "forward", "control"]);
    assert_eq!(initial["result"]["available"], all);
    assert_eq!(initial["result"]["permissions"], all);
    let set = |permissions: Value| {
        call(
            dir,
            json!({"action":"set_pairing_permissions", "permissions":permissions}),
        )
    };
    assert_eq!(
        set(json!(["inventory"]))["result"]["permissions"],
        json!(["inventory"])
    );
    let draft = call(
        dir,
        json!({"action":"pairing_permissions", "permissions":["cache","forward"]}),
    );
    assert_eq!(draft["result"]["permissions"], json!(["cache", "forward"]));
    assert_eq!(
        call(dir, defaults.clone())["result"]["permissions"],
        json!(["inventory"])
    );
    for invalid in [json!(["admin"]), json!(["cache", "cache"]), Value::Null] {
        assert_eq!(set(invalid)["error"]["code"], -32602);
    }
    assert_eq!(
        call(dir, defaults.clone())["result"]["permissions"],
        json!(["inventory"])
    );
    let external = request(json!({"action":"set_pairing_permissions", "permissions":["control"]}));
    let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir,
        &external.to_string(),
    ))
    .unwrap();
    assert_eq!(remote["error"]["code"], -32601);
    assert_eq!(set(json!([]))["result"]["permissions"], json!([]));
    assert_eq!(call(dir, defaults)["result"]["permissions"], json!([]));
    assert!(!dir.join(SEEDS).exists());
    assert!(!call(dir, json!({"action":"backup"}))
        .to_string()
        .contains("pairing-permissions"));
}

#[test]
fn damaged_presets_do_not_reselect_all_or_prevent_an_address_only_save() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let file = dir.join("var/lib/getter/peer/pairing-permissions.json");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, br#"["admin"]"#).unwrap();
    let get = json!({"action":"pairing_permissions"});
    assert_eq!(call(dir, get.clone())["error"]["code"], -32603);
    let mut save = json!({"action":"peer_save", "address":"node:7420"});
    assert_eq!(call(dir, save.clone())["error"]["code"], -32603);
    save["force"] = json!(true);
    assert_eq!(
        call(dir, save)["result"]["peers"][0].get("id"),
        Some(&Value::Null)
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), r#"["admin"]"#);
    #[cfg(unix)]
    {
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(dir.join(SEEDS), &file).unwrap();
        let set = json!({"action":"set_pairing_permissions","permissions":[]});
        assert_eq!(call(dir, set)["error"]["code"], -32603);
        assert!(file.is_symlink());
    }
}

#[test]
fn failed_import_keeps_the_old_list_and_can_be_retried() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let saved = call(
        dir,
        json!({"action":"peer_save", "address":"node:4000", "force":true}),
    );
    let oversized = json!({"action":"peer_list", "legacy":[{"name":"x".repeat(1024 * 1024), "endpoint":"pc:7420"}]});
    assert_eq!(call(dir, oversized)["error"]["code"], -32603);
    assert_eq!(call(dir, json!({"action":"peer_list"})), saved);
    let migrated = call(
        dir,
        json!({"action":"peer_list", "legacy":[{"name":"PC", "endpoint":"pc:7420"}]}),
    );
    assert_eq!(migrated["result"]["peers"].as_array().unwrap().len(), 2);
    assert_eq!(migrated["result"]["legacy_imported"], true);
}

#[test]
fn parallel_import_and_add_cannot_lose_or_duplicate_entries() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for i in 0..4 {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                let params = if i < 2 {
                    json!({"action":"peer_list", "legacy":[{"name":"PC", "endpoint":"pc:7420"}]})
                } else {
                    json!({"action":"peer_save", "address":format!("host{i}:7420"), "force":true})
                };
                assert!(call(dir, params)["result"].is_object());
            });
        }
    });
    let saved = call(dir, json!({"action":"peer_list"}));
    let peers = saved["result"]["peers"].as_array().unwrap();
    let mut addresses: Vec<_> = peers
        .iter()
        .map(|peer| peer["seeds"][0].as_str().unwrap())
        .collect();
    addresses.sort_unstable();
    assert_eq!(addresses, ["host2:7420", "host3:7420", "pc:7420"]);
}

#[test]
fn damaged_or_linked_seed_storage_cannot_be_silently_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let path = dir.join(SEEDS);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "broken").unwrap();
    let save = json!({"action":"peer_save", "address":"host:7420", "force":true});
    assert_eq!(call(dir, save.clone())["error"]["code"], -32603);
    assert_eq!(fs::read_to_string(&path).unwrap(), "broken");
    #[cfg(unix)]
    {
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), &path).unwrap();
        assert_eq!(call(dir, save)["error"]["code"], -32603);
        assert!(path.is_symlink());
    }
}
