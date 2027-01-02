use getter_operations::local_settings::{handle_json_rpc, local_node_id};
use getter_operations::startup::bootstrap_data_dir;
use serde_json::{json, Value};
use std::fs;
use std::sync::Barrier;

const NODE_ID: &str = "var/lib/getter/peer/node-id";

#[test]
fn concurrent_first_use_returns_one_uuid_v4() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let start = Barrier::new(8);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    local_node_id(dir).unwrap()
                })
            })
            .collect();
        let ids: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        let stored = local_node_id(dir).unwrap();
        assert_eq!(stored.get_version(), Some(uuid::Version::Random));
        assert_eq!(stored.get_variant(), uuid::Variant::RFC4122);
        assert!(ids.iter().all(|id| *id == stored));
    });
}

#[test]
fn bootstrap_keeps_the_node_id_across_cache_reset_but_not_config_restore() {
    let original = tempfile::tempdir().unwrap();
    let dir = original.path();
    let first = bootstrap_data_dir(dir).unwrap();
    let id = fs::read_to_string(dir.join(NODE_ID)).unwrap();
    assert_eq!(id.trim(), local_node_id(dir).unwrap().to_string());
    fs::remove_file(first.cache_db.path).unwrap();
    bootstrap_data_dir(dir).unwrap();
    assert_eq!(fs::read_to_string(dir.join(NODE_ID)).unwrap(), id);

    let restored = tempfile::tempdir().unwrap();
    fs::create_dir_all(restored.path().join("etc")).unwrap();
    fs::copy(
        dir.join("etc/permissions"),
        restored.path().join("etc/permissions"),
    )
    .unwrap();
    bootstrap_data_dir(restored.path()).unwrap();
    assert_ne!(
        fs::read_to_string(restored.path().join(NODE_ID)).unwrap(),
        id
    );
}

#[test]
fn only_a_confirmed_local_request_can_replace_the_id() {
    let dir = tempfile::tempdir().unwrap();
    let current = local_node_id(dir.path()).unwrap();
    let proposed = "db041104-5c80-450b-bcc9-c76814beae68";
    let request = |params: Value| json!({"jsonrpc":"2.0", "id":3, "method":"local.settings", "params":params});
    let call = |params| {
        serde_json::from_str::<Value>(&handle_json_rpc(dir.path(), &request(params))).unwrap()
    };
    let set = json!({"action":"set_node_id", "node_id":proposed, "confirm":true});
    let remote: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir.path(),
        &request(set.clone()).to_string(),
    ))
    .unwrap();
    assert_eq!(remote["error"]["code"], -32601);
    for params in [
        json!({"action":"set_node_id", "node_id":proposed}),
        json!({"action":"set_node_id", "node_id":proposed, "confirm":false}),
        json!({"action":"set_node_id", "node_id":"not an ID", "confirm":true}),
        json!({"action":"set_node_id", "node_id":"00000000-0000-0000-0000-000000000000", "confirm":true}),
    ] {
        assert_eq!(call(params)["error"]["code"], -32602);
    }
    assert_eq!(local_node_id(dir.path()).unwrap(), current);
    assert_eq!(call(set)["result"]["node_id"], proposed);
    assert_eq!(
        fs::read_to_string(dir.path().join(NODE_ID)).unwrap(),
        format!("{proposed}\n")
    );
}

#[cfg(unix)]
#[test]
fn bootstrap_neither_follows_nor_replaces_a_node_id_symlink() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join(NODE_ID);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let target = temp.path().join("other-node");
    std::os::unix::fs::symlink(&target, &path).unwrap();

    let bootstrap = bootstrap_data_dir(temp.path()).unwrap();
    assert!(bootstrap
        .diagnostics
        .iter()
        .any(|d| d.code == "peer.identity_unavailable"));
    assert_eq!(fs::read_link(&path).unwrap(), target);
    assert!(!target.exists());

    fs::write(&target, "db041104-5c80-450b-bcc9-c76814beae68\n").unwrap();
    assert!(local_node_id(temp.path()).is_err());
    assert_eq!(fs::read_link(&path).unwrap(), target);
}

#[test]
fn a_damaged_node_id_does_not_change_identity_or_disable_local_updates() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join(NODE_ID);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "broken").unwrap();
    let bootstrap = bootstrap_data_dir(temp.path()).unwrap();
    assert!(bootstrap
        .diagnostics
        .iter()
        .any(|d| d.code == "peer.identity_unavailable"));
    assert_eq!(fs::read_to_string(&path).unwrap(), "broken");
    fs::write(&path, "00000000-0000-0000-0000-000000000000").unwrap();
    assert!(local_node_id(temp.path()).is_err());
}
