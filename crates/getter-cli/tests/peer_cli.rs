use getter_cli::ExitCode;
use serde_json::Value;
use std::{path::Path, process::Command};

fn getter(dir: &Path, args: &[&str], expected: ExitCode) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_getter-cli"))
        .arg("--data-dir")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(expected.code()),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

fn peer(dir: &Path, args: &[&str], expected: ExitCode) -> Value {
    getter(dir, &[&["peer"][..], args].concat(), expected)
}

#[test]
fn peer_reconcile_seconds_are_local_and_survive_restart() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let read = || getter(dir, &["config", "peer-reconcile"], ExitCode::Success);
    let write = |seconds: &str, status| {
        getter(
            dir,
            &["config", "peer-reconcile", "--seconds", seconds],
            status,
        )
    };
    let initial = read();
    assert_eq!(initial["command"], "config peer-reconcile");
    assert_eq!(initial["data"]["seconds"], 0);
    assert_eq!(write("120", ExitCode::Success)["data"], read()["data"]);
    for invalid in ["", "-1", "0.5", "4294967296", "never"] {
        write(invalid, ExitCode::Usage);
    }
    assert_eq!(read()["data"]["seconds"], 120);
    write("0", ExitCode::Success);
    assert_eq!(read()["data"], initial["data"]);
    assert!(!dir.join("var/lib/getter/peer/node-id").exists());
}

#[test]
fn per_attempt_permissions_do_not_grant_or_change_the_default() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let config = |args: &[&str]| {
        getter(
            dir,
            &[&["config", "pairing-permissions"][..], args].concat(),
            ExitCode::Success,
        )
    };
    let initial = config(&[]);
    assert_eq!(initial["command"], "config pairing-permissions");
    assert_eq!(
        initial["data"]["permissions"],
        serde_json::json!(["inventory", "cache", "forward", "control"])
    );
    config(&["--permission", "inventory"]);
    for (args, choice) in [
        (&["--permission", "cache,forward"][..], "cache,forward"),
        (&[][..], "inventory"),
    ] {
        let result = peer(
            dir,
            &[&["add", "desk:7420"][..], args].concat(),
            ExitCode::GenericFailure,
        );
        assert_eq!(result["error"]["code"], "peer.pairing_unavailable");
        assert!(result["error"]["detail"].as_str().unwrap().contains(choice));
    }
    for raw in ["", "inventory,", "admin", "cache,cache", "none,control"] {
        peer(
            dir,
            &["add", "desk:7420", "--permission", raw],
            ExitCode::Usage,
        );
    }
    peer(
        dir,
        &["add", "desk:7420", "--force", "--permission", "control"],
        ExitCode::Usage,
    );
    assert_eq!(
        config(&[])["data"]["permissions"],
        serde_json::json!(["inventory"])
    );
    config(&["--permission", "none"]);
    assert_eq!(config(&[])["data"]["permissions"], serde_json::json!([]));
    assert_eq!(
        peer(dir, &["list"], ExitCode::Success)["data"]["peers"],
        serde_json::json!([])
    );
}

#[test]
fn offline_inventory_subscription_survives_restart_without_changing_access() {
    use getter_operations::local_settings::{grants::PeerSession, local_node_id};
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let id = "6b7f65f1-d448-44dc-9d14-648efc275752";
    let read = || peer(dir, &["subscription", id], ExitCode::Success);
    let write = |view: &Value, choice, status| {
        let hash = view["data"]["base_hash"].as_str().unwrap();
        peer(
            dir,
            &[
                "subscription",
                id,
                "--base-hash",
                hash,
                "--inventory",
                choice,
            ],
            status,
        )
    };
    peer(dir, &["subscription", id], ExitCode::Usage);
    peer(dir, &["inventory", id], ExitCode::Usage);
    PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [1; 32],
        id,
        [2; 32],
    )
    .unwrap()
    .commit_confirmed(vec!["control".into()])
    .unwrap();
    let grant = || peer(dir, &["permissions", id], ExitCode::Success);
    let before = grant();
    let initial = read();
    assert_eq!(initial["command"], "peer subscription");
    assert_eq!(initial["data"]["peer_id"], id);
    assert_eq!(initial["data"]["peer_fingerprint"], "02".repeat(32));
    assert_eq!(initial["data"]["inventory"], false);
    peer(
        dir,
        &["subscription", id, "--inventory", "on"],
        ExitCode::Usage,
    );
    write(&initial, "yes", ExitCode::Usage);
    write(&before, "on", ExitCode::Usage);
    let enabled = write(&initial, "on", ExitCode::Success);
    assert_eq!(enabled["data"]["inventory"], true);
    assert_eq!(read(), enabled);
    assert_eq!(write(&enabled, "on", ExitCode::Success), enabled);
    assert_eq!(grant(), before);
    let disabled = write(&enabled, "off", ExitCode::Success);
    assert_eq!(disabled["data"]["inventory"], false);
    write(&initial, "on", ExitCode::Usage);
    assert_eq!(read(), disabled);
    peer(dir, &["inventory", id, "--refresh"], ExitCode::Usage);
    let copy = peer(dir, &["inventory", id], ExitCode::Success);
    assert_eq!(copy["command"], "peer inventory");
    assert_eq!(
        copy["data"],
        serde_json::json!({"peer_id":id, "peer_fingerprint":"02".repeat(32), "cached_inventory":null})
    );
    assert_eq!(grant(), before);
    assert!(!dir.join("cache.db").exists());
}

#[test]
fn unpair_requires_the_current_preview_and_keeps_addresses_only_on_request() {
    use getter_operations::local_settings::{grants::PeerSession, local_node_id, pairing::Target};
    use serde_json::json;
    let id = "6b7f65f1-d448-44dc-9d14-648efc275752";
    for keep in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        PeerSession::from_transport(
            dir,
            &local_node_id(dir).unwrap().to_string(),
            [1; 32],
            id,
            [2; 32],
        )
        .unwrap()
        .with_target(Target::new(None, "pc:7420", None).unwrap())
        .commit_confirmed(vec!["control".into()])
        .unwrap();
        let list = || peer(dir, &["list"], ExitCode::Success)["data"].take();
        let before = list();
        let preview = || peer(dir, &["unpair", id], ExitCode::Success);
        let first = preview();
        assert_eq!(first["command"], "peer unpair");
        assert_eq!(first["data"]["peer_id"], id);
        assert_eq!(first["data"]["peer_fingerprint"], "02".repeat(32));
        assert_eq!(first["data"]["addresses"], json!(["pc:7420"]));
        let hash = first["data"]["base_hash"].as_str().unwrap();
        peer(dir, &["unpair", id, "--confirm"], ExitCode::Usage);
        peer(dir, &["unpair", id, "--base-hash", hash], ExitCode::Usage);
        peer(dir, &["unpair", id, "--keep-addresses"], ExitCode::Usage);
        assert_eq!(list(), before);
        let key = before["peers"][0]["key"].as_str().unwrap();
        peer(dir, &["edit", key, "new:7420"], ExitCode::Success);
        let commit = |hash: &str, status| {
            let mut args = vec!["unpair", id, "--base-hash", hash, "--confirm"];
            if keep {
                args.push("--keep-addresses");
            }
            peer(dir, &args, status)
        };
        commit(hash, ExitCode::Usage);
        let updated = preview();
        assert_eq!(updated["data"]["addresses"], json!(["new:7420"]));
        let hash = updated["data"]["base_hash"].as_str().unwrap();
        let after = commit(hash, ExitCode::Success);
        assert_eq!(after["data"], list());
        let entries = after["data"]["peers"].as_array().unwrap();
        assert_eq!(entries.len(), usize::from(keep));
        if keep {
            assert_eq!(entries[0].get("id"), Some(&Value::Null));
            assert_eq!(entries[0]["seeds"], json!(["new:7420"]));
        }
        commit(hash, ExitCode::Usage);
    }
}

#[test]
fn offline_permission_edits_do_not_change_presets_or_accept_stale_choices() {
    use getter_operations::local_settings::{grants::PeerSession, local_node_id};
    use serde_json::json;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let id = "6b7f65f1-d448-44dc-9d14-648efc275752";
    let read = || peer(dir, &["permissions", id], ExitCode::Success);
    let preset = || getter(dir, &["config", "pairing-permissions"], ExitCode::Success);
    let defaults = preset();
    peer(dir, &["permissions", id], ExitCode::Usage);
    PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [1; 32],
        id,
        [2; 32],
    )
    .unwrap()
    .commit_confirmed(vec!["control".into()])
    .unwrap();
    let initial = read();
    assert_eq!(initial["command"], "peer permissions");
    assert_eq!(initial["data"]["permissions"], json!(["control"]));
    let write = |view: &Value, selected, status| {
        let hash = view["data"]["base_hash"].as_str().unwrap();
        peer(
            dir,
            &[
                "permissions",
                id,
                "--base-hash",
                hash,
                "--permission",
                selected,
            ],
            status,
        )
    };
    peer(
        dir,
        &["permissions", id, "--permission", "none"],
        ExitCode::Usage,
    );
    write(&initial, "cache,cache", ExitCode::Usage);
    let cleared = write(&initial, "none", ExitCode::Success);
    assert_eq!(cleared["data"]["permissions"], json!([]));
    write(&initial, "control", ExitCode::Usage);
    assert_eq!(read(), cleared);
    let updated = write(&cleared, "inventory,cache", ExitCode::Success);
    assert_eq!(
        updated["data"]["permissions"],
        json!(["inventory", "cache"])
    );
    assert_eq!(
        peer(dir, &["list"], ExitCode::Success)["data"]["peers"][0]["permissions"],
        updated["data"]["permissions"]
    );
    assert_eq!(preset(), defaults);
}

#[test]
fn pairing_failure_does_not_save_but_explicit_force_saves_an_unbound_seed() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let address = "127.0.0.1:7420";
    let failed = peer(dir, &["add", address], ExitCode::GenericFailure);
    assert_eq!(failed["error"]["code"], "peer.pairing_unavailable");
    assert!(failed["error"]["detail"]
        .as_str()
        .unwrap()
        .contains("--force"));
    assert_eq!(
        peer(dir, &["list"], ExitCode::Success)["data"]["peers"],
        serde_json::json!([])
    );
    let added = peer(
        dir,
        &["add", address, "--name", "PC", "--force"],
        ExitCode::Success,
    );
    assert_eq!(added["command"], "peer add");
    let entry = &added["data"]["peers"][0];
    assert_eq!(entry.get("id"), Some(&Value::Null));
    assert_eq!(entry["seeds"], serde_json::json!([address]));
    assert_eq!(entry["name"], "PC");
    let key = entry["key"].as_str().unwrap();
    assert_eq!(
        peer(dir, &["list"], ExitCode::Success)["data"],
        added["data"]
    );
    let edited = peer(dir, &["edit", key, "[::1]:7000"], ExitCode::Success);
    assert_eq!(edited["command"], "peer edit");
    assert_eq!(edited["data"]["peers"][0]["key"], key);
    assert_eq!(edited["data"]["peers"][0]["name"], "PC");
    assert_eq!(edited["data"]["peers"][0]["seeds"][0], "[::1]:7000");
    let removed = peer(dir, &["remove", key], ExitCode::Success);
    assert_eq!(removed["command"], "peer remove");
    assert_eq!(removed["data"]["peers"], serde_json::json!([]));
}

#[test]
fn only_an_explicit_host_admission_can_complete_a_cli_review() {
    use getter_cli::{run_with_pairing, PairingHost, PairingReply};
    use getter_operations::local_settings::pairing::{Action, Prompt};
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let args = [
        "--data-dir",
        dir.to_str().unwrap(),
        "peer",
        "add",
        "pc:7420",
    ];
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let fingerprint = "ab".repeat(32);
    for (address, input, code) in [
        (
            "other:7420",
            format!("none\n{fingerprint}\n"),
            "peer.unconfirmed",
        ),
        ("pc:7420", format!("none\n{fingerprint}"), "peer.cancelled"),
        (
            "pc:7420",
            format!("none\n{fingerprint}\n"),
            "peer.unconfirmed",
        ),
    ] {
        let mut terminal = Vec::new();
        let mut answered = false;
        let mut contact = |_: &Path, action| {
            if let Action::Decide(answer) = action {
                assert!(!answered);
                answered = true;
                assert_eq!(answer.pairing_id, "one");
                if code == "peer.cancelled" {
                    assert_eq!(answer.peer_fingerprint, None);
                    assert_eq!(answer.permissions, None);
                    return Ok(PairingReply::Paired);
                }
                assert_eq!(
                    answer.peer_fingerprint.as_deref(),
                    Some(fingerprint.as_str())
                );
                assert_eq!(answer.permissions, Some(vec![]));
            }
            Ok(PairingReply::Review(
                Prompt {
                    recheck: false,
                    pairing_id: "one".into(),
                    address: address.into(),
                    peer_id: "6b7f65f1-d448-44dc-9d14-648efc275752".into(),
                    local_fingerprint: "ba".repeat(32),
                    peer_fingerprint: fingerprint.clone(),
                    permissions: vec!["cache".into()],
                    available: vec!["cache".into()],
                },
                tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            ))
        };
        let output = run_with_pairing(
            args,
            &mut terminal,
            Some(PairingHost {
                runtime: &rt,
                input: &mut input.as_bytes(),
                contact: &mut contact,
            }),
        );
        assert_eq!(answered, address == "pc:7420");
        assert_eq!(terminal.is_empty(), !answered);
        assert!(!output.stdout.contains(&"ba".repeat(32)));
        assert_eq!(output.exit_code, ExitCode::GenericFailure);
        let reply: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(reply["error"]["code"], code);
        assert!(!output.stdout.contains(&fingerprint));
    }
    let output = run_with_pairing(
        args.into_iter().chain(["--force"]),
        &mut std::io::sink(),
        Some(PairingHost {
            runtime: &rt,
            input: &mut tokio::io::empty(),
            contact: &mut |_, _| panic!("address-only save dialed"),
        }),
    );
    assert_eq!(output.exit_code, ExitCode::Success);
    let listed = peer(dir, &["list"], ExitCode::Success);
    let rows = listed["data"]["peers"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("id"), Some(&Value::Null));
    assert_eq!(rows[0]["seeds"], serde_json::json!(["pc:7420"]));
}

#[test]
fn an_open_terminal_without_a_newline_cannot_hold_a_review_forever() {
    use getter_cli::{run_with_pairing, PairingHost, PairingReply};
    use getter_operations::local_settings::pairing::{Action, Prompt};
    use tokio::{
        io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader},
        time::{Duration, Instant},
    };
    let temp = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let (read, mut write) = duplex(256);
    let mut input = BufReader::new(read);
    let mut terminal = Vec::new();
    let deadline = rt.block_on(async {
        write.write_all(b"none\npartial").await.unwrap();
        Instant::now() + Duration::from_secs(5)
    });
    let result = run_with_pairing(
        [
            "--data-dir",
            temp.path().to_str().unwrap(),
            "peer",
            "add",
            "pc:7420",
        ],
        &mut terminal,
        Some(PairingHost {
            runtime: &rt,
            input: &mut input,
            contact: &mut |_, action| match action {
                Action::Connect(_) => Ok(PairingReply::Review(
                    Prompt {
                        recheck: false,
                        pairing_id: "attempt".into(),
                        address: "pc:7420".into(),
                        peer_id: "6b7f65f1-d448-44dc-9d14-648efc275752".into(),
                        local_fingerprint: "ab".repeat(32),
                        peer_fingerprint: "cd".repeat(32),
                        permissions: vec![],
                        available: vec!["cache".into()],
                    },
                    deadline,
                )),
                Action::Decide(_) => panic!("a timeout is not a user decision"),
            },
        }),
    );
    let reply: Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(reply["error"]["code"], "peer.unconfirmed");
    assert_eq!(result.exit_code, ExitCode::GenericFailure);
    rt.block_on(async {
        assert!(Instant::now() >= deadline && Instant::now() < deadline + Duration::from_millis(5));
        write.write_all(b"next\n").await.unwrap();
        drop(write);
        let mut next = String::new();
        input.read_line(&mut next).await.unwrap();
        assert_eq!(next, "next\n");
    });
}

#[test]
fn force_never_overrides_validation_or_accepts_an_identity() {
    let temp = tempfile::tempdir().unwrap();
    for address in [
        "",
        "10.0.0.1",
        "[::1]:0",
        "host:65536",
        "bad host:12",
        "https://host:443/rpc",
        "user@host:19",
        "0.0.0.0:123",
        "999.0.0.1:1",
    ] {
        peer(temp.path(), &["add", address, "--force"], ExitCode::Usage);
    }
    peer(
        temp.path(),
        &["add", "host:7420", "--force", "--force"],
        ExitCode::Usage,
    );
    peer(
        temp.path(),
        &["add", "host:7420", "--id", "pc", "--force"],
        ExitCode::Usage,
    );
    assert_eq!(
        peer(temp.path(), &["list"], ExitCode::Success)["data"]["peers"],
        serde_json::json!([])
    );
}
