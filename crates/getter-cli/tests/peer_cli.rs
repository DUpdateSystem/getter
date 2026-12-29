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
