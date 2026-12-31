//! Global `--json` flag acceptance across getter CLI commands.

use getter_cli::run;
use serde_json::Value;

fn json_stdout(args: &[&str]) -> Value {
    let output = run(args.iter().copied());
    serde_json::from_str(output.stdout.trim())
        .unwrap_or_else(|e| panic!("stdout is not JSON for {args:?}: {e}: {}", output.stdout))
}

#[test]
fn json_flag_is_accepted_before_and_after_every_subcommand() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_str().unwrap().to_owned();
    let init = run(["getter", "--data-dir", &dir, "init"]);
    assert_eq!(init.exit_code.code(), 0, "{}", init.stdout);

    let commands: Vec<Vec<&str>> = vec![
        vec!["app", "list"],
        vec!["repo", "list"],
        vec!["hub", "list"],
        vec!["storage", "validate"],
        vec!["world", "list"],
        vec!["permissions", "list"],
        vec!["depclean"],
        vec!["remote", "hosts", "list"],
    ];
    for command in commands {
        let mut baseline = vec!["getter", "--data-dir", dir.as_str()];
        baseline.extend(command.iter().copied());
        let expected = json_stdout(&baseline);

        let mut prefix = vec!["getter", "--json", "--data-dir", dir.as_str()];
        prefix.extend(command.iter().copied());
        assert_eq!(json_stdout(&prefix), expected, "prefix --json {command:?}");

        let mut after_data = vec!["getter", "--data-dir", dir.as_str(), "--json"];
        after_data.extend(command.iter().copied());
        assert_eq!(
            json_stdout(&after_data),
            expected,
            "--json after --data-dir {command:?}"
        );

        let mut trailing = baseline.clone();
        trailing.push("--json");
        let got = json_stdout(&trailing);
        assert_eq!(got, expected, "trailing --json {command:?}");
        assert_eq!(got["ok"], true, "{command:?}: {got}");
    }
}

#[test]
fn json_flag_after_double_dash_is_passed_through() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_str().unwrap().to_owned();
    // `--json` after `--` belongs to the forwarded remote getter arguments, so it
    // must not be stripped as a global flag. The remote command is rejected as an
    // unknown option only if it were consumed locally; here it is forwarded and the
    // connection failure (not a usage error) is reported.
    let output = run([
        "getter",
        "--data-dir",
        &dir,
        "--json",
        "remote",
        "ssh",
        "check",
        "--host",
        "127.0.0.1",
        "--port",
        "1",
        "--",
        "app",
        "list",
        "--json",
    ]);
    let value: Value = serde_json::from_str(output.stdout.trim()).unwrap();
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "remote.error");
    let detail = value["error"]["detail"].as_str().unwrap_or("");
    assert!(detail.starts_with("ssh_connect_failed"), "{detail}");
}

#[test]
fn remote_hosts_commands_accept_json_flag() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_str().unwrap().to_owned();
    let added = json_stdout(&[
        "getter",
        "--data-dir",
        &dir,
        "remote",
        "hosts",
        "add",
        "--id",
        "lab",
        "--host",
        "example.org",
        "--shell-command",
        "tailscale ssh ci@example.org",
        "--json",
    ]);
    assert_eq!(added["data"]["host"]["shell_command"][0], "tailscale");
    let listed = json_stdout(&[
        "getter",
        "--json",
        "--data-dir",
        &dir,
        "remote",
        "hosts",
        "list",
    ]);
    assert_eq!(listed["data"]["hosts"][0]["id"], "lab");
}

#[test]
fn usage_mentions_json_flag() {
    let output = run(["getter", "--data-dir", "/nonexistent", "bogus-command"]);
    assert!(output.stderr.contains("--json"), "{}", output.stderr);
}
