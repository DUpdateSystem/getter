use getter_cli::run;
use std::fs;

#[test]
fn server_config_set_and_show_round_trip_text_file() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_str().unwrap();
    let set = run([
        "getter",
        "--data-dir",
        dir,
        "server",
        "config",
        "set",
        "--expose",
        "--allow-ip",
        "192.168.1.20/24",
        "--allow-ip",
        "100.64.0.0/10",
        "--max-connections",
        "32",
    ]);
    assert_eq!(set.exit_code.code(), 0, "{} {}", set.stdout, set.stderr);
    let text = fs::read_to_string(temp.path().join("etc/getter/rpc-server.conf")).unwrap();
    assert!(text.contains("expose = true"), "{text}");
    assert!(text.contains("allowlist_enabled = true"), "{text}");
    assert!(text.contains("allow_ip = 192.168.1.20/24"), "{text}");

    let show = run(["getter", "--data-dir", dir, "server", "config", "show"]);
    assert_eq!(show.exit_code.code(), 0, "{}", show.stdout);
    let value: serde_json::Value = serde_json::from_str(&show.stdout).unwrap();
    assert_eq!(value["data"]["effective_bind"], "0.0.0.0:7420", "{value}");
    assert_eq!(value["data"]["allow_ips"][0], "192.168.1.20/24", "{value}");
    assert_eq!(value["data"]["max_connections"], 32, "{value}");
    assert_eq!(value["data"]["token_set"], false, "{value}");
}

#[test]
fn server_config_rejects_invalid_allow_ip_without_writing() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_str().unwrap();
    let bad = run([
        "getter",
        "--data-dir",
        dir,
        "server",
        "config",
        "set",
        "--allow-ip",
        "192.168.1.0/33",
    ]);
    assert_ne!(bad.exit_code.code(), 0);
    assert!(
        bad.stdout.contains("invalid IP allowlist entry"),
        "{}",
        bad.stdout
    );
    assert!(!temp.path().join("etc/getter/rpc-server.conf").exists());

    let bad_serve = run([
        "getter",
        "--data-dir",
        dir,
        "serve",
        "--bind",
        "not-an-address",
    ]);
    assert_ne!(bad_serve.exit_code.code(), 0);
    assert!(
        bad_serve.stdout.contains("invalid bind address"),
        "{}",
        bad_serve.stdout
    );
}

fn getter_bin() -> std::path::PathBuf {
    // getter-cli has no binary; the root `getter` package builds it.
    let mut dir = std::env::current_exe().unwrap();
    dir.pop();
    while !dir
        .join(format!("getter{}", std::env::consts::EXE_SUFFIX))
        .is_file()
    {
        if !dir.pop() {
            break;
        }
    }
    dir.join(format!("getter{}", std::env::consts::EXE_SUFFIX))
}

#[test]
fn serve_uses_saved_settings_answers_requests_and_stops_on_sigterm() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::{Command, Stdio};

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_str().unwrap();
    let set = run([
        "getter",
        "--data-dir",
        dir,
        "server",
        "config",
        "set",
        "--bind",
        "127.0.0.1:0",
        "--allow-ip",
        "127.0.0.1",
        "--token",
        "cli-token",
    ]);
    assert_eq!(set.exit_code.code(), 0, "{}", set.stdout);

    let mut child = Command::new(getter_bin())
        .args(["--data-dir", dir, "serve"])
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    assert!(line.contains("listening on 127.0.0.1:"), "{line}");
    assert!(line.contains("allowlist=true, token=true"), "{line}");
    let addr = line
        .split("listening on ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();

    let call = |body: &str| -> String {
        let mut stream = TcpStream::connect(&addr).unwrap();
        stream.write_all(body.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        out
    };
    let denied = call(r#"{"jsonrpc":"2.0","id":1,"method":"permissions.list","params":{}}"#);
    assert!(denied.contains("-32001"), "{denied}");
    let ok = call(
        r#"{"jsonrpc":"2.0","id":2,"method":"permissions.list","params":{},"auth":"cli-token"}"#,
    );
    assert!(ok.contains("\"id\":2"), "{ok}");

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let mut exited = None;
    for _ in 0..100 {
        if let Some(s) = child.try_wait().unwrap() {
            exited = Some(s);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let exited = exited.expect("serve did not stop on SIGTERM");
    assert!(exited.success());
    assert!(std::net::TcpListener::bind(&addr).is_ok(), "port freed");
}
