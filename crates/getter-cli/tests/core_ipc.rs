use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_getter-cli")
}

#[cfg(unix)]
fn call(data_dir: &std::path::Path, request: &str) -> String {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(data_dir.join("upgradeall.sock")).expect("connect core");
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    line
}

#[cfg(unix)]
fn wait_for_socket(data_dir: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(data_dir.join("upgradeall.sock")).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("core socket did not appear");
}

fn spawn_core(data_dir: &std::path::Path) -> Child {
    Command::new(bin())
        .args(["--data-dir", data_dir.to_str().unwrap(), "core"])
        .env("GETTER_CORE_IDLE_MS", "1500")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn two_clients_share_one_core_and_core_exits_when_idle() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut core = spawn_core(dir);
    wait_for_socket(dir);
    let a = call(
        dir,
        r#"{"jsonrpc":"2.0","id":1,"method":"permissions.list","params":{}}"#,
    );
    let b = call(
        dir,
        r#"{"jsonrpc":"2.0","id":2,"method":"world.list","params":{}}"#,
    );
    assert!(a.contains("\"id\":1"), "{a}");
    assert!(b.contains("\"id\":2"), "{b}");
    let owner: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("upgradeall.lock")).unwrap())
            .unwrap();
    assert_eq!(owner["pid"].as_u64().unwrap() as u32, core.id());
    // Second core cannot take the lock while the first lives.
    let second = spawn_core(dir).wait_with_output().unwrap();
    assert!(second.status.success());
    assert!(
        core.try_wait().unwrap().is_none(),
        "first core keeps running"
    );
    let status = core.wait().unwrap();
    assert!(status.success());
    assert!(
        !dir.join("upgradeall.sock").exists(),
        "socket removed on exit"
    );
}

#[cfg(unix)]
#[test]
fn stale_socket_is_replaced_when_lock_is_free() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let stale = std::os::unix::net::UnixListener::bind(dir.join("upgradeall.sock")).unwrap();
    drop(stale);
    assert!(dir.join("upgradeall.sock").exists());
    let mut core = spawn_core(dir);
    wait_for_socket(dir);
    let a = call(
        dir,
        r#"{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{}}"#,
    );
    assert!(a.contains("\"id\":7"), "{a}");
    core.wait().unwrap();
}

#[cfg(unix)]
#[test]
fn simultaneous_webui_starts_share_one_core() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("data");
    let web = temp.path().join("web");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(web.join("index.html"), "<title>UpgradeAll</title>").unwrap();
    let start = |port: u16| {
        Command::new(bin())
            .args([
                "--data-dir",
                dir.to_str().unwrap(),
                "webui",
                "--no-open",
                "--port",
                &port.to_string(),
                "--web-dir",
                web.to_str().unwrap(),
            ])
            .env("GETTER_CORE_IDLE_MS", "1500")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut first = start(16262);
    let mut second = start(16263);
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline
        && !(dir.join("webui-16262.json").exists() && dir.join("webui-16263.json").exists())
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(dir.join("webui-16262.json").exists() && dir.join("webui-16263.json").exists());
    let owner: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("upgradeall.lock")).unwrap())
            .unwrap();
    let core_pid = owner["pid"].as_u64().unwrap() as u32;
    let a = call(
        &dir,
        r#"{"jsonrpc":"2.0","id":3,"method":"permissions.list","params":{}}"#,
    );
    assert!(a.contains("\"id\":3"), "{a}");
    for child in [&mut first, &mut second] {
        libc_kill(child.id());
    }
    assert!(first.wait().unwrap().success());
    assert!(second.wait().unwrap().success());
    // Core exits after both clients are gone and the idle grace passes.
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && dir.join("upgradeall.sock").exists() {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !dir.join("upgradeall.sock").exists(),
        "core {core_pid} should exit when idle"
    );
}

#[cfg(unix)]
fn libc_kill(pid: u32) {
    let _ = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status();
}

#[test]
fn webui_port_setting_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_str().unwrap();
    let set = getter_cli::run([
        "getter",
        "--data-dir",
        dir,
        "server",
        "config",
        "set",
        "--webui-port",
        "6300",
    ]);
    assert_eq!(set.exit_code.code(), 0, "{} {}", set.stdout, set.stderr);
    let show = getter_cli::run(["getter", "--data-dir", dir, "server", "config", "show"]);
    let value: serde_json::Value = serde_json::from_str(&show.stdout).unwrap();
    assert_eq!(value["data"]["webui_port"], 6300, "{value}");
}

#[test]
fn lock_is_exclusive_across_processes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut core = spawn_core(dir);
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && !dir.join("upgradeall.lock").exists() {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("upgradeall.lock"))
        .unwrap();
    assert!(matches!(
        file.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    core.wait().unwrap();
    file.try_lock().expect("lock released after core exit");
}
