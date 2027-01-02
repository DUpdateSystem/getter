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
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "daemon",
            "--detach",
            "--idle-exit",
        ])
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
    assert!(!second.status.success(), "second daemon fails fast");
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
fn desktop_and_cli_share_the_local_identity_but_generic_rpc_cannot_read_it() {
    use serde_json::{json, Value};
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut core = spawn_core(dir);
    wait_for_socket(dir);
    let local =
        json!({"jsonrpc":"2.0","id":17,"method":"local.settings","params":{"action":"node_id"}});
    let desktop = json!({"jsonrpc":"2.0","id":21,"method":"core.bridge","params":{
        "method":"jsonRpc","args":{"request":local.to_string()}
    }});
    let response: Value = serde_json::from_str(&call(dir, &desktop.to_string())).unwrap();
    let inner: Value = serde_json::from_str(response["result"].as_str().unwrap()).unwrap();
    let command = cli(dir, &["config", "node-id"]);
    let from_cli: Value = serde_json::from_slice(&command.stdout).unwrap();
    let generic: Value = serde_json::from_str(&call(dir, &local.to_string())).unwrap();
    assert!(core.wait().unwrap().success());
    assert_eq!(generic["error"]["code"], -32601);
    assert!(command.status.success(), "{from_cli}");
    assert_eq!(inner["id"], 17);
    assert_eq!(
        inner["result"]["node_id"], from_cli["data"]["node_id"],
        "{inner}"
    );
}

#[cfg(unix)]
#[test]
fn relative_daemon_can_bind_a_short_socket_in_a_deep_working_directory() {
    let home = tempfile::tempdir().unwrap();
    let deep = home.path().join("x".repeat(120));
    std::fs::create_dir(&deep).unwrap();
    let result = Command::new(bin())
        .current_dir(&deep)
        .args(["--data-dir", "profile", "daemon", "--idle-exit"])
        .env("GETTER_CORE_IDLE_MS", "100")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert!(deep.join("profile/upgradeall.lock").exists());
    assert!(!deep.join("profile/upgradeall.sock").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn relative_daemon_keeps_its_profile_during_a_cli_call_from_another_directory() {
    use serde_json::{json, Value};
    let home = tempfile::tempdir().unwrap();
    let client = tempfile::tempdir().unwrap();
    let dir = home.path().join("profile");
    let mut core = Command::new(bin())
        .current_dir(home.path())
        .args(["--data-dir", "profile", "daemon", "--idle-exit"])
        .env("GETTER_CORE_IDLE_MS", "1500")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_socket(&dir);
    // Keep this daemon alive even if starting the second process is slow.
    let desktop = std::os::unix::net::UnixStream::connect(dir.join("upgradeall.sock")).unwrap();
    let id = getter_operations::local_settings::local_node_id(&dir).unwrap();
    let lock =
        getter_storage::text_state::ConfigLock::acquire(dir.join("var/lib/portage/.config.lock"))
            .unwrap();
    std::fs::write(
        client.path().join("backup.json"),
        json!({
            "format":"upgradeall-getter-backup", "version":2,
            "files":[{"path":"var/lib/portage/world", "content":"android/example\n"}]
        })
        .to_string(),
    )
    .unwrap();
    let mut restore = Command::new(bin())
        .current_dir(client.path())
        .arg("--data-dir")
        .arg(&dir)
        .args(["backup", "restore", "backup.json"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    // The CLI has resolved its relative input and cannot finish until the lock is released.
    let cwd = format!("/proc/{}/cwd", core.id());
    let until = Instant::now() + Duration::from_secs(5);
    while std::fs::read_link(&cwd).unwrap() != client.path() {
        assert!(Instant::now() < until, "CLI did not enter client directory");
        std::thread::yield_now();
    }
    let request =
        json!({"jsonrpc":"2.0","id":1,"method":"local.settings","params":{"action":"node_id"}});
    let bridge = json!({"method":"core.bridge", "params":{"method":"jsonRpc", "args":{"request":request.to_string()}}});
    let response: Value = serde_json::from_str(&call(&dir, &bridge.to_string())).unwrap();
    drop(lock);
    drop(desktop);
    assert!(restore.wait().unwrap().success());
    assert!(core.wait().unwrap().success());
    let reply: Value = serde_json::from_str(response["result"].as_str().unwrap()).unwrap();
    assert_eq!(reply["result"]["node_id"], id.to_string());
    assert!(!client.path().join("profile").exists());
}

#[cfg(unix)]
#[test]
fn stale_socket_is_replaced_when_lock_is_free() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    use std::os::unix::fs::MetadataExt;
    let socket = dir.join("upgradeall.sock");
    let stale = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    drop(stale);
    assert!(socket.exists());
    // Keep the stale inode alive so the replacement cannot reuse its number.
    let saved = dir.join("stale.sock");
    std::fs::hard_link(&socket, &saved).unwrap();
    let stale_inode = std::fs::metadata(&saved).unwrap().ino();
    let mut core = spawn_core(dir);
    // A parallel test may fork before exec and briefly keep the old listener
    // open. Wait until the core has actually replaced the stale socket.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if std::fs::symlink_metadata(&socket)
            .map(|meta| meta.ino() != stale_inode)
            .unwrap_or(false)
            && std::os::unix::net::UnixStream::connect(&socket).is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "core did not replace the stale socket"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let a = call(
        dir,
        r#"{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{}}"#,
    );
    assert!(a.contains("\"id\":7"), "{a}");
    core.wait().unwrap();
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

#[cfg(unix)]
fn cli(data_dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(bin());
    command.arg("--data-dir").arg(data_dir).args(args);
    command.env("GETTER_CORE_IDLE_MS", "1500");
    command.output().unwrap()
}

#[cfg(unix)]
fn owner_pid(data_dir: &std::path::Path) -> u64 {
    let owner: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(data_dir.join("upgradeall.lock")).unwrap())
            .unwrap();
    owner["pid"].as_u64().unwrap()
}

/// Process state from `ps` (macOS has no `/proc`), or `None` when it is gone.
#[cfg(unix)]
fn process_state(pid: u64) -> Option<String> {
    let output = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let state = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!state.is_empty()).then_some(state)
}

#[cfg(unix)]
fn alive(pid: u64) -> bool {
    process_state(pid).is_some()
}

#[cfg(unix)]
#[test]
fn one_shot_cli_is_served_by_the_running_daemon() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut daemon = Command::new(bin())
        .args(["--data-dir", dir.to_str().unwrap(), "daemon"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_socket(dir);
    let pid = owner_pid(dir);
    assert_eq!(pid, daemon.id() as u64);
    let listed = cli(dir, &["repo", "list"]);
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stdout)
    );
    assert_eq!(owner_pid(dir), pid, "CLI used the running daemon");
    let second = cli(dir, &["daemon"]);
    assert!(!second.status.success(), "second daemon must fail");
    let text = String::from_utf8_lossy(&second.stdout);
    assert!(text.contains("already running (pid"), "{text}");
    assert_eq!(owner_pid(dir), pid);
    libc_kill(daemon.id());
    assert!(daemon.wait().unwrap().success());
}

#[cfg(unix)]
#[test]
fn foreground_daemon_does_not_idle_exit_and_cleans_up_on_sigterm() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut daemon = Command::new(bin())
        .args(["--data-dir", dir.to_str().unwrap(), "daemon"])
        .env("GETTER_CORE_IDLE_MS", "300")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_socket(dir);
    {
        use std::os::unix::fs::PermissionsExt;
        let socket = std::fs::metadata(dir.join("upgradeall.sock")).unwrap();
        assert_eq!(socket.permissions().mode() & 0o777, 0o600);
    }
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        daemon.try_wait().unwrap().is_none(),
        "foreground daemon stays up while idle"
    );
    libc_kill(daemon.id());
    assert!(daemon.wait().unwrap().success());
    assert!(
        !dir.join("upgradeall.sock").exists(),
        "socket removed on SIGTERM"
    );
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("upgradeall.lock"))
        .unwrap();
    file.try_lock().expect("lock released on SIGTERM");
}

#[cfg(unix)]
#[test]
fn auto_spawned_daemon_survives_the_spawning_cli_exit() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let listed = Command::new(bin())
        .args(["--data-dir", dir.to_str().unwrap(), "repo", "list"])
        .env("GETTER_CORE_IDLE_MS", "4000")
        .output()
        .unwrap();
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stdout)
    );
    let pid = owner_pid(dir);
    let state = process_state(pid).expect("daemon still running after CLI exit");
    assert!(
        state.contains('s'),
        "daemon is its own session leader: {state}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && alive(pid) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!alive(pid), "auto-spawned daemon exits when idle");
}

#[cfg(unix)]
#[test]
fn simultaneous_cli_starts_share_one_daemon() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_path_buf();
    let spawn = |dir: std::path::PathBuf| {
        std::thread::spawn(move || {
            Command::new(bin())
                .args(["--data-dir", dir.to_str().unwrap(), "repo", "list"])
                .env("GETTER_CORE_IDLE_MS", "3000")
                .output()
                .unwrap()
        })
    };
    let a = spawn(dir.clone());
    let b = spawn(dir.clone());
    assert!(a.join().unwrap().status.success());
    assert!(b.join().unwrap().status.success());
    assert!(dir.join("upgradeall.lock").exists());
}

#[test]
fn auto_start_setting_round_trip_and_connect_only() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let get = getter_cli::run([
        "getter",
        "--data-dir",
        dir.to_str().unwrap(),
        "config",
        "get",
        "daemon.auto_start",
    ]);
    let value: serde_json::Value = serde_json::from_str(&get.stdout).unwrap();
    assert_eq!(value["data"]["value"], true, "{value}");
    let set = getter_cli::run([
        "getter",
        "--data-dir",
        dir.to_str().unwrap(),
        "config",
        "set",
        "daemon.auto_start",
        "false",
    ]);
    assert_eq!(set.exit_code.code(), 0, "{} {}", set.stdout, set.stderr);
    let listed = getter_cli::run([
        "getter",
        "--data-dir",
        dir.to_str().unwrap(),
        "repo",
        "list",
    ]);
    assert_ne!(listed.exit_code.code(), 0, "{}", listed.stdout);
    assert!(
        listed.stdout.contains("daemon.auto_start is false"),
        "{}",
        listed.stdout
    );
    assert!(!dir.join("upgradeall.sock").exists());
}

#[cfg(unix)]
fn libc_kill(pid: u32) {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}
