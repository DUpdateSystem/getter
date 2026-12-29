//! The gix Git HTTP transport honors `http_proxy` / `https_proxy` from the
//! data dir config with the same precedence as getter's HTTP clients.
//!
//! Each scenario runs in its own child process so the recorded data dir and
//! proxy environment never leak into other tests.

use getter_operations::git::{clone_repo, CloneOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CHILD_ENV: &str = "GETTER_GIT_PROXY_TEST_CHILD";
const PROXY_ENV: &[&str] = &[
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
];

struct FakeProxy {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeProxy {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let target = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_owned();
                    log.lock().unwrap().push(target);
                    // Refuse the tunnel so the clone fails fast.
                    let _ = stream.write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                });
            }
        });
        Self { port, seen }
    }

    fn hits(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

fn in_child(name: &str, scenario: fn()) {
    if std::env::var(CHILD_ENV).as_deref() == Ok(name) {
        scenario();
        std::process::exit(0);
    }
    if std::env::var(CHILD_ENV).is_ok() {
        return;
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([name, "--exact", "--nocapture"])
        .env(CHILD_ENV, name);
    for var in PROXY_ENV {
        command.env_remove(var);
    }
    let output = command.output().unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
        "child scenario {name} did not run"
    );
    assert!(
        output.status.success(),
        "child scenario {name} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn clone_error(uri: &str) -> String {
    let dest = tempfile::tempdir().unwrap();
    let target = dest.path().join("repo");
    clone_repo(&CloneOptions::shallow(uri, &target, None))
        .err()
        .map(|err| err.to_string())
        .unwrap_or_default()
}

fn make_conf_proxy_reaches_gix_scenario() {
    let proxy = FakeProxy::start();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/portage")).unwrap();
    std::fs::write(
        dir.path().join("etc/portage/make.conf.lua"),
        format!("http_proxy = \"http://127.0.0.1:{}\"\n", proxy.port),
    )
    .unwrap();
    getter_operations::tls_policy::set_config_data_dir(dir.path());
    let _ = clone_error("http://git.example.invalid/repo.git");
    if cfg!(feature = "lua") {
        assert!(
            proxy
                .hits()
                .iter()
                .any(|hit| hit.contains("git.example.invalid")),
            "gix did not use the make.conf proxy: {:?}",
            proxy.hits()
        );
    } else {
        assert!(
            proxy.hits().is_empty(),
            "lua disabled but proxy used: {:?}",
            proxy.hits()
        );
    }
}

fn environment_proxy_wins_for_gix_scenario() {
    let conf_proxy = FakeProxy::start();
    let env_proxy = FakeProxy::start();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/portage")).unwrap();
    std::fs::write(
        dir.path().join("etc/portage/make.conf.lua"),
        format!("http_proxy = \"http://127.0.0.1:{}\"\n", conf_proxy.port),
    )
    .unwrap();
    std::env::set_var("http_proxy", format!("http://127.0.0.1:{}", env_proxy.port));
    getter_operations::tls_policy::set_config_data_dir(dir.path());
    let _ = clone_error("http://git.example.invalid/repo.git");
    assert!(
        env_proxy
            .hits()
            .iter()
            .any(|hit| hit.contains("git.example.invalid")),
        "environment proxy was not used: {:?}",
        env_proxy.hits()
    );
    assert!(
        conf_proxy.hits().is_empty(),
        "make.conf proxy overrode env: {:?}",
        conf_proxy.hits()
    );
}

fn invalid_make_conf_proxy_fails_gix_closed_scenario() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/portage")).unwrap();
    std::fs::write(
        dir.path().join("etc/portage/make.conf.lua"),
        "http_proxy = \"http://user:s3cret-pass@not a valid url :::\"\n",
    )
    .unwrap();
    getter_operations::tls_policy::set_config_data_dir(dir.path());
    let err = clone_error("http://127.0.0.1:9/repo.git");
    if cfg!(feature = "lua") {
        assert!(err.contains("invalid proxy configuration"), "{err}");
        assert!(!err.contains("s3cret-pass"), "{err}");
    }
}

#[test]
fn make_conf_proxy_reaches_gix() {
    in_child(
        "make_conf_proxy_reaches_gix",
        make_conf_proxy_reaches_gix_scenario,
    );
}

#[test]
fn environment_proxy_wins_for_gix() {
    in_child(
        "environment_proxy_wins_for_gix",
        environment_proxy_wins_for_gix_scenario,
    );
}

#[test]
fn invalid_make_conf_proxy_fails_gix_closed() {
    in_child(
        "invalid_make_conf_proxy_fails_gix_closed",
        invalid_make_conf_proxy_fails_gix_closed_scenario,
    );
}
