#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    execute, grants::PeerSession, local_node_id, pairing::Target, Request,
};
use getter_rpc::{
    local_ipc,
    pairing::{Contact, LocalHost},
};
use rustix::{
    fs::{fcntl_getfl, fcntl_setfl, OFlags},
    pty::{self, OpenptFlags},
};
use serde_json::Value;
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

fn add(dir: &Path, input: Option<&str>) -> (Value, String) {
    run_add(dir, input, false)
}

fn run_add(dir: &Path, input: Option<&str>, pause_output: bool) -> (Value, String) {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let mut master = File::from(pty::openpt(flags).unwrap());
    pty::grantpt(&master).unwrap();
    pty::unlockpt(&master).unwrap();
    let slave = File::from(pty::ioctl_tiocgptpeer(&master, flags).unwrap());
    let before = fcntl_getfl(&slave).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_getter-cli"));
    cmd.arg("--data-dir")
        .arg(dir)
        .args(["peer", "add", "desk:7420", "--permission", "inventory"])
        .stdout(Stdio::piped())
        .stderr(slave.try_clone().unwrap());
    if let Some(input) = input {
        cmd.stdin(slave.try_clone().unwrap());
        master.write_all(input.as_bytes()).unwrap();
    } else {
        cmd.stdin(Stdio::null());
    }
    if pause_output {
        rustix::termios::tcflow(&slave, rustix::termios::Action::OOff).unwrap();
    }
    let mut child = cmd.spawn().unwrap();
    let limit = Instant::now() + Duration::from_secs(4);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= limit {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("terminal reader did not exit");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let result = child.wait_with_output().unwrap();
    let reply: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result.status.success(), reply["ok"] == true);
    assert_eq!(fcntl_getfl(&slave).unwrap(), before);
    fcntl_setfl(&master, fcntl_getfl(&master).unwrap() | OFlags::NONBLOCK).unwrap();
    let mut buf = [0; 8192];
    let mut terminal = Vec::new();
    loop {
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => terminal.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }
    (reply, String::from_utf8(terminal).unwrap())
}

#[test]
fn lost_core_closes_the_prompt_without_reconnecting() {
    for pause_output in [false, true] {
        disconnect_during_prompt(pause_output);
    }
}

fn disconnect_during_prompt(pause_output: bool) {
    use getter_rpc::instance_lock::{try_acquire, LockAttempt};
    use serde_json::json;
    use std::{
        io::{BufRead, BufReader},
        os::unix::net::UnixListener,
    };
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    let LockAttempt::Acquired(_owner) = try_acquire(dir).unwrap() else {
        panic!("core lock held")
    };
    let listener = UnixListener::bind(local_ipc::endpoint_path(dir)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (reply, _) = thread::scope(|scope| {
        scope.spawn(|| {
            let limit = Instant::now() + Duration::from_secs(4);
            let mut client = loop {
                match listener.accept() {
                    Ok((client, _)) => break client,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < limit => thread::sleep(Duration::from_millis(10)),
                    Err(e) => panic!("missing CLI connection: {e}"),
                }
            };
            client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            let mut line = String::new();
            BufReader::new(&client).read_line(&mut line).unwrap();
            assert!(line.contains("peer_save"));
            let inner = json!({"jsonrpc":"2.0", "id":1, "result":{
                "remaining_ms":60_000, "pairing":{"pairing_id":"id", "peer_id":"peer", "address":"desk:7420",
                "local_fingerprint":"01".repeat(32), "peer_fingerprint":"02".repeat(32), "available":[], "permissions":[]}
            }});
            let outer = json!({"jsonrpc":"2.0", "id":1, "result":inner.to_string()});
            writeln!(client, "{outer}").unwrap();
            // Leave the client waiting for input or for terminal output to resume.
            thread::sleep(Duration::from_millis(150));
        });
        run_add(dir, Some(""), pause_output)
    });
    assert_eq!(reply["error"]["code"], "peer.unconfirmed");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn both_operators_confirm_one_stream_without_saving_the_incoming_port() {
    use getter_operations::{
        config_format::sha256_hex,
        local_settings::{local_node_key, pairing::Failure},
    };
    use getter_rpc::pairing::{
        linux::{authenticate, Endpoint},
        PairingReply,
    };
    use serde_json::json;
    use tokio::io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader};

    async fn watch(dir: &Path) -> BufReader<impl tokio::io::AsyncRead + Unpin> {
        let mut ipc = local_ipc::connect(dir).await.unwrap();
        let request = json!({"jsonrpc":"2.0", "method":"core.bridge", "params":{"method":"watchPeerReviews","args":{}}});
        ipc.write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        BufReader::new(ipc)
    }

    async fn event(ipc: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), ipc.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["method"], "peer.review", "{value}");
        value["params"].clone()
    }

    let cli = tempfile::tempdir().unwrap();
    let ui = tempfile::tempdir().unwrap();
    let fingerprint = |dir: &Path| {
        let key = local_node_key(dir).unwrap();
        sha256_hex(key.end_entity_cert().unwrap())
    };
    let (a, b) = (fingerprint(cli.path()), fingerprint(ui.path()));
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let host = LocalHost::new(
        ui.path(),
        runtime(),
        1.try_into().unwrap(),
        Duration::from_secs(2),
        |_, _| {
            std::future::ready(Err::<
                Contact<((), Arc<PeerSession>), std::future::Ready<_>>,
                _,
            >(Failure::Unreachable.into()))
        },
        |_, _| async {},
    );
    let incoming = host.incoming();
    let stale = incoming.clone();
    let source = "127.0.0.1:49152".parse().unwrap();
    let (tx, reviews) = std::sync::mpsc::sync_channel(1);
    let (handoff, sessions) = std::sync::mpsc::channel();
    let client = LocalHost::new(
        cli.path(),
        runtime(),
        1.try_into().unwrap(),
        Duration::from_secs(3),
        move |dir, target| {
            let incoming = incoming.clone();
            let tx = tx.clone();
            let handoff = handoff.clone();
            async move {
                let (left, right) = duplex(4096);
                let (local, other) = tokio::join!(
                    authenticate(&dir, Endpoint::Dial(target), left),
                    incoming.accept(source, right, move |connection| async move {
                        let (release, hold) = tokio::sync::oneshot::channel::<()>();
                        handoff.send(release).unwrap();
                        let _ = hold.await;
                        drop(connection);
                    }),
                );
                tx.try_send(other?).unwrap();
                local
            }
        },
        |_, _| async {},
    );
    let receiver =
        thread::spawn(move || local_ipc::run_core_with_host(host, "desktop", true).unwrap());
    let sender = thread::spawn(move || local_ipc::run_core_with_host(client, "cli", true).unwrap());
    wait_ready(ui.path());
    wait_ready(cli.path());
    let rt = runtime();
    let decide = |params: Value| {
        let settings = json!({"jsonrpc":"2.0","id":2,"method":"local.settings","params":params});
        let request = json!({"jsonrpc":"2.0","id":1,"method":"core.bridge","params":{
            "method":"jsonRpc","args":{"request":settings.to_string()}
        }});
        let line = rt
            .block_on(local_ipc::request(ui.path(), &request.to_string()))
            .unwrap();
        let outer: Value = serde_json::from_str(&line).unwrap();
        serde_json::from_str::<Value>(outer["result"].as_str().unwrap()).unwrap()
    };
    let list =
        |dir: &Path| execute(dir, Request::PeerList { legacy: None }).unwrap()["peers"].take();
    let mut observer = rt.block_on(watch(ui.path()));
    assert_eq!(rt.block_on(event(&mut observer)), json!({}));
    for approve in [false, true] {
        thread::scope(|scope| {
            let attempt = scope.spawn(|| add(cli.path(), Some(&format!("\n{b}\n"))));
            let PairingReply::Review(prompt, _) =
                reviews.recv_timeout(Duration::from_secs(4)).unwrap()
            else {
                panic!("expected incoming review")
            };
            let notice = rt.block_on(event(&mut observer));
            assert_eq!(notice["pairing"]["pairing_id"], prompt.pairing_id);
            assert_eq!(notice["pairing"]["peer_fingerprint"], a);
            assert!(notice["remaining_ms"].as_u64().unwrap() > 0);
            rt.block_on(async {
                let mut late = watch(ui.path()).await;
                assert_eq!(event(&mut late).await["pairing"], notice["pairing"]);
                let mut outgoing = watch(cli.path()).await;
                assert_eq!(event(&mut outgoing).await, json!({}));
            });
            assert_eq!(prompt.peer_fingerprint, a);
            assert_eq!(prompt.local_fingerprint, b);
            assert_eq!(prompt.address, source.to_string());
            assert!(list(ui.path()).as_array().unwrap().is_empty());
            // The pending incoming stream takes the host's sole slot, including for dials.
            let busy = decide(json!({"action":"peer_save", "address":"busy:7420"}));
            assert_eq!(busy["error"]["code"], -32014);
            let (extra, _silent) = duplex(64);
            let rejected = rt.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(1),
                    stale.accept(source, extra, |_| async {}),
                )
                .await
                .unwrap()
            });
            assert!(matches!(
                rejected,
                Err(getter_operations::local_settings::Error::Pairing(
                    Failure::Unconfirmed
                ))
            ));
            let mut params =
                json!({"action":"peer_decide", "pairing_id":notice["pairing"]["pairing_id"]});
            if approve {
                params["peer_fingerprint"] = json!(a);
                params["permissions"] = json!([]);
            }
            let answer = decide(params.clone());
            assert_eq!(rt.block_on(event(&mut observer)), json!({}));
            let (result, _) = attempt.join().unwrap();
            if approve {
                assert_eq!(answer["result"]["paired"], true, "{answer}");
                assert_eq!(result["data"]["paired"], true, "{result}");
                sessions
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .send(())
                    .unwrap();
            } else {
                assert!(sessions.try_recv().is_err());
                assert_eq!(answer["error"]["code"], -32013);
                assert_eq!(result["error"]["code"], "peer.unconfirmed");
                assert_eq!(list(cli.path()), json!([]));
            }
            assert_eq!(decide(params)["error"]["code"], -32014);
        });
    }
    let (reconnected, output) = add(cli.path(), Some(""));
    assert_eq!(reconnected["data"]["paired"], true, "{reconnected}");
    assert!(output.is_empty());
    assert!(matches!(
        reviews.recv_timeout(Duration::from_secs(2)).unwrap(),
        PairingReply::Paired
    ));
    assert_eq!(list(cli.path())[0]["permissions"], json!(["inventory"]));
    assert_eq!(list(ui.path())[0]["permissions"], json!([]));
    assert_eq!(list(ui.path())[0]["seeds"], json!([]));
    let active = sessions.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!active.is_closed());
    drop(observer);
    receiver.join().unwrap();
    assert!(active.is_closed());
    sender.join().unwrap();
    assert!(rt
        .block_on(stale.accept(source, duplex(64).0, |_| async {}))
        .is_err());
}

fn wait_ready(dir: &Path) {
    let limit = Instant::now() + Duration::from_secs(3);
    while !local_ipc::endpoint_path(dir).exists() {
        assert!(Instant::now() < limit);
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn terminal_only_add_releases_cancelled_and_expired_reviews_before_confirmation() {
    let profile = tempfile::tempdir().unwrap();
    let dir = profile.path();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (dropped, released) = std::sync::mpsc::channel();
    struct ReviewGuard(std::sync::mpsc::Sender<usize>, usize);
    impl Drop for ReviewGuard {
        fn drop(&mut self) {
            let _ = self.0.send(self.1);
        }
    }
    let host = LocalHost::new(
        dir,
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        1.try_into().unwrap(),
        Duration::from_secs(2),
        move |dir, target: Target| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            let guard = ReviewGuard(dropped.clone(), attempt);
            async move {
                let peer = Arc::new(
                    PeerSession::from_transport(
                        &dir,
                        &local_node_id(&dir)?.to_string(),
                        [1; 32],
                        "6b7f65f1-d448-44dc-9d14-648efc275752",
                        [2; 32],
                    )?
                    .with_target(target),
                );
                let channel = [3; 32];
                let budget = if matches!(attempt, 1 | 2) {
                    Duration::from_millis(500)
                } else {
                    Duration::from_secs(10)
                };
                Ok(Contact::First {
                    review: Box::new(peer.review(channel)?),
                    channel,
                    deadline: tokio::time::Instant::now() + budget,
                    confirm: async move { Ok((guard, peer)) },
                })
            }
        },
        |_, _| async {},
    );
    let core = thread::spawn(move || local_ipc::run_core_with_host(host, "cli", true).unwrap());
    wait_ready(dir);
    let (noninteractive, _) = add(dir, None);
    assert_eq!(noninteractive["error"]["code"], "peer.pairing_unavailable");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let (cancelled, _) = add(dir, Some("\n\n"));
    assert_eq!(cancelled["error"]["code"], "peer.cancelled", "{cancelled}");
    assert_eq!(released.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
    let (expired, terminal) = add(dir, Some("\n"));
    assert!(terminal.contains("Enter the fingerprint"), "{terminal}");
    assert_eq!(expired["error"]["code"], "peer.unconfirmed");
    assert_eq!(released.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
    let (blocked, _) = run_add(dir, Some(""), true);
    assert_eq!(blocked["error"]["code"], "peer.unconfirmed");
    assert_eq!(released.recv_timeout(Duration::from_secs(2)).unwrap(), 2);
    let list = || execute(dir, Request::PeerList { legacy: None }).unwrap()["peers"].take();
    assert!(list().as_array().unwrap().is_empty());
    let (paired, terminal) = add(dir, Some(&format!("\n{}\n", "02".repeat(32))));
    assert_eq!(paired["data"]["paired"], true, "{paired}");
    assert!(terminal.contains("Local SHA-256:"));
    assert!(terminal.contains("Enter to keep [inventory]"));
    assert!(!paired.to_string().contains(&"02".repeat(32)));
    assert_eq!(list()[0]["permissions"][0], "inventory");
    core.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 4);
}
