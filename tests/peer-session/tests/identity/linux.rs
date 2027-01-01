use super::*;
use getter_operations::local_settings::local_node_key;
use getter_rpc::pairing::{
    linux::{authenticate, Endpoint},
    LocalHost,
};
use std::{os::unix::fs::DirBuilderExt, process::Command};

fn loopback_host(dir: &Path) -> LocalHost {
    LocalHost::new(
        dir,
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        1.try_into().unwrap(),
        DIAL_TIMEOUT,
        |dir, target| async move {
            let addr: SocketAddr = target.address.parse().unwrap();
            assert!(addr.ip().is_loopback());
            let socket = TcpStream::connect(addr)
                .await
                .map_err(|_| Failure::Unreachable)?;
            authenticate(&dir, Endpoint::Dial(target), socket).await
        },
        |mut stream, _| async move {
            let _ = stream.read_u8().await;
        },
    )
}

#[test]
fn cli_keeps_the_core_alive_while_the_operator_checks_the_fingerprint() {
    use getter_rpc::local_ipc;
    let ((server, server_key), (cli, cli_key)) = (host_node(), host_node());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let dir = cli.path().to_owned();
    let core = std::thread::spawn(move || {
        local_ipc::run_core_with_host(loopback_host(&dir), "cli", true).unwrap()
    });
    rt.block_on(timeout_ready(cli.path()));
    let args = [
        "--data-dir",
        cli.path().to_str().unwrap(),
        "peer",
        "add",
        &address,
        "--permission",
        "inventory",
    ];
    let (mut writer, input) = duplex(256);
    let mut input = BufReader::new(input);
    let dir = cli.path().to_owned();
    let checked = display(&server_key);
    let remote = rt.spawn(async move {
        let Admission::First(mut cancelled) = timeout(
            DIAL_TIMEOUT,
            incoming(&listener, server.path(), server_key.clone()),
        )
        .await
        .unwrap() else {
            panic!("missing initial review")
        };
        assert!(
            timeout(DIAL_TIMEOUT, receive(&mut cancelled.pending.stream))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(cancelled.policy.revision().unwrap(), None);
        let offer = timeout(DIAL_TIMEOUT, incoming(&listener, server.path(), server_key))
            .await
            .unwrap();
        let Admission::First(first) = offer else {
            panic!("missing review")
        };
        let choice = Decision {
            pairing_id: first.review.id().into(),
            peer_fingerprint: Some(display(&cli_key)),
            permissions: Some(vec![]),
        };
        // The test core has no desktop session. Its default idle grace is five seconds.
        tokio::time::sleep(Duration::from_secs(6)).await;
        let query = r#"{"jsonrpc":"2.0","id":7,"method":"permissions.list","params":{}}"#;
        let reply = timeout(Duration::from_secs(2), local_ipc::request(&dir, query))
            .await
            .unwrap()
            .unwrap();
        assert!(serde_json::from_str::<Value>(&reply)
            .unwrap()
            .get("result")
            .is_some());
        writer
            .write_all(format!("\n{checked}\n").as_bytes())
            .await
            .unwrap();
        let (mut stream, revision) = first.decide(choice).await.unwrap();
        assert_eq!(revision, 1);
        assert!(timeout(DIAL_TIMEOUT, stream.read_u8())
            .await
            .unwrap()
            .is_err());
    });
    let cancel =
        getter_cli::run_with_core_input(args, &mut Vec::new(), &mut "\n\n".as_bytes(), &rt);
    let error: Value = serde_json::from_str(&cancel.stdout).unwrap();
    assert_eq!(error["error"]["code"], "peer.cancelled", "{error}");
    let mut terminal = Vec::new();
    let result = getter_cli::run_with_core_input(args, &mut terminal, &mut input, &rt);
    rt.block_on(remote).unwrap();
    core.join().unwrap();
    assert_eq!(
        result.exit_code,
        getter_cli::ExitCode::Success,
        "{}",
        result.stdout
    );
    assert!(!result.stdout.contains("SHA-256"));
    assert!(String::from_utf8(terminal)
        .unwrap()
        .contains("Enter to keep [inventory]"));
    let peers =
        getter_operations::local_settings::execute(cli.path(), Request::PeerList { legacy: None })
            .unwrap();
    assert_eq!(peers["peers"].as_array().unwrap().len(), 1);
    assert_eq!(peers["peers"][0]["permissions"], json!(["inventory"]));
}

async fn timeout_ready(dir: &Path) {
    timeout(DIAL_TIMEOUT, async {
        while getter_rpc::local_ipc::connect(dir).await.is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn a_short_cli_command_closes_its_stream_then_reopens_the_original_pair() {
    let ((server, server_key), (cli, cli_key)) = (host_node(), host_node());
    let remote = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listener = remote.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let args = [
        "--data-dir",
        cli.path().to_str().unwrap(),
        "peer",
        "add",
        &address,
    ];
    let checked = display(&cli_key);
    let dir = server.path().to_owned();
    let (closed, observed) = std::sync::mpsc::channel();
    let accepting = std::thread::spawn(move || {
        remote.block_on(async move {
            for first in [true, false] {
                let offered = timeout(
                    DIAL_TIMEOUT,
                    incoming(&listener, &dir, local_node_key(&dir).unwrap()),
                )
                .await
                .unwrap();
                let mut stream = match offered {
                    Admission::First(first_offer) if first => {
                        let decision = Decision {
                            pairing_id: first_offer.review.id().into(),
                            peer_fingerprint: Some(checked.clone()),
                            permissions: Some(vec![]),
                        };
                        first_offer.decide(decision).await.unwrap().0
                    }
                    Admission::Bound(stream, peer) if !first => {
                        assert_eq!(peer.revision().unwrap(), Some(1));
                        stream
                    }
                    _ => panic!("only the first command needs a review"),
                };
                assert!(timeout(DIAL_TIMEOUT, stream.read_u8())
                    .await
                    .unwrap()
                    .is_err());
                closed.send(()).unwrap();
            }
        })
    });
    for first in [true, false] {
        let mut terminal = Vec::new();
        let host = loopback_host(cli.path());
        let input = if first {
            format!("inventory\n{}\n", display(&server_key))
        } else {
            String::new()
        };
        let result =
            getter_cli::run_with_local_host(args, &mut terminal, &mut input.as_bytes(), host);
        assert_eq!(
            result.exit_code,
            getter_cli::ExitCode::Success,
            "{}",
            result.stdout
        );
        assert_eq!(terminal.is_empty(), !first);
        observed.recv_timeout(DIAL_TIMEOUT).unwrap();
    }
    accepting.join().unwrap();
    assert_eq!(
        getter(cli.path(), &["peer", "list"])["data"]["peers"][0]["permissions"],
        json!(["inventory"])
    );
}

#[test]
fn a_fresh_process_authenticates_both_linux_keys_without_a_new_review() {
    const TEST_ROOT: &str = "GETTER_TEST_REOPEN_PEER_DIR";
    if let Some(root) = std::env::var_os(TEST_ROOT) {
        let (a, b) = (Path::new(&root).join("a"), Path::new(&root).join("b"));
        for dir in [&a, &b] {
            std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let rt = runtime();
        let ((left, cli), (right, native)) = offers(
            &rt,
            &a,
            &b,
            contact(local_node_key(&a).unwrap(), local_node_key(&b).unwrap()),
        );
        let choice = cli_choice(&rt, &cli, native["local_fingerprint"].as_str().unwrap());
        let local = rt.spawn(left.decide(choice));
        let (_, remote) = bridge_choice(
            &rt,
            &b,
            right,
            &native["pairing_id"],
            &cli.local_fingerprint,
        );
        assert_eq!(remote.unwrap().1, 1);
        assert_eq!(rt.block_on(local).unwrap().unwrap().1, 1);
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let (a, b) = (root.path().join("a"), root.path().join("b"));
    // Only the data directories survive the first host. Do not pass keys through argv or stdout.
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", std::thread::current().name().unwrap()])
        .env(TEST_ROOT, root.path())
        .output()
        .unwrap();
    assert!(child.status.success(), "{child:?}");
    let (ka, kb) = (local_node_key(&a).unwrap(), local_node_key(&b).unwrap());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target =
                Target::new(None, &listener.local_addr().unwrap().to_string(), None).unwrap();
            let (Admission::Bound(x, pa), Ok(Admission::Bound(y, pb))) =
                timeout(DIAL_TIMEOUT, async {
                    tokio::join!(
                        incoming(&listener, &a, ka),
                        contact_loopback(&b, target, kb)
                    )
                })
                .await
                .unwrap()
            else {
                panic!("a confirmed pair must not need another review");
            };
            pb.resume_bound().unwrap();
            assert_eq!(pa.revision().unwrap(), Some(1));
            assert_eq!(pb.revision().unwrap(), Some(1));
            assert!(pa.allows("inventory").unwrap());
            assert!(!pb.allows("inventory").unwrap());
            let pool = Pool::default();
            let (mut at_a, mut at_b) = (GrantSync::new(&pa), GrantSync::new(&pb));
            let client = at_a.open(&pool, x, pa);
            let server = at_b.open(&pool, y, pb);
            assert_eq!(server.client.get(1).await.unwrap(), Value::Null);
            denied(&client).await;
            assert_eq!(client.client.heartbeat().await.unwrap(), "pong");
        });
}
