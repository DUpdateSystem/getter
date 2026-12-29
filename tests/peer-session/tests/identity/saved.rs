//! Only the node with the saved seed dials. The other node only accepts test loopback traffic.
use super::*;
use crate::{
    cli::getter,
    driver::{Event, Peer, DIAL_TIMEOUT, HEARTBEAT},
};
use getter_cli::PairingReply;
use getter_rpc::pairing::{Contact, PairingInbox, OFFLINE_RETRY as RETRY};
use std::{net::SocketAddr, path::PathBuf};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::mpsc,
    time::{pause, resume, sleep_until, timeout},
};

enum Update {
    Step(Event),
    Prompt(Value),
}

async fn contact_loopback(
    dir: &Path,
    target: Target,
    local: Arc<CertifiedKey>,
) -> Result<Admission, SettingsError> {
    let addr: SocketAddr = target.address.parse().unwrap();
    assert!(addr.ip().is_loopback());
    let socket = match TcpStream::connect(addr).await {
        Ok(socket) => socket,
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            return Err(Failure::Unreachable.into())
        }
        Err(e) => panic!("unexpected loopback error: {e}"),
    };
    let stream = dial(local, socket)
        .await
        .map_err(|_| Failure::Unconfirmed)?;
    stream.admit_target(dir, target).await
}

async fn follow(
    dir: PathBuf,
    key: String,
    local: Arc<CertifiedKey>,
    inbox: Arc<PairingInbox>,
    updates: mpsc::Sender<Update>,
) -> Result<(), SettingsError> {
    let (stream, policy) = inbox
        .connect_saved(
            &dir,
            &key,
            DIAL_TIMEOUT,
            |target| {
                let (dir, local, updates) = (&dir, local.clone(), updates.clone());
                async move {
                    let admission = contact_loopback(dir, target, local).await;
                    if matches!(admission, Err(SettingsError::Pairing(Failure::Unreachable))) {
                        updates.try_send(Update::Step(Event::DialFailed)).unwrap();
                    }
                    match admission? {
                        Admission::Bound(stream, policy) => Ok(Contact::Bound((stream, policy))),
                        Admission::First(Review {
                            pending,
                            policy,
                            review,
                        }) => Ok(Contact::First {
                            review,
                            channel: pending.prompt.channel,
                            deadline: pending.expires,
                            confirm: move |permissions| async move {
                                let (stream, _) =
                                    Review::finish(pending, &policy, permissions).await?;
                                Ok((stream, policy))
                            },
                        }),
                    }
                }
            },
            |review, deadline| {
                let event = Update::Prompt(serde_json::to_value(review).unwrap());
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                updates.try_send(event).map_err(|_| Failure::Unconfirmed)?;
                Ok(true)
            },
        )
        .await?;
    let mut peer = Peer::offline();
    let pool = Pool::default();
    let mut step = peer.online(open(&pool, stream, policy));
    while updates.try_send(Update::Step(step)).is_ok() {
        sleep_until(peer.next).await;
        step = peer.tick(async { panic!("online peer redialed") }).await;
    }
    Ok(())
}

async fn incoming(listener: &TcpListener, dir: &Path, key: Arc<CertifiedKey>) -> Admission {
    let (socket, addr) = listener.accept().await.unwrap();
    let stream = accept(key, socket).await.unwrap();
    stream
        .admit_target(dir, Target::incoming(addr))
        .await
        .unwrap()
}

// Advance only scheduler time. Real loopback I/O must run with an unpaused clock.
async fn elapse(duration: Duration) {
    pause();
    advance(duration).await;
    resume();
}

fn submit(rt: &Runtime, dir: &Path, inbox: &PairingInbox, id: &Value, checked: &str) -> Value {
    let request = json!({"jsonrpc":"2.0", "id":1, "method":"local.settings", "params":{
        "action":"peer_decide", "pairing_id":id, "peer_fingerprint":checked, "permissions":[],
    }});
    let reply = handle_json_rpc_with_pairing(dir, &request, |action| {
        let Action::Decide(answer) = action else {
            panic!("decision expected")
        };
        rt.block_on(inbox.submit(answer))?;
        Ok(json!({"paired":true}))
    });
    serde_json::from_str(&reply).unwrap()
}

#[test]
fn ordinary_cli_add_distinguishes_refusal_from_disabled_transport() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = socket.local_addr().unwrap();
    let address = addr.to_string();
    let args = [
        "--data-dir",
        db.path().to_str().unwrap(),
        "peer",
        "add",
        &address,
        "--permission",
        "cache,forward",
    ];
    let disabled = getter_cli::run(args);
    let error = |output: &getter_cli::CliOutput| {
        assert_eq!(output.exit_code, getter_cli::ExitCode::GenericFailure);
        let result: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(result["command"], "peer add");
        assert!(result["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("--force"));
        result["error"]["code"].clone()
    };
    assert_eq!(error(&disabled), "peer.pairing_unavailable");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (a, b) = (identity(), identity());
    let display = |key: &CertifiedKey| {
        fingerprint(key)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let (a_key, b_key) = (display(&a), display(&b));
    let run = |mut input: &[u8], terminal: &mut Vec<u8>| {
        let mut pending = None;
        let mut contact = |dir: &Path, action| match action {
            Action::Connect(target) => {
                assert_eq!(dir, db.path());
                let admission = rt.block_on(async {
                    timeout(DIAL_TIMEOUT, contact_loopback(dir, target, b.clone()))
                        .await
                        .unwrap()
                })?;
                match admission {
                    Admission::Bound(..) => Ok(PairingReply::Paired),
                    Admission::First(review) => {
                        let prompt = review.review.prompt().clone();
                        pending = Some(review);
                        Ok(PairingReply::Review(prompt))
                    }
                }
            }
            Action::Decide(decision) => {
                let review = pending.take().expect("decision without a live review");
                rt.block_on(review.decide(decision))?;
                Ok(PairingReply::Paired)
            }
        };
        getter_cli::run_with_pairing(
            args,
            terminal,
            Some(getter_cli::PairingHost {
                input: &mut input,
                contact: &mut contact,
            }),
        )
    };
    let mut terminal = Vec::new();
    let refused = run(b"", &mut terminal);
    assert_eq!(error(&refused), "peer.unreachable");
    assert!(terminal.is_empty());
    assert_eq!(
        getter(db.path(), &["peer", "list"])["data"]["peers"],
        json!([])
    );

    let listener = rt.block_on(async { socket.listen(1).unwrap() });
    let remote_dir = da.path().to_owned();
    let checked = b_key.clone();
    let remote = rt.spawn(async move {
        for cancelled in [true, false] {
            let Admission::First(offer) = incoming(&listener, &remote_dir, a.clone()).await else {
                panic!("unconfirmed peer unexpectedly resumed")
            };
            let decision = Decision {
                pairing_id: offer.review.id().to_owned(),
                peer_fingerprint: Some(checked.clone()),
                permissions: Some(vec![]),
            };
            let result = offer.decide(decision).await;
            if cancelled {
                assert!(matches!(
                    result,
                    Err(SettingsError::Pairing(Failure::Unconfirmed))
                ));
            } else {
                result.unwrap();
            }
        }
        assert!(matches!(
            incoming(&listener, &remote_dir, a).await,
            Admission::Bound(..)
        ));
    });
    let cancelled = run(b"none\n\n", &mut terminal);
    assert_eq!(cancelled.exit_code, getter_cli::ExitCode::GenericFailure);
    let cancelled: Value = serde_json::from_str(&cancelled.stdout).unwrap();
    assert_eq!(cancelled["error"]["code"], "peer.cancelled");
    assert_eq!(
        getter(db.path(), &["peer", "list"])["data"]["peers"],
        json!([])
    );
    terminal.clear();
    let result = run(format!("inventory\n{a_key}\n").as_bytes(), &mut terminal);
    assert_eq!(
        result.exit_code,
        getter_cli::ExitCode::Success,
        "{}",
        result.stdout
    );
    let output: Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(output["command"], "peer add");
    assert_eq!(output["data"], json!({"paired":true}));
    let terminal = String::from_utf8(terminal).unwrap();
    assert!(terminal.contains(&a_key) && terminal.contains(&b_key));
    assert!(terminal.contains("[cache,forward]"));
    let mut reconnected = Vec::new();
    assert_eq!(run(b"", &mut reconnected).stdout, result.stdout);
    assert!(reconnected.is_empty());
    rt.block_on(async { timeout(DIAL_TIMEOUT, remote).await.unwrap().unwrap() });
    let listed = getter(db.path(), &["peer", "list"]);
    let row = &listed["data"]["peers"][0];
    assert_eq!(row["permissions"], json!(["inventory"]));
    assert_eq!(row["id"], local_node_id(da.path()).unwrap().to_string());
    assert_eq!(row["seeds"], json!([address]));
}

#[test]
fn saved_seed_dials_after_reopen_and_owns_the_stream_until_decision_or_expiry() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (identity(), identity());
    // Reserve a port without listening. The first dial must get a real refusal.
    let reserve = |address| {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind(address).unwrap();
        socket
    };
    let socket = reserve("127.0.0.1:0".parse().unwrap());
    let addr = socket.local_addr().unwrap();
    let address = addr.to_string();
    getter(db.path(), &["peer", "add", &address, "--force"]);
    let list = getter(db.path(), &["peer", "list"]);
    let seed = &list["data"]["peers"][0];
    assert!(seed["id"].is_null());
    let key = seed["key"].as_str().unwrap();
    let inbox = Arc::new(PairingInbox::new(1));
    let (tx, mut rx) = mpsc::channel(2);
    let worker = rt.spawn(follow(
        db.path().to_owned(),
        key.into(),
        b.clone(),
        inbox.clone(),
        tx,
    ));
    let listener = rt.block_on(async {
        tokio::task::yield_now().await;
        elapse(RETRY - Duration::from_secs(1)).await;
        assert!(rx.try_recv().is_err());
        elapse(Duration::from_secs(1)).await;
        assert!(matches!(
            timeout(Duration::from_secs(3), rx.recv()).await.unwrap(),
            Some(Update::Step(Event::DialFailed))
        ));
        socket.listen(1).unwrap()
    });
    let next = |listener: &TcpListener, rx: &mut mpsc::Receiver<Update>| {
        rt.block_on(async {
            tokio::task::yield_now().await;
            elapse(RETRY).await;
            timeout(Duration::from_secs(5), async {
                let Admission::First(left) = incoming(listener, da.path(), a.clone()).await else {
                    panic!("unconfirmed peer unexpectedly resumed")
                };
                let Some(Update::Prompt(event)) = rx.recv().await else {
                    panic!("expected an identity check")
                };
                assert_eq!(event["pairing"]["address"], address);
                (left, event["pairing"].clone())
            })
            .await
            .unwrap()
        })
    };
    let (mut expired, old) = next(&listener, &mut rx);
    rt.block_on(async {
        elapse(RETRY).await;
        assert!(rx.try_recv().is_err(), "duplicate prompt while waiting");
        elapse(CONFIRM_FOR - RETRY + Duration::from_millis(2)).await;
        assert!(
            timeout(Duration::from_secs(2), receive(&mut expired.pending.stream))
                .await
                .unwrap()
                .is_err()
        );
        assert!(
            !worker.is_finished(),
            "unanswered prompt stopped the saved peer"
        );
    });
    assert_eq!(expired.policy.revision().unwrap(), None);
    drop(expired);

    drop(listener);
    let listener = rt.block_on(async {
        let socket = reserve(addr);
        elapse(RETRY).await;
        assert!(matches!(
            timeout(Duration::from_secs(3), rx.recv()).await.unwrap(),
            Some(Update::Step(Event::DialFailed))
        ));
        socket.listen(1).unwrap()
    });
    let (left, new) = next(&listener, &mut rx);
    let prompt = left.review.prompt();
    assert_ne!(old["pairing_id"], new["pairing_id"]);
    assert_eq!(
        submit(
            &rt,
            db.path(),
            &inbox,
            &old["pairing_id"],
            &prompt.local_fingerprint
        )["error"]["code"],
        -32014
    );
    let input = format!("none\n{}\n", new["local_fingerprint"].as_str().unwrap());
    let choice = getter_cli::prompt_pairing(prompt, input.as_bytes(), &mut io::sink()).unwrap();
    let local_fingerprint = prompt.local_fingerprint.clone();
    let accepting = rt.spawn(left.decide(choice));
    let decide = || {
        submit(
            &rt,
            db.path(),
            &inbox,
            &new["pairing_id"],
            &local_fingerprint,
        )
    };
    assert_eq!(decide()["result"]["paired"], true);
    assert_eq!(decide()["error"]["code"], -32014);
    rt.block_on(async {
        let (stream, _) = accepting.await.unwrap().unwrap();
        let pool = Pool::default();
        let _session = pool
            .open(stream, |_, _| async {
                panic!("heartbeat read the inventory")
            })
            .unwrap();
        assert!(matches!(
            rx.recv().await,
            Some(Update::Step(Event::Connected))
        ));
        elapse(HEARTBEAT).await;
        assert!(matches!(
            timeout(Duration::from_secs(3), rx.recv()).await.unwrap(),
            Some(Update::Step(Event::Pong))
        ));
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
    });
    let reopened = getter(db.path(), &["peer", "list"]);
    let peers = reopened["data"]["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(
        peers[0]["id"],
        local_node_id(da.path()).unwrap().to_string()
    );
    assert_eq!(peers[0]["key"], key);
    assert_eq!(peers[0]["seeds"], json!([address]));
    assert_eq!(peers[0]["permissions"], json!([]));
    assert_ne!(peers[0]["online"], true);
    let passive = getter(da.path(), &["peer", "list"]);
    let peers = passive["data"]["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(
        peers[0]["id"],
        local_node_id(db.path()).unwrap().to_string()
    );
    assert_eq!(peers[0]["seeds"], json!([]));
}
