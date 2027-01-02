//! Only the node with the saved seed dials. The other node only accepts test loopback traffic.
#[path = "fleet.rs"]
mod fleet;
#[cfg(target_os = "linux")]
#[path = "handoff.rs"]
mod handoff;
#[path = "inventory.rs"]
mod inventory;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod linux;

use super::*;
use crate::{
    cli::getter,
    driver::{Event, Peer, DIAL_TIMEOUT, HEARTBEAT},
};
use getter_cli::PairingReply;
use getter_rpc::pairing::{
    Contact, PairingInbox, SavedPeer, SavedSchedule, OFFLINE_RETRY as RETRY,
};
use std::{net::SocketAddr, path::PathBuf};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::mpsc,
    time::{pause, resume, sleep_until, timeout},
};

enum Update {
    Step(Event),
    Busy,
    Stopped(SettingsError),
    Prompt(Value),
    Grant(PermissionSnapshot),
    Inventory(Result<Reconciliation, SettingsError>),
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
    stream.check_binding(dir, target).await
}

struct Host {
    inventory: Arc<InventoryRuntime>,
    local: Arc<CertifiedKey>,
    inbox: Arc<PairingInbox>,
    pool: Pool,
}

async fn follow(
    dir: PathBuf,
    key: String,
    local: Arc<CertifiedKey>,
    inbox: Arc<PairingInbox>,
    updates: impl Fn(Update) -> bool,
) -> Result<(), SettingsError> {
    let host = Host {
        inventory: Arc::new(InventoryRuntime::new(&dir)),
        local,
        inbox,
        pool: Pool::default(),
    };
    let owner = host.inbox.watch_saved(&dir, &key)?;
    host.serve(owner, &mut None, &updates, false)
        .await
        .map(|_| ())
}

impl Host {
    async fn serve(
        &self,
        owner: SavedPeer<'_>,
        sync: &mut Option<GrantSync>,
        updates: &impl Fn(Update) -> bool,
        one_turn: bool,
    ) -> Result<Option<SavedSchedule>, SettingsError> {
        let dial = |target| {
            let (dir, local) = (self.inventory.data_dir(), self.local.clone());
            async move {
                let admission = contact_loopback(dir, target, local).await;
                if matches!(admission, Err(SettingsError::Pairing(Failure::Unreachable))) {
                    updates(Update::Step(Event::DialFailed));
                }
                admission.map(Admission::into_contact)
            }
        };
        let publish = |review: &pairing::Review, deadline| {
            let event = Update::Prompt(serde_json::to_value(review).unwrap());
            if Instant::now() >= deadline {
                return Ok(false);
            }
            Ok(updates(event))
        };
        let admit =
            |(_, policy): &(_, Arc<PeerSession>), permissions| policy.admit_saved(permissions);
        let mut online = |(stream, policy): (_, Arc<PeerSession>)| {
            let sync = sync
                .get_or_insert_with(|| GrantSync::with_inventory(&policy, self.inventory.clone()));
            let session = sync.try_open(&self.pool, stream, policy.clone());
            let copy = sync.copy.clone();
            let mut refresh = std::mem::take(&mut sync.refresh);
            let inventory = sync.online.take();
            async move {
                let mut peer = Peer::offline();
                match session {
                    Ok(session) => updates(Update::Step(peer.online(session))),
                    Err(End::Busy) => {
                        updates(Update::Busy);
                        return Ok(());
                    }
                    Err(reason) => panic!("unexpected session rejection: {reason:?}"),
                };
                let mut inventory = inventory.expect("saved sessions share the inventory runtime");
                loop {
                    tokio::select! {
                        _ = sleep_until(peer.next) => {
                            let step = peer.tick(async { panic!("online peer redialed") }).await;
                            let disconnected = step == Event::Disconnected;
                            updates(Update::Step(step));
                            if disconnected {
                                return Ok(());
                            }
                        }
                        Some(outcome) = inventory.recv() => {
                            if !matches!(outcome, Ok(Reconciliation::Unsubscribed)) {
                                updates(Update::Inventory(outcome));
                            }
                        }
                        Some(Ok(Ok(_))) = refresh.join_next() => {
                            if let Ok(Some(grant)) = copy.current(&policy) {
                                updates(Update::Grant(grant));
                            }
                        }
                    }
                }
            }
        };
        if one_turn {
            owner
                .run_turn(DIAL_TIMEOUT, dial, publish, admit, |stream, _| {
                    online(stream)
                })
                .await
        } else {
            owner
                .run(DIAL_TIMEOUT, dial, publish, admit, online)
                .await?;
            Ok(None)
        }
    }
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

// Decode the CLI's actual half-block cells, not the encoder's internal matrix.
fn decode_terminal_qr(terminal: &str) -> Vec<u8> {
    let rows: Vec<_> = terminal
        .lines()
        .filter_map(|line| line.strip_prefix("\x1b[30;107m")?.strip_suffix("\x1b[0m"))
        .collect();
    let width = rows.first().expect("missing terminal QR").chars().count() * 4;
    let mut pixels = Vec::new();
    for row in rows {
        for half in ['▀', '▄'] {
            let line: Vec<_> = row
                .chars()
                .flat_map(|cell| {
                    let dark = cell == '█' || cell == half;
                    [if dark { 0 } else { 255 }; 4]
                })
                .collect();
            assert_eq!(line.len(), width);
            pixels.extend(line.repeat(4));
        }
    }
    let mut decoder = quircs::Quirc::default();
    let mut codes = decoder.identify(width, pixels.len() / width, &pixels);
    let code = codes.next().expect("unreadable terminal QR").unwrap();
    assert!(codes.next().is_none());
    code.decode().unwrap().payload
}

fn host_node() -> (tempfile::TempDir, Arc<CertifiedKey>) {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(target_os = "linux")]
    let key = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        getter_operations::local_settings::local_node_key(dir.path()).unwrap()
    };
    #[cfg(not(target_os = "linux"))]
    let key = identity();
    (dir, key)
}

type Admitted = (BufReader<Stream>, Arc<PeerSession>);
type StreamOwner = tokio::task::JoinHandle<Result<Admitted, SettingsError>>;

impl Review {
    fn start(
        self,
        rt: &Runtime,
        inbox: &PairingInbox,
    ) -> Result<(pairing::Prompt, StreamOwner), SettingsError> {
        let Self {
            pending,
            policy,
            review,
        } = self;
        let slot = inbox.begin(*review, pending.prompt.channel, pending.expires)?;
        let prompt = slot.prompt().clone();
        if Instant::now() >= pending.expires {
            return Err(Failure::Unconfirmed.into());
        }
        let owner = rt.spawn(slot.finish(
            Self::evidence(pending, policy),
            |(_, policy), permissions| policy.commit_confirmed(permissions).map(|_| ()),
        ));
        Ok((prompt, owner))
    }
}

fn display(key: &CertifiedKey) -> String {
    fingerprint(key)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn ordinary_cli_add_distinguishes_refusal_from_disabled_transport() {
    let ((da, a), (db, b)) = (host_node(), host_node());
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
    let (a_key, b_key) = (display(&a), display(&b));
    let inbox = PairingInbox::new(1);
    let run = |input: &mut (dyn tokio::io::AsyncBufRead + Unpin),
               terminal: &mut Vec<u8>,
               budget: Duration| {
        let mut owner = None;
        let mut attempt_id = None;
        let mut contact = |dir: &Path, action| match action {
            Action::Connect(target) => {
                assert_eq!(dir, db.path());
                let limit = Instant::now() + DIAL_TIMEOUT;
                let admission = rt
                    .block_on(async {
                        timeout_at(limit, contact_loopback(dir, target, b.clone())).await
                    })
                    .map_err(|_| Failure::Unconfirmed)??;
                if Instant::now() >= limit {
                    return Err(Failure::Unconfirmed.into());
                }
                match admission {
                    Admission::Bound(_stream, policy) => {
                        policy.resume_bound()?;
                        Ok(PairingReply::Paired)
                    }
                    Admission::First(mut first) => {
                        let deadline = first.pending.expires.min(Instant::now() + budget);
                        first.pending.expires = deadline;
                        let (prompt, task) = first.start(&rt, &inbox)?;
                        attempt_id = Some(prompt.pairing_id.clone());
                        owner = Some(task);
                        Ok(PairingReply::Review(prompt, deadline))
                    }
                }
            }
            Action::Decide(decision) => {
                rt.block_on(inbox.submit(decision))?;
                Ok(PairingReply::Paired)
            }
        };
        let result = getter_cli::run_with_pairing(
            args,
            terminal,
            Some(getter_cli::PairingHost {
                runtime: &rt,
                input,
                contact: &mut contact,
            }),
        );
        if let Some(owner) = owner {
            let outcome = rt.block_on(async {
                timeout(Duration::from_secs(2), owner)
                    .await
                    .unwrap()
                    .unwrap()
            });
            assert_eq!(
                outcome.is_ok(),
                result.exit_code == getter_cli::ExitCode::Success
            );
            let late = Decision {
                pairing_id: attempt_id.unwrap(),
                peer_fingerprint: Some(a_key.clone()),
                permissions: Some(vec!["control".into()]),
            };
            assert!(matches!(
                rt.block_on(inbox.submit(late)),
                Err(SettingsError::Pairing(Failure::Unconfirmed))
            ));
        }
        result
    };
    let mut terminal = Vec::new();
    let refused = run(&mut tokio::io::empty(), &mut terminal, CONFIRM_FOR);
    assert_eq!(error(&refused), "peer.unreachable");
    assert!(terminal.is_empty());
    assert_eq!(
        getter(db.path(), &["peer", "list"])["data"]["peers"],
        json!([])
    );

    let listener = rt.block_on(async { socket.listen(1).unwrap() });
    let remote_dir = da.path().to_owned();
    let checked = b_key.clone();
    let (closed, observed) = tokio::sync::oneshot::channel();
    let remote = rt.spawn(async move {
        let Admission::First(mut idle) = incoming(&listener, &remote_dir, a.clone()).await else {
            panic!("expected an idle review")
        };
        assert!(
            timeout(Duration::from_secs(3), receive(&mut idle.pending.stream))
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(idle.policy.revision().unwrap(), None);
        drop(idle);
        closed.send(()).unwrap();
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
    // A live writer sends no newline. The prompt and stream share one absolute deadline.
    let (mut writer, reader) = duplex(256);
    let mut input = BufReader::new(reader);
    let idle = run(&mut input, &mut terminal, Duration::from_millis(500));
    assert_eq!(idle.exit_code, getter_cli::ExitCode::GenericFailure);
    let idle: Value = serde_json::from_str(&idle.stdout).unwrap();
    assert_eq!(idle["error"]["code"], "peer.unconfirmed");
    assert!(String::from_utf8_lossy(&terminal).contains("[cache,forward]"));
    rt.block_on(observed).unwrap();
    assert_eq!(
        getter(db.path(), &["peer", "list"])["data"]["peers"],
        json!([])
    );
    terminal.clear();
    rt.block_on(writer.write_all(b"none\n\n")).unwrap();
    let cancelled = run(&mut input, &mut terminal, CONFIRM_FOR);
    assert_eq!(cancelled.exit_code, getter_cli::ExitCode::GenericFailure);
    let cancelled: Value = serde_json::from_str(&cancelled.stdout).unwrap();
    assert_eq!(cancelled["error"]["code"], "peer.cancelled");
    assert_eq!(
        getter(db.path(), &["peer", "list"])["data"]["peers"],
        json!([])
    );
    terminal.clear();
    rt.block_on(writer.write_all(format!("inventory\n{a_key}\n").as_bytes()))
        .unwrap();
    let result = run(&mut input, &mut terminal, CONFIRM_FOR);
    assert_eq!(
        result.exit_code,
        getter_cli::ExitCode::Success,
        "{}",
        result.stdout
    );
    let output: Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(output["command"], "peer add");
    assert_eq!(output["data"], json!({"paired":true}));
    assert!(!result.stdout.contains(&a_key) && !result.stdout.contains(&b_key));
    let terminal = String::from_utf8(terminal).unwrap();
    assert_eq!(decode_terminal_qr(&terminal), b_key.as_bytes());
    assert!(terminal.contains(&format!("Local SHA-256: {b_key}")));
    assert!(terminal.contains(&format!("Peer SHA-256:  {a_key}")));
    assert!(terminal.contains("[cache,forward]"));
    let mut reconnected = Vec::new();
    assert_eq!(
        run(&mut tokio::io::empty(), &mut reconnected, CONFIRM_FOR).stdout,
        result.stdout
    );
    assert!(reconnected.is_empty());
    rt.block_on(async { timeout(DIAL_TIMEOUT, remote).await.unwrap().unwrap() });
    let listed = getter(db.path(), &["peer", "list"]);
    let row = &listed["data"]["peers"][0];
    assert_eq!(row["permissions"], json!(["inventory"]));
    assert_eq!(row["id"], local_node_id(da.path()).unwrap().to_string());
    assert_eq!(row["seeds"], json!([address]));
}

async fn check_online(
    rx: &mut mpsc::Receiver<Update>,
    passive: &GrantSync,
    expected: PermissionSnapshot,
) {
    let limit = Duration::from_secs(3);
    assert!(matches!(
        timeout(limit, rx.recv()).await.unwrap(),
        Some(Update::Step(Event::Connected))
    ));
    let Some(Update::Grant(grant)) = timeout(limit, rx.recv()).await.unwrap() else {
        panic!("expected the passive endpoint's grant");
    };
    assert_eq!(grant, expected);
    elapse(HEARTBEAT).await;
    assert!(matches!(
        timeout(limit, rx.recv()).await.unwrap(),
        Some(Update::Step(Event::Pong))
    ));
    assert_eq!(passive.inventory_reads.load(Ordering::Relaxed), 0);
}

fn reserve(address: SocketAddr) -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(address).unwrap();
    socket
}

async fn pair_addresses(
    da: &Path,
    a: &Arc<CertifiedKey>,
    db: &Path,
    b: &Arc<CertifiedKey>,
    first: &TcpListener,
    second: &TcpListener,
) -> (Arc<PeerSession>, Arc<PeerSession>) {
    let target = |listener: &TcpListener| {
        Target::new(None, &listener.local_addr().unwrap().to_string(), None).unwrap()
    };
    let (Admission::First(left), Ok(Admission::First(right))) = tokio::join!(
        incoming(first, da, a.clone()),
        contact_loopback(db, target(first), b.clone())
    ) else {
        panic!("both operators must confirm the first address")
    };
    let confirm = |local: &Review, remote: &Review| Decision {
        pairing_id: local.review.id().into(),
        peer_fingerprint: Some(remote.review.prompt().local_fingerprint.clone()),
        permissions: Some(vec![]),
    };
    let choices = (confirm(&left, &right), confirm(&right, &left));
    drop(tokio::try_join!(left.decide(choices.0), right.decide(choices.1)).unwrap());
    let (Admission::Bound(_, passive), Ok(Admission::Bound(_, policy))) = tokio::join!(
        incoming(second, da, a.clone()),
        contact_loopback(db, target(second), b.clone())
    ) else {
        panic!("a second verified address must resume the binding")
    };
    policy.resume_bound().unwrap();
    (passive, policy)
}

#[tokio::test]
async fn a_saved_binding_reaches_its_second_verified_address_after_refusal() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (identity(), identity());
    let first = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let second = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let primary = first.local_addr().unwrap();
    pair_addresses(da.path(), &a, db.path(), &b, &first, &second).await;
    drop(first);
    let _refusal = reserve(primary);
    let list = getter(db.path(), &["peer", "list"]);
    let manual = list["data"]["peers"][0]["manual"].as_array().unwrap();
    assert_eq!(manual.len(), 2);
    let inbox = Arc::new(PairingInbox::new(2));
    let (tx, mut rx) = mpsc::channel(2);
    let owner = tokio::spawn(follow(
        db.path().to_owned(),
        manual[0]["key"].as_str().unwrap().into(),
        b,
        inbox.clone(),
        move |event| tx.try_send(event).is_ok(),
    ));
    tokio::task::yield_now().await;
    elapse(RETRY).await;
    let limit = Duration::from_secs(3);
    assert!(matches!(
        timeout(limit, rx.recv()).await.unwrap(),
        Some(Update::Step(Event::DialFailed))
    ));
    elapse(RETRY).await;
    let Admission::Bound(stream, policy) = timeout(limit, incoming(&second, da.path(), a))
        .await
        .unwrap()
    else {
        panic!("unexpected pairing prompt on the alternate address")
    };
    let mut passive = GrantSync::new(&policy);
    let pool = Pool::default();
    let _session = passive.open(&pool, stream, policy.clone());
    assert!(passive.refreshed().await.unwrap());
    check_online(&mut rx, &passive, policy.granted_permissions().unwrap()).await;
    assert!(inbox
        .watch_saved(db.path(), manual[1]["key"].as_str().unwrap())
        .is_err());
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
}

#[test]
fn saved_seed_dials_after_reopen_and_recovers_after_disconnect() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ((da, a), (db, b)) = (host_node(), host_node());
    // Reserve a port without listening. The first dial must get a real refusal.
    let socket = reserve("127.0.0.1:0".parse().unwrap());
    let addr = socket.local_addr().unwrap();
    let address = addr.to_string();
    getter(db.path(), &["peer", "add", &address, "--force"]);
    let list = getter(db.path(), &["peer", "list"]);
    let seed = &list["data"]["peers"][0];
    assert!(seed["id"].is_null());
    let key = seed["key"].as_str().unwrap();
    let inbox = Arc::new(PairingInbox::new(2));
    let (tx, mut rx) = mpsc::channel(2);
    // Observe dropped status events without making delivery a condition of reconnect.
    let (lost, mut missed) = tokio::sync::watch::channel(None);
    let post = move |update| match tx.try_send(update) {
        Ok(()) => true,
        Err(error) => {
            if let Update::Step(step) = error.into_inner() {
                lost.send_replace(Some(step));
            }
            false
        }
    };
    let worker = rt.spawn(follow(
        db.path().to_owned(),
        key.into(),
        b.clone(),
        inbox.clone(),
        post.clone(),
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
    // A full queue did not show the review. Keep listening so the next dial must prompt.
    rt.block_on(async {
        assert!(post(Update::Step(Event::Idle)));
        assert!(post(Update::Step(Event::Idle)));
        elapse(RETRY).await;
        timeout(Duration::from_secs(3), async {
            let Admission::First(mut unseen) = incoming(&listener, da.path(), a.clone()).await
            else {
                panic!("a new peer must request review");
            };
            assert!(receive(&mut unseen.pending.stream).await.is_err());
            assert_eq!(unseen.policy.revision().unwrap(), None);
        })
        .await
        .expect("an unpublished review retained its stream");
        for _ in 0..2 {
            assert!(matches!(rx.try_recv(), Ok(Update::Step(Event::Idle))));
        }
    });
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
    let input = format!(
        "inventory\n{}\n",
        new["local_fingerprint"].as_str().unwrap()
    );
    let choice = rt
        .block_on(getter_cli::prompt_pairing(
            prompt,
            input.as_bytes(),
            &mut io::sink(),
        ))
        .unwrap();
    let local_fingerprint = prompt.local_fingerprint.clone();
    let local_policy = left.policy.clone();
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
    let address = rt.block_on(async {
        let (stream, _) = accepting.await.unwrap().unwrap();
        let pool = Pool::default();
        let mut passive = GrantSync::new(&local_policy);
        let session = passive.open(&pool, stream, local_policy.clone());
        assert!(passive.refreshed().await.unwrap());
        assert_eq!(
            passive.latest(&local_policy),
            PermissionSnapshot {
                revision: 1,
                permissions: vec![],
            }
        );
        let initial = local_policy.granted_permissions().unwrap();
        assert_eq!(initial.permissions, ["inventory"]);
        check_online(&mut rx, &passive, initial).await;
        let check_owner = || {
            assert!(matches!(
                inbox.watch_saved(db.path(), key),
                Err(SettingsError::Pairing(Failure::Unconfirmed))
            ))
        };
        check_owner();
        assert!(post(Update::Step(Event::Idle)));
        assert!(post(Update::Step(Event::Idle)));
        let mut dropped = async |step| {
            timeout(Duration::from_secs(3), missed.changed())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(*missed.borrow_and_update(), Some(step));
        };
        elapse(HEARTBEAT).await;
        dropped(Event::Pong).await;
        assert!(timeout(Duration::ZERO, listener.accept()).await.is_err());
        drop(session);
        drop(listener);
        let _reserved = reserve(addr);
        elapse(HEARTBEAT).await;
        dropped(Event::Disconnected).await;
        check_owner();
        elapse(RETRY - Duration::from_secs(1)).await;
        assert!(timeout(Duration::ZERO, dropped(Event::DialFailed))
            .await
            .is_err());
        elapse(Duration::from_secs(1)).await;
        dropped(Event::DialFailed).await;
        elapse(RETRY * 5).await;
        dropped(Event::DialFailed).await;
        for _ in 0..2 {
            assert!(matches!(rx.try_recv(), Ok(Update::Step(Event::Idle))));
        }
        let socket = reserve("127.0.0.1:0".parse().unwrap());
        let next_address = socket.local_addr().unwrap().to_string();
        assert_ne!(next_address, address);
        let listener = socket.listen(1).unwrap();
        getter(db.path(), &["peer", "edit", key, &next_address]);
        let revision = local_policy.replace_permissions(1, vec![]).unwrap();
        elapse(RETRY).await;
        let Admission::Bound(stream, policy) = timeout(
            Duration::from_secs(4),
            incoming(&listener, da.path(), a.clone()),
        )
        .await
        .unwrap() else {
            panic!("reconnect requested another confirmation");
        };
        let _session = passive.open(&pool, stream, policy);
        assert!(!passive.refreshed().await.unwrap());
        check_online(
            &mut rx,
            &passive,
            PermissionSnapshot {
                revision,
                permissions: vec![],
            },
        )
        .await;
        check_owner();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert!(inbox.watch_saved(db.path(), key).is_ok());
        next_address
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

#[test]
fn saved_host_serve_refreshes_retained_grant_sync_across_a_new_confirmation_round() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ((da, a), (db, b)) = (host_node(), host_node());
    let socket = reserve("127.0.0.1:0".parse().unwrap());
    let addr = socket.local_addr().unwrap();
    let address = addr.to_string();
    getter(db.path(), &["peer", "add", &address, "--force"]);
    let key = getter(db.path(), &["peer", "list"])["data"]["peers"][0]["key"]
        .as_str()
        .unwrap()
        .to_owned();
    let inbox = Arc::new(PairingInbox::new(2));
    let (tx, mut rx) = mpsc::channel(16);
    let listener = rt.block_on(async { socket.listen(1).unwrap() });
    let worker = rt.spawn(follow(
        db.path().to_owned(),
        key.clone(),
        b.clone(),
        inbox.clone(),
        move |update| tx.try_send(update).is_ok(),
    ));

    let pair_round = |rx: &mut mpsc::Receiver<Update>, permissions_on_a: &str| {
        let (left, prompt_b) = rt.block_on(async {
            tokio::task::yield_now().await;
            elapse(RETRY).await;
            timeout(Duration::from_secs(5), async {
                let Admission::First(left) = incoming(&listener, da.path(), a.clone()).await else {
                    panic!("expected confirmation prompt on A")
                };
                loop {
                    match rx.recv().await {
                        Some(Update::Prompt(event)) => break (left, event["pairing"].clone()),
                        Some(Update::Step(_)) => continue,
                        other => panic!("expected prompt on B, got {:?}", other.is_some()),
                    }
                }
            })
            .await
            .unwrap()
        });
        let prompt_a = left.review.prompt();
        let input = format!(
            "{permissions_on_a}\n{}\n",
            prompt_b["local_fingerprint"].as_str().unwrap()
        );
        let choice = rt
            .block_on(getter_cli::prompt_pairing(
                prompt_a,
                input.as_bytes(),
                &mut io::sink(),
            ))
            .unwrap();
        let local_fp_a = prompt_a.local_fingerprint.clone();
        let policy_a = left.policy.clone();
        let accepting = rt.spawn(left.decide(choice));
        assert_eq!(
            submit(&rt, db.path(), &inbox, &prompt_b["pairing_id"], &local_fp_a)["result"]
                ["paired"],
            true
        );
        rt.block_on(async {
            let (stream, _) = accepting.await.unwrap().unwrap();
            let pool = Pool::default();
            let mut passive = GrantSync::new(&policy_a);
            let session = passive.open(&pool, stream, policy_a.clone());
            assert!(passive.refreshed().await.unwrap());
            let expected = policy_a.granted_permissions().unwrap();
            loop {
                match timeout(Duration::from_secs(5), rx.recv()).await.unwrap() {
                    Some(Update::Grant(grant)) => {
                        assert_eq!(grant, expected);
                        break;
                    }
                    Some(Update::Step(_)) => continue,
                    other => panic!(
                        "expected refreshed grant update on B, got {:?}",
                        other.is_some()
                    ),
                }
            }
            (session, passive)
        })
    };

    // Round 1: Host::serve creates GrantSync via sync.get_or_insert_with and receives ["inventory"] rev 1.
    let (session1, _passive1) = pair_round(&mut rx, "inventory");

    // Disconnect and wipe A's grants.json so the next reconnect forces a new confirmation round
    // while B's Host::serve retains the same Option<GrantSync>.
    drop(session1);
    std::fs::remove_file(da.path().join("var/lib/getter/peer/grants.json")).unwrap();
    rt.block_on(async {
        elapse(HEARTBEAT).await;
        loop {
            match timeout(Duration::from_secs(5), rx.recv()).await.unwrap() {
                Some(Update::Step(Event::Disconnected)) => break,
                Some(Update::Step(_)) => continue,
                _ => panic!("expected disconnect before round 2"),
            }
        }
    });

    // Round 2: A grants ["control"] at rev 1 (same revision, different permissions).
    // If Host::serve's retained GrantSync failed to rotate, this would fail with a conflict.
    let (session2, _passive2) = pair_round(&mut rx, "control");
    drop(session2);
    rt.block_on(async {
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
    });
}
