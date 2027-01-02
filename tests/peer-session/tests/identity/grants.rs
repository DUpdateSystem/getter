//! Two independent Getter data directories. No product listener or generic RPC dispatcher.
#[path = "saved.rs"]
mod saved;
use super::*;
use crate::cli::getter;
use getter_operations::local_settings::{
    execute_with_pairing,
    grants::{
        InventoryLink, InventoryRuntime, PeerSession, PermissionSnapshot, PermissionSync,
        PublishedInventory, Reconciliation, RefreshError, RemotePermissions,
    },
    handle_json_rpc_with_pairing, local_node_id,
    pairing::{self, Action, Decision, Failure, Target},
    Error as SettingsError, Request,
};
use karet_jsonrpc::{ResponseError, RpcError};
use peer_session_check::{Client, End, LookupResult, Metadata, Replica, Session};
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};
use tokio::{runtime::Runtime, task::JoinSet};

impl Pending {
    async fn admit(self, dir: &Path) -> Result<Admission, SettingsError> {
        self.admit_target(dir, Target::incoming("127.0.0.1:7420".parse().unwrap()))
            .await
    }

    async fn admit_target(self, dir: &Path, target: Target) -> Result<Admission, SettingsError> {
        let admission = self.check_binding(dir, target).await?;
        if let Admission::Bound(_, policy) = &admission {
            policy.resume_bound()?;
        }
        Ok(admission)
    }
}

impl Review {
    async fn decide(self, answer: Decision) -> Result<(BufReader<Stream>, u64), SettingsError> {
        let selected = self.review.approve(self.pending.prompt.channel, answer)?;
        let (stream, policy) = Self::evidence(self.pending, self.policy).await?;
        let revision = policy.commit_confirmed(selected)?;
        Ok((stream, revision))
    }
}

// One test host per binding. A refresh never blocks the connection or grants access.
struct GrantSync {
    copy: PermissionSync,
    refresh: JoinSet<io::Result<bool>>,
    // Only block-only fixtures use an external trusted root instead of a Getter publication.
    inventory: Arc<tokio::sync::RwLock<Option<Replica>>>,
    runtime: Option<Arc<InventoryRuntime>>,
    online: Option<tokio::sync::mpsc::Receiver<Result<Reconciliation, SettingsError>>>,
    monitors: JoinSet<()>,
    hint_acks: Option<Arc<tokio::sync::Semaphore>>,
    hints: Arc<AtomicUsize>,
    direct: Option<(Client, Arc<PeerSession>)>,
    heads: Arc<AtomicUsize>,
    inventory_reads: Arc<AtomicUsize>,
}

impl GrantSync {
    fn new(policy: &PeerSession) -> Self {
        Self {
            copy: PermissionSync::new(policy),
            refresh: JoinSet::new(),
            inventory: Arc::default(),
            runtime: None,
            online: None,
            monitors: JoinSet::new(),
            hint_acks: None,
            hints: Arc::default(),
            direct: None,
            heads: Arc::default(),
            inventory_reads: Arc::default(),
        }
    }

    fn with_inventory(policy: &PeerSession, runtime: Arc<InventoryRuntime>) -> Self {
        Self {
            runtime: Some(runtime),
            ..Self::new(policy)
        }
    }

    fn open(
        &mut self,
        pool: &Pool,
        stream: BufReader<Stream>,
        policy: Arc<PeerSession>,
    ) -> Session {
        self.try_open(pool, stream, policy).unwrap()
    }

    fn try_open(
        &mut self,
        pool: &Pool,
        stream: BufReader<Stream>,
        policy: Arc<PeerSession>,
    ) -> Result<Session, End> {
        self.open_observed(pool, stream, policy, |_| std::future::ready(()))
    }

    fn open_observed<F: std::future::Future<Output = ()> + Send + 'static>(
        &mut self,
        pool: &Pool,
        stream: BufReader<Stream>,
        policy: Arc<PeerSession>,
        after_read: impl Fn(&LookupResult) -> F + Send + Sync + 'static,
    ) -> Result<Session, End> {
        let access = policy.clone();
        let inventory = self.inventory.clone();
        let reads = self.inventory_reads.clone();
        let source = policy.clone();
        let runtime = self.runtime.clone();
        let link = self
            .runtime
            .as_ref()
            .map(|runtime| Arc::new(InventoryLink::new(runtime.clone(), policy.clone()).unwrap()));
        let publication = link.clone();
        let hints = self.hints.clone();
        let heads = self.heads.clone();
        let session = pool.open_reads(
            stream,
            move |_, query| {
                reads.fetch_add(1, Ordering::Relaxed);
                // Authorize each manifest and block before looking up even an unknown node.
                let result = if let Some(runtime) = &runtime {
                    match runtime.read(&access, query.node, query.block.as_deref()) {
                        Ok(Some(value)) => Ok(value),
                        Ok(None) => Err(ResponseError::new(-32003, "not authorized")),
                        Err(SettingsError::Invalid(_)) => {
                            Err(ResponseError::new(-32602, "block unavailable"))
                        }
                        Err(_) => Err(ResponseError::new(-32603, "snapshot unavailable")),
                    }
                } else {
                    match access.allows("inventory") {
                        Ok(false) => Err(ResponseError::new(-32003, "not authorized")),
                        Err(_) => Err(ResponseError::new(-32603, "grant unavailable")),
                        Ok(true) => match inventory.try_read() {
                            Err(_) => Err(ResponseError::new(-32603, "snapshot unavailable")),
                            Ok(current) => match current.as_ref() {
                                Some(snapshot) => snapshot.read(query),
                                None => Ok(Value::Null),
                            },
                        },
                    }
                };
                let barrier = after_read(&result);
                async move {
                    barrier.await;
                    result
                }
            },
            move |request| match request {
                Metadata::Permissions => {
                    let grant = source
                        .granted_permissions()
                        .map_err(|_| ResponseError::new(-32603, "grant unavailable"))?;
                    Ok(json!(grant))
                }
                Metadata::InventoryChanged => {
                    let link = publication
                        .as_ref()
                        .ok_or_else(|| ResponseError::new(-32601, "method not found"))?;
                    hints.fetch_add(1, Ordering::Relaxed);
                    link.hint_received();
                    Ok(Value::Null)
                }
                Metadata::InventoryHead => {
                    heads.fetch_add(1, Ordering::Relaxed);
                    match &publication {
                        Some(link) => link.head(),
                        None => source.inventory_head(|| Ok(None)),
                    }
                    .map_err(|_| ResponseError::new(-32603, "header unavailable"))?
                    .ok_or_else(|| ResponseError::new(-32003, "not authorized"))
                }
            },
        )?;
        let client = session.client.clone();
        self.direct = Some((client.clone(), policy.clone()));
        self.connected(link, client.clone());
        let refresh = self.copy.bind(policy.clone());
        // Cancel any outstanding request from the previous stream.
        self.refresh = JoinSet::new();
        self.refresh.spawn(async move {
            let handle = refresh.map_err(io::Error::other)?;
            handle
                .refresh(client.permissions())
                .await
                .map_err(|err| match err {
                    RefreshError::Transport(e) => io::Error::other(e),
                    RefreshError::Grant(e) => io::Error::other(e),
                })
        });
        Ok(session)
    }

    async fn refreshed(&mut self) -> io::Result<bool> {
        self.refresh.join_next().await.unwrap().unwrap()
    }

    fn latest(&self, policy: &PeerSession) -> PermissionSnapshot {
        self.copy.current(policy).unwrap().unwrap()
    }
}

async fn denied(session: &Session) {
    let Err(RpcError::Peer { error, .. }) = session.client.get(1).await else {
        panic!("expected an authorization error on the live stream");
    };
    assert_eq!(error.code, -32003);
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

// The CLI and the embedded host each own one stream. Only the test operator sees both prompts.
fn offers(
    rt: &Runtime,
    da: &Path,
    db: &Path,
    dial: impl std::future::Future<Output = io::Result<(Pending, Pending)>>,
) -> ((Review, pairing::Prompt), (Review, Value)) {
    let saved = execute_with_pairing(
        db,
        Request::PeerSave {
            key: None,
            name: None,
            address: "DESK:7420".into(),
            force: true,
            permissions: None,
        },
        |_| panic!("saving a seed must not dial"),
    )
    .unwrap();
    let saved = Target::saved(db, saved["peers"][0]["key"].as_str().unwrap()).unwrap();
    let (connected, incoming) = tokio::sync::oneshot::channel::<Pending>();
    let dir = db.to_owned();
    let online = rt.spawn(async move {
        let y = incoming.await.unwrap();
        let Admission::First(right) = y.admit_target(&dir, saved).await.unwrap() else {
            panic!("saved address must request confirmation")
        };
        let event = serde_json::to_value(&right.review).unwrap();
        (right, event)
    });
    let cli = getter_cli::parse_args([
        "--data-dir",
        da.to_str().unwrap(),
        "peer",
        "add",
        "PHONE:7420",
        "--permission",
        "inventory,cache",
    ])
    .unwrap();
    let getter_cli::CliCommand::LocalSetting(add) = cli.command else {
        panic!("expected a local add")
    };
    let mut pending = None;
    let event = execute_with_pairing(&cli.data_dir, add, |action| {
        let Action::Connect(target) = action else {
            panic!("expected a contact")
        };
        assert_eq!(target.address, "phone:7420");
        let (x, y) = rt.block_on(dial).unwrap();
        assert!(connected.send(y).is_ok());
        let Admission::First(left) = rt.block_on(x.admit_target(&cli.data_dir, target))? else {
            panic!("ordinary add must request confirmation")
        };
        let event = serde_json::to_value(&left.review).unwrap();
        pending = Some(left);
        Ok(event)
    })
    .unwrap();
    let (right, native) = rt.block_on(online).unwrap();
    assert_eq!(
        event["pairing"]["address"], "phone:7420",
        "CLI must see its own target"
    );
    let prompt: pairing::Prompt = serde_json::from_value(event["pairing"].clone()).unwrap();
    let review = &native["pairing"];
    assert_eq!(prompt.peer_id, local_node_id(db).unwrap().to_string());
    assert_eq!(prompt.permissions, ["inventory", "cache"]);
    assert_eq!(
        review["permissions"],
        json!(["inventory", "cache", "forward", "control"])
    );
    assert_eq!(review["available"], review["permissions"]);
    assert!(native.get("channel").is_none() && review.get("channel").is_none());
    assert_eq!(review["address"], "desk:7420");
    assert_eq!(review["peer_id"], local_node_id(da).unwrap().to_string());
    assert_ne!(review["pairing_id"], prompt.pairing_id);
    assert_eq!(review["peer_fingerprint"], prompt.local_fingerprint);
    assert_eq!(review["local_fingerprint"], prompt.peer_fingerprint);
    ((pending.unwrap(), prompt), (right, review.clone()))
}

fn cli_choice(rt: &Runtime, prompt: &pairing::Prompt, checked: &str) -> Decision {
    let input = format!("inventory\n{checked}\n");
    let mut terminal = Vec::new();
    let choice = rt
        .block_on(getter_cli::prompt_pairing(
            prompt,
            input.as_bytes(),
            &mut terminal,
        ))
        .unwrap();
    let terminal = String::from_utf8(terminal).unwrap();
    assert!(terminal.contains("[inventory,cache]"));
    assert!(terminal.contains(&prompt.local_fingerprint));
    assert!(terminal.contains(&prompt.peer_fingerprint));
    choice
}

fn bridge_choice(
    rt: &Runtime,
    db: &Path,
    right: Review,
    id: &Value,
    checked: &str,
) -> (Value, Option<(BufReader<Stream>, u64)>) {
    let answer = json!({"jsonrpc":"2.0", "id":7, "method":"local.settings", "params":{
        "action":"peer_decide", "pairing_id":id, "peer_fingerprint":checked, "permissions":[],
    }});
    let mut stream = None;
    let reply = handle_json_rpc_with_pairing(db, &answer, |action| {
        let Action::Decide(answer) = action else {
            panic!("expected a local decision")
        };
        stream = Some(rt.block_on(right.decide(answer))?);
        Ok(json!({"paired":true}))
    });
    (serde_json::from_str(&reply).unwrap(), stream)
}

// The writer has a real-time escape hatch so a blocking lock regression cannot hang Tokio.
async fn busy_refresh(
    dir: &Path,
    at_a: &mut GrantSync,
    at_b: &mut GrantSync,
    from: Admission,
    to: Admission,
) {
    let (Admission::Bound(x, left), Admission::Bound(y, right)) = (from, to) else {
        panic!("expected a confirmed reconnect");
    };
    let old = at_b.latest(&right);
    let lock = getter_storage::text_state::ConfigLock::acquire(
        dir.join("var/lib/getter/peer/.identity.lock"),
    )
    .unwrap();
    let (release, wait) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let released = wait.recv_timeout(Duration::from_secs(3));
        drop(lock);
        released
    });
    let pool = Pool::default();
    let _client = at_a.open(&pool, x, left);
    let server = at_b.open(&pool, y, right.clone());
    let (apply, provide) = tokio::join!(at_a.refreshed(), at_b.refreshed());
    let (inventory, pong) = tokio::join!(server.client.get(1), server.client.heartbeat());
    let _ = release.send(());
    writer
        .join()
        .unwrap()
        .expect("grant or inventory read waited for the identity lock");
    let Err(RpcError::Peer { error, .. }) = inventory else {
        panic!("a busy authorization check must not return inventory")
    };
    assert_eq!(error.code, -32603);
    assert!(matches!(
        apply.unwrap_err().downcast::<SettingsError>(),
        Ok(SettingsError::Pairing(
            getter_operations::local_settings::pairing::Failure::IdentityBusy
        ))
    ));
    let Ok(RpcError::Peer { error, .. }) = provide.unwrap_err().downcast::<RpcError>() else {
        panic!("expected an unavailable grant");
    };
    assert_eq!(error.code, -32603);
    assert_eq!(pong.unwrap(), "pong");
    assert_eq!(at_b.latest(&right), old);
}

// Withhold one reply on an authenticated stream, then deliver it during the next call.
async fn delayed_refresh(pool: &Pool, host: &mut GrantSync, from: Admission, to: Admission) {
    let (Admission::Bound(mut sender, source), Admission::Bound(stream, policy)) = (from, to)
    else {
        panic!("expected a confirmed reconnect");
    };
    let revoked = source.granted_permissions().unwrap();
    let old = host.latest(&policy);
    let session = host.open(pool, stream, policy.clone());
    let request: Value = serde_json::from_slice(&receive(&mut sender).await.unwrap()).unwrap();
    assert_eq!(request["method"], "permissions.get");
    assert_eq!(request["params"], json!({}));
    let error = host.refreshed().await.unwrap_err();
    assert!(matches!(
        error.downcast::<RpcError>(),
        Ok(RpcError::Timeout)
    ));
    assert_eq!(host.latest(&policy), old);
    let (pong, ()) = tokio::join!(session.client.heartbeat(), async {
        let ping: Value = serde_json::from_slice(&receive(&mut sender).await.unwrap()).unwrap();
        assert_eq!(ping["method"], "heartbeat");
        for (id, result) in [
            (&request["id"], json!(revoked)),
            (&ping["id"], json!("pong")),
        ] {
            send(
                &mut sender,
                &json!({"jsonrpc":"2.0", "id":id, "result":result}),
            )
            .await
            .unwrap();
        }
    });
    assert_eq!(pong.unwrap(), "pong");
    assert_eq!(host.latest(&policy), old);
    assert!(!policy.allows("inventory").unwrap());
}

#[test]
fn only_local_choices_control_reads_across_revoke_and_reconnect() {
    let rt = runtime();
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ((left, cli), (right, native)) =
        offers(&rt, da.path(), db.path(), contact(a.clone(), b.clone()));
    let (pa, pb) = (left.policy.clone(), right.policy.clone());
    assert!(!pa.allows("inventory").unwrap());
    let choice = cli_choice(&rt, &cli, native["local_fingerprint"].as_str().unwrap());
    let local = rt.spawn(left.decide(choice));
    let (reply, remote) = bridge_choice(
        &rt,
        db.path(),
        right,
        &native["pairing_id"],
        &cli.local_fingerprint,
    );
    assert_eq!(reply["result"]["paired"], true);
    let (y, empty_revision) = remote.unwrap();
    let (x, revision) = rt.block_on(local).unwrap().unwrap();
    let peers = getter(da.path(), &["peer", "list"])["data"]["peers"].clone();
    assert_eq!(peers.as_array().unwrap().len(), 1);
    assert_eq!(peers[0]["id"], cli.peer_id);
    assert_eq!(peers[0]["seeds"], json!(["phone:7420"]));
    assert_eq!(peers[0]["permissions"], json!(["inventory"]));
    assert_eq!(pb.revision().unwrap(), Some(empty_revision));
    assert!(!pa.allows("control").unwrap());
    assert!(!pa.allows("cache").unwrap());
    rt.block_on(async {
        let pool = Pool::default();
        let mut at_a = GrantSync::new(&pa);
        let mut at_b = GrantSync::new(&pb);
        let client = at_a.open(&pool, x, pa.clone());
        let server = at_b.open(&pool, y, pb.clone());
        assert!(at_a.refreshed().await.unwrap());
        assert!(at_b.refreshed().await.unwrap());
        let old = at_b.latest(&pb);
        assert_eq!(
            serde_json::to_value(&old).unwrap(),
            json!({"revision":revision,"permissions":["inventory"]})
        );
        assert_eq!(
            at_a.latest(&pa),
            PermissionSnapshot {
                revision: empty_revision,
                permissions: vec![]
            }
        );
        assert_eq!(
            server.client.get(1).await.unwrap(),
            Value::Null,
            "unpublished inventory"
        );
        let empty = Replica::capture(1, getter(da.path(), &["startup", "--peer-summary"])).unwrap();
        *at_a.inventory.write().await = Some(empty);
        let manifest = json!({"node":1, "blocks":[]});
        assert_eq!(server.client.get(1).await.unwrap(), manifest);
        assert_eq!(server.client.get(2).await.unwrap(), Value::Null);
        denied(&client).await;
        // Revoke in a separate process while the original TLS stream stays open.
        let view = getter(da.path(), &["peer", "permissions", &cli.peer_id]);
        assert_eq!(view["data"]["revision"], revision);
        assert_eq!(view["data"]["peer_fingerprint"], cli.peer_fingerprint);
        let edited = getter(
            da.path(),
            &[
                "peer",
                "permissions",
                &cli.peer_id,
                "--base-hash",
                view["data"]["base_hash"].as_str().unwrap(),
                "--permission",
                "none",
            ],
        );
        let revoked = edited["data"]["revision"].as_u64().unwrap();
        assert_eq!(revoked, revision + 1);
        assert_eq!(at_b.latest(&pb), old);
        denied(&server).await;
        assert_eq!(server.client.heartbeat().await.unwrap(), "pong");
        drop((client, server));

        let reconnect = || async {
            let (x, y) = contact(a.clone(), b.clone()).await.unwrap();
            tokio::try_join!(x.admit(da.path()), y.admit(db.path())).unwrap()
        };
        let (from, to) = reconnect().await;
        busy_refresh(da.path(), &mut at_a, &mut at_b, from, to).await;
        let (from, to) = reconnect().await;
        tokio::time::timeout(
            Duration::from_secs(30),
            delayed_refresh(&pool, &mut at_b, from, to),
        )
        .await
        .unwrap();

        // Pairing presets, even unreadable ones, have no role after the first decision.
        std::fs::write(
            da.path()
                .join("var/lib/getter/peer/pairing-permissions.json"),
            "damaged",
        )
        .unwrap();
        let (x, y) = contact(a.clone(), b.clone()).await.unwrap();
        let alternate = Target::new(None, "PHONE-LAN:7420", Some(vec!["control".into()])).unwrap();
        let (Ok(Admission::Bound(x, left)), Ok(Admission::Bound(y, right))) =
            tokio::join!(x.admit_target(da.path(), alternate), y.admit(db.path()))
        else {
            panic!("a binding with no permissions must resume without a prompt");
        };
        assert_eq!(left.revision().unwrap(), Some(revoked));
        assert_eq!(right.revision().unwrap(), Some(empty_revision));
        let merged = getter(da.path(), &["peer", "list"])["data"]["peers"].clone();
        assert_eq!(merged.as_array().unwrap().len(), 1);
        assert_eq!(merged[0]["key"], peers[0]["key"]);
        assert_eq!(merged[0]["seeds"], json!(["phone:7420", "phone-lan:7420"]));
        assert_eq!(merged[0]["permissions"], json!([]));
        let client = at_a.open(&pool, x, left.clone());
        let server = at_b.open(&pool, y, right.clone());
        assert!(!at_a.refreshed().await.unwrap());
        assert!(at_b.refreshed().await.unwrap());
        assert!(!at_b
            .copy
            .bind(pb.clone())
            .unwrap()
            .observe(json!(old))
            .unwrap());
        assert_eq!(
            at_b.latest(&right),
            PermissionSnapshot {
                revision: revoked,
                permissions: vec![]
            }
        );
        denied(&client).await;
        denied(&server).await;
        assert_eq!(client.client.heartbeat().await.unwrap(), "pong");
        let restore = json!({"jsonrpc":"2.0", "id":8, "method":"local.settings", "params":{
            "action":"set_peer_permissions", "peer_id":cli.peer_id,
            "base_hash":edited["data"]["base_hash"], "permissions":["inventory"],
        }});
        let reply = getter_operations::local_settings::handle_json_rpc(da.path(), &restore);
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let restored = reply["result"]["revision"].as_u64().unwrap();
        assert_eq!(restored, revoked + 1);
        assert_eq!(server.client.get(1).await.unwrap(), manifest);
        drop((client, server));

        let (x, y) = contact(a.clone(), identity()).await.unwrap();
        let (x, y) = tokio::join!(x.admit(da.path()), y.admit(db.path()));
        assert!(matches!(
            x,
            Err(SettingsError::Pairing(Failure::IdentityMismatch))
        ));
        assert!(matches!(
            y,
            Err(SettingsError::Pairing(Failure::IdentityMismatch))
        ));

        std::fs::remove_file(db.path().join("var/lib/getter/peer/grants.json")).unwrap();
        let (x, y) = contact(a, b).await.unwrap();
        let (Ok(Admission::First(retained)), Ok(Admission::First(fresh))) =
            tokio::join!(x.admit(da.path()), y.admit(db.path()))
        else {
            panic!("only one record remains; both operators must review")
        };
        assert_eq!(retained.review.prompt().permissions, ["inventory"]);
        assert_eq!(left.revision().unwrap(), Some(restored));
        let stale = decision_for(&retained, &["control"]);
        let new = decision_for(&fresh, &["inventory"]);
        let revoked = left.replace_permissions(restored, vec![]).unwrap();
        let (ours, theirs) = tokio::join!(retained.decide(stale), fresh.decide(new));
        assert!(ours.is_err() && theirs.is_err());
        assert_eq!(left.revision().unwrap(), Some(revoked));
        assert!(!left.allows("control").unwrap());
    });
}

#[test]
fn a_saved_review_cannot_follow_an_edit_or_undo_removal() {
    for change in ["edit", "remove", "edit-back"] {
        let rt = runtime();
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ((left, cli), (right, native)) =
            offers(&rt, da.path(), db.path(), contact(identity(), identity()));
        let original = getter(db.path(), &["peer", "list"]);
        let key = original["data"]["peers"][0]["key"].as_str().unwrap();
        if change == "remove" {
            getter(db.path(), &["peer", "remove", key]);
        } else {
            getter(db.path(), &["peer", "edit", key, "other:7420"]);
            if change == "edit-back" {
                getter(db.path(), &["peer", "edit", key, "desk:7420"]);
            }
        }
        let edited = getter(db.path(), &["peer", "list"]);
        let policy = right.policy.clone();
        let choice = cli_choice(&rt, &cli, native["local_fingerprint"].as_str().unwrap());
        let local = rt.spawn(left.decide(choice));
        let (reply, stream) = bridge_choice(
            &rt,
            db.path(),
            right,
            &native["pairing_id"],
            &cli.local_fingerprint,
        );
        assert_eq!(reply["error"]["code"], -32014, "{change}: {reply}");
        assert!(stream.is_none());
        assert_eq!(policy.revision().unwrap(), None);
        assert_eq!(getter(db.path(), &["peer", "list"])["data"], edited["data"]);
        assert!(rt.block_on(local).unwrap().is_err());
    }
}

#[test]
fn crossed_local_prompt_ids_cannot_confirm_either_endpoint() {
    let rt = runtime();
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ((left, cli), (right, native)) =
        offers(&rt, da.path(), db.path(), contact(identity(), identity()));
    let (pa, pb) = (left.policy.clone(), right.policy.clone());
    let mut choice = cli_choice(&rt, &cli, native["local_fingerprint"].as_str().unwrap());
    choice.pairing_id = native["pairing_id"].as_str().unwrap().into();
    let local = rt.spawn(left.decide(choice));
    let (reply, stream) = bridge_choice(
        &rt,
        db.path(),
        right,
        &json!(cli.pairing_id),
        &cli.local_fingerprint,
    );
    assert_eq!(reply["error"]["code"], -32014);
    assert!(stream.is_none());
    assert!(matches!(
        rt.block_on(local).unwrap(),
        Err(SettingsError::Pairing(Failure::Unconfirmed))
    ));
    assert_eq!(pa.revision().unwrap(), None);
    assert_eq!(pb.revision().unwrap(), None);
}

fn decision_for(review: &Review, permissions: &[&str]) -> Decision {
    Decision {
        pairing_id: review.review.id().into(),
        peer_fingerprint: Some(review.review.prompt().peer_fingerprint.clone()),
        permissions: Some(permissions.iter().map(|s| s.to_string()).collect()),
    }
}

#[test]
fn lost_last_reply_requires_two_new_decisions_before_resuming() {
    let rt = runtime();
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ((left, cli), (right, native)) = offers(&rt, da.path(), db.path(), async {
        let (x, mut y) = contact(a.clone(), b.clone()).await?;
        y.omit_ack = true;
        Ok((x, y))
    });
    let (pa, pb) = (left.policy.clone(), right.policy.clone());
    let choice = cli_choice(&rt, &cli, native["local_fingerprint"].as_str().unwrap());
    let local = rt.spawn(left.decide(choice));
    let (reply, stream) = bridge_choice(
        &rt,
        db.path(),
        right,
        &native["pairing_id"],
        &cli.local_fingerprint,
    );
    assert_eq!(reply["result"]["paired"], true);
    let (stream, revision) = stream.unwrap();
    drop(stream);
    assert!(matches!(
        rt.block_on(local).unwrap(),
        Err(SettingsError::Pairing(Failure::Unconfirmed))
    ));
    let book = db.path().join("var/lib/getter/peer/grants.json");
    let original = std::fs::read(&book).unwrap();
    rt.block_on(async {
        let reconnect = || async {
            let (x, y) = contact(a.clone(), b.clone()).await.unwrap();
            tokio::try_join!(x.admit(da.path()), y.admit(db.path())).unwrap()
        };
        let (Admission::First(left), Admission::First(right)) = reconnect().await else {
            panic!("one-sided binding must reopen both reviews");
        };
        for offer in [&left, &right] {
            assert_eq!(json!(offer.review.prompt())["recheck"], true);
        }
        assert_ne!(left.review.id(), cli.pairing_id);
        assert!(right.review.prompt().permissions.is_empty());
        let cancel = Decision {
            pairing_id: left.review.id().into(),
            peer_fingerprint: None,
            permissions: None,
        };
        let allow = decision_for(&right, &["control"]);
        let (x, y) = tokio::join!(left.decide(cancel), right.decide(allow));
        assert!(x.is_err() && y.is_err());
        assert_eq!(std::fs::read(&book).unwrap(), original);
        assert_eq!(pa.revision().unwrap(), None);
        assert_eq!(pb.revision().unwrap(), Some(revision));

        let (Admission::First(left), Admission::First(right)) = reconnect().await else {
            panic!("cancellation cannot bind")
        };
        let mut terminal = Vec::new();
        let input = format!("inventory\n{}\n", left.review.prompt().local_fingerprint);
        let chosen =
            getter_cli::prompt_pairing(right.review.prompt(), input.as_bytes(), &mut terminal)
                .await
                .unwrap();
        assert!(String::from_utf8(terminal)
            .unwrap()
            .contains("Pairing records differ"));
        let deny = decision_for(&left, &[]);
        let (x, y) = tokio::join!(left.decide(deny), right.decide(chosen));
        assert_eq!(x.unwrap().1, 1);
        assert_eq!(y.unwrap().1, revision + 1);
        let (Admission::Bound(_, l), Admission::Bound(_, r)) = reconnect().await else {
            panic!("both records should resume")
        };
        assert!(!l.allows("inventory").unwrap());
        assert!(r.allows("inventory").unwrap());
        assert!(!r.allows("control").unwrap());
        assert_eq!(
            getter(db.path(), &["peer", "list"])["data"]["peers"][0]["seeds"],
            json!(["desk:7420"])
        );
    });
}

#[tokio::test(start_paused = true)]
async fn two_legacy_bindings_resume_without_rewriting_their_grants() {
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (ia, ib) = (
        local_node_id(da.path()).unwrap().to_string(),
        local_node_id(db.path()).unwrap().to_string(),
    );
    for (dir, local, key, remote, other) in
        [(da.path(), &ia, &a, &ib, &b), (db.path(), &ib, &b, &ia, &a)]
    {
        PeerSession::from_transport(dir, local, fingerprint(key), remote, fingerprint(other))
            .unwrap()
            .commit_confirmed(vec![])
            .unwrap();
    }
    let snapshot = || {
        [&da, &db].map(|d| std::fs::read(d.path().join("var/lib/getter/peer/grants.json")).unwrap())
    };
    let before = snapshot();
    let (x, y) = contact(a, b).await.unwrap();
    assert!(matches!(
        tokio::join!(x.admit(da.path()), y.admit(db.path())),
        (Ok(Admission::Bound(..)), Ok(Admission::Bound(..)))
    ));
    assert_eq!(snapshot(), before);
}

#[tokio::test(start_paused = true)]
async fn an_existing_host_refreshes_permissions_after_a_new_confirmation_round() {
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let pool = Pool::default();
    let mut hosts = None;
    for first in [true, false] {
        if !first {
            // Only A lost its record. B still has the same ID, key and host.
            std::fs::remove_file(da.path().join("var/lib/getter/peer/grants.json")).unwrap();
        }
        let (x, y) = contact(a.clone(), b.clone()).await.unwrap();
        let (Admission::First(x), Admission::First(y)) =
            tokio::try_join!(x.admit(da.path()), y.admit(db.path())).unwrap()
        else {
            panic!()
        };
        let (pa, pb) = (x.policy.clone(), y.policy.clone());
        let selected: &[&str] = if first { &["control"] } else { &[] };
        let (dx, dy) = (decision_for(&x, selected), decision_for(&y, &[]));
        let ((x, _), (y, _)) = tokio::try_join!(x.decide(dx), y.decide(dy)).unwrap();
        let (at_a, at_b) = hosts.get_or_insert_with(|| (GrantSync::new(&pa), GrantSync::new(&pb)));
        let left = at_a.open(&pool, x, pa.clone());
        let right = at_b.open(&pool, y, pb.clone());
        let (local, remote) = tokio::join!(at_a.refreshed(), at_b.refreshed());
        assert!(remote.expect("retained host must accept the new round's first permission reply"));
        assert!(local.unwrap());
        let advice = at_b.latest(&pb);
        assert_eq!(advice.revision, 1);
        assert_eq!(advice.permissions, selected);
        assert!(!pb.allows("control").unwrap());
        drop((left, right));
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_ack_during_recheck_cannot_resume_the_previous_grant() {
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let reconnect = async |omit_ack| {
        let (mut x, y) = contact(a.clone(), b.clone()).await.unwrap();
        x.omit_ack = omit_ack;
        tokio::try_join!(x.admit(da.path()), y.admit(db.path())).unwrap()
    };
    let (Admission::First(x), Admission::First(y)) = reconnect(false).await else {
        panic!()
    };
    let old = y.policy.clone();
    let (dx, dy) = (decision_for(&x, &[]), decision_for(&y, &["control"]));
    let (l, r) = tokio::join!(x.decide(dx), y.decide(dy));
    drop((l.unwrap(), r.unwrap()));
    std::fs::remove_file(da.path().join("var/lib/getter/peer/grants.json")).unwrap();
    let (Admission::First(x), Admission::First(y)) = reconnect(true).await else {
        panic!()
    };
    let new = x.policy.clone();
    let (dx, dy) = (decision_for(&x, &[]), decision_for(&y, &[]));
    let (l, r) = tokio::join!(x.decide(dx), y.decide(dy));
    drop(l.unwrap());
    assert!(r.is_err());
    assert_eq!(new.revision().unwrap(), Some(1));
    assert!(old.allows("control").unwrap());
    let (Admission::First(x), Admission::First(y)) = reconnect(false).await else {
        panic!("different confirmation rounds must not resume the old control grant");
    };
    assert!(x.review.prompt().recheck && y.review.prompt().recheck);
    let (dx, dy) = (decision_for(&x, &[]), decision_for(&y, &[]));
    let (l, r) = tokio::join!(x.decide(dx), y.decide(dy));
    drop((l.unwrap(), r.unwrap()));
    let (Admission::Bound(_, _), Admission::Bound(_, policy)) = reconnect(false).await else {
        panic!()
    };
    assert!(!policy.allows("control").unwrap());
    assert!(old.resume_bound().is_err());
    assert!(RemotePermissions::new(&old).current(&policy).is_err());
}

#[tokio::test(start_paused = true)]
async fn cancellation_leaves_neither_grant_even_with_all_defaults_checked() {
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (x, y) = contact(a, b.clone()).await.unwrap();
    let (Ok(Admission::First(left)), Ok(Admission::First(right))) =
        tokio::join!(x.admit(da.path()), y.admit(db.path()))
    else {
        panic!("expected two confirmation prompts");
    };
    let (pa, pb) = (left.policy.clone(), right.policy.clone());
    let prompt = |r: &Review| -> pairing::Prompt {
        serde_json::from_value(serde_json::to_value(&r.review).unwrap()["pairing"].clone()).unwrap()
    };
    let (px, py) = (prompt(&left), prompt(&right));
    let input = format!("\n{}\n", py.local_fingerprint);
    let yes = getter_cli::prompt_pairing(&px, input.as_bytes(), &mut io::sink())
        .await
        .unwrap();
    let cancel = getter_cli::prompt_pairing(&py, &b"\n\n"[..], &mut io::sink())
        .await
        .unwrap();
    let (x, y) = tokio::join!(left.decide(yes), right.decide(cancel));
    assert!(matches!(
        x,
        Err(SettingsError::Pairing(Failure::Unconfirmed))
    ));
    assert!(matches!(y, Err(SettingsError::Pairing(Failure::Cancelled))));
    for policy in [pa, pb] {
        assert!(!policy.allows("control").unwrap());
        assert_eq!(policy.revision().unwrap(), None);
    }
}
