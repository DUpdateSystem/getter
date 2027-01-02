//! B dials A. A reads B's prepared inventory over that same authenticated stream.
use super::*;
use getter_operations::local_settings::grants::InventoryStream;
use getter_storage::{CacheDb, PeerSnapshot};
use std::fs;
use tokio::sync::oneshot;

struct DirectStream(Client, Option<Arc<tokio::sync::Semaphore>>);

impl InventoryStream for DirectStream {
    async fn hint(&self) {
        let _ = self.0.inventory_changed().await;
        if let Some(acks) = &self.1 {
            acks.acquire().await.unwrap().forget();
        }
    }

    async fn head(&self) -> Result<Value, SettingsError> {
        self.0
            .inventory_head()
            .await
            .map_err(|e| SettingsError::Storage(e.to_string()))
    }

    async fn blocks(
        &self,
        root: &str,
        previous: Option<PeerSnapshot>,
        wanted: impl Fn() -> bool + Send + Sync,
    ) -> Result<Vec<Value>, SettingsError> {
        let mut staged = previous
            .map(|old| {
                let apps = old.apps.into_iter().map(|app| json!(app)).collect();
                Replica::restore(1, &old.root, apps)
            })
            .transpose()
            .map_err(|e| SettingsError::Invalid(e.into()))?;
        Replica::refresh_while(&mut staged, 1, root, &[&self.0], wanted)
            .await
            .map_err(|e| SettingsError::Invalid(e.into()))?;
        Ok(staged.unwrap().apps().cloned().collect())
    }
}

impl GrantSync {
    pub(in crate::grants) fn connected(
        &mut self,
        link: Option<Arc<InventoryLink>>,
        client: Client,
    ) {
        self.monitors = JoinSet::new();
        self.online = link.map(|link| {
            let (report, results) = mpsc::channel(2);
            let stream = DirectStream(client, self.hint_acks.clone());
            self.monitors.spawn(async move {
                tokio::select! {
                    biased;
                    _ = stream.0.closed() => (),
                    _ = link.announce(&stream) => (),
                    _ = link.follow(&stream, |event| { let _ = report.try_send(event); }) => (),
                }
            });
            results
        });
    }

    pub(super) async fn online_result(&mut self) -> Reconciliation {
        timeout(
            Duration::from_secs(20),
            self.online.as_mut().unwrap().recv(),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    }

    async fn reconcile(
        &self,
        cache: &mut CacheDb,
        subscription: &str,
    ) -> io::Result<Reconciliation> {
        let (client, session) = self.direct.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        session
            .inventory_for(cache, subscription)
            .map_err(io::Error::other)?
            .reconcile(&DirectStream(client.clone(), None))
            .await
            .map_err(io::Error::other)
    }
}

pub(super) async fn capture(
    dir: &Path,
    runtime: &Arc<InventoryRuntime>,
) -> Arc<PublishedInventory> {
    let (dir, runtime) = (dir.to_owned(), runtime.clone());
    tokio::task::spawn_blocking(move || {
        runtime
            .capture(|| {
                let snapshot = getter(&dir, &["startup"])["data"].take();
                Ok(serde_json::from_value(snapshot).unwrap())
            })
            .unwrap()
    })
    .await
    .unwrap()
}

#[test]
fn first_cli_pairing_supplies_an_offline_copy_to_the_accepting_device() {
    let ((da, a), (db, b)) = (host_node(), host_node());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let args = [
        "--data-dir",
        db.path().to_str().unwrap(),
        "peer",
        "add",
        &address,
    ];
    let local = |params: Value| -> Value {
        let request = json!({"jsonrpc":"2.0", "id":1, "method":"local.settings", "params":params});
        serde_json::from_str(&getter_operations::local_settings::handle_json_rpc(
            da.path(),
            &request,
        ))
        .unwrap()
    };
    let list = || local(json!({"action":"peer_list"}))["result"]["peers"].take();
    assert_eq!(list(), json!([]));
    assert_eq!(
        getter(db.path(), &["peer", "list"])["data"]["peers"],
        json!([])
    );
    let source_id = local_node_id(db.path()).unwrap().to_string();
    let view = || local(json!({"action":"peer_inventory", "peer_id":source_id}));
    assert_eq!(view()["error"]["code"], -32602);
    let a_inbox = PairingInbox::new(1);
    let b_inbox = Arc::new(PairingInbox::new(1));
    let (a_key, b_key) = (display(&a), display(&b));
    let mut owners = None;
    let mut bridge_id = None;
    let mut contact = |dir: &Path, action| match action {
        Action::Connect(target) => {
            assert_eq!(dir, db.path());
            let (Admission::First(left), Ok(Admission::First(right))) = rt.block_on(async {
                timeout(DIAL_TIMEOUT, async {
                    tokio::join!(
                        incoming(&listener, da.path(), a.clone()),
                        contact_loopback(dir, target, b.clone())
                    )
                })
                .await
                .unwrap()
            }) else {
                panic!("first contact must prompt both operators")
            };
            let deadline = right.pending.expires;
            let (native, left) = left.start(&rt, &a_inbox)?;
            let (cli, right) = right.start(&rt, &b_inbox)?;
            assert_eq!(native.peer_fingerprint, b_key);
            assert_eq!(cli.peer_fingerprint, a_key);
            assert_eq!(native.peer_id, source_id);
            bridge_id = Some(json!(native.pairing_id));
            owners = Some((left, right));
            Ok(PairingReply::Review(cli, deadline))
        }
        Action::Decide(answer) => {
            assert_eq!(list(), json!([]));
            assert_eq!(view()["error"]["code"], -32602);
            let inbox = b_inbox.clone();
            let answering = rt.spawn(async move { inbox.submit(answer).await });
            let reply = submit(&rt, da.path(), &a_inbox, &bridge_id.take().unwrap(), &b_key);
            assert_eq!(reply["result"], json!({"paired":true}));
            rt.block_on(answering).unwrap()?;
            Ok(PairingReply::Paired)
        }
    };
    let input = format!("inventory\n{a_key}\n");
    let result = getter_cli::run_with_pairing(
        args,
        &mut Vec::new(),
        Some(getter_cli::PairingHost {
            runtime: &rt,
            input: &mut input.as_bytes(),
            contact: &mut contact,
        }),
    );
    assert_eq!(
        result.exit_code,
        getter_cli::ExitCode::Success,
        "{}",
        result.stdout
    );
    drop(listener);
    assert_eq!(list()[0]["manual"], json!([]));
    assert_eq!(view()["result"].get("cached_inventory"), Some(&Value::Null));
    let subscribe = |inventory: bool| {
        let choice = local(json!({"action":"peer_subscription", "peer_id":source_id}));
        let saved = local(
            json!({"action":"set_peer_subscription", "peer_id":source_id,
            "inventory":inventory, "base_hash":choice["result"]["base_hash"]}),
        );
        assert_eq!(saved["result"]["inventory"], inventory);
    };
    let expected = rt.block_on(async {
        let (left, right) = owners.unwrap();
        let (x, pa) = left.await.unwrap().unwrap();
        let (y, pb) = right.await.unwrap().unwrap();
        assert!(pa.granted_permissions().unwrap().permissions.is_empty());
        assert_eq!(pb.granted_permissions().unwrap().permissions, ["inventory"]);
        getter_operations::startup::bootstrap_data_dir(db.path()).unwrap();
        fs::write(db.path().join("var/lib/portage/world"), "android/app.one::official\n").unwrap();
        let source = Arc::new(InventoryRuntime::new(db.path()));
        let published = capture(db.path(), &source).await;
        assert_eq!(published.apps()[0]["package_id"], "android/app.one");
        let pool = Pool::default();
        let mut reader = GrantSync::with_inventory(&pa, Arc::new(InventoryRuntime::new(da.path())));
        let mut publisher = GrantSync::with_inventory(&pb, source);
        let session = reader.open(&pool, x, pa);
        let _origin = publisher.open(&pool, y, pb.clone());
        assert_eq!(reader.online_result().await, Reconciliation::Unsubscribed);
        assert_eq!(publisher.online_result().await, Reconciliation::Unsubscribed);
        reader.refreshed().await.unwrap();
        publisher.refreshed().await.unwrap();
        assert_eq!(publisher.heads.load(Ordering::Relaxed), 0);
        subscribe(true);
        elapse(Duration::from_secs(30)).await;
        assert!(matches!(timeout(DIAL_TIMEOUT, reader.online.as_mut().unwrap().recv()).await.unwrap(),
            Some(Err(SettingsError::Storage(reason))) if reason.contains("-32003")));
        assert_eq!(publisher.inventory_reads.load(Ordering::Relaxed), 0);
        assert_eq!(view()["result"].get("cached_inventory"), Some(&Value::Null));

        let peer = local_node_id(da.path()).unwrap().to_string();
        let grant = getter(db.path(), &["peer", "permissions", &peer]);
        getter(db.path(), &["peer", "permissions", &peer, "--base-hash",
            grant["data"]["base_hash"].as_str().unwrap(), "--permission", "inventory,cache"]);
        subscribe(false);
        subscribe(true);
        elapse(Duration::from_secs(30)).await;
        assert_eq!(reader.online_result().await, Reconciliation::Stored);
        assert_eq!(publisher.inventory_reads.load(Ordering::Relaxed), 2);
        assert_eq!(session.client.heartbeat().await.unwrap(), "pong");
        subscribe(false);
        let head = pb.inventory_head(|| Ok(Some(published.clone()))).unwrap().unwrap();
        json!({"peer_id":source_id, "peer_fingerprint":b_key, "cached_inventory":{
            "generation":head["generation"], "revision":1, "captured_at_unix":head["captured_at_unix"],
            "apps":published.apps(),
        }})
    });
    drop((rt, a, b, a_inbox, b_inbox));
    db.close().unwrap();
    assert_eq!(view()["result"], expected);
    assert_eq!(
        getter(da.path(), &["peer", "inventory", &source_id])["data"],
        expected
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_subscriber_verifies_the_offline_origin_not_the_bridge() {
    let ((dc, c), (db, b), (da, a)) = (host_node(), host_node(), host_node());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, second) = (listen(), listen());
    let (cb, bc) = pair_addresses(dc.path(), &c, db.path(), &b, &first, &second).await;
    let (ca, ac) = pair_addresses(dc.path(), &c, da.path(), &a, &first, &second).await;
    let source_id = local_node_id(db.path()).unwrap().to_string();
    assert!(ac.granted_permissions().unwrap().permissions.is_empty());
    assert!(ca.granted_permissions().unwrap().permissions.is_empty());
    let publisher = Arc::new(InventoryRuntime::new(db.path()));
    getter_operations::startup::bootstrap_data_dir(db.path()).unwrap();
    let world = db.path().join("var/lib/portage/world");
    fs::write(&world, "android/app.one::official\n").unwrap();
    let old = capture(db.path(), &publisher).await;
    assert!(publisher.signed_head(&bc, &b).unwrap().is_none());
    bc.replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    cb.set_inventory_subscription(true).unwrap();
    let old_head = publisher.head(&bc).unwrap().unwrap();
    let mut cache = CacheDb::open(dc.path().join("cache.db")).unwrap();
    let getter_operations::local_settings::grants::InventoryPlan::Refresh(update) = cb
        .inventory_for(&mut cache, &source_id)
        .unwrap()
        .plan(old_head.clone())
        .unwrap()
    else {
        panic!("first direct copy")
    };
    assert!(update.commit(old_head, old.apps().iter()).unwrap());
    fs::write(
        &world,
        "android/app.one::official\nandroid/app.two::official\n",
    )
    .unwrap();
    let published = capture(db.path(), &publisher).await;
    let proof = publisher.signed_head(&bc, &b).unwrap().unwrap();
    assert!(publisher.signed_head(&bc, &a).is_err());
    let copy = Replica::restore(1, published.root(), published.apps().to_vec()).unwrap();
    drop((cb, bc, cache, old, publisher, published, b));
    db.close().unwrap();

    let target = Target::new(None, &first.local_addr().unwrap().to_string(), None).unwrap();
    let (Admission::Bound(x, _), Ok(Admission::Bound(y, _))) = tokio::join!(
        incoming(&first, dc.path(), c),
        contact_loopback(da.path(), target, a)
    ) else {
        panic!("C and A should resume without grants")
    };
    let pool = Pool::default();
    let offered = Arc::new(Mutex::new(proof.clone()));
    let header = offered.clone();
    let heads = Arc::new(AtomicUsize::new(0));
    let count = heads.clone();
    let reads = Arc::new(Mutex::new(Vec::new()));
    let seen = reads.clone();
    let missing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let omit = missing.clone();
    let bad_confirmation = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let corrupt = bad_confirmation.clone();
    let outstanding = offered.clone();
    let _bridge = pool
        .open_reads(
            y,
            move |_, query| {
                let mut reply = copy.read(query).unwrap();
                let app = reply["package_id"].as_str().map(str::to_owned);
                seen.lock().unwrap().push(app.clone());
                if app.is_some() && omit.load(Ordering::Relaxed) {
                    reply = Value::Null;
                }
                if app.is_some() && corrupt.swap(false, Ordering::Relaxed) {
                    outstanding.lock().unwrap()["signature"] = json!("AA==");
                }
                std::future::ready(Ok(reply))
            },
            move |method| {
                assert!(matches!(method, Metadata::InventoryHead));
                count.fetch_add(1, Ordering::Relaxed);
                Ok(header.lock().unwrap().clone())
            },
        )
        .unwrap();
    let reader = pool.open(x, |_, _| async { unreachable!() }).unwrap();
    let stream = DirectStream(reader.client.clone(), None);
    let runtime = InventoryRuntime::new(dc.path());
    let sync = || runtime.reconcile_copy(&source_id, &stream);
    let saved =
        || getter(dc.path(), &["peer", "inventory", &source_id])["data"]["cached_inventory"].take();
    let before = saved();
    assert_eq!(before["revision"], 1);
    assert_eq!(heads.load(Ordering::Relaxed), 0);
    let bridge_id = local_node_id(da.path()).unwrap().to_string();
    assert_eq!(
        runtime.reconcile_copy(&bridge_id, &stream).await.unwrap(),
        Reconciliation::Unsubscribed
    );
    assert_eq!(heads.load(Ordering::Relaxed), 0);
    ca.set_inventory_subscription(true).unwrap();
    assert!(matches!(
        runtime.reconcile_copy(&bridge_id, &stream).await,
        Err(SettingsError::Pairing(Failure::IdentityMismatch))
    ));
    ca.set_inventory_subscription(false).unwrap();
    *offered.lock().unwrap() = Value::Null;
    assert_eq!(sync().await.unwrap(), Reconciliation::Unknown);
    *offered.lock().unwrap() = proof["head"].clone();
    assert!(sync().await.is_err(), "a bare direct header is not a proof");
    *offered.lock().unwrap() = proof.clone();
    offered.lock().unwrap()["spki"] = json!("AA==");
    assert!(matches!(
        sync().await,
        Err(SettingsError::Pairing(Failure::IdentityMismatch))
    ));
    *offered.lock().unwrap() = proof.clone();
    offered.lock().unwrap()["head"]["revision"] = json!(3);
    assert!(sync().await.is_err());
    assert!(reads.lock().unwrap().is_empty());
    assert_eq!(saved(), before);
    *offered.lock().unwrap() = proof.clone();
    assert!(sync().await.is_err());
    assert_eq!(saved(), before);
    assert_eq!(
        *reads.lock().unwrap(),
        [None, Some("android/app.two".into())]
    );
    missing.store(false, Ordering::Relaxed);
    bad_confirmation.store(true, Ordering::Relaxed);
    assert!(sync().await.is_err());
    assert!(!bad_confirmation.load(Ordering::Relaxed));
    assert_eq!(saved(), before);
    *offered.lock().unwrap() = proof.clone();
    reads.lock().unwrap().clear();
    assert_eq!(sync().await.unwrap(), Reconciliation::Stored);
    assert_eq!(
        *reads.lock().unwrap(),
        [None, Some("android/app.two".into())]
    );
    let after = saved();
    assert_eq!(after["revision"], 2);
    assert_eq!(after["captured_at_unix"], proof["head"]["captured_at_unix"]);
    assert_eq!(after["apps"][1]["package_id"], "android/app.two");
    assert_eq!(sync().await.unwrap(), Reconciliation::Current);
    assert_eq!(reads.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn only_the_bound_origin_can_advance_a_reopened_inventory_cache() {
    #[cfg(target_os = "linux")]
    if let Some(dir) = std::env::var_os("GETTER_TEST_REOPEN_CACHE") {
        use getter_operations::local_settings::local_node_key;
        let a = Path::new(&dir);
        let b = PathBuf::from(std::env::var_os("GETTER_TEST_REOPEN_SOURCE").unwrap());
        let source = Arc::new(InventoryRuntime::new(&b));
        let case = std::env::var("GETTER_TEST_INVENTORY_CASE").unwrap();
        if matches!(case.as_str(), "same" | "changed") {
            capture(&b, &source).await;
        }
        let listener = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
        let target = Target::new(None, &listener.local_addr().unwrap().to_string(), None).unwrap();
        let (Admission::Bound(x, pa), Ok(Admission::Bound(y, pb))) = tokio::join!(
            incoming(&listener, a, local_node_key(a).unwrap()),
            contact_loopback(&b, target, local_node_key(&b).unwrap())
        ) else {
            panic!("reopening the cache must not require re-pairing")
        };
        pb.resume_bound().unwrap();
        let pool = Pool::default();
        let mut at_a = GrantSync::with_inventory(&pa, Arc::new(InventoryRuntime::new(a)));
        let mut at_b = GrantSync::with_inventory(&pb, source.clone());
        let reader = at_a.open(&pool, x, pa);
        let _source = at_b.open(&pool, y, pb);
        let (expected, heads, reads) = match case.as_str() {
            "unsubscribed" => (Reconciliation::Unsubscribed, 0, 0),
            "unpublished" => (Reconciliation::Unknown, 1, 0),
            "same" => (Reconciliation::Current, 1, 0),
            "changed" => (Reconciliation::Stored, 2, 2),
            _ => unreachable!(),
        };
        assert_eq!(at_a.online_result().await, expected);
        assert_eq!(at_b.online_result().await, Reconciliation::Unsubscribed);
        assert_eq!(at_a.heads.load(Ordering::Relaxed), 0);
        assert_eq!(at_b.heads.load(Ordering::Relaxed), heads);
        assert_eq!(at_b.inventory_reads.load(Ordering::Relaxed), reads);
        assert_eq!(at_a.hints.load(Ordering::Relaxed), 0);
        if case == "unpublished" {
            // The body was unknown on this stream, even though B's disk head has not changed.
            capture(&b, &source).await;
            assert_eq!(at_a.online_result().await, Reconciliation::Current);
            assert_eq!(at_a.hints.load(Ordering::Relaxed), 1);
            assert_eq!(at_b.heads.load(Ordering::Relaxed), 2);
            assert_eq!(at_b.inventory_reads.load(Ordering::Relaxed), 0);
        } else if case == "unsubscribed" {
            capture(&b, &source).await;
            assert_eq!(_source.client.heartbeat().await.unwrap(), "pong");
            assert_eq!(at_a.hints.load(Ordering::Relaxed), 0);
            assert_eq!(at_b.heads.load(Ordering::Relaxed), 0);
        }
        assert_eq!(reader.client.heartbeat().await.unwrap(), "pong");
        return;
    }
    let ((da, a), (db, b)) = (host_node(), host_node());
    getter_operations::startup::bootstrap_data_dir(db.path()).unwrap();
    let world = db.path().join("var/lib/portage/world");
    let origin = local_node_id(db.path()).unwrap().to_string();
    let path = da.path().join("cache.db");
    let mut cache = CacheDb::open(&path).unwrap();
    let first = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let second = reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    pair_addresses(da.path(), &a, db.path(), &b, &first, &second).await;
    let target = Target::new(None, &first.local_addr().unwrap().to_string(), None).unwrap();
    let (Admission::Bound(x, pa), Ok(Admission::Bound(y, pb))) = tokio::join!(
        incoming(&first, da.path(), a),
        contact_loopback(db.path(), target, b)
    ) else {
        panic!("verified pair did not resume")
    };
    pb.resume_bound().unwrap();
    let grant = || vec!["inventory".into(), "cache".into()];
    let mut at_a = GrantSync::new(&pa);
    let source = Arc::new(InventoryRuntime::new(db.path()));
    let mut at_b = GrantSync::with_inventory(&pb, source.clone());
    let pool = Pool::default();
    let reader = at_a.open(&pool, x, pa.clone());
    let revoke = pb.clone();
    let (arrived, first_block) = oneshot::channel();
    let (resume, released) = oneshot::channel();
    let barrier = Mutex::new(Some((arrived, released)));
    let revoked = std::sync::atomic::AtomicBool::new(false);
    let denied_blocks = Arc::new(AtomicUsize::new(0));
    let denied = denied_blocks.clone();
    let _server = at_b
        .open_observed(&pool, y, pb.clone(), move |reply| {
            let mut gate = None;
            match reply {
                Ok(app) if app["package_id"] == "android/app.002" => {
                    gate = barrier.lock().unwrap().take();
                    if gate.is_none() && !revoked.swap(true, Ordering::Relaxed) {
                        revoke.replace_permissions(2, vec!["cache".into()]).unwrap();
                    }
                }
                Ok(app)
                    if app["package_id"] == "android/app.003"
                        && revoke.revision().unwrap() == Some(4) =>
                {
                    revoke
                        .replace_permissions(4, vec!["inventory".into()])
                        .unwrap();
                }
                Err(error) if error.code == -32003 => {
                    denied.fetch_add(1, Ordering::Relaxed);
                }
                _ => (),
            }
            async move {
                if let Some((arrived, released)) = gate {
                    arrived.send(()).unwrap();
                    released.await.unwrap();
                }
            }
        })
        .unwrap();
    assert!(at_a.refreshed().await.unwrap());
    assert!(at_b.refreshed().await.unwrap());
    let heads = || at_b.heads.load(Ordering::Relaxed);
    let reads = || at_b.inventory_reads.load(Ordering::Relaxed);
    assert!(at_a
        .reconcile(&mut cache, &local_node_id(da.path()).unwrap().to_string())
        .await
        .is_err());
    assert_eq!(heads(), 0);
    let Err(RpcError::Peer { error, .. }) = reader.client.inventory_head().await else {
        panic!("ungranted header")
    };
    assert_eq!(error.code, -32003);
    pb.replace_permissions(1, grant()).unwrap();
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Unsubscribed
    );
    assert_eq!(heads(), 1);
    pa.set_inventory_subscription(true).unwrap();
    assert_eq!(pa.revision().unwrap(), Some(1));
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Unknown
    );
    fs::write(&world, "android/app.001::official\n").unwrap();
    let old = capture(db.path(), &source).await;
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Stored
    );
    assert_eq!(reads(), 2);
    drop(cache);
    let mut cache = CacheDb::open(&path).unwrap();
    let before = heads();
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Current
    );
    assert_eq!(heads(), before + 1);
    assert_eq!(reads(), 2);
    fs::write(
        &world,
        "android/app.001::official\nandroid/app.002::official\nandroid/app.003::official\n",
    )
    .unwrap();
    let next = capture(db.path(), &source).await;
    // A may receive the already granted block, but a new subscription cannot continue that transfer.
    let (result, ()) = tokio::join!(at_a.reconcile(&mut cache, &origin), async {
        timeout(Duration::from_secs(5), first_block)
            .await
            .unwrap()
            .unwrap();
        pa.set_inventory_subscription(false).unwrap();
        pa.set_inventory_subscription(true).unwrap();
        resume.send(()).unwrap();
    });
    assert_eq!(result.unwrap(), Reconciliation::Superseded);
    assert_eq!(reads(), 4, "unsubscribe must stop before app.003");
    let previous = |cache: &mut CacheDb| {
        let saved = pa
            .inventory_for(cache, &origin)
            .unwrap()
            .cached()
            .unwrap()
            .unwrap();
        assert_eq!(
            (saved.revision, saved.root.as_str(), saved.apps.len()),
            (1, old.root(), 1)
        );
    };
    previous(&mut cache);
    // B revokes inventory after approving app.002. The next block must be denied.
    assert!(at_a.reconcile(&mut cache, &origin).await.is_err());
    assert_eq!(denied_blocks.load(Ordering::Relaxed), 1);
    assert_eq!(reads(), 7);
    previous(&mut cache);
    assert_eq!(reader.client.heartbeat().await.unwrap(), "pong");
    pb.replace_permissions(3, grant()).unwrap();
    // The last block was granted, but the origin no longer authorizes a persistent copy.
    assert!(at_a.reconcile(&mut cache, &origin).await.is_err());
    previous(&mut cache);
    assert_eq!(reads(), 10);
    assert_eq!(reader.client.heartbeat().await.unwrap(), "pong");
    pb.replace_permissions(5, grant()).unwrap();
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Stored
    );
    assert_eq!(
        reads(),
        13,
        "manifest plus only the two missing blocks per complete attempt"
    );
    capture(db.path(), &source).await;
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Current
    );
    assert_eq!(reads(), 13);
    let saved = pa
        .inventory_for(&mut cache, &origin)
        .unwrap()
        .cached()
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 2);
    assert!(saved.captured_at_unix > 0);
    assert_eq!(saved.source_id, origin);
    assert_eq!(saved.root, next.root());
    assert_eq!(saved.apps.len(), 3);
    #[cfg(target_os = "linux")]
    {
        drop((reader, _server, at_a, at_b, cache));
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", std::thread::current().name().unwrap()])
            .env("GETTER_TEST_REOPEN_CACHE", da.path())
            .env("GETTER_TEST_REOPEN_SOURCE", db.path());
        let mut reopen = |case: &str| {
            let output = child
                .env("GETTER_TEST_INVENTORY_CASE", case)
                .output()
                .unwrap();
            assert!(output.status.success(), "{case}: {output:?}");
        };
        pa.set_inventory_subscription(false).unwrap();
        reopen("unsubscribed");
        pa.set_inventory_subscription(true).unwrap();
        reopen("unpublished");
        reopen("same");
        let changed = fs::read_to_string(&world)
            .unwrap()
            .replace("app.003", "app.004");
        fs::write(&world, changed).unwrap();
        reopen("changed");
        pa.set_inventory_subscription(false).unwrap();
        reopen("unsubscribed");
        let generation = saved.generation;
        let mut reopened = CacheDb::open(&path).unwrap();
        let saved = pa
            .inventory_for(&mut reopened, &origin)
            .unwrap()
            .cached()
            .unwrap()
            .unwrap();
        assert_eq!(saved.generation, generation);
        assert_eq!((saved.revision, saved.apps.len()), (3, 3));
        assert_eq!(saved.apps[2].package_id, "android/app.004");
        // All sync children have exited. Only the subscriber's profile is available to this CLI.
        drop((pa, pb, reopened, first, second, source, db));
        let offline = getter(da.path(), &["peer", "inventory", &origin]);
        assert_eq!(offline["data"]["peer_id"], origin);
        assert_eq!(
            offline["data"]["cached_inventory"],
            json!({
                "generation":generation, "revision":3, "captured_at_unix":saved.captured_at_unix,
                "apps":saved.apps,
            })
        );
    }
}

fn summaries(dir: &Path) -> (Replica, Replica) {
    getter(dir, &["startup"]);
    let world = dir.join("var/lib/portage/world");
    fs::create_dir_all(world.parent().unwrap()).unwrap();
    let capture = |count| {
        let entries: String = (1..=count)
            .map(|i| format!("# note: private\nandroid/app.{i:03}::official\n"))
            .collect();
        fs::write(&world, entries).unwrap();
        Replica::capture(1, getter(dir, &["startup", "--peer-summary"])).unwrap()
    };
    let snapshots = (capture(1), capture(3));
    fs::remove_file(world).unwrap();
    snapshots
}

#[tokio::test]
async fn revoking_inventory_between_blocks_preserves_the_last_complete_summary() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (old, next) = summaries(db.path());
    let (a, b) = (identity(), identity());
    let listen = || reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap();
    let (first, second) = (listen(), listen());
    pair_addresses(da.path(), &a, db.path(), &b, &first, &second).await;
    let target = Target::new(None, &first.local_addr().unwrap().to_string(), None).unwrap();
    let (Admission::Bound(x, pa), Ok(Admission::Bound(y, pb))) = tokio::join!(
        incoming(&first, da.path(), a),
        contact_loopback(db.path(), target, b)
    ) else {
        panic!("verified pair did not resume")
    };
    pb.resume_bound().unwrap();
    pb.replace_permissions(1, vec!["inventory".into(), "cache".into()])
        .unwrap();
    let peer = local_node_id(da.path()).unwrap().to_string();
    let change = |permissions: &str| {
        let view = getter(db.path(), &["peer", "permissions", &peer]);
        getter(
            db.path(),
            &[
                "peer",
                "permissions",
                &peer,
                "--base-hash",
                view["data"]["base_hash"].as_str().unwrap(),
                "--permission",
                permissions,
            ],
        )
    };

    let mut at_a = GrantSync::new(&pa);
    let mut at_b = GrantSync::new(&pb);
    *at_b.inventory.write().await = Some(old.clone());
    let pool = Pool::default();
    let reader = at_a.open(&pool, x, pa.clone());
    let (ready, first_block) = oneshot::channel();
    let (resume, wait) = oneshot::channel();
    let barrier = Mutex::new(Some((ready, wait)));
    let replies = Arc::new(Mutex::new(Vec::new()));
    let log = replies.clone();
    let source = at_b
        .open_observed(&pool, y, pb, move |reply| {
            let item = reply
                .as_ref()
                .map(|v| v["package_id"].as_str().map(str::to_owned))
                .map_err(|e| e.code);
            let hold = matches!(&item, Ok(Some(id)) if id == "android/app.002");
            log.lock().unwrap().push(item);
            let gate = if hold {
                barrier.lock().unwrap().take()
            } else {
                None
            };
            async move {
                if let Some((ready, wait)) = gate {
                    ready.send(()).unwrap();
                    wait.await.unwrap();
                }
            }
        })
        .unwrap();
    assert!(at_a.refreshed().await.unwrap());
    assert!(at_b.refreshed().await.unwrap());
    denied(&source).await;
    let updating = at_b.inventory.write().await;
    let Err(RpcError::Peer { error, .. }) = reader.client.get(1).await else {
        panic!("a busy snapshot must not look empty or unknown")
    };
    assert_eq!(error.code, -32603);
    drop(updating);
    let previous = at_a.latest(&pa);
    assert!(previous.permissions.iter().any(|p| p == "inventory"));
    // The fixture approves each root independently, not from the manifest reply.
    let sources = [&reader.client];
    let mut copy = None;
    Replica::refresh(&mut copy, 1, &old.root(), &sources)
        .await
        .unwrap();
    assert_eq!(copy.as_ref(), Some(&old));
    assert_eq!(old.apps().count(), 1);
    replies.lock().unwrap().clear();
    *at_b.inventory.write().await = Some(next.clone());
    let root = next.root();
    let (result, ()) = tokio::join!(Replica::refresh(&mut copy, 1, &root, &sources), async {
        timeout(Duration::from_secs(5), first_block)
            .await
            .unwrap()
            .unwrap();
        // A cargo build lock is not part of the simulated transfer budget.
        tokio::time::pause();
        let revoked = change("cache");
        tokio::time::resume();
        assert_eq!(revoked["data"]["permissions"], json!(["cache"]));
        resume.send(()).unwrap();
    });
    assert_eq!(result, Err("block unavailable"));
    assert_eq!(
        *replies.lock().unwrap(),
        [Ok(None), Ok(Some("android/app.002".into())), Err(-32003)]
    );
    assert_eq!(copy.as_ref(), Some(&old));
    assert_eq!(
        at_a.latest(&pa),
        previous,
        "the caller still has the old grant"
    );
    let held = at_b.inventory.write().await;
    denied(&reader).await;
    drop(held);
    assert_eq!(reader.client.heartbeat().await.unwrap(), "pong");

    change("inventory,cache");
    replies.lock().unwrap().clear();
    Replica::refresh(&mut copy, 1, &root, &sources)
        .await
        .unwrap();
    assert_eq!(copy.as_ref(), Some(&next));
    assert_eq!(
        *replies.lock().unwrap(),
        [
            Ok(None),
            Ok(Some("android/app.002".into())),
            Ok(Some("android/app.003".into()))
        ]
    );
    for app in copy.as_ref().unwrap().apps() {
        assert_eq!(app.as_object().unwrap().len(), 6);
        for key in [
            "package_id",
            "name",
            "installed_version",
            "effective_installed_version",
            "latest_version",
            "update_status",
        ] {
            assert!(app.get(key).is_some());
        }
    }
    assert!(!db.path().join("var/lib/portage/world").exists());
    // The previously open stream cannot inherit a new local identity's permissions.
    getter_operations::local_settings::execute(
        db.path(),
        Request::SetNodeId {
            node_id: "db041104-5c80-450b-bcc9-c76814beae68".into(),
            confirm: true,
        },
    )
    .unwrap();
    denied(&reader).await;
}
