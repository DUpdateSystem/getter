//! B dials A. A reads B's prepared inventory over that same authenticated stream.
use super::*;
use getter_operations::local_settings::grants::InventoryPlan;
use getter_storage::CacheDb;
use std::fs;
use tokio::sync::oneshot;

#[derive(Debug, PartialEq)]
enum Reconciliation {
    Unknown,
    Current,
    Stored,
    Superseded,
}

impl GrantSync {
    async fn reconcile(
        &self,
        cache: &mut CacheDb,
        subscription: &str,
    ) -> io::Result<Reconciliation> {
        let (client, session) = self.direct.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let origin = session
            .inventory_for(cache, subscription)
            .map_err(io::Error::other)?;
        let head = client.inventory_head().await.map_err(io::Error::other)?;
        let mut update = match origin.plan(head).map_err(io::Error::other)? {
            InventoryPlan::Unknown => return Ok(Reconciliation::Unknown),
            InventoryPlan::Current => return Ok(Reconciliation::Current),
            InventoryPlan::Refresh(update) => update,
        };
        let mut staged = update
            .take_previous()
            .map(|old| {
                let apps = old.apps.into_iter().map(|app| json!(app)).collect();
                Replica::restore(1, &old.root, apps)
            })
            .transpose()
            .map_err(io::Error::other)?;
        Replica::refresh(&mut staged, 1, update.root(), &[client])
            .await
            .map_err(io::Error::other)?;
        let confirmed = client.inventory_head().await.map_err(io::Error::other)?;
        let copy = staged.ok_or(io::ErrorKind::InvalidData)?;
        Ok(
            if update
                .commit(confirmed, copy.apps())
                .map_err(io::Error::other)?
            {
                Reconciliation::Stored
            } else {
                Reconciliation::Superseded
            },
        )
    }
}

async fn publish(dir: &Path, session: &Arc<PeerSession>) -> Published {
    let (dir, session) = (dir.to_owned(), session.clone());
    tokio::task::spawn_blocking(move || {
        let local = session
            .publish_inventory(|| {
                let snapshot = getter(&dir, &["startup"])["data"].take();
                Ok(serde_json::from_value(snapshot).unwrap())
            })
            .unwrap();
        let replica = Replica::restore(1, local.root(), local.apps().to_vec()).unwrap();
        Published {
            local: Some(local),
            replica,
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn only_the_bound_origin_can_advance_a_reopened_inventory_cache() {
    #[cfg(target_os = "linux")]
    if let Some(dir) = std::env::var_os("GETTER_TEST_REOPEN_CACHE") {
        use getter_operations::local_settings::local_node_key;
        let a = Path::new(&dir);
        let b = PathBuf::from(std::env::var_os("GETTER_TEST_REOPEN_SOURCE").unwrap());
        let (left, right) = contact(local_node_key(a).unwrap(), local_node_key(&b).unwrap())
            .await
            .unwrap();
        let (Admission::Bound(x, pa), Admission::Bound(y, pb)) =
            tokio::try_join!(left.admit(a), right.admit(&b)).unwrap()
        else {
            panic!("reopening the cache must not require re-pairing")
        };
        let pool = Pool::default();
        let (mut at_a, mut at_b) = (GrantSync::new(&pa), GrantSync::new(&pb));
        let _reader = at_a.open(&pool, x, pa);
        let _source = at_b.open(&pool, y, pb.clone());
        let mut cache = CacheDb::open(a.join("cache.db")).unwrap();
        let id = local_node_id(&b).unwrap().to_string();
        *at_b.inventory.write().await = Some(publish(&b, &pb).await);
        let changed = std::env::var_os("GETTER_TEST_CHANGED_WORLD").is_some();
        let (expected, reads) = if changed {
            (Reconciliation::Stored, 2) // The manifest and one changed block.
        } else {
            (Reconciliation::Current, 0)
        };
        assert_eq!(at_a.reconcile(&mut cache, &id).await.unwrap(), expected);
        assert_eq!(at_b.inventory_reads.load(Ordering::Relaxed), reads);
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
    let mut at_b = GrantSync::new(&pb);
    let pool = Pool::default();
    let reader = at_a.open(&pool, x, pa.clone());
    let revoke = pb.clone();
    let revoked = std::sync::atomic::AtomicBool::new(false);
    let _server = at_b
        .open_observed(&pool, y, pb.clone(), move |reply| {
            if reply
                .as_ref()
                .is_ok_and(|app| app["package_id"] == "android/app.003")
                && !revoked.swap(true, Ordering::Relaxed)
            {
                revoke
                    .replace_permissions(2, vec!["inventory".into()])
                    .unwrap();
            }
            std::future::ready(())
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
        Reconciliation::Unknown
    );
    fs::write(&world, "android/app.001::official\n").unwrap();
    let first_copy = publish(db.path(), &pb).await;
    let old = first_copy.replica.clone();
    *at_b.inventory.write().await = Some(first_copy);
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
    let second_copy = publish(db.path(), &pb).await;
    let next = second_copy.replica.clone();
    *at_b.inventory.write().await = Some(second_copy);
    // The last block was granted, but the origin no longer authorizes a persistent copy.
    assert!(at_a.reconcile(&mut cache, &origin).await.is_err());
    let saved = pa
        .inventory_for(&mut cache, &origin)
        .unwrap()
        .cached()
        .unwrap()
        .unwrap();
    assert_eq!(
        (saved.revision, saved.root, saved.apps.len()),
        (1, old.root(), 1)
    );
    assert_eq!(reads(), 5);
    assert_eq!(reader.client.heartbeat().await.unwrap(), "pong");
    pb.replace_permissions(3, grant()).unwrap();
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Stored
    );
    assert_eq!(
        reads(),
        8,
        "manifest plus only the two missing blocks per attempt"
    );
    *at_b.inventory.write().await = Some(publish(db.path(), &pb).await);
    assert_eq!(
        at_a.reconcile(&mut cache, &origin).await.unwrap(),
        Reconciliation::Current
    );
    assert_eq!(reads(), 8);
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
            .env("GETTER_TEST_REOPEN_SOURCE", db.path())
            .env_remove("GETTER_TEST_CHANGED_WORLD");
        let same = child.output().unwrap();
        assert!(same.status.success(), "{same:?}");
        let changed = fs::read_to_string(&world)
            .unwrap()
            .replace("app.003", "app.004");
        fs::write(&world, changed).unwrap();
        let updated = child
            .env("GETTER_TEST_CHANGED_WORLD", "1")
            .output()
            .unwrap();
        assert!(updated.status.success(), "{updated:?}");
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
    *at_b.inventory.write().await = Some(Published::unversioned(old.clone()));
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
    *at_b.inventory.write().await = Some(Published::unversioned(next.clone()));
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
