//! Linux loopback only. Each contact window runs in a new process with two active profiles.
use super::*;
use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM, NONCE_LEN};
use base64::{engine::general_purpose::STANDARD, Engine};
use getter_operations::local_settings::{execute, grants::InventoryStream, local_node_key};
use getter_storage::{CacheDb, PeerSnapshot};
use peer_session_check::Lookup;
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    process::Command,
};
use zeroize::Zeroizing;

const STAGE: &str = "GETTER_TEST_COPY_STAGE";
const ROOT: &str = "GETTER_TEST_COPY_ROOT";
const ASK: &[u8] = b"request";
const REPLY: &[u8] = b"response";
const SECRET: &str = "etc/private-keys/one-exchange";

#[test]
fn an_offline_subscriber_collects_only_the_requested_delta_after_a_bridge_restart() {
    let Some(stage) = std::env::var_os(STAGE) else {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for stage in ["pair", "baseline", "request", "publish", "collect"] {
            // No sockets, keys, publications or expected roots in the process handoff.
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env(ROOT, root)
                .env(STAGE, stage)
                .output()
                .unwrap();
            assert!(out.status.success(), "{stage}: {out:?}");
            match stage {
                "baseline" => fs::rename(root.join("b"), root.join("offline")).unwrap(),
                "request" => {
                    fs::rename(root.join("offline"), root.join("b")).unwrap();
                    fs::rename(root.join("c"), root.join("offline")).unwrap();
                }
                "publish" => {
                    fs::remove_dir_all(root.join("b")).unwrap();
                    fs::rename(root.join("offline"), root.join("c")).unwrap();
                }
                _ => (),
            }
        }
        return;
    };
    let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
    let (a, b, c) = (root.join("a"), root.join("b"), root.join("c"));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            match stage.to_str().unwrap() {
                "pair" => {
                    for dir in [&a, &b, &c] {
                        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
                    }
                    for (left, right) in [(&a, &b), (&a, &c), (&b, &c)] {
                        let (l, r) = pair_addresses(
                            left,
                            &local_node_key(left).unwrap(),
                            right,
                            &local_node_key(right).unwrap(),
                            &listen(),
                            &listen(),
                        )
                        .await;
                        if left == &b {
                            l.replace_permissions(1, vec!["inventory".into(), "cache".into()])
                                .unwrap();
                            r.set_inventory_subscription(true).unwrap();
                        }
                    }
                }
                "baseline" => baseline(&b, &c).await,
                "request" => {
                    assert!(!b.exists());
                    request(&a, &c).await;
                }
                "publish" => {
                    assert!(!c.exists());
                    publish(&a, &b).await;
                }
                "collect" => {
                    assert!(!b.exists());
                    collect(&a, &c).await;
                }
                _ => unreachable!(),
            }
        });
}

fn listen() -> TcpListener {
    reserve("127.0.0.1:0".parse().unwrap()).listen(1).unwrap()
}

async fn resume(left: &Path, right: &Path) -> [(BufReader<Stream>, Arc<PeerSession>); 2] {
    let listener = listen();
    let target = Target::new(None, &listener.local_addr().unwrap().to_string(), None).unwrap();
    let (Admission::Bound(x, xy), Ok(Admission::Bound(y, yx))) = timeout(DIAL_TIMEOUT, async {
        tokio::join!(
            incoming(&listener, left, local_node_key(left).unwrap()),
            contact_loopback(right, target, local_node_key(right).unwrap())
        )
    })
    .await
    .unwrap() else {
        panic!("expected a previously paired path")
    };
    yx.resume_bound().unwrap();
    [(x, xy), (y, yx)]
}

// One exchange per prior authenticated B–C stream. Never reuse the public channel binding.
fn remember(dir: &Path, stream: &BufReader<Stream>, scope: &[u8]) {
    let label = b"EXPORTER-getter-lab-inventory-handoff-v1";
    let key = Zeroizing::new(
        match stream.get_ref() {
            TlsStream::Client(s) => s.get_ref().1.export_keying_material([0; 32], label, None),
            TlsStream::Server(s) => s.get_ref().1.export_keying_material([0; 32], label, None),
        }
        .unwrap(),
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(SECRET))
        .unwrap();
    file.write_all(key.as_ref()).unwrap();
    file.write_all(scope).unwrap();
}

fn seal(key: &[u8], purpose: &[u8], value: Value) -> String {
    let mut body = serde_json::to_vec(&value).unwrap();
    let nonce = RandomizedNonceKey::new(&AES_256_GCM, key)
        .unwrap()
        .seal_in_place_append_tag(Aad::from(purpose), &mut body)
        .unwrap();
    let text = STANDARD.encode([nonce.as_ref().as_slice(), &body].concat());
    assert!(text.len() <= 16 * 1024);
    text
}

fn open(key: &[u8], purpose: &[u8], text: &str) -> Option<Value> {
    if text.len() > 16 * 1024 {
        return None;
    }
    let mut body = STANDARD.decode(text).ok()?;
    let (nonce, body) = body.split_at_mut_checked(NONCE_LEN)?;
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let data = RandomizedNonceKey::new(&AES_256_GCM, key)
        .ok()?
        .open_in_place(nonce, Aad::from(purpose), body)
        .ok()?;
    serde_json::from_slice(data).ok()
}

fn subscription(c: &Path) -> (String, String) {
    let peers = execute(c, Request::PeerList { legacy: None }).unwrap();
    let mut subscribed = peers["peers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|peer| {
            let id = peer["id"].as_str()?;
            let choice = execute(c, Request::PeerSubscription { peer_id: id.into() }).unwrap();
            (choice["inventory"] == true).then(|| {
                (
                    id.to_owned(),
                    choice["base_hash"].as_str().unwrap().to_owned(),
                )
            })
        });
    let selected = subscribed.next().unwrap();
    assert!(subscribed.next().is_none());
    selected
}

async fn baseline(b: &Path, c: &Path) {
    getter_operations::startup::bootstrap_data_dir(b).unwrap();
    fs::write(
        b.join("var/lib/portage/world"),
        "android/app.one::official\n",
    )
    .unwrap();
    let runtime = Arc::new(InventoryRuntime::new(b));
    inventory::capture(b, &runtime).await;
    let [(x, bc), (y, cb)] = resume(b, c).await;
    let (id, choice) = subscription(c);
    assert_eq!(cb.inventory_binding().unwrap().0, id);
    remember(b, &x, &bc.inventory_binding().unwrap().1);
    remember(c, &y, choice.as_bytes());
    let pool = Pool::default();
    let mut origin = GrantSync::with_inventory(&bc, runtime);
    let mut reader = GrantSync::with_inventory(&cb, Arc::new(InventoryRuntime::new(c)));
    let _b = origin.open(&pool, x, bc);
    let _c = reader.open(&pool, y, cb);
    assert_eq!(reader.online_result().await, Reconciliation::Stored);
}

async fn bridge(a: &Path, endpoint: &Path) -> (BufReader<Stream>, BufReader<Stream>, String) {
    let [(x, ax), (y, xa)] = resume(a, endpoint).await;
    assert!(ax.granted_permissions().unwrap().permissions.is_empty());
    assert!(xa.granted_permissions().unwrap().permissions.is_empty());
    (x, y, ax.inventory_binding().unwrap().0.to_owned())
}

fn slot(
    pool: &Pool,
    stream: BufReader<Stream>,
    offer: impl Fn() -> Value + Send + Sync + 'static,
) -> Session {
    pool.open(stream, move |_, node| {
        std::future::ready(Ok(if node == 1 { offer() } else { Value::Null }))
    })
    .unwrap()
}

fn bridge_db(a: &Path) -> Connection {
    let path = a.join("cache.db");
    drop(CacheDb::open(&path).unwrap());
    Connection::open(path).unwrap()
}

// Only route metadata is visible to A. Expiry is a local cache bound, not a grant.
fn queued(db: &Connection, path: &str, now: i64) -> Value {
    db.execute("DELETE FROM staged WHERE expires <= ?1", [now])
        .unwrap();
    db.query_row(
        "SELECT subscriber, request, reply FROM staged WHERE
        (reply IS NULL AND origin=?1) OR (reply IS NOT NULL AND subscriber=?1)",
        [path],
        |row| {
            let reply: Option<String> = row.get(2)?;
            Ok(match reply {
                Some(text) => Value::String(text),
                None => {
                    json!({"subscriber":row.get::<_,String>(0)?,"request":row.get::<_,String>(1)?})
                }
            })
        },
    )
    .optional()
    .unwrap()
    .unwrap_or(Value::Null)
}

async fn request(a: &Path, c: &Path) {
    let (id, choice) = subscription(c);
    let secret = Zeroizing::new(fs::read(c.join(SECRET)).unwrap());
    let (key, expected) = secret.split_at(32);
    assert_eq!(choice.as_bytes(), expected);
    let old = getter(c, &["peer", "inventory", &id])["data"]["cached_inventory"].take();
    assert_eq!(old["revision"], 1);
    let known = Replica::from_apps(1, old["apps"].as_array().unwrap().clone())
        .unwrap()
        .read(Lookup {
            node: 1,
            block: None,
        })
        .unwrap();
    let ask = seal(key, ASK, known);
    let (x, y, subscriber) = bridge(a, c).await;
    let pool = Pool::default();
    let _c = slot(&pool, y, move || json!({"origin":id,"request":ask}));
    let a_session = slot(&pool, x, || Value::Null);
    let arrived = a_session.client.get(1).await.unwrap();
    let db = bridge_db(a);
    db.execute_batch(
        "CREATE TABLE staged (
        slot INTEGER PRIMARY KEY CHECK(slot=1), origin TEXT NOT NULL, subscriber TEXT NOT NULL,
        request TEXT NOT NULL CHECK(length(request)<=16384), reply TEXT CHECK(length(reply)<=16384),
        expires INTEGER NOT NULL, CHECK(origin<>subscriber));",
    )
    .unwrap();
    db.execute(
        "INSERT INTO staged VALUES(1, ?1, ?2, ?3, NULL, 4)",
        params![
            arrived["origin"].as_str().unwrap(),
            subscriber,
            arrived["request"].as_str().unwrap()
        ],
    )
    .unwrap();
    assert_eq!(queued(&db, &subscriber, 1), Value::Null);
}

async fn publish(a: &Path, b: &Path) {
    fs::write(
        b.join("var/lib/portage/world"),
        "android/app.one::official\nandroid/app.two::official\n",
    )
    .unwrap();
    let runtime = Arc::new(InventoryRuntime::new(b));
    inventory::capture(b, &runtime).await;
    let (x, y, origin) = bridge(a, b).await;
    let db = bridge_db(a);
    let demand = queued(&db, &origin, 2);
    let pool = Pool::default();
    let a_session = slot(&pool, x, move || demand.clone());
    let ready = Arc::new(Mutex::new(Value::Null));
    let answer = ready.clone();
    let b_session = slot(&pool, y, move || answer.lock().unwrap().clone());
    assert_eq!(a_session.client.get(1).await.unwrap(), Value::Null);
    let request = b_session.client.get(1).await.unwrap();
    let secret = Zeroizing::new(fs::read(b.join(SECRET)).unwrap());
    let (key, scope) = secret.split_at(32);
    let known = open(key, ASK, request["request"].as_str().unwrap()).unwrap();
    let recipient = request["subscriber"].as_str().unwrap();
    let blocks: Vec<String> = serde_json::from_value(known["blocks"].clone()).unwrap();
    let signer = local_node_key(b).unwrap();
    let scope = scope.try_into().unwrap();
    let delta = |binding| runtime.signed_delta(recipient, binding, &blocks, &signer);
    assert!(matches!(
        delta(&[0; 32]),
        Err(SettingsError::Pairing(Failure::BindingMismatch))
    ));
    assert!(runtime
        .signed_delta(recipient, scope, &["short".into()], &signer)
        .is_err());
    let grant = |permissions: Vec<String>| {
        let current = execute(
            b,
            Request::PeerPermissions {
                peer_id: recipient.into(),
            },
        )
        .unwrap();
        execute(
            b,
            Request::SetPeerPermissions {
                peer_id: recipient.into(),
                base_hash: current["base_hash"].as_str().unwrap().into(),
                permissions,
            },
        )
        .unwrap();
    };
    grant(vec!["inventory".into()]);
    assert!(delta(scope).unwrap().is_none());
    grant(vec!["inventory".into(), "cache".into()]);
    let payload = delta(scope).unwrap().unwrap();
    let changes = payload["delta"].as_object().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes.values().next().unwrap()["package_id"],
        "android/app.two"
    );
    *ready.lock().unwrap() = Value::String(seal(key, REPLY, payload));
    let arrived = a_session.client.get(1).await.unwrap();
    let changed = db.execute(
        "UPDATE staged SET reply=?1 WHERE slot=1 AND origin=?2 AND reply IS NULL AND expires > 2",
        params![arrived.as_str().unwrap(),origin],
    ).unwrap();
    assert_eq!(changed, 1);
    assert_eq!(queued(&db, &origin, 2), Value::Null);
    fs::remove_file(b.join(SECRET)).unwrap();
}

struct Received<'a> {
    payload: Value,
    dir: &'a Path,
    id: &'a str,
    choice: &'a str,
}

impl InventoryStream for Received<'_> {
    async fn hint(&self) {
        unreachable!()
    }
    async fn head(&self) -> Result<Value, SettingsError> {
        let current = execute(
            self.dir,
            Request::PeerSubscription {
                peer_id: self.id.into(),
            },
        )?;
        if current["base_hash"] != self.choice {
            return Err(SettingsError::Invalid("subscription changed".into()));
        }
        Ok(self.payload["proof"].clone())
    }
    async fn blocks(
        &self,
        root: &str,
        previous: Option<PeerSnapshot>,
        wanted: impl Fn() -> bool + Send + Sync,
    ) -> Result<Vec<Value>, SettingsError> {
        let invalid = || SettingsError::Invalid("incomplete staged copy".into());
        let old = previous.ok_or_else(invalid)?;
        let replica = Replica::restore(
            1,
            &old.root,
            old.apps.into_iter().map(|app| json!(app)).collect(),
        )
        .map_err(|_| invalid())?;
        if !wanted() {
            return Err(invalid());
        }
        replica.staged_apps(root, &self.payload).ok_or_else(invalid)
    }
}

async fn collect(a: &Path, c: &Path) {
    let (id, choice) = subscription(c);
    let secret = Zeroizing::new(fs::read(c.join(SECRET)).unwrap());
    let (key, expected) = secret.split_at(32);
    assert_eq!(choice.as_bytes(), expected);
    let (x, y, subscriber) = bridge(a, c).await;
    let db = bridge_db(a);
    let saved = || getter(c, &["peer", "inventory", &id])["data"]["cached_inventory"].take();
    let before = saved();
    assert_eq!(before["revision"], 1);
    let reply = queued(&db, &subscriber, 3);
    let first = std::sync::atomic::AtomicBool::new(true);
    let pool = Pool::default();
    let _a = slot(&pool, x, move || {
        if first.swap(false, Ordering::Relaxed) {
            Value::String(reply.as_str().unwrap().chars().take(4).collect())
        } else {
            reply.clone()
        }
    });
    let reader = slot(&pool, y, || Value::Null);
    assert!(
        reader.client.get(2).await.unwrap().is_null(),
        "wrong slot must not consume the first offer"
    );
    let short = reader.client.get(1).await.unwrap();
    assert_eq!(short.as_str().unwrap().len(), 4);
    assert!(open(key, REPLY, short.as_str().unwrap()).is_none());
    assert_eq!(saved(), before);
    let arrived = reader.client.get(1).await.unwrap();
    let text = arrived.as_str().unwrap();
    let payload = open(key, REPLY, text).expect("A must reopen the intact encrypted response");
    assert!(open(key, ASK, text).is_none());
    assert!(open(&[0; 32], REPLY, text).is_none());
    let mut damaged = STANDARD.decode(text).unwrap();
    damaged[NONCE_LEN] ^= 1;
    assert!(open(key, REPLY, &STANDARD.encode(damaged)).is_none());
    let captured = payload["proof"]["head"]["captured_at_unix"].clone();
    let received = |payload| Received {
        payload,
        dir: c,
        id: &id,
        choice: &choice,
    };
    let runtime = InventoryRuntime::new(c);
    let mut incomplete = payload.clone();
    incomplete["delta"] = json!({});
    assert!(runtime
        .reconcile_copy(&id, &received(incomplete))
        .await
        .is_err());
    assert_eq!(saved(), before);
    assert_eq!(
        runtime
            .reconcile_copy(&id, &received(payload))
            .await
            .unwrap(),
        Reconciliation::Stored
    );
    let after = saved();
    assert_eq!(after["revision"], 2);
    assert_eq!(after["captured_at_unix"], captured);
    assert_eq!(after["generation"], before["generation"]);
    assert_eq!(after["apps"][0], before["apps"][0]);
    assert_eq!(after["apps"][1]["package_id"], "android/app.two");
    fs::remove_file(c.join(SECRET)).unwrap();
    assert_eq!(queued(&db, &subscriber, 4), Value::Null);
    assert_eq!(queued(&db, &subscriber, 3), Value::Null);
}
