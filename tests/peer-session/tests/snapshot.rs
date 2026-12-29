//! Capture through the real CLI, then remove its data directory before any peer read.
#![cfg(not(target_os = "android"))]
use getter_storage::{CacheDb, PeerSnapshot};
use karet_jsonrpc::{ResponseError, RpcError};
use peer_session_check::{Pool, Replica, Snapshot};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command, sync::Arc};
use tokio::sync::RwLock;

fn getter(dir: &Path, args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args([
            "run",
            "--quiet",
            "--locked",
            "-p",
            "getter-cli",
            "--",
            "--data-dir",
        ])
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{} {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

// The host fixture supplies approved source metadata independently of the relay.
fn save_copy(path: &Path, replica: &Replica, revision: i64) {
    let snapshot = PeerSnapshot {
        source_id: "2".into(),
        generation: "first".into(),
        revision,
        captured_at_unix: 1000 + revision,
        root: replica.root(),
        apps: replica
            .apps()
            .map(|app| serde_json::from_value(app.clone()).unwrap())
            .collect(),
    };
    assert!(CacheDb::open(path)
        .unwrap()
        .put_peer_snapshot(&snapshot)
        .unwrap());
}

fn reopen_copy(path: &Path, revision: i64) -> Replica {
    let saved = CacheDb::open(path)
        .unwrap()
        .peer_snapshot("2")
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, revision);
    assert_eq!(saved.captured_at_unix, 1000 + revision);
    let apps = saved.apps.into_iter().map(|app| json!(app)).collect();
    Replica::restore(2, &saved.root, apps).unwrap()
}

#[tokio::test]
async fn an_offline_copy_serves_a_large_getter_summary_and_only_the_added_app() {
    use std::sync::Mutex;

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    getter(dir, &["startup"]);
    let world = dir.join("var/lib/portage/world");
    fs::create_dir_all(world.parent().unwrap()).unwrap();
    let capture = |start| {
        let entries: String = (start..79)
            .map(|i| format!("android/app.{i:03}::official\n"))
            .collect();
        fs::write(&world, entries).unwrap();
        getter(dir, &["startup", "--peer-summary"])
    };
    let previous = Replica::capture(2, capture(1)).unwrap();
    let summary = capture(0);
    let apps = summary["data"]["apps"].as_array().unwrap().clone();
    assert_eq!(apps.len(), 79);
    assert!(Snapshot::capture(2, summary.clone()).is_err());
    let copy = Replica::capture(2, summary).unwrap();
    let root = copy.root();
    temp.close().unwrap();

    let pool = Pool::default();
    let (a, b) = tokio::io::duplex(2048);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let received = requests.clone();
    let _relay = pool
        .open_parts(b, move |_, q| {
            let result = copy.read(q).unwrap();
            received
                .lock()
                .unwrap()
                .push(result["package_id"].as_str().map(str::to_owned));
            std::future::ready(Ok(result))
        })
        .unwrap();
    let caller = pool
        .open(a, |_, _| std::future::ready(Ok(Value::Null)))
        .unwrap();
    let sources = [&caller.client];
    let mut cold = None;
    Replica::refresh(&mut cold, 2, &root, &sources)
        .await
        .unwrap();
    assert!(cold.as_ref().unwrap().apps().eq(&apps));
    assert_eq!(requests.lock().unwrap().len(), 80);
    requests.lock().unwrap().clear();

    let receiver = tempfile::tempdir().unwrap();
    let cache = receiver.path().join("cache.db");
    save_copy(&cache, &previous, 7);
    drop(previous);
    let mut current = Some(reopen_copy(&cache, 7));
    Replica::refresh(&mut current, 2, &root, &sources)
        .await
        .unwrap();
    assert_eq!(current, cold);
    save_copy(&cache, current.as_ref().unwrap(), 8);
    let added = [None, Some("android/app.000".to_owned())];
    assert_eq!(*requests.lock().unwrap(), added);
    let mut current = Some(reopen_copy(&cache, 8));
    Replica::refresh(&mut current, 2, &root, &sources)
        .await
        .unwrap();
    assert_eq!(*requests.lock().unwrap(), added);
    save_copy(&cache, current.as_ref().unwrap(), 9);
    assert_eq!(Some(reopen_copy(&cache, 9)), cold);
    assert!(Replica::restore(2, &root, apps[1..].to_vec()).is_err());
}

#[tokio::test]
async fn peer_reads_versions_but_not_local_settings_or_files() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let empty = Snapshot::capture(1, getter(dir, &["startup", "--peer-summary"])).unwrap();
    let repo = dir.join("repo/official");
    let package = repo.join("android/com.example");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("metadata.jsonc"),r#"{"type":"android:app","display_name":"Example","android":{"package_name":"com.example"}}"#).unwrap();
    fs::write(package.join("Manifest"), "").unwrap();
    fs::write(package.join("1.lua"),r#"#!/bin/upa-lua v1
return package_version { updates = { { version="2.4.0", artifacts={{name="app.apk",url="https://example.invalid/app.apk"}} } } }"#).unwrap();
    getter(dir, &["repo", "add", "official", repo.to_str().unwrap()]);
    let world = dir.join("var/lib/portage/world");
    fs::create_dir_all(world.parent().unwrap()).unwrap();
    fs::write(
        world,
        "# note: private\n# pin-version: 1.5.0\nandroid/com.example::official\n",
    )
    .unwrap();
    let inventory = dir.join("inventory.json");
    fs::write(&inventory,json!({"format":"upgradeall-installed-inventory","version":1,"items":[{
        "kind":"android_package","package_name":"com.example","version_name":"1.0.0","version_code":10,"label":"Example"
    }]}).to_string()).unwrap();
    let startup = getter(
        dir,
        &["startup", "--inventory", inventory.to_str().unwrap()],
    );
    assert_eq!(
        startup["data"]["apps"][0]["latest_version"], "2.4.0",
        "{startup}"
    );
    assert!(startup["data"]["bootstrap"]["data_dir"].is_string());
    assert_eq!(startup["data"]["apps"][0]["pin_version"], "1.5.0");
    assert!(Snapshot::capture(2, startup).is_err());
    let summary = getter(
        dir,
        &[
            "startup",
            "--peer-summary",
            "--inventory",
            inventory.to_str().unwrap(),
        ],
    );
    let current = Arc::new(RwLock::new(Snapshot::capture(2, summary).unwrap()));
    temp.close().unwrap();

    let pool = Pool::default();
    let (a, b) = tokio::io::duplex(2048);
    let a = pool
        .open(a, move |_, node| std::future::ready(Ok(empty.read(node))))
        .unwrap();
    let published = current.clone();
    let b = pool
        .open(b, move |_, node| {
            let reply = published
                .try_read()
                .map(|snapshot| snapshot.read(node))
                .map_err(|_| ResponseError::new(-32603, "snapshot unavailable"));
            std::future::ready(reply)
        })
        .unwrap();
    let (known, none) = tokio::join!(a.client.get(2), b.client.get(1));
    let saved = known.unwrap();
    assert_eq!(
        saved,
        json!([{
            "package_id":"android/com.example", "name":"Example", "installed_version":"1.0.0",
            "effective_installed_version":"1.5.0", "latest_version":"2.4.0", "update_status":"available"
        }])
    );
    assert_eq!(none.unwrap(), json!([]));
    assert_eq!(a.client.get(9).await.unwrap(), Value::Null);
    assert_eq!(a.client.get(1).await.unwrap(), Value::Null);
    let updating = current.write().await;
    let Err(RpcError::Peer { error, .. }) = a.client.get(2).await else {
        panic!("a local read failure must not look like an unknown or empty node");
    };
    assert_eq!(error.code, -32603);
    assert_eq!(error.message, "snapshot unavailable");
    drop(updating);
    assert_eq!(a.client.get(2).await.unwrap(), saved);
}
