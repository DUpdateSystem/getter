#![cfg(target_os = "linux")]

use getter_operations::{
    config_ui_rpc::{config_classify, handle_json_rpc_at, CODE_INVALID_PATH},
    local_settings::{execute, grants::PeerSession, local_node_id, local_node_key, Request},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Barrier,
};

const KEYS: &str = "etc/private-keys";
const KEY: &str = "etc/private-keys/node.pk8";
const PIN: &str = "var/lib/getter/peer/node-key.sha256";

fn private_dir() -> tempfile::TempDir {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(temp.path().join("var/lib/getter/peer"))
        .unwrap();
    temp
}

fn fingerprint(dir: &Path) -> [u8; 32] {
    let signer = local_node_key(dir).unwrap();
    Sha256::digest(signer.end_entity_cert().unwrap()).into()
}

#[test]
fn first_node_id_creates_private_directories_for_later_signing() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("profile");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    local_node_id(&dir).unwrap();
    for rel in ["var", "var/lib", "var/lib/getter", "var/lib/getter/peer"] {
        let mode = fs::metadata(dir.join(rel)).unwrap().mode() & 0o7777;
        assert_eq!(mode & 0o022, 0, "{rel} has mode {mode:o}");
    }
    local_node_key(&dir).unwrap();
}

#[test]
fn concurrent_first_use_publishes_one_private_key() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    let start = Barrier::new(8);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    fingerprint(dir)
                })
            })
            .collect();
        let keys: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        let reopened = fingerprint(dir);
        assert!(keys.iter().all(|key| *key == reopened));
    });
    assert_eq!(fs::metadata(dir.join(KEYS)).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(dir.join(KEY)).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(fs::read_dir(dir.join(KEYS)).unwrap().count(), 1);
}

#[test]
fn damaged_or_missing_identity_never_rekeys_even_before_pairing() {
    let temp = private_dir();
    let dir = temp.path();
    let original = fingerprint(dir);
    let key = dir.join(KEY);
    let mut bytes = zeroize::Zeroizing::new(fs::read(&key).unwrap());
    // The final byte belongs to the PKCS#8 seed. Changing it can still yield a valid key.
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&key, &bytes).unwrap();
    assert!(local_node_key(dir).is_err());
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&key, &bytes).unwrap();
    assert_eq!(fingerprint(dir), original);
    for damaged in [b"not a key".as_slice(), &[], &[0; 8193]] {
        fs::write(&key, damaged).unwrap();
        let error = local_node_key(dir).unwrap_err();
        assert!(!error.to_string().contains("not a key"));
        assert!(fs::read(&key).unwrap() == damaged);
    }
    fs::remove_file(&key).unwrap();
    assert!(local_node_key(dir).is_err());
    assert!(!key.exists());
    fs::remove_dir(dir.join(KEYS)).unwrap();
    assert!(local_node_key(dir).is_err());
    assert!(!dir.join(KEYS).exists());
}

#[test]
fn interrupted_fingerprint_publication_never_returns_or_replaces_an_unpinned_key() {
    let temp = private_dir();
    let dir = temp.path();
    let blocked = dir.join("var/lib/getter/peer/.node-key.sha256.tmp");
    fs::create_dir(&blocked).unwrap();
    assert!(local_node_key(dir).is_err());
    let key = dir.join(KEY);
    let original = zeroize::Zeroizing::new(fs::read(&key).unwrap());
    fs::remove_dir(blocked).unwrap();
    assert!(local_node_key(dir).is_err());
    assert!(fs::read(key).unwrap() == *original);
    assert!(!dir.join(PIN).exists());
}

#[test]
fn unsafe_paths_and_permissions_stop_signing_without_repairing_the_files() {
    let temp = private_dir();
    let dir = temp.path();
    let outside = private_dir();
    symlink(outside.path(), dir.join("etc")).unwrap();
    assert!(local_node_key(dir).is_err());
    assert!(!outside.path().join("private-keys").exists());
    fs::remove_file(dir.join("etc")).unwrap();
    let original = fingerprint(dir);
    for (path, mode) in [(KEYS, 0o700), (KEY, 0o600), (PIN, 0o600)] {
        let path = dir.join(path);
        fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o040)).unwrap();
        assert!(local_node_key(dir).is_err());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, mode | 0o040);
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let moved = dir.join("moved");
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        assert!(local_node_key(dir).is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(moved, path).unwrap();
    }
    fs::hard_link(dir.join(KEY), dir.join("alias")).unwrap();
    assert!(local_node_key(dir).is_err());
    fs::remove_file(dir.join("alias")).unwrap();
    assert_eq!(fingerprint(dir), original);
}

#[test]
fn restoring_a_uuid_does_not_copy_the_private_key_or_expose_it_as_configuration() {
    let (source, target) = (private_dir(), private_dir());
    let (a, b) = (source.path(), target.path());
    let id = local_node_id(a).unwrap();
    assert!(!a.join(KEYS).exists());
    let (left, right) = (fingerprint(a), fingerprint(b));
    assert_ne!(left, right);
    let classified = config_classify(a, None).unwrap();
    let mut bundle = execute(a, Request::Backup).unwrap();
    assert_eq!(bundle["files"], json!([]));
    let restore = |doc: &Value| {
        execute(
            b,
            Request::Restore {
                content: doc.to_string(),
                confirm: true,
                restore_id: true,
            },
        )
    };
    restore(&bundle).unwrap();
    assert_eq!(local_node_id(b).unwrap(), id);
    for path in [KEY, PIN] {
        assert!(!classified.files.iter().any(|entry| entry.path == path));
        for method in ["file.read", "file.write"] {
            let request = json!({"jsonrpc":"2.0", "id":1, "method":method,
                "params":{"path":path,"bytes":"fake", "base_hash":""}});
            let reply: Value =
                serde_json::from_str(&handle_json_rpc_at(a, &request.to_string())).unwrap();
            assert_eq!(reply["error"]["data"]["code"], CODE_INVALID_PATH);
        }
        bundle["files"] = json!([{"path":path,"content":"fake"}]);
        assert!(restore(&bundle).is_err());
    }
    assert_eq!(fingerprint(a), left);
    assert_eq!(fingerprint(b), right);
}

#[test]
fn a_grant_book_rejects_another_installations_valid_key_and_pin() {
    let (source, target) = (private_dir(), private_dir());
    let (a, b) = (source.path(), target.path());
    let policy = PeerSession::from_transport(
        a,
        &local_node_id(a).unwrap().to_string(),
        fingerprint(a),
        &local_node_id(b).unwrap().to_string(),
        fingerprint(b),
    )
    .unwrap();
    policy.commit_confirmed(vec!["inventory".into()]).unwrap();
    for path in [KEY, PIN] {
        fs::remove_file(a.join(path)).unwrap();
    }
    assert!(local_node_key(a).is_err());
    assert!(!a.join(KEY).exists());
    for path in [KEY, PIN] {
        fs::copy(b.join(path), a.join(path)).unwrap();
    }
    assert!(local_node_key(a).is_err());
}
