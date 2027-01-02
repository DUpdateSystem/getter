#![cfg(target_os = "linux")]

use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM, NONCE_LEN};
use getter_operations::local_settings::{
    execute,
    pairing::{Action, Decision, Failure, Prompt, Target},
    Error, KeyProtector, Request,
};
use getter_rpc::pairing::{LocalHost, PairingReply};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream},
    runtime::Runtime,
};

// Synthetic vault only. Persist the test wrapping key in the private fixture across processes.
struct Vault {
    alias: PathBuf,
    unlocked_since_boot: AtomicBool,
    opens: AtomicUsize,
}

impl Vault {
    fn new(dir: &Path) -> Arc<Self> {
        Arc::new(Self {
            alias: dir.join("fixture-alias"),
            unlocked_since_boot: AtomicBool::new(false),
            opens: AtomicUsize::new(0),
        })
    }
}

impl KeyProtector for Vault {
    fn seal_new(&self, key: &[u8]) -> io::Result<Vec<u8>> {
        use std::io::Write;
        if !self.unlocked_since_boot.load(SeqCst) {
            return Err(io::Error::other("locked"));
        }
        let mut wrapping = [0u8; 32];
        aws_lc_rs::rand::fill(&mut wrapping).unwrap();
        fs::File::create_new(&self.alias)?.write_all(&wrapping)?;
        let mut data = key.to_vec();
        let nonce = RandomizedNonceKey::new(&AES_256_GCM, &wrapping)
            .unwrap()
            .seal_in_place_append_tag(Aad::empty(), &mut data)
            .unwrap();
        Ok([nonce.as_ref().as_slice(), &data].concat())
    }

    fn open(&self, blob: &[u8]) -> io::Result<Vec<u8>> {
        if !self.unlocked_since_boot.load(SeqCst) {
            return Err(io::Error::other("locked"));
        }
        let key = RandomizedNonceKey::new(&AES_256_GCM, &fs::read(&self.alias)?).unwrap();
        let (iv, data) = blob
            .split_at_checked(NONCE_LEN)
            .ok_or_else(|| io::Error::other("short"))?;
        let mut data = data.to_vec();
        let plain = key
            .open_in_place(
                Nonce::try_assume_unique_for_key(iv).unwrap(),
                Aad::empty(),
                &mut data,
            )
            .map_err(|_| io::Error::other("damaged"))?;
        self.opens.fetch_add(1, SeqCst);
        Ok(plain.to_vec())
    }
}

fn decision(prompt: Prompt, permissions: &[&str]) -> Action {
    Action::Decide(Decision {
        pairing_id: prompt.pairing_id,
        peer_fingerprint: Some(prompt.peer_fingerprint),
        permissions: Some(permissions.iter().map(|s| s.to_string()).collect()),
    })
}

#[test]
fn an_additional_incoming_handle_cannot_switch_to_plaintext_keys() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::new(dir.path());
    vault.unlocked_since_boot.store(true, SeqCst);
    let host = LocalHost::protected(
        dir.path(),
        Runtime::new().unwrap(),
        1.try_into().unwrap(),
        Duration::from_secs(5),
        vault.clone(),
        |_| async { Err::<DuplexStream, Error>(Failure::Unreachable.into()) },
        |_| async {},
    );
    let (socket, closed) = duplex(1024);
    drop(closed);
    assert!(host
        .runtime()
        .block_on(
            host.incoming()
                .accept("127.0.0.1:12345".parse().unwrap(), socket, |_| async {})
        )
        .is_err());
    host.stop();
    assert!(!dir.path().join("etc/private-keys").exists());
    assert!(vault.alias.is_file());
    assert!(dir
        .path()
        .join("var/lib/getter/peer/node-key.sealed")
        .is_file());
}

#[test]
fn protected_hosts_reauthenticate_on_new_streams_only_while_active() {
    const CHILD: &str = "GETTER_PROTECTED_PAIR_FIXTURE";
    if std::env::var_os(CHILD).is_some() {
        let base = std::env::current_dir().unwrap();
        run_hosts(&base.join("left"), &base.join("right"), true);
        return;
    }
    let base = tempfile::tempdir().unwrap();
    let left = base.path().join("left");
    let right = base.path().join("right");
    fs::create_dir(&left).unwrap();
    fs::create_dir(&right).unwrap();
    let first = std::process::Command::new(std::env::current_exe().unwrap())
        .current_dir(base.path())
        .env(CHILD, "1")
        .args([
            "--exact",
            "protected_hosts_reauthenticate_on_new_streams_only_while_active",
        ])
        .status()
        .unwrap();
    assert!(first.success());
    assert!(left.join("fixture-alias").is_file());
    run_hosts(&left, &right, false);
}

fn run_hosts(a: &Path, b: &Path, first_use: bool) {
    let vault = Vault::new(a);
    let other = Vault::new(b);
    other.unlocked_since_boot.store(true, SeqCst);
    let limit = 2.try_into().unwrap();
    let wait = Duration::from_secs(5);
    let rt = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    };
    let connect = || Action::Connect(Target::new(None, "other:7420", None).unwrap());
    let (send, sockets) = std::sync::mpsc::channel();
    let dial = move |_: String| {
        let (l, r) = duplex(4096);
        send.send(r).unwrap();
        std::future::ready(Ok(l))
    };
    let client = LocalHost::protected(
        a,
        rt(),
        limit,
        wait,
        vault.clone(),
        dial,
        |(mut stream, peer)| async move {
            assert_eq!(peer.revision().unwrap(), Some(1));
            assert!(peer.allows("inventory").unwrap());
            stream.write_u8(42).await.unwrap();
            stream.flush().await.unwrap();
            let _ = stream.read_u8().await;
        },
    );
    let server = LocalHost::protected(
        b,
        rt(),
        limit,
        wait,
        other,
        |_| async { Err::<DuplexStream, Error>(Failure::Unreachable.into()) },
        |_| async {},
    );
    let incoming = server.incoming();
    let source = "127.0.0.1:49152".parse().unwrap();
    assert!(client.contact(a, connect()).is_err());
    drop(sockets.recv_timeout(wait).unwrap());
    assert_eq!(vault.alias.exists(), !first_use);
    vault.unlocked_since_boot.store(true, SeqCst);
    let (tx, delivered) = std::sync::mpsc::channel();
    let pair = |runtime: &Runtime| {
        std::thread::scope(|scope| {
            let local = scope.spawn(|| client.contact(a, connect()));
            let socket = sockets.recv_timeout(wait).unwrap();
            let tx = tx.clone();
            let remote = runtime.block_on(incoming.accept(
                source,
                socket,
                move |(mut stream, peer)| async move {
                    assert_eq!(peer.revision().unwrap(), Some(1));
                    assert!(!peer.allows("inventory").unwrap());
                    tx.send(stream.read_u8().await.unwrap()).unwrap();
                },
            ));
            (local.join().unwrap(), remote)
        })
    };
    if first_use {
        let (Ok(PairingReply::Review(first, _)), Ok(PairingReply::Review(second, _))) =
            pair(server.runtime())
        else {
            panic!("first use needs two decisions")
        };
        assert_eq!(first.peer_fingerprint, second.local_fingerprint);
        assert_eq!(second.peer_fingerprint, first.local_fingerprint);
        std::thread::scope(|scope| {
            let local = scope.spawn(|| client.contact(a, decision(first, &["inventory"])));
            server.contact(b, decision(second, &[])).unwrap();
            local.join().unwrap().unwrap();
        });
        assert_eq!(delivered.recv_timeout(wait).unwrap(), 42);
    }
    let peer = a.join("var/lib/getter/peer");
    let blob = peer.join("node-key.sealed");
    let pin = peer.join("node-key.sha256");
    let grants = fs::read(peer.join("grants.json")).unwrap();
    let sealed = fs::read(&blob).unwrap();
    assert!(!a.join("etc/private-keys").exists());
    let backup = execute(a, Request::Backup).unwrap().to_string();
    assert!(!backup.contains("node-key") && !backup.contains("fixture-alias"));
    // Screen lock does not reset UserManager.isUserUnlocked after first unlock.
    let opens = vault.opens.load(SeqCst);
    assert!(matches!(
        pair(server.runtime()),
        (Ok(PairingReply::Paired), Ok(PairingReply::Paired))
    ));
    assert_eq!(delivered.recv_timeout(wait).unwrap(), 42);
    assert!(vault.opens.load(SeqCst) > opens);
    assert_eq!(fs::read(peer.join("grants.json")).unwrap(), grants);
    if !first_use {
        let id = peer.join("node-id");
        let original_id = fs::read(&id).unwrap();
        fs::remove_file(&id).unwrap();
        assert!(matches!(
            pair(server.runtime()),
            (Err(Error::Storage(_)), Err(_))
        ));
        assert!(execute(a, Request::NodeId).is_err());
        assert!(execute(a, Request::Backup).is_err());
        assert!(!id.exists());
        assert_eq!(fs::read(peer.join("grants.json")).unwrap(), grants);
        fs::write(&id, original_id).unwrap();
    }
    server.stop();
    assert!(server
        .runtime()
        .block_on(incoming.accept(source, duplex(8).0, |_| async {}))
        .is_err());
    if first_use {
        client.stop();
        assert!(client.contact(a, connect()).is_err());
        assert!(sockets.try_recv().is_err());
        return;
    }
    let reject = || {
        assert!(matches!(
            client.contact(a, connect()),
            Err(Error::Storage(_))
        ));
        drop(sockets.recv_timeout(wait).unwrap());
    };
    vault.unlocked_since_boot.store(false, SeqCst);
    reject();
    vault.unlocked_since_boot.store(true, SeqCst);
    fs::write(&blob, b"damaged").unwrap();
    reject();
    assert_eq!(fs::read(&blob).unwrap(), b"damaged");
    fs::write(&blob, &sealed).unwrap();
    let saved = fs::read(&pin).unwrap();
    fs::write(&pin, [0; 32]).unwrap();
    reject();
    fs::write(&pin, saved).unwrap();
    fs::remove_file(&vault.alias).unwrap();
    reject();
    assert!(!vault.alias.exists());
    assert_eq!(fs::read(&blob).unwrap(), sealed);
    fs::remove_file(&blob).unwrap();
    reject();
    fs::remove_file(&pin).unwrap();
    reject();
    assert!(!blob.exists() && !pin.exists() && !vault.alias.exists());
    client.stop();
    assert!(client.contact(a, connect()).is_err());
    assert!(sockets.try_recv().is_err());
}
