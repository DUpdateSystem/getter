use super::*;
use getter_operations::local_settings::local_node_key;
use std::{os::unix::fs::DirBuilderExt, process::Command};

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
