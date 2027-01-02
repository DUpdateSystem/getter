use getter_operations::local_settings::{
    execute,
    grants::PeerSession,
    local_node_id,
    pairing::{Decision, Failure, Review, Target},
    Error, Request,
};
use getter_rpc::pairing::{
    Contact, PairingInbox, SavedHandler, SavedPeer, SavedSchedule, OFFLINE_RETRY,
};
use std::{future::pending, time::Duration};
use tokio::{
    sync::oneshot,
    time::{advance, Instant},
};

fn prompt() -> (tempfile::TempDir, Review, Decision) {
    let data = tempfile::tempdir().unwrap();
    let (_, review, answer) = review_at(data.path());
    (data, review, answer)
}

fn session(dir: &std::path::Path) -> PeerSession {
    PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [1; 32],
        "6b7f65f1-d448-44dc-9d14-648efc275752",
        [2; 32],
    )
    .unwrap()
}

fn review_at(dir: &std::path::Path) -> (PeerSession, Review, Decision) {
    let peer = session(dir).with_target(Target::new(None, "pc:7420", None).unwrap());
    let review = peer.review([3; 32]).unwrap();
    let answer = Decision {
        pairing_id: review.id().to_owned(),
        peer_fingerprint: Some("02".repeat(32)),
        permissions: Some(vec![]),
    };
    (peer, review, answer)
}

fn advance_during_callback(duration: Duration) {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    let mut delay = std::pin::pin!(advance(duration));
    let _ = delay.as_mut().poll(&mut Context::from_waker(Waker::noop()));
}

#[test]
fn unpair_closes_only_the_selected_devices_stream_and_pending_recheck() {
    use getter_operations::local_settings::pairing::Action;
    use getter_rpc::pairing::{LocalHost, PairingReply};
    use std::sync::Arc;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let b = "6b7f65f1-d448-44dc-9d14-648efc275752";
    let c = "c0fb2009-0487-41ea-80ec-4d25942611a9";
    let local = local_node_id(dir).unwrap().to_string();
    for (id, key) in [(b, 2), (c, 3)] {
        PeerSession::from_transport(dir, &local, [1; 32], id, [key; 32])
            .unwrap()
            .commit_confirmed(vec!["control".into()])
            .unwrap();
    }
    let (send, mut clients) = tokio::sync::mpsc::unbounded_channel();
    let host = LocalHost::new(
        dir,
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        3.try_into().unwrap(),
        Duration::from_secs(2),
        move |dir, target| {
            let send = send.clone();
            let local = local.clone();
            async move {
                let (id, key) = if target.address == "c:7420" {
                    (c, 3)
                } else {
                    (b, 2)
                };
                let recheck = target.address == "alias:7420";
                let peer = PeerSession::from_transport(&dir, &local, [1; 32], id, [key; 32])?
                    .with_target(target);
                let (stream, client) = duplex(16);
                send.send(client).unwrap();
                if recheck {
                    let (peer, review) = peer.review_connection([4; 32], Some(1), true)?;
                    Ok(Contact::First {
                        review: Box::new(review),
                        channel: [4; 32],
                        deadline: Instant::now() + Duration::from_secs(60),
                        confirm: async move { Ok((stream, Arc::new(peer))) },
                    })
                } else {
                    Ok(Contact::Bound((stream, Arc::new(peer))))
                }
            }
        },
        |mut stream, _| async move {
            while let Ok(byte) = stream.read_u8().await {
                stream.write_u8(byte).await.unwrap();
            }
        },
    );
    let dial = |address| {
        host.contact(
            dir,
            Action::Connect(Target::new(None, address, None).unwrap()),
        )
        .unwrap()
    };
    assert!(matches!(dial("b:7420"), PairingReply::Paired));
    assert!(matches!(dial("c:7420"), PairingReply::Paired));
    let PairingReply::Review(prompt, _) = dial("alias:7420") else {
        panic!()
    };
    let mut b_stream = clients.try_recv().unwrap();
    let mut c_stream = clients.try_recv().unwrap();
    let mut pending = clients.try_recv().unwrap();
    host.runtime().block_on(async {
        b_stream.write_u8(7).await.unwrap();
        assert_eq!(b_stream.read_u8().await.unwrap(), 7);
        let preview = execute(
            dir,
            Request::PeerUnpair {
                peer_id: b.into(),
                base_hash: None,
                confirm: false,
                keep_addresses: false,
            },
        )
        .unwrap();
        execute(
            dir,
            Request::PeerUnpair {
                peer_id: b.into(),
                base_hash: Some(preview["base_hash"].as_str().unwrap().into()),
                confirm: true,
                keep_addresses: true,
            },
        )
        .unwrap();
        // Restore the very same ID/key before the host polls the old streams again.
        session(dir)
            .commit_confirmed(vec!["control".into()])
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(b_stream.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);
            c_stream.write_u8(8).await.unwrap();
            assert_eq!(c_stream.read_u8().await.unwrap(), 8);
        })
        .await
        .expect("unpair must close both B streams without stopping C");
    });
    assert!(host
        .contact(
            dir,
            Action::Decide(Decision {
                pairing_id: prompt.pairing_id,
                peer_fingerprint: Some(prompt.peer_fingerprint),
                permissions: Some(vec![]),
            })
        )
        .is_err());
    assert!(matches!(dial("b:7420"), PairingReply::Paired));
    host.stop();
}

#[test]
fn a_ready_dial_at_the_deadline_cannot_resume_a_binding_or_save_an_address() {
    use getter_operations::local_settings::pairing::Action;
    use getter_rpc::pairing::LocalHost;
    let dir = tempfile::tempdir().unwrap();
    session(dir.path()).commit_confirmed(vec![]).unwrap();
    let before = execute(dir.path(), Request::PeerList { legacy: None }).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let host = LocalHost::new(
        dir.path(),
        runtime,
        1.try_into().unwrap(),
        Duration::ZERO,
        |dir, target| async move {
            let peer = std::sync::Arc::new(session(&dir).with_target(target));
            Ok(Contact::<_, std::future::Pending<_>>::Bound(((), peer)))
        },
        |_, _| std::future::pending(),
    );
    let target = Target::new(None, "late:7420", None).unwrap();
    assert!(matches!(
        host.contact(dir.path(), Action::Connect(target)),
        Err(Error::Pairing(Failure::Unconfirmed))
    ));
    host.stop();
    assert_eq!(
        execute(dir.path(), Request::PeerList { legacy: None }).unwrap(),
        before
    );
}

#[tokio::test(start_paused = true)]
async fn a_local_review_reserves_one_slot_before_the_stream_owner_runs() {
    let inbox = PairingInbox::new(1);
    let deadline = Instant::now() + Duration::from_secs(1);
    let (_dir, review, answer) = prompt();
    let pending = inbox.begin(review, [3; 32], deadline).unwrap();
    assert_eq!(pending.prompt().pairing_id, answer.pairing_id);
    let (_extra_dir, extra, _) = prompt();
    assert!(inbox.begin(extra, [3; 32], deadline).is_err());
    drop(pending);
    assert!(inbox.submit(answer).await.is_err());

    let (_dir, review, answer) = prompt();
    let pending = inbox.begin(review, [3; 32], deadline).unwrap();
    let owner = pending.finish(async { Ok(42) }, |_, _| Ok(()));
    let (submitted, admitted) = tokio::join!(biased; inbox.submit(answer), owner);
    submitted.unwrap();
    assert_eq!(admitted.unwrap(), 42);
    let (_late_dir, review, late) = prompt();
    let parked = inbox.begin(review, [3; 32], deadline).unwrap();
    advance(Duration::from_secs(1)).await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), inbox.submit(late)).await,
        Ok(Err(Error::Pairing(Failure::Unconfirmed)))
    ));
    drop(parked);
    let (_extra_dir, extra, _) = prompt();
    assert!(inbox.begin(extra, [3; 32], deadline).is_err());
}

#[tokio::test(start_paused = true)]
async fn a_queued_decision_cannot_start_confirmation_at_the_deadline() {
    let inbox = PairingInbox::new(1);
    let (_dir, review, answer) = prompt();
    let budget = Duration::from_micros(100);
    let owner = inbox
        .begin(review, [3; 32], Instant::now() + budget)
        .unwrap();
    let submitted = inbox.submit(answer);
    tokio::pin!(submitted);
    // Queue the decision before the stream owner first runs.
    tokio::select! {
        biased;
        early = &mut submitted => panic!("premature reply: {early:?}"),
        _ = std::future::ready(()) => (),
    }
    advance(budget).await;
    let admitted = owner
        .finish(
            async { panic!("expired confirmation polled") },
            |_: &(), _| panic!("expired grant committed"),
        )
        .await;
    for result in [admitted, submitted.await] {
        assert!(matches!(result, Err(Error::Pairing(Failure::Unconfirmed))));
    }
}

#[tokio::test(start_paused = true)]
async fn an_accepted_grant_cannot_be_reported_as_expired_after_the_write() {
    let data = tempfile::tempdir().unwrap();
    let (peer, review, answer) = review_at(data.path());
    let inbox = PairingInbox::new(1);
    let deadline = Instant::now() + Duration::from_secs(1);
    let finish = inbox.resolve(
        review,
        [3; 32],
        deadline,
        |_, _| Ok(true),
        async { Ok(()) },
        |_, permissions| {
            assert!(Instant::now() < deadline);
            peer.commit_confirmed(permissions)?;
            advance_during_callback(Duration::from_secs(2));
            Ok(())
        },
    );
    let (owner, operator) = tokio::join!(biased; finish, inbox.submit(answer));
    assert!(Instant::now() >= deadline);
    assert_eq!(peer.revision().unwrap(), Some(1));
    assert!(
        owner.is_ok() && operator.is_ok(),
        "published grant: {owner:?} / {operator:?}"
    );
    assert_eq!(session(data.path()).revision().unwrap(), Some(1));
}

#[tokio::test(start_paused = true)]
async fn an_accepted_write_error_is_not_success_or_expiry() {
    let inbox = PairingInbox::new(1);
    let (_dir, review, answer) = prompt();
    let finish = inbox.resolve(
        review,
        [3; 32],
        Instant::now() + Duration::from_secs(1),
        |_, _| Ok(true),
        async { Ok(()) },
        |_, _| {
            advance_during_callback(Duration::from_secs(2));
            Err(Error::Storage("write failed".into()))
        },
    );
    let (owner, operator) = tokio::join!(biased; finish, inbox.submit(answer));
    for result in [owner, operator] {
        assert!(matches!(result, Err(Error::Storage(msg)) if msg == "write failed"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_confirmation_ready_after_its_deadline_cannot_finish() {
    let inbox = PairingInbox::new(1);
    let data = tempfile::tempdir().unwrap();
    let (peer, review, answer) = review_at(data.path());
    let (sent, ack) = oneshot::channel();
    // Sleep rounds up to a millisecond tick. The exact deadline is earlier.
    let deadline = Instant::now() + Duration::from_micros(100);
    let (started, waiting) = oneshot::channel();
    let finish = inbox.resolve(
        review,
        [3; 32],
        deadline,
        |_, _| Ok(true),
        async {
            started.send(()).unwrap();
            ack.await.unwrap();
            Ok(())
        },
        |_, permissions| peer.commit_confirmed(permissions).map(|_| ()),
    );
    let run = async { tokio::join!(biased; finish, inbox.submit(answer)) };
    tokio::pin!(run);
    tokio::select! { _ = &mut run => panic!("ACK not sent"), ready = waiting => ready.unwrap() }
    advance(Duration::from_micros(200)).await;
    sent.send(()).unwrap();
    let (owner, operator) = run.await;
    for result in [owner, operator] {
        assert!(
            matches!(result, Err(Error::Pairing(Failure::Unconfirmed))),
            "late ACK: {result:?}"
        );
    }
    assert_eq!(session(data.path()).revision().unwrap(), None);
}

#[tokio::test(start_paused = true)]
async fn an_expired_bound_dial_does_not_consume_a_pending_duplicate() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (peer, _, _) = review_at(dir);
    peer.commit_confirmed(vec![]).unwrap();
    let saved = execute(
        dir,
        Request::PeerSave {
            key: None,
            name: None,
            address: "pc:7420".into(),
            permissions: None,
            force: true,
        },
    )
    .unwrap();
    let key = saved["peers"][0]["key"].as_str().unwrap();
    let inbox = PairingInbox::new(1);
    let mut attempts = 0;
    let dial = inbox.connect_saved(
        dir,
        key,
        Duration::from_secs(1),
        |target| {
            attempts += 1;
            let attempt = attempts;
            async move {
                let peer = session(dir).with_target(target);
                if attempt == 1 {
                    advance_during_callback(Duration::from_secs(2));
                }
                Ok(Contact::<_, std::future::Ready<_>>::Bound(peer))
            }
        },
        |_, _| panic!("bound dial prompted"),
        |peer, permissions| {
            assert!(permissions.is_none());
            peer.admit_saved(permissions)
        },
    );
    tokio::pin!(dial);
    assert!(
        tokio::time::timeout(OFFLINE_RETRY + Duration::from_secs(5), &mut dial)
            .await
            .is_err()
    );
    assert!(
        Target::saved(dir, key).is_ok(),
        "expired dial consumed the pending key"
    );
    let admitted = tokio::time::timeout(OFFLINE_RETRY, dial)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(admitted.revision().unwrap(), Some(1));
    assert!(
        Target::saved(dir, key).is_err(),
        "timely reconnect did not merge the duplicate"
    );
}

#[tokio::test(start_paused = true)]
async fn manual_addresses_share_one_owner_but_an_unverified_hint_is_separate() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (peer, _, _) = review_at(dir);
    peer.commit_confirmed(vec![]).unwrap();
    for address in ["lan:7420", "usb:7420"] {
        session(dir)
            .with_target(Target::new(None, address, None).unwrap())
            .resume_bound()
            .unwrap();
    }
    let list = execute(dir, Request::PeerList { legacy: None }).unwrap();
    let manual = &list["peers"][0]["manual"];
    let first = manual[0]["key"].as_str().unwrap();
    let second = manual[1]["key"].as_str().unwrap();
    let inbox = PairingInbox::new(2);
    let mut owner = inbox.watch_saved(dir, first).unwrap();
    assert!(inbox.watch_saved(dir, second).is_err());
    let saved = execute(
        dir,
        Request::PeerSave {
            key: None,
            name: None,
            address: "pc:7420".into(),
            permissions: None,
            force: true,
        },
    )
    .unwrap();
    let pending = saved["peers"][0]["key"].as_str().unwrap();
    assert!(inbox.watch_saved(dir, pending).is_ok());

    let mut attempts = Vec::new();
    let result = loop {
        let turn = owner
            .run_turn(
                Duration::from_secs(5),
                |target| {
                    attempts.push(target.address.clone());
                    std::future::ready(match attempts.len() {
                        1 => Err(Failure::Unreachable.into()),
                        2 => {
                            execute(dir, Request::PeerRemove { key: first.into() }).unwrap();
                            Err(Failure::Unreachable.into())
                        }
                        _ => Ok(Contact::<_, std::future::Ready<_>>::Bound(
                            session(dir).with_target(target),
                        )),
                    })
                },
                |_, _| panic!("unexpected prompt"),
                PeerSession::admit_saved,
                |_, _| {
                    assert!(inbox.watch_saved(dir, second).is_err());
                    std::future::ready(Err(Failure::Cancelled.into()))
                },
            )
            .await;
        let Ok(Some(schedule)) = turn else { break turn };
        assert!(inbox.watch_saved(dir, second).is_ok());
        owner = inbox.watch_scheduled(dir, schedule).unwrap();
    };
    assert!(matches!(result, Err(Error::Pairing(Failure::Cancelled))));
    assert_eq!(attempts, ["pc:7420", "lan:7420", "usb:7420"]);
    assert!(inbox.watch_saved(dir, second).is_ok());
}

fn duplicate_keys(dir: &std::path::Path) -> (String, String) {
    let (peer, _, _) = review_at(dir);
    peer.commit_confirmed(vec![]).unwrap();
    let saved = execute(
        dir,
        Request::PeerSave {
            key: None,
            name: None,
            address: "pc:7420".into(),
            permissions: None,
            force: true,
        },
    )
    .unwrap();
    let duplicate = saved["peers"][0]["key"].as_str().unwrap();
    let original = saved["peers"][1]["key"].as_str().unwrap();
    (original.into(), duplicate.into())
}

#[tokio::test(start_paused = true)]
async fn a_retired_one_shot_cannot_hand_off_a_second_stream() {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (original, duplicate) = duplicate_keys(dir);
    let inbox = PairingInbox::new(2);
    let online = std::cell::Cell::new(false);
    let replacement = inbox.watch_saved(dir, &duplicate).unwrap().run(
        Duration::from_secs(5),
        |target| {
            std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(
                session(dir).with_target(target),
            )))
        },
        |_, _| panic!("a known binding must not prompt"),
        PeerSession::admit_saved,
        |_| {
            online.set(true);
            pending()
        },
    );
    tokio::pin!(replacement);
    let mut poll = || {
        assert!(replacement
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending())
    };
    poll(); // Both owners will be due at the same instant.
    let result = inbox
        .connect_saved(
            dir,
            &original,
            Duration::from_secs(5),
            |target| {
                // Take over after select! checked retirement, but before this dial returns.
                poll();
                assert!(online.get());
                std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(
                    session(dir).with_target(target),
                )))
            },
            |_, _| panic!("a known binding must not prompt"),
            PeerSession::admit_saved,
        )
        .await;
    assert!(matches!(result, Err(Error::Pairing(Failure::Unconfirmed))));
    assert!(inbox.watch_saved(dir, &original).is_err());
}

#[tokio::test(start_paused = true)]
async fn merging_a_duplicate_seed_keeps_the_verified_stream_and_the_next_retry() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (original, duplicate) = duplicate_keys(dir);
    let (original, duplicate) = (original.as_str(), duplicate.as_str());
    let inbox = PairingInbox::new(2);
    let mut connects = 0;
    let result = inbox
        .watch_saved(dir, duplicate)
        .unwrap()
        .run(
            Duration::from_secs(5),
            |target| {
                assert_eq!(target.address, "pc:7420");
                std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(
                    session(dir).with_target(target),
                )))
            },
            |_, _| panic!("known binding must not prompt"),
            PeerSession::admit_saved,
            |_| {
                connects += 1;
                assert!(Target::saved(dir, duplicate).is_err());
                assert!(inbox.watch_saved(dir, original).is_err());
                std::future::ready(if connects == 1 {
                    Ok(())
                } else {
                    Err(Failure::Cancelled.into())
                })
            },
        )
        .await;
    assert_eq!(connects, 2);
    assert!(matches!(result, Err(Error::Pairing(Failure::Cancelled))));
    assert!(inbox.watch_saved(dir, original).is_ok());
}

async fn hold(inbox: &PairingInbox, dir: &std::path::Path, key: &str) -> Result<(), Error> {
    inbox
        .watch_saved(dir, key)?
        .run(
            Duration::from_secs(5),
            |target| {
                std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(
                    session(dir).with_target(target),
                )))
            },
            |_, _| panic!("a known binding must not prompt"),
            PeerSession::admit_saved,
            |_| pending(),
        )
        .await
}

#[tokio::test(start_paused = true)]
async fn a_failed_turn_cannot_requeue_a_displaced_waiter() {
    use std::{
        future::Future,
        task::{Context, Waker},
    };
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (original, duplicate) = duplicate_keys(dir);
    let inbox = PairingInbox::new(2);
    let replacement = hold(&inbox, dir, &duplicate);
    tokio::pin!(replacement);
    let mut poll = || {
        assert!(replacement
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending())
    };
    poll();
    let retry = inbox
        .watch_saved(dir, &original)
        .unwrap()
        .run_turn(
            Duration::from_secs(5),
            |_| {
                poll();
                assert!(Target::saved(dir, &duplicate).is_err());
                std::future::ready(Err::<Contact<PeerSession, std::future::Ready<_>>, _>(
                    Failure::Unreachable.into(),
                ))
            },
            |_, _| panic!("failed dial"),
            PeerSession::admit_saved,
            |_, _| pending(),
        )
        .await
        .unwrap();
    assert!(retry.is_none(), "retired owner requeued");
    assert!(inbox.watch_saved(dir, &original).is_err());
}

#[tokio::test(start_paused = true)]
async fn a_pending_one_shot_must_check_the_binding_before_handoff() {
    for online in [true, false] {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path();
        let (original, duplicate) = duplicate_keys(dir);
        let inbox = PairingInbox::new(2);
        let old = hold(&inbox, dir, &original);
        tokio::pin!(old);
        let one = Duration::from_secs(1);
        let wait = if online { OFFLINE_RETRY + one } else { one };
        assert!(tokio::time::timeout(wait, &mut old).await.is_err());
        let result = inbox
            .connect_saved(
                dir,
                &duplicate,
                Duration::from_secs(5),
                |target| {
                    std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(
                        session(dir).with_target(target),
                    )))
                },
                |_, _| panic!("a known binding must not prompt"),
                PeerSession::admit_saved,
            )
            .await;
        assert!(Target::saved(dir, &duplicate).is_err());
        let prior = tokio::time::timeout(Duration::ZERO, &mut old).await;
        if online {
            assert!(matches!(result, Err(Error::Pairing(Failure::Unconfirmed))));
            assert!(prior.is_err());
            assert!(inbox.watch_saved(dir, &original).is_err());
        } else {
            assert!(result.is_ok());
            assert!(matches!(prior, Ok(Ok(()))));
            assert!(inbox.watch_saved(dir, &original).is_ok());
        }
    }
}

#[test]
fn a_late_admission_cannot_retire_a_newer_round_or_a_live_same_round() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (original, _) = duplicate_keys(dir);
    let saved = || session(dir).with_target(Target::saved(dir, &original).unwrap());
    let late = saved().admit_saved(None).unwrap();
    let (recheck, _) = saved().review_connection([4; 32], Some(1), true).unwrap();
    let online = recheck.admit_saved(Some(vec![])).unwrap();
    assert!(online.supersedes(&late));
    assert!(!late.supersedes(&online));
    saved()
        .replace_permissions(2, vec!["inventory".into()])
        .unwrap();
    let edited = saved().admit_saved(None).unwrap();
    assert!(!edited.supersedes(&online));
}

#[tokio::test(start_paused = true)]
async fn unpair_retires_an_online_saved_owner_even_if_the_address_is_kept() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let (key, _) = duplicate_keys(dir);
    let inbox = PairingInbox::new(1);
    let old = hold(&inbox, dir, &key);
    tokio::pin!(old);
    assert!(
        tokio::time::timeout(OFFLINE_RETRY + Duration::from_secs(1), &mut old)
            .await
            .is_err()
    );
    unpair_b(dir);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), &mut old).await,
        Ok(Ok(()))
    ));
    assert!(inbox.watch_saved(dir, &key).unwrap().binding().is_none());
}

fn unpair_b(dir: &std::path::Path) {
    let id = "6b7f65f1-d448-44dc-9d14-648efc275752";
    let review = execute(
        dir,
        Request::PeerUnpair {
            peer_id: id.into(),
            base_hash: None,
            confirm: false,
            keep_addresses: false,
        },
    )
    .unwrap();
    execute(
        dir,
        Request::PeerUnpair {
            peer_id: id.into(),
            base_hash: Some(review["base_hash"].as_str().unwrap().into()),
            confirm: true,
            keep_addresses: true,
        },
    )
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn unpair_between_admission_and_handoff_never_starts_the_old_stream() {
    for (once, damaged) in [(false, false), (true, false), (false, true), (true, true)] {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path();
        let (_, pending_key) = duplicate_keys(dir);
        let inbox = PairingInbox::new(1);
        let limit = Duration::from_secs(5);
        let dial = |target| {
            std::future::ready(Ok(Contact::<_, std::future::Ready<_>>::Bound(
                session(dir).with_target(target),
            )))
        };
        let admit = |peer: &PeerSession, selection| {
            let admitted = peer.admit_saved(selection)?;
            unpair_b(dir);
            if damaged {
                std::fs::write(dir.join("var/lib/getter/peer/grants.json"), b"{").unwrap();
            } else {
                session(dir).commit_confirmed(vec![])?;
                unpair_b(dir);
                session(dir).commit_confirmed(vec!["inventory".into()])?;
            }
            Ok(admitted)
        };
        if once {
            let result = inbox
                .connect_saved(
                    dir,
                    &pending_key,
                    limit,
                    dial,
                    |_, _| panic!("already paired"),
                    admit,
                )
                .await;
            assert!(
                matches!(result, Err(Error::Pairing(Failure::Unconfirmed))),
                "one-shot returned a revoked stream"
            );
        } else {
            let result = inbox
                .watch_saved(dir, &pending_key)
                .unwrap()
                .run_turn(
                    limit,
                    dial,
                    |_, _| panic!("already paired"),
                    admit,
                    |_, _| -> std::future::Pending<Result<(), Error>> {
                        panic!("a revoked stream reached online")
                    },
                )
                .await
                .unwrap();
            assert!(result.is_none());
        }
        if !damaged {
            assert!(session(dir).allows("inventory").unwrap());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_rechecked_alias_retires_the_online_stream_from_the_previous_round() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (original, duplicate) = duplicate_keys(dir);
    let inbox = PairingInbox::new(2);
    let old = hold(&inbox, dir, &original);
    tokio::pin!(old);
    assert!(
        tokio::time::timeout(OFFLINE_RETRY + Duration::from_secs(1), &mut old)
            .await
            .is_err()
    );
    let (send, mut answers) = tokio::sync::mpsc::channel(1);
    let admitted = std::cell::Cell::new(false);
    let busy = std::cell::RefCell::new(None);
    let replacement = inbox.watch_saved(dir, &duplicate).unwrap().run_turn(
        Duration::from_secs(5),
        |target| {
            let (peer, review) = session(dir)
                .with_target(target)
                .review_connection([8; 32], Some(1), true)
                .unwrap();
            std::future::ready(Ok(Contact::First {
                review: Box::new(review),
                channel: [8; 32],
                deadline: Instant::now() + Duration::from_secs(10),
                confirm: std::future::ready(Ok(peer)),
            }))
        },
        |review, _| {
            send.try_send(Decision {
                pairing_id: review.id().to_owned(),
                peer_fingerprint: Some(review.prompt().peer_fingerprint.clone()),
                permissions: Some(vec!["inventory".into()]),
            })
            .unwrap();
            Ok(true)
        },
        |peer, permissions| {
            let admitted = peer.admit_saved(permissions)?;
            // An unrelated local edit takes the identity lock immediately after commit.
            busy.replace(Some(
                getter_storage::text_state::ConfigLock::acquire(
                    dir.join("var/lib/getter/peer/.identity.lock"),
                )
                .unwrap(),
            ));
            Ok(admitted)
        },
        |peer, _| {
            drop(busy.take());
            assert!(peer.allows("inventory").unwrap());
            admitted.set(true);
            pending()
        },
    );
    tokio::pin!(replacement);
    let decision = async { inbox.submit(answers.recv().await.unwrap()).await.unwrap() };
    tokio::select! {
        biased;
        _ = decision => (),
        result = &mut replacement => panic!("newly confirmed stream was discarded: {}", result.is_ok()),
    }
    assert!(admitted.get());
    assert!(matches!(
        tokio::time::timeout(Duration::ZERO, &mut old).await,
        Ok(Ok(()))
    ));
    assert!(inbox.watch_saved(dir, &original).is_err());
}

#[tokio::test(start_paused = true)]
async fn a_verified_duplicate_replaces_a_waiter_but_not_a_live_owner() {
    for online in [false, true] {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path();
        let (original, duplicate) = duplicate_keys(dir);
        let inbox = PairingInbox::new(3);
        let old = hold(&inbox, dir, &original);
        let new = hold(&inbox, dir, &duplicate);
        tokio::pin!(old, new);
        let one = Duration::from_secs(1);
        let wait = if online { OFFLINE_RETRY + one } else { one };
        assert!(tokio::time::timeout(wait, &mut old).await.is_err());
        let result = tokio::time::timeout(OFFLINE_RETRY + one, &mut new).await;
        assert!(Target::saved(dir, &duplicate).is_err());
        let prior = tokio::time::timeout(Duration::ZERO, &mut old).await;
        if online {
            assert!(matches!(result, Ok(Ok(()))) && prior.is_err());
        } else {
            assert!(result.is_err() && matches!(prior, Ok(Ok(()))));
        }
        assert!(inbox.watch_saved(dir, &original).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn requeuing_an_unanswered_review_waits_for_unreachable_or_a_new_edit() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let list = execute(
        dir,
        Request::PeerSave {
            key: None,
            name: None,
            address: "pc:7420".into(),
            permissions: None,
            force: true,
        },
    )
    .unwrap();
    let key = list["peers"][0]["key"].as_str().unwrap();
    let inbox = PairingInbox::new(1);
    let mut owner = inbox.watch_saved(dir, key).unwrap();
    let mut prompts = 0;
    for (reachable, retained, count) in [
        (true, false, 1),
        (true, false, 1),
        (false, false, 1),
        (true, false, 2),
        (true, true, 3),
        (true, false, 3),
    ] {
        if retained {
            session(dir)
                .with_target(Target::pending(dir, key).unwrap())
                .commit_confirmed(vec![])
                .unwrap();
            unpair_b(dir);
        }
        let schedule = owner
            .run_turn(
                Duration::from_secs(5),
                |target| {
                    std::future::ready(if reachable {
                        let peer = session(dir).with_target(target);
                        Ok(Contact::<PeerSession, _>::First {
                            review: Box::new(peer.review([3; 32]).unwrap()),
                            channel: [3; 32],
                            deadline: Instant::now() + Duration::from_secs(1),
                            confirm: pending(),
                        })
                    } else {
                        Err(Failure::Unreachable.into())
                    })
                },
                |_, _| {
                    prompts += 1;
                    Ok(true)
                },
                PeerSession::admit_saved,
                |_, _| async { panic!("no local decision") },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(prompts, count);
        assert_eq!(schedule.due(), Instant::now() + OFFLINE_RETRY);
        owner = inbox.watch_scheduled(dir, schedule).unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_live_queue_preserves_unanswered_reviews_and_terminal_errors_across_refreshes() {
    use std::sync::Arc;
    use tokio::{sync::mpsc, time::timeout};

    #[derive(Clone)]
    struct Probe(Arc<tempfile::TempDir>, mpsc::Sender<String>);
    impl SavedHandler for Probe {
        async fn serve(&mut self, peer: SavedPeer<'_>) -> Result<Option<SavedSchedule>, Error> {
            let mut lock = None;
            peer.run_turn(
                Duration::from_secs(5),
                |target| {
                    let fail_write = target.address == "pc:2";
                    self.1.try_send(target.address.clone()).unwrap();
                    let peer = session(self.0.path()).with_target(target);
                    if peer.revision().unwrap().is_some() {
                        return std::future::ready(Ok(Contact::Bound((peer, false))));
                    }
                    std::future::ready(Ok(Contact::First {
                        review: Box::new(peer.review([3; 32]).unwrap()),
                        channel: [3; 32],
                        deadline: Instant::now() + Duration::from_secs(2),
                        confirm: std::future::ready(Ok((peer, fail_write))),
                    }))
                },
                |review, _| {
                    self.1.try_send(review.id().into()).unwrap();
                    Ok(true)
                },
                |(peer, fail), permissions| {
                    if *fail {
                        return Err(Error::Storage("write failed".into()));
                    }
                    let resumed = permissions.is_none();
                    let binding = peer.admit_saved(permissions)?;
                    if resumed {
                        lock = Some(
                            std::fs::File::open(
                                self.0.path().join("var/lib/getter/peer/.identity.lock"),
                            )
                            .unwrap(),
                        );
                        lock.as_ref().unwrap().try_lock().unwrap();
                    }
                    Ok(binding)
                },
                |_, _| async { Err(Error::Storage("session stopped".into())) },
            )
            .await
        }

        fn stopped(self, error: Error) {
            assert!(matches!(error, Error::Storage(_)));
            self.1.try_send("stopped".into()).unwrap();
        }
    }

    let data = Arc::new(tempfile::tempdir().unwrap());
    let save = |key, address: &str| {
        execute(
            data.path(),
            Request::PeerSave {
                key,
                name: None,
                address: address.into(),
                permissions: None,
                force: true,
            },
        )
        .unwrap()
    };
    let list = save(None, "pc:1");
    let key = list["peers"][0]["key"].as_str().unwrap();
    let inbox = Arc::new(PairingInbox::new(1));
    let (tx, mut rx) = mpsc::channel(4);
    let probe = Probe(data.clone(), tx);
    let queue = inbox
        .saved_queue(data.path(), |_| probe.clone())
        .await
        .unwrap();
    let worker = tokio::spawn(queue.run_watching(move |_| probe.clone(), |e| panic!("{e}")));
    let check = async {
        assert_eq!(rx.recv().await.unwrap(), "pc:1");
        let first = rx.recv().await.unwrap();
        let prompted = Instant::now();
        assert_eq!(rx.recv().await.unwrap(), "pc:1");
        assert_eq!(
            Instant::now() - prompted,
            OFFLINE_RETRY + Duration::from_secs(2)
        );
        assert!(
            rx.try_recv().is_err(),
            "refresh repeated the unanswered review"
        );
        save(Some(key.into()), "pc:2");
        assert_eq!(rx.recv().await.unwrap(), "pc:2");
        let pairing_id = rx.recv().await.unwrap();
        assert_ne!(pairing_id, first);
        let decision = Decision {
            pairing_id,
            peer_fingerprint: Some("02".repeat(32)),
            permissions: Some(vec![]),
        };
        assert!(matches!(
            inbox.submit(decision).await,
            Err(Error::Storage(_))
        ));
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        assert!(timeout(OFFLINE_RETRY * 2, rx.recv()).await.is_err());
        assert_eq!(session(data.path()).revision().unwrap(), None);
        save(Some(key.into()), "pc:3");
        assert_eq!(rx.recv().await.unwrap(), "pc:3");
        inbox
            .submit(Decision {
                pairing_id: rx.recv().await.unwrap(),
                peer_fingerprint: Some("02".repeat(32)),
                permissions: Some(vec![]),
            })
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        assert_eq!(session(data.path()).revision().unwrap(), Some(1));
        assert!(
            timeout(OFFLINE_RETRY * 2, rx.recv()).await.is_err(),
            "promotion revived a stopped session"
        );
        // The alias disappears when admitted. Its error must still stop the binding.
        save(None, "pc:3");
        assert_eq!(rx.recv().await.unwrap(), "pc:3");
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        assert!(
            timeout(OFFLINE_RETRY * 2, rx.recv()).await.is_err(),
            "alias merge revived a stopped session"
        );
        save(None, "pc:3");
        assert_eq!(rx.recv().await.unwrap(), "pc:3");
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        save(Some(key.into()), "pc:4");
        assert_eq!(
            timeout(OFFLINE_RETRY + Duration::from_secs(1), rx.recv())
                .await
                .expect("edit after alias merge was lost")
                .unwrap(),
            "pc:4"
        );
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        assert!(timeout(OFFLINE_RETRY * 2, rx.recv()).await.is_err());
    };
    timeout(OFFLINE_RETRY * 16, check).await.unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert!(inbox.watch_saved(data.path(), key).is_ok());
}

struct StoppingHost {
    dir: std::path::PathBuf,
    events: tokio::sync::mpsc::Sender<String>,
    release: Option<oneshot::Receiver<()>>,
    retry: bool,
}

impl SavedHandler for StoppingHost {
    async fn serve(&mut self, peer: SavedPeer<'_>) -> Result<Option<SavedSchedule>, Error> {
        let result = peer
            .run_turn(
                Duration::from_secs(1),
                |target| {
                    self.events.try_send(target.address.clone()).unwrap();
                    let policy = session(&self.dir).with_target(target);
                    std::future::ready(if policy.revision().unwrap().is_some() {
                        Ok(Contact::<_, std::future::Ready<_>>::Bound(policy))
                    } else {
                        Err(Failure::Unreachable.into())
                    })
                },
                |_, _| panic!("bound peer prompted"),
                PeerSession::admit_saved,
                |_, _| async {
                    if self.retry {
                        Ok(())
                    } else {
                        Err(Failure::Cancelled.into())
                    }
                },
            )
            .await;
        if let Some(release) = self.release.take() {
            // The owner slot is free, but the queue has not collected this result.
            self.events.try_send("released".into()).unwrap();
            release.await.unwrap();
        }
        result
    }
    fn stopped(self, error: Error) {
        assert!(matches!(error, Error::Pairing(Failure::Cancelled)));
        self.events.try_send("stopped".into()).unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_stop_cannot_replace_the_merged_alias_stop() {
    check_late_result(false).await;
    check_late_result(true).await;
}

async fn check_late_result(retry: bool) {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    review_at(dir).0.commit_confirmed(vec![]).unwrap();
    let list = execute(dir, Request::PeerList { legacy: None }).unwrap();
    let key = list["peers"][0]["key"].as_str().unwrap();
    let inbox = std::sync::Arc::new(PairingInbox::new(2));
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let (release, wait) = oneshot::channel();
    let mut wait = Some(wait);
    let queue = inbox
        .saved_queue(dir, |_| StoppingHost {
            dir: dir.into(),
            events: tx.clone(),
            release: wait.take(),
            retry,
        })
        .await
        .unwrap();
    let path = dir.to_owned();
    let worker = tokio::spawn(queue.run_watching(
        move |_| StoppingHost {
            dir: path.clone(),
            events: tx.clone(),
            release: None,
            retry: false,
        },
        |e| panic!("{e}"),
    ));
    let check = async {
        assert_eq!(rx.recv().await.unwrap(), "pc:7420");
        assert_eq!(rx.recv().await.unwrap(), "released");
        for key in [Some(key.into()), None] {
            execute(
                dir,
                Request::PeerSave {
                    key,
                    address: "pc:2".into(),
                    name: None,
                    permissions: None,
                    force: true,
                },
            )
            .unwrap();
        }
        assert_eq!(rx.recv().await.unwrap(), "pc:2");
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        tokio::task::yield_now().await;
        if retry {
            // Let a refresh collect the winning stop before the old retry arrives.
            tokio::time::sleep(OFFLINE_RETRY + Duration::from_secs(1)).await;
        }
        release.send(()).unwrap();
        if !retry {
            assert_eq!(rx.recv().await.unwrap(), "stopped");
        }
        assert!(
            tokio::time::timeout(OFFLINE_RETRY * 2, rx.recv())
                .await
                .is_err(),
            "late completion revived the merged alias"
        );
        execute(
            dir,
            Request::PeerSave {
                key: Some(key.into()),
                address: "pc:3".into(),
                name: None,
                permissions: None,
                force: true,
            },
        )
        .unwrap();
        assert_eq!(rx.recv().await.unwrap(), "pc:3");
        assert_eq!(rx.recv().await.unwrap(), "stopped");
    };
    tokio::time::timeout(OFFLINE_RETRY * 7, check)
        .await
        .unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn a_second_alias_cannot_restore_the_first_turn_pending_reservation() {
    use tokio::{sync::mpsc, time::timeout};
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    // Initially paired with no manual address. K is first admitted as a new hint.
    session(dir).commit_confirmed(vec![]).unwrap();
    let save = |key, address: &str| {
        execute(
            dir,
            Request::PeerSave {
                key,
                name: None,
                address: address.into(),
                permissions: None,
                force: true,
            },
        )
        .unwrap()
    };
    let added = save(None, "pc:1");
    let key = added["peers"][0]["key"].as_str().unwrap();
    let inbox = std::sync::Arc::new(PairingInbox::new(2));
    let (tx, mut rx) = mpsc::channel(8);
    let (release, wait) = oneshot::channel();
    let mut wait = Some(wait);
    let queue = inbox
        .saved_queue(dir, |_| StoppingHost {
            dir: dir.into(),
            events: tx.clone(),
            release: wait.take(),
            retry: false,
        })
        .await
        .unwrap();
    let path = dir.to_owned();
    let worker = tokio::spawn(queue.run_watching(
        move |key| {
            tx.try_send(key.into()).unwrap();
            StoppingHost {
                dir: path.clone(),
                events: tx.clone(),
                release: None,
                retry: false,
            }
        },
        |e| panic!("{e}"),
    ));
    let check = async {
        assert_eq!(rx.recv().await.unwrap(), "pc:1");
        assert_eq!(rx.recv().await.unwrap(), "released");
        let alias = save(None, "pc:1");
        assert_eq!(rx.recv().await.unwrap(), alias["peers"][0]["key"]);
        assert_eq!(rx.recv().await.unwrap(), "pc:1");
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        execute(
            dir,
            Request::SetNodeId {
                node_id: "db041104-5c80-450b-bcc9-c76814beae68".into(),
                confirm: true,
            },
        )
        .unwrap();
        save(Some(key.into()), "pc:2");
        assert_eq!(
            timeout(OFFLINE_RETRY + Duration::from_secs(1), rx.recv())
                .await
                .expect("second alias hid the first key")
                .unwrap(),
            key
        );
        assert_eq!(rx.recv().await.unwrap(), "pc:2");
        release.send(()).unwrap();
    };
    timeout(OFFLINE_RETRY * 5, check).await.unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn a_change_to_an_alternate_before_selection_cannot_revive_a_terminal_turn() {
    use std::sync::Arc;
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    review_at(dir).0.commit_confirmed(vec![]).unwrap();
    session(dir)
        .with_target(Target::new(None, "lan:1", None).unwrap())
        .resume_bound()
        .unwrap();
    let list = execute(dir, Request::PeerList { legacy: None }).unwrap();
    let alternate = list["peers"][0]["manual"][1]["key"].as_str().unwrap();
    let edit = |address: &str| {
        execute(
            dir,
            Request::PeerSave {
                key: Some(alternate.into()),
                address: address.into(),
                name: None,
                permissions: None,
                force: true,
            },
        )
        .unwrap()
    };
    let inbox = Arc::new(PairingInbox::new(1));
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let path = dir.to_owned();
    let factory = move |_: &str| StoppingHost {
        dir: path.clone(),
        events: tx.clone(),
        release: None,
        retry: false,
    };
    let queue = inbox.saved_queue(dir, factory.clone()).await.unwrap();
    advance(OFFLINE_RETRY / 2).await;
    edit("lan:2");
    let worker = tokio::spawn(queue.run_watching(factory, |e| panic!("{e}")));
    let check = async {
        assert_eq!(rx.recv().await.unwrap(), "pc:7420");
        assert_eq!(rx.recv().await.unwrap(), "stopped");
        assert!(
            tokio::time::timeout(OFFLINE_RETRY * 2, rx.recv())
                .await
                .is_err(),
            "pre-dial alternate edit revived a stopped group"
        );
        edit("lan:3");
        assert_eq!(rx.recv().await.unwrap(), "pc:7420");
        assert_eq!(rx.recv().await.unwrap(), "stopped");
    };
    tokio::time::timeout(OFFLINE_RETRY * 5, check)
        .await
        .unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn a_refresh_follows_the_owner_across_promotion_and_local_id_change() {
    use getter_operations::local_settings::grants::SavedBinding;
    use tokio::{sync::mpsc, time::timeout};

    struct Host {
        admission: Option<oneshot::Receiver<SavedBinding>>,
        events: mpsc::Sender<String>,
    }
    impl SavedHandler for Host {
        async fn serve(&mut self, peer: SavedPeer<'_>) -> Result<Option<SavedSchedule>, Error> {
            let mut admission = self.admission.take();
            peer.run_turn(
                OFFLINE_RETRY * 3,
                |target| {
                    self.events.try_send(target.address).unwrap();
                    let result = admission.take();
                    async move {
                        let Some(result) = result else {
                            return Err(Failure::Unreachable.into());
                        };
                        Ok(Contact::<_, std::future::Ready<_>>::Bound(
                            result.await.unwrap(),
                        ))
                    }
                },
                |_, _| panic!("unexpected prompt"),
                |binding, _| Ok(binding.clone()),
                |_, _| {
                    self.events.try_send("online".into()).unwrap();
                    pending()
                },
            )
            .await
        }
        fn stopped(self, error: Error) {
            panic!("unexpected stop: {error}")
        }
    }

    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let save = |key, address: &str| {
        execute(
            dir,
            Request::PeerSave {
                key,
                name: None,
                address: address.into(),
                permissions: None,
                force: true,
            },
        )
        .unwrap()
    };
    let list = save(None, "pc:1");
    let key = list["peers"][0]["key"].as_str().unwrap();
    let inbox = std::sync::Arc::new(PairingInbox::new(2));
    let (tx, mut rx) = mpsc::channel(8);
    let (send, receive) = oneshot::channel();
    let mut admission = Some(receive);
    let queue = inbox
        .saved_queue(dir, |_| Host {
            admission: admission.take(),
            events: tx.clone(),
        })
        .await
        .unwrap();
    let worker = tokio::spawn(queue.run_watching(
        move |_| {
            tx.try_send("created".into()).unwrap();
            Host {
                admission: None,
                events: tx.clone(),
            }
        },
        |e| panic!("{e}"),
    ));
    let check = async {
        assert_eq!(rx.recv().await.unwrap(), "pc:1");
        // Hold the committed result at the host boundary while the registry refreshes.
        let session_before = session(dir).with_target(Target::saved(dir, key).unwrap());
        let binding = session_before
            .admit_saved(Some(vec!["inventory".into()]))
            .unwrap();
        assert!(
            timeout(OFFLINE_RETRY + Duration::from_secs(1), rx.recv())
                .await
                .is_err(),
            "refresh duplicated a promoting key"
        );
        assert!(send.send(binding).is_ok());
        assert_eq!(rx.recv().await.unwrap(), "online");
        execute(
            dir,
            Request::SetNodeId {
                node_id: "db041104-5c80-450b-bcc9-c76814beae68".into(),
                confirm: true,
            },
        )
        .unwrap();
        let edited = save(Some(key.into()), "pc:2");
        assert!(edited["peers"][0]["id"].is_null());
        assert!(!session_before.allows("inventory").unwrap());
        assert_eq!(
            timeout(OFFLINE_RETRY, rx.recv())
                .await
                .expect("old stream hid a new pending edit")
                .unwrap(),
            "created"
        );
        assert_eq!(rx.recv().await.unwrap(), "pc:2");
    };
    timeout(OFFLINE_RETRY * 5, check).await.unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn a_queue_and_individual_owners_cannot_compete_for_the_same_inbox() {
    struct Idle;
    impl SavedHandler for Idle {
        async fn serve(&mut self, _: SavedPeer<'_>) -> Result<Option<SavedSchedule>, Error> {
            panic!("preparing the queue must not dial")
        }
        fn stopped(self, _: Error) {
            panic!("no contact started")
        }
    }

    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (key, _) = duplicate_keys(dir);
    let inbox = std::sync::Arc::new(PairingInbox::new(2));
    let prepare = || inbox.saved_queue(dir, |_| Idle);
    let owner = inbox.watch_saved(dir, &key).unwrap();
    assert!(
        prepare().await.is_err(),
        "queue overlapped an existing watcher"
    );
    drop(owner);
    let queue = prepare().await.unwrap();
    assert!(prepare().await.is_err());
    assert!(inbox.watch_saved(dir, &key).is_err());
    let row = SavedSchedule::snapshot(dir).await.unwrap().pop().unwrap();
    assert!(inbox.watch_scheduled(dir, row).is_err());
    // Local decisions for ordinary contact do not use the saved-owner table.
    let (_dir, review, answer) = prompt();
    let first = inbox.resolve(
        review,
        [3; 32],
        Instant::now() + Duration::from_secs(5),
        |_, _| Ok(true),
        async { Ok(()) },
        |_, _| Ok(()),
    );
    let (accepted, submitted) = tokio::join!(biased; first, inbox.submit(answer));
    accepted.unwrap();
    submitted.unwrap();
    drop(queue);
    assert!(inbox.watch_saved(dir, &key).is_ok());
    assert!(prepare().await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn queued_dials_get_their_own_deadline_and_skip_an_unanswered_review() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let save = |key, address: &str| {
        execute(
            dir,
            Request::PeerSave {
                key,
                name: None,
                address: address.into(),
                permissions: None,
                force: true,
            },
        )
        .unwrap()
    };
    for address in ["slow-a:1", "slow-b:1", "review:1"] {
        save(None, address);
    }
    let list = save(None, "old:1");
    let key = |i: usize| list["peers"][i]["key"].as_str().unwrap();
    let inbox = PairingInbox::with_dial_limit(4, std::num::NonZeroUsize::MIN);
    let budget = Duration::from_secs(17);
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let connect = |i| {
        inbox.connect_saved(
            dir,
            key(i),
            budget,
            |target| {
                tx.try_send(target.address.clone()).unwrap();
                async move {
                    match target.address.as_str() {
                        "slow-a:1" | "slow-b:1" => pending().await,
                        "review:1" => Ok(Contact::<(), _>::First {
                            review: Box::new(review_at(dir).1),
                            channel: [3; 32],
                            deadline: Instant::now() + OFFLINE_RETRY,
                            confirm: pending(),
                        }),
                        _ => Err(Failure::Unreachable.into()),
                    }
                }
            },
            |_, _| {
                tx.try_send("prompt".into()).unwrap();
                Ok(true)
            },
            |_, _| panic!("no decision"),
        )
    };
    let check = async {
        let start = Instant::now();
        assert_eq!(rx.recv().await.unwrap(), "slow-a:1");
        assert_eq!(Instant::now(), start + OFFLINE_RETRY);
        assert!(rx.try_recv().is_err(), "only one dial may start");
        save(Some(key(3).into()), "edited:1");
        assert_eq!(rx.recv().await.unwrap(), "slow-b:1");
        assert_eq!(Instant::now(), start + OFFLINE_RETRY + budget);
        // A is due again, but the other two targets have been waiting longer.
        for address in ["review:1", "prompt", "edited:1", "slow-a:1"] {
            assert_eq!(rx.recv().await.unwrap(), address);
        }
        assert_eq!(Instant::now(), start + OFFLINE_RETRY + budget * 2);
    };
    tokio::select! {
        biased;
        _ = connect(0) => panic!("first owner stopped"),
        _ = connect(1) => panic!("second owner stopped"),
        _ = connect(2) => panic!("review stopped"),
        _ = connect(3) => panic!("last owner stopped"),
        result = tokio::time::timeout(OFFLINE_RETRY * 3, check) => result.unwrap(),
    }
}

#[tokio::test(start_paused = true)]
async fn a_disconnect_starts_one_retry_interval_without_catching_up() {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let (bound, _, _) = review_at(dir);
    bound.commit_confirmed(vec![]).unwrap();
    let list = execute(dir, Request::PeerList { legacy: None }).unwrap();
    let key = list["peers"][0]["key"].as_str().unwrap();
    let inbox = PairingInbox::new(2);
    let dials = std::cell::Cell::new(0);
    let (close, closed) = oneshot::channel();
    let mut closed = Some(closed);
    let run = inbox.watch_saved(dir, key).unwrap().run(
        Duration::from_secs(10),
        |target| {
            dials.set(dials.get() + 1);
            std::future::ready(if dials.get() == 1 {
                Ok(Contact::<_, std::future::Ready<_>>::Bound(
                    session(dir).with_target(target),
                ))
            } else {
                Err(Failure::Unreachable.into())
            })
        },
        |_, _| panic!("a bound peer must not prompt"),
        PeerSession::admit_saved,
        |_| {
            let closed = closed.take().unwrap();
            async move { closed.await.map_err(|_| Failure::Unconfirmed.into()) }
        },
    );
    tokio::pin!(run);
    let mut check = async |count| {
        tokio::select! {
            biased;
            _ = &mut run => panic!("the owner stopped"),
            _ = std::future::ready(()) => assert_eq!(dials.get(), count),
        }
    };
    check(0).await;
    advance(OFFLINE_RETRY).await;
    check(1).await;
    advance(OFFLINE_RETRY * 5).await;
    check(1).await;
    close.send(()).unwrap();
    check(1).await;
    advance(OFFLINE_RETRY - Duration::from_secs(1)).await;
    check(1).await;
    advance(Duration::from_secs(1)).await;
    check(2).await;
    advance(OFFLINE_RETRY * 5).await;
    check(3).await;
    advance(OFFLINE_RETRY - Duration::from_secs(1)).await;
    check(3).await;
}

#[tokio::test(start_paused = true)]
async fn one_saved_key_has_one_owner_and_cancel_stops_the_attempt() {
    let data = tempfile::tempdir().unwrap();
    let saved = execute(
        data.path(),
        Request::PeerSave {
            key: None,
            name: None,
            address: "pc:7420".into(),
            permissions: None,
            force: true,
        },
    )
    .unwrap();
    let key = saved["peers"][0]["key"].as_str().unwrap();
    let inbox = PairingInbox::new(2);
    let (events, mut receive) = tokio::sync::mpsc::channel(1);
    let attempts = std::cell::Cell::new(0);
    let connect = || {
        inbox.connect_saved(
            data.path(),
            key,
            Duration::from_secs(10),
            |target| {
                attempts.set(attempts.get() + 1);
                std::future::ready({
                    assert_eq!(target.address, "pc:7420");
                    let (_, review, _) = review_at(data.path());
                    let expires = if attempts.get() == 1 {
                        Instant::now() // The first handshake leaves no time to publish a review.
                    } else {
                        Instant::now() + Duration::from_secs(10)
                    };
                    Ok(Contact::<(), _>::First {
                        review: Box::new(review),
                        channel: [3; 32],
                        deadline: expires,
                        confirm: async {
                            panic!("cancel must not reach the transport");
                        },
                    })
                })
            },
            |review, deadline| {
                assert!(Instant::now() < deadline);
                let expire = || {
                    advance_during_callback(Duration::from_secs(11));
                    assert!(Instant::now() >= deadline);
                };
                if attempts.get() == 2 {
                    expire();
                    return Ok(false);
                }
                events.try_send(review.id().to_owned()).unwrap();
                if attempts.get() == 3 {
                    expire(); // Enqueued in time, publisher returned late.
                }
                Ok(true)
            },
            |_, _| panic!("cancel must not commit"),
        )
    };
    let cancel = |id| Decision {
        pairing_id: id,
        peer_fingerprint: None,
        permissions: None,
    };
    let operator = async {
        let id = tokio::time::timeout(OFFLINE_RETRY * 3 + Duration::from_secs(15), receive.recv())
            .await
            .expect("expiry inside the publisher suppressed the next prompt")
            .unwrap();
        assert_eq!(attempts.get(), 3);
        assert!(matches!(
            connect().await,
            Err(Error::Pairing(Failure::Unconfirmed))
        ));
        // No answer. A still-reachable peer must not trigger repeated prompts.
        advance(OFFLINE_RETRY).await;
        tokio::task::yield_now().await;
        advance(OFFLINE_RETRY).await;
        tokio::task::yield_now().await;
        assert!(attempts.get() >= 4);
        assert!(
            receive.try_recv().is_err(),
            "a late publisher return repeated an on-time prompt"
        );
        assert!(inbox.submit(cancel(id)).await.is_err());
    };
    tokio::select! { biased; _ = connect() => panic!("expired review stopped retries"), _ = operator => () }

    // Dropping the watcher releases its key. Explicit cancellation stops the next watcher.
    let (owner, operator) = tokio::join!(biased; connect(), async {
        let id = receive.recv().await.unwrap();
        inbox.submit(cancel(id)).await
    });
    for result in [owner, operator] {
        assert!(matches!(result, Err(Error::Pairing(Failure::Cancelled))));
    }
}

#[tokio::test(start_paused = true)]
async fn only_the_original_inbox_can_take_a_slot_and_cancellation_releases_it() {
    let inbox = PairingInbox::new(1);
    let (_first_dir, first, answer) = prompt();
    let deadline = Instant::now() + Duration::from_secs(60);
    {
        let waiting = inbox.resolve(
            first,
            [3; 32],
            deadline,
            |_, _| Ok(true),
            pending::<Result<(), Error>>(),
            |_, _| panic!("pending confirmation"),
        );
        tokio::pin!(waiting);
        tokio::select! {biased; _ = &mut waiting => panic!("no answer"), _ = std::future::ready(()) => ()}
        assert!(PairingInbox::new(1).submit(answer.clone()).await.is_err());
        let (_second_dir, second, _) = prompt();
        assert!(inbox
            .resolve(
                second,
                [3; 32],
                deadline,
                |_, _| panic!("over capacity"),
                async { Ok(()) },
                |_, _| panic!("over capacity"),
            )
            .await
            .is_err());
    }
    assert!(inbox.submit(answer).await.is_err());
    let (_choice_dir, review, choice) = prompt();
    let resolve = inbox.resolve(
        review,
        [3; 32],
        deadline,
        |_, _| Ok(true),
        async { Ok(()) },
        |_, _| Ok(()),
    );
    let (owner, operator) = tokio::join!(biased; resolve, inbox.submit(choice));
    owner.unwrap();
    operator.unwrap();
}

#[tokio::test(start_paused = true)]
async fn unrelated_unpairs_do_not_cancel_a_live_review_but_missing_store_does() {
    let inbox = PairingInbox::new(1);
    let deadline = Instant::now() + Duration::from_secs(5);
    let trigger_two_unrelated_unpairs = || {
        for _ in 0..2 {
            let other = tempfile::tempdir().unwrap();
            session(other.path())
                .commit_confirmed(vec!["control".into()])
                .unwrap();
            unpair_b(other.path());
        }
    };

    // Control 1: fixture TempDir stays alive -> 2 unrelated unpairs do not cancel review.
    let (_live_dir, review, answer) = prompt();
    let pending = inbox.begin(review, [3; 32], deadline).unwrap();
    trigger_two_unrelated_unpairs();
    let owner = pending.finish(async { Ok(99) }, |_, _| Ok(()));
    let (submitted, admitted) = tokio::join!(biased; inbox.submit(answer), owner);
    submitted.unwrap();
    assert_eq!(admitted.unwrap(), 99);

    // Control 2: if grants.json is actually missing/unreadable -> production rejects with Unconfirmed.
    let (missing_dir, review, answer) = prompt();
    std::fs::remove_file(missing_dir.path().join("var/lib/getter/peer/grants.json")).unwrap();
    let pending = inbox.begin(review, [3; 32], deadline).unwrap();
    trigger_two_unrelated_unpairs();
    let owner = pending.finish(async { Ok(99) }, |_, _| Ok(()));
    let (submitted, admitted) = tokio::join!(biased; inbox.submit(answer), owner);
    assert!(matches!(
        admitted,
        Err(Error::Pairing(Failure::Unconfirmed))
    ));
    assert!(matches!(
        submitted,
        Err(Error::Pairing(Failure::Unconfirmed))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_unrelated_unpairs_never_cancel_live_reviews_across_threads() {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let other = tempfile::tempdir().unwrap();
                    session(other.path())
                        .commit_confirmed(vec!["control".into()])
                        .unwrap();
                    unpair_b(other.path());
                }
            })
        })
        .collect();

    for i in 0..16 {
        let inbox = PairingInbox::new(1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let (_dir, review, answer) = prompt();
        let pending = inbox.begin(review, [3; 32], deadline).unwrap();
        let owner = pending.finish(async move { Ok(i) }, |_, _| Ok(()));
        let (submitted, admitted) = tokio::join!(inbox.submit(answer), owner);
        submitted.unwrap();
        assert_eq!(admitted.unwrap(), i);
    }

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
}
