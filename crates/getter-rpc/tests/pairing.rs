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

fn prompt() -> (Review, Decision) {
    let data = tempfile::tempdir().unwrap();
    let (_, review, answer) = review_at(data.path());
    (review, answer)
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
    let (review, answer) = prompt();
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
async fn requeuing_an_unanswered_review_does_not_prompt_again_until_unreachable() {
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
    for (reachable, count) in [(true, 1), (true, 1), (false, 1), (true, 2)] {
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
    let (review, answer) = prompt();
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
                            review: Box::new(prompt().0),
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
                    let (review, _) = prompt();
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
    let (first, answer) = prompt();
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
        let (second, _) = prompt();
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
    let (review, choice) = prompt();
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
