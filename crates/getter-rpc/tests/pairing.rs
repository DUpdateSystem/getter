use getter_operations::local_settings::{
    execute,
    grants::PeerSession,
    local_node_id,
    pairing::{Decision, Failure, Review, Target},
    Error, Request,
};
use getter_rpc::pairing::{Contact, PairingInbox, OFFLINE_RETRY};
use std::{future::pending, time::Duration};
use tokio::{
    sync::oneshot,
    time::{advance, Instant},
};

fn prompt() -> (Review, Decision) {
    let data = tempfile::tempdir().unwrap();
    let dir = data.path();
    let peer = PeerSession::from_transport(
        dir,
        &local_node_id(dir).unwrap().to_string(),
        [1; 32],
        "6b7f65f1-d448-44dc-9d14-648efc275752",
        [2; 32],
    )
    .unwrap();
    let review = peer
        .with_target(Target::new(None, "pc:7420", None).unwrap())
        .review([3; 32])
        .unwrap();
    let answer = Decision {
        pairing_id: review.id().to_owned(),
        peer_fingerprint: Some("02".repeat(32)),
        permissions: Some(vec![]),
    };
    (review, answer)
}

#[tokio::test(start_paused = true)]
async fn a_confirmation_ready_after_its_deadline_cannot_finish() {
    let inbox = PairingInbox::new(1);
    let (review, answer) = prompt();
    let (sent, ack) = oneshot::channel();
    // Sleep rounds up to a millisecond tick. The exact deadline is earlier.
    let deadline = Instant::now() + Duration::from_micros(100);
    let (started, waiting) = oneshot::channel();
    let finish = inbox.resolve(
        review,
        [3; 32],
        deadline,
        |_, _| Ok(true),
        |_| async {
            started.send(()).unwrap();
            ack.await.unwrap();
            Ok(())
        },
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
                        confirm: |_| async {
                            panic!("cancel must not reach the transport");
                        },
                    })
                })
            },
            |review, deadline| {
                assert!(Instant::now() < deadline);
                let expire = || {
                    // Move the paused clock while the synchronous publisher is running.
                    use std::{
                        future::Future,
                        task::{Context, Waker},
                    };
                    let mut delay = std::pin::pin!(advance(Duration::from_secs(11)));
                    let _ = delay.as_mut().poll(&mut Context::from_waker(Waker::noop()));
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
            |_| pending::<Result<(), Error>>(),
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
                |_| async { Ok(()) }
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
        |_| async { Ok(()) },
    );
    let (owner, operator) = tokio::join!(biased; resolve, inbox.submit(choice));
    owner.unwrap();
    operator.unwrap();
}
