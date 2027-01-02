# Peer session check

This standalone test workspace exercises `karet-jsonrpc` 0.8.0 over an existing Tokio stream. It is not a Getter dependency. `status.get` takes a synthetic numeric node and calls a fixture, not the Getter dispatcher. All test listeners bind only to loopback. The identity fixtures use temporary profiles or in-memory keys. No test exposes a remote command endpoint.

From the Getter repository root:

```sh
cargo test --locked --manifest-path tests/peer-session/Cargo.toml
cargo test --release --locked --manifest-path tests/peer-session/Cargo.toml -- --test-threads=1 --nocapture
cargo clippy --locked --manifest-path tests/peer-session/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path tests/peer-session/Cargo.toml --check
```

For an Android target with its NDK linker configured, add `--target x86_64-linux-android --no-run` to the test command before `--`. Run the resulting library, `heap`, `keepalive`, `lifecycle` and `session` test executables on a test emulator. The `snapshot` integration test requires host Cargo and the Getter CLI; it is excluded on Android. Cross-linking alone does not check behavior.

## What the checks establish

- `Pool::open` admits a stream before starting any actor tasks. Each session owns its callers and reply handlers. The reader never waits for a business reply. A caller may lose interest without freeing a pending request's slot early.
- `Client::get_within` uses one deadline across local admission and waiting. An expired command is not dispatched. Karet's own response timeout removes the registration, so the session can continue. If the Actor request is still pending at the total deadline, the supervisor retires the session because the registration may still exist. If the caller receives an already matched reply at or after its deadline, it discards the reply without retiring the session.
- The host test runs both `getter-cli startup` and `startup --peer-summary` locally and deletes the fixture before querying. Getter owns the six-field projection. `Snapshot` accepts the trusted local preview, rejects the full startup envelope and refuses failed or oversized captures. It is not a parser for untrusted remote snapshots. A busy read returns an RPC error, not `null` (unknown) or `[]` (known empty). A later read returns the same snapshot. No request executes the CLI.
- The read-only profile accepts numeric IDs, `status.get`, `inventory.head`, `inventory.changed`, `permissions.get` and `heartbeat` requests, and single-object replies. It distinguishes an explicit null result from a missing result. A streaming Serde pass checks depth, node count, container width and text length before Karet builds a `Value`. It rejects repeated object keys, including equivalent escaped names. Each open object retains a set of decoded keys during this check. This memory is separate from the frame buffers.
- The supervisor uses `Actor::try_send` for replies, never `Link::reply`. When a mandatory reply or an inbound request cannot be queued, the session ends. Shutdown stops the workers and waits for both stream halves to drop before returning the session slot and tickets for unresolved calls dispatched to the Actor. Commands still in the local queue never registered with the Actor, so closing that queue can return their tickets earlier. On I/O closure it allows up to 50 ms for delivery of already matched replies.
- The handler-construction test deliberately panics inside a supervised task. With `--nocapture` the panic hook prints the fixture message even when the test passes. This checks cleanup with unwinding enabled, not recovery from process abort.

## Retry and heartbeat (virtual time)

`tests/keepalive.rs` drives one owner per known peer. Immediate and deferred contact use the same test-supplied dial future. The owner retries offline peers every 30 seconds without replaying missed intervals. A 15-second lab timeout drops a stalled attempt before the next round. The owner checks the absolute deadline again before accepting a result, even when the result and timer are both ready. Unpaired contact requests confirmation once. A mismatched key blocks the attempt. Only a preverified session supplies a live stream. There is no scan, real dialer, authentication, persistent trust or background scheduler.

On that same duplex stream, `heartbeat` takes `{}` and returns `"pong"` through the existing Actor and bounded request/reply queues, without calling inventory. The lab probes every 30 seconds, skips local saturation and uses the existing 12-second response timeout. One miss leaves the session usable: a late pong cannot satisfy a later status read. A pong clears the miss. Two missed replies, a bad reply or detected closure return the owner to offline retry, not a business outcome. Closure is observed at probe time. These heartbeat settings are not product defaults.

## Linux key continuity across processes

`cargo test --locked --offline -p getter-operations --test linux_peer_key` checks [key storage](../../docs/adr/0004-sqlite-main-db-and-cache-db.md#linux-node-signing-key), including concurrent creation, partial publication, unsafe permissions, damage, mismatched grants, file RPCs and portable restore.

`cargo test --locked --offline --manifest-path tests/peer-session/Cargo.toml --test identity a_fresh_process` runs the [Linux host check](tests/identity/linux.rs). A child pairs two temporary profiles through the CLI and bridge test adapters, then exits. A separate process opens the same profiles and reverses the dial direction on loopback. Both endpoints must prove key possession and resume revision 1 without another review. B can read A's unpublished inventory as `null`. B denies A's reverse request. Heartbeat succeeds. No running session or TLS ticket survives the first process.

## Mutual key proof and local confirmation (host only)

From the Getter root, `cargo test --locked --offline --manifest-path tests/peer-session/Cargo.toml --test identity` performs TLS handshakes over Tokio `duplex` and IPv4 loopback sockets. Both ordinary add and saved-seed retry use loopback. Linux Getter, protected embedded hosts and this workspace use the same [wire implementation](../../crates/getter-rpc/src/pairing/transport/wire.rs). The white-box tests compile it with test-only reply omission. The CLI loopback check calls the [Linux entry point](../../crates/getter-rpc/src/pairing/transport.rs) with a connected socket. Both sides require TLS 1.3, X25519MLKEM768 and [raw public keys](https://www.rfc-editor.org/rfc/rfc7250.html). The verifier accepts one ML-DSA-65 public key and delegates both handshake signatures to rustls. A valid signature proves possession, not that this is the device the user meant. No DNS name, CA, UUID or address establishes trust. Neither endpoint uses early data or resumes an old session.

The [protected host test](../../crates/getter-rpc/tests/protected_pairing.rs) uses a synthetic AES-GCM vault in temporary profiles. It repeats the handshake on a new memory stream and in a fresh process. Neither the fixture wrapping key nor the simulated unlock state represents Android Keystore or a device test.

Each endpoint consumes one pending prompt. The fixture supplies the expected SHA-256 fingerprint of the other endpoint's DER SubjectPublicKeyInfo independently. The prompt also belongs to one TLS connection via the [RFC 9266 channel binding](https://www.rfc-editor.org/rfc/rfc9266.html#section-2), not a secret or a persistent identifier. A cancelled, expired or mismatched choice drops that endpoint. An answer from a previous connection fails even when the keys match.

After a positive choice each side sends one `pair.confirm` JSON-RPC request on the same TLS stream with the fingerprint it checked. Each side requires both the other side's request for its own key and a `true` response to its own request. Both directions reserve ID `-1` before the pool opens. Each line contains one JSON object, limited to 512 bytes plus LF. A positional array is not a valid reply. A missing decision or reply, wrong key, unexpected frame, expiry or disconnect stops that endpoint from opening the session. The successful test passes the buffered streams to the pool and exchanges heartbeats in both directions. This is local evidence only. If the last response is lost, the two sides can disagree about completion.

The in-memory checks use paused time for the 15-second handshake and 60-second confirmation limits. Ordinary add runs on a real clock. Saved-seed tests advance the scheduler between attempts and resume the clock for socket I/O. These limits are not latency measurements. The original deadline applies to submission and the full exchange. There is no background collector. TLS allocations are not in the frame allowance.

### Grant checks with two local Getter directories

`tests/identity/grants.rs` uses `getter-operations` and `getter-cli` as host-only dev dependencies. Each endpoint sends its UUID in a bounded `pair.hello` notification on the authenticated stream. The local policy uses the proven key fingerprints, not the UUID alone. After the two `pair.confirm` exchanges, each endpoint commits its own final selection to its own [grant registry](../../docs/adr/0004-sqlite-main-db-and-cache-db.md#local-peer-grants). Cancellation creates no remote binding, even with all defaults preselected.

A parses `peer add phone:7420 --permission inventory,cache`. B loads `desk:7420` by its saved local key. The test connects the endpoints over TLS. The host supplies the transport in Rust, not as a JSON parameter. Each endpoint issues its own `pairing` prompt using its own address, the other UUID, both fingerprints and its own presets. The channel binding stays with the stream. Swapping the local prompt IDs fails on both sides.

The CLI prompt reads test input for A. The other host submits a separate local `peer_decide` for B. A grants only inventory reads. B grants nothing. B sees `null` before A publishes a summary. After publication B can read A's empty manifest (`blocks: []`). A cannot read B's inventory. Separate CLI processes on A read `peer permissions <uuid>` and revoke all permissions with `--base-hash <hash> --permission none`. The next read on the same stream is denied. Heartbeats still work.

Omitting B's last application reply leaves B locally paired and A unconfirmed. Both devices review the next authenticated connection. Cancellation preserves B's original record. The [recovery tests](tests/identity/grants.rs) also omit A's last reply during a recheck. A commits, but B still has the old `control` grant. Both sides now have a record. They must review again because the approval rounds differ. This tests application replies, not packet loss or atomic distributed commit.

After `pair.hello`, each endpoint sends `pair.binding` with the UUID it received and a local report: `false` for no binding, `true` for a legacy binding, or the [confirmation marker](../../docs/adr/0004-sqlite-main-db-and-cache-db.md#local-peer-grants). Compare the echoed UUID and approval round, not the independently chosen permissions or revisions. Two missing records start first contact. Two matching records resume even if presets are damaged. A different key for a stored UUID stops admission. A report alone grants nothing.

Separate CLI processes list A's original `phone:7420` and then both `phone:7420` and `phone-lan:7420` under one UUID after authenticated reconnect. An edit, edit followed by restoration, or removal of B's saved target during review prevents the old decision from committing. Neither endpoint accepts that attempt.

### Removing a local binding

The [operations tests](../../crates/getter-operations/tests/peer_unpair.rs) distinguish ordinary recovery from removing a binding and pairing the same UUID and key again. The [host checks](../../crates/getter-rpc/tests/pairing.rs) hold two memory streams and a pending review. Removing B closes its stream and review while C still exchanges bytes. They also cover cancellation between admission and handoff. The [Linux IPC test](../../crates/getter-rpc/tests/linux_pairing.rs) keeps the client connected during removal so that idle shutdown cannot explain the TLS stream ending. No test asks B to delete its record.

### Grant refresh on authenticated streams (host only)

`GrantSync::open` starts one `permissions.get {}` call without waiting for the result. It uses the same bounded session as reads and heartbeats. Only the host with a local grant provider can answer. The caller cannot select a device. The reply contains only the revision and the permissions that the responding device grants to this authenticated caller. An endpoint without that provider returns `-32601` without reading inventory.

B first sees A's revision 1 with `inventory`. A revokes access while B still has that copy. During one reconnect, a writer holds A's identity lock. A cannot apply B's reply or supply its own grant (`-32603`). An inventory request also returns `-32603` while the heartbeat succeeds before the writer releases the lock. File reads remain synchronous.

On another TLS stream the fixture holds A's revision 2 reply past the request timeout. Neither the timeout nor the late reply during a heartbeat changes B's copy. A separate paused-clock test checks the hard deadline when a reply and timer are ready together. The next authenticated connection refreshes B's copy to revision 2 with an empty selection. A delayed revision 1 cannot undo it. A's copy of B's empty grant stays at revision 1.

Both inventory reads now return `-32003`. A's local `set_peer_permissions` restores B's access on that stream despite the added address and damaged pairing preset. Local checks never depend on the copy. The test reuses in-memory keys and delays an application reply, not network packets. It does not exercise product transport, persistent private keys, platform scans or remote actions.

### Per-block inventory authorization (host only)

In the [loopback check](tests/identity/inventory.rs), B dials A. A requests B's inventory on that connection. B publishes only a completed `startup --peer-summary` captured from the local CLI with synthetic world entries. The test removes the world file before contact. The numeric source slot and approved roots are test inputs, not discovery or proof of origin.

A verifies a one-app copy. B publishes three apps. A reuses the unchanged block. The test holds the first new reply after B authorizes it. A separate CLI process on B revokes `inventory` but leaves `cache`. The previously authorized reply can still arrive. B rejects the next block with `-32003`, despite A's stale permission copy. A retains its complete old copy. The heartbeat succeeds. After B grants access again, A retrieves the manifest and the two new blocks on the same stream. Only the complete verified copy replaces the old one. A local ID change on B invalidates the old stream's read authority.

A busy snapshot returns `-32603` to an authorized reader. Without permission even a busy or unknown inventory returns `-32003`. This is direct read-only transfer, not a subscription, relay or persistent cache policy.

### Direct reconciliation and cache reopen (host only)

`cargo test --locked --manifest-path tests/peer-session/Cargo.toml --test identity only_the_bound_origin` runs the [second loopback scenario](tests/identity/inventory.rs). This time A requests the head from B's authenticated stream, not from the fixture. The operator selects the subscription in Getter. The fixture changes B's local `world`. [Getter](../../docs/adr/0004-sqlite-main-db-and-cache-db.md#local-inventory-publication) obtains the six-field projection from a completed local CLI startup. It assigns and persists versions, capture times and roots. The [Getter binding checks](../../docs/adr/0004-sqlite-main-db-and-cache-db.md#direct-inventory-binding) control the SQLite copy. The fixture uses a trusted Rust host, not a product listener.

- A wrong subscription sends no request. A missing grant denies the head. An authorized unpublished source returns `null`.
- After A reopens revision 1, the same revision takes just one head. Revision 2 needs the manifest and two missing blocks. A unsubscribes and resubscribes with the first missing block in flight. The old transfer never requests the second block. On a fresh attempt B revokes `inventory` between blocks. The runtime denies the next block with `-32003`. In another attempt B withdraws `cache` before the last reply arrives and the second head fails. Each interruption preserves revision 1. After a new grant, A retries on the same stream. An unchanged capture preserves the head and needs no blocks.
- Linux child processes reopen both profiles and authenticate the original keys over new loopback TLS streams. B dials A. Getter checks A's saved subscription on admission without a test-side refresh. Before subscription and after unsubscribe, A sends no inventory requests. When B has not captured anything in this process, A gets `null` and keeps its copy. An unchanged capture needs only one head. After one package changes, B advances to revision 3 in the original generation. A fetches the manifest and one new block. The parent verifies the complete replacement on disk. After the sync children exit and A unsubscribes, the fixture drops the sessions, listeners and B's temporary profile. A fresh `peer inventory <uuid>` process on A still returns revision 3 with the original capture time and all three apps.
- The [saved queue](tests/identity/fleet.rs) shares a profile's `InventoryRuntime` across its handlers. `a_saved_subscriber_checks_once_on_each_authenticated_reconnect` starts with a refusal. The saved owner retries and stores an empty inventory. It requests one head on reconnect and nothing after unsubscribe. Each stream answers a heartbeat. `registry_refresh_keeps_the_online_stream_and_retries_only_current_addresses` also checks a passive subscriber reading the dialer's prepared inventory on that same stream.

The transfer budget in `Replica::refresh` covers the manifest and blocks. Each head is a separate bounded call. These tests do not set a product reconciliation deadline or measure the cost of synchronous cache access.

### Signed inventory from an offline publisher (Linux host only)

Run `cargo test --locked --test identity a_subscriber_verifies` here. In [inventory.rs](tests/identity/inventory.rs), C pairs separately with B and A. C already has revision 1 from B. B publishes revision 2 and signs its own head for the test. The fixture gives A the signed envelope and a synthetic two-app copy in memory. It removes B's profile before C connects to A. Neither side of the C–A stream has granted the other any business permissions.

C uses [its local binding to B](../../docs/adr/0004-sqlite-main-db-and-cache-db.md#verifying-an-existing-routed-copy-on-linux), not a fixture-supplied trusted root. An unsubscribed read makes no request. A wrong origin, substituted key, bare head, altered revision, missing block or invalid confirmation cannot replace revision 1. A successful retry requests the manifest and only the new app. The next check requests no blocks.

This tests the receiving side, not how A obtained or protected the copy. The fixture transfers synthetic plaintext over the existing loopback TLS stream. It is not an end-to-end confidential relay or a production listener.

### Staggered inventory handoff (Linux host only)

Run `cargo test --locked --test identity an_offline_subscriber` here. [handoff.rs](tests/identity/handoff.rs) runs five child processes in sequence. Only the temporary directory path and stage name cross the test harness. The first child pairs the three profiles. The second syncs revision 1 directly. B and C independently derive a 32-byte key on that authenticated TLS stream with the distinct exporter label `EXPORTER-getter-lab-inventory-handoff-v1`. Neither process nor stream survives this step.

- With B's directory moved aside, C sends its encrypted list of known blocks to A, then exits. With C's directory moved aside, B and A reopen. B captures revision 2 and reads the demand. A binding mismatch fails. Removing `cache` denies the read. Restoring it lets B seal the signed head, manifest and only the new app for C. A has no business grants in either direction.
- B exits and the test removes its directory. A and C reopen. A first returns a truncated answer, then the intact one. The wrong key, wrong direction or changed ciphertext fails authentication. A separate missing-block check also leaves revision 1 intact. C verifies B's signature and the reconstructed list. A new CLI process reads both apps, revision 2 and B's capture time.

All three relay contacts use the bounded pool over fresh loopback TLS. The single `status.get` slot carries test messages, not a product RPC. A stores routing IDs and two opaque strings in a test table in its `cache.db`. Each string is limited to 16 KiB of padded Base64. A selects the next hop by the authenticated peer ID, never returns data along the incoming path and deletes the row at simulated tick 4. This is a local retention limit, not a sharing license.

The test permits one exchange per prior direct connection. Each endpoint saves its own exporter output once in its private temporary profile (0600), scoped to B's binding or C's subscription edit hash. The endpoints use AWS-LC AES-256-GCM with random nonces and separate request and response associated data. They remove the files after use. The bridge can see routing metadata, timing and lengths. The two active profiles share a test process in each contact window. This does not model hostile local access, production key storage, concurrent demands, replay recovery, large transfers or automatic retry.

### Inventory changes on a live stream (host only)

`a_saved_subscriber_follows_publication_without_redialing` in [fleet.rs](tests/identity/fleet.rs) starts the saved queue before the origin captures its inventory. The initial head is unknown. The first local capture produces a known empty list. The next identical capture needs no head request. After one app is added, the subscriber requests the manifest and one block. Three extra hints while that block is pending cause only one later head check. Revoking `cache` prevents further hints from that publisher. A separate [CLI process](../../docs/adr/0006-package-centric-cli-command-contract.md#inventory-subscription-for-a-paired-device) unsubscribes. An explicit test hint then causes no inventory read and the subscriber keeps revision 2. After the CLI resubscribes, the next test hint loads the empty revision 3 on the original stream. The stream still answers heartbeats.

`a_confirmation_head_is_not_a_receipt_for_the_next_publication` holds the last block of revision 2 and delays completion of its hint. The origin publishes revision 3 before releasing the block. The subscriber then sees revision 3 on its confirmation read, rejects revision 2 and keeps revision 1. When the publisher can announce again, the subscriber loads revision 3 on the same stream. The test does not inject an extra hint or a refresh.

The Linux child in [inventory.rs](tests/identity/inventory.rs) also checks first capture after restart. A can receive `null` before B reconstructs the body. B's capture then wakes A on the same stream despite the unchanged disk revision. A checks one head without fetching a manifest. A peer that never requested a head receives no hint.

The [link](../../crates/getter-operations/src/local_settings/grants/inventory/signals.rs) uses `inventory.changed {}` as a best-effort request. Its null reply does not confirm a transfer. The host cancels both monitoring directions on stream closure or replacement. No hint initiates local startup.

### Subscribing on a silent stream (host only)

`a_new_subscription_wakes_each_end_of_a_silent_stream_only_once` in [fleet.rs](tests/identity/fleet.rs) starts with two authorized publishers, no subscriptions and both periodic timers off. Both bodies are ready before the stream opens. Neither side requests a head at admission. No publication hints follow.

A separate CLI process subscribes on the accepting end. After one 30-second local reload, that end stores the other device's empty inventory. The dialer then subscribes. A busy identity lock defers its scan without blocking a heartbeat. The next reload stores its copy. Each transfer uses two heads and one manifest. Unsubscribing and resubscribing between scans causes one head check for the unchanged copy. Repeating the current choice and two more reloads produce no extra requests. Both ends finish the permission exchange before the test advances scheduling time. Socket I/O uses a running clock.

`a_late_timer_does_not_mask_a_new_subscription_on_a_silent_stream` starts the accepting end with a 10-second timer. The operator subscribes and disables that timer. The task resumes after 31 seconds. Getter processes the first new subscription scan despite missing the earlier timer deadline. It does not wait another 30 seconds or repeat the check.

### Periodic inventory checks (host only)

`a_configured_check_recovers_a_missed_hint_without_replaying_missed_rounds` in [fleet.rs](tests/identity/fleet.rs) starts with the timer off. After the first copy, the fixture stops the publisher's monitors but keeps the stream, reads and heartbeat active. It omits an application hint, not a network packet. Only after the next publication does a separate CLI process set [the profile interval](../../docs/adr/0006-package-centric-cli-command-contract.md#peer-inventory-interval) to 120 seconds. The next 30-second local reload requests no inventory. After 120 more seconds the subscriber reuses the first app and fetches the manifest and one new block.

Changing the interval to 240 seconds suppresses the old deadline. Advancing virtual time by ten new intervals causes only one head check. Unsubscribe stops inventory reads. Zero disables the timer while hints still work. The subscriber starts each idle wait after its previous attempt completes. No timer survives the stream owner.

`registry_refresh_keeps_the_online_stream_and_retries_only_current_addresses` checks the accepting end, which has no saved queue. It reports a damaged setting. After a CLI write repairs the setting, it resumes periodic checks without a hint or reconnect.

### Network recovery on a surviving stream (host only)

Run `cargo test --locked --test identity -- a_configured_check_recovers a_saved_subscriber_follows recovery_during_transfer registry_refresh_keeps` here. These [loopback tests](tests/identity/fleet.rs) inject the host signal, not an OS network change or packet loss.

- With the timer off and announcements stopped, the publisher replaces one of two apps. Three local recovery signals before the next check produce one transfer on the existing stream. The subscriber reuses the unchanged app, fetches the manifest and one new block, then confirms the head and stores revision 3. After unsubscribe the same signal causes no reads.
- Three runs hold a block and deliver peer hints alone, recovery signals alone or both together. Each run queues just one follow-up head check. Heartbeats continue without redialing.
- The accepting end has no dial queue. After the publisher revokes `cache`, recovery gets `-32003` and the previous copy remains intact.

### Ordinary add through the CLI runner (host only)

`tests/identity/saved.rs` passes the same `peer add <loopback> --permission cache,forward` arguments through the command runner with and without a Rust `PairingHost`. Without a host the result is `peer.pairing_unavailable`. With the host, a bound TCP socket that is not listening refuses the connection. The command reports `peer.unreachable`, suggests `--force` and leaves `peer list` empty.

The fixture then listens on that port. The stream owner uses `PairingInbox::begin`, `PendingReview::finish` and `PairingInbox::submit`, with a single slot. The first review has a shortened 500 ms deadline. The terminal writer stays open and sends no bytes. The command returns `peer.unconfirmed`, the other endpoint observes closure, and neither side gains a binding. A late decision cannot reuse the slot. The next attempts read from the same input. Explicit cancellation returns `peer.cancelled`. On the next TLS connection, the CLI displays both fingerprints and the one-time selection, then reads `inventory` and the other device's fingerprint. The other endpoint confirms independently. A later authenticated connection needs no prompt. A fresh CLI process lists the address and `inventory`, not the attempted override.

The test reconstructs the QR image from the CLI's ANSI and UTF-8 prompt output. The host-only `quircs` decoder must find exactly one code containing the local key's SHA-256 fingerprint (DER SPKI, lowercase hex). The test checks the labels on both text fingerprints and parses JSON stdout separately. Scanning does not supply either decision. This test does not use a phone camera.

A separate `getter-cli` test uses a paused clock and an incomplete second line. The interrupted read leaves no reader competing for the next line. These tests supply cancellable Tokio duplex input, not a physical terminal or blocking standard input. The test host supplies the transport and deadlines. On Linux it uses Getter’s local signer in a temporary profile. No distributed binary starts networking.

### Linux terminal process

Run `cargo test --locked --offline -p getter-cli --test terminal_pairing` from the Getter root. The [process tests](../../crates/getter-cli/tests/terminal_pairing.rs) use a Linux pseudoterminal and capture JSON stdout separately. A core with synthetic peer evidence receives no interactive contact for redirected input. The test checks cancellation, a shortened deadline with the second line missing, expiry with terminal output suspended, release of all three reviews, and a successful decision. A separate IPC fixture closes before input arrives, with and without suspended output. The client must exit without reconnecting. These tests check terminal and IPC behavior, not a live peer network.

`both_operators_confirm_one_stream_without_saving_the_incoming_port` connects two isolated cores over an injected TLS memory stream. The initiating CLI runs in a pseudoterminal. The receiving Rust caller gets the prompt from `Incoming::accept` and answers through local `core.bridge`. Cancelling leaves both unpaired. On a new attempt the CLI grants `inventory` and the receiving operator grants nothing. The pending review uses the only slot for both directions. Reconnection needs no prompt and does not persist the incoming source port. A desktop IPC watcher supplies the receiving prompt ID for both decisions. A later subscriber sees the same live prompt. The initiating profile has no incoming prompt. Claiming the decision clears the receiving prompt. This test supplies operator input, not a camera or a Flutter widget.

### One host per short command (Linux only)

`a_short_cli_command_closes_its_stream_then_reopens_the_original_pair` in [linux.rs](tests/identity/linux.rs) supplies [LocalHost](../../crates/getter-rpc/src/pairing/host.rs) to `run_with_local_host`. Two ordinary adds run in the same test process with separate Tokio runtimes. The CLI and the accepting thread reopen the Linux keys each time. A real loopback TLS stream carries each exchange. The first command uses scripted terminal input; the second needs no input and preserves the first grant. The listener observes closure after each command. This does not install a transport in the shipped binary or test a physical terminal.

`cli_keeps_the_core_alive_while_the_operator_checks_the_fingerprint` uses the same loopback host with a core and no desktop client. The first CLI attempt cancels. The peer observes closure without a grant. The next attempt waits six seconds for scripted input, longer than the default five-second IPC idle grace. A separate `permissions.list` call still returns before input arrives. The original stream completes confirmation. The core then exits on idle and drops the peer stream. This checks the Rust CLI entry point, not a physical terminal or the shipped launcher.

### Desktop core on local IPC (Linux only)

From the Getter root, run `cargo test --locked --offline -p getter-rpc --features lua --test linux_pairing`. The [desktop test](../../crates/getter-rpc/tests/linux_pairing.rs) uses the main workspace lock and the core's real local socket. Separate `core.bridge` requests start and confirm a pairing. A direct `local.settings` request cannot start it. The two endpoints authenticate over an injected memory stream. A test byte on that stream verifies handoff after admission, not an inventory transfer. Reusing the decision fails. Closing the last IPC client lets the core exit and release the stream. A separate paused-clock check covers a silent incoming stream.

### First copy on the pairing stream (host only)

Run `cargo test --locked --test identity first_cli_pairing` here. The [test](tests/identity/inventory.rs) starts with two empty peer lists. B runs ordinary `peer add` through the CLI runner. A accepts the loopback connection. Each host registers the review in its own [Getter inbox](../../crates/getter-rpc/src/pairing.rs) before showing the prompt. The CLI confirms A's fingerprint and grants only `inventory`. A answers through `local.settings` with `peer_decide` and grants nothing. A has no dial address for B. The listener closes before any inventory exchange.

B captures one app. Neither side reads a head before subscribing. A subscribes through the local bridge. B refuses the head without `cache` and sends no manifest or app. A separate CLI process grants `inventory,cache` on B. A unsubscribes and subscribes again. After a local reload, A requests the manifest and one app over the original stream. The heartbeat still works. Only the local reload clock advances artificially.

A unsubscribes. The test drops the runtime, removes B's profile and compares A's local bridge reply and a fresh CLI read with the original capture. The test injects the transport and operator input. It does not start the distributed binary's networking, the Android UI or an OS listener outside loopback.

### Saved address to same-stream heartbeat (host only)

`tests/identity/saved.rs` runs the actual `getter-cli`: B saves A's test loopback address with `--force`, exits, and lists the saved record in another process. A has no saved record for B. The test host starts one [Getter pairing inbox](../../crates/getter-rpc/src/pairing.rs) and one task for B's saved key. B dials the recorded address and gets a real connection refusal. A then listens on that same port. Only B dials. The next attempt establishes TLS, but the full review queue prevents publication. The stream closes. With A still listening and the queue drained, B publishes a new review on its next attempt.

The first visible review gets no answer. Its deadline releases the stream and the other endpoint observes closure. The test stops A's listener. The same task on B observes another refusal and reconnects after A listens again. A late local answer for the old review cannot consume the new one. A separate `peer_decide` call uses the new ID without receiving the stream. Both operators confirm. A duplicate answer fails. Both hosts open the confirmed stream with grant refresh. Passive A receives B's empty selection. B receives `inventory` from A. B's heartbeat succeeds on that stream without querying A's inventory.

B keeps the same `SavedPeer::run` task after the first heartbeat. A second owner cannot reserve that key on either stream or during the offline wait. The test fills the host's status queue. Dropping a pong notification does not trigger another dial. When A closes the stream and its listener, the next probe detects the disconnect. B waits 30 seconds and receives a real refusal. A jump of five intervals does not cause a burst. A [paused-clock test](../../crates/getter-rpc/tests/pairing.rs) counts dial calls independently of the host notifications.

The CLI edits B's address while offline. A revokes inventory access and listens at the new address. Only B dials. The next connection verifies both bindings without a new prompt. B sees the empty grant at revision 2. Another heartbeat succeeds without an inventory read. Cancelling the worker releases the saved key.

New `peer list` processes show the two confirmed UUIDs. B retains its original key, the edited address and empty local permissions. A lists no dial address. Neither record proves the peer is online.

Only scheduling time advances artificially. Socket I/O runs with the clock resumed. This test does not measure real elapsed retry latency. On Linux it uses the local signer. Other hosts use in-memory keys. The shipped CLI and Android bridge do not start that task.

### Multiple addresses of one paired device (host only)

A separate loopback test pairs through one address and verifies the same binding at a second address. B reopens the saved list via the CLI. The first endpoint refuses the connection. On the next round B reaches the second endpoint, resumes without a prompt, exchanges grants and gets a heartbeat reply. The same inbox refuses a second owner for the other key.

[Getter RPC tests](../../crates/getter-rpc/tests/pairing.rs) also check the transition from a pending key to an existing binding. A duplicate key can disappear on admission. Its verified stream replaces an offline waiter, but does not displace a live stream. Releasing an old waiter cannot free the new owner's slot. A one-shot dial that loses its slot during its last poll cannot hand off another stream. In the reverse case, a one-shot dial of a pending duplicate retires an offline waiter but cannot take over an online binding. With addresses A, B and C, removing A after A and B fail must leave C next. These tests cover one confirmed binding, not fair scheduling or shared resource limits across many devices.

### Shared limits across saved devices (host only)

[The fleet test](tests/identity/fleet.rs) reopens eight dialable groups in one locked Getter snapshot. A separate CLI process checks the displayed rows. Six saved endpoints refuse connections. A migrated endpoint needs confirmation. A paired device has two verified addresses but only one queue entry. An invalid legacy address stays in the list and never enters the queue.

The host explicitly runs [Getter’s saved queue](../../crates/getter-rpc/src/pairing/queue.rs). Getter orders retries by due time and original group index. The host supplies a handler and a separate observer channel for each group in the completed snapshot. This test uses at most five contact tasks with two concurrent dials. A queued group holds neither a task nor a permit. One dial permit becomes available before the operator answers. The [paused-clock test](../../crates/getter-rpc/tests/pairing.rs) separately checks FIFO order, target edits during the wait and a fresh deadline for a delayed dial.

Three idle memory streams and the paired device fill the local four-session pool. The migrated peer completes both confirmations, but the host reports a busy pool instead of announcing a connection. The test removes one offline group and releases one session. After five missed rounds the remaining offline endpoints each get one attempt. The migrated peer resumes without another prompt. Both live devices answer heartbeats without an inventory read or a new connection. The remaining offline peers still get dial attempts while both sessions stay online. Shutdown returns all four session slots and six call slots.

With a full pool and one active owner, an authenticated duplicate supersedes the original queued row. Only one schedule retries the binding. A separate check holds the local identity lock at startup and during a later retry. The saved address gets another attempt after each release without a restart. If the registry changes while the initial snapshot waits, the next read includes new rows. A preexisting schedule cannot dial a recreated binding, even with the same key and address. Paused-clock tests check address rotation and suppression of unanswered prompts across turns.

These limits apply to the test host, not all processes. The remote fixtures use a separate pool. `run` retains the initial set of groups.

### Changes while the queue runs (host only)

`run_watching` starts with an empty registry. A separate CLI process saves a loopback address with `--force`. At 29 seconds the host has no handler. At the 30-second check it contacts the endpoint and requests a first review. Cancellation survives a jump of five intervals. Editing after cancellation allows a new review. Editing before contact and then cancelling stops the address actually shown, not the earlier snapshot. An edit during review waits for that turn to finish. Removing the key invalidates an old approval. Adding the same address again creates a new key, not a grant.

A second case removes one manual address while the verified stream continues to answer heartbeats. The host discovers a repaired legacy record, follows its new address and drops it on deletion. The duplicate admission check runs in both queue modes. A damaged registry between scans, a failed scan and a busy identity lock defer work without replacing the handler. The [RPC tests](../../crates/getter-rpc/tests/pairing.rs) use a paused clock to check unanswered reviews, failed writes and terminal errors after promotion or alias merging. They distinguish an edit to a fallback before a dial from a later edit. They delay an old turn's stop or retry until a verified alias has stopped. A late retry cannot restart the group after a scan. A later edit can. Another test holds a committed binding across a scan, then changes the local ID while the old stream remains open. The saved key needs a fresh contact without the old grant. The same key remains eligible if a second alias took over before the first task returned. A loopback test admits a new alias between retries. The previous entry retires without a false error before the next scan, and the new stream answers a heartbeat.

Only scheduler time advances artificially. These checks use local storage, loopback sockets and in-memory node keys. They do not start product listeners or establish cross-process key continuity.

## Offline copies in memory

The single-frame `Snapshot` test accepts 78 short six-field records. At 79 records it rejects the reply: 7 envelope nodes plus 13 per record exceed the 1,024-node limit. The 96 KiB byte limit stays unchanged.

`Pool::open_parts` runs a separate fixture on the same bounded session. `status.get` with `{node}` returns an ordered manifest, or `null` for an unknown node. A known empty list has an empty `blocks` array. `{node, block}` requests one app by its 64-character lowercase SHA-256 hash. A copy with an older app order can supply the same content. The ordinary `Pool::open` fixture rejects block requests without invoking its status handler.

`Replica::refresh` requires a trusted root supplied separately by the test. It checks SHA-256 over the typed manifest (node and ordered block hashes). It reuses matching apps by content, not by position. For each missing app it tries sources in order, checking the returned JSON against the expected hash. It replaces the in-memory copy only after verifying every app. An interruption or mismatch leaves the previous list intact. This tests integrity against a known root, not origin authentication, freshness or a portable encoding standard.

The lab allows one manifest of up to 128 apps, 64 KiB of encoded JSON per app and 1 MiB of app JSON in total. The refresh has a 15-second deadline. Each attempt gets a share of the time left, reserving time for the other sources. A timed-out wait does not release a pending session ticket. A cold 79-app copy needs 80 requests. Inserting one app at the front needs only the manifest and that app. An unchanged root needs no reads after root comparison. There is no batching or cross-restart resume of partial transfers. These limits exclude the old copy, parsed objects and scratch memory used during verification.

## Complete copies in `cache.db`

The host test uses `getter-storage` as a test-only dependency. A separate reader sees only the committed copy, never the candidate being assembled. A late revision or invalid timestamp leaves the reader on the last accepted revision, including after reopen. The receiver rechecks the stored content against its root before reusing it. Restoring 78 apps and inserting one still takes two reads. A higher revision with the same root advances the stored revision and original capture time without fetching blocks. The test supplies trusted source metadata. It does not implement pairing or network authorization.

Run `cargo test --locked -p getter-storage --test peer_snapshots` in Getter for migration, ordering, rollback, clearing and isolation checks.

## Weak links (virtual time)

`tests/lifecycle.rs` paces a request and its reply at 125 application bytes/s (1 kbit/s) on an established in-memory stream. A 1 KiB string plus envelopes takes 9.024 s with zero added RTT. At 10 s RTT the caller times out at 12 s. The late reply does not satisfy the next call. Omitting nine complete replies out of ten at the same rate and RTT still lets a small tenth reply through. These are separate calls, not a retry policy or a simulation of TCP packet loss.

`src/snapshot.rs` also tests delay alone. At 10 s per round trip, a manifest and one new block cannot fit the 15 s refresh budget even with unlimited throughput. The old copy survives and a healthy source can finish later. No production network or UI responsiveness claim follows from these checks.

## Offline update admission (host-only experiment)

Run `cargo test --locked --test intent_window` in this workspace. The tests add ephemeral tables to a temporary Getter `cache.db` using the same SQLite dependency as `getter-storage`. The product migration, RPC surface and task runtime do not use these tables.

- The fixture supplies already authorized synthetic updates to a single receiver generation. IDs and package/version values are numeric. Timestamps are Unix milliseconds. The default lifetime on each side is three days. Future timestamps are rejected without a skew allowance. The receiver never derives a new deadline from delivery time.
- One immediate transaction advances the highest observed receiver time and the oldest allowed creation time, removes obsolete entries, checks for conflicts, and records admission. A duplicate cannot move the original cutoff. An ID and fixed-size fingerprint may remain after a receiver cutoff until the sender deadline or the irrevocable creation floor prevents revival. No task payload is kept.
- With one operation and target, the receiver orders replaceable updates by source, generation and package. `send_seq` agrees with `sent_at_ms` in normal operation and takes precedence on ties or clock rollback.
- A separate marker stores the latest sequence, the maximum known creation time and whether that maximum covers the whole prefix. The receiver can extend a complete prefix one sequence at a time, starting at 1. A gap invalidates coverage, not the known maximum. The marker still counts against quota. Only a complete prefix whose maximum is at or below the creation floor permits deletion.
- One sender fixture persists the sequence and the maximum creation time together across restarts. It supplies `prefix_max_created_ms` as an already verified upper bound through that sequence, including undelivered requests. A smaller value than the known maximum is invalid. This experimental input affects cleanup only. It is not a wire contract or proof that a sender reported its history correctly.
- The rollback test queues sequence 1 at 400 ms, then receives sequence 2 at 110 ms after both clocks move back. Sequence 2 expires at 200 ms. With a 500 ms age limit, sequence 1 is stale at 610 ms and expires at 900 ms. Only then can a verified maximum of 400 ms free the slot. Without a bound, a gap can occupy one slot indefinitely.
- Each table admits at most three rows per source and five overall in this fixture. Capacity rejects new work rather than evicting live entries. A missing receiver record or missing table stops admission. Tests drive cleanup explicitly at startup and on receipt. There is no background worker.

The 11 admission tests run only on the host. A committed marker is not evidence of installation.

## Offline delivery candidates (host-only experiment)

Run `cargo test --locked --test intent_window delivery::` for the eight delivery scenarios. The full `intent_window` command also runs the 11 admission tests. A, B and each relay have separate temporary SQLite files. The tests pass typed messages between them. They use one target generation, one operation and synthetic, preverified inputs.

- A stores the original request, sequence and prefix maximum in one transaction. The fixture uses the counter as a numeric stand-in for a fresh request ID. An explicit resend replaces the retry candidate for that package, not another package or an in-flight copy. A failed replacement preserves the prior candidate and counter.
- A concrete request for B is enough for C to queue a delivery candidate. C needs neither an inventory subscription nor a business grant. It has no grant table. After reopening, a route to A or an unrelated device returns nothing. A route to B returns the original request. B alone decides whether to accept it. Clearing C returns a local row count only. It cannot confirm delivery, cancel a copy elsewhere or reset B's receiver state.
- A and C prune on reopen and before sending, caching, retrying or forwarding. They use the highest committed local time. The original sender cutoff never moves. Each queue uses the same three-per-source and five-total test limits as the receiver. B applies its own age limit, which can expire a request that C can still offer.
- A lost response leaves A unconfirmed. The test supplies a verified target decision and the corresponding request to A. Only an exact match ends retries, including a matching rejection. A delayed receipt for the previous request cannot remove its replacement.

These checks select candidates, not a retry schedule or a network route. They do not authenticate peers, synchronize real permissions, store receipt history, track task status or run updates. The fixture does not model a production wire format or an installation result.

## Resource model

One pool admits four sessions and six outgoing calls. Each session admits two outgoing calls and two running handlers, with room for two queued inbound requests. The queue only stores numeric IDs and typed parameters. The outgoing channel has four slots. These are test settings, not product defaults.

The frame payload vectors have a conservative capacity allowance of `(1 read + 1 write + 1 response encoder + 4 queued + 2 outgoing encoders) × 96 KiB + 1 LF byte` per endpoint. Count capacity, not the length after `truncate`. The tests check the actual capacities, including the inclusive frame boundary. The pool reserves by session count rather than allocating that whole allowance at startup.

This bound excludes Tokio buffers, parsed values, handler data, allocator overhead, kernel sockets and any future TLS layer. The `heap` test binary measures live Rust allocations on its own current-thread runtime, separately for a JSON decode, null replies and sample blocks. It checks the sample peak and net retention after warmup. It does not measure other threads, OS buffers or process RSS. The repeated two-pair test prints process RSS and elapsed time for comparison, not as pass/fail thresholds. It checks that all permits and runtime tasks return to baseline after each round. Test numbers are not device memory guarantees.
