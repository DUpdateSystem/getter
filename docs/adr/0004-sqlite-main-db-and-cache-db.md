# ADR-0004: SQLite main DB and cache DB

> Provenance: originally authored in `DUpdateSystem/UpgradeAll` as [`docs/architecture/adr/0004-sqlite-main-db-and-cache-db.md`](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0004-sqlite-main-db-and-cache-db.md) (`rewrite/flutter-getter-spine`); now owned by `DUpdateSystem/getter` per UpgradeAll `docs/V1_PLAN.md` §3.

> Status: Draft / living design record
> Date: 2026-06-21
> Project: UpgradeAll rewrite — Flutter APP + Rust getter core + Lua package repository model

## Decision

getter uses SQLite for backend storage.

The storage is split into:

1. Main DB: authoritative user and getter state.
2. Cache DB: derived/evaluated/provider/cache state.

Users manually corrupting backend storage is considered non-standard usage. getter may fail fast with a clear error.

## Main DB stores

- Repository registry and priority.
- Enabled/tracked apps.
- User source priority overrides.
- Ignored versions, pins, favorites.
- Migration records.
- Settings and credential references.
- Operation-specific durable records accepted by later ADRs. [ADR-0011](0011-lua-update-runtime-side-effects-and-events.md) explicitly excludes runtime task state from main/cache DB persistence.

## Local Getter identity

Bootstrap initializes a random UUIDv4 at `var/lib/getter/peer/node-id` below the data directory. This is an installation identifier, not a credential or a package ID. A dedicated file lock serializes first use. Cache resets do not change the UUID. An unreadable or invalid identity produces `peer.identity_unavailable` without replacing the file or blocking local startup. Peer operations must not proceed without a valid identity.

The UUID is portable only as a separate `node-id` file. [CLI and interactive backups](0006-package-centric-cli-command-contract.md#local-node-id-and-portable-backups) include it by default. Restoring the ID requires an explicit choice. A configuration-only restore preserves the current ID; a fresh installation initializes its own. A confirmed edit or ID restore uses the same lock as grant checks. A different ID invalidates the active grants. Before reusing an ID, Getter retires any inactive grant file still owned by it. It does not transfer credentials, peer grants, pairings, tasks, deduplication history, receipts, or cached inventories. A matching UUID cannot authenticate a different key.

If a grant book survives but `node-id` is missing, reject ordinary reads, backup and authentication. Never generate a new UUID on those paths. Only an explicit ID edit or restore can repair the ID, without inheriting grants.

Exclude the entire peer directory and `cache.db` (including journals, WAL and shared memory) from automatic device transfers and system restores that cannot ask for this choice. A raw copy of an entire data directory is not a configuration restore.

### Linux node signing key

A trusted Rust host calls `local_settings::local_node_key` before starting a peer session. It receives a rustls signer and the public SPKI, not private key bytes. Ordinary bootstrap, listing devices and saving an address do not need the signer. The call can block on the identity lock, key generation and filesystem sync. Keep it off the async session loop.

- Getter stores the ML-DSA-65 key as unencrypted PKCS#8 DER in `<data-dir>/etc/private-keys/node.pk8`. The directory is `0700` and the file is `0600`. This directory is beside `etc/portage`, outside configuration discovery and generic file RPCs.
- `var/lib/getter/peer/node-key.sha256` stores the 32-byte SHA-256 digest of the public DER SPKI. It detects a missing key or a changed seed even before pairing. Getter also checks the grant book's owner fingerprint when present. A UUID change does not rotate this key or transfer a grant.
- Use an existing, trusted data root. Getter requires the current effective user to own the root and both directory chains. Group or other write access is not permitted. Getter opens components relative to directory handles without following links. Both files must be regular, private and have one link.
- Under `.identity.lock`, only the absence of both files and the grant book permits first use. Getter syncs each temporary file, publishes it without replacement and syncs its directory. The key and fingerprint are **not** a single transaction. If publication stops between files, keep the original key and require explicit recovery. When both files match, Getter syncs both directories and their parents up to the data root before returning the signer. A visible rename alone is insufficient. A sync error prevents signing but does not replace either file. Never retry with a different key or change permissions automatically.

Exclude both paths from portable backups and automatic transfers. Restoring a UUID does not restore the signer. A raw profile copy can clone both files. Filesystem permissions do not protect against processes running as the same user. Loss of both files and the entire grant book is indistinguishable from first use. Linux storage does not define Android key management.

### Protected embedded signing key

A trusted embedder supplies a `KeyProtector` to [Getter](../../crates/getter-operations/src/local_settings/node_key.rs). It must seal the new PKCS#8 with a fresh platform key, refuse an existing alias, and never create a key on open. Getter retains the signing algorithm, SPKI fingerprint, identity lock, grant-owner checks and durable publication rules above. It stores only `node-key.sealed` and `node-key.sha256` under `var/lib/getter/peer`. Never include either in backups or device transfers. Android does not compile the plaintext key path.

Only an absent sealed file, fingerprint and grant book permit a creation attempt. A surviving platform alias must still block it. Failure to open the protected file, a missing alias, partial publication, a changed key or a damaged grant book stops authentication. Preserve the evidence for explicit recovery. Reopen even the first sealed key and verify its fingerprint before use. Loss of all local evidence including the platform alias cannot be distinguished from a new installation.

### Pending device addresses

`var/lib/getter/peer/seeds.json` contains local addressing hints, never authentication or authorization. Getter locks the read/change/write sequence with `.seeds.lock` and replaces the file atomically. The file is limited to 1 MiB. Invalid data and symbolic links fail closed. The registry is not part of `cache.db`, a portable configuration backup or Android automatic transfer.

A pending entry has an opaque local `key`, `id: null`, a display name and `seeds` (one manual address, or none if an old address needs correction). The key selects a record for editing or a targeted dial. No address, local record key or restored UUID proves ownership of a remote key. A saved target retains the key, address, label, edit version and, for a paired address, the local registry generation and both identities. Missing versions on older entries mean zero. Getter omits zero versions and empty manual address lists on disk so a rewrite does not expand older registries with default fields. Promoting an imported address preserves its exact label, including whitespace. Editing increments the version even if the operator later restores the original values.

The host can supply the old device names and RPC endpoints once. An unavailable host supplies no list and does not finalize migration. Getter commits the imported entries and `legacy_imported` together, even for an explicitly empty list. Later imports do nothing, so removing an imported device is permanent for this registry. Getter keeps only the host and port of recognized legacy TCP or HTTP(S) endpoints. The original preferences remain available for rollback. Old tokens are not imported. New changes are not mirrored to old preferences.

### Local peer grants

`getter_operations::local_settings::grants::PeerSession` is a Rust integration boundary for a trusted transport. Its inputs are the local and remote UUIDs and the SHA-256 fingerprints of the two authenticated SPKIs. It is not a wire DTO. Neither generic JSON-RPC nor `local.settings` accepts a caller's assertion of a verified identity. Only the host test currently supplies this transport.

`var/lib/getter/peer/grants.json` is local to the granting device. Getter initializes an empty registry with a random generation and the local identity at first authenticated contact. It does not bind a remote peer until the transport has obtained both confirmations. Each remote UUID is bound to one key fingerprint. A different key for a known UUID requires separate recovery, not automatic replacement. An explicit empty permission list is a binding with no privileges. A missing binding is not an empty grant.

An initial decision creates revision 1. A local replacement requires the current revision, advances it once, and can revoke all access. Another initial decision cannot overwrite a binding. Each dispatch reads current local policy under `.identity.lock`; missing, malformed or mismatched identity, generation or policy must deny access. The file is limited to 1 MiB, replaced atomically, and excluded from portable backup and generic configuration reads and writes. A confirmed ID edit or restore can still repair an unreadable regular `node-id`. A damaged grant registry prevents ID replacement because Getter cannot safely identify stale grants. It does not discard the damaged registry. A new local UUID cannot use the previous registry. Its first authenticated contact starts a new generation. A delayed writer from the previous generation cannot change it.

A grant created by a TLS review includes `confirmation`, the lowercase SHA-256 digest of the channel binding for that review. Never persist the channel binding itself. The marker is public and identifies a common approval round. It is not a credential, permission revision or proof of a remote write. Permission edits preserve it. Two older records without a marker can still resume together. An older binary that rejects unknown grant fields cannot load a new marked record. Do not remove a marker to force compatibility.

If only one record exists or the markers differ, require both operators to check the fingerprints again. Only a device with a record can verify continuity with the stored key. Never replace a mismatched key for a known UUID. A retained record supplies its current permissions, even an empty list. Check the local permission revision before sending confirmation and again under the commit lock. On success advance it once, preserve the subscription and manual addresses, and replace the marker. Reject old authorization calls, in-flight inventory commits and cached permission replies from the previous round. Keep previously verified inventory for the same binding. A duplicate pending address is removed only after the retained grant commits. A failed cleanup can leave that pending hint, not roll back the decision. The scheduler receives the committed binding's manual edit versions, not the removed alias. An online owner for the same confirmation round wins over a duplicate. A different round displaces it only when the local revision captured at admission is higher. This comparison never reads the peer's revision or reacquires the identity lock. The displaced serving future stops without removing the new owner. Cancellation never changes the retained record.

The [local permission editor](0006-package-centric-cli-command-contract.md#permissions-for-a-paired-device) works without a session. Its `base_hash` covers the grant book generation, binding lifetime, both UUIDs and key fingerprints, the permission revision and the selection. Checking only the revision could overwrite a new pairing that also starts at revision 1. Getter checks the hash and replaces the existing grant under the same identity lock. Changing a manual address or a different peer's grant does not invalidate the edit. The hash is a local edit precondition, not a credential. The next permission check uses the saved grant without waiting for a reconnect or a remote acknowledgment.

`PeerSession::allows` tries the identity lock without waiting for a writer. A missing or mismatched binding returns `Ok(false)`. A busy lock or an unreadable grant returns an error. Only `Ok(true)` permits a read. Reading and decoding the local file are still synchronous. The [authenticated inventory experiment](../../tests/peer-session/tests/identity/inventory.rs) checks `inventory` separately at dispatch for the manifest and every requested block. A manifest, a known digest and a cached grant convey no authority for the next request. Revocation cannot recall a reply already authorized.

### Manual addresses on confirmed peers

The host attaches the dial target to `PeerSession` before review. `Target::incoming` supplies only a display address. An inbound socket's source port never becomes a manual seed. The host checks the saved target before sending confirmation. Getter checks it again under the write lock. An edit or removal invalidates that attempt. A saved address for a bound peer cannot switch the expected identity.

`commit_confirmed` writes the peer, the local grant and the manual address in one atomic replacement of `grants.json`. Old grants without `manual` have no known addresses. After both ends report a binding, `resume_bound` can add another address for the same authenticated UUID and key. It deduplicates canonical addresses within that binding. It does not load presets or change the permission revision. Editing a hint does not verify its new destination. Removing even the last hint does not revoke permissions or unpair the device.

Getter takes `.identity.lock` before `.seeds.lock`. An active grant takes precedence over a pending entry with the same record key. A later registry write can discard this hidden copy. Before editing or removing a bound address, Getter discards hidden copies first. If the grant write fails, the original grant still supplies the address. Before changing a valid local UUID, Getter copies its manual addresses back to the pending registry. The new UUID cannot inherit bindings or permissions. If the pending file cannot hold the hints, the ID change fails before replacing the UUID.

### Local unpairing

[Unpair](0006-package-centric-cli-command-contract.md#unpair-a-device) compares a hash of the registry generation, owner and whole grant, including address edit versions. Preview makes no change. Under `.identity.lock` then `.seeds.lock`, discard pending copies of promoted keys. Only on request, stage the manual entries as pending, with incremented edit versions. Until the grant replacement succeeds, the active grant hides these copies. A staging failure does not remove the grant.

Replace the grant with a `retired` entry mapping that peer UUID to a fresh local UUID. This entry contains no address, fingerprint, permission or subscription. It counts toward the 1 MiB limit. The next pairing consumes this entry and records the value as `peer.binding`. An absent lifetime is the original format. Ordinary confirmation recovery preserves it. This lifetime is local, not the TLS confirmation marker. It scopes edits, session checks, scheduling and cache reads and writes. Even pairing the same UUID and key again cannot reuse the old subscription, snapshot or revision floor. Inaccessible cache rows need not be physically erased. Never strip these fields to downgrade a registry.

The daemon or embedded host captures a process-local notification sequence under the identity lock. After a successful removal, it wakes old reviews and stream owners. When notifications match or coalesce, check the atomic registry snapshot without taking the identity lock again. End the old task if the lifetime changed or cannot be verified. Hold a shared process-local unpair publication gate inside the owner mutex across both one-shot and managed handoff's final liveness check and slot commit, while unpair holds that gate exclusively across the on-disk `grants.json` replacement and `UNPAIRED` publication; any in-process unpair published before the handoff gate closes rejects the old stream even after same-UUID/same-key re-pairing without retaking `.identity.lock` or holding locks across `.await`, and post-handoff one-shot streams still rely on caller `unpair_watch` and dispatch-time `allows`. A kept address has a new edit version: an unanswered review of the previous edit cannot suppress the next review on either an individual watcher or the shared queue. This is cancellation in the managing host, not an interprocess file watcher, a remote deletion or a substitute for checking the current grant at dispatch.

### Remote permission copies

`PeerSession::granted_permissions` reads the revision and selection from the same local grant. It does not disclose other grants, addresses or edit hashes. The [host experiment](../../tests/peer-session/README.md#grant-refresh-on-authenticated-streams-host-only) requests this projection once when it opens an authenticated session. The trusted host must associate each reply with the session that requested it.

`RemotePermissions` keeps one advisory copy in memory per binding. It checks both UUIDs, both key fingerprints, the local registry generation and the active binding. Both the projection and the copy check try the identity lock without waiting. A busy lock prevents that refresh and leaves any prior copy intact. Local edits still take the regular blocking lock.

`PermissionSync` and `PermissionRefresh` own the per-peer authenticated-stream refresh lifecycle in Getter while the host adapter only issues `permissions.get {}` on that stream without holding locks across `.await`. Binding checks both the local identity and peer UUID and verifies the active grant on disk under the sync mutex so a stale session from an earlier round cannot rotate state backward or invalidate a newer round's refresh, preserves prior advice across same-round reconnects, rotates to a fresh `RemotePermissions` on a verified new confirmation round or re-pair, and rejects late replies from superseded streams or rounds.

No reply means unknown or the last known selection, not revocation. Only a higher positive revision can replace a known selection, including with an empty list. A duplicate is harmless. A conflicting selection at the same revision is invalid. The copy cannot change a local grant or authorize a request. It never enters a backup.

`getter_rpc::pairing::session::PeerSessions` (keyed by `(local_id, peer_id)`) runs `permissions.get {}` refresh (via `PermissionSync`) and lightweight `heartbeat` (`"pong"`, never `world.list`) on separate schedules over authenticated TLS streams using bounded Karet JSON-RPC. `LocalHost::with_sessions`, `LocalHost::protected_sessions`, and `Incoming::accept_session` wire outbound contacts, incoming streams, and the 30-second `SavedQueue` (with `with_network_wake` and `watchPeerReviews` publication) to `PeerSessions`, while `HostControl` and the local-only `local.settings` control surface (`peer_network_recovered`, `peer_remote_permissions`, never exposed on ordinary RPC or web forwarding) expose early network-recovery wake and peer-ID-keyed advisory permission readout. Product networking stays off by default: default `getter daemon` startup and short-lived CLI commands never open a listener or start a background peer host.

The exchange does not implement unpairing or rekeying. There is no product listener or product RPC for this exchange.

### Local pairing runtime

A host may create one `getter_rpc::pairing::PairingInbox` per local runtime and data directory. The host supplies a trusted transport and a nonblocking way to show the review. The inbox holds at most its configured number of saved-key attempts and the same number of pending reviews. Each active saved key has one owner. The connection owner retains the stream. The local UI receives only the review fields, never the channel binding or the stream. A decision consumes one matching ID in this inbox. The slot stays occupied through confirmation. Dropping the owner releases its registration.

`connect_saved` reads the current target on each round. After 30 seconds it tries one address. Retry time starts at the actual attempt, without replaying missed ticks. The host supplies a separate dial deadline. The host checks the supplied deadline after it prepares the notification and before it enqueues it. Only a successful enqueue before the deadline counts as publication, even if the host returns later. Expiry before enqueue does not suppress the next prompt. Only a published review that expires without an answer suppresses repeated prompts while the peer remains reachable. The pending stream closes in either case. A reported `Unreachable` allows a fresh review after contact returns. An explicit cancellation ends the attempt. A timeout alone does not re-enable a suppressed prompt. An identity or binding mismatch needs operator attention. Only the trusted transport can confirm the peer. Timed dial and confirmation futures collect evidence without adding grants or merging addresses. The owner checks the exact clock on completion because timers can round up to the next millisecond. Late evidence cannot trigger a local write. After acceptance, the synchronous admission callback rechecks local state and persists the result. Only then can the owner report success. A slow write does not retroactively expire accepted evidence. A write failure reaches both local callers. A confirmed connection passes back to the host, which then owns its lifecycle.

For continued contact, `PairingInbox::watch_saved` reserves one owner slot per pending key or confirmed binding. `SavedPeer::run` retains that slot while the host uses the authenticated stream. The host returns `Ok(())` only after disconnect. Getter then waits one 30-second interval and reads the current target again. Dropping the task or returning a terminal error releases the slot. The one-shot `connect_saved` checks its owner token and releases the slot under the same mutex at handoff. A waiter replaced during the final dial cannot hand off a second stream. Registration classifies the key and reserves the slot under that mutex, without waiting for a busy identity lock.

`SavedBinding` groups the manual addresses of one grant by registry generation, binding lifetime and both UUIDs and key fingerprints. Permission edits do not change the group. Each offline round selects one current hint, starting at the requested key. After refusal or timeout, Getter looks up the last attempted key in the current list and tries its successor. If the key disappeared, it starts at the preferred key or the first remaining address. Removing the last address stops dialing without deleting the grant. A changed identity or generation invalidates the old target even if the address and its key remain unchanged.

Both `connect_saved` and `run` require their Rust admission callback to return the binding from `PeerSession::admit_saved` instead of `()`. This does not change a wire or CLI command. The host must not look up a pending key after admission: merging a duplicate can remove it. Both paths compare the admitted binding and the slot token under one mutex before handing off the stream. A verified stream can replace a waiting owner, but cannot displace an online one. The old waiter cannot release its successor's reservation. One-shot tracking ends at handoff; use `run` to retain ownership while online. Neither the owner slot nor the address proves identity on the next connection.

The [host check](../../tests/peer-session/README.md#saved-address-to-same-stream-heartbeat-host-only) supplies a loopback transport. Neither `local.settings` in the shipped bridge nor the one-shot CLI starts a listener or a retry task.

### Queued contact and shared limits (host only)

`PairingInbox::with_dial_limit` separates active owners from concurrent saved dials. `new` still permits one dial per owner. After the retry timer expires, the task waits for a FIFO permit before reading the current target. The dial deadline and the next retry interval start at the attempt, not on entry to the queue. A timeout, failed contact or completed handshake releases the permit. Review and online use retain the owner but not the dial permit.

A host with more groups than owners must not start a permanent `run` task for each row. `SavedSchedule::snapshot` reads all dialable keys and their pending status or complete binding under one identity lock. It filters hidden pending copies and picks the first manual key of each active grant. A CLI list is not the source of scheduling identities. `PairingInbox::saved_queue` creates one `SavedHandler` per group after that snapshot succeeds. `SavedQueue::run` orders groups by due time and snapshot index. It starts at most the inbox owner limit in concurrent turns. The handler calls `SavedPeer::run_turn` once and returns its result unchanged. The queue preserves handler state on retry and reports a terminal error to that group's `stopped` callback. A task panic ends the queue with a `JoinError`.

A turn tries one address. It keeps the reservation through review and any online session. On retry it releases the reservation and returns the due time, binding or pending key, address cursor and review suppression state. A displaced waiter cannot requeue itself. A terminal error stops that group. Online sessions share one local pool. A full pool declines the stream, not the committed binding.

Getter records the winning queue index under the owner lock when it hands off a verified binding, before the host tries the pool. The queue records the current owner of each turn until collection. Handoff replaces the pending owner and invalidates displaced turns, including those that released their slot but have not returned their result. A displaced waiting entry retires silently before reservation. The row index cannot establish identity.

For scheduling only, a `WouldBlock` identity lock error means `IdentityBusy`. If the initial read contends, the host gets no partial snapshot. Getter retries the whole read after one interval. It cannot attach an old list key to a new grant generation. A busy lock at reservation or target selection defers the group for one interval. It does not discard the address cursor or reset review suppression. A missing target, corrupt registry or mismatched binding is not lock contention.

Preparing a queue excludes a second queue or individual saved watchers on that inbox. An existing saved watcher also prevents queue preparation. This does not exclude local `resolve` and `submit` calls. Dropping the queue future aborts its tasks. The queue claim expires when the last turn releases it.

`SavedQueue::run` uses the initial set of groups. `SavedQueue::run_watching` also checks the local registry every 30 seconds, even when empty. Each check reads the binding and all manual keys and edit versions together. It does not read a remote inventory. Missed checks do not accumulate. New or repaired groups enter the due queue immediately, subject to the same owner and dial limits. The queue drops missing waiters. Existing groups keep their handlers, retry deadlines and address cursors. A refresh does not replace an active review or stream. Address removal is not revocation.

A queued dial reads all manual keys and versions under the same lock as address selection. Cancellation stops that edit, even if it changed after the last scan. A late result for an older edit cannot overwrite a newer stop. An unanswered review stays suppressed across scans until the target changes or contact fails with `Unreachable`. A later edit can prompt again. It cannot accept an old decision. On authenticated alias admission, a terminal session error stops the resulting binding, not the discarded pending key. The merge returns the manual keys and versions from the same locked operation. They do not participate in binding equality. A later edit remains distinguishable even if another writer takes the lock immediately after admission.

The registry scan and the running-owner snapshot share the handoff lock. A refresh can see a new grant before the original turn hands it off. The queue skips the group if any of its keys is still awaiting that handoff. After handoff only the verified binding owns the stream. If a local ID change returns the same manual key to the pending list, the old stream cannot hide that unverified hint.

A failed full scan pauses new turns until a successful scan. It leaves existing tasks alone. A storage error during reservation or target selection defers that group. The host receives read errors other than lock contention. A storage error after contact starts is terminal for the attempted group. A refresh must not replay a failed admission or write. This state belongs to the running queue, not the backup or the registry.

Only the [loopback host](../../tests/peer-session/tests/identity/fleet.rs) exercises the transport with these entry points. It supplies transport, notifications and the session pool. Neither mode starts a service. The limits are not product defaults.

## Cache DB stores

- Evaluated package metadata.
- Lua validation results.
- Release candidates and selected latest versions.
- Artifact metadata.
- Provider response cache.
- Search index.
- Complete copies of remote software inventories, never local update decisions or task receipts.

### Peer inventory copies

`cache-peer-snapshots-v1` adds a table to `cache.db`. Existing readers can ignore the table. It does not change the main DB or the cache contract version. The migration is additive and safe to repeat.

The caller authenticates the source and verifies the complete ordered list against its approved root before storage. `CacheDb` stores one row per source with the source generation, revision, original capture time, root and six-field app list. The preview and cache share the `PeerApp` type. A cached status describes the source at capture time. It must not trigger a local install or overwrite local settings.

One conditional SQLite statement replaces the entire row only for a higher revision in the same generation. A higher revision advances the record even when the content did not change. A late revision, equal revision (including a conflicting root) or different generation leaves the row unchanged. Both replacement and clearing use explicit transactions that commit only on success. A failed write preserves the old rows. A caller must not publish a rejected candidate as current. No generation transition policy is implied.

A missing row means unknown. A stored empty list means known empty. Clearing one or all peer copies removes their revision information too. It does not clear other caches. The caller must re-establish trust on the next import. This storage operation does not grant access, open a network connection or persist update intents.

### Local inventory publication

Only a trusted local worker starts a capture. `InventoryRuntime::capture` uses the active local grant book and can run before reconnect. The session-specific `PeerSession::publish_inventory` also requires that peer's binding. The capture callback supplies a completed `StartupSnapshot` for that data directory. Getter projects `peer_summary()`, sorts by package ID and checks package IDs, duplicates and block limits before committing a version. The 16 KiB string limit also applies here. Neither startup alone nor a peer request publishes data.

`var/lib/getter/peer/inventory-head.json` persists the owner UUID and key fingerprint, publication generation, revision, original capture time, manifest root and a local damage checksum. The body stays in memory. The file is not portable configuration and does not live in `cache.db`. A fresh capture of identical contents reconstructs the body without changing the revision or capture time. A new local UUID starts a new publication generation. A different key for the same UUID or a malformed file stops publication. Loss of the file starts a new generation, not an automatic transition for existing subscribers.

Getter checks the saved record under the identity lock before and after capture. It releases the lock for capture and content validation. A changed binding or record rejects the pending result. Each successful capture advances a local `capture_seq` even if the content is unchanged. This prevents a slower capture from restoring a removed package. Only a changed root advances the public revision. The checksum covers the head and `capture_seq`. Peers see only the head.

On Unix, Getter opens the parent directory before replacing the record. If the open fails, the prior record stays intact. If directory sync fails after replacement, the error reports that the record is visible but durability is unconfirmed. A retry with the same content keeps the visible revision.

Getter checks grants before consulting the host and again when it checks the stored head. An in-memory snapshot remains readable after an identical capture if its public head still matches the stored head. A remote request never triggers a local capture.

### Inventory subscriptions on authenticated connections

One `InventoryRuntime` per profile holds the completed local summary and ordered block digests for all admitted streams. The runtime checks the profile, binding, current `inventory` permission and published head before serving a manifest or block. A head also requires `cache`. A read before local capture returns `null`, even if an earlier process published a version. A known empty summary has a manifest with no blocks.

The [local editor](0006-package-centric-cli-command-contract.md#inventory-subscription-for-a-paired-device) and `PeerSession::set_inventory_subscription` record local interest on an existing binding under the identity lock. Neither changes permissions or their revision. The optional `inventory_subscription` in `grants.json` is a local UUIDv4, never a credential or part of a permission reply. A missing field means unsubscribed. Repeating the current choice is a no-op. A new subscription gets a fresh ID, so a late transfer from the prior subscription cannot commit.

Unsubscribing moves that ID to `inventory_reset` and keeps the last verified copy. The reset marker prevents a stale enable from undoing a later unsubscribe. It never enables a transfer. The next enable removes it. Both fields must be canonical UUIDv4 strings when present and cannot coexist. An explicit `null` is invalid and stops loading or rollback without a write. Old records with neither field need no conversion. The editor checks `base_hash` over the book generation, both identities and both subscription fields. Address and permission edits do not invalidate it.

Before rollback to a reader that rejects either field, close local editors, stop peer activity and call `InventoryRuntime::clear_subscriptions_for_rollback` from the current local host. It removes both subscription fields under the identity lock, including from a book left inactive by a node ID change. It neither reactivates that book nor changes addresses or permissions.

The host starts one check on admission. No subscription means no inventory request. The host supplies the `InventoryStream` adapter for head and bounded block transfer. Getter chooses the origin from the binding, plans the transfer, checks the second head and rechecks the subscription under the identity lock at commit. The adapter checks the original subscription before every manifest and block request, including retries. Unsubscribing cannot recall an in-flight request, but stops the next one even after resubscribing. No identity lock spans network I/O.

Idle links share a subscription scan at the profile's 30-second settings reload. A new active subscription ID for the same grant book generation and both bound identities triggers one check on that stream. This includes unsubscribe followed by resubscribe between scans. An unchanged ID, a repeated enable or a disabled subscription triggers none. A busy identity lock defers the scan. A short periodic timer can recheck its setting sooner without postponing this scan. The in-memory index only signals interest. It never authorizes a request.

The link records the subscription seen at the start of each attempt, not a later value read after the transfer. A new choice during a transfer can therefore trigger a later check. A failed attempt does not by itself request another check every 30 seconds. Hints, admission, network recovery and the configured interval remain independent triggers.

A trusted local host can call `InventoryRuntime::network_restored` after connectivity returns. The signal wakes existing followers of that profile, including the accepting side. It is not a peer request or a publication. A check covers pending recovery signals up to its start. Signals during a transfer can request one follow-up, shared with any pending hint. A new stream starts with its admission check, not a replay of old signals. Each attempt rechecks the subscription and the origin's permissions. No signal starts a dial, a capture or a provider refresh.

`CacheDb::try_open_for_peer` sets the SQLite busy timeout to zero for that connection only. A busy writer can skip a check without changing the normal startup policy. Storage operations are still synchronous.

### Publication hints on the existing stream

`InventoryLink` belongs to one authenticated session. The host runs both directions until that stream closes. The publisher records whether the last head request on that stream was authorized, including a request that returned `null`. A head read never confirms that the peer stored that version. For example, a second read can detect a newer publication and invalidate an older transfer. A successful local capture signals the first available body or a changed public head after releasing the file and publication locks. A changed local `capture_seq` alone does not signal. A new process can restore the same version after a peer has seen `null`.

Before sending a hint, Getter checks for prior interest on that stream, current local authorization and an available head. The test transport sends `inventory.changed {}` through the existing bounded request queue. The reply is `null`, not evidence of storage. The receiver rechecks its local subscription and requests an authenticated head. At most one follow-up check waits behind the current transfer. A hint cannot supply data, grant access, request startup or select an origin.

Unsubscribe is local. A publisher may still send an empty hint on a previously interested stream, but the recipient does not fetch without a subscription. The host does not retry lost hints or observe captures in other processes. A later reconciliation can recover missed changes. No subscriptions, hint state or stream tasks are added to portable backups.

### Direct inventory binding

`cache-peer-binding-v1` adds nullable `binding` and `head_hash` columns to `peer_snapshots`. A short `BEGIN IMMEDIATE` transaction serializes schema checks, changes and migration markers across processes. Existing rows remain unbound. The unscoped read and write methods only operate on unbound rows. Clearing by source UUID still removes its one row. The main database and cache contract version do not change. On rollback, disable peer sync and leave the column intact. Do not run a pre-binding peer writer against a bound cache.

`PeerSession::inventory_for` requires the subscribed UUID to match the authenticated peer and the local binding to remain active. The cache scope hashes the local grant book generation and both UUIDs and key fingerprints. Grant revisions and addresses do not change this scope. A different binding cannot read or reuse the row. Only a complete verified replacement for an active binding may start a new scope, even at a lower revision. Within a scope, the publisher's generation and revision retain the ordering rules above. A generation change needs separate recovery.

The cache stores a SHA-256 checksum of the binding, source ID, generation, revision, capture time and root in the same row. A read checks the header before returning data. A writer checks the stored header inside the write transaction before comparing revisions. A mismatch is an error, not a missing snapshot or a lower revision. The checksum detects local corruption. It cannot authenticate a publisher or detect a deliberate rewrite of the entire row.

The [offline reader](0006-package-centric-cli-command-contract.md#cached-inventory-for-a-paired-device) derives the same scope from the active grant book under the identity lock. It does not construct a live session. The reader opens the existing cache read-only without migrating it or waiting for a SQLite writer. One deferred read transaction sees the schema, migration marker and row from the same snapshot. A missing cache, pre-binding schema or row outside that scope supplies no copy. A binding migration marker with missing columns is a storage error. Readers select the binding before checking the header. Writers still verify the header of any row they would replace, even in another scope. Getter recomputes the ordered root before displaying any apps. A local read needs neither a current subscription nor a manual address. It grants no forwarding rights.

For a direct read, the trusted host must request `inventory.head` on that origin's own authenticated stream. Getter checks the local `inventory` and `cache` grant together at the origin before it reads publication metadata. A head includes the origin UUID and SPKI fingerprint, a publication UUID, a positive revision, the original Unix capture time and the ordered manifest root. An unpublished inventory is `null`. An equal revision with different metadata is a conflict. A relay's statement is not origin authentication.

For a new revision the host stages verified blocks, then requests the head again. Getter requires the same header, exactly six fields per app and the matching root before writing. The direct profile uses slot 1 solely for framing. The root covers a compact JSON manifest with `node` followed by `blocks`, one SHA-256 digest per compact, key-sorted app object. The limits are 128 apps, 64 KiB per block and 1 MiB total. Getter rechecks the active binding under the identity lock through the conditional SQLite write. No network wait holds the lock. A lost write race never publishes the staged list. A later revocation cannot recall an already authorized response.

### Verifying an existing routed copy on Linux

The [trusted Linux host](../../tests/peer-session/README.md#signed-inventory-from-an-offline-publisher-linux-host-only) can call `InventoryRuntime::signed_head` for an authorized recipient. It signs only the current local publication, not caller-supplied bytes. ML-DSA-65 signs the compact UTF-8 JSON array `["getter.inventory.head.v1", head]`. The typed head fields, in order, are `source_id`, `source_fingerprint`, `generation`, `revision`, `captured_at_unix` and `root`. The envelope contains `head`, `spki` (DER) and `signature`. Both byte strings use standard padded Base64.

`reconcile_copy` loads the requested publisher's active binding and subscription. It checks the supplied key against the stored SHA-256 fingerprint and verifies both the initial and confirmation heads. The host cannot select a different key by changing routes. A missing offer (`null`) means unknown. It never clears a copy. A bare direct head is not a proof. Direct and routed transfers share the same scope, revision checks, block verification and conditional commit. The receiver stores the verified snapshot, not a transferable proof. No schema change is required.

The signature proves provenance, not freshness, entitlement or confidentiality. A bridge needs no business grant. The receiver-only fixture starts with synthetic plaintext. Do not expose it as a network service.

### Preparing a delta for an offline recipient on Linux

The trusted Rust host records `PeerSession::inventory_binding` during a confirmed connection. This local key covers the grant-book generation and both identities. It is neither proof of a request nor permission to read. After a restart the host must authenticate the demand independently. `InventoryRuntime::signed_delta` checks the saved scope against the current recipient and requires `inventory` and `cache` before and after preparing one immutable response. It does not create a session. No grant returns `None`; no publication returns `Some(null)`. A mismatched scope or stale publication is an error.

The response contains the signed head, the complete ordered manifest and a map of missing apps keyed by digest. The host must protect the response for that same recipient before routing it. The [staggered handoff experiment](../../tests/peer-session/README.md#staggered-inventory-handoff-linux-host-only) uses a test-only cache table on A and one exchange per prior direct B–C connection. Neither its table nor its key files are part of the application schema, backups or migration.

## Cache invalidation keys

Cache keys should include repo id, repo revision/hash, package file hash, Lua API version, getter/package schema version, platform target and permissions/network mode.

## Repo source files

Package Lua files live in filesystem repositories, not inside the main DB. SQLite records repository path/revision/priority and evaluated/cache results.

## Rationale

SQLite is chosen over transparent text files for backend state because mobile app data needs atomic updates, reliable migrations, consistent concurrent operations and robust cache/query behavior. Text-like transparency is preserved at the package repository layer through Lua files.


### Discovered peer addresses and session refresh refinements

`PeerSessions::serve` acquires a session pool slot before calling `PermissionSync::bind` so a `Busy` rejection never bumps the epoch of an active stream for the same peer. `PeerSession::try_grant` maps non-blocking `.identity.lock` `WouldBlock` errors to `Failure::IdentityBusy` (leaving real I/O failures as `Error::Storage`). Permission refresh retries reuse the stream's bound `PermissionRefresh` epoch handle via `try_observe` without re-binding, so an older stream cannot bump a newer stream's epoch and stops immediately on `BindingMismatch`.

Per-device discovered peer addresses live separately from manual hints in `var/lib/getter/peer/discovered_addresses.json` (mode 0600, atomic write, 512 KiB cap, scoped to the active `(owner_id, book.generation)`, excluded from backups, and pruned on unpair). Each `SignedAddressAnnouncement` carries an independent per-device monotonic `revision`, a bounded `expires_at_unix` TTL (max 3600s), an explicit `AddressScope` (`loopback`, `private`, `global`), canonical endpoints (max 8 per peer), and an ML-DSA-65 signature over `("getter.peer.addresses.v1", announcement)` verified against the paired peer's stored original public key.

`PeerSessions::serve` handles authenticated `addresses.get {}` requests (re-verifying the active grant on dispatch) and pulls signed announcements on a separate schedule, propagating other paired peers' unexpired announcements only when `scope.allows_propagation_to(target_scope)` and never echoing the recipient back to itself. Advertising local listening addresses via `LocalHost::advertise_addresses` is opt-in and empty by default; inbound ephemeral source ports are never saved. Manual addresses in `grants.json` and `seeds.json` are never overwritten by discovered addresses and remain editable as both the starting point and the final fallback in `SavedBinding::select_target` (`manual -> discovered -> manual`). Local-only `local.settings` action `peer_discovered_addresses` is exposed only via `core_bridge.rs` and `api_proxy` (never ordinary RPC/web forwarding).

### Production `PeerSessions` / `LocalHost` Inventory Sync Wiring (Item 3)

`LocalHost` owns one process-lifetime `InventoryRuntime` per profile, attaches it to `PeerSessions`, and wakes `InventoryRuntime::network_restored()` alongside `SavedQueue` on `notify_network_recovered()`. `PeerSessions::serve` handles authenticated `inventory.head {}`, `status.get { node, block? }`, and `inventory.changed {}` requests over Karet JSON-RPC (with `PER_PEER = 4` matching `OUTBOX = 4` across the four independent schedules) and drives `InventoryLink::announce` + `InventoryLink::follow` via `SessionInventoryStream` (delta-by-digest reuse of verified cached blocks, per-block SHA-256 + manifest root + size-budget verification, and atomic `CacheDb` replacement). Local-only `local.settings` action `peer_inventory_capture` triggers a local startup snapshot capture into the host's `InventoryRuntime` via `core_bridge.rs` and `api_proxy` (rejected with `-32601` on ordinary RPC).
