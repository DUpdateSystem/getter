# ADR-0006: Package-centric getter CLI command contract

> Provenance: originally authored in `DUpdateSystem/UpgradeAll` as [`docs/architecture/adr/0006-package-centric-cli-command-contract.md`](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0006-package-centric-cli-command-contract.md) (`rewrite/flutter-getter-spine`); now owned by `DUpdateSystem/getter` per UpgradeAll `docs/V1_PLAN.md` §3.

> Status: Draft / implementation slice accepted
> Date: 2026-06-21
> Project: UpgradeAll rewrite — Flutter APP + Rust getter core + Lua package repository model

## Decision

The getter CLI is a first-class user-facing interface for exercising Rust getter behavior without Flutter.

The supported rewrite CLI vocabulary is package/repository-centric. New commands should use `repo`, `package`, `app`, `storage`, and `legacy` nouns. The old `hub` noun is not a new domain model; it is kept only as a temporary Phase 1a compatibility command for legacy/background plans and must not grow into a hub-app architecture.

Initial implemented grammar:

```text
getter --data-dir <path> init
getter --data-dir <path> startup [--peer-summary] [--inventory <installed.json>]
getter --data-dir <path> config node-id [--random | --set <uuid> --confirm]
getter --data-dir <path> config peer-reconcile [--seconds <n>]
getter --data-dir <path> config pairing-permissions [--permission <list|none>]
getter --data-dir <path> peer list
getter --data-dir <path> peer add <host:port> [--name <name>] [--permission <list|none> | --force]
getter --data-dir <path> peer edit <key> <host:port> [--name <name>]
getter --data-dir <path> peer remove <key>
getter --data-dir <path> peer unpair <uuid> [--base-hash <hash> --confirm [--keep-addresses]]
getter --data-dir <path> peer permissions <uuid> [--base-hash <hash> --permission <list|none>]
getter --data-dir <path> peer inventory <uuid>
getter --data-dir <path> peer subscription <uuid> [--base-hash <hash> --inventory on|off]
getter --data-dir <path> config backup
getter --data-dir <path> config restore <backup.json> [--confirm [--restore-id]]
getter --data-dir <path> backup export [--output <path>]
getter --data-dir <path> backup restore <path> [--restore-permissions]
getter --data-dir <path> app list
getter --data-dir <path> repo list
getter --data-dir <path> repo add <repo-id> <path> [--priority <n>]
getter --data-dir <path> repo eval <repo-id>
getter --data-dir <path> repo validate <path>
getter --data-dir <path> package eval <package-id> [--repo <repo-id>]
getter --data-dir <path> storage validate
getter --data-dir <path> update check --fixture <fixture.json>
getter --data-dir <path> runtime script --script <script.json>
getter --data-dir <path> debug fake-task submit --request <request.json>
getter --data-dir <path> debug fake-task run <task-id>
getter --data-dir <path> debug fake-task list
getter --data-dir <path> debug fake-task cancel <task-id>
getter --data-dir <path> debug fake-task events --after <cursor> --limit <n>
getter --data-dir <path> debug fake-task install-result <handoff-id> --status <accepted|succeeded|failed|canceled>
getter --data-dir <path> autogen installed preview --inventory <installed.json>
getter --data-dir <path> autogen installed apply --preview <preview.json> (--accept-all|--accept <package-id>...)
getter --data-dir <path> autogen fdroid preview --index <index.xml> [--package <package-name>...] [--inventory <installed.json>]
getter --data-dir <path> autogen fdroid apply --preview <preview.json> (--accept-all|--accept <package-id>...)
getter --data-dir <path> autogen github preview --owner <owner> --repo <repo> --android-package <package-name> --releases <fixture.json> [--display-name <name>] [--asset-include <regex>] [--asset-exclude <regex>] [--include-prereleases]
getter --data-dir <path> autogen github apply --preview <preview.json> (--accept-all|--accept <package-id>...)
getter --data-dir <path> provider github releases --owner <owner> --repo <repo> [--releases <fixture.json>] [--asset-include <regex>] [--asset-exclude <regex>] [--include-prereleases] [--refresh]
getter --data-dir <path> provider github latest-commit --owner <owner> --repo <repo> --commit <fixture.json> [--ref <ref>] [--refresh]
getter --data-dir <path> autogen cleanup preview --inventory <installed.json>
getter --data-dir <path> autogen cleanup apply --preview <preview.json> (--accept-all|--accept <package-id>...)
getter --data-dir <path> legacy import-room-bundle <bundle.json>
getter --data-dir <path> legacy import-room-db <db.sqlite>
getter --data-dir <path> legacy report-list
getter --data-dir <path> hub list   # temporary compatibility only
```

Global conventions:

- `--data-dir <path>` is mandatory in early development and BDD tests.
- JSON is the default output contract.
- Successful command payloads go to stdout.
- Structured command failures go to stdout as JSON error envelopes when possible.
- Invalid CLI usage may additionally use stderr/help text and exit code `2`.
- The CLI must call Rust getter/storage behavior; it must not duplicate product logic outside getter.
- CLI scenarios must invoke the built binary as an external process.
- `package eval <package-id>` without `--repo` evaluates the package from the highest-priority registered repository that contains that package id. `--repo <repo-id>` evaluates that exact repository and bypasses overlay resolution.

### Local node ID and portable backups

`config node-id` reads or initializes this installation's UUIDv4. `--random` returns a candidate (`data.node_id`, `data.preview: true`) without changing the file. To save a suggested or manually entered UUIDv4, pass that exact value to `--set <uuid> --confirm`. The file contains just the UUID and a newline. Invalid input and missing confirmation do not write anything. An invalid regular file can be replaced explicitly, but a link or non-regular file cannot.

```sh
getter --data-dir old-device config backup > backup.json
getter --data-dir new-device config restore backup.json
# Keep the destination ID:
getter --data-dir new-device config restore backup.json --confirm
# Instead, only when retiring or restoring the old device:
getter --data-dir new-device config restore backup.json --confirm --restore-id
```

Both local export commands use the `upgradeall-getter-backup` v2 configuration and recipe exporter. `config backup` returns the bundle in `data`. `backup export` returns `data.bundle` and `data.warnings`. With `--output`, it writes the raw bundle. Both include a separate `node_id_file` with `{"path":"var/lib/getter/peer/node-id","content":"<uuid>\n"}`. A damaged or unreadable ID stops export. No other peer state travels with it. The generic file and `backup.*` RPCs cannot read or restore this ID. Do not run two devices with the same ID.

Local restore accepts a raw v1 or v2 bundle or redirected CLI output. The input limit is 8 MiB, including the envelope and trailing newline. Legacy bundles without an ID remain valid. A bundle with only an ID never removes configuration, even in replace mode.

- `config restore` without `--confirm` previews `file_count`, `created_at`, `node_id` (nullable) and a notice when applicable. It rejects invalid paths, duplicate files or invalid IDs before writing. `--restore-id` requires a backup ID and `--confirm`. V1 retains the original per-file behavior. V2 restores configuration atomically before any ID change. A partial failure returns exit code 10 and `config.restore_failed`. `error.report` contains `restored` and the per-path `failed` map.
- `backup restore` applies configuration atomically for both versions, including migration of legacy repository locations. It always keeps the destination ID. Only `--restore-permissions` opts into restoring script permissions. This flag never grants peer permissions.
- The native `local.settings` action `restore_backup` uses the atomic path. It takes `content`, `confirm`, `restore_id` and optional `restore_permissions` and `replace` (both default to false). ID restoration and permission restoration require separate decisions. The original `restore` action follows `config restore`.

### Local daemon boundary

Ordinary CLI commands use `daemon.cli` on the per-profile IPC endpoint. The native desktop bridge uses `core.bridge` with `jsonRpc` for `local.settings`. The desktop bridge requires the `lua` feature. The shared daemon's idle lifecycle is independent of a peer session. Neither a CLI command nor a desktop bridge request starts a peer listener. The controlled Rust host remains an explicit integration option.

Generic RPC does not dispatch `local.settings`. Web forwarding rejects local settings, CLI and bridge wrappers and server lifecycle controls before contacting the daemon. It forwards one parsed JSON envelope per IPC frame.

### Peer inventory interval

`config peer-reconcile` returns `data: {"seconds": 0}` by default. Use `config peer-reconcile --seconds 120` to request a check after 120 idle seconds. The value must be a decimal integer from 0 to 4294967295. Zero disables the timer, not admission checks or publication hints. Both CLI and local bridge use `var/lib/getter/peer/reconcile-seconds.json` in this profile. The file is not portable backup data. Reading a malformed file reports a storage error. An explicit write can replace it.

The [controlled host](../../tests/peer-session/README.md#periodic-inventory-checks-host-only) checks the local subscription on the existing authenticated stream. Each check finishes before the next interval starts. Idle links share a profile setting that Getter reloads every 30 seconds, even when the timer is off. A change starts a new interval when detected. A read error suspends the timer until the setting is readable again. Getter checks the file again at the deadline so a disabled timer does not issue a request. Hints still trigger immediate checks. The CLI only reads or saves the setting. It starts no peer listener, peer connection or reconciliation worker.

### Pairing permission presets

`config pairing-permissions` shows the local `available` and selected `permissions` lists. All four start selected: `inventory` (read the app list), `cache` (keep a copy), `forward` (retained for compatibility), and `control` (request remote actions). These choices only preselect checkboxes. They never grant access or change permissions on paired devices. A [routing bridge](../../tests/peer-session/README.md#offline-delivery-candidates-host-only-experiment) does not need `forward`, `cache` or a subscription. It does not decide whether one endpoint may use another's data or execute an operation.

- `config pairing-permissions --permission inventory` preselects only the app list for future pairings.
- `peer add desk:7420 --permission cache,forward` selects only those two for this attempt. Omitting the flag uses the saved preset. A failed or cancelled attempt does not change it.
- `--permission none` clears all selections, including across restarts when used with `config pairing-permissions`. Empty names, unknown names and duplicate permissions are invalid. Address-only operations (`--force` and `peer edit`) do not take permissions.

The CLI and UPA share `var/lib/getter/peer/pairing-permissions.json`, outside portable backups. Missing settings use the initial selection. Unreadable settings fail rather than reverting to all four. While pairing is unavailable, the CLI reports the proposed selection with the error and grants nothing.

The [host integration check](../../tests/peer-session/README.md#ordinary-add-through-the-cli-runner-host-only) uses the same CLI command runner, JSON envelopes and exit codes as the binary. Only a Rust caller can supply `PairingHost` to `run_with_pairing`. A reconnect with matching bindings returns `Paired` without a prompt. For first contact the host retains the stream and returns a `Review` for the requested address. The prompt shows the address, peer UUID, both SHA-256 fingerprints and the proposed permissions. The first line of input accepts a replacement list, `none`, or Enter to keep the selection. The second line requires the fingerprint displayed as local on the other device. Empty input cancels. The prompt uses a separate output stream, not JSON stdout. A terminal I/O error sends a cancellation, never a permission selection. The host must enforce the deadline and confirm on the same stream before reporting `Paired`. The command then returns `data: {"paired":true}`. A refused connection reports `peer.unreachable` (exit 1) and suggests `--force` without saving.

A verified reconnect skips review only when both records agree. For a missing or different confirmation round, the CLI warns that the records differ. Each device must check both fingerprints and submit its own permission choice on that stream. The side with an existing grant shows its current permissions, not the defaults or `--permission`. A device without a record uses the first-contact choices. A UUID or the other device's report cannot establish key continuity. A known UUID with a different key still stops the handshake.

The prompt prints a QR code containing exactly this device's `local_fingerprint`: 64 lowercase hexadecimal characters, SHA-256 of the authenticated DER SubjectPublicKeyInfo. It uses UTF-8 half blocks and ANSI colors on the prompt stream. If the terminal wraps or cannot display the code, compare the two text fingerprints instead. The QR code carries no address, UUID, permission, one-use ID or channel binding. A scan is only a way to compare a public key. It cannot confirm the connection or grant access. The CLI does not scan.

A trusted host supplies a time-enabled Tokio runtime, cancellable `AsyncBufRead` input and the connection's absolute review deadline. Invoke the command runner from synchronous code outside any async runtime context. Both lines share that deadline. Expiry drops the read future and reports `peer.unconfirmed` (exit 1), not a user cancellation. The connection owner must drive the same deadline and reclaim the stream even when no decision arrives. Do not use an uncancellable background read of standard input. A caller that supplies a synchronous prompt sink must keep it responsive.

The CLI and embedded host can register a first contact with `PairingInbox::begin`. This reserves a local decision slot before the prompt leaves Getter. The connection owner must recheck the deadline when it publishes the prompt and drive `PendingReview::finish` on the original stream. Drop the review if publication fails. Registration does not start a task, authorize reads or provide a transport. See the [first-copy check](../../tests/peer-session/README.md#first-copy-on-the-pairing-stream-host-only).

[Getter's local host](../../crates/getter-rpc/src/pairing/host.rs) owns the dial, pending review and admitted stream under one slot limit per profile. The trusted dialer verifies the transport and both bindings. A dial that reaches its cutoff cannot resume an address. The subsequent review uses its own deadline. The serving future must retain the stream and own its work. The sole lifecycle owner calls `stop` synchronously outside Tokio. It closes admission, cancels the owners and waits for them to exit. Do not call `stop` concurrently: a second caller does not wait for the first. Enable Tokio's time driver.

Linux callers can pass a connected stream to [Getter's authenticator](../../crates/getter-rpc/src/pairing/transport.rs). The caller supplies the dial target or the incoming socket address, not the local key. Getter loads the profile key and checks TLS, the peer UUID and both binding reports within 15 seconds. The 60-second confirmation deadline starts when TLS completes. A first contact still needs the local operator's decision and the peer's confirmation. The caller must admit either result before serving the buffered stream. An incoming source port is not a dial target.

For an [incoming stream](../../crates/getter-rpc/src/pairing/host.rs), a trusted Linux caller takes `LocalHost::incoming()` before transferring the host to the core. Drive the host runtime while using this handle. `Incoming::accept` takes an existing stream and shares the host's limit with outbound contacts. It returns the review to the local caller. Submit the decision to that same host. Only admission releases the stream to the serving future. Stopping the host closes both directions to new contacts. The handle does not keep the host alive.

`LocalHost::protected` binds the key protector to the host. Every `incoming()` handle inherits the same identity. The trusted embedder supplies a socket dialer and [key protection](0004-sqlite-main-db-and-cache-db.md#protected-embedded-signing-key). Getter loads the original identity for each handshake in either direction. It applies the same TLS, review, admission and shutdown checks as on Linux. No transport choice or key access is exposed to the CLI or RPC clients.

A desktop UI can watch incoming reviews on a dedicated connection to the same profile's local IPC socket. Send the `core.bridge` notification `{"jsonrpc":"2.0","method":"core.bridge","params":{"method":"watchPeerReviews","args":{}}}` followed by LF. The core sends a `peer.review` notification at subscription and when the visible review changes. Its `params` contain the current `pairing` prompt and `remaining_ms`, or `{}` when no prompt is available. The earliest active incoming deadline takes priority. Use another IPC connection for `peer_decide`. Closing the watch does not cancel or approve a review. If an update interrupts a blocked write, the core replaces an unsent frame or closes the watch after a partial frame. Discard incomplete lines. The peer decision still needs a live slot even if the client received a complete prompt.

`run_with_local_host` consumes this host for one command and stops it before returning. A trusted desktop launcher can instead pass the host to `local_ipc::run_core_with_host` for the lifetime of the existing core. The core drives the host runtime, retains reviews across `core.bridge` calls and stops peer work before releasing its profile lock. This does not forward interactive terminal input through `daemon.cli`. The embedded bridge owns its host separately. Neither a CLI flag nor a remote caller can enable a transport. The binary and Android startup still supply none.

A Rust caller can use [`run_with_core_input`](../../crates/getter-cli/src/core_pairing.rs) with an already running desktop core. For ordinary `peer add`, the CLI holds one IPC connection from `peer_save` through `peer_decide`. It uses the existing `core.bridge` settings calls instead of holding the forwarded command lock while the operator reads the prompt. The terminal output and input stay in the CLI process. Only the final decision goes back to the core. Other commands, including `--force`, use normal dispatch.

The CLI counts `remaining_ms` from the start of the first request, with a maximum of 60 seconds. This can shorten the local wait. It cannot extend the core's original deadline. After submission the CLI waits up to 60 seconds for the write result on the same IPC connection. This separate reply timeout does not give the operator more time to answer. A stale or missing reply is not evidence of a write. The client does not reconnect or run a second local add. While the prompt is open, IPC closure ends the wait without a second request.

On Linux, `getter` and `getter-cli` use this interactive path for ordinary adds when both stdin and stderr are terminals and the profile already has a running core. The [terminal adapter](../../crates/getter-cli/src/linux_terminal.rs) reopens stdin and stderr with independent nonblocking flags. Paused terminal output does not prevent review expiry or detection of a lost core. It does not alter the parent shell's descriptors or leave a blocking reader after expiry. Prompts go to stderr. Stdout remains a JSON envelope. Other invocations use the normal command path. This does not install a peer transport in the daemon.

### Pending peers

Ordinary `peer add` requires pairing. If the pairing service is unavailable, Getter returns `peer.pairing_unavailable` (exit 1), leaves the registry unchanged and suggests `--force`. This local-only slice does not enable a peer transport. The error does not establish that the remote machine is offline.

`peer add 192.168.1.20:7420 --name Desk --force` skips contact and stores a pending address. It does not force a key binding or grant. Use a hostname or IPv4 address with an explicit port, or `[IPv6]:port`. URL schemes are only for importing old settings. Repeating the same pending name and canonical address is idempotent. A match with a paired device still creates a separate pending row. Only an authenticated connection can merge it. Without a name the address becomes the label. Use `peer list` to find the local `key` for `peer edit` or `peer remove`. Editing an unpaired seed is a local operation.

`peer list`, address-only save, edit and remove return the [local registry](0004-sqlite-main-db-and-cache-db.md#manual-addresses-on-confirmed-peers) in `data`. Pending rows retain `id: null`. A paired row has a UUID, the current local `permissions` (possibly `[]`), canonical `seeds` and `manual` entries with `key`, `name` and `address`. Use each manual entry's key to edit or remove that address. The first address supplies the row label and key. A peer with no manual address displays its UUID and has no editable seed. Removing a seed does not remove the binding or change permissions. The list does not report connectivity. A one-shot command never leaves a polling process behind.

### Unpair a device

1. Run `peer unpair <uuid>` on the device that should revoke access. Check `peer_id`, `peer_fingerprint` and `addresses` in `data`. The device can be offline and `addresses` can be empty. Stop here to cancel.
2. Run `peer unpair <uuid> --base-hash <hash> --confirm` with the returned `base_hash`. This removes the local grant, inventory subscription and manual addresses. Append `--keep-addresses` only to keep the addresses as pending entries. Neither choice changes the other device's records. Use `peer remove <key>` instead to remove only an address.

Success returns the updated local registry. If the record changed, inspect a new preview before confirming. [Binding lifetimes](0004-sqlite-main-db-and-cache-db.md#local-unpairing) prevent a stale edit or transfer from following the device into a new pairing.

### Permissions for a paired device

Run `peer permissions <uuid>` on the device granting access. Use the paired `id` from `peer list`, not a manual address key. The peer can be offline or have no addresses. Check the returned `peer_id`, `peer_fingerprint`, `revision`, `available` and `permissions`. Keep the opaque `base_hash` for this edit.

- `peer permissions <uuid> --base-hash <hash> --permission inventory,cache` replaces the entire grant with those two permissions.
- `peer permissions <uuid> --base-hash <hash> --permission none` revokes all permissions but keeps the pairing and addresses.

Both forms return the updated view with a new `base_hash`. Missing bindings, stale edits and invalid selections return `cli.usage` (exit 2) without a write. Read the current grant and review it again rather than automatically retrying a stale edit. This command never contacts a peer, modifies the pairing preset or changes source permissions. See [local grants](0004-sqlite-main-db-and-cache-db.md#local-peer-grants).

### Inventory subscription for a paired device

On the device that wants a copy, run `peer subscription <uuid>`. Use the paired `id` from `peer list`, even when the peer has no address. Check `peer_id`, `peer_fingerprint` and `inventory` (default `false`). Use this view's `base_hash`, not a permission hash.

- `peer subscription <uuid> --base-hash <hash> --inventory on` subscribes to that peer's inventory.
- `peer subscription <uuid> --base-hash <hash> --inventory off` stops future requests and keeps the last verified copy.

Both return the saved view. Repeating the current choice with the current hash does not change it. A stale hash, invalid choice or missing binding returns `cli.usage` (exit 2). Read the current view before deciding again. The command does not dial, grant permission or start a transfer. On an existing authenticated stream, the [controlled host](../../tests/peer-session/README.md#subscribing-on-a-silent-stream-host-only) checks a new subscription at the next successful idle scan. It does not need a publication hint or an enabled timer. An offline peer waits for another connection. The publisher must separately grant `inventory` and `cache`. See [subscription checks](0004-sqlite-main-db-and-cache-db.md#inventory-subscriptions-on-authenticated-connections).

### Cached inventory for a paired device

Run `peer inventory <uuid>` on the device that stored the copy. Use the paired `id` from `peer list`. This command works after restart and after unsubscribe. It never connects to the device, starts a capture or checks providers. A copy can be out of date. It is not evidence that the device is online.

`data` contains `peer_id`, `peer_fingerprint` and `cached_inventory`. No [verified copy for this binding](0004-sqlite-main-db-and-cache-db.md#direct-inventory-binding) means `cached_inventory: null`. Otherwise the object contains the publisher's `generation`, `revision`, `captured_at_unix` (original Unix seconds) and `apps` in the [six-field preview format](#local-peer-summary-preview). `apps: []` means a known empty inventory. Invalid input or no active binding returns `cli.usage` (exit 2). An unreadable or damaged copy returns `storage.error` (exit 10), never a partial list.

### Local peer summary preview

`startup` without `--peer-summary` keeps its full `getter-startup-snapshot` output. The opt-in flag changes only the successful `data` field, not the `startup` command name or local startup work. The CLI may initialize or migrate local storage as usual. The projection itself reads only the completed `StartupSnapshot`; a peer request must not invoke startup.

```json
{
  "format": "getter-peer-summary",
  "version": 1,
  "apps": [{
    "package_id": "android/com.example",
    "name": "Example",
    "installed_version": "1.0.0",
    "effective_installed_version": "1.5.0",
    "latest_version": "2.4.0",
    "update_status": "available"
  }]
}
```

`apps` contains the same enabled tracked apps in startup order, including `[]` for an empty list. Name and version facts remain nullable. The effective version can include a local override; Getter does not recompute status for the preview. The six fields shown above are the complete list. Paths, configuration, repository details and diagnostics stay local. Failures use the normal CLI error envelope, not an empty summary. The command does not open a listener, grant access or send data.

### Command envelopes

Success envelope shape:

```json
{
  "ok": true,
  "command": "repo list",
  "data": {},
  "warnings": []
}
```

Error envelope shape:

```json
{
  "ok": false,
  "command": "legacy import-room-bundle",
  "error": {
    "code": "migration.invalid_bundle",
    "message": "Legacy Room export bundle is invalid",
    "report_path": "/path/to/report.json"
  }
}
```

The first supported `legacy import-room-bundle` slice accepts a JSON bridge bundle with this shape:

```json
{
  "format": "upgradeall-legacy-room-bundle",
  "version": 17,
  "apps": [
    {
      "kind": "android",
      "installed_id": "org.fdroid.fdroid",
      "official_package_available": true,
      "common_conversion_available": false,
      "pin_version": "1.20.0",
      "favorite": true
    }
  ]
}
```

It maps `apps[]` into getter tracked package state in `main.db`, writes a sanitized report under `migration-reports/`, and records `legacy-room-v17` migration completion. Malformed JSON uses `migration.invalid_bundle`; wrong format/version uses `migration.unsupported_bundle`.

`legacy import-room-db <db.sqlite>` is the first direct Room database import slice. It opens a copied/checkpointed legacy SQLite database read-only, requires `PRAGMA user_version = 17`, reads `app` and `extra_app` rows, maps known legacy app-id keys to readable package ids (`android/<packageName>` and `magisk/<moduleId>`), writes tracked package state and the `legacy-room-v17` migration record in one transaction, and emits sanitized report counts/warnings. Unsupported DB versions use `migration.unsupported_db`; unreadable or malformed DBs use `migration.invalid_db`. A DB with a mix of valid and invalid app rows imports valid rows and reports skipped-row warnings; a DB with app rows but zero importable app rows is treated as `migration.invalid_db` so migration completion is not recorded silently. This command does not import legacy `hub` as a new domain model; current hub/extra_hub rows are counted/dropped with warnings until a later accepted mapping exists.

`legacy report-list` returns sanitized migration report summaries through the same JSON envelope so app/test adapters do not need to inspect getter's data-directory layout directly.

The first installed-app autogen slice accepts an Android/platform-provided inventory DTO, computes generated fallback packages in Rust, previews before writing, and applies only after explicit `--accept-all` or `--accept <package-id>` confirmation. [ADR-0012](0012-getter-owned-provider-modules-and-autogen-refresh.md) supersedes the original Phase 1a fixed generated-repository and flat generated package-file storage model. The current architecture writes ordinary package directories to the configured generated repository target (`generated_repository`, default `autogen`) and records package-local `.autogen.jsonc` ownership state. Cleanup/refresh follows [ADR-0012](0012-getter-owned-provider-modules-and-autogen-refresh.md) ownership checks instead of preserving modified generated files into `local`.

The first F-Droid autogen CLI/dev slice is fixture-backed and offline: `autogen fdroid preview --index <index.xml> --package <package-name>` parses the supplied F-Droid index through getter-owned provider/cache code, maps requested upstream package names to package paths such as `android/f-droid/app/org.fdroid.fdroid`, skips packages covered by higher-priority registered repositories, and returns a generated package-directory preview without writing files. The same command may use `--inventory <installed.json>` to match installed Android package facts from an installed-inventory fixture against the cached F-Droid catalog before producing the same preview shape; at least one `--package` or `--inventory` input is required, and both may be supplied. `autogen fdroid apply` writes accepted package directories to the configured generated repository and records `.autogen.jsonc` with generator `fdroid-catalog`. Generated F-Droid package output uses `luaclass.fdroid_android` and is validated through the provider-backed runtime update-check path, not plain package evaluation. This slice does not perform live HTTP, downloads, installer handoff, Flutter/Kotlin provider parsing, or custom F-Droid endpoint generation; those remain governed by [ADR-0012](0012-getter-owned-provider-modules-and-autogen-refresh.md) and later provider/downloader/installer slices.

The GitHub releases provider CLI/dev slice is getter-backed: `provider github releases --owner <owner> --repo <repo> [--releases <fixture.json>]` reads or refreshes the per-project GitHub releases provider cache, normalizes matching release assets into update candidates, and returns diagnostics such as `provider.github.asset_not_found` when filters match no assets. Supplying `--releases <fixture.json>` uses a controlled GitHub REST releases JSON snapshot for deterministic tests/development; omitting it uses getter-owned live GitHub REST transport against the configured/default API base. `--asset-include` and `--asset-exclude` are regex filters over asset names, prereleases are excluded unless `--include-prereleases` is supplied, and `--refresh` exercises forced provider-cache replacement/stale semantics. The command does not generate packages, run downloads, invoke installers, create runtime actions, or move any GitHub parsing/filtering/transport/cache policy into Flutter/Kotlin.

The first GitHub Android APK autogen CLI/dev slice is fixture-backed and offline: `autogen github preview --owner <owner> --repo <repo> --android-package <package-name> --releases <fixture.json>` refreshes/reads the GitHub release provider cache from a committed or controlled REST releases snapshot, verifies that the configured release/asset filters produce at least one candidate, maps the typed project coordinates to a deterministic package id such as `android/github/DUpdateSystem/UpgradeAll/net.xzos.upgradeall`, and returns a generated package-directory preview without writing files. The preview writes only getter-owned source artifacts when later applied: `metadata.jsonc`, `Manifest` with GitHub source-response SHA-512 provenance, `9999.lua` using `luaclass.github_android_apk`, and package-local `.autogen.jsonc` ownership with generator `github-releases`. `--asset-include` and `--asset-exclude` are passed into the generated Lua package as asset-name regex filters; prereleases are excluded unless `--include-prereleases` is supplied. `autogen github apply` writes accepted package directories to the configured generated repository and preserves tracked user state through the common autogen apply path. Generated GitHub packages are validated through the provider-backed runtime update-check path after the provider cache is populated from the same snapshot; plain package evaluation is not the validation path. This slice does not perform live GitHub HTTP/auth/rate-limit handling, global GitHub search/catalog generation, latest-commit live semantics, downloads, installer handoff, Flutter/Kotlin provider parsing, or Flutter/Kotlin package-path/Lua generation.

The fixture-backed GitHub latest-commit CLI/dev slice is `provider github latest-commit --owner <owner> --repo <repo> --commit <fixture.json> [--ref <ref>] [--refresh]`. It parses a controlled GitHub commit JSON response through getter-owned provider/cache code and returns `operation = "github.latest_commit"`, `live = true`, `version`, `revision`, and `latest_commit` as a live/floating revision DTO. The omitted `--ref` default is the literal cache-key/query ref `HEAD`; explicit refs produce distinct cache keys. Latest-commit provider cache keys are distinct from release cache keys and include a dedicated latest-commit provider/cache version, request type, API-base digest, owner, repo, and ref. Empty or whitespace commit SHAs are provider refresh failures and are never cached; during forced refresh with an existing valid cache entry, they return stale cache diagnostics. The response is not an ordinary update-check result: it does not contain `candidates`, `selected_update`, artifact lists, runtime actions, or `action_id`. Malformed fixture JSON and invalid commit facts use provider operation exit code `30`; missing or unsupported CLI flags use usage exit code `2`. This slice does not generate packages, run Lua provider modules, perform live HTTP/auth/rate-limit handling, create runtime actions, download files, invoke installers, or move any GitHub parsing/filtering into Flutter/Kotlin.

`update check --fixture <fixture.json>` is the first Phase D offline update-check slice. The fixture contract is explicitly offline and uses `format = "getter-offline-update-check"`, `version = 1`, `package_id`, optional `installed_version`, optional `pin_version` (with transitional `ignored_version` accepted as an input alias), and normalized candidate/artifact DTOs. The command returns `network_required = false`, observed `installed_version`, `effective_local_version`, a getter-owned status (`update_available`, `up_to_date`, or `no_candidates`), the selected update when one exists, and generated download/install action DTOs. An update-selected result must have an actionable artifact; a selected candidate without artifacts is a structured update-check error rather than `update_available` with no actions. It reuses Rust getter update selection and version comparison; it does not run providers, perform downloads, persist download tasks, stream events, or call Android installers.

The old persisted fake downloader slice is retained only as debug scaffolding under `debug fake-task ...`. `debug fake-task submit --request <request.json>` accepts `format = "getter-download-request"`, `version = 1`, `package_id`, `executor = "fake"`, and update actions containing at least one `download` action; an optional `install` action creates an abstract install handoff after a successful fake run. `debug fake-task run <task-id>` deterministically advances the fake task to `succeeded`; it performs no network I/O and writes no downloaded bytes. `debug fake-task list` returns persisted fake-task summaries from `main.db`. `debug fake-task cancel <task-id>` persists cancellation for `queued`/`running` fake tasks, is idempotent for already-canceled tasks, and rejects terminal success/failure with a structured download error. `debug fake-task events --after <cursor> --limit <n>` is a pollable debug event contract with a positive `limit`; it is not the [ADR-0011](0011-lua-update-runtime-side-effects-and-events.md) runtime event model. `debug fake-task install-result <handoff-id> --status <accepted|succeeded|failed|canceled>` records the platform-side result of an abstract debug handoff; the getter-created `requested` handoff state is not accepted as a platform result. This scaffold is not a product task API.

[ADR-0011](0011-lua-update-runtime-side-effects-and-events.md) runtime task debugging uses `runtime script --script <script.json>`. The script command creates one in-memory `GetterRuntime` for that single CLI process, executes scripted operations such as `issue_action`, `update_check_package_issue_action`, `submit_action`, `task_start`, `task_complete_download`, `task_user_result`, `task_remove`, and `task_clean`, then drops all runtime task state when the process exits. The scripted `update_check_package_issue_action` path uses the same narrow product request fields as the bridge and installs provider host APIs inside getter operations; it is BDD/dev evidence, not a separate provider fixture input surface. It exists so CLI tests can cover runtime remove/clean/control semantics and provider-backed update checks without introducing a task database, daemon, or cross-invocation task promise. Product task submission remains getter-issued opaque `action_id` only through the native bridge/runtime operation path.

`repo validate <path>` validates a repository path offline without requiring it to be registered first. It returns `valid`, `diagnostics`, `package_count`, and `network_required = false`; diagnostics are getter-owned structured records with stable codes, message, severity, source path, and optional package id/field.

Exit-code classes:

- `0`: success.
- `1`: generic structured command failure.
- `2`: invalid CLI usage.
- `10`: data/storage error.
- `20`: migration/import error.
- `30`: provider operation error.
- `40`: download/task lifecycle error.

## Context

The rewrite architecture requires getter core to be independently exercisable before Flutter UI work. A CLI-first spine proves that storage, repository loading, Lua package evaluation, migration error reporting, and later update workflows can run without platform/UI code.

Older Phase 1a docs accepted `getter hub list` as a temporary smoke command. Newer architecture docs reject hub-app as the future model. This ADR reconciles those facts: `hub list` may remain as a no-op compatibility smoke while package/repository commands become the forward path.

## Consequences

Positive:

- The CLI can be used for BDD/runtime evidence and AI/operator workflows.
- Flutter cannot hide missing getter behavior behind UI code.
- Package/repository terminology stays aligned with [ADR-0001](0001-app-centric-lua-package-repository-model.md).
- Legacy import failures can be tested non-destructively before full Room import exists.

Costs:

- Command grammar changes must be documented and covered by Gherkin tests.
- The temporary `hub list` compatibility command must be removed or clearly deprecated later.
- CLI output schemas become a supported automation contract.

## Non-goals

- No old hub-app model revival.
- No live network provider behavior in the initial CLI smoke slice.
- No Android/platform DB copy or WAL checkpoint implementation in the CLI contract itself; platform adapters prepare a consistent DB file and getter owns import semantics.
- No Flutter UI behavior in CLI tests.
