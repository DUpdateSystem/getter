# Peer session check

This standalone test workspace exercises `karet-jsonrpc` 0.8.0 over an existing Tokio stream. It is not a Getter dependency. `status.get` takes a synthetic numeric node and calls a fixture, not the Getter dispatcher. Only the TCP test binds a listener, on loopback. There is no authentication or remote command endpoint.

From the Getter repository root:

```sh
cargo test --locked --manifest-path tests/peer-session/Cargo.toml
cargo test --release --locked --manifest-path tests/peer-session/Cargo.toml -- --test-threads=1 --nocapture
cargo clippy --locked --manifest-path tests/peer-session/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path tests/peer-session/Cargo.toml --check
```

For an Android target with its NDK linker configured, add `--target x86_64-linux-android --no-run` to the test command before `--`. Run the resulting library, `heap`, `lifecycle` and `session` test executables on a test emulator. The `snapshot` integration test requires host Cargo and the Getter CLI; it is excluded on Android. Cross-linking alone does not check behavior.

## What the checks establish

- `Pool::open` admits a stream before starting any actor tasks. Each session owns its callers and reply handlers. The reader never waits for a business reply. A caller may lose interest without freeing a pending request's slot early.
- `Client::get_within` uses one deadline across local admission and waiting. An expired command is not dispatched. Karet's own response timeout removes the registration, so the session can continue. A total timeout after dispatch retires the session because the registration may still exist.
- The host test runs both `getter-cli startup` and `startup --peer-summary` locally and deletes the fixture before querying. Getter owns the six-field projection. `Snapshot` accepts the trusted local preview, rejects the full startup envelope and refuses failed or oversized captures. It is not a parser for untrusted remote snapshots. A busy read returns an RPC error, not `null` (unknown) or `[]` (known empty). A later read returns the same snapshot. No request executes the CLI.
- The read-only profile accepts numeric IDs, one method and single-object replies. It distinguishes an explicit null result from a missing result. A streaming Serde pass checks depth, node count, container width and text length before Karet builds a `Value`.
- The supervisor uses `Actor::try_send` for replies, never `Link::reply`. When a mandatory reply or an inbound request cannot be queued, the session ends. Shutdown stops the workers and waits for both stream halves to drop before returning the session slot and tickets for unresolved calls dispatched to the Actor. Commands still in the local queue never registered with the Actor, so closing that queue can return their tickets earlier. On I/O closure it allows up to 50 ms for delivery of already matched replies.
- The handler-construction test deliberately panics inside a supervised task. With `--nocapture` the panic hook prints the fixture message even when the test passes. This checks cleanup with unwinding enabled, not recovery from process abort.

## Resource model

One pool admits four sessions and six outgoing calls. Each session admits two outgoing calls and two running handlers, with room for two queued inbound reads. The queue only stores numeric IDs and typed parameters. The outgoing channel has four slots. These are test settings, not product defaults.

The frame payload vectors have a conservative capacity allowance of `(1 read + 1 write + 1 response encoder + 4 queued + 2 outgoing encoders) × 96 KiB + 1 LF byte` per endpoint. Count capacity, not the length after `truncate`. The tests check the actual capacities, including the inclusive frame boundary. The pool reserves by session count rather than allocating that whole allowance at startup.

This bound excludes Tokio buffers, parsed values, handler data, allocator overhead, kernel sockets and any future TLS layer. The `heap` test binary measures live Rust allocations on its own current-thread runtime, separately for a JSON decode, null replies and sample blocks. It checks the sample peak and net retention after warmup. It does not measure other threads, OS buffers or process RSS. The repeated two-pair test prints process RSS and elapsed time for comparison, not as pass/fail thresholds. It checks that all permits and runtime tasks return to baseline after each round. Test numbers are not device memory guarantees.
