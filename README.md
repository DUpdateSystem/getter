# UpgradeAll getter

Reusable Rust getter core for the UpgradeAll rewrite.

This repository is intentionally usable outside the UpgradeAll UI. The UpgradeAll app is a UI/platform adapter; package/repository evaluation, storage, migration mapping, update policy, and CLI behavior belong here.

## Current rewrite spine

- Rust workspace split into `getter-core`, `getter-storage`, `getter-cli`, and placeholder provider/downloader/RPC/FFI crates.
- Package IDs are readable, for example `android/org.fdroid.fdroid`.
- Lua package repositories are repository alias directories under `repo/`; packages are directories containing `metadata.jsonc`, optional `Manifest`, and direct child version scripts such as `1.20.0.lua` or `9999.lua`. Shared Lua classes live under repository-root `luaclass/`.
- SQLite storage uses a main DB and a separate cache DB.
- `getter-cli` exposes JSON command contracts for init, app list, repository registration/evaluation, package evaluation, storage validation, legacy bridge-bundle import, and sanitized legacy report listing.

## Verify

```bash
cargo fmt --all --check
cargo test --workspace --lib --bins
cargo test -p getter-cli --test bdd_cli
cargo check --workspace --all-targets
```

The CI helper at `tests/script/cargo_test.sh` runs the same core checks plus feature-compatibility checks.

## Release packages

Build the native `getter` executable and create an xz-compressed archive:

```bash
python3 tools/package_release.py
```

The archive is written to `target/dist/` by default. Use `--output-dir` to choose
another directory or `--target <triple>` to cross-compile. The extracted executable
is ready to run; compression is only applied to the distribution archive.
Release builds use full link-time optimization, which takes longer to compile.

## Documentation

- [`docs/adr/`](docs/adr/README.md) — architecture decision records owned by getter (package/repository model, Lua API, storage, CLI contract, runtime, providers, artifact staging, legacy Room mapping), imported from `DUpdateSystem/UpgradeAll`.
- [`docs/design/`](docs/design/) — getter design docs (configuration, text state, hooks, permissions, bridges, provider setup).
