# Architecture decision records (getter)

This directory holds the architecture decision records (ADRs) owned by `DUpdateSystem/getter`: the library and Lua contract, the package/repository model, provider modules, the update runtime, storage, the CLI contract, artifact staging, and the legacy Room mapping.

They were originally authored in [`DUpdateSystem/UpgradeAll`](https://github.com/DUpdateSystem/UpgradeAll/tree/rewrite/flutter-getter-spine/docs/architecture/adr) under `docs/architecture/adr/` and were imported here under the documentation ownership split in UpgradeAll [`docs/V1_PLAN.md` §3](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/V1_PLAN.md#3-documentation-ownership). ADR numbers are kept unchanged so existing references stay valid across both repositories. Each imported file carries a provenance note at the top.

Later getter design docs live in [`docs/design/`](../design/); where they refine or supersede an imported ADR (for example text state moving user state out of `main.db`), the design doc records the current status.

## ADRs in this repository

| ADR | Title | File |
| --- | --- | --- |
| 0001 | App-centric Lua package repository model | [0001-app-centric-lua-package-repository-model.md](0001-app-centric-lua-package-repository-model.md) |
| 0003 | Legacy Room migration (getter-owned half: mapping and import semantics) | [0003-legacy-room-migration.md](0003-legacy-room-migration.md) |
| 0004 | SQLite main DB and cache DB | [0004-sqlite-main-db-and-cache-db.md](0004-sqlite-main-db-and-cache-db.md) |
| 0005 | Lua package API and Rust validation boundary | [0005-lua-package-api.md](0005-lua-package-api.md) |
| 0006 | Package-centric getter CLI command contract | [0006-package-centric-cli-command-contract.md](0006-package-centric-cli-command-contract.md) |
| 0010 | Package metadata cache and version baseline | [0010-package-metadata-cache-and-version-baseline.md](0010-package-metadata-cache-and-version-baseline.md) |
| 0011 | Lua update runtime, side effects, and runtime events | [0011-lua-update-runtime-side-effects-and-events.md](0011-lua-update-runtime-side-effects-and-events.md) |
| 0012 | Getter-owned provider modules, autogen, and metadata refresh | [0012-getter-owned-provider-modules-and-autogen-refresh.md](0012-getter-owned-provider-modules-and-autogen-refresh.md) |
| 0013 | Artifact staging and package-declared installer commands | [0013-artifact-staging-and-package-declared-installers.md](0013-artifact-staging-and-package-declared-installers.md) |
| 0016 | Runtime Android APK install integrity and transport confirmation | [0016-runtime-android-apk-install-integrity-and-confirmation.md](0016-runtime-android-apk-install-integrity-and-confirmation.md) |
| 0017 | Explicit local source builds | [0017-local-source-builds.md](0017-local-source-builds.md) |

ADR-0003 is split: this repository keeps the getter-owned half (legacy Room → getter mapping, import semantics, sanitized reports and importer failure behavior). The UpgradeAll/Android host-side half (the device flow that locates, copies and checkpoints the on-device Room database, and the Flutter migration/recovery UX) stays in UpgradeAll's [ADR-0003](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0003-legacy-room-migration.md).

## ADRs owned by UpgradeAll

The app and bridge ADRs stay in `DUpdateSystem/UpgradeAll`, in [`docs/architecture/adr/`](https://github.com/DUpdateSystem/UpgradeAll/tree/rewrite/flutter-getter-spine/docs/architecture/adr) on `rewrite/flutter-getter-spine`:

| ADR | Title |
| --- | --- |
| 0002 | [getter↔Flutter platform boundary](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0002-getter-flutter-platform-boundary.md) |
| 0003 | [Legacy Room migration (host-side device flow half)](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0003-legacy-room-migration.md) |
| 0007 | [Flutter/getter bridge contract](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0007-flutter-getter-bridge-contract.md) |
| 0008 | [Flutter product APK entry](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0008-flutter-product-apk-entry.md) |
| 0009 | [Android platform adapter and package visibility](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0009-android-platform-adapter-and-package-visibility.md) |
| 0014 | [Prepare-only Android APK install handoff](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0014-prepare-only-android-apk-install-handoff.md) |
| 0015 | [No source permission exemption](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0015-no-source-permission-exemption.md) (not yet assigned to either repository; spans getter `permissions.*` and the app grant UI) |

Inside the imported ADRs, references to getter-owned ADRs link to the local files, and references to UpgradeAll-owned ADRs link to the UpgradeAll copies above.
