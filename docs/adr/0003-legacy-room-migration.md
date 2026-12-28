# ADR-0003: Legacy Room migration (getter-owned half)

> Provenance: originally authored in `DUpdateSystem/UpgradeAll` as [`docs/architecture/adr/0003-legacy-room-migration.md`](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0003-legacy-room-migration.md) (`rewrite/flutter-getter-spine`); now owned by `DUpdateSystem/getter` per UpgradeAll `docs/V1_PLAN.md` §3.
>
> Split: this is the getter-owned half of ADR-0003 (legacy Room → getter mapping, import semantics, reports and failure behavior of the importer). The UpgradeAll/Android host-side half (device flow: locating, copying and checkpointing the on-device Room DB, and the Flutter migration/recovery UX) remains in `DUpdateSystem/UpgradeAll` [`docs/architecture/adr/0003-legacy-room-migration.md`](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0003-legacy-room-migration.md).

> Status: Draft / living design record
> Date: 2026-06-21
> Project: UpgradeAll rewrite — Flutter APP + Rust getter core + Lua package repository model

## Decision

Old UpgradeAll user data must migrate automatically and without normal-user manual export/import.

Migration is intentionally limited and simple. It preserves core user-visible app tracking state, but does not attempt to migrate every complex legacy behavior.

Complex legacy data such as API keys, auth tokens and unusual Hub configuration may be dropped.

## Source data

Legacy Room database:

```text
app_metadata_database.db
version = 17
entities = app, hub, extra_app, extra_hub
```

## Target data

Migration writes to:

- `var/lib/portage/world` and `etc/portage/repos.conf` (no dual write to SQLite).
- `local` repository package Lua files when necessary.
- A sanitized report and `var/lib/getter/migrations/legacy-room-v17` completion stamp.

Normal installed-app autogen writes to the configured generated repository target (`repos.conf`, default `autogen`), but legacy migration is special: it may generate `local` package files once to preserve explicit old user data.

## Package ID mapping

- Android apps: `android/<packageName>`.
- Magisk modules: `magisk/<moduleId>`.

## Mapping strategy

1. Detect legacy Room DB.
2. Match exact package IDs in configured repositories on disk. Do not fetch a repository at first launch.
3. For common cases, convert legacy app/cloud config to the new package/user state model.
4. Reuse a configured package only when its installed target and sources match the conversion. For direct DB imports, require the two-file layout with byte-identical generated `9999.lua` (including source order, endpoints and project coordinates) and no repository Lua overrides. Never run Lua to decide compatibility.
5. Otherwise generate and bind `::local` offline when safe. Never replace a conflicting local package.
6. Without a safe definition, keep tracking and report `legacy.missing_definition`. Bind the world atom to an unconfigured `::legacy-room-missing` alias (numbered on collision), without creating a repository or config. New imports protect the exact package and placeholder alias by digest in the pending receipt and completion stamp. Later registration of that alias cannot supply the missing definition. Other packages and older unmarked bindings are unaffected. To recover, explicitly replace that qualifier with a verified repository alias in `world`.
7. Record migration completion.

## What can be dropped

- API keys.
- Provider auth tokens.
- Complex or ambiguous Hub auth.
- Legacy settings whose meaning no longer exists.
- Exotic URL replacement rules that cannot be safely mapped.

## Implemented direct DB and bridge-bundle slices

The Rust CLI now has a direct SQLite import slice for copied/checkpointed Room v17 databases:

```text
getter --data-dir <path> legacy import-room-db <db.sqlite>
```

The direct importer opens Room v17 read-only. It keeps the persisted `app.star` and `app.ignore_version_number` as a favorite tag and `pin-version`. In 0.20.1, `VersionEntityUtils` reads `extra_app.mark_version_number` only for transient apps. A mark must not resurrect a cleared ignore, create a new tracked item or move between sources. The importer reports those marks and leaves them in the original DB.

Promote `cloud_config.base_hub_uuid` ahead of the space-separated `enable_hub_list`. Without either, preserve the order returned by `SELECT * FROM hub`, as in 0.20.1 `HubDao.loadAll` and `HubManager.getHubList`. This query has no `ORDER BY`; neither `sort_point` nor `ignore_app_id_list` reorders the results. Exclude matches in `user_ignore_app_id_list` for both default and explicit sources. Convert supported GitHub, GitLab, F-Droid, IzzyOnDroid, LSPosed, CoolApk, Google Play and GitHub Magisk definitions offline. Network declarations are requests, not grants. Names and installed targets remain visible before permission approval.

Keep each complete owner/repository pair on one provider. Use the cloud base or URL host to distinguish GitHub from GitLab. If these conflict or the provider is ambiguous, do not guess. Never substitute direct GitHub for an accelerator-only source. Report unresolved explicit project sources, the unsupported accelerator, malformed cloud JSON, version filters and invalid pin values as `legacy.unconverted_field`. Hub credentials, custom hub code, global settings and URL rewrites remain in the original database. Report hub and extra-hub counts without copying their contents.

Under the config lock, publish each new local package by directory rename, then write the new world once. Refuse unexpected files in the staging directory. Preserve existing packages, annotations, disabled items and scripts. Verify new entries through the regular read model before writing the report and completion stamp. A retry reuses published packages and leaves subsequent edits intact. A partially convertible database retains the source and lists exceptions by row number, not raw data. If text-state migration already ran and only `main.db` records Room completion, restore the missing stamp without importing again or replacing the report.

The UpgradeAll/Android host-side half of this ADR — the device flow that locates the on-device `app_metadata_database.db`, copies the SQLite triplet (`.db`, `-wal`, `-shm`) into an app-private getter-import path, checkpoints/canonicalizes the copy, and has Flutter start the migration flow and render getter-owned reports through the native bridge (`importLegacyRoomDatabase`, `legacyReportList`) — remains in `DUpdateSystem/UpgradeAll` ([ADR-0003](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0003-legacy-room-migration.md)). Rust getter owns the actual import operation and Room-row mapping once it receives a copied/checkpointed database.

The host-side CLI also keeps the deterministic JSON bridge bundle for tests and non-Android fixtures:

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

Both slices map app state into getter text state, write sanitized reports under `migration-reports/`, and record `legacy-room-v17` completion. Unsupported bundle formats/versions and unsupported/malformed databases fail with sanitized recovery reports.

## Failure behavior

A single unmapped app must not block the whole app. Global migration failure should lead to a migration/recovery page (rendered by the UpgradeAll host). A per-app mapping failure should be visible on that app or diagnostics page. The direct DB importer treats malformed optional rows and mixed valid/invalid app rows as warnings, but unreadable DBs, unsupported `user_version`, missing required `app` table, and databases with app rows but zero importable app rows are global failures.
