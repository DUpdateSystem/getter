# ADR-0016: Runtime Android APK install integrity and transport confirmation

> Status: Accepted for implementation
> Date: 2026-12-29
> Project: UpgradeAll — Flutter APP + Rust getter core + Lua package repository model

## Context

[ADR-0013](0013-artifact-staging-and-package-declared-installers.md) defines Manifest-backed durable artifact staging (`app download`, `app install`) and explicitly notes that in-memory runtime download tasks remain compatible while durable staging requires a package `Manifest` SHA-256 entry. [UpgradeAll ADR-0014](https://github.com/DUpdateSystem/UpgradeAll/blob/rewrite/flutter-getter-spine/docs/architecture/adr/0014-prepare-only-android-apk-install-handoff.md) defines the prepare-only `getter-platform-install-handoff` v1 DTO where Getter owns candidate selection, integrity verification, and target validation, and Flutter/Kotlin only transport the handoff. [`docs/design/config.md`](../design/config.md) also establishes that `FEATURES` cannot weaken Manifest verification.

In practice, live rolling-release Android APK rules in `DUpdateSystem/UpgradeAll-rules` (`lua-packages-v1`) and getter-generated autogen packages (`github_autogen`, `fdroid_autogen`) do not declare an explicit `install = installer.android_apk { ... }` block, official rolling-release rules do not ship static `Manifest` files (a git repository cannot pre-contain SHA-256 digests of future upstream releases), autogen `Manifest` files become stale as soon as a new upstream release is published, and older GitHub releases (for example `ekibun/QrCodeScanner` `0.2.-1`) publish `"digest": null`.

Requiring both an explicit `install` declaration and a `Manifest` SHA-256 entry when sealing a runtime task plan blocked every official and autogen Android APK from being installed through `task_prepare_install`.

## Decision

### 1. Durable CLI staging vs. runtime task install handoff

- **Durable CLI staging** (`app download`, `app install`, `prepare_platform_install`) is **unchanged**: it continues to require an authoritative `Manifest` SHA-256 entry and an explicit `install` declaration per ADR-0013 and ADR-0014.
- **`FEATURES`** in `make.conf.lua` still **cannot** weaken Manifest verification (consistent with [`docs/design/config.md`](../design/config.md)).
- **Runtime task install handoff** (`issue_action_from_registered_evaluation` → `submit_action_and_download` → `prepare_platform_install_for_task`) seals a Getter-owned `SealedAndroidApkInstallPlan` for an Android APK when:
  - the candidate explicitly declares `installer.android_apk`, **or**
  - the candidate omits `install`, the package unambiguously targets exactly one non-empty `InstalledTarget::AndroidPackage`, and the selected artifact filename ends with `.apk`.
- Explicit non-Android installers (`installer.command`, `installer.magisk_module`) and non-`.apk` artifacts never receive an implicit Android APK plan.

### 2. Three-tier integrity resolution for runtime Android APK tasks

When sealing a runtime Android APK install plan, Getter resolves the expected SHA-256 in strict priority order:

1. **`manifest`**: If a package `Manifest` exists, Getter parses it. Malformed (`ManifestInvalid`) or ambiguous (`ManifestArtifactAmbiguous`) manifests always fail. If the manifest contains a matching SHA-256 entry for the artifact, that digest is authoritative.
   - If an existing `Manifest` does **not** contain the artifact's SHA-256, Getter **keeps failing** with `artifact.manifest_missing` for author-written manifests that contain SHA-256 entries (including rules that explicitly declare `installer.android_apk`).
   - Getter falls through an existing `Manifest` **only** when the package is getter-generated autogen (`.autogen.jsonc` present) or when the `Manifest` holds only 128-hex SHA-512 provider-response provenance lines (zero 64-hex SHA-256 artifact lines).
2. **`provider_digest`**: If no authoritative Manifest SHA-256 applied and the provider supplied a valid 64-hex SHA-256 (for example GitHub release asset `digest: "sha256:..."` or F-Droid index `sha256`), Getter seals that digest and rejects any mismatched download with `artifact.sha256_mismatch`.
3. **`download_bound`**: If neither a Manifest entry nor a provider digest is available, `SealedAndroidApkInstallPlan.artifact_sha256` is `None`. At `prepare_platform_install_for_task` time, Getter binds to the SHA-256 it computed at download completion (`DownloadedFile.sha256`) and re-hashes the Getter-owned file on disk before returning the handoff to prevent post-download tampering (TOCTOU).

### 3. Transport security tracking and Getter-enforced confirmation

For runtime downloads, Getter records `DownloadTransportSecurity` (`https`, `non_https`, or `unknown`) on `DownloadedFile` (and exposes `integrity_source` and `transport_security` on the handoff's `StagedArtifact`):

- A download is marked `https` **only** when the actually-fetched URL (after mirror rewriting) **and every redirect hop** used `https://` (and for resumed partial downloads, both the prior partial transfer and the resumed transfer were `https`).
- Any `http://` URL, `https://` → `http://` redirect downgrade, or non-HTTPS/unreported transport (including unknown custom transports) is marked `non_https` or `unknown`.

When `prepare_platform_install_for_task` prepares a `download_bound` (no expected checksum) Android APK:

- If `transport_security == https`, preparation is allowed by default.
- In **every other case** (`non_https` or `unknown`), Getter **rejects** preparation with the stable error code `installer.unverified_non_https_confirmation_required` until the caller explicitly confirms **that specific task** (`confirm_unverified_non_https: true`).

Because every Android installer backend (system `PackageInstaller`, Shizuku, and root — including silent privileged installers) obtains its handoff through `task_prepare_install`, confirmation is enforced uniformly in Getter regardless of installer backend. Confirmation is scoped to the individual task invocation and is never persisted globally.

### 4. Complementary host checks

The Android host still verifies that the base APK's `AndroidManifest` package name matches the Getter-sealed `target.package_name` across all installer backends before installation, and Android's `PackageManager` continues to enforce signing-certificate continuity on updates.

## Consequences

- Official rolling-release rules and autogen packages can be installed on Android without weakening author-written `Manifest` guarantees or CLI durable staging.
- Provider-published SHA-256 digests are enforced automatically whenever upstream supplies them.
- Unchecksummed downloads over verified HTTPS work seamlessly, while unchecksummed non-HTTPS or unknown-transport downloads are blocked in Getter until the user explicitly confirms that task.
- Flutter and Kotlin remain pure transport/UI layers: Getter remains the single authority for sealing install plans, verifying digests, tracking transport security, and enforcing confirmation.
