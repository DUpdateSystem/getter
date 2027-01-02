# Native Extension Loader Design (Portage Model)

## Rationale
Like Portage ebuilds (which hold packaging and selection logic while delegating heavy compilation/tooling to external binaries), getter's Lua rules hold source/selection policy while heavy or low-level machinery (index parsing, signature verification, protocol clients, native parsers) lives outside Lua as native extensions (`.so` / `.dylib` / `.dll`).

Native extensions are **downloadable on demand on every supported platform** (Linux, Android, macOS, Windows, FreeBSD), with an opt-in compile-time build option (`--features bundle-extensions`, **OFF by default**) to compile and bundle all official extensions into the package.

## Lua API
```lua
local ext = getter.ext.import("sample", { min_abi = "1.0" })
local res = ext.add({ a = 20, b = 22 }) -- { sum = 42 }
```

- `getter.ext.import(name, opts?)` resolves, verifies, loads, handshakes, and returns a module table containing `_name`, `_version`, `_abi`, and one Lua function per exported extension symbol.
- `opts.min_abi` (optional, e.g. `"1.0"`) enforces exact `abi_major` match and `ext.abi_minor >= requested_minor`.
- Lua **cannot** grant itself download consent or modify the registry/trust root; `getter.ext` exposes only `import`.

## C ABI v1 (`getter-plugin-api`)
- **Never pass `lua_State` across the boundary.**
- Single exported symbol: `getter_ext_init_v1(host: *const GetterExtHostV1, out: *mut GetterExtDescriptorV1) -> i32`.
- `GetterExtDescriptorV1` carries `struct_size`, `abi_major`, `abi_minor`, `name`, `version`, `exports` (`name` + `invoke`), `free_buf`, and optional `shutdown`.
- **Byte-in / byte-out convention**: `invoke(in_ptr, in_len, out_buf, err_buf) -> i32` takes UTF-8 JSON bytes and returns UTF-8 JSON bytes (or UTF-8 error message).
- **Extension-owned buffers**: outputs and errors are allocated by the extension and always released by the host via `free_buf`.
- **Panic boundary**: both `init_guarded` and `invoke_guarded` catch Rust panics inside the extension before returning across `extern "C"`; the host also wraps FFI calls in `catch_unwind`.
- **Host callbacks**: `GetterExtHostV1` passes a `log(level, target, msg)` callback wired to getter's runtime log buffer.

## Discovery, On-Demand Download & Trust Model

### 1. Bundled Extensions (Zero Download, Zero Consent)
Bundled extensions are trusted as part of the getter installation and require **no download and no consent prompt**. Only files named with the `getter_ext_` prefix are considered (`libgetter_ext_<name>.so`, `libgetter_ext_<name>.dylib`, `getter_ext_<name>.dll`).

Directories are searched in this order:
1. Explicit `LuaExtHostConfig::bundled_dir`
2. Host override `lua_ext_host::set_bundled_extension_dir` (never an environment variable)
3. Compile-time bundled directory (`COMPILED_BUNDLED_EXT_DIR`, populated only when built with `--features bundle-extensions`)
4. Auto-detected locations:
   - **Android**: the directory of the loaded getter library (`nativeLibraryDir`, or `.../base.apk!/lib/<abi>` with `extractNativeLibs=false`, found via `dladdr`), where packaged `.so` files sit side by side.
   - **Desktop**: `getter-ext/`, `lib/getter-ext/`, and `../lib/getter-ext/` relative to the executable directory and, when getter is loaded as a library, relative to that library's directory; libraries directly next to the executable are not trusted.

### 2. On-Demand Downloaded Extensions (All Platforms, Including Android)
When an extension is not bundled, getter resolves it via `getter_operations::ext_registry`:

- **Android support & Safer Native DCL**:
  Android 10+ (`targetSdk >= 29`) forbids `execve()` of binaries from writable app data directories, **not** `dlopen()` of shared libraries in app-private storage (see AOSP `sepolicy` commit `0dd738d8`). Android 17's Safer Native DCL requires dynamically loaded `.so` files to be non-writable before `dlopen()`. Getter enforces this on every platform:
  - Installed binaries in `<data_dir>/lib/ext/<name>/<triple>/<libfilename>` are written to a temp file, `sync_all()`'d, marked **read-only** (`0o444` on Unix; `readonly = true` on Windows) **before** atomic rename into place.
  - Staged copies passed to `dlopen()` in `<data_dir>/tmp/getter-ext-*` are marked **read-only** (`0o500` on Unix — zero write bits; `readonly = true` on Windows) before `libloading::Library::new`.

- **Explicit Opt-In Consent (F-Droid Inclusion Policy)**:
  Per [F-Droid's Inclusion Policy](https://f-droid.org/en/docs/Inclusion_Policy/), before any network request is made to download an extension, the user must explicitly opt in after being informed that downloading external native code bypasses F-Droid's reproducible build and security checks.
  - Consent is stored in `<data_dir>/etc/permissions` under `ext:download:<name>`.
  - Without consent, `getter.ext.import` makes **zero network calls** and returns a structured error prefixed with `GETTER_EXT_CONSENT_REQUIRED:` containing JSON (`ExtConsentRequired`: `code`, `extension`, `target_triple`, `permission_id`, `policy_notice`), parseable via `ext_registry::parse_consent_required_error`.
  - Host/UI manages consent via Rust API (`grant_download_consent`, `revoke_download_consent`, `has_download_consent`, `list_download_consents`) or JSON-RPC (`ext.consent.status`, `ext.consent.grant`, `ext.consent.revoke`, `ext.consent.list`, `ext.info`).
  - Revoking consent immediately blocks loading even if the extension is already cached locally.
  - Lua cannot grant or revoke consent.

- **Signed Manifest & Verification (`minisign`)**:
  - Uses `minisign-verify` (Ed25519/SLH-DSA Minisign format) to verify `ext-manifest.json` against `ext-manifest.json.minisig` using the build-time trust root public key.
  - Manifest schema (`schema_version: 1`):
    ```json
    {
      "schema_version": 1,
      "manifest_version": 42,
      "published_at": "2027-01-02T12:00:00Z",
      "extensions": {
        "telegram": {
          "version": "1.2.0",
          "abi_major": 1,
          "abi_minor": 0,
          "targets": {
            "aarch64-linux-android": {
              "url": "https://.../libgetter_ext_telegram-1.2.0-aarch64-linux-android.so",
              "size": 1234567,
              "sha256": "<64-lowercase-hex>"
            }
          }
        }
      }
    }
    ```
  - All URLs must use `https://` (loopback `http://` is only permitted in local tests via an explicit non-default flag).
  - HTTP fetches reuse `crate::http_agent::getter_http_agent_for_data_dir` + `retry_idempotent_get` (inheriting getter's proxy, TLS/platform-verifier, and timeout configuration) with strict response size bounds.
  - Downloaded binary must match exact `size` and `sha256` before atomic installation.

- **Rollback Protection**:
  - `<data_dir>/lib/ext/.state.json` records `highest_manifest_version` and per-extension installed `manifest_version` and `version`.
  - Any signed manifest with `manifest_version < highest_manifest_version` is rejected.
  - Any extension entry with a lower `manifest_version` or lower semver `version` than the currently installed record is rejected.

- **Caching & Concurrent Download Deduplication**:
  - Verified local cache hits (file exists, matches `.state.json` `size` and `sha256`, and satisfies `min_abi`) load without network access.
  - Concurrent loads of the same `(data_dir, name, target_triple)` are serialized by both an in-process per-key mutex and a cross-process `fs2` exclusive file lock (`<data_dir>/lib/ext/.locks/<name>.<triple>.lock`), so only one download executes and waiting callers hit the cache.

- **Manual Side-Loaded Extensions**:
  - Manually placed files in `<data_dir>/lib/ext/<name>/<triple>/<libfilename>` (with no registry `.state.json` record) remain supported via explicit SHA-256-pinned permission grants (`ext:<name>:sha256:<hex>`, or scoped `ext:scope:<sha256(scope)>:<name>:sha256:<hex>`).

### 3. Build-Time Trust Root Configuration (Production Keys)
No production keys are committed to source control. Release builds configure the trust root and manifest URL via compile-time environment variables:

1. Generate an offline signing keypair once (keep the secret key in CI/release vault, never in git):
   ```sh
   minisign -G -p getter-ext.pub -s getter-ext.key
   ```
2. Sign each published manifest during release:
   ```sh
   minisign -Sm ext-manifest.json -s getter-ext.key
   ```
3. Pass the public key (the `RW...` line from `getter-ext.pub`) and manifest URL when building getter:
   ```sh
   GETTER_EXT_TRUST_ROOT_PUBKEY="RW..." \
   GETTER_EXT_MANIFEST_URL="https://.../ext-manifest.json" \
   cargo build --release --features lua
   ```

### 4. Compile-Time Bundling Option (`bundle-extensions`, OFF by Default)
- Cargo feature `bundle-extensions` (available on `getter`, `getter-operations`, `getter-cli`, `getter-ffi`) is **OFF by default**.
- When enabled (`cargo build --features lua,bundle-extensions`):
  - `crates/getter-operations/build.rs` builds all registered official extensions for the current target/profile into `$OUT_DIR/getter-ext/` (and mirrors them into `target/<profile>/getter-ext/`) using the `getter_ext_` filename prefix.
  - Alternatively, CI/packaging scripts can pre-build extensions and set `GETTER_BUNDLED_EXT_DIR=/path/to/dir`.
  - When bundled, extensions load directly without download or consent.

### 5. Follow-Up Slice: UpgradeAll Packaging
- **Android (`jniLibs`)**: Add a Gradle property `-PbundleExtensions=true` (default `false`). When `true`, pass `--features bundle-extensions` to the Rust build for each ABI and copy `libgetter_ext_<name>.so` into `app/src/main/jniLibs/<abi>/` alongside `libgetter_ffi.so`. Because Android's auto-detection searches `dladdr(libgetter_ffi.so)`'s directory (`nativeLibraryDir` or `base.apk!/lib/<abi>`), bundled extensions are discovered automatically.
- **Desktop**: Pass `--features bundle-extensions` during release builds and include `target/<profile>/getter-ext/libgetter_ext_<name>.{so,dylib}` (or `getter_ext_<name>.dll`) inside the packaged app's `getter-ext/` subdirectory next to the executable.
