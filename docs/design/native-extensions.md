# Native Extension Loader Design (Portage Model)

## Rationale
Like Portage ebuilds (which hold packaging and selection logic while delegating heavy compilation/tooling to external binaries), getter's Lua rules hold source/selection policy while heavy or low-level machinery (index parsing, signature verification, protocol clients, native parsers) lives outside Lua as native extensions (`.so` / `.dylib` / `.dll`).

Native extensions are **downloadable on demand on every supported platform** (Linux, Android, macOS, Windows, FreeBSD), with an opt-in compile-time build option (`--features bundle-extensions` or `GETTER_BUNDLE_EXTENSIONS=1`, **OFF by default**) to compile and bundle all official extensions into the package.

## Lua API
```lua
local v = getter.ext.app_version -- host app (UpgradeAll) version
local triple = getter.ext.target -- current target triple, e.g. "aarch64-linux-android"
local ext = getter.ext.import("sample", {
  min_abi = "1.0",
  srcurl = "https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/" .. v .. "/libgetter_ext_sample.so",
})
local res = ext.add({ a = 20, b = 22 }) -- { sum = 42 }
```

- `getter.ext.import(name, opts?)` resolves, verifies, loads, handshakes, and returns a module table containing `_name`, `_version`, `_abi`, and one Lua function per exported extension symbol.
- `opts.min_abi` (optional, e.g. `"1.0"`) enforces exact `abi_major` match and `ext.abi_minor >= requested_minor`.
- Lua **cannot** grant itself download consent; `getter.ext` exposes only `import` and the read-only `app_version` and `target` fields (Lua can overwrite the field, but the loader uses the host-configured version, not the Lua field).
- `opts.srcurl` declares the download URL (a string, or a table keyed by target triple).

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
3. Compile-time bundled directory (`COMPILED_BUNDLED_EXT_DIR`, populated only when built with `--features bundle-extensions` or `GETTER_BUNDLE_EXTENSIONS=1`)
4. Auto-detected locations:
   - **Android**: the directory of the loaded getter library (`nativeLibraryDir`, or `.../base.apk!/lib/<abi>` with `extractNativeLibs=false`, found via `dladdr`), where packaged `.so` files sit side by side.
   - **Desktop**: `getter-ext/`, `lib/getter-ext/`, and `../lib/getter-ext/` relative to the executable directory and, when getter is loaded as a library, relative to that library's directory; libraries directly next to the executable are not trusted.

### 2. On-Demand Downloaded Extensions (All Platforms, Including Android)
When an extension is not bundled, the source's Lua code declares where to download it with `srcurl` in `getter.ext.import(name, opts)`:

- `srcurl = "https://..."` — one URL for every target, or
- `srcurl = { ["<target-triple>"] = "https://...", ... }` — per-target URLs; the loader picks the entry for the current target triple and fails if there is none.

If `srcurl` is omitted, the loader falls back to a manually side-loaded file (see below) and never downloads.

**Release URL prefix configured by the host.** getter is a generic runner and does not hardcode any release repository. The host configures the allowed release URL prefix in process (`ext_registry::set_ext_release_url_prefix`) or at build time (`GETTER_EXT_RELEASE_URL_PREFIX`). For UpgradeAll that prefix is `https://github.com/DUpdateSystem/UpgradeAll-rules/releases/download/`, because official extensions are distributed as release assets of `DUpdateSystem/UpgradeAll-rules` and each release tag equals the host app (UpgradeAll) version. With no prefix configured, on-demand downloads are off and `getter.ext.import` fails with a non-consent error. Neither the prefix nor the host app version can be changed through JSON-RPC.

**Version pinning.** The host supplies its app version in process (`ext_registry::set_host_app_version`) or at build time (`GETTER_HOST_APP_VERSION`). Lua reads it as `getter.ext.app_version` to build the URL. getter accepts a `srcurl` only if it is `<prefix><tag>/<file>` where `<tag>` equals the host app version (an optional leading `v` is ignored) and `<file>` is a single path segment. The URL is percent-decoded (repeatedly, so double encoding is caught) before these checks; `latest` URLs, other tags, URLs outside the prefix, plain HTTP, userinfo, query strings, fragments, backslashes, and empty, `.` or `..` segments (including `%2e%2e`, `..%2f`, `%252e%252e`) are rejected. Loopback `http://` is accepted only through an explicit test-only flag. Only the requested URL is validated: GitHub answers release downloads with a 302 to `release-assets.githubusercontent.com`, and the HTTP client follows that redirect; integrity is guaranteed by the Manifest hash check.

**Hash verification through `Manifest`.** There is no separate signed extension manifest and no minisign trust root. The downloaded `.so` must match a SHA-512 (or SHA-256) hash recorded in the union of:

1. the calling package's `Manifest` (`<sha512> [optional-name]`, ADR-0001 / ADR-0005), if present;
2. the repository's `luaclass/Manifest`, an equivalent Manifest in the same format for shared `luaclass/` code, if present;
3. getter's built-in `luaclass/Manifest` (`getter_core::lua::BUILTIN_LUACLASS_MANIFEST`).

Shared luaclass extensions therefore stay verifiable for packages that ship a `Manifest` of their own. This check always applies, including for scripts with `allow_free_network`. A Manifest file that exists but cannot be read or parsed fails closed. Lines starting with `#` are comments. If the combined set records no hashes, the download is refused as unavailable. Repository files, including `Manifest`, are protected by the repository Git/signing/maintainer trust model.

**Order of checks** (no consent prompt for a download that cannot succeed):

1. Validate the extension name, target triple, configured release URL prefix, host app version, `srcurl`, and that the combined Manifest records at least one hash for this extension.
2. Look for a cached copy for this host app version and re-hash it against the current combined Manifest. A cached file that no longer matches is deleted and downloaded again.
3. Require consent (below). Without it, return the structured consent error and make no network request.
4. Download, hash, require a Manifest match, then install atomically: write a temp file, `sync_all()`, mark read-only (`0o444` on Unix, `readonly` on Windows), rename into place. On Windows the read-only flag of an existing destination is cleared before replacing it.

**Cache keyed by host app version.** Downloads are stored in `<data_dir>/lib/ext/by-app-version/<app-version>/<name>/<triple>/<libfilename>`. After an app upgrade, the new version never loads another version's `.so`; caches of other versions, and the obsolete `.state.json` from the earlier signed-registry design, are removed. There is no rolling manifest version or rollback state: the pinned release plus the Manifest hash decide what is loaded.

**Concurrency.** Loads of the same `(data_dir, name, target_triple)` are serialized by an in-process mutex and a cross-process `fs2` lock, so concurrent callers download once.

**Android 17 Safer Native DCL.** Installed files are read-only before rename, and staged copies passed to `dlopen()` in `<data_dir>/tmp/getter-ext-*` are `0o500` (Unix) or read-only (Windows). The staged copy is written from the exact bytes whose hash was verified.

- **Explicit Opt-In Consent (F-Droid Inclusion Policy)**:
  - Consent is stored in `<data_dir>/etc/ext-download-consent`, separate from `etc/permissions`. `file.write` only accepts paths under its configuration roots and explicitly refuses the consent file, and `backup.restore` cannot write it either, so generic RPCs cannot grant consent.
  - Only `Manifest` entries whose file name is `[lib]getter_ext_<name>[-<target>].so|.dylib|.dll` can authorize extension `<name>`; hashes recorded for other artifacts never do.
  - Consent is bound to the extension name, the trusted source (SHA-256 of the configured release URL prefix), and the set of hashes recorded for that extension: `ext:download:<name>:<source_fingerprint>:<hash_set_fingerprint>`. Unrelated `Manifest` edits therefore do not re-prompt, consent given for one trusted source cannot authorize downloads from another prefix, and a third-party or user-added rule package that adds or changes a hash for the same extension gets a new consent id, so it cannot reuse consent the user granted for the official binary.
  - Without consent, `getter.ext.import` returns `GETTER_EXT_CONSENT_REQUIRED:<json>` (`ExtConsentRequired`: `code`, `extension`, `target_triple`, `app_version`, `url`, `source_fingerprint`, `manifest_source`, `permission_id`, `policy_notice`). The prefix survives Lua `pcall`, and `ext_registry::parse_consent_required_error` finds it inside wrapped messages.
  - The host/UI grants or revokes with the Rust API or JSON-RPC `ext.consent.grant` / `ext.consent.revoke` / `ext.consent.status` (params `{ "permission_id": ... }`) and `ext.consent.list`. Lua exposes only `getter.ext.import` and the read-only `getter.ext.app_version` and `getter.ext.target` fields.
  - Revoking consent blocks loading even when the extension is cached.
  - Remote callers: a `getter-rpc` network server started without a token (`--no-token`) rejects `ext.consent.grant` with `-32001`. Granting remotely requires the server token; the local host (in-process FFI, CLI, same-user IPC) can always grant. The host app version and release URL prefix have no RPC setter.

- **Manual Side-Loaded Extensions**:
  - Manually placed files in `<data_dir>/lib/ext/<name>/<triple>/<libfilename>` remain supported when Lua declares no `srcurl`, via explicit SHA-256-pinned permission grants (`ext:<name>:sha256:<hex>`, or scoped `ext:scope:<sha256(scope)>:<name>:sha256:<hex>`).

### 4. Compile-Time Bundling Option (`bundle-extensions`, OFF by Default)
- The test-only `sample` extension is not an official extension and is never bundled; `build.rs` clears the bundled output directory so removed extensions are not left behind.
- Cargo feature `bundle-extensions` (available on `getter`, `getter-operations`, `getter-cli`, `getter-ffi`) is **OFF by default**.
- Equivalent build-time environment switch: `GETTER_BUNDLE_EXTENSIONS=1 cargo build --features lua` builds and bundles the same extensions and sets `ext_registry::BUNDLE_EXTENSIONS_ENABLED`, which `ext.info` reports. Android Gradle can set this variable directly without wrapping cargo. The value is recorded when getter is built; changing the environment of an already built program does not change its behavior. Unset, empty, or `0` leaves the switch off (the Cargo feature can still enable bundling); any other value fails the build.
- When enabled (`cargo build --features lua,bundle-extensions` or `GETTER_BUNDLE_EXTENSIONS=1 cargo build --features lua`):
  - `crates/getter-operations/build.rs` builds all registered official extensions for the current target/profile into `$OUT_DIR/getter-ext/` (and mirrors them into `target/<profile>/getter-ext/`) using the `getter_ext_` filename prefix.
  - Alternatively, CI/packaging scripts can pre-build extensions and set `GETTER_BUNDLED_EXT_DIR=/path/to/dir`.
  - When bundled, extensions load directly without download or consent.

### 5. Follow-Up Slice: UpgradeAll Packaging
- **Android (`jniLibs`)**: Add a Gradle property `-PbundleExtensions=true` (default `false`). When `true`, set `GETTER_BUNDLE_EXTENSIONS=1` for the Rust build of each ABI (or pass `--features bundle-extensions`) and copy `libgetter_ext_<name>.so` into `app/src/main/jniLibs/<abi>/` alongside `libgetter_ffi.so`. Because Android's auto-detection searches `dladdr(libgetter_ffi.so)`'s directory (`nativeLibraryDir` or `base.apk!/lib/<abi>`), bundled extensions are discovered automatically.
- **Desktop**: Pass `--features bundle-extensions` (or set `GETTER_BUNDLE_EXTENSIONS=1`) during release builds and include `target/<profile>/getter-ext/libgetter_ext_<name>.{so,dylib}` (or `getter_ext_<name>.dll`) inside the packaged app's `getter-ext/` subdirectory next to the executable.
