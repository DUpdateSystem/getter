# Native Extension Loader Design (Portage Model)

## Rationale
Like Portage ebuilds (which hold packaging and selection logic while delegating heavy compilation/tooling to external binaries), getter's Lua rules should hold source/selection policy while heavy or low-level machinery (index parsing, signature verification, protocol clients, native parsers) can live outside Lua as native extensions (`.so` / `.dylib` / `.dll`).

## Lua API
```lua
local ext = getter.ext.import("sample", { min_abi = "1.0" })
local res = ext.add({ a = 20, b = 22 }) -- { sum = 42 }
```

- `getter.ext.import(name, opts?)` resolves, verifies, loads, handshakes, and returns a module table containing `_name`, `_version`, `_abi`, and one Lua function per exported extension symbol.
- `opts.min_abi` (optional, e.g. `"1.0"`) enforces exact `abi_major` match and `ext.abi_minor >= requested_minor`.

## C ABI v1 (`getter-plugin-api`)
- **Never pass `lua_State` across the boundary.**
- Single exported symbol: `getter_ext_init_v1(host: *const GetterExtHostV1, out: *mut GetterExtDescriptorV1) -> i32`.
- `GetterExtDescriptorV1` carries `struct_size`, `abi_major`, `abi_minor`, `name`, `version`, `exports` (`name` + `invoke`), `free_buf`, and optional `shutdown`.
- **Byte-in / byte-out convention**: `invoke(in_ptr, in_len, out_buf, err_buf) -> i32` takes UTF-8 JSON bytes and returns UTF-8 JSON bytes (or UTF-8 error message). Keeping payloads pure bytes makes a future Wasm backend drop-in compatible at the Lua layer.
- **Extension-owned buffers**: outputs and errors are allocated by the extension and always released by the host via `free_buf`.
- **Panic boundary**: both `init_guarded` and `invoke_guarded` catch Rust panics inside the extension before returning across `extern "C"`; the host also wraps FFI calls in `catch_unwind`.
- **Host callbacks**: `GetterExtHostV1` passes a `log(level, target, msg)` callback wired to getter's runtime log buffer.

## Discovery, Trust & TOCTOU Protection
1. **Bundled extensions**: looked up in the bundled directory (`<bundled_ext_dir>/<libfilename>`). Trusted as part of the getter installation. The directory is resolved in this order: explicit `LuaExtHostConfig::bundled_dir`, the host override `lua_ext_host::set_bundled_extension_dir`, the `GETTER_BUNDLED_EXT_DIR` environment variable, then the directory of the loaded getter library or executable (`dladdr` on Unix/Android, `GetModuleHandleExW`/`GetModuleFileNameW` on Windows). On Android with `extractNativeLibs=false` that directory is an APK-internal path such as `/data/app/.../base.apk!/lib/arm64-v8a`, which the Android loader can open directly; a failed open there falls through to the (disabled) external path.
2. **External extensions**: looked up under `<data_dir>/lib/ext/<name>/<triple>/<libfilename>`.
   - **Denied by default.** Requires an explicit permission grant in `<data_dir>/etc/permissions` pinned to the binary's SHA-256:
     `ext:<name>:sha256:<64-lowercase-hex>`
   - **Scoped to the requesting package.** Package Lua evaluations carry the identity `repository:package:script` (`cache_scope`). When that identity is present, the required grant is `ext:scope:<sha256(scope)>:<name>:sha256:<hex>`, so a grant made for one package does not let another package load the same extension. The unscoped id is only used when no identity exists (direct host use).
   - **Android:** external (downloaded) extensions are disabled entirely and return a clear error, because W^X forbids loading code from writable app storage. Only bundled extensions load on Android.
   - **Staging cleanup:** on Unix the staged copy is unlinked immediately after `dlopen`. On Windows the loaded DLL stays locked, so the staging directory is removed when the extension is dropped. Each staging directory records its owner pid, and later loads remove staging directories whose owner process is gone.
   - **TOCTOU-free load**: the loader opens the candidate file once, reads all bytes from that handle, computes SHA-256 over those exact bytes, enforces the permission grant, writes the verified bytes to a freshly created `0500` file inside a private `0700` staging directory, and calls `dlopen` (`libloading::Library::new`) on that verified copy. Replacing the source file on disk after hashing cannot swap the loaded binary.
