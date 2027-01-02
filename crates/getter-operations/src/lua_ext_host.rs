//! Native extension loader exposing `getter.ext.import(name, opts)` to Lua.
//!
//! Implements the Portage-model extension boundary defined in
//! `docs/design/native-extensions.md` using `getter-plugin-api` v1 C ABI and
//! `libloading`:
//! - Single exported C symbol `getter_ext_init_v1(host, out)`
//! - ABI major/minor handshake and `struct_size` check
//! - Byte-in / byte-out calling convention (JSON payload; Wasm-compatible)
//! - Extension-owned buffers freed via `descriptor.free_buf`
//! - Panic catching at the FFI boundary
//! - External (non-bundled) extensions denied by default unless an explicit
//!   SHA-256-pinned permission grant `ext:<name>:sha256:<hex>` exists in
//!   `<data_dir>/etc/permissions`
//! - TOCTOU-free load: external libraries are read and hashed from a single open
//!   file handle and loaded from a freshly written private staging copy.

use getter_plugin_api::{
    GetterExtBuf, GetterExtDescriptorV1, GetterExtExportV1, GetterExtHostV1, GetterExtInitV1Fn,
    GetterExtInvokeFn, ABI_MAJOR, ABI_MINOR, GETTER_EXT_INIT_SYMBOL, LOG_DEBUG, LOG_ERROR,
    LOG_INFO, LOG_WARN,
};
use mlua::{Lua, Table, Value as LuaValue};
use serde_json::{Map, Number, Value as JsonValue};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::slice;
use std::sync::Arc;
use tempfile::TempDir;

pub(crate) const MAX_EXT_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_EXT_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;
const MAX_DESCRIPTOR_STR_LEN: usize = 4096;
const MAX_EXPORTS: usize = 1024;
const MAX_LOG_STR_LEN: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 128;

/// Configuration for the Lua native extension host.
#[derive(Debug, Clone)]
pub struct LuaExtHostConfig {
    /// Getter data directory (external extensions live under `<data_dir>/lib/ext/<name>/<triple>/`).
    pub data_dir: Option<PathBuf>,
    /// Optional platform directory for bundled (installation-trusted) extensions.
    pub bundled_dir: Option<PathBuf>,
    /// Target triple subdirectory used when resolving external extensions.
    pub target_triple: String,
    /// Whether external (non-bundled) extensions may be loaded (false for Manifest-restricted packages).
    pub allow_external: bool,
    /// Requesting package/source identity (`repository:package:script`). When set,
    /// external grants must be tied to this identity.
    pub caller_scope: Option<String>,
    /// Download settings for on-demand extensions. Never exposed to Lua.
    pub download: crate::ext_registry::ExtDownloadConfig,
    /// Host app version override (UpgradeAll version). `None` uses the runtime
    /// or build-time host app version. Exposed to Lua as `getter.ext.app_version`.
    pub app_version: Option<String>,
    /// Effective `Manifest` hash set a downloaded extension must match.
    pub manifests: Option<crate::ext_registry::ExtManifestHashes>,
}

impl LuaExtHostConfig {
    pub fn new(data_dir: Option<PathBuf>, bundled_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            bundled_dir,
            target_triple: current_target_triple().to_owned(),
            allow_external: true,
            caller_scope: None,
            download: crate::ext_registry::ExtDownloadConfig::default(),
            app_version: None,
            manifests: None,
        }
    }
}

static BUNDLED_DIR_OVERRIDE: std::sync::RwLock<Option<PathBuf>> = std::sync::RwLock::new(None);

/// Explicit host override for the bundled (installation-trusted) extension directory.
/// Not reachable from Lua and not read from the environment.
pub fn set_bundled_extension_dir(dir: Option<PathBuf>) {
    *BUNDLED_DIR_OVERRIDE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = dir;
}

/// Filename prefix every bundled extension must carry, so arbitrary libraries that
/// happen to sit in a searched directory are never loaded as extensions.
pub const BUNDLED_EXT_PREFIX: &str = "getter_ext_";

/// Returns the directory portion of a loaded module path (handles `apk!/lib/...`).
pub fn bundled_dir_from_module_path(module: &str) -> Option<PathBuf> {
    module_parent_dir(module)
}

fn module_parent_dir(module: &str) -> Option<PathBuf> {
    let trimmed = module.trim_end_matches(['/', '\\']);
    let idx = trimmed.rfind(['/', '\\'])?;
    if idx == 0 {
        return Some(PathBuf::from(&trimmed[..1]));
    }
    Some(PathBuf::from(&trimmed[..idx]))
}

/// Directory of the running executable (`std::env::current_exe`).
fn current_exe_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    // Resolve symlinks such as /usr/local/bin/getter -> /opt/getter/bin/getter.
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    exe.parent().map(Path::to_path_buf)
}

/// Path of the shared library that contains this code, when getter itself is
/// loaded as a library (Android `libgetter_ffi.so`, possibly inside the APK).
/// Returns `None` when this code is linked into the executable.
#[cfg(unix)]
fn loaded_library_path() -> Option<String> {
    use std::ffi::CStr;
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out-pointer; the address is a function in this module.
    let rc = unsafe {
        libc::dladdr(
            loaded_library_path as *const () as *const libc::c_void,
            &mut info,
        )
    };
    if rc == 0 || info.dli_fname.is_null() {
        return None;
    }
    // SAFETY: dladdr returns a NUL-terminated path owned by the loader.
    let path = unsafe { CStr::from_ptr(info.dli_fname) }
        .to_string_lossy()
        .into_owned();
    (!path.is_empty()).then_some(path)
}

#[cfg(windows)]
fn loaded_library_path() -> Option<String> {
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };
    let mut module: HMODULE = std::ptr::null_mut();
    // SAFETY: FROM_ADDRESS treats the pointer as an address inside a loaded module;
    // UNCHANGED_REFCOUNT means no reference is taken that must be released.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            loaded_library_path as *const () as *const u16,
            &mut module,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut buf = vec![0u16; 32768];
    // SAFETY: `buf` is valid for `buf.len()` UTF-16 units.
    let len = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(not(any(unix, windows)))]
fn loaded_library_path() -> Option<String> {
    None
}

fn push_unique(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

/// Desktop bundled locations relative to a base directory: dedicated
/// subdirectories only, never the base directory itself.
fn desktop_bundled_dirs(base: &Path, out: &mut Vec<PathBuf>) {
    push_unique(out, base.join("getter-ext"));
    push_unique(out, base.join("lib").join("getter-ext"));
    if let Some(parent) = base.parent() {
        push_unique(out, parent.join("lib").join("getter-ext"));
    }
}

/// Candidate bundled extension directories, in priority order.
///
/// 1. explicit `LuaExtHostConfig::bundled_dir`
/// 2. host override from [`set_bundled_extension_dir`]
/// 3. auto-detected:
///    - Android: the directory of the loaded getter library (`nativeLibraryDir`, or
///      `.../base.apk!/lib/<abi>` with `extractNativeLibs=false`), where packaged
///      `.so` files live side by side.
///    - Desktop: `getter-ext/`, `lib/getter-ext/` and `../lib/getter-ext/` relative to
///      the executable directory and, when getter is loaded as a library, relative to
///      that library's directory.
pub fn bundled_extension_dir_candidates(explicit: Option<&Path>) -> Vec<PathBuf> {
    if let Some(dir) = explicit {
        return vec![dir.to_path_buf()];
    }
    if let Some(dir) = BUNDLED_DIR_OVERRIDE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        return vec![dir];
    }
    let mut dirs = Vec::new();
    if let Some(compiled_dir) = crate::ext_registry::COMPILED_BUNDLED_EXT_DIR {
        if !compiled_dir.trim().is_empty() {
            push_unique(&mut dirs, PathBuf::from(compiled_dir));
        }
    }
    let lib_dir = loaded_library_path().and_then(|p| module_parent_dir(&p));
    if cfg!(target_os = "android") {
        if let Some(dir) = lib_dir {
            push_unique(&mut dirs, dir);
        }
        if let Some(dir) = current_exe_dir() {
            push_unique(&mut dirs, dir);
        }
        return dirs;
    }
    if let Some(dir) = current_exe_dir() {
        desktop_bundled_dirs(&dir, &mut dirs);
    }
    if let Some(dir) = lib_dir {
        let is_exe_dir = current_exe_dir().map(|exe| exe == dir).unwrap_or(false);
        if !is_exe_dir {
            desktop_bundled_dirs(&dir, &mut dirs);
        }
    }
    dirs
}

fn is_apk_internal_path(path: &Path) -> bool {
    path.to_string_lossy().contains(".apk!/")
}

/// Returns the target triple string used to locate external native extensions.
pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "musl"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_env = "gnu"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_env = "musl"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    {
        "aarch64-linux-android"
    }
    #[cfg(all(target_arch = "arm", target_os = "android"))]
    {
        "armv7-linux-androideabi"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "android"))]
    {
        "x86_64-linux-android"
    }
    #[cfg(all(target_arch = "x86", target_os = "android"))]
    {
        "i686-linux-android"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows", target_env = "gnu"))]
    {
        "x86_64-pc-windows-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows", not(target_env = "gnu")))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "windows"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "x86_64", target_os = "linux", target_env = "musl"),
        all(target_arch = "aarch64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "aarch64", target_os = "linux", target_env = "musl"),
        all(target_arch = "aarch64", target_os = "android"),
        all(target_arch = "arm", target_os = "android"),
        all(target_arch = "x86_64", target_os = "android"),
        all(target_arch = "x86", target_os = "android"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "windows"),
    )))]
    {
        concat!(std::env::consts::ARCH, "-", std::env::consts::OS)
    }
}

/// Returns the platform-specific filename of a bundled extension.
pub fn bundled_lib_filename(name: &str) -> String {
    platform_lib_filename(&format!("{BUNDLED_EXT_PREFIX}{name}"))
}

/// Returns the platform-specific dynamic library filename for an extension name.
pub fn platform_lib_filename(name: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        format!("{name}.dll")
    }
    #[cfg(target_os = "macos")]
    {
        format!("lib{name}.dylib")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        format!("lib{name}.so")
    }
}

/// Validates an extension name: 1..=64 ASCII alphanumeric, `_`, or `-` chars.
pub fn validate_ext_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "getter.ext.import: invalid extension name '{name}' (must be 1..=64 characters)"
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(format!(
            "getter.ext.import: invalid extension name '{name}' (allowed: ASCII letters, digits, '_', '-')"
        ));
    }
    Ok(())
}

fn parse_min_abi(raw: &str) -> Result<(u16, u16), String> {
    let mut parts = raw.trim().split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            format!("getter.ext.import: invalid min_abi '{raw}' (expected 'major.minor')")
        })?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            format!("getter.ext.import: invalid min_abi '{raw}' (expected 'major.minor')")
        })?;
    if parts.next().is_some() {
        return Err(format!(
            "getter.ext.import: invalid min_abi '{raw}' (expected 'major.minor')"
        ));
    }
    Ok((major, minor))
}

extern "C" fn host_log_callback(
    level: u8,
    target_ptr: *const u8,
    target_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let level_str = match level {
            LOG_DEBUG => "debug",
            LOG_INFO => "info",
            LOG_WARN => "warn",
            LOG_ERROR => "error",
            _ => "info",
        };
        let target = if target_ptr.is_null() || target_len == 0 || target_len > MAX_LOG_STR_LEN {
            "ext"
        } else {
            // SAFETY: caller passed a valid UTF-8 target slice bounded by MAX_LOG_STR_LEN.
            let bytes = unsafe { slice::from_raw_parts(target_ptr, target_len) };
            std::str::from_utf8(bytes).unwrap_or("ext")
        };
        let msg = if msg_ptr.is_null() || msg_len == 0 || msg_len > MAX_LOG_STR_LEN {
            ""
        } else {
            // SAFETY: caller passed a valid UTF-8 message slice bounded by MAX_LOG_STR_LEN.
            let bytes = unsafe { slice::from_raw_parts(msg_ptr, msg_len) };
            std::str::from_utf8(bytes).unwrap_or("<non-utf8>")
        };
        crate::runtime_logs::record_runtime_log(level_str, target, msg, None);
    }));
}

struct ExtBufGuard {
    buf: GetterExtBuf,
    free_fn: extern "C" fn(GetterExtBuf),
}

impl ExtBufGuard {
    fn as_slice(&self) -> Result<&[u8], String> {
        if self.buf.ptr.is_null() || self.buf.len == 0 {
            Ok(&[])
        } else if self.buf.len > MAX_EXT_PAYLOAD_BYTES {
            Err(format!(
                "extension returned buffer of {} bytes exceeding limit ({MAX_EXT_PAYLOAD_BYTES})",
                self.buf.len
            ))
        } else {
            // SAFETY: extension returned a valid buffer of `len` bytes (<= MAX_EXT_PAYLOAD_BYTES <= isize::MAX) owned until `free_fn`.
            Ok(unsafe { slice::from_raw_parts(self.buf.ptr, self.buf.len) })
        }
    }
}

impl Drop for ExtBufGuard {
    fn drop(&mut self) {
        if !self.buf.ptr.is_null() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                (self.free_fn)(self.buf);
            }));
        }
    }
}

struct LoadedExtension {
    name: String,
    version: String,
    abi_major: u16,
    abi_minor: u16,
    exports: HashMap<String, GetterExtInvokeFn>,
    free_buf: extern "C" fn(GetterExtBuf),
    shutdown: Option<extern "C" fn()>,
    // Field drop order matters: `_library` is dropped after `Drop::drop` calls `shutdown`,
    // and `_staging_dir` is dropped last after the library is unloaded.
    _library: libloading::Library,
    _staging_dir: Option<TempDir>,
}

impl Drop for LoadedExtension {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown {
            let _ = catch_unwind(AssertUnwindSafe(shutdown));
        }
    }
}

impl LoadedExtension {
    fn invoke_bytes(&self, fn_name: &str, input: &[u8]) -> Result<Vec<u8>, String> {
        let Some(&invoke) = self.exports.get(fn_name) else {
            return Err(format!(
                "getter.ext: function '{fn_name}' not exported by '{}'",
                self.name
            ));
        };
        let mut out_buf = GetterExtBuf::empty();
        let mut err_buf = GetterExtBuf::empty();
        let call = catch_unwind(AssertUnwindSafe(|| {
            invoke(
                if input.is_empty() {
                    std::ptr::null()
                } else {
                    input.as_ptr()
                },
                input.len(),
                &mut out_buf,
                &mut err_buf,
            )
        }));
        let out_guard = ExtBufGuard {
            buf: out_buf,
            free_fn: self.free_buf,
        };
        let err_guard = ExtBufGuard {
            buf: err_buf,
            free_fn: self.free_buf,
        };
        match call {
            Ok(0) => Ok(out_guard.as_slice()?.to_vec()),
            Ok(code) => {
                let err_bytes = err_guard.as_slice().unwrap_or(b"");
                let err_msg = std::str::from_utf8(err_bytes)
                    .unwrap_or("extension returned non-UTF-8 error")
                    .trim();
                if err_msg.is_empty() {
                    Err(format!(
                        "getter.ext: '{}.{fn_name}' failed with status {code}",
                        self.name
                    ))
                } else {
                    Err(format!(
                        "getter.ext: '{}.{fn_name}' failed (status {code}): {err_msg}",
                        self.name
                    ))
                }
            }
            Err(_) => Err(format!(
                "getter.ext: '{}.{fn_name}' panicked across FFI boundary",
                self.name
            )),
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Opens `path` once, reads and hashes its exact bytes, checks the SHA-256
/// permission grant, and writes those verified bytes to a private staging file
/// so the OS loader (`dlopen`/`LoadLibrary`) cannot race with a concurrent
/// modification of `path`.
fn verify_and_stage_external_library(
    data_dir: &Path,
    scope: Option<&str>,
    name: &str,
    path: &Path,
) -> Result<(PathBuf, TempDir), String> {
    let file = File::open(path).map_err(|err| {
        format!(
            "getter.ext.import: failed to open external extension '{}' at {}: {err}",
            name,
            path.display()
        )
    })?;
    let meta = file.metadata().map_err(|err| {
        format!(
            "getter.ext.import: failed to stat external extension '{}': {err}",
            name
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "getter.ext.import: external extension '{}' at {} is not a regular file",
            name,
            path.display()
        ));
    }
    if meta.len() > MAX_EXT_FILE_BYTES as u64 {
        return Err(format!(
            "getter.ext.import: external extension '{}' exceeds maximum size ({MAX_EXT_FILE_BYTES} bytes)",
            name
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_EXT_FILE_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            format!(
                "getter.ext.import: failed to read external extension '{}': {err}",
                name
            )
        })?;
    if bytes.len() > MAX_EXT_FILE_BYTES {
        return Err(format!(
            "getter.ext.import: external extension '{}' exceeds maximum size ({MAX_EXT_FILE_BYTES} bytes)",
            name
        ));
    }
    let digest = sha256_hex(&bytes);
    crate::permissions::require_external_extension_for_scope(data_dir, scope, name, &digest)
        .map_err(|err| match err {
            crate::permissions::PermissionError::Required(required) => {
                crate::permissions::format_permission_required(&required.missing)
            }
            other => other.to_string(),
        })?;

    stage_verified_bytes(data_dir, name, &bytes)
}

fn read_verify_and_stage_pinned_library(
    data_dir: &Path,
    name: &str,
    path: &Path,
    expected_sha256: &str,
) -> Result<(PathBuf, TempDir), String> {
    let file = File::open(path).map_err(|err| {
        format!(
            "getter.ext.import: failed to open installed extension '{}' at {}: {err}",
            name,
            path.display()
        )
    })?;
    let meta = file.metadata().map_err(|err| {
        format!(
            "getter.ext.import: failed to stat installed extension '{}': {err}",
            name
        )
    })?;
    if !meta.is_file() || meta.len() > MAX_EXT_FILE_BYTES as u64 {
        return Err(format!(
            "getter.ext.import: installed extension '{}' at {} is invalid or too large",
            name,
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_EXT_FILE_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            format!(
                "getter.ext.import: failed to read installed extension '{}': {err}",
                name
            )
        })?;
    if bytes.len() > MAX_EXT_FILE_BYTES {
        return Err(format!(
            "getter.ext.import: installed extension '{}' exceeds maximum size ({MAX_EXT_FILE_BYTES} bytes)",
            name
        ));
    }
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha256 {
        return Err(format!(
            "getter.ext.import: installed extension '{}' sha256 mismatch (expected {expected_sha256}, got {actual_sha})",
            name
        ));
    }
    stage_verified_bytes(data_dir, name, &bytes)
}

/// Writes verified extension bytes to a private staging directory and marks the
/// file read-only before `dlopen` (satisfying Android 17 Safer Native DCL).
fn stage_verified_bytes(
    data_dir: &Path,
    name: &str,
    bytes: &[u8],
) -> Result<(PathBuf, TempDir), String> {
    let staging_parent = data_dir.join("tmp");
    fs::create_dir_all(&staging_parent)
        .map_err(|err| format!("getter.ext.import: failed to create staging parent: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging_parent, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("getter.ext.import: failed to secure staging parent: {err}"))?;
    }
    sweep_stale_staging_dirs(&staging_parent);
    let staging_dir = tempfile::Builder::new()
        .prefix(STAGING_PREFIX)
        .tempdir_in(&staging_parent)
        .map_err(|err| format!("getter.ext.import: failed to create staging dir: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staging_dir.path(), fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("getter.ext.import: failed to secure staging dir: {err}"))?;
    }
    let staged_path = staging_dir.path().join(platform_lib_filename(name));
    {
        let mut open_opts = fs::OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        let mut staged = open_opts
            .open(&staged_path)
            .map_err(|err| format!("getter.ext.import: failed to create staged lib: {err}"))?;
        staged
            .write_all(bytes)
            .and_then(|()| staged.sync_all())
            .map_err(|err| format!("getter.ext.import: failed to write staged lib: {err}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 0o500: owner read+exec, zero write bits (Android 17 Safer Native DCL).
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o500)).map_err(|err| {
            format!("getter.ext.import: failed to mark staged lib read/exec: {err}")
        })?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(&staged_path)
            .map_err(|err| format!("getter.ext.import: failed to stat staged lib: {err}"))?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(&staged_path, perms).map_err(|err| {
            format!("getter.ext.import: failed to mark staged lib read-only: {err}")
        })?;
    }
    let _ = fs::write(
        staging_dir.path().join(STAGING_OWNER_FILE),
        std::process::id().to_string(),
    );
    Ok((staged_path, staging_dir))
}

const STAGING_PREFIX: &str = "getter-ext-";
const STAGING_OWNER_FILE: &str = "owner.pid";

fn process_is_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    {
        // SAFETY: signal 0 performs permission/existence checks without sending a signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: OpenProcess returns null on failure; handle is closed below.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut code);
            CloseHandle(handle);
            ok != 0 && code == STILL_ACTIVE as u32
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

/// Removes staging directories left behind by crashed processes. Directories
/// whose owner process is still alive (including this one) are kept. On Windows
/// a loaded DLL keeps its file locked, so removal simply fails and is retried later.
fn sweep_stale_staging_dirs(parent: &Path) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        if !file_name.to_string_lossy().starts_with(STAGING_PREFIX) {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let owner = fs::read_to_string(dir.join(STAGING_OWNER_FILE))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let stale = match owner {
            Some(pid) => !process_is_alive(pid),
            // No owner recorded: only remove if it is clearly old (crash during creation).
            None => fs::metadata(&dir)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > std::time::Duration::from_secs(3600)),
        };
        if stale {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

/// Download URL declared by Lua via `srcurl`: one URL for all targets or a
/// per-target-triple table.
#[derive(Debug, Clone)]
pub enum ExtSrcUrl {
    All(String),
    PerTarget(std::collections::BTreeMap<String, String>),
}

impl ExtSrcUrl {
    fn for_target(&self, triple: &str) -> Option<&str> {
        match self {
            ExtSrcUrl::All(url) => Some(url.as_str()),
            ExtSrcUrl::PerTarget(map) => map.get(triple).map(String::as_str),
        }
    }
}

fn load_native_extension(
    config: &LuaExtHostConfig,
    name: &str,
    min_abi: Option<(u16, u16)>,
    srcurl: Option<&ExtSrcUrl>,
) -> Result<Arc<LoadedExtension>, String> {
    validate_ext_name(name)?;
    let lib_filename = platform_lib_filename(name);

    let bundled_dirs = bundled_extension_dir_candidates(config.bundled_dir.as_deref());
    let bundled_filename = bundled_lib_filename(name);
    let mut bundled_hit: Option<PathBuf> = None;
    for bundled in &bundled_dirs {
        let candidate = bundled.join(&bundled_filename);
        if is_apk_internal_path(bundled) {
            // Stored inside the APK: not a filesystem file, but the Android loader
            // accepts `<apk>!/lib/<abi>/<lib>` paths. Try it; fall back if absent.
            bundled_hit = Some(candidate);
            break;
        }
        if candidate.is_file() {
            let canonical_bundled = fs::canonicalize(bundled).map_err(|err| {
                format!("getter.ext.import: failed to resolve bundled_dir: {err}")
            })?;
            let canonical_candidate = fs::canonicalize(&candidate).map_err(|err| {
                format!("getter.ext.import: failed to resolve bundled extension '{name}': {err}")
            })?;
            if !canonical_candidate.starts_with(&canonical_bundled) {
                return Err(format!(
                    "getter.ext.import: bundled extension '{name}' escapes bundled_dir"
                ));
            }
            bundled_hit = Some(canonical_candidate);
            break;
        }
    }
    let bundled_is_apk = bundled_hit
        .as_ref()
        .is_some_and(|path| is_apk_internal_path(path));

    let external_disabled_reason: Option<String> = if !config.allow_external {
        Some(format!(
            "getter.ext.import: external extension '{name}' is disabled in restricted mode"
        ))
    } else {
        None
    };

    let resolve_external = |data_dir: &Path| -> Result<(PathBuf, TempDir), String> {
        if let Some(reason) = &external_disabled_reason {
            return Err(reason.clone());
        }
        let ext_path = data_dir
            .join("lib")
            .join("ext")
            .join(name)
            .join(&config.target_triple)
            .join(&lib_filename);

        if let Some(srcurl) = srcurl {
            let Some(url) = srcurl.for_target(&config.target_triple) else {
                return Err(format!(
                    "getter.ext.import: extension '{name}' declares no srcurl for target '{}'",
                    config.target_triple
                ));
            };
            let Some(manifests) = config.manifests.as_ref() else {
                return Err(format!(
                    "getter.ext.import: extension '{name}' cannot be downloaded: no package or luaclass Manifest is available in this Lua context"
                ));
            };
            let runtime_version = crate::ext_registry::host_app_version();
            let app_version = config.app_version.as_deref().or(runtime_version.as_deref());
            let ensured = crate::ext_registry::ensure_extension_downloaded(
                &crate::ext_registry::EnsureRequest {
                    data_dir,
                    name,
                    target_triple: &config.target_triple,
                    url,
                    app_version,
                    manifests,
                    config: &config.download,
                },
            )
            .map_err(|err| match err {
                crate::ext_registry::ExtDownloadError::ConsentRequired(req) => {
                    crate::ext_registry::format_consent_required_error(&req)
                }
                other => format!("getter.ext.import: {other}"),
            })?;
            return read_verify_and_stage_pinned_library(
                data_dir,
                name,
                &ensured.path,
                &ensured.sha256,
            );
        }

        if !ext_path.exists() {
            return Err(format!(
                "getter.ext.import: extension '{name}' is not bundled and no srcurl was declared for on-demand download (looked in {})",
                ext_path.display()
            ));
        }

        // Manually side-loaded external extension without a registry record:
        // requires explicit SHA-256-pinned permission grant.
        verify_and_stage_external_library(data_dir, config.caller_scope.as_deref(), name, &ext_path)
    };

    let (load_path, staging_dir, library) = match bundled_hit {
        Some(path) => match unsafe { libloading::Library::new(&path) } {
            Ok(library) => (path, None, library),
            Err(err) if bundled_is_apk => {
                let Some(data_dir) = &config.data_dir else {
                    return Err(format!(
                        "getter.ext.import: bundled extension '{name}' not loadable from {}: {err}",
                        path.display()
                    ));
                };
                if let Some(reason) = &external_disabled_reason {
                    return Err(format!(
                        "{reason}; bundled lookup {} failed: {err}",
                        path.display()
                    ));
                }
                let (staged, dir) = resolve_external(data_dir)?;
                let library = unsafe { libloading::Library::new(&staged) }.map_err(|err| {
                    format!("getter.ext.import: failed to load dynamic library for '{name}': {err}")
                })?;
                (staged, Some(dir), library)
            }
            Err(err) => {
                return Err(format!(
                    "getter.ext.import: failed to load bundled extension '{name}' from {}: {err}",
                    path.display()
                ));
            }
        },
        None => {
            let Some(data_dir) = &config.data_dir else {
                if let Some(reason) = &external_disabled_reason {
                    return Err(reason.clone());
                }
                return Err(format!(
                    "getter.ext.import: no bundled_dir or data_dir configured to load '{name}'"
                ));
            };
            let (staged, dir) = resolve_external(data_dir)?;
            let library = unsafe { libloading::Library::new(&staged) }.map_err(|err| {
                format!("getter.ext.import: failed to load dynamic library for '{name}': {err}")
            })?;
            (staged, Some(dir), library)
        }
    };
    let _ = &load_path;

    // On Unix the staged copy can be unlinked right after dlopen: the mapping keeps
    // the inode alive, and no copy is left on disk. Windows keeps loaded DLLs locked,
    // so its staging dir is removed when the extension is dropped (or swept later).
    #[cfg(unix)]
    let staging_dir = match staging_dir {
        Some(dir) => {
            let _ = dir.close();
            None
        }
        None => None,
    };

    // `library` is either a trusted bundled library or a SHA-256-verified staged
    // copy of an explicitly granted external extension.

    // SAFETY: looking up the v1 C ABI entry symbol defined by `getter-plugin-api`.
    let init_fn: GetterExtInitV1Fn = unsafe {
        let sym: libloading::Symbol<'_, GetterExtInitV1Fn> = library
            .get(GETTER_EXT_INIT_SYMBOL)
            .map_err(|err| {
                format!(
                    "getter.ext.import: extension '{name}' missing symbol 'getter_ext_init_v1': {err}"
                )
            })?;
        *sym
    };

    let host = GetterExtHostV1 {
        struct_size: std::mem::size_of::<GetterExtHostV1>(),
        abi_major: ABI_MAJOR,
        abi_minor: ABI_MINOR,
        log: Some(host_log_callback),
    };
    let mut desc = GetterExtDescriptorV1::empty();
    let init_rc = catch_unwind(AssertUnwindSafe(|| init_fn(&host, &mut desc))).map_err(|_| {
        format!("getter.ext.import: extension '{name}' panicked in getter_ext_init_v1")
    })?;
    if init_rc != 0 {
        return Err(format!(
            "getter.ext.import: extension '{name}' getter_ext_init_v1 failed with status {init_rc}"
        ));
    }

    if desc.struct_size != std::mem::size_of::<GetterExtDescriptorV1>() {
        return Err(format!(
            "getter.ext.import: extension '{name}' descriptor struct_size mismatch (got {}, expected {})",
            desc.struct_size,
            std::mem::size_of::<GetterExtDescriptorV1>()
        ));
    }

    // Ensure shutdown runs before `library` unloads if descriptor validation fails.
    struct ShutdownOnErr(Option<extern "C" fn()>);
    impl Drop for ShutdownOnErr {
        fn drop(&mut self) {
            if let Some(shutdown) = self.0.take() {
                let _ = catch_unwind(AssertUnwindSafe(shutdown));
            }
        }
    }
    let mut shutdown_guard = ShutdownOnErr(desc.shutdown);

    if desc.abi_major != ABI_MAJOR {
        return Err(format!(
            "getter.ext.import: extension '{name}' ABI major {} incompatible with host ABI major {ABI_MAJOR}",
            desc.abi_major
        ));
    }
    if let Some((req_major, req_minor)) = min_abi {
        if req_major != ABI_MAJOR || desc.abi_major != req_major || desc.abi_minor < req_minor {
            return Err(format!(
                "getter.ext.import: extension '{name}' ABI {}.{} does not satisfy min_abi {req_major}.{req_minor}",
                desc.abi_major, desc.abi_minor
            ));
        }
    }
    let Some(free_buf) = desc.free_buf else {
        return Err(format!(
            "getter.ext.import: extension '{name}' did not provide a free_buf callback"
        ));
    };

    // SAFETY: descriptor pointers are owned by the loaded extension for the duration of this call.
    let ext_name =
        unsafe { read_c_utf8_string(desc.name_ptr, desc.name_len, MAX_DESCRIPTOR_STR_LEN) }
            .ok_or_else(|| {
                format!("getter.ext.import: extension '{name}' returned invalid name")
            })?;
    let ext_version = unsafe {
        read_c_utf8_string(desc.version_ptr, desc.version_len, MAX_DESCRIPTOR_STR_LEN)
    }
    .ok_or_else(|| format!("getter.ext.import: extension '{name}' returned invalid version"))?;

    let mut exports = HashMap::new();
    if desc.exports_len > 0 {
        if desc.exports_ptr.is_null() {
            return Err(format!(
                "getter.ext.import: extension '{name}' returned null exports_ptr with exports_len={}",
                desc.exports_len
            ));
        }
        if !desc.exports_ptr.is_aligned() {
            return Err(format!(
                "getter.ext.import: extension '{name}' returned unaligned exports_ptr"
            ));
        }
        if desc.exports_len > MAX_EXPORTS {
            return Err(format!(
                "getter.ext.import: extension '{name}' exported {} functions (max {MAX_EXPORTS})",
                desc.exports_len
            ));
        }
        // SAFETY: `exports_ptr` is non-null, aligned, and `exports_len <= MAX_EXPORTS`.
        let raw_exports: &[GetterExtExportV1] =
            unsafe { slice::from_raw_parts(desc.exports_ptr, desc.exports_len) };
        for exp in raw_exports {
            let fn_name =
                unsafe { read_c_utf8_string(exp.name_ptr, exp.name_len, MAX_DESCRIPTOR_STR_LEN) }
                    .ok_or_else(|| {
                    format!("getter.ext.import: extension '{name}' exported invalid function name")
                })?;
            if fn_name.is_empty() || fn_name.starts_with('_') {
                return Err(format!(
                    "getter.ext.import: extension '{name}' exported reserved/empty function name '{fn_name}'"
                ));
            }
            let Some(invoke) = exp.invoke else {
                return Err(format!(
                    "getter.ext.import: extension '{name}' exported null invoke pointer for '{fn_name}'"
                ));
            };
            if exports.insert(fn_name.clone(), invoke).is_some() {
                return Err(format!(
                    "getter.ext.import: extension '{name}' exported duplicate function '{fn_name}'"
                ));
            }
        }
    }

    let shutdown = shutdown_guard.0.take();
    Ok(Arc::new(LoadedExtension {
        name: ext_name,
        version: ext_version,
        abi_major: desc.abi_major,
        abi_minor: desc.abi_minor,
        exports,
        free_buf,
        shutdown,
        _library: library,
        _staging_dir: staging_dir,
    }))
}

/// Copies a bounded UTF-8 byte slice from an extension descriptor into an owned `String`.
///
/// # Safety
/// When `len > 0`, `ptr` must be valid for reads of `len` bytes for the duration of this call.
unsafe fn read_c_utf8_string(ptr: *const u8, len: usize, max_len: usize) -> Option<String> {
    if len == 0 {
        return Some(String::new());
    }
    if ptr.is_null() || len > max_len {
        return None;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).ok().map(ToOwned::to_owned)
}

/// Installs `getter.ext.import` (and `getter_builtin.ext.import`) into `lua`.
pub fn install_lua_ext_host(lua: &Lua, config: LuaExtHostConfig) -> mlua::Result<()> {
    let version = config
        .app_version
        .clone()
        .or_else(crate::ext_registry::host_app_version);
    let cfg = Rc::new(config);
    let target_triple = cfg.target_triple.clone();
    let import_fn = lua.create_function(move |lua, (name, opts): (String, Option<Table>)| {
        let min_abi = match opts.as_ref() {
            None => None,
            Some(tbl) => match tbl.get::<LuaValue>("min_abi")? {
                LuaValue::Nil => None,
                LuaValue::String(s) => {
                    let parsed = parse_min_abi(&s.to_str()?).map_err(mlua::Error::external)?;
                    Some(parsed)
                }
                _ => {
                    return Err(mlua::Error::external(
                        "getter.ext.import: opts.min_abi must be a string like '1.0'",
                    ))
                }
            },
        };
        let srcurl = match opts.as_ref() {
            None => None,
            Some(tbl) => match tbl.get::<LuaValue>("srcurl")? {
                LuaValue::Nil => None,
                LuaValue::String(s) => Some(ExtSrcUrl::All(s.to_str()?.to_owned())),
                LuaValue::Table(t) => {
                    let mut map = std::collections::BTreeMap::new();
                    for pair in t.pairs::<String, String>() {
                        let (triple, url) = pair.map_err(|_| {
                            mlua::Error::external(
                                "getter.ext.import: opts.srcurl table must map target triples to URL strings",
                            )
                        })?;
                        map.insert(triple, url);
                    }
                    Some(ExtSrcUrl::PerTarget(map))
                }
                _ => {
                    return Err(mlua::Error::external(
                        "getter.ext.import: opts.srcurl must be a URL string or a table of target triple -> URL",
                    ))
                }
            },
        };
        let loaded = load_native_extension(&cfg, &name, min_abi, srcurl.as_ref())
            .map_err(mlua::Error::external)?;
        let module = lua.create_table()?;
        module.set("_name", loaded.name.clone())?;
        module.set("_version", loaded.version.clone())?;
        module.set("_abi", format!("{}.{}", loaded.abi_major, loaded.abi_minor))?;

        for fn_name in loaded.exports.keys() {
            let ext_handle = Arc::clone(&loaded);
            let export_name = fn_name.clone();
            let func = lua.create_function(move |lua, arg: Option<LuaValue>| {
                let json_in = match arg {
                    None | Some(LuaValue::Nil) => JsonValue::Null,
                    Some(val) => lua_to_json(val, 0)?,
                };
                let in_bytes = serde_json::to_vec(&json_in).map_err(mlua::Error::external)?;
                let out_bytes = ext_handle
                    .invoke_bytes(&export_name, &in_bytes)
                    .map_err(mlua::Error::external)?;
                if out_bytes.is_empty() {
                    return Ok(LuaValue::Nil);
                }
                let out_json: JsonValue =
                    serde_json::from_slice(&out_bytes).map_err(mlua::Error::external)?;
                json_to_lua(lua, out_json)
            })?;
            module.set(fn_name.as_str(), func)?;
        }
        Ok(module)
    })?;

    let globals = lua.globals();
    for root_name in ["getter", "getter_builtin"] {
        let root: Table = match globals.get::<LuaValue>(root_name)? {
            LuaValue::Table(t) => t,
            _ => {
                let t = lua.create_table()?;
                globals.set(root_name, t.clone())?;
                t
            }
        };
        let ext_tbl: Table = match root.get::<LuaValue>("ext")? {
            LuaValue::Table(t) => t,
            _ => {
                let t = lua.create_table()?;
                root.set("ext", t.clone())?;
                t
            }
        };
        ext_tbl.set("import", import_fn.clone())?;
        match &version {
            Some(v) => ext_tbl.set("app_version", v.as_str())?,
            None => ext_tbl.set("app_version", LuaValue::Nil)?,
        }
        // Read-only target triple used to pick the per-target `srcurl` entry.
        ext_tbl.set("target", target_triple.as_str())?;
    }
    Ok(())
}

fn lua_to_json(value: LuaValue, depth: usize) -> mlua::Result<JsonValue> {
    if depth > MAX_JSON_DEPTH {
        return Err(mlua::Error::external(format!(
            "getter.ext: Lua table nesting depth exceeds maximum ({MAX_JSON_DEPTH})"
        )));
    }
    match value {
        LuaValue::Nil => Ok(JsonValue::Null),
        LuaValue::Boolean(b) => Ok(JsonValue::Bool(b)),
        LuaValue::Integer(i) => Ok(JsonValue::Number(Number::from(i))),
        LuaValue::Number(n) => Number::from_f64(n)
            .map(JsonValue::Number)
            .ok_or_else(|| mlua::Error::external("non-finite Lua number cannot be serialized")),
        LuaValue::String(s) => Ok(JsonValue::String(s.to_str()?.to_owned())),
        LuaValue::Table(table) => {
            let mut is_array = true;
            let mut max_index = 0usize;
            let mut count = 0usize;
            for pair in table.pairs::<LuaValue, LuaValue>() {
                let (k, _) = pair?;
                count += 1;
                match k {
                    LuaValue::Integer(i) if i >= 1 => {
                        max_index = max_index.max(i as usize);
                    }
                    _ => is_array = false,
                }
            }
            if count > 0 && is_array && max_index == count {
                let mut arr = Vec::with_capacity(count);
                for i in 1..=count {
                    let v: LuaValue = table.get(i)?;
                    arr.push(lua_to_json(v, depth + 1)?);
                }
                Ok(JsonValue::Array(arr))
            } else {
                let mut map = Map::new();
                for pair in table.pairs::<LuaValue, LuaValue>() {
                    let (k, v) = pair?;
                    let key = match k {
                        LuaValue::String(s) => s.to_str()?.to_owned(),
                        LuaValue::Integer(i) => i.to_string(),
                        _ => {
                            return Err(mlua::Error::external(
                                "getter.ext: table keys must be strings or integers",
                            ))
                        }
                    };
                    map.insert(key, lua_to_json(v, depth + 1)?);
                }
                Ok(JsonValue::Object(map))
            }
        }
        other => Err(mlua::Error::external(format!(
            "getter.ext: unsupported Lua value type '{}'",
            other.type_name()
        ))),
    }
}

fn json_to_lua(lua: &Lua, value: JsonValue) -> mlua::Result<LuaValue> {
    match value {
        JsonValue::Null => Ok(LuaValue::Nil),
        JsonValue::Bool(b) => Ok(LuaValue::Boolean(b)),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                match mlua::Integer::try_from(i) {
                    Ok(lua_int) => Ok(LuaValue::Integer(lua_int)),
                    #[allow(unreachable_patterns)]
                    Err(_) => Ok(LuaValue::Number(i as f64)),
                }
            } else if let Some(u) = n.as_u64() {
                if let Ok(lua_int) = mlua::Integer::try_from(u) {
                    Ok(LuaValue::Integer(lua_int))
                } else {
                    Ok(LuaValue::Number(u as f64))
                }
            } else if let Some(f) = n.as_f64() {
                Ok(LuaValue::Number(f))
            } else {
                Err(mlua::Error::external("getter.ext: unsupported JSON number"))
            }
        }
        JsonValue::String(s) => Ok(LuaValue::String(lua.create_string(&s)?)),
        JsonValue::Array(items) => {
            let tbl = lua.create_table_with_capacity(items.len(), 0)?;
            for (idx, item) in items.into_iter().enumerate() {
                tbl.raw_set(idx + 1, json_to_lua(lua, item)?)?;
            }
            Ok(LuaValue::Table(tbl))
        }
        JsonValue::Object(map) => {
            let tbl = lua.create_table_with_capacity(0, map.len())?;
            for (k, v) in map {
                tbl.raw_set(k, json_to_lua(lua, v)?)?;
            }
            Ok(LuaValue::Table(tbl))
        }
    }
}
