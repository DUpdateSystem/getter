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

/// Configuration for the Lua native extension host.
#[derive(Debug, Clone)]
pub struct LuaExtHostConfig {
    /// Getter data directory (external extensions live under `<data_dir>/lib/ext/<name>/<triple>/`).
    pub data_dir: Option<PathBuf>,
    /// Optional platform directory for bundled (installation-trusted) extensions.
    pub bundled_dir: Option<PathBuf>,
    /// Target triple subdirectory used when resolving external extensions.
    pub target_triple: String,
}

impl LuaExtHostConfig {
    pub fn new(data_dir: Option<PathBuf>, bundled_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            bundled_dir,
            target_triple: current_target_triple().to_owned(),
        }
    }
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
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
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
        all(target_arch = "aarch64", target_os = "android"),
        all(target_arch = "arm", target_os = "android"),
        all(target_arch = "x86_64", target_os = "android"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "windows"),
    )))]
    {
        concat!(std::env::consts::ARCH, "-", std::env::consts::OS)
    }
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
        let target = if target_ptr.is_null() || target_len == 0 {
            "ext"
        } else {
            // SAFETY: caller passed a valid UTF-8 target slice for the duration of this call.
            let bytes = unsafe { slice::from_raw_parts(target_ptr, target_len) };
            std::str::from_utf8(bytes).unwrap_or("ext")
        };
        let msg = if msg_ptr.is_null() || msg_len == 0 {
            ""
        } else {
            // SAFETY: caller passed a valid UTF-8 message slice for the duration of this call.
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
    fn as_slice(&self) -> &[u8] {
        if self.buf.ptr.is_null() || self.buf.len == 0 {
            &[]
        } else {
            // SAFETY: extension returned a valid buffer of `len` bytes owned until `free_fn`.
            unsafe { slice::from_raw_parts(self.buf.ptr, self.buf.len) }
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
            Ok(0) => Ok(out_guard.as_slice().to_vec()),
            Ok(code) => {
                let err_msg = std::str::from_utf8(err_guard.as_slice())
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
    name: &str,
    path: &Path,
) -> Result<(PathBuf, TempDir), String> {
    let mut file = File::open(path).map_err(|err| {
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
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut bytes).map_err(|err| {
        format!(
            "getter.ext.import: failed to read external extension '{}': {err}",
            name
        )
    })?;
    let digest = sha256_hex(&bytes);
    crate::permissions::require_external_extension(data_dir, name, &digest).map_err(
        |err| match err {
            crate::permissions::PermissionError::Required(required) => {
                crate::permissions::format_permission_required(&required.missing)
            }
            other => other.to_string(),
        },
    )?;

    let staging_dir = tempfile::Builder::new()
        .prefix("getter-ext-")
        .tempdir()
        .map_err(|err| format!("getter.ext.import: failed to create staging dir: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staging_dir.path(), fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("getter.ext.import: failed to secure staging dir: {err}"))?;
    }
    let staged_path = staging_dir.path().join(platform_lib_filename(name));
    {
        let mut staged = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged_path)
            .map_err(|err| format!("getter.ext.import: failed to create staged lib: {err}"))?;
        staged
            .write_all(&bytes)
            .and_then(|()| staged.sync_all())
            .map_err(|err| format!("getter.ext.import: failed to write staged lib: {err}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o500)).map_err(|err| {
            format!("getter.ext.import: failed to mark staged lib read/exec: {err}")
        })?;
    }
    Ok((staged_path, staging_dir))
}

fn load_native_extension(
    config: &LuaExtHostConfig,
    name: &str,
    min_abi: Option<(u16, u16)>,
) -> Result<Arc<LoadedExtension>, String> {
    validate_ext_name(name)?;
    let lib_filename = platform_lib_filename(name);

    let (load_path, staging_dir) = if let Some(bundled) = &config.bundled_dir {
        let candidate = bundled.join(&lib_filename);
        if candidate.is_file() {
            (candidate, None)
        } else if let Some(data_dir) = &config.data_dir {
            let ext_path = data_dir
                .join("lib")
                .join("ext")
                .join(name)
                .join(&config.target_triple)
                .join(&lib_filename);
            if !ext_path.exists() {
                return Err(format!(
                    "getter.ext.import: extension '{name}' not found in bundled dir or {}",
                    ext_path.display()
                ));
            }
            let (staged, dir) = verify_and_stage_external_library(data_dir, name, &ext_path)?;
            (staged, Some(dir))
        } else {
            return Err(format!(
                "getter.ext.import: extension '{name}' not found in bundled dir"
            ));
        }
    } else if let Some(data_dir) = &config.data_dir {
        let ext_path = data_dir
            .join("lib")
            .join("ext")
            .join(name)
            .join(&config.target_triple)
            .join(&lib_filename);
        if !ext_path.exists() {
            return Err(format!(
                "getter.ext.import: extension '{name}' not found at {}",
                ext_path.display()
            ));
        }
        let (staged, dir) = verify_and_stage_external_library(data_dir, name, &ext_path)?;
        (staged, Some(dir))
    } else {
        return Err(format!(
            "getter.ext.import: no bundled_dir or data_dir configured to load '{name}'"
        ));
    };

    // SAFETY: `load_path` is either a trusted bundled library or a SHA-256-verified
    // staged copy of an explicitly user-granted external extension.
    let library = unsafe { libloading::Library::new(&load_path) }.map_err(|err| {
        format!("getter.ext.import: failed to load dynamic library for '{name}': {err}")
    })?;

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

    let ext_name = read_c_utf8_slice(desc.name_ptr, desc.name_len)
        .ok_or_else(|| format!("getter.ext.import: extension '{name}' returned invalid name"))?
        .to_owned();
    let ext_version = read_c_utf8_slice(desc.version_ptr, desc.version_len)
        .ok_or_else(|| format!("getter.ext.import: extension '{name}' returned invalid version"))?
        .to_owned();

    let mut exports = HashMap::new();
    if desc.exports_len > 0 {
        if desc.exports_ptr.is_null() {
            return Err(format!(
                "getter.ext.import: extension '{name}' returned null exports_ptr with exports_len={}",
                desc.exports_len
            ));
        }
        // SAFETY: extension initialized `exports_ptr` with `exports_len` valid descriptors.
        let raw_exports: &[GetterExtExportV1] =
            unsafe { slice::from_raw_parts(desc.exports_ptr, desc.exports_len) };
        for exp in raw_exports {
            let fn_name = read_c_utf8_slice(exp.name_ptr, exp.name_len).ok_or_else(|| {
                format!("getter.ext.import: extension '{name}' exported invalid function name")
            })?;
            if fn_name.is_empty() || fn_name.starts_with('_') {
                return Err(format!(
                    "getter.ext.import: extension '{name}' exported reserved/empty function name '{fn_name}'"
                ));
            }
            exports.insert(fn_name.to_owned(), exp.invoke);
        }
    }

    Ok(Arc::new(LoadedExtension {
        name: ext_name,
        version: ext_version,
        abi_major: desc.abi_major,
        abi_minor: desc.abi_minor,
        exports,
        free_buf,
        shutdown: desc.shutdown,
        _library: library,
        _staging_dir: staging_dir,
    }))
}

fn read_c_utf8_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    if len == 0 {
        return Some("");
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: pointer and length came from the extension's static descriptor.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).ok()
}

/// Installs `getter.ext.import` (and `getter_builtin.ext.import`) into `lua`.
pub fn install_lua_ext_host(lua: &Lua, config: LuaExtHostConfig) -> mlua::Result<()> {
    let cfg = Rc::new(config);
    let import_fn = lua.create_function(move |lua, (name, opts): (String, Option<Table>)| {
        let min_abi = match opts {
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
        let loaded = load_native_extension(&cfg, &name, min_abi).map_err(mlua::Error::external)?;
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
                    Some(val) => lua_to_json(val)?,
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
    }
    Ok(())
}

fn lua_to_json(value: LuaValue) -> mlua::Result<JsonValue> {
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
                    arr.push(lua_to_json(v)?);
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
                    map.insert(key, lua_to_json(v)?);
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
                Ok(LuaValue::Integer(i))
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    Ok(LuaValue::Integer(i))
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
