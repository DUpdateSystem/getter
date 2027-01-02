//! Stable v1 C ABI for native getter extensions (`.so` / `.dylib` / `.dll`).
//!
//! Extensions follow the Portage model: Lua rules hold packaging and selection
//! policy while heavy or low-level machinery (index parsing, signature
//! verification, protocols, native parsers) can live in compiled extensions
//! loaded via `getter.ext.import(name, opts)`.
//!
//! # ABI Contract (v1)
//! - Never pass `lua_State` across the FFI boundary.
//! - Extensions export a single C symbol: `getter_ext_init_v1(host, out) -> i32`.
//! - All function calls use a byte-in / byte-out convention (JSON payload by
//!   default) so a future Wasm backend can expose the exact same Lua contract.
//! - Output and error buffers are allocated by the extension and MUST be freed
//!   by the host via `descriptor.free_buf`.
//! - Panics MUST be caught inside the extension before returning across
//!   `extern "C"`; use [`init_guarded`] and [`invoke_guarded`]. Both the host
//!   and extension MUST be built with `panic = "unwind"` (Rust's default); a
//!   crate compiled with `panic = "abort"` will abort the process on panic.
//! - Exported functions may be called from any thread and must be thread-safe.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

pub use getter_core as core;

/// Current major ABI version. Breaking changes bump this number.
pub const ABI_MAJOR: u16 = 1;
/// Current minor ABI version. Backward-compatible additions bump this number.
pub const ABI_MINOR: u16 = 0;

/// Exported C symbol name every v1 native extension must provide.
pub const GETTER_EXT_INIT_SYMBOL: &[u8] = b"getter_ext_init_v1\0";

/// Log level constants passed to `GetterExtHostV1::log`.
pub const LOG_DEBUG: u8 = 0;
pub const LOG_INFO: u8 = 1;
pub const LOG_WARN: u8 = 2;
pub const LOG_ERROR: u8 = 3;

/// Extension-owned byte buffer returned across the C ABI.
///
/// The host must release non-null buffers by calling `GetterExtDescriptorV1::free_buf`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct GetterExtBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl GetterExtBuf {
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.ptr.is_null() || self.len == 0
    }
}

/// Host logging callback provided during `getter_ext_init_v1`.
pub type GetterExtLogFn = extern "C" fn(
    level: u8,
    target_ptr: *const u8,
    target_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
);

/// Host services passed to an extension during `getter_ext_init_v1`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct GetterExtHostV1 {
    pub struct_size: usize,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub log: Option<GetterExtLogFn>,
}

/// Signature of every exported extension function.
///
/// Returns `0` on success (writing the output payload into `out_buf`) or a
/// non-zero status code on failure (writing a UTF-8 error message into `err_buf`).
pub type GetterExtInvokeFn = extern "C" fn(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut GetterExtBuf,
    err_buf: *mut GetterExtBuf,
) -> i32;

/// One exported function in an extension's export table.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct GetterExtExportV1 {
    pub name_ptr: *const u8,
    pub name_len: usize,
    pub invoke: Option<GetterExtInvokeFn>,
}

// SAFETY: `GetterExtExportV1` stores immutable static name pointers and C function pointers.
unsafe impl Sync for GetterExtExportV1 {}
unsafe impl Send for GetterExtExportV1 {}

impl GetterExtExportV1 {
    pub const fn new(name: &'static str, invoke: GetterExtInvokeFn) -> Self {
        Self {
            name_ptr: name.as_ptr(),
            name_len: name.len(),
            invoke: Some(invoke),
        }
    }
}

/// Extension descriptor filled by `getter_ext_init_v1`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct GetterExtDescriptorV1 {
    pub struct_size: usize,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub name_ptr: *const u8,
    pub name_len: usize,
    pub version_ptr: *const u8,
    pub version_len: usize,
    pub exports_ptr: *const GetterExtExportV1,
    pub exports_len: usize,
    pub free_buf: Option<extern "C" fn(buf: GetterExtBuf)>,
    pub shutdown: Option<extern "C" fn()>,
}

impl GetterExtDescriptorV1 {
    pub const fn empty() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>(),
            abi_major: 0,
            abi_minor: 0,
            name_ptr: std::ptr::null(),
            name_len: 0,
            version_ptr: std::ptr::null(),
            version_len: 0,
            exports_ptr: std::ptr::null(),
            exports_len: 0,
            free_buf: None,
            shutdown: None,
        }
    }
}

/// Entry-point signature for `getter_ext_init_v1`.
///
/// Returns `0` on success, non-zero on initialization failure.
pub type GetterExtInitV1Fn =
    extern "C" fn(host: *const GetterExtHostV1, out: *mut GetterExtDescriptorV1) -> i32;

/// Transfers ownership of a Rust `Vec<u8>` into a `GetterExtBuf`.
///
/// Must later be freed with [`default_free_buf`].
pub fn alloc_buf(mut bytes: Vec<u8>) -> GetterExtBuf {
    if bytes.is_empty() {
        return GetterExtBuf::empty();
    }
    let ptr = bytes.as_mut_ptr();
    let len = bytes.len();
    let cap = bytes.capacity();
    std::mem::forget(bytes);
    GetterExtBuf { ptr, len, cap }
}

/// Standard `free_buf` callback matching [`alloc_buf`].
pub extern "C" fn default_free_buf(buf: GetterExtBuf) {
    if buf.ptr.is_null() || buf.cap == 0 || buf.len > buf.cap {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `buf` was created by `alloc_buf` in this extension's allocator.
        unsafe {
            let _ = Vec::from_raw_parts(buf.ptr, buf.len, buf.cap);
        }
    }));
}

/// Safely runs an extension's `getter_ext_init_v1` body, catching any Rust
/// panic so it never unwinds across the C ABI boundary.
///
/// # Safety
/// `host` and `out` must be valid pointers provided by the getter host.
pub unsafe fn init_guarded<F>(
    host: *const GetterExtHostV1,
    out: *mut GetterExtDescriptorV1,
    init_fn: F,
) -> i32
where
    F: FnOnce(&GetterExtHostV1, &mut GetterExtDescriptorV1) -> Result<(), i32>,
{
    if host.is_null() || out.is_null() || !host.is_aligned() || !out.is_aligned() {
        return -1;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let host_ref = unsafe { &*host };
        let out_ref = unsafe { &mut *out };
        if host_ref.struct_size < std::mem::size_of::<GetterExtHostV1>()
            || out_ref.struct_size < std::mem::size_of::<GetterExtDescriptorV1>()
        {
            return Err(-2);
        }
        init_fn(host_ref, out_ref)
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(code)) => {
            if code == 0 {
                -1
            } else {
                code
            }
        }
        Err(_) => -99,
    }
}

/// Safely runs an exported extension function, catching any Rust panic and
/// converting both errors and panics into UTF-8 messages in `err_buf`.
///
/// # Safety
/// `in_ptr` (when `in_len > 0`), `out_buf`, and `err_buf` must be valid
/// pointers provided by the getter host.
pub unsafe fn invoke_guarded<F>(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut GetterExtBuf,
    err_buf: *mut GetterExtBuf,
    handler: F,
) -> i32
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    if out_buf.is_null() || err_buf.is_null() || !out_buf.is_aligned() || !err_buf.is_aligned() {
        return -1;
    }
    unsafe {
        *out_buf = GetterExtBuf::empty();
        *err_buf = GetterExtBuf::empty();
    }
    if in_len > isize::MAX as usize {
        unsafe {
            *err_buf = alloc_buf(b"input length exceeds isize::MAX".to_vec());
        }
        return -2;
    }
    if in_len > 0 && in_ptr.is_null() {
        unsafe {
            *err_buf = alloc_buf(b"null input pointer with non-zero length".to_vec());
        }
        return -2;
    }
    let input = if in_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(in_ptr, in_len) }
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| handler(input)));
    match outcome {
        Ok(Ok(bytes)) => {
            unsafe {
                *out_buf = alloc_buf(bytes);
            }
            0
        }
        Ok(Err(msg)) => {
            unsafe {
                *err_buf = alloc_buf(msg.into_bytes());
            }
            1
        }
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                format!("extension panicked: {s}")
            } else if let Some(s) = payload.downcast_ref::<String>() {
                format!("extension panicked: {s}")
            } else {
                "extension panicked".to_owned()
            };
            unsafe {
                *err_buf = alloc_buf(msg.into_bytes());
            }
            -99
        }
    }
}

/// Helper for extensions to emit a log message through the host callback.
pub fn host_log(host: &GetterExtHostV1, level: u8, target: &str, message: &str) {
    if let Some(log_fn) = host.log {
        log_fn(
            level,
            target.as_ptr(),
            target.len(),
            message.as_ptr(),
            message.len(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_and_invoke_guarded_reject_null_and_unaligned_pointers() {
        let mut desc = GetterExtDescriptorV1::empty();
        let host = GetterExtHostV1 {
            struct_size: std::mem::size_of::<GetterExtHostV1>(),
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            log: None,
        };
        unsafe {
            assert_eq!(init_guarded(std::ptr::null(), &mut desc, |_, _| Ok(())), -1);
            assert_eq!(init_guarded(&host, std::ptr::null_mut(), |_, _| Ok(())), -1);
            let unaligned_host = (&host as *const GetterExtHostV1 as *const u8).wrapping_add(1)
                as *const GetterExtHostV1;
            if std::mem::align_of::<GetterExtHostV1>() > 1 {
                assert_eq!(init_guarded(unaligned_host, &mut desc, |_, _| Ok(())), -1);
            }
        }

        let mut out_buf = GetterExtBuf::empty();
        let mut err_buf = GetterExtBuf::empty();
        unsafe {
            assert_eq!(
                invoke_guarded(
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    &mut err_buf,
                    |_| Ok(vec![])
                ),
                -1
            );
            assert_eq!(
                invoke_guarded(std::ptr::null(), 4, &mut out_buf, &mut err_buf, |_| Ok(
                    vec![]
                )),
                -2
            );
            default_free_buf(err_buf);
            // Invalid len > cap must be safely ignored without UB
            default_free_buf(GetterExtBuf {
                ptr: std::ptr::dangling_mut::<u8>(),
                len: 10,
                cap: 4,
            });
        }
    }
}
