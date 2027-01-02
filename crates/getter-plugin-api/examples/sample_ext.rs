//! Sample native extension (`cdylib`) used to test getter's v1 extension loader.

use getter_plugin_api::{
    default_free_buf, host_log, init_guarded, invoke_guarded, GetterExtBuf, GetterExtDescriptorV1,
    GetterExtExportV1, GetterExtHostV1, ABI_MAJOR, ABI_MINOR, LOG_INFO,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

static HOST: OnceLock<GetterExtHostV1> = OnceLock::new();
static SHUTDOWN_COUNT: AtomicUsize = AtomicUsize::new(0);

extern "C" fn fn_echo(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut GetterExtBuf,
    err_buf: *mut GetterExtBuf,
) -> i32 {
    unsafe {
        invoke_guarded(in_ptr, in_len, out_buf, err_buf, |input| {
            let val: Value = serde_json::from_slice(input).map_err(|e| e.to_string())?;
            serde_json::to_vec(&json!({ "echo": val })).map_err(|e| e.to_string())
        })
    }
}

extern "C" fn fn_add(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut GetterExtBuf,
    err_buf: *mut GetterExtBuf,
) -> i32 {
    unsafe {
        invoke_guarded(in_ptr, in_len, out_buf, err_buf, |input| {
            let val: Value = serde_json::from_slice(input).map_err(|e| e.to_string())?;
            let a = val
                .get("a")
                .and_then(Value::as_i64)
                .ok_or_else(|| "missing integer field 'a'".to_owned())?;
            let b = val
                .get("b")
                .and_then(Value::as_i64)
                .ok_or_else(|| "missing integer field 'b'".to_owned())?;
            if let Some(host) = HOST.get() {
                host_log(host, LOG_INFO, "sample_ext", &format!("add({a}, {b})"));
            }
            serde_json::to_vec(&json!({ "sum": a + b })).map_err(|e| e.to_string())
        })
    }
}

extern "C" fn fn_panic_test(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut GetterExtBuf,
    err_buf: *mut GetterExtBuf,
) -> i32 {
    unsafe {
        invoke_guarded(in_ptr, in_len, out_buf, err_buf, |_input| {
            panic!("intentional test panic inside sample_ext");
        })
    }
}

extern "C" fn on_shutdown() {
    SHUTDOWN_COUNT.fetch_add(1, Ordering::SeqCst);
}

static EXPORTS: &[GetterExtExportV1] = &[
    GetterExtExportV1::new("echo", fn_echo),
    GetterExtExportV1::new("add", fn_add),
    GetterExtExportV1::new("panic_test", fn_panic_test),
];

const EXT_NAME: &str = "sample";
const EXT_VERSION: &str = "0.1.0";

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn getter_ext_init_v1(
    host: *const GetterExtHostV1,
    out: *mut GetterExtDescriptorV1,
) -> i32 {
    unsafe {
        init_guarded(host, out, |host_ref, desc| {
            let _ = HOST.set(*host_ref);
            host_log(host_ref, LOG_INFO, "sample_ext", "initialized");
            desc.struct_size = std::mem::size_of::<GetterExtDescriptorV1>();
            desc.abi_major = ABI_MAJOR;
            desc.abi_minor = ABI_MINOR;
            desc.name_ptr = EXT_NAME.as_ptr();
            desc.name_len = EXT_NAME.len();
            desc.version_ptr = EXT_VERSION.as_ptr();
            desc.version_len = EXT_VERSION.len();
            desc.exports_ptr = EXPORTS.as_ptr();
            desc.exports_len = EXPORTS.len();
            desc.free_buf = Some(default_free_buf);
            desc.shutdown = Some(on_shutdown);
            Ok(())
        })
    }
}
