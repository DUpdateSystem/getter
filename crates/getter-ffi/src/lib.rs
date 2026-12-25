//! C ABI used by UpgradeAll's `api_proxy` for getter operations that are not
//! the placeholder TCP listener.
//!
//! Permission grants and world queries/annotations are JSON-RPC.
//! `getter_permissions_json_rpc` takes the getter data directory and one
//! JSON-RPC request object, and returns a JSON-RPC response. Free the returned
//! string with `getter_string_free`.

pub use getter_core as core;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;

/// JSON-RPC methods (unified dispatcher for `config.*`, `file.*`, `permissions.*`, `world.*`, and `runtime.logs*`):
///
/// - `config.get` / `config.schema` / `config.classify` / `config.set`
/// - `file.read` / `file.write`
///
/// - `permissions.list` params `{ "source"?: string, "pending"?: bool }`
/// - `permissions.grant` params `{ "id": string }`
/// - `permissions.revoke` params `{ "id": string }`
/// - `permissions.grantAllPending` params `{}`
/// - `world.list` params `{ "tag"?: string | null, "set"?: string | null }`
/// - `world.show` params `{ "atom": string }`
/// - `world.tag` params `{ "atom": string, "add"?: [string], "remove"?: [string] }`
/// - `world.note` params `{ "atom": string, "text": string | null, "clear"?: bool }`
/// - `runtime.logs` params `{ "since_id"?: u64, "level"?: string, "target"?: string, "limit"?: usize }`
/// - `runtime.logs.clear` params `{}`
///
/// `permissions.list` and `permissions.grantAllPending` results are
/// `{ "path", "permissions": [{ "id", "requested", "granted", "subjects" }], "pending": [id] }`.
/// Grant and revoke results are one permission object.
#[no_mangle]
pub extern "C" fn getter_permissions_json_rpc(
    data_dir: *const c_char,
    request: *const c_char,
) -> *mut c_char {
    let response = match (c_str(data_dir), c_str(request)) {
        (Some(data_dir), Some(request)) => {
            getter_operations::handle_json_rpc_at(Path::new(data_dir), request)
        }
        _ => r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}"#
            .to_owned(),
    };
    CString::new(response)
        .unwrap_or_else(|_| CString::new("").expect("empty string"))
        .into_raw()
}

/// Frees a string returned by `getter_permissions_json_rpc`.
///
/// # Safety
/// `ptr` must be null or a pointer returned by `getter_permissions_json_rpc`
/// that has not already been freed.
#[no_mangle]
pub unsafe extern "C" fn getter_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    drop(CString::from_raw(ptr));
}

fn c_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn ffi_lists_pending_builtin_grants() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = CString::new(temp.path().to_str().unwrap()).unwrap();
        let request = CString::new(
            r#"{"jsonrpc":"2.0","id":1,"method":"permissions.list","params":{"pending":true,"source":"github"}}"#,
        )
        .unwrap();
        let ptr = getter_permissions_json_rpc(data_dir.as_ptr(), request.as_ptr());
        let response = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
        unsafe { getter_string_free(ptr) };
        assert!(response.contains("source:github"));
        assert!(response.contains("\"id\":1") || response.contains("\"id\": 1"));
    }

    #[test]
    fn ffi_handles_world_and_permissions_methods() {
        let temp = tempfile::tempdir().unwrap();
        let world_path = temp.path().join("var/lib/portage/world");
        std::fs::create_dir_all(world_path.parent().unwrap()).unwrap();
        std::fs::write(
            &world_path,
            "# tags: favorite\n# pin-version: 1.0\nandroid/com.example.app\n",
        )
        .unwrap();

        let call = |req: &str| -> String {
            let data_dir = CString::new(temp.path().to_str().unwrap()).unwrap();
            let request = CString::new(req).unwrap();
            let ptr = getter_permissions_json_rpc(data_dir.as_ptr(), request.as_ptr());
            let response = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
            unsafe { getter_string_free(ptr) };
            response
        };

        let perms = call(
            r#"{"jsonrpc":"2.0","id":10,"method":"permissions.list","params":{"pending":true,"source":"github"}}"#,
        );
        assert!(perms.contains("source:github"));
        assert!(perms.contains("\"id\":10") || perms.contains("\"id\": 10"));

        let listed = call(
            r#"{"jsonrpc":"2.0","id":11,"method":"world.list","params":{"tag":"favorite","set":null}}"#,
        );
        assert!(listed.contains("android/com.example.app"));

        let tagged = call(
            r#"{"jsonrpc":"2.0","id":12,"method":"world.tag","params":{"atom":"android/com.example.app","add":["work"],"remove":[]}}"#,
        );
        assert!(tagged.contains("\"work\""));
        assert!(tagged.contains("\"pin_version\":\"1.0\""));

        let noted = call(
            r#"{"jsonrpc":"2.0","id":13,"method":"world.note","params":{"atom":"android/com.example.app","text":"ffi note"}}"#,
        );
        assert!(noted.contains("\"note\":\"ffi note\""));

        let shown = call(
            r#"{"jsonrpc":"2.0","id":14,"method":"world.show","params":{"atom":"android/com.example.app"}}"#,
        );
        assert!(shown.contains("\"note\":\"ffi note\""));
        assert!(shown.contains("\"favorite\""));
        assert!(shown.contains("\"work\""));

        let cfg = call(
            r#"{"jsonrpc":"2.0","id":15,"method":"config.get","params":{"name":"ACCEPT_KEYWORDS"}}"#,
        );
        assert!(cfg.contains("\"ACCEPT_KEYWORDS\""));
        assert!(cfg.contains("\"stable\""));
    }
}
