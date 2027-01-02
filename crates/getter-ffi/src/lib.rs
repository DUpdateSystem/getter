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

/// Local-only permission grant for the in-process desktop host (UpgradeAll).
///
/// Unlike `permissions.grant` on the JSON-RPC dispatcher (shared with the TCP
/// server, local IPC, and server-expose mode), this entry point may grant
/// `command:*` permissions. It is a direct C ABI call and is not reachable
/// through any RPC transport. The host UI must show the exact program, args,
/// shell flag, and working directory and get explicit user confirmation
/// before calling it.
///
/// Returns a JSON-RPC-shaped response: `{ "result": { permission status } }`
/// or `{ "error": { "code", "message" } }`. Free it with `getter_string_free`.
#[no_mangle]
pub extern "C" fn getter_permissions_grant_local(
    data_dir: *const c_char,
    permission_id: *const c_char,
) -> *mut c_char {
    let response = match (c_str(data_dir), c_str(permission_id)) {
        (Some(data_dir), Some(permission_id)) => {
            match getter_operations::permissions::grant(Path::new(data_dir), permission_id) {
                Ok(status) => serde_json::json!({
                    "result": getter_operations::permissions::permission_status_json(&status)
                })
                .to_string(),
                Err(error) => serde_json::json!({
                    "error": { "code": -32602, "message": error.to_string() }
                })
                .to_string(),
            }
        }
        _ => r#"{"error":{"code":-32600,"message":"invalid request"}}"#.to_owned(),
    };
    CString::new(response)
        .unwrap_or_else(|_| CString::new("").expect("empty string"))
        .into_raw()
}

/// In-process JSON-RPC entry point that also serves the server expose control
/// methods `rpc.server.start`, `rpc.server.stop`, `rpc.server.status`,
/// `rpc.server.config.get`, and `rpc.server.config.set`. Every other method is
/// dispatched exactly like `getter_permissions_json_rpc`.
///
/// Free the returned string with `getter_string_free`.
#[no_mangle]
pub extern "C" fn getter_rpc_json_rpc(
    data_dir: *const c_char,
    request: *const c_char,
) -> *mut c_char {
    let response = match (c_str(data_dir), c_str(request)) {
        (Some(data_dir), Some(request)) => {
            getter_rpc::handle_server_control_json_rpc(Path::new(data_dir), request).unwrap_or_else(
                || getter_operations::handle_json_rpc_at(Path::new(data_dir), request),
            )
        }
        _ => r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}"#
            .to_owned(),
    };
    into_c_string(response)
}

/// Start the process-wide JSON-RPC server (server expose mode).
///
/// `config_json` may be null or empty to use the persisted settings from
/// `{data_dir}/etc/getter/rpc-server.conf`, or a JSON object overriding them
/// for this run: `{ "expose"?: bool, "bind"?: string | null,
/// "allowlist_enabled"?: bool, "allow_ips"?: [string], "token"?: string | null }`.
/// Overrides are not persisted; use `rpc.server.config.set` to persist.
///
/// Returns JSON `{ "ok": true, "status": {...} }` or
/// `{ "ok": false, "error": "..." }`. Free it with `getter_string_free`.
#[no_mangle]
pub extern "C" fn getter_rpc_server_start(
    data_dir: *const c_char,
    config_json: *const c_char,
) -> *mut c_char {
    let result = (|| -> Result<serde_json::Value, String> {
        let data_dir = c_str(data_dir).ok_or_else(|| "data_dir is null or not UTF-8".to_owned())?;
        let data_dir = Path::new(data_dir);
        let config = c_str(config_json).map(str::trim).unwrap_or("");
        let params: serde_json::Value = if config.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(config).map_err(|error| format!("invalid config JSON: {error}"))?
        };
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "rpc.server.start",
            "params": params,
        });
        let response = getter_rpc::handle_server_control_json_rpc(data_dir, &request.to_string())
            .expect("rpc.server.start is a control method");
        let response: serde_json::Value =
            serde_json::from_str(&response).map_err(|e| e.to_string())?;
        if let Some(error) = response.get("error") {
            return Err(error
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("failed to start JSON-RPC server")
                .to_owned());
        }
        Ok(response
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    })();
    into_c_string(envelope(result))
}

/// Stop the process-wide JSON-RPC server, freeing its port.
///
/// Returns JSON `{ "ok": true, "status": { "running": false, ... } }`.
/// Free it with `getter_string_free`.
#[no_mangle]
pub extern "C" fn getter_rpc_server_stop() -> *mut c_char {
    let result = getter_rpc::control_stop()
        .map(|status| status.to_json())
        .map_err(|e| e.to_string());
    into_c_string(envelope(result))
}

/// Status of the process-wide JSON-RPC server.
///
/// Returns JSON `{ "ok": true, "status": { "running", "local_addr", "port",
/// "allowlist_enabled", "token_required", "accepted_connections",
/// "rejected_connections", "unauthorized_requests" } }`.
/// Free it with `getter_string_free`.
#[no_mangle]
pub extern "C" fn getter_rpc_server_status() -> *mut c_char {
    let result = getter_rpc::control_status()
        .map(|status| status.to_json())
        .map_err(|e| e.to_string());
    into_c_string(envelope(result))
}

fn envelope(result: Result<serde_json::Value, String>) -> String {
    match result {
        Ok(status) => serde_json::json!({ "ok": true, "status": status }).to_string(),
        Err(error) => serde_json::json!({ "ok": false, "error": error }).to_string(),
    }
}

fn into_c_string(value: String) -> *mut c_char {
    CString::new(value)
        .unwrap_or_else(|_| CString::new("").expect("empty string"))
        .into_raw()
}

/// Frees a string returned by `getter_permissions_json_rpc` or any
/// `getter_rpc_*` function.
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

    fn ffi_call(f: *mut c_char) -> serde_json::Value {
        let text = unsafe { CStr::from_ptr(f) }.to_str().unwrap().to_owned();
        unsafe { getter_string_free(f) };
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn ffi_server_expose_start_status_stop_and_allowlist_config() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = CString::new(temp.path().to_str().unwrap()).unwrap();

        // Persist expose + allowlist through the JSON-RPC control entry.
        let request = CString::new(
            r#"{"jsonrpc":"2.0","id":1,"method":"rpc.server.config.set","params":{"expose":true,"bind":"127.0.0.1:0","allowlist_enabled":true,"allow_ips":["127.0.0.1","192.168.1.9/24"]}}"#,
        )
        .unwrap();
        let set = ffi_call(getter_rpc_json_rpc(data_dir.as_ptr(), request.as_ptr()));
        assert_eq!(set["result"]["expose"], true, "{set}");
        assert_eq!(set["result"]["allow_ips"][1], "192.168.1.0/24", "{set}");

        let invalid_config = CString::new(r#"{"expose":true,"allow_ips":["bad"]}"#).unwrap();
        let rejected = ffi_call(getter_rpc_server_start(
            data_dir.as_ptr(),
            invalid_config.as_ptr(),
        ));
        assert_eq!(rejected["ok"], false, "{rejected}");
        assert!(rejected["error"]
            .as_str()
            .unwrap()
            .contains("invalid IP allowlist entry"));

        let started = ffi_call(getter_rpc_server_start(data_dir.as_ptr(), std::ptr::null()));
        assert_eq!(started["ok"], true, "{started}");
        assert_eq!(started["status"]["running"], true);
        assert_eq!(started["status"]["allowlist_enabled"], true);
        let addr = started["status"]["local_addr"].as_str().unwrap().to_owned();

        let again = ffi_call(getter_rpc_server_start(data_dir.as_ptr(), std::ptr::null()));
        assert_eq!(again["ok"], false, "{again}");

        let mut stream = std::net::TcpStream::connect(&addr).unwrap();
        use std::io::{BufRead, Write};
        stream
            .write_all(
                br#"{"jsonrpc":"2.0","id":5,"method":"permissions.list","params":{}}
"#,
            )
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut line)
            .unwrap();
        assert!(line.contains("\"id\":5"), "{line}");

        let status = ffi_call(getter_rpc_server_status());
        assert_eq!(status["status"]["running"], true, "{status}");
        assert_eq!(status["status"]["accepted_connections"], 1, "{status}");

        let stopped = ffi_call(getter_rpc_server_stop());
        assert_eq!(stopped["status"]["running"], false, "{stopped}");
        assert!(std::net::TcpStream::connect(&addr).is_err());
        assert!(std::net::TcpListener::bind(&addr).is_ok(), "port freed");

        // Non-control methods still reach the existing dispatcher.
        let list =
            CString::new(r#"{"jsonrpc":"2.0","id":3,"method":"permissions.list","params":{}}"#)
                .unwrap();
        let listed = ffi_call(getter_rpc_json_rpc(data_dir.as_ptr(), list.as_ptr()));
        assert_eq!(listed["id"], 3, "{listed}");
    }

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

        let deps = call(
            r#"{"jsonrpc":"2.0","id":16,"method":"package.dependencies","params":{"package_id":"android/com.example.app"}}"#,
        );
        assert!(deps.contains("\"package_id\":\"android/com.example.app\""));
        assert!(deps.contains("\"is_world\":true"));

        let plan =
            call(r#"{"jsonrpc":"2.0","id":17,"method":"package.autoremove_plan","params":{}}"#);
        assert!(plan.contains("\"unused_dependencies\""));

        let added = call(
            r#"{"jsonrpc":"2.0","id":18,"method":"world.add","params":{"atom":"android/com.example.dep"}}"#,
        );
        assert!(added.contains("\"in_world\":true"));
    }

    #[test]
    fn local_grant_can_grant_command_permission_but_json_rpc_cannot() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = CString::new(temp.path().to_str().unwrap()).unwrap();
        let command_id = CString::new("command:0123456789abcdef0123456789abcdef").unwrap();

        let rpc = CString::new(
            r#"{"jsonrpc":"2.0","id":1,"method":"permissions.grant","params":{"id":"command:0123456789abcdef0123456789abcdef"}}"#,
        )
        .unwrap();
        let denied = ffi_call(getter_permissions_json_rpc(data_dir.as_ptr(), rpc.as_ptr()));
        assert!(denied.get("error").is_some(), "{denied}");

        let granted = ffi_call(getter_permissions_grant_local(
            data_dir.as_ptr(),
            command_id.as_ptr(),
        ));
        assert!(granted.get("error").is_none(), "{granted}");
        let stored = std::fs::read_to_string(getter_operations::permissions::permissions_path(
            temp.path(),
        ))
        .unwrap();
        assert!(
            stored.contains("command:0123456789abcdef0123456789abcdef"),
            "{stored}"
        );
    }
}
