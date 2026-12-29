//! Project a completed local startup result. Peer reads never run startup or access storage.
use crate::wire;
use karet_jsonrpc::OutgoingResponse;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Deserialize)]
struct Startup {
    format: String,
    version: u32,
    apps: Vec<App>,
}

// Allowlist only. In particular, do not forward paths, repositories or diagnostics.
#[derive(Deserialize, Serialize)]
struct App {
    package_id: String,
    name: Option<String>,
    installed_version: Option<String>,
    effective_installed_version: Option<String>,
    latest_version: Option<String>,
    update_status: String,
}

pub struct Snapshot {
    node: u32,
    apps: Value,
}

impl Snapshot {
    pub fn capture(node: u32, mut envelope: Value) -> Result<Self, &'static str> {
        if envelope["ok"] != true || envelope["command"] != "startup" {
            return Err("no successful startup");
        }
        let startup: Startup =
            serde_json::from_value(envelope["data"].take()).map_err(|_| "missing startup data")?;
        if startup.format != "getter-startup-snapshot" || startup.version != 1 {
            return Err("unsupported startup format");
        }
        let apps = serde_json::to_value(startup.apps).map_err(|_| "invalid app list")?;
        // The single-frame experiment must never substitute a partial or empty list.
        let response = OutgoingResponse::new(i64::MIN.into(), Ok(apps));
        wire::encode(&response).map_err(|_| "snapshot requires chunking")?;
        Ok(Self {
            node,
            apps: response.result.ok_or("missing app list")?,
        })
    }

    pub fn read(&self, node: u32) -> Value {
        if node == self.node {
            self.apps.clone()
        } else {
            Value::Null
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_failed_capture_is_not_an_empty_snapshot() {
        let mut input = json!({"ok":true,"command":"startup","data":{
            "format":"getter-startup-snapshot","version":1,"apps":[]
        }});
        assert_eq!(
            Snapshot::capture(1, input.clone()).unwrap().read(1),
            json!([])
        );
        input["ok"] = json!(false);
        assert!(Snapshot::capture(1, input.clone()).is_err());
        input["ok"] = json!(true);
        input["data"]["apps"] = Value::Null;
        assert!(Snapshot::capture(1, input.clone()).is_err());
        input["data"]["apps"] = json!(vec![
            json!({"package_id":"android/example","update_status":"available"});
            129
        ]);
        assert!(Snapshot::capture(1, input).is_err());
    }
}
