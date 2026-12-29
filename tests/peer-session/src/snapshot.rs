//! Accept only a completed local peer summary. Never execute startup on peer reads.
use crate::wire;
use karet_jsonrpc::OutgoingResponse;
use serde_json::Value;

pub struct Snapshot {
    node: u32,
    apps: Value,
}

impl Snapshot {
    pub fn capture(node: u32, mut envelope: Value) -> Result<Self, &'static str> {
        if envelope["ok"] != true || envelope["command"] != "startup" {
            return Err("no successful startup");
        }
        let data = &mut envelope["data"];
        if data["format"] != "getter-peer-summary" || data["version"] != 1 {
            return Err("expected a local peer summary");
        }
        let apps = data["apps"].take();
        if !apps.is_array() {
            return Err("missing app list");
        }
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
        assert!(Snapshot::capture(1, input.clone()).is_err());
        input["data"]["format"] = json!("getter-peer-summary");
        assert_eq!(
            Snapshot::capture(1, input.clone()).unwrap().read(1),
            json!([])
        );
        input["data"]["version"] = json!(2);
        assert!(Snapshot::capture(1, input.clone()).is_err());
        input["data"]["version"] = json!(1);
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
