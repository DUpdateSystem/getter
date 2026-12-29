//! Accept only a completed local peer summary. Never execute startup on peer reads.
use crate::wire;
use karet_jsonrpc::OutgoingResponse;
use serde_json::Value;

pub struct Snapshot {
    node: u32,
    apps: Value,
}

pub(super) fn preview_apps(mut envelope: Value) -> Result<Vec<Value>, &'static str> {
    if envelope["ok"] != true || envelope["command"] != "startup" {
        return Err("no successful startup");
    }
    let data = &mut envelope["data"];
    if data["format"] != "getter-peer-summary" || data["version"] != 1 {
        return Err("expected a local peer summary");
    }
    match data["apps"].take() {
        Value::Array(apps) => Ok(apps),
        _ => Err("missing app list"),
    }
}

impl Snapshot {
    pub fn capture(node: u32, envelope: Value) -> Result<Self, &'static str> {
        let apps = Value::Array(preview_apps(envelope)?);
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
    use crate::{Pool, Replica};
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tokio::io::duplex;

    fn preview(count: usize) -> Value {
        let apps = (0..count)
            .map(|n| {
                json!({
                    "package_id":format!("android/app.{n}"), "name":"Example",
                    "installed_version":"1", "effective_installed_version":"1",
                    "latest_version":"2", "update_status":"available"
                })
            })
            .collect::<Vec<_>>();
        json!({"ok":true,"command":"startup","data":{
            "format":"getter-peer-summary","version":1,"apps":apps
        }})
    }

    #[test]
    fn six_field_replies_hit_the_node_limit_before_the_byte_limit() {
        let input = preview(79);
        let response = OutgoingResponse::new(i64::MIN.into(), Ok(input["data"]["apps"].clone()));
        let bytes = serde_json::to_vec(&response).unwrap().len();
        assert!(bytes < wire::FRAME);
        let err = wire::encode(&response).unwrap_err();
        assert!(err.to_string().contains("tree budget"), "{err}");
        println!("79 apps: {bytes} bytes, {err}");
        assert!(Snapshot::capture(1, input).is_err());
        assert!(Snapshot::capture(1, preview(78)).is_ok());
    }

    #[test]
    fn replica_limits_apply_before_publication() {
        assert!(Replica::capture(2, preview(128)).is_ok());
        assert_eq!(
            Replica::capture(2, preview(129)).unwrap_err(),
            "manifest too large"
        );
        let mut input = preview(2);
        input["data"]["apps"][1]["package_id"] = json!("android/app.0");
        assert_eq!(
            Replica::capture(2, input).unwrap_err(),
            "duplicate package id"
        );
        let mut input = preview(1);
        for key in [
            "name",
            "installed_version",
            "effective_installed_version",
            "latest_version",
        ] {
            input["data"]["apps"][0][key] = json!("x".repeat(16 * 1024));
        }
        assert_eq!(Replica::capture(2, input).unwrap_err(), "block too large");
        let mut input = preview(64);
        for app in input["data"]["apps"].as_array_mut().unwrap() {
            app["name"] = json!("x".repeat(16 * 1024));
        }
        assert_eq!(
            Replica::capture(2, input).unwrap_err(),
            "snapshot too large"
        );
    }

    #[tokio::test]
    async fn a_status_callback_never_handles_a_block_read() {
        let pool = Pool::default();
        let (a, b) = duplex(1024);
        let caller = pool
            .open(a, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let _peer = pool
            .open(b, |_, node| {
                assert_eq!(node, 1, "block query reached the status callback");
                std::future::ready(Ok(json!(node)))
            })
            .unwrap();
        let query = wire::Lookup {
            node: 2,
            block: Some("ab".repeat(32)),
        };
        let Err(karet_jsonrpc::RpcError::Peer { error, .. }) =
            caller.client.request(query, crate::DEADLINE).await
        else {
            panic!("unsupported block should return a peer error");
        };
        assert_eq!(error.code, -32602);
        assert_eq!(caller.client.get(1).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn only_a_verified_empty_manifest_can_clear_an_existing_copy() {
        let pool = Pool::default();
        let previous = Replica::capture(2, preview(1)).unwrap();
        let mut current = Some(previous.clone());
        let empty = Replica::capture(2, preview(0)).unwrap();
        let root = empty.root();
        let (a, b) = duplex(1024);
        let caller = pool
            .open(a, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let _relay = pool
            .open_parts(b, move |_, q| {
                assert!(q.block.is_none());
                std::future::ready(empty.read(q))
            })
            .unwrap();
        assert_eq!(caller.client.get(9).await.unwrap(), Value::Null);
        assert_eq!(
            caller.client.get(2).await.unwrap(),
            json!({"node":2,"blocks":[]})
        );
        let (c, d) = duplex(1024);
        let unknown = pool
            .open(c, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let _other = pool
            .open(d, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        assert!(Replica::refresh(&mut current, 2, &root, &[&unknown.client])
            .await
            .is_err());
        assert_eq!(current.as_ref(), Some(&previous));
        Replica::refresh(&mut current, 2, &root, &[&caller.client])
            .await
            .unwrap();
        assert_eq!(current.unwrap().apps().count(), 0);
    }

    #[tokio::test]
    async fn a_disconnect_after_the_first_block_preserves_the_previous_snapshot() {
        let pool = Pool::default();
        let old = Replica::capture(2, preview(1)).unwrap();
        let mut current = Some(old.clone());
        let next = Replica::capture(2, preview(3)).unwrap();
        let root = next.root();
        let (a, b) = duplex(2048);
        let caller = pool
            .open(a, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let stop = Arc::new(tokio::sync::Notify::new());
        let last_block = stop.clone();
        let server = pool
            .open_parts(b, move |_, query| {
                let reply = next.read(query).unwrap();
                let last = last_block.clone();
                async move {
                    if reply["package_id"] == "android/app.2" {
                        last.notify_one();
                        return std::future::pending().await;
                    }
                    Ok(reply)
                }
            })
            .unwrap();
        let sources = [&caller.client];
        let refresh = Replica::refresh(&mut current, 2, &root, &sources);
        let (result, ()) = tokio::join!(refresh, async {
            tokio::time::timeout(crate::DEADLINE, stop.notified())
                .await
                .unwrap();
            drop(server);
        });
        assert_eq!(result, Err("block unavailable"));
        assert_eq!(current.as_ref(), Some(&old));
    }

    #[tokio::test]
    async fn an_older_source_can_fill_a_block_at_a_different_position() {
        let target = Replica::capture(2, preview(3)).unwrap();
        let mut earlier = preview(3);
        earlier["data"]["apps"].as_array_mut().unwrap().remove(0);
        let earlier = Replica::capture(2, earlier).unwrap();
        let pool = Pool::default();
        let mut pairs = Vec::new();
        let supplied = Arc::new(Mutex::new(Vec::new()));
        for (i, copy) in [target.clone(), earlier].into_iter().enumerate() {
            let (a, b) = duplex(2048);
            let sent = supplied.clone();
            let server = pool
                .open_parts(b, move |_, q| {
                    let reply = copy.read(q).and_then(|v| {
                        if let Some(id) = v["package_id"].as_str() {
                            if i == 0 && id == "android/app.2" {
                                return Err(karet_jsonrpc::ResponseError::new(
                                    -32602,
                                    "block unavailable",
                                ));
                            }
                            sent.lock().unwrap().push((i, id.to_owned()));
                        }
                        Ok(v)
                    });
                    std::future::ready(reply)
                })
                .unwrap();
            let caller = pool
                .open(a, |_, _| std::future::ready(Ok(Value::Null)))
                .unwrap();
            pairs.push((caller, server));
        }
        let first = &pairs[0].0.client;
        let second = &pairs[1].0.client;
        let mut current = Some(Replica::capture(2, preview(1)).unwrap());
        let old = current.clone();
        let root = target.root();
        assert_eq!(
            Replica::refresh(&mut current, 2, &root, &[first]).await,
            Err("block unavailable")
        );
        assert_eq!(current, old);
        supplied.lock().unwrap().clear();
        Replica::refresh(&mut current, 2, &root, &[first, second])
            .await
            .unwrap();
        assert_eq!(current, Some(target));
        assert_eq!(
            *supplied.lock().unwrap(),
            [
                (0, "android/app.1".to_owned()),
                (1, "android/app.2".to_owned())
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_source_leaves_time_for_a_second_copy() {
        let pool = Pool::default();
        let copy = Replica::capture(2, preview(1)).unwrap();
        let first = copy.clone();
        let (a, b) = duplex(2048);
        let (c, d) = duplex(2048);
        let _slow = pool
            .open_parts(b, move |_, q| {
                let block = q.block.is_some();
                let result = first.read(q);
                async move {
                    if block {
                        return std::future::pending().await;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                    result
                }
            })
            .unwrap();
        let second = copy.clone();
        let _fast = pool
            .open_parts(d, move |_, q| std::future::ready(second.read(q)))
            .unwrap();
        let one = pool
            .open(a, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let two = pool
            .open(c, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let mut current = None;
        let start = tokio::time::Instant::now();
        Replica::refresh(&mut current, 2, &copy.root(), &[&one.client, &two.client])
            .await
            .unwrap();
        assert!(start.elapsed() < crate::DEADLINE);
        assert_eq!(current, Some(copy));
    }

    #[tokio::test(start_paused = true)]
    async fn two_slow_round_trips_preserve_the_old_copy_until_recovery() {
        use tokio::time::{sleep, Duration, Instant};

        let pool = Pool::default();
        let old = Replica::capture(2, preview(1)).unwrap();
        let new = Replica::capture(2, preview(2)).unwrap();
        let mut current = Some(old.clone());
        let (a, b) = duplex(2048);
        let caller = pool
            .open(a, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let copy = new.clone();
        let _slow = pool
            .open_parts(b, move |_, q| {
                let reply = copy.read(q);
                async move {
                    sleep(Duration::from_secs(10)).await;
                    reply
                }
            })
            .unwrap();
        let start = Instant::now();
        let root = new.root();
        assert!(Replica::refresh(&mut current, 2, &root, &[&caller.client])
            .await
            .is_err());
        assert_eq!(start.elapsed(), crate::DEADLINE);
        assert_eq!(current.as_ref(), Some(&old));

        let (a, b) = duplex(2048);
        let healthy = pool
            .open(a, |_, _| std::future::ready(Ok(Value::Null)))
            .unwrap();
        let copy = new.clone();
        let _fast = pool
            .open_parts(b, move |_, q| std::future::ready(copy.read(q)))
            .unwrap();
        Replica::refresh(&mut current, 2, &root, &[&healthy.client])
            .await
            .unwrap();
        assert_eq!(current, Some(new));
    }

    #[tokio::test]
    async fn a_replica_only_replaces_the_complete_list_after_verification() {
        let pool = Pool::default();
        let mut input = preview(79);
        let old = Replica::capture(2, input.clone()).unwrap();
        let mut current = Some(old.clone());
        let mut requested = Vec::new();
        for i in [10, 70] {
            input["data"]["apps"][i]["latest_version"] = json!("3");
        }
        let next = Replica::capture(2, input).unwrap();
        let root = next.root();
        // B is offline. Neither source alone can serve both changed blocks.
        let mut pairs = Vec::new();
        for missing in ["android/app.70", "android/app.10"] {
            let (a, b) = duplex(2048);
            let reads = Arc::new(Mutex::new(Vec::new()));
            requested.push(reads.clone());
            let copy = next.clone();
            let server = pool
                .open_parts(b, move |_, q| {
                    let reply = copy.read(q).unwrap();
                    if let Some(id) = reply["package_id"].as_str() {
                        reads.lock().unwrap().push(id.to_owned());
                        if id == missing {
                            return std::future::ready(Ok(json!({"package_id":"android/wrong"})));
                        }
                    }
                    std::future::ready(Ok(reply))
                })
                .unwrap();
            let caller = pool
                .open(a, |_, _| std::future::ready(Ok(Value::Null)))
                .unwrap();
            pairs.push((caller, server));
        }
        let first = &pairs[0].0.client;
        let second = &pairs[1].0.client;
        let mut unknown = None;
        assert!(Replica::refresh(&mut unknown, 9, &root, &[first])
            .await
            .is_err());
        assert!(unknown.is_none());
        assert!(Replica::refresh(&mut current, 2, "wrong root", &[first])
            .await
            .is_err());
        assert!(requested[0].lock().unwrap().is_empty());
        assert_eq!(current.as_ref(), Some(&old));
        assert!(Replica::refresh(&mut current, 2, &root, &[first])
            .await
            .is_err());
        assert_eq!(current.as_ref(), Some(&old));
        let changed = ["android/app.10", "android/app.70"];
        assert_eq!(*requested[0].lock().unwrap(), changed);
        requested[0].lock().unwrap().clear();
        Replica::refresh(&mut current, 2, &root, &[first, second])
            .await
            .unwrap();
        assert_eq!(current.as_ref(), Some(&next));
        assert_eq!(*requested[0].lock().unwrap(), changed);
        assert_eq!(*requested[1].lock().unwrap(), ["android/app.70"]);
        Replica::refresh(&mut current, 2, &root, &[first])
            .await
            .unwrap();
        assert_eq!(*requested[0].lock().unwrap(), changed);
    }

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
