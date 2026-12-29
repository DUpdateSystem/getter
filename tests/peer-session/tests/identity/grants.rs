//! Two independent Getter data directories; no network listener or product RPC dispatcher.
use super::*;
use getter_operations::local_settings::{execute, grants::PeerSession, local_node_id, Request};
use karet_jsonrpc::{ResponseError, RpcError};
use peer_session_check::Session;
use serde_json::json;
use std::path::Path;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Notice<'a, T> {
    jsonrpc: &'a str,
    method: &'a str,
    params: T,
}

enum Admission {
    First(Review),
    Bound(BufReader<Stream>, Arc<PeerSession>),
}

struct Review {
    pending: Pending,
    policy: Arc<PeerSession>,
    selected: Vec<String>,
}

impl Pending {
    async fn exchange(&mut self, message: &impl Serialize) -> Option<Vec<u8>> {
        let line = timeout_at(self.expires, async {
            send(&mut self.stream, message).await?;
            receive(&mut self.stream).await
        })
        .await
        .ok()?
        .ok()?;
        (Instant::now() < self.expires).then_some(line)
    }

    async fn admit(mut self, dir: &Path) -> Option<Admission> {
        let id = local_node_id(dir).ok()?.to_string();
        let hello = Notice {
            jsonrpc: "2.0",
            method: "pair.hello",
            params: [id.as_str()],
        };
        let line = self.exchange(&hello).await?;
        let remote: Notice<[&str; 1]> = serde_json::from_slice(&line).ok()?;
        if remote.method != hello.method || remote.jsonrpc != hello.jsonrpc {
            return None;
        }
        let peer = remote.params[0];
        let policy = Arc::new(
            PeerSession::from_transport(dir, &id, self.local, peer, self.prompt.peer).ok()?,
        );
        // The other side's claim can veto a reconnect, never supply a missing local grant.
        let bound = policy.revision().ok()?.is_some();
        let binding = |target| Notice {
            jsonrpc: "2.0",
            method: "pair.binding",
            params: (target, bound),
        };
        let line = self.exchange(&binding(peer)).await?;
        let other: Notice<(&str, bool)> = serde_json::from_slice(&line).ok()?;
        if other != binding(id.as_str()) || policy.revision().ok()?.is_some() != bound {
            return None;
        }
        if bound {
            return Some(Admission::Bound(self.stream, policy));
        }
        let defaults = execute(dir, Request::PairingPermissions { permissions: None }).ok()?;
        let selected = serde_json::from_value(defaults["permissions"].clone()).ok()?;
        Some(Admission::First(Review {
            pending: self,
            policy,
            selected,
        }))
    }
}

impl Review {
    async fn decide(
        self,
        shown: Prompt,
        checked: Option<Fingerprint>,
    ) -> Option<(BufReader<Stream>, u64)> {
        let stream = self.pending.confirm(shown, checked).await?;
        let revision = self.policy.commit_confirmed(self.selected).ok()?;
        Some((stream, revision))
    }
}

fn open(pool: &Pool, stream: BufReader<Stream>, policy: Arc<PeerSession>) -> Session {
    pool.open(stream, move |_, _| {
        let policy = policy.clone();
        async move {
            if matches!(policy.allows("inventory"), Ok(true)) {
                Ok(json!(["synthetic"]))
            } else {
                Err(ResponseError::new(-32003, "not authorized"))
            }
        }
    })
    .unwrap()
}

async fn denied(session: &Session) {
    let Err(RpcError::Peer { error, .. }) = session.client.get(1).await else {
        panic!("expected an authorization error on the live stream");
    };
    assert_eq!(error.code, -32003);
}

#[tokio::test(start_paused = true)]
async fn only_local_choices_control_reads_across_revoke_and_reconnect() {
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (x, y) = contact(a.clone(), b.clone()).await.unwrap();
    let (Some(Admission::First(mut left)), Some(Admission::First(mut right))) =
        tokio::join!(x.admit(da.path()), y.admit(db.path()))
    else {
        panic!("both new peers must request confirmation");
    };
    let (px, py) = (left.pending.prompt, right.pending.prompt);
    assert_eq!(left.selected, ["inventory", "cache", "forward", "control"]);
    let (pa, pb) = (left.policy.clone(), right.policy.clone());
    assert!(!pa.allows("inventory").unwrap());
    left.selected.retain(|p| p == "inventory");
    right.selected.clear();
    let (x, y) = tokio::join!(
        left.decide(px, Some(fingerprint(&b))),
        right.decide(py, Some(fingerprint(&a)))
    );
    let (x, revision) = x.unwrap();
    let (y, empty_revision) = y.unwrap();
    assert_eq!(pb.revision().unwrap(), Some(empty_revision));
    assert!(!pa.allows("control").unwrap());
    let pool = Pool::default();
    let client = open(&pool, x, pa.clone());
    let server = open(&pool, y, pb);
    assert_eq!(server.client.get(1).await.unwrap(), json!(["synthetic"]));
    denied(&client).await;
    let revoked = pa.replace_permissions(revision, vec![]).unwrap();
    denied(&server).await;
    assert_eq!(server.client.heartbeat().await.unwrap(), "pong");
    drop((client, server));

    // Pairing presets, even unreadable ones, have no role after the first decision.
    std::fs::write(
        da.path()
            .join("var/lib/getter/peer/pairing-permissions.json"),
        "damaged",
    )
    .unwrap();
    let (x, y) = contact(a.clone(), b.clone()).await.unwrap();
    let (Some(Admission::Bound(x, left)), Some(Admission::Bound(y, right))) =
        tokio::join!(x.admit(da.path()), y.admit(db.path()))
    else {
        panic!("a binding with no permissions must resume without a prompt");
    };
    assert_eq!(left.revision().unwrap(), Some(revoked));
    assert_eq!(right.revision().unwrap(), Some(empty_revision));
    let client = open(&pool, x, left.clone());
    let server = open(&pool, y, right);
    denied(&client).await;
    denied(&server).await;
    assert_eq!(client.client.heartbeat().await.unwrap(), "pong");
    let restored = left
        .replace_permissions(revoked, vec!["inventory".into()])
        .unwrap();
    assert_eq!(server.client.get(1).await.unwrap(), json!(["synthetic"]));
    drop((client, server));

    let (x, y) = contact(a.clone(), identity()).await.unwrap();
    let (x, y) = tokio::join!(x.admit(da.path()), y.admit(db.path()));
    assert!(x.is_none() && y.is_none(), "same UUID, different key");

    std::fs::remove_file(db.path().join("var/lib/getter/peer/grants.json")).unwrap();
    let (x, y) = contact(a, b).await.unwrap();
    let (x, y) = tokio::join!(x.admit(da.path()), y.admit(db.path()));
    assert!(
        x.is_none() && y.is_none(),
        "one surviving grant cannot rebind a peer"
    );
    assert_eq!(left.revision().unwrap(), Some(restored));
}

#[tokio::test(start_paused = true)]
async fn cancellation_leaves_neither_grant_even_with_all_defaults_checked() {
    let (a, b) = (identity(), identity());
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (x, y) = contact(a, b.clone()).await.unwrap();
    let (Some(Admission::First(left)), Some(Admission::First(right))) =
        tokio::join!(x.admit(da.path()), y.admit(db.path()))
    else {
        panic!("expected two confirmation prompts");
    };
    let (pa, pb) = (left.policy.clone(), right.policy.clone());
    let (px, py) = (left.pending.prompt, right.pending.prompt);
    let (x, y) = tokio::join!(
        left.decide(px, Some(fingerprint(&b))),
        right.decide(py, None)
    );
    assert!(x.is_none() && y.is_none());
    for policy in [pa, pb] {
        assert!(!policy.allows("control").unwrap());
        assert_eq!(policy.revision().unwrap(), None);
    }
}
