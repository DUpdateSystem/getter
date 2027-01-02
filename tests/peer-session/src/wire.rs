//! Lab-only JSON-RPC profile. Reads and heartbeat only; no Getter dispatcher.
use crate::{structure, End};
use karet_jsonrpc::{
    framing::line_delimited::LineDelimited, Classified, Envelope, Framing, Link, OutgoingRequest,
    RequestId, ResponseError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
    time::timeout,
};

pub const FRAME: usize = 96 * 1024;
pub const OUTBOX: usize = 4;
const IO_LIMIT: Duration = Duration::from_secs(10);
const METHOD: &str = "status.get";
const HEARTBEAT: &str = "heartbeat";
const PERMISSIONS: &str = "permissions.get";
const INVENTORY_HEAD: &str = "inventory.head";
const INVENTORY_CHANGED: &str = "inventory.changed";

#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Request {
    Read(Lookup),
    Permissions {},
    InventoryHead {},
    InventoryChanged {},
    Heartbeat {},
}
impl Request {
    pub fn method(&self) -> &'static str {
        match self {
            Self::Read(_) => METHOD,
            Self::Permissions {} => PERMISSIONS,
            Self::InventoryHead {} => INVENTORY_HEAD,
            Self::InventoryChanged {} => INVENTORY_CHANGED,
            Self::Heartbeat {} => HEARTBEAT,
        }
    }
}

// The split halves share this owner. Dropping both releases the session reservation.
pub struct Tracked<S> {
    pub stream: S,
    pub _retired: oneshot::Sender<()>,
}
impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub struct Lines;
impl Framing for Lines {
    type Error = io::Error;

    async fn read_frame<R: AsyncBufRead + Send + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
        // Idle connections have not started a frame yet.
        if r.fill_buf().await?.is_empty() {
            return Ok(None);
        }
        let mut line = Vec::with_capacity(FRAME + 1);
        timeout(
            IO_LIMIT,
            r.take((FRAME + 1) as u64).read_until(b'\n', &mut line),
        )
        .await??;
        if line.pop() != Some(b'\n') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Actor builds a Value before calling Envelope::classify.
        structure::check(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(line))
    }

    async fn write_frame<W: AsyncWrite + Send + Unpin>(w: &mut W, body: &[u8]) -> io::Result<()> {
        timeout(IO_LIMIT, LineDelimited::write_frame(w, body)).await?
    }
}

// A fixed slice rejects an oversized encoding before it reaches the writer queue.
pub fn encode(message: &impl Serialize) -> serde_json::Result<Vec<u8>> {
    let mut bytes = vec![0; FRAME];
    let mut writer = io::Cursor::new(&mut bytes[..]);
    serde_json::to_writer(&mut writer, message)?;
    let len = writer.position() as usize;
    bytes.truncate(len);
    structure::check(&bytes)?;
    Ok(bytes)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub node: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block: Option<String>,
}

pub fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub struct Wire {
    pub reads: mpsc::Sender<(i64, Request)>,
    pub stop: mpsc::Sender<End>,
}

type Message = Classified<i64, Result<Value, ResponseError>, (i64, Request)>;
fn parse(mut v: Value) -> Option<Message> {
    let obj = v.as_object_mut()?;
    if obj.remove("jsonrpc")?.as_str()? != "2.0" {
        return None;
    }
    let id = obj.remove("id")?.as_i64()?;
    if let Some(method) = obj.remove("method") {
        if obj.len() != 1 {
            return None;
        }
        let params = obj.remove("params")?;
        let fields = params.as_object()?;
        if method == HEARTBEAT && fields.is_empty() {
            return Some(Classified::Message((id, Request::Heartbeat {})));
        }
        if method == PERMISSIONS && fields.is_empty() {
            return Some(Classified::Message((id, Request::Permissions {})));
        }
        if method == INVENTORY_HEAD && fields.is_empty() {
            return Some(Classified::Message((id, Request::InventoryHead {})));
        }
        if method == INVENTORY_CHANGED && fields.is_empty() {
            return Some(Classified::Message((id, Request::InventoryChanged {})));
        }
        if method != METHOD {
            return None;
        }
        if let Some(hash) = fields.get("block") {
            if !valid_hash(hash.as_str()?) {
                return None;
            }
        }
        let lookup = serde_json::from_value(params).ok()?;
        return Some(Classified::Message((id, Request::Read(lookup))));
    }
    if obj.len() != 1 {
        return None;
    }
    let outcome = match obj.remove("result") {
        Some(value) => Ok(value),
        None => Err(serde_json::from_value(obj.remove("error")?).ok()?),
    };
    Some(Classified::Response { id, outcome })
}

impl Envelope for Wire {
    type Framing = Lines;
    type Id = i64;
    type Outcome = Result<Value, ResponseError>;
    type Message = (i64, Request);
    const OUTBOUND_CHANNEL_CAPACITY: usize = OUTBOX;

    fn request_id(seq: i64) -> i64 {
        seq
    }
    fn encode_request<P: Serialize>(
        &self,
        id: &i64,
        method: &str,
        params: P,
    ) -> serde_json::Result<Vec<u8>> {
        encode(&OutgoingRequest::new(
            RequestId::Number(*id),
            method,
            params,
        ))
    }
    fn classify(&self, v: Value) -> Message {
        parse(v).unwrap_or_else(|| {
            let _ = self.stop.try_send(End::Invalid);
            Classified::Malformed("outside the read-only profile")
        })
    }
    fn route(&self, read: Self::Message, _: &Link) {
        // Never block the reader or use Link::reply's unbounded overflow queue.
        if self.reads.try_send(read).is_err() {
            let _ = self.stop.try_send(End::Busy);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn payload_capacity_is_bounded_in_both_directions() {
        let overhead = serde_json::to_vec(&vec![""; 8]).unwrap().len();
        for len in [FRAME - 1, FRAME, FRAME + 1] {
            let n = len - overhead;
            let message = (0..8)
                .map(|i| "x".repeat(n / 8 + usize::from(i < n % 8)))
                .collect::<Vec<_>>();
            let mut bytes = serde_json::to_vec(&message).unwrap();
            assert_eq!(bytes.len(), len);
            bytes.push(b'\n');
            let decoded = Lines::read_frame(&mut &bytes[..]).await;
            if len <= FRAME {
                let incoming = decoded.unwrap().unwrap();
                let outgoing = encode(&message).unwrap();
                assert_eq!(incoming.capacity(), FRAME + 1);
                assert_eq!(outgoing.capacity(), FRAME);
                assert_eq!(incoming, outgoing);
            } else {
                assert!(decoded.is_err());
                assert!(encode(&message).is_err());
            }
        }
    }

    #[tokio::test]
    async fn ambiguous_permission_replies_are_rejected_before_decoding() {
        for grant in [
            r#"{"revision":1,"revision":2,"permissions":[]}"#,
            r#"{"revision":2,"permissions":["control"],"permiss\u0069ons":[]}"#,
        ] {
            let line = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{grant}}}\n");
            assert!(
                Lines::read_frame(&mut line.as_bytes()).await.is_err(),
                "{grant}"
            );
        }
    }

    #[test]
    fn parameterless_reads_accept_only_an_empty_object() {
        for method in [
            HEARTBEAT,
            "permissions.get",
            "inventory.head",
            "inventory.changed",
        ] {
            let request = |params: Value| {
                parse(json!({
                    "jsonrpc":"2.0", "id":1, "method":method, "params":params
                }))
            };
            assert!(matches!(request(json!({})), Some(Classified::Message(_))));
            for params in [
                Value::Null,
                json!([]),
                json!({"node": 2}),
                json!({"permissions": []}),
            ] {
                assert!(request(params).is_none());
            }
        }
    }

    #[test]
    fn a_block_id_must_be_a_full_lowercase_digest() {
        let request = |hash: Value| {
            parse(json!({
                "jsonrpc":"2.0", "id":1, "method":METHOD, "params":{"node":2, "block":hash}
            }))
        };
        for bad in [
            Value::Null,
            json!(2),
            json!("a".repeat(63)),
            json!("a".repeat(65)),
            json!("A".repeat(64)),
        ] {
            assert!(request(bad).is_none());
        }
        assert!(
            parse(json!({"jsonrpc":"2.0", "id":1, "method":METHOD, "params":[2,"bad"]})).is_none()
        );
        assert!(matches!(
            request(json!("af01".repeat(16))),
            Some(Classified::Message(_))
        ));
    }

    #[test]
    fn a_missing_result_is_not_an_unknown_device() {
        assert!(parse(json!({"jsonrpc":"2.0","id":1})).is_none());
        assert!(matches!(
            parse(json!({"jsonrpc":"2.0","id":1,"result":null})),
            Some(Classified::Response {
                outcome: Ok(Value::Null),
                ..
            })
        ));
        assert!(parse(json!({"jsonrpc":"1.0","id":1,"result":null})).is_none());
        assert!(parse(json!({"jsonrpc":"2.0","id":1,"result":null,"error":null})).is_none());
    }
}
