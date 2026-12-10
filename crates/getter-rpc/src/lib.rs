//! JSON-RPC surface for getter.
//!
//! Permission methods are served as one JSON object per line over a local TCP
//! connection. The same dispatcher is what the C ABI and `getter::rpc::permissions`
//! call in-process.

pub use getter_core as core;
pub use getter_operations::permissions::handle_json_rpc_at;

use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Debug, thiserror::Error)]
pub enum JsonRpcServerError {
    #[error("failed to bind JSON-RPC server at {address}: {source}")]
    Bind {
        address: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read local JSON-RPC server address: {0}")]
    LocalAddress(#[source] std::io::Error),
    #[error("JSON-RPC server startup callback failed")]
    StartupCallback,
}

/// Accept line-delimited JSON-RPC requests and answer `permissions.list`,
/// `permissions.grant`, `permissions.revoke`, and `permissions.grantAllPending`.
///
/// `on_listening` receives `host:port` with no URL scheme. The function runs
/// until the process stops, like the placeholder listener `api_proxy` binds today.
pub async fn run_json_rpc_server<F>(
    address: &str,
    data_dir: PathBuf,
    on_listening: F,
) -> Result<(), JsonRpcServerError>
where
    F: FnOnce(&str) -> Result<(), JsonRpcServerError> + Send + 'static,
{
    let listener = TcpListener::bind(address)
        .await
        .map_err(|source| JsonRpcServerError::Bind {
            address: address.to_owned(),
            source,
        })?;
    let local_addr = listener
        .local_addr()
        .map_err(JsonRpcServerError::LocalAddress)?;
    on_listening(&local_addr.to_string())?;

    loop {
        let (mut socket, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => continue,
        };
        let data_dir = data_dir.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = socket.split();
            let mut lines = BufReader::new(reader).lines();
            if let Ok(Some(line)) = lines.next_line().await {
                let response = handle_json_rpc_at(&data_dir, &line);
                let _ = writer.write_all(response.as_bytes()).await;
                let _ = writer.write_all(b"\n").await;
                let _ = writer.shutdown().await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn server_answers_permissions_list() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().to_path_buf();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_json_rpc_server(
            "127.0.0.1:0",
            data_dir,
            move |address| {
                tx.send(address.to_owned())
                    .map_err(|_| JsonRpcServerError::StartupCallback)
            },
        ));
        let address = rx.await.unwrap();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(
                br#"{"jsonrpc":"2.0","id":7,"method":"permissions.grant","params":{"id":"source:fdroid"}}
"#,
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut lines = BufReader::new(stream).lines();
        let response = lines.next_line().await.unwrap().unwrap();
        assert!(response.contains("\"id\":7"));
        assert!(response.contains("source:fdroid"));
        assert!(response.contains("\"granted\":true"));
        server.abort();
    }
}
