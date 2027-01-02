//! JSON-RPC surface for getter.
//!
//! Permission methods are served as one JSON object per line over a local TCP
//! connection. The same dispatcher is what the C ABI and `getter::rpc::permissions`
//! call in-process.

pub mod pairing;

pub use getter_core as core;

mod allowlist;
#[cfg(feature = "lua")]
pub mod build;
#[cfg(feature = "lua")]
pub mod core_bridge;
mod core_location;
mod http;
pub mod instance_lock;
pub mod local_ipc;
mod server_expose;
pub use allowlist::{normalize_ip, CompiledAllowlist, IpAllowlist, IpRule, IpRuleError};
pub use getter_operations::config_rpc::handle_json_rpc_at as handle_config_json_rpc_at;
pub use getter_operations::config_ui_rpc::handle_json_rpc_at as handle_config_ui_json_rpc_at;
pub use getter_operations::handle_json_rpc_at;
pub use getter_operations::permissions::handle_json_rpc_at as handle_permissions_json_rpc_at;
pub use getter_operations::world::handle_json_rpc_at as handle_world_json_rpc_at;
pub use server_expose::{
    control_start, control_status, control_stop, handle_server_control_json_rpc,
    load_rpc_server_settings, rpc_server_settings_path, save_rpc_server_settings, RpcServerConfig,
    RpcServerError, RpcServerHandle, RpcServerLimits, RpcServerSettings, RpcServerStatus,
    DEFAULT_EXPOSED_BIND, DEFAULT_LOCAL_BIND,
};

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

/// Accept line-delimited JSON-RPC requests and answer `config.get`,
/// `config.schema`, `config.classify`, `config.set`, `file.read`,
/// `file.write`, `permissions.*`, and `world.*` (`world.list`, `world.show`,
/// `world.tag`, `world.note`).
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

    #[tokio::test]
    async fn server_answers_world_methods() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().to_path_buf();
        let world_path = data_dir.join("var/lib/portage/world");
        std::fs::create_dir_all(world_path.parent().unwrap()).unwrap();
        std::fs::write(
            &world_path,
            "# tags: favorite\n# pin-version: 1.0\nandroid/com.example.app\n",
        )
        .unwrap();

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

        async fn send(addr: &str, req: &str) -> String {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(req.as_bytes()).await.unwrap();
            stream.write_all(b"\n").await.unwrap();
            stream.flush().await.unwrap();
            let mut lines = BufReader::new(stream).lines();
            lines.next_line().await.unwrap().unwrap()
        }

        let listed = send(
            &address,
            r#"{"jsonrpc":"2.0","id":1,"method":"world.list","params":{"tag":"favorite","set":null}}"#,
        )
        .await;
        assert!(listed.contains("\"id\":1"));
        assert!(listed.contains("android/com.example.app"));

        let tagged = send(
            &address,
            r#"{"jsonrpc":"2.0","id":2,"method":"world.tag","params":{"atom":"android/com.example.app","add":["work"],"remove":[]}}"#,
        )
        .await;
        assert!(tagged.contains("\"work\""));
        assert!(tagged.contains("\"pin_version\":\"1.0\""));

        let noted = send(
            &address,
            r#"{"jsonrpc":"2.0","id":3,"method":"world.note","params":{"atom":"android/com.example.app","text":"hello"}}"#,
        )
        .await;
        assert!(noted.contains("\"note\":\"hello\""));

        let shown = send(
            &address,
            r#"{"jsonrpc":"2.0","id":4,"method":"world.show","params":{"atom":"android/com.example.app"}}"#,
        )
        .await;
        assert!(shown.contains("\"note\":\"hello\""));
        assert!(shown.contains("\"favorite\""));

        server.abort();
    }
}
