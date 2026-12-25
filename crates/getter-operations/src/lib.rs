//! Reusable getter-owned operations shared by CLI and native embedders.
//!
//! This crate intentionally contains product/domain orchestration that must not
//! be duplicated in Flutter or Android/Kotlin bridge glue. Platform adapters may
//! provide raw facts to callers, but the rules for repository coverage,
//! generated package files, manifests, and tracked state live here.

pub mod app;
pub mod autogen;
pub mod config;
pub mod config_format;
#[cfg(feature = "lua")]
pub mod config_lua;
pub mod config_rpc;
pub mod config_ui_rpc;
pub mod coolapk;
pub mod download;
pub mod fdroid_autogen;
pub mod fdroid_catalog;
pub mod fdroid_signed_index;
pub mod github_autogen;
pub mod github_latest_commit;
pub mod github_releases;
pub mod gitlab_commit;
pub mod gitlab_releases;
pub mod hooks;
#[cfg(feature = "lua")]
pub mod hooks_lua;
pub mod http_agent;
pub mod legacy_room;
pub mod lsposed_repo;
#[cfg(feature = "lua")]
#[doc(hidden)]
pub mod lua_http_policy;
#[cfg(feature = "lua")]
#[doc(hidden)]
mod lua_provider_host;
#[cfg(feature = "lua")]
#[doc(hidden)]
pub mod lua_runtime_hooks;
pub mod onboarding;
pub mod patches;
pub mod permissions;
pub mod provider_cache;
pub mod read_model;
pub mod runtime;
pub mod startup;
pub mod text_state_store;
pub mod world;

/// Dispatches a JSON-RPC request for `config.*`, `file.*`, `world.*`, or
/// `permissions.*` methods.
pub fn handle_json_rpc_at(data_dir: &std::path::Path, request: &str) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(request) else {
        return permissions::handle_json_rpc_at(data_dir, request);
    };
    let method = value
        .get("method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if method.starts_with("config.") {
        config_rpc::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("file.") {
        config_ui_rpc::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("world.") {
        world::handle_json_rpc_at(data_dir, request)
    } else {
        permissions::handle_json_rpc_at(data_dir, request)
    }
}
