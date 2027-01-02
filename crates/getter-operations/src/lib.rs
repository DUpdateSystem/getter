//! Reusable getter-owned operations shared by CLI and native embedders.
//!
//! This crate intentionally contains product/domain orchestration that must not
//! be duplicated in Flutter or Android/Kotlin bridge glue. Platform adapters may
//! provide raw facts to callers, but the rules for repository coverage,
//! generated package files, manifests, and tracked state live here.

pub mod app;
pub mod appimage;
pub mod autogen;
pub mod backup;
#[cfg(feature = "lua")]
pub mod build;
pub mod config;
pub mod config_format;
#[cfg(feature = "lua")]
pub mod config_lua;
pub mod config_rpc;
pub mod config_ui_editor;
pub mod config_ui_entries;
pub mod config_ui_hooks_rpc;
pub mod config_ui_rpc;
pub mod coolapk;
pub mod credentials_registry;
pub mod dependencies;
pub mod desktop_install;
pub mod desktop_install_rpc;
pub mod device_inventory;
pub mod download;
pub mod download_integrity;
pub mod ext_registry;
pub mod fdroid_autogen;
pub mod fdroid_catalog;
pub mod fdroid_signed_index;
pub mod forge_rpc;
pub mod git;
pub mod github_autogen;
#[cfg(feature = "lua")]
pub mod github_latest_commit;
pub mod github_releases;
pub mod gitlab_releases;
pub mod google_play;
pub mod hooks;
#[cfg(feature = "lua")]
pub mod hooks_lua;
pub mod http_agent;
mod legacy_catalog;
pub mod legacy_room;
pub mod local_settings;
#[cfg(feature = "lua")]
pub mod lua_ext_host;
#[cfg(feature = "lua")]
pub mod lua_http_host;

/// Reads the persistent policy for downloads that must not be expanded to mirrors.
pub(crate) fn download_direct_only(data_dir: &std::path::Path, url: &str) -> bool {
    match std::fs::read_to_string(data_dir.join("etc/direct-downloads.json")) {
        Ok(content) => serde_json::from_str::<std::collections::BTreeSet<String>>(&content)
            .map(|urls| urls.contains(url.trim()))
            .unwrap_or(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}
pub mod generic_source;
#[cfg(feature = "lua")]
#[doc(hidden)]
pub mod lua_http_policy;
#[cfg(feature = "lua")]
#[doc(hidden)]
mod lua_provider_host;
#[cfg(feature = "lua")]
#[doc(hidden)]
pub mod lua_runtime_hooks;
pub mod node_env;
pub mod onboarding;
pub mod patches;
pub mod perforce;
pub mod permissions;
pub mod platform_packages;
pub mod privilege;
pub mod privilege_escalation;
pub mod provider_cache;
pub mod provider_discover;
pub mod provider_instances;
pub mod provider_secrets;
#[cfg(feature = "lua")]
pub mod provider_setup_host;
pub mod provider_setup_rpc;
pub mod python_env;
pub mod read_model;
pub mod remote_ssh;
pub mod runtime;
pub mod runtime_logs;
pub mod startup;
pub mod sync;
pub mod system_pkg;
pub mod telegram;
pub mod text_state_store;
pub mod tls_policy;
pub mod world;
pub mod zsync_delta;

/// Dispatches a JSON-RPC request for `config.*`, `file.*`, `atom.*`, `sets.*`,
/// `world_sets.*`, `tags.*`, `notes.*`, `hooks.*`, `editor.*`, `repo.*`, `world.*`, or
/// `provider.setup.*`, `runtime.logs` / `runtime.logs.clear`, or `permissions.*` methods.
pub fn handle_json_rpc_at(data_dir: &std::path::Path, request: &str) -> String {
    // JSON-RPC requests (RPC server, embedders such as UpgradeAll) carry the
    // data dir; apply its TLS settings, including runtime config changes.
    tls_policy::set_config_data_dir(data_dir);
    let Ok(value) = serde_json::from_str::<serde_json::Value>(request) else {
        return permissions::handle_json_rpc_at(data_dir, request);
    };
    let method = value
        .get("method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if method.starts_with("backup.") {
        backup::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("device.") {
        device_inventory::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("config.") {
        config_rpc::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("file.")
        || method.starts_with("atom.")
        || method.starts_with("sets.")
        || method.starts_with("world_sets.")
        || method.starts_with("tags.")
        || method.starts_with("notes.")
        || method.starts_with("hooks.")
        || method.starts_with("editor.")
    {
        config_ui_rpc::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("repo.") {
        sync::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("world.") {
        world::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("autogen.")
        || method == "package.resolve_input"
        || method.starts_with("self.")
    {
        forge_rpc::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("package.") {
        read_model::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("remote.") {
        remote_ssh::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("credentials.") {
        credentials_registry::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("provider.instances.") {
        provider_instances::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("provider.discover.") {
        provider_discover::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("provider.setup.") {
        provider_setup_rpc::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("appimage.") {
        appimage::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("syspkg.") {
        system_pkg::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("desktop.") {
        desktop_install_rpc::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("node.") {
        node_env::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("python.") {
        python_env::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("telegram.") {
        telegram::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("perforce.") {
        perforce::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("platform.packages.") {
        platform_packages::handle_json_rpc_at(data_dir, request)
    } else if method.starts_with("ext.") {
        ext_registry::handle_json_rpc_at(data_dir, request)
    } else if method == "runtime.logs" || method.starts_with("runtime.logs.") {
        runtime_logs::handle_json_rpc(request)
    } else {
        permissions::handle_json_rpc_at(data_dir, request)
    }
}
