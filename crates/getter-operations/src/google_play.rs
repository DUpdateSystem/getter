//! Platform-agnostic Google Play host-bridge seam.
//!
//! Google Play releases and downloads are served by the host (on Android the
//! Kotlin `PlayBridge` backed by gplayapi), never by getter's own HTTP client.
//! Getter only defines the typed request/response contract and a transport
//! trait; the embedder registers an implementation with
//! [`register_google_play_bridge`]. Tests use [`InMemoryGooglePlayBridge`].
//! Release candidate assembly and diagnostic policy live in
//! `luaclass/google_play_android_apk.lua`.

use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};

pub const GOOGLE_PLAY_PROVIDER_ID: &str = "google_play";
pub const DEFAULT_GOOGLE_PLAY_ENDPOINT_ID: &str = "google_play";
pub const GOOGLE_PLAY_BRIDGE_UNAVAILABLE: &str = "provider.google_play.bridge_unavailable";
pub const GOOGLE_PLAY_BRIDGE_FAILED: &str = "provider.google_play.bridge_failed";
pub const GOOGLE_PLAY_PACKAGE_NOT_FOUND: &str = "provider.google_play.package_not_found";
pub const GOOGLE_PLAY_REQUIRES_ACCOUNT: &str = "provider.google_play.requires_account";
pub const GOOGLE_PLAY_RATE_LIMITED: &str = "provider.google_play.rate_limited";
pub const GOOGLE_PLAY_NO_FILES: &str = "provider.google_play.no_files";

/// Request sent to the host bridge for one Play app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GooglePlayBridgeRequest {
    pub package_name: String,
    pub endpoint_id: String,
    /// Optional BCP-47 locale hint (for example `zh-CN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Optional host device profile id (for example gplayapi's `px_9a`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_profile: Option<String>,
}

/// Delivery status reported by the host bridge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GooglePlayBridgeStatus {
    #[default]
    Ok,
    NotFound,
    /// Paid app, or the app needs an account session for delivery.
    RequiresAccount,
    RateLimited,
    Unavailable,
}

/// Kind of a Play delivery file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GooglePlayFileKind {
    #[default]
    Base,
    Split,
    Obb,
    Patch,
}

/// One downloadable file from Play delivery (base APK, split APK, OBB, patch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GooglePlayBridgeFile {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub kind: GooglePlayFileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Structured Play app details plus delivery files returned by the host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GooglePlayBridgeResponse {
    #[serde(default)]
    pub status: GooglePlayBridgeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changelog: Option<String>,
    #[serde(default)]
    pub files: Vec<GooglePlayBridgeFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Host-side failure while serving a Play request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct GooglePlayBridgeError {
    pub message: String,
}

impl GooglePlayBridgeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Clean callback seam implemented by the embedder (Android host bridge).
pub trait GooglePlayBridgeTransport: Send + Sync {
    /// Whether the host bridge is ready now, without fetching a release.
    fn is_available(&self) -> bool {
        true
    }

    fn fetch_release(
        &self,
        request: &GooglePlayBridgeRequest,
    ) -> Result<GooglePlayBridgeResponse, GooglePlayBridgeError>;
}

static GOOGLE_PLAY_BRIDGE: RwLock<Option<Arc<dyn GooglePlayBridgeTransport>>> = RwLock::new(None);

/// Registers (or with `None`, unregisters) the process-wide Play host bridge.
pub fn register_google_play_bridge(bridge: Option<Arc<dyn GooglePlayBridgeTransport>>) {
    let mut slot = GOOGLE_PLAY_BRIDGE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *slot = bridge;
}

/// Returns the currently registered Play host bridge, if any.
pub fn registered_google_play_bridge() -> Option<Arc<dyn GooglePlayBridgeTransport>> {
    GOOGLE_PLAY_BRIDGE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// In-memory bridge for tests and offline fixtures: serves canned responses
/// keyed by package name and records every request it receives.
#[derive(Debug, Default)]
pub struct InMemoryGooglePlayBridge {
    responses: std::collections::HashMap<String, Result<GooglePlayBridgeResponse, String>>,
    requests: std::sync::Mutex<Vec<GooglePlayBridgeRequest>>,
}

impl InMemoryGooglePlayBridge {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_response(mut self, package_name: &str, response: GooglePlayBridgeResponse) -> Self {
        self.responses.insert(package_name.to_owned(), Ok(response));
        self
    }

    pub fn with_error(mut self, package_name: &str, message: &str) -> Self {
        self.responses
            .insert(package_name.to_owned(), Err(message.to_owned()));
        self
    }

    pub fn requests(&self) -> Vec<GooglePlayBridgeRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl GooglePlayBridgeTransport for InMemoryGooglePlayBridge {
    fn fetch_release(
        &self,
        request: &GooglePlayBridgeRequest,
    ) -> Result<GooglePlayBridgeResponse, GooglePlayBridgeError> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(request.clone());
        match self.responses.get(&request.package_name) {
            Some(Ok(response)) => Ok(response.clone()),
            Some(Err(message)) => Err(GooglePlayBridgeError::new(message.clone())),
            None => Ok(GooglePlayBridgeResponse {
                status: GooglePlayBridgeStatus::NotFound,
                ..GooglePlayBridgeResponse::default()
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_bridge_records_requests_and_reports_unknown_packages() {
        let bridge = InMemoryGooglePlayBridge::new().with_error("com.bad", "boom");
        let request = GooglePlayBridgeRequest {
            package_name: "com.bad".into(),
            endpoint_id: "google_play".into(),
            locale: None,
            device_profile: None,
        };
        assert_eq!(bridge.fetch_release(&request).unwrap_err().message, "boom");
        let missing = GooglePlayBridgeRequest {
            package_name: "com.missing".into(),
            ..request
        };
        assert_eq!(
            bridge.fetch_release(&missing).unwrap().status,
            GooglePlayBridgeStatus::NotFound
        );
        assert_eq!(bridge.requests().len(), 2);
    }
}
