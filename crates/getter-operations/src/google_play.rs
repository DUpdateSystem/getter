//! Platform-agnostic Google Play host-bridge seam.
//!
//! Google Play releases and downloads are served by the host (on Android the
//! Kotlin `PlayBridge` backed by gplayapi), never by getter's own HTTP client.
//! Getter only defines the typed request/response contract and a transport
//! trait; the embedder registers an implementation with
//! [`register_google_play_bridge`]. Tests use [`InMemoryGooglePlayBridge`].
//! When no bridge is registered the Lua provider host reports an honest
//! `provider.google_play.bridge_unavailable` diagnostic instead of guessing.

use getter_core::{UpdateArtifact, UpdateCandidate};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, RwLock};

pub const GOOGLE_PLAY_PROVIDER_ID: &str = "google_play";
pub const DEFAULT_GOOGLE_PLAY_ENDPOINT_ID: &str = "google_play";
pub const GOOGLE_PLAY_BRIDGE_UNAVAILABLE: &str = "provider.google_play.bridge_unavailable";
pub const GOOGLE_PLAY_BRIDGE_FAILED: &str = "provider.google_play.bridge_failed";
pub const GOOGLE_PLAY_PACKAGE_NOT_FOUND: &str = "provider.google_play.package_not_found";
pub const GOOGLE_PLAY_REQUIRES_ACCOUNT: &str = "provider.google_play.requires_account";
pub const GOOGLE_PLAY_RATE_LIMITED: &str = "provider.google_play.rate_limited";
pub const GOOGLE_PLAY_NO_FILES: &str = "provider.google_play.no_files";
const APK_CONTENT_TYPE: &str = "application/vnd.android.package-archive";
const OBB_CONTENT_TYPE: &str = "application/octet-stream";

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

impl GooglePlayFileKind {
    fn order(self) -> u8 {
        match self {
            Self::Base => 0,
            Self::Split => 1,
            Self::Obb => 2,
            Self::Patch => 3,
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::Base | Self::Split => APK_CONTENT_TYPE,
            Self::Obb | Self::Patch => OBB_CONTENT_TYPE,
        }
    }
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

/// Maps a bridge response to getter update candidates.
///
/// One candidate is produced for an available release. Its artifacts list the
/// base APK first, then split APKs, expansion (OBB) files, and patches, so the
/// selected artifact is always the base APK. Files without a name or URL are
/// dropped, as are duplicate artifact names.
pub fn google_play_update_candidates(
    package_name: &str,
    response: &GooglePlayBridgeResponse,
) -> Vec<UpdateCandidate> {
    if response.status != GooglePlayBridgeStatus::Ok {
        return Vec::new();
    }
    let version = response
        .version_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| response.version_code.map(|code| code.to_string()));
    let Some(version) = version else {
        return Vec::new();
    };
    let mut files = response
        .files
        .iter()
        .filter(|file| !file.name.trim().is_empty() && !file.url.trim().is_empty())
        .collect::<Vec<_>>();
    files.sort_by_key(|file| file.kind.order());
    let mut seen = HashSet::new();
    let artifacts = files
        .into_iter()
        .filter(|file| seen.insert(file.name.trim().to_owned()))
        .map(|file| {
            let name = file.name.trim().to_owned();
            let file_name = file
                .file_name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| default_file_name(package_name, &name, file.kind));
            UpdateArtifact {
                name,
                url: file.url.trim().to_owned(),
                content_type: Some(file.kind.content_type().to_owned()),
                file_name: Some(file_name),
                sha256: file
                    .sha256
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| {
                        value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
                    })
                    .map(str::to_ascii_lowercase),
                checksum_url: None,
                size: file.size,
                manual_only: false,
            }
        })
        .collect::<Vec<_>>();
    if artifacts.is_empty() {
        return Vec::new();
    }
    vec![UpdateCandidate {
        version,
        version_code: response.version_code,
        changelog: response.changelog.clone(),
        channel: None,
        source: Some(GOOGLE_PLAY_PROVIDER_ID.to_owned()),
        artifacts,
        install: None,
        depends: Vec::new(),
    }]
}

fn default_file_name(package_name: &str, name: &str, kind: GooglePlayFileKind) -> String {
    let safe = |value: &str| {
        value
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>()
    };
    let extension = match kind {
        GooglePlayFileKind::Base | GooglePlayFileKind::Split => "apk",
        GooglePlayFileKind::Obb => "obb",
        GooglePlayFileKind::Patch => "patch",
    };
    let stem = safe(name);
    let stem = [".apk", ".obb", ".patch"]
        .iter()
        .find_map(|suffix| stem.strip_suffix(suffix))
        .unwrap_or(&stem)
        .to_owned();
    if kind == GooglePlayFileKind::Base {
        format!("{}.{extension}", safe(package_name))
    } else {
        format!("{}-{stem}.{extension}", safe(package_name))
    }
}

/// Diagnostic for a non-ok bridge status, or for an ok status without files.
pub fn google_play_status_diagnostic(
    package_name: &str,
    response: &GooglePlayBridgeResponse,
    candidate_count: usize,
) -> Option<serde_json::Value> {
    let (code, default_message) = match response.status {
        GooglePlayBridgeStatus::Ok if candidate_count > 0 => return None,
        GooglePlayBridgeStatus::Ok => (
            GOOGLE_PLAY_NO_FILES,
            format!("Google Play returned no downloadable version for '{package_name}'"),
        ),
        GooglePlayBridgeStatus::NotFound => (
            GOOGLE_PLAY_PACKAGE_NOT_FOUND,
            format!("Google Play has no app for package '{package_name}'"),
        ),
        GooglePlayBridgeStatus::RequiresAccount => (
            GOOGLE_PLAY_REQUIRES_ACCOUNT,
            format!("Google Play requires an account session for '{package_name}'"),
        ),
        GooglePlayBridgeStatus::RateLimited => (
            GOOGLE_PLAY_RATE_LIMITED,
            format!("Google Play rate-limited the request for '{package_name}'"),
        ),
        GooglePlayBridgeStatus::Unavailable => (
            GOOGLE_PLAY_BRIDGE_FAILED,
            format!("Google Play is unavailable for '{package_name}'"),
        ),
    };
    Some(serde_json::json!({
        "code": code,
        "message": response.message.clone().unwrap_or(default_message),
        "provider": GOOGLE_PLAY_PROVIDER_ID,
        "package_name": package_name,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, kind: GooglePlayFileKind) -> GooglePlayBridgeFile {
        GooglePlayBridgeFile {
            name: name.to_owned(),
            url: format!("https://play.example.invalid/{name}"),
            kind,
            file_name: None,
            size: Some(10),
            sha256: None,
        }
    }

    #[test]
    fn split_apks_and_expansion_files_become_one_candidate_with_base_first() {
        let response = GooglePlayBridgeResponse {
            status: GooglePlayBridgeStatus::Ok,
            version_name: Some("2.3.4".into()),
            version_code: Some(234),
            changelog: Some("fixes".into()),
            files: vec![
                file("config.arm64_v8a", GooglePlayFileKind::Split),
                file("main.obb", GooglePlayFileKind::Obb),
                file("base", GooglePlayFileKind::Base),
            ],
            ..GooglePlayBridgeResponse::default()
        };
        let candidates = google_play_update_candidates("com.example.app", &response);
        assert_eq!(candidates.len(), 1);
        let candidate = &candidates[0];
        assert_eq!(candidate.version, "2.3.4");
        assert_eq!(candidate.version_code, Some(234));
        assert_eq!(candidate.source.as_deref(), Some("google_play"));
        let names = candidate
            .artifacts
            .iter()
            .map(|artifact| artifact.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, ["base", "config.arm64_v8a", "main.obb"]);
        assert_eq!(
            candidate.artifacts[0].file_name.as_deref(),
            Some("com.example.app.apk")
        );
        assert_eq!(
            candidate.artifacts[2].file_name.as_deref(),
            Some("com.example.app-main.obb")
        );
        assert_eq!(
            candidate.artifacts[2].content_type.as_deref(),
            Some(OBB_CONTENT_TYPE)
        );
    }

    #[test]
    fn non_ok_status_yields_no_candidates_and_a_diagnostic() {
        let response = GooglePlayBridgeResponse {
            status: GooglePlayBridgeStatus::RequiresAccount,
            ..GooglePlayBridgeResponse::default()
        };
        let candidates = google_play_update_candidates("com.paid", &response);
        assert!(candidates.is_empty());
        let diagnostic = google_play_status_diagnostic("com.paid", &response, 0).unwrap();
        assert_eq!(diagnostic["code"], GOOGLE_PLAY_REQUIRES_ACCOUNT);
    }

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
