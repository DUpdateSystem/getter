//! Display facts shared by the local preview and complete cached peer inventories.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerApp<S = String> {
    pub package_id: S,
    pub name: Option<S>,
    pub installed_version: Option<S>,
    pub effective_installed_version: Option<S>,
    pub latest_version: Option<S>,
    pub update_status: UpdateStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    Available,
    UpToDate,
    NoCandidates,
    NotInstalled,
}
