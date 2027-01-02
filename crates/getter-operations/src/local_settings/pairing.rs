//! Local pairing input and one-use identity checks. Presets never grant access.
use super::{atomic_write_safe, random_id, resolve_safe_path, storage, Error};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, io, path::Path};

const FILE: &str = "var/lib/getter/peer/pairing-permissions.json";
pub(super) const AVAILABLE: [&str; 4] = ["inventory", "cache", "forward", "control"];

#[derive(Clone, Debug, thiserror::Error)]
pub enum Failure {
    #[error("Pairing is unavailable. Selected: {0}. No permissions granted. Use --force to save only the address.")]
    Unavailable(String),
    #[error("Could not reach the peer. Use --force to save only the address.")]
    Unreachable,
    #[error("Identity mismatch. Check the device and its key before pairing again.")]
    IdentityMismatch,
    #[error("The pairing records differ. Check both devices before pairing again.")]
    BindingMismatch,
    #[error("A local identity operation is in progress.")]
    IdentityBusy,
    #[error("Pairing was cancelled.")]
    Cancelled,
    #[error("Pairing is not confirmed. Check both devices before retrying.")]
    Unconfirmed,
}

impl Failure {
    pub fn codes(&self) -> (&'static str, i32) {
        match self {
            Self::Unavailable(_) => ("peer.pairing_unavailable", -32001),
            Self::Unreachable => ("peer.unreachable", -32010),
            Self::IdentityMismatch => ("peer.identity_mismatch", -32011),
            Self::BindingMismatch => ("peer.binding_mismatch", -32012),
            Self::IdentityBusy => ("peer.identity_busy", -32603),
            Self::Cancelled => ("peer.cancelled", -32013),
            Self::Unconfirmed => ("peer.unconfirmed", -32014),
        }
    }
}

pub enum Action {
    Connect(Target),
    Decide(Decision),
}

impl Action {
    pub(super) fn unavailable(self, dir: &Path) -> Result<Value, Error> {
        let Self::Connect(target) = self else {
            return Err(Failure::Unconfirmed.into());
        };
        let selected = selection(dir, target.permissions)?;
        Err(Failure::Unavailable(if selected.is_empty() {
            "none".into()
        } else {
            selected.join(",")
        })
        .into())
    }
}

pub type ManualEdits = Vec<(String, u64)>;

/// One dialable registry group. Manual keys and edit versions are not credentials.
pub struct SavedGroup {
    pub binding: Option<super::grants::SavedBinding>,
    pub first: (String, u64),
    pub alternatives: ManualEdits,
}

#[derive(PartialEq, Eq)]
pub struct Target {
    pub address: String,
    pub name: Option<String>,
    pub(super) permissions: Option<Vec<String>>,
    pub(super) origin: super::seeds::Origin,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub pairing_id: String,
    pub peer_fingerprint: Option<String>,
    pub permissions: Option<Vec<String>>,
}

/// The only information the CLI and local bridge need to display.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recheck: bool,
    pub pairing_id: String,
    pub address: String,
    pub peer_id: String,
    pub local_fingerprint: String,
    pub peer_fingerprint: String,
    pub permissions: Vec<String>,
    pub available: Vec<String>,
}

/// Retain this on the live transport. The local reply cannot supply the TLS binding.
#[derive(Serialize)]
pub struct Review {
    pairing: Prompt,
    #[serde(skip)]
    channel: [u8; 32],
    #[serde(skip)]
    unpair: super::grants::UnpairWatch,
}

pub fn valid_digest(tag: &str) -> bool {
    tag.len() == 64
        && tag
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn fingerprint(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Review {
    pub(super) fn new(
        target: &Target,
        channel: [u8; 32],
        peer_id: &str,
        (local, peer): (&[u8; 32], &[u8; 32]),
        permissions: Vec<String>,
        recheck: bool,
        unpair: super::grants::UnpairWatch,
    ) -> Result<Self, Error> {
        Ok(Self {
            pairing: Prompt {
                recheck,
                pairing_id: random_id()?.to_string(),
                address: target.address.clone(),
                peer_id: peer_id.to_owned(),
                local_fingerprint: fingerprint(local),
                peer_fingerprint: fingerprint(peer),
                permissions,
                available: AVAILABLE.map(String::from).into(),
            },
            channel,
            unpair,
        })
    }

    pub fn unpair_watch(&self) -> super::grants::UnpairWatch {
        self.unpair.clone()
    }

    pub fn prompt(&self) -> &Prompt {
        &self.pairing
    }

    pub fn id(&self) -> &str {
        &self.pairing.pairing_id
    }

    /// Local approval is not a grant. The transport still needs the peer's decision and ACK.
    pub fn approve(self, channel: [u8; 32], answer: Decision) -> Result<Vec<String>, Error> {
        if self.channel != channel || self.pairing.pairing_id != answer.pairing_id {
            return Err(Failure::Unconfirmed.into());
        }
        match (answer.peer_fingerprint, answer.permissions) {
            (None, None) => Err(Failure::Cancelled.into()),
            (Some(key), Some(values)) if key == self.pairing.peer_fingerprint => checked(values),
            (Some(_), Some(_)) => Err(Failure::IdentityMismatch.into()),
            _ => Err(Error::Invalid(
                "expected both fingerprint and permissions".into(),
            )),
        }
    }
}

pub(super) fn checked(values: Vec<String>) -> Result<Vec<String>, Error> {
    let mut selected = Vec::new();
    for value in values {
        if !AVAILABLE.contains(&value.as_str()) || selected.contains(&value) {
            return Err(Error::Invalid(format!(
                "expected distinct pairing permissions from {}",
                AVAILABLE.join(",")
            )));
        }
        selected.push(value);
    }
    Ok(selected)
}

pub(super) fn selection(dir: &Path, once: Option<Vec<String>>) -> Result<Vec<String>, Error> {
    if let Some(values) = once {
        return checked(values);
    }
    let file = resolve_safe_path(dir, FILE).map_err(|e| storage(e.message()))?;
    match fs::symlink_metadata(&file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(AVAILABLE.map(String::from).into()),
        Err(e) => Err(storage(e)),
        Ok(meta) if !meta.is_file() || meta.len() > 1024 => {
            Err(storage("invalid pairing permission settings"))
        }
        Ok(_) => {
            let values =
                serde_json::from_slice(&fs::read(file).map_err(storage)?).map_err(storage)?;
            checked(values).map_err(storage)
        }
    }
}

pub(super) fn settings(
    dir: &Path,
    values: Option<Vec<String>>,
    save: bool,
) -> Result<Value, Error> {
    let permissions = selection(dir, values)?;
    if save {
        let text = serde_json::to_string(&permissions).map_err(storage)?;
        atomic_write_safe(dir, FILE, &text).map_err(|e| storage(e.message()))?;
    }
    Ok(json!({"available": AVAILABLE, "permissions": permissions}))
}
