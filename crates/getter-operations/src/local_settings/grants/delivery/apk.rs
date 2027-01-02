//! Local review of a peer-built APK. No transport, signing or installer execution.
use super::{crypto, intent, DeliveryEnvelope, DeliveryServeError as Error};
use crate::{
    app::{
        self, AndroidInstallTarget, PlatformInstallHandoff, PlatformInstallRequest, StagedArtifact,
    },
    local_settings::{addresses::now_unix, local_node_key},
    permissions,
};
use getter_core::{repository::load_package_metadata, PackageId};
use rusqlite::{params, TransactionBehavior};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAX_APK_BYTES: u64 = 1024 * 1024 * 1024;
const FILE_NAME: &str = "artifact.apk";

/// Local platform facts from one stable snapshot. Never deserialize these from a peer.
/// The inspector must reject malformed or unsigned APKs, and verify target-side signer policy.
pub struct ApkFacts {
    pub package_name: String,
    pub version: String,
    pub sha256: String,
    pub signer_accepted: bool,
}

/// Only the target chooses the staging path. A dismissed review removes its copy.
pub struct ApkReview {
    dir: PathBuf,
    envelope: DeliveryEnvelope,
    receiving_generation: String,
    package_id: PackageId,
    repository: String,
    package_name: String,
    version: String,
    digest: String,
    staging: tempfile::TempDir,
}

/// The local adapter must retain this until it has consumed the verified bytes.
pub struct ApprovedApk {
    handoff: PlatformInstallHandoff,
    _staging: tempfile::TempDir,
}

impl ApprovedApk {
    pub fn handoff(&self) -> &PlatformInstallHandoff {
        &self.handoff
    }
}

fn target(dir: &Path, id: &PackageId) -> Result<(String, String), Error> {
    let tracked = app::actionable_package(dir, id).map_err(|_| Error::Denied)?;
    permissions::require_install(dir, id).map_err(|_| Error::Denied)?;
    let location =
        crate::runtime::find_registered_package_location(dir, id, tracked.repository_id.as_ref())
            .map_err(|_| Error::Denied)?;
    let metadata = load_package_metadata(location.package_directory.metadata_path)
        .map_err(|_| Error::Denied)?;
    let name = metadata
        .effective_android_package("android")
        .filter(|name| !name.trim().is_empty())
        .ok_or(Error::Denied)?;
    Ok((location.repository_id.to_string(), name.to_owned()))
}

/// Accept bytes only for a previously admitted, pending request. Never accept
/// a peer-supplied path, task ID, APK identity verdict, or executable installer.
pub fn review(
    dir: &Path,
    envelope: &DeliveryEnvelope,
    stream: impl Read,
    inspect: impl FnOnce(&Path) -> Option<ApkFacts>,
) -> Result<ApkReview, Error> {
    let dir = dir.canonicalize().map_err(|_| Error::Unavailable)?;
    let receiving_generation = pending(&dir, envelope, None)?;
    let payload: intent::IntentActionPayload = serde_json::from_slice(
        &intent::open_delivery_payload_bound(&dir, envelope).map_err(|_| Error::Denied)?,
    )
    .map_err(|_| Error::Invalid("invalid APK request"))?;
    if !matches!(payload.op.as_str(), "install" | "upgrade")
        || envelope.scope_key != intent::intent_scope_key(&payload.op, &payload.object)
        || !payload.options.is_empty()
    {
        return Err(Error::Invalid("unsupported APK intent"));
    }
    let package_id = payload
        .object
        .parse()
        .map_err(|_| Error::Invalid("invalid package ID"))?;
    let version = payload
        .target_version
        .filter(|s| !s.trim().is_empty() && s != "9999")
        .ok_or(Error::Invalid("missing concrete APK version"))?;
    let digest = payload
        .artifact_sha256
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')))
        .ok_or(Error::Invalid("invalid APK sha256"))?;
    let (repository, package_name) = target(&dir, &package_id)?;
    let staging = crate::build::private_dir("incoming-apk-")
        .tempdir_in(&dir)
        .map_err(|_| Error::Unavailable)?;
    let path = staging.path().join(FILE_NAME);
    let mut file = fs::File::create_new(&path).map_err(|_| Error::Unavailable)?;
    let size =
        io::copy(&mut stream.take(MAX_APK_BYTES + 1), &mut file).map_err(|_| Error::Unavailable)?;
    drop(file);
    if size > MAX_APK_BYTES {
        return Err(Error::Capacity);
    }
    let review = ApkReview {
        dir,
        envelope: envelope.clone(),
        receiving_generation,
        package_id,
        repository,
        package_name,
        version,
        digest,
        staging,
    };
    review.verify(inspect)?;
    Ok(review)
}

impl ApkReview {
    pub fn origin(&self) -> &str {
        &self.envelope.origin
    }
    pub fn request_id(&self) -> &str {
        &self.envelope.request_id
    }
    pub fn package_name(&self) -> &str {
        &self.package_name
    }
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn sha256(&self) -> &str {
        &self.digest
    }

    fn verify(&self, inspect: impl FnOnce(&Path) -> Option<ApkFacts>) -> Result<PathBuf, Error> {
        let path = self.staging.path().join(FILE_NAME);
        let matches_digest = || {
            path.symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= MAX_APK_BYTES)
                && app::sha256_file(&path).is_ok_and(|actual| actual == self.digest)
        };
        if !matches_digest() {
            return Err(Error::Invalid("missing or changed APK"));
        }
        // Only the platform verifier parses the untrusted APK, on its stable snapshot.
        let facts = inspect(&path).ok_or(Error::Denied)?;
        if !facts.signer_accepted
            || facts.sha256 != self.digest
            || facts.package_name != self.package_name
            || facts.version != self.version
            || !matches_digest()
        {
            return Err(Error::Denied);
        }
        let (repository, name) = target(&self.dir, &self.package_id)?;
        if repository != self.repository || name != self.package_name {
            return Err(Error::Conflict);
        }
        Ok(path)
    }

    /// Running means the target released a handoff, not that installation succeeded.
    pub fn confirm(
        self,
        inspect: impl FnOnce(&Path) -> Option<ApkFacts>,
    ) -> Result<ApprovedApk, Error> {
        let path = self.verify(inspect)?;
        pending(
            &self.dir,
            &self.envelope,
            Some((&self.receiving_generation, intent::TaskStatus::Running)),
        )?;
        let handoff = PlatformInstallHandoff {
            format: app::PLATFORM_INSTALL_HANDOFF_FORMAT.into(),
            version: app::PLATFORM_INSTALL_HANDOFF_VERSION,
            task_id: None,
            package_id: self.package_id,
            repository_id: self.repository,
            package_version: self.version,
            request: PlatformInstallRequest::AndroidApk {
                target: AndroidInstallTarget {
                    kind: "android".into(),
                    package_name: self.package_name,
                },
                artifact: StagedArtifact {
                    name: FILE_NAME.into(),
                    path,
                    sha256: self.digest,
                    status: "received".into(),
                    integrity_source: Some("peer_intent".into()),
                    transport_security: None,
                },
            },
        };
        Ok(ApprovedApk {
            handoff,
            _staging: self.staging,
        })
    }

    pub fn reject(self) -> Result<(), Error> {
        pending(
            &self.dir,
            &self.envelope,
            Some((&self.receiving_generation, intent::TaskStatus::Failed)),
        )
        .map(|_| ())
    }
}

/// Recheck the exact admission. Serialize decisions with supersession and recovery.
fn pending(
    dir: &Path,
    env: &DeliveryEnvelope,
    decision: Option<(&str, intent::TaskStatus)>,
) -> Result<String, Error> {
    super::validate_envelope_routing(env, now_unix())?;
    let key = local_node_key(dir).map_err(|_| Error::Unavailable)?;
    let (generation, _) = crypto::verify_target_origin_and_permission(dir, &key, env)?;
    let (mut db, generation) = crypto::open_target_db_for_admission(dir, generation)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| Error::Unavailable)?;
    let now = now_unix();
    let valid: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM target_tasks t JOIN received_deliveries r
            USING(origin,origin_generation,request_id,send_seq)
         WHERE t.request_id=?1 AND t.origin=?2 AND t.origin_generation=?3 AND t.target=?4
           AND t.status='needs_confirmation' AND t.op || ':' || t.object=?5 AND r.payload_hash=?6
           AND t.expires_at_unix>?7 AND r.expires_at_unix>?7
           AND (SELECT receiving_generation FROM delivery_meta WHERE id=1)=?8)",
            params![
                env.request_id,
                env.origin,
                env.origin_generation,
                env.target,
                env.scope_key,
                crypto::delivery_content_fingerprint(env),
                now,
                generation
            ],
            |row| row.get(0),
        )
        .map_err(|_| Error::Unavailable)?;
    if !valid {
        return Err(Error::Conflict);
    }
    if let Some((reviewed_generation, status)) = decision {
        if reviewed_generation != generation {
            return Err(Error::ReconfirmationRequired);
        }
        let detail = (status == intent::TaskStatus::Failed).then_some("user.rejected");
        let count = tx
            .execute(
                "UPDATE target_tasks SET status=?1, detail=?2, updated_at_unix=?3
             WHERE request_id=?4 AND status='needs_confirmation'",
                params![status.as_str(), detail, now, env.request_id],
            )
            .map_err(|_| Error::Unavailable)?;
        if count != 1 {
            return Err(Error::Conflict);
        }
    }
    tx.commit().map_err(|_| Error::Unavailable)?;
    Ok(generation)
}
